use crate::{Config, Identification, TlsEvidence};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{io, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, RootCertStore, pki_types::ServerName},
};

const EVIDENCE_LIMIT: usize = 4096;

pub(crate) fn tls_connector() -> TlsConnector {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs supports the default TLS protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

pub(crate) async fn identify(
    config: Arc<Config>,
    tls: TlsConnector,
    port: u16,
    socket: TcpStream,
) -> (u16, Identification) {
    if (9100..=9107).contains(&port) {
        return (
            port,
            Identification {
                method: Some("excluded".into()),
                error: Some("Application probes disabled on printer ports 9100-9107".into()),
                ..Identification::default()
            },
        );
    }
    let mut result = Identification::default();
    let deadline = Instant::now() + config.service_timeout;
    let operation = async {
        if config.tls_ports.contains(&port) {
            let name = ServerName::try_from(
                config
                    .server_name
                    .clone()
                    .unwrap_or_else(|| config.target.to_string()),
            )
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            let mut socket = tls.connect(name, socket).await?;
            let session = socket.get_ref().1;
            result.tls = Some(TlsEvidence {
                verified: true,
                protocol: format!(
                    "{:?}",
                    session.protocol_version().ok_or_else(|| io::Error::other(
                        "TLS handshake omitted its protocol version"
                    ))?
                ),
                cipher: session
                    .negotiated_cipher_suite()
                    .map(|suite| format!("{:?}", suite.suite())),
                alpn: session
                    .alpn_protocol()
                    .map(|value| String::from_utf8_lossy(value).into_owned()),
                leaf_certificate_der_base64: session
                    .peer_certificates()
                    .and_then(|certificates| certificates.first())
                    .map(|cert| STANDARD.encode(cert.as_ref())),
            });
            result.service = Some("tls".into());
            result.method = Some("verified_tls_handshake".into());
            probe(&mut socket, &config, port, true, &mut result).await
        } else {
            let mut socket = socket;
            probe(&mut socket, &config, port, false, &mut result).await
        }
    };
    match timeout_at(deadline, operation).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => result.error = Some(error.to_string()),
        Err(_) => result.error = Some("Service identification deadline exceeded".into()),
    }
    (port, result)
}

async fn probe<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut S,
    config: &Config,
    port: u16,
    tls: bool,
    result: &mut Identification,
) -> io::Result<()> {
    let mut data = Vec::with_capacity(EVIDENCE_LIMIT);
    let mut buffer = [0; 1024];
    match timeout(config.banner_wait, socket.read(&mut buffer)).await {
        Ok(Ok(0)) => return Ok(()),
        Ok(Ok(count)) => data.extend_from_slice(&buffer[..count]),
        Ok(Err(error)) => return Err(error),
        Err(_) => {
            let host = config
                .server_name
                .clone()
                .unwrap_or_else(|| match config.target {
                    std::net::IpAddr::V4(ip) => ip.to_string(),
                    std::net::IpAddr::V6(ip) => format!("[{ip}]"),
                });
            let request = format!(
                "HEAD / HTTP/1.0\r\nHost: {host}:{port}\r\nUser-Agent: prb/{}\r\nConnection: close\r\n\r\n",
                env!("CARGO_PKG_VERSION")
            );
            socket.write_all(request.as_bytes()).await?;
            socket.flush().await?;
        }
    }
    loop {
        let text = String::from_utf8_lossy(&data);
        result.evidence = if data.is_empty() {
            None
        } else {
            Some(text.into_owned())
        };
        result.truncated = data.len() == EVIDENCE_LIMIT;
        classify(result, tls);
        let http = data.starts_with(b"HTTP/");
        if (http && data.windows(4).any(|bytes| bytes == b"\r\n\r\n"))
            || (!http && data.contains(&b'\n'))
            || data.len() == EVIDENCE_LIMIT
        {
            return Ok(());
        }
        let remaining = (EVIDENCE_LIMIT - data.len()).min(buffer.len());
        let count = socket.read(&mut buffer[..remaining]).await?;
        if count == 0 {
            return Ok(());
        }
        data.extend_from_slice(&buffer[..count]);
    }
}

fn classify(result: &mut Identification, tls: bool) {
    let Some(evidence) = &result.evidence else {
        return;
    };
    if evidence.starts_with("SSH-")
        && let Some(greeting) = evidence.lines().next()
        && let Some((_, software)) = greeting
            .strip_prefix("SSH-")
            .and_then(|line| line.split_once('-'))
    {
        result.service = Some("ssh".into());
        result.method = Some("ssh_greeting".into());
        let software = software.split_whitespace().next().unwrap_or("");
        let (product, version) = software.split_once('_').unwrap_or((software, ""));
        if !product.is_empty() {
            result.product = Some(product.into());
        }
        result.version = (!version.is_empty()).then(|| version.into());
    } else if evidence.starts_with("HTTP/1.") {
        let valid_status = evidence
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|status| status.parse::<u16>().ok())
            .is_some_and(|status| (100..=599).contains(&status));
        if !valid_status {
            return;
        }
        result.service = Some(if tls { "https" } else { "http" }.into());
        result.method = Some("http_response".into());
        for line in evidence.lines().skip(1).take_while(|line| !line.is_empty()) {
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("server")
            {
                let claim = value.split_whitespace().next().unwrap_or("");
                let (product, version) = claim.split_once('/').unwrap_or((claim, ""));
                result.product = (!product.is_empty()).then(|| product.into());
                result.version = (!version.is_empty()).then(|| version.into());
                break;
            }
        }
    } else {
        let first = evidence.lines().next().unwrap_or("").to_ascii_lowercase();
        let service = if first.starts_with("220 ") || first.starts_with("220-") {
            if first.contains("smtp") {
                Some("smtp")
            } else if first.contains("ftp") {
                Some("ftp")
            } else {
                None
            }
        } else if first.starts_with("+ok") && first.contains("pop3") {
            Some("pop3")
        } else if first.starts_with("* ok") && first.contains("imap") {
            Some("imap")
        } else {
            None
        };
        if let Some(service) = service {
            result.service = Some(service.into());
            result.method = Some("protocol_greeting".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, rustls::pki_types::PrivatePkcs8KeyDer};

    #[test]
    fn fingerprints_require_response_evidence_not_a_port_number() {
        for (banner, service, product, version) in [
            (
                "SSH-2.0-OpenSSH_9.9p1 Debian\r\n",
                Some("ssh"),
                Some("OpenSSH"),
                Some("9.9p1"),
            ),
            (
                "HTTP/1.1 200 OK\r\nServer: nginx/1.26.0\r\n\r\n",
                Some("http"),
                Some("nginx"),
                Some("1.26.0"),
            ),
            ("220 mx.test ESMTP ready\r\n", Some("smtp"), None, None),
            ("220 service ready\r\n", None, None, None),
            ("HTTP/1.1 nonsense\r\n", None, None, None),
            ("unrecognized\r\n", None, None, None),
        ] {
            let mut result = Identification {
                evidence: Some(banner.into()),
                ..Identification::default()
            };
            classify(&mut result, false);
            assert_eq!(result.service.as_deref(), service);
            assert_eq!(result.product.as_deref(), product);
            assert_eq!(result.version.as_deref(), version);
        }
    }

    #[tokio::test]
    async fn tls_verifies_certificates_and_preserves_negotiated_evidence() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = acceptor.accept(socket).await.unwrap();
            let mut buffer = [0; 1024];
            assert!(socket.read(&mut buffer).await.unwrap() > 0);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nServer: tls-fixture/1.0\r\n\r\n")
                .await
                .unwrap();
        });
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut config = Config::new("127.0.0.1".parse().unwrap(), vec![port]);
        config.tls_ports = vec![port];
        config.server_name = Some("localhost".into());
        config.banner_wait = std::time::Duration::from_millis(5);
        let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (_, result) = identify(
            Arc::new(config),
            TlsConnector::from(Arc::new(client)),
            port,
            socket,
        )
        .await;
        server.await.unwrap();
        assert!(result.error.is_none(), "{:?}", result.error);
        assert_eq!(result.service.as_deref(), Some("https"));
        let tls = result.tls.unwrap();
        assert!(tls.verified);
        assert_eq!(tls.alpn.as_deref(), Some("http/1.1"));
        assert_eq!(
            STANDARD
                .decode(tls.leaf_certificate_der_base64.unwrap())
                .unwrap(),
            cert.as_ref()
        );
        assert!(tls.protocol.starts_with("TLS"));
    }

    #[tokio::test]
    async fn untrusted_tls_is_an_explicit_error_not_an_insecure_fallback() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key.into())
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(socket).await.is_err());
        });
        let mut config = Config::new("127.0.0.1".parse().unwrap(), vec![port]);
        config.tls_ports = vec![port];
        config.server_name = Some("localhost".into());
        let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (_, result) = identify(Arc::new(config), tls_connector(), port, socket).await;
        server.await.unwrap();
        assert!(result.error.is_some());
        assert!(result.tls.is_none());
        assert!(result.service.is_none());
    }
}
