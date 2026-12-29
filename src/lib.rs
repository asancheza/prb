mod engine;
mod service;

use serde::{Deserialize, Serialize};
use std::{net::IpAddr, time::Duration};

pub use engine::scan;
pub use tokio_util::sync::CancellationToken;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug)]
pub struct Config {
    pub target: IpAddr,
    pub ports: Vec<u16>,
    pub concurrency: usize,
    pub rate: u32,
    pub connect_timeout: Duration,
    pub retries: u8,
    pub services: bool,
    pub service_concurrency: usize,
    pub service_timeout: Duration,
    pub banner_wait: Duration,
    pub tls_ports: Vec<u16>,
    pub server_name: Option<String>,
}

impl Config {
    pub fn new(target: IpAddr, ports: Vec<u16>) -> Self {
        Self {
            target,
            ports,
            concurrency: 128,
            rate: 5000,
            connect_timeout: Duration::from_millis(750),
            retries: 0,
            services: false,
            service_concurrency: 16,
            service_timeout: Duration::from_secs(2),
            banner_wait: Duration::from_millis(100),
            tls_ports: vec![443, 465, 636, 853, 993, 995, 8443],
            server_name: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let address = match self.target {
            IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(self.target),
            address => address,
        };
        if address.is_unspecified()
            || address.is_multicast()
            || matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err("target must be one unicast IPv4/IPv6 address".into());
        }
        if self.ports.is_empty() || self.ports.contains(&0) || self.ports.len() > 65535 {
            return Err("provide 1-65535 unique TCP ports, excluding port zero".into());
        }
        let mut ports = self.ports.clone();
        ports.sort_unstable();
        ports.dedup();
        if ports.len() != self.ports.len() {
            return Err("duplicate ports are not allowed in library configuration".into());
        }
        if !(1..=4096).contains(&self.concurrency)
            || !(1..=256).contains(&self.service_concurrency)
            || !(1..=100_000).contains(&self.rate)
            || self.retries > 3
        {
            return Err(
                "concurrency: 1-4096; service concurrency: 1-256; rate: 1-100000; retries: 0-3"
                    .into(),
            );
        }
        for duration in [self.connect_timeout, self.service_timeout, self.banner_wait] {
            if duration.is_zero() || duration > Duration::from_secs(120) {
                return Err("timeouts must be greater than zero and at most 120 seconds".into());
            }
        }
        if self.banner_wait > self.service_timeout {
            return Err("banner wait cannot exceed the service deadline".into());
        }
        if let Some(name) = &self.server_name {
            tokio_rustls::rustls::pki_types::ServerName::try_from(name.clone())
                .map_err(|_| "invalid TLS server name")?;
            if !name.is_ascii()
                || name
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(
                    "server name must be an ASCII DNS name or IP without whitespace".into(),
                );
            }
        }
        Ok(())
    }
}

pub fn parse_ports(value: &str) -> Result<Vec<u16>, String> {
    let mut ports = std::collections::BTreeSet::new();
    for part in value.split(',') {
        let (start, end) = part
            .trim()
            .split_once('-')
            .unwrap_or((part.trim(), part.trim()));
        let start = start.parse::<u16>().map_err(|_| "invalid port")?;
        let end = end.parse::<u16>().map_err(|_| "invalid port")?;
        if start == 0 || start > end {
            return Err("ports must be in ascending ranges within 1-65535".into());
        }
        ports.extend(start..=end);
    }
    if ports.is_empty() {
        return Err("empty port list".into());
    }
    Ok(ports.into_iter().collect())
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    Closed,
    NoResponse,
    Error,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PortResult {
    pub address: IpAddr,
    pub port: u16,
    pub transport: String,
    pub state: PortState,
    pub connect_ms: f64,
    pub attempts: u8,
    pub error: Option<String>,
    pub identification: Option<Identification>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Identification {
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub method: Option<String>,
    pub evidence: Option<String>,
    pub tls: Option<TlsEvidence>,
    pub truncated: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TlsEvidence {
    pub verified: bool,
    pub protocol: String,
    pub cipher: Option<String>,
    pub alpn: Option<String>,
    pub leaf_certificate_der_base64: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Running,
    Completed,
    Interrupted,
    Failed,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Summary {
    pub status: Status,
    pub ports_total: usize,
    pub checked: usize,
    pub open: usize,
    pub closed: usize,
    pub no_response: usize,
    pub errors: usize,
    pub services_finished: usize,
    pub service_errors: usize,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Started {
        schema_version: u32,
        scanner_version: String,
        address: IpAddr,
        ports: Vec<u16>,
        services: bool,
    },
    Port {
        result: PortResult,
    },
    Service {
        address: IpAddr,
        port: u16,
        identification: Identification,
    },
    Progress {
        summary: Summary,
    },
    Finished {
        summary: Summary,
    },
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub scanner_version: String,
    pub address: IpAddr,
    pub results: Vec<PortResult>,
    pub summary: Summary,
}
