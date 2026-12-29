use prb::{CancellationToken, Config, Event, PortState, Status, scan};
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    time::{Instant, sleep, timeout},
};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

async fn collect(config: Config) -> (Vec<Event>, prb::Summary) {
    let (sender, mut receiver) = mpsc::channel(16);
    let task = tokio::spawn(scan(config, sender, CancellationToken::new()));
    let mut events = Vec::new();
    while let Some(event) = receiver.recv().await {
        events.push(event);
    }
    let summary = task.await.unwrap().unwrap();
    (events, summary)
}

#[test]
fn rejects_invalid_scope_and_port_lists_before_network_activity() {
    assert_eq!(
        prb::parse_ports("443,80-82,80").unwrap(),
        vec![80, 81, 82, 443]
    );
    for ports in ["", "0", "443-80", "65536", "80,,443", "80-90-100"] {
        assert!(prb::parse_ports(ports).is_err(), "{ports}");
    }
    for address in [
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::",
        "ff02::1",
        "::ffff:224.0.0.1",
    ] {
        assert!(
            Config::new(address.parse().unwrap(), vec![80])
                .validate()
                .is_err()
        );
    }
    let mut config = Config::new(LOCAL, vec![80, 80]);
    assert!(config.validate().is_err());
    config.ports = vec![80];
    config.server_name = Some("example.test\r\nInjected: true".into());
    assert!(config.validate().is_err());
}

#[tokio::test]
async fn identifies_fragmented_http_and_ssh_on_arbitrary_ports_using_one_connection() {
    let http = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let ssh = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let closed = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let http_port = http.local_addr().unwrap().port();
    let ssh_port = ssh.local_addr().unwrap().port();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let web = tokio::spawn(async move {
        let (mut socket, _) = http.accept().await.unwrap();
        let mut request = vec![0; 1024];
        let count = socket.read(&mut request).await.unwrap();
        assert!(request[..count].starts_with(b"HEAD / HTTP/1.0\r\n"));
        socket.write_all(b"HT").await.unwrap();
        sleep(Duration::from_millis(5)).await;
        socket
            .write_all(b"TP/1.1 200 OK\r\nServer: local-fixture/1.2\r\n\r\n")
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(150), http.accept())
                .await
                .is_err(),
            "must not reconnect for identification"
        );
    });
    let shell = tokio::spawn(async move {
        let (mut socket, _) = ssh.accept().await.unwrap();
        socket.write_all(b"SSH-2.0-Open").await.unwrap();
        sleep(Duration::from_millis(5)).await;
        socket.write_all(b"SSH_9.9p1 fixture\r\n").await.unwrap();
        let mut buffer = [0; 64];
        assert_eq!(
            socket.read(&mut buffer).await.unwrap(),
            0,
            "must not send HTTP after a greeting"
        );
    });
    let mut config = Config::new(LOCAL, vec![http_port, ssh_port, closed_port]);
    config.services = true;
    config.banner_wait = Duration::from_millis(30);
    let (events, summary) = collect(config).await;
    web.await.unwrap();
    shell.await.unwrap();
    assert_eq!(summary.status, Status::Completed);
    assert_eq!(
        (
            summary.checked,
            summary.open,
            summary.closed,
            summary.services_finished
        ),
        (3, 2, 1, 2)
    );
    assert_eq!(summary.service_errors, 0);
    assert!(events.iter().any(
        |event| matches!(event, Event::Service { port, identification, .. }
        if *port == http_port && identification.service.as_deref() == Some("http")
            && identification.product.as_deref() == Some("local-fixture")
            && identification.version.as_deref() == Some("1.2"))
    ));
    assert!(events.iter().any(
        |event| matches!(event, Event::Service { port, identification, .. }
        if *port == ssh_port && identification.product.as_deref() == Some("OpenSSH"))
    ));
    assert!(events.iter().any(|event| matches!(event, Event::Port { result }
        if result.port == closed_port && result.state == PortState::Closed && result.attempts == 1)));
}

#[tokio::test]
async fn stalled_services_have_a_total_deadline_without_erasing_open_evidence() {
    let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0; 1024];
        assert!(socket.read(&mut buffer).await.unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nServer: slow-fixture/2.0\r\n")
            .await
            .unwrap();
        sleep(Duration::from_secs(5)).await;
    });
    let mut config = Config::new(LOCAL, vec![port]);
    config.services = true;
    config.banner_wait = Duration::from_millis(10);
    config.service_timeout = Duration::from_millis(100);
    let started = Instant::now();
    let (events, summary) = collect(config).await;
    server.abort();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!((summary.open, summary.service_errors), (1, 1));
    assert!(events.iter().any(
        |event| matches!(event, Event::Service { identification, .. }
        if identification.error.as_deref() == Some("Service identification deadline exceeded")
            && identification.product.as_deref() == Some("slow-fixture")
            && identification.evidence.is_some())
    ));
}

#[tokio::test]
async fn service_concurrency_is_bounded_and_fast_discovery_runs_ahead() {
    let mut listeners = Vec::new();
    for _ in 0..8 {
        listeners.push(TcpListener::bind((LOCAL, 0)).await.unwrap());
    }
    let ports = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect();
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut servers = Vec::new();
    for listener in listeners {
        let active = active.clone();
        let peak = peak.clone();
        servers.push(tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 1024];
            assert!(socket.read(&mut buffer).await.unwrap() > 0);
            let current = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(current, Ordering::SeqCst);
            sleep(Duration::from_millis(40)).await;
            active.fetch_sub(1, Ordering::SeqCst);
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        }));
    }
    let mut config = Config::new(LOCAL, ports);
    config.services = true;
    config.service_concurrency = 2;
    config.banner_wait = Duration::from_millis(5);
    let (events, summary) = collect(config).await;
    for server in servers {
        server.await.unwrap();
    }
    assert_eq!(
        (
            summary.open,
            summary.services_finished,
            summary.service_errors
        ),
        (8, 8, 0)
    );
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    let first_service = events
        .iter()
        .position(|event| matches!(event, Event::Service { .. }))
        .unwrap();
    assert!(
        events[..first_service]
            .iter()
            .filter(|event| matches!(event, Event::Port { .. }))
            .count()
            > 2
    );
}

#[tokio::test]
async fn cancellation_closes_service_sockets_and_marks_partial_results() {
    let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = Config::new(LOCAL, vec![port]);
    config.services = true;
    config.service_timeout = Duration::from_secs(30);
    let cancel = CancellationToken::new();
    let (sender, mut receiver) = mpsc::channel(16);
    let task = tokio::spawn(scan(config, sender, cancel.clone()));
    let (mut socket, _) = listener.accept().await.unwrap();
    while let Some(event) = receiver.recv().await {
        if matches!(event, Event::Port { .. }) {
            break;
        }
    }
    cancel.cancel();
    while let Some(event) = receiver.recv().await {
        if let Event::Finished { summary } = event {
            assert_eq!(summary.status, Status::Interrupted);
        }
    }
    let summary = timeout(Duration::from_millis(500), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        (summary.status, summary.open, summary.services_finished),
        (Status::Interrupted, 1, 0)
    );
    let mut buffer = [0; 1024];
    loop {
        if timeout(Duration::from_millis(500), socket.read(&mut buffer))
            .await
            .unwrap()
            .unwrap()
            == 0
        {
            break;
        }
    }
}

#[tokio::test]
async fn rate_is_global_and_a_closed_consumer_stops_the_engine() {
    let mut listeners = Vec::new();
    for _ in 0..5 {
        listeners.push(TcpListener::bind((LOCAL, 0)).await.unwrap());
    }
    let ports = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect();
    let mut config = Config::new(LOCAL, ports);
    config.rate = 10;
    let started = Instant::now();
    let (_, summary) = collect(config.clone()).await;
    assert_eq!(summary.open, 5);
    assert!(
        started.elapsed() >= Duration::from_millis(390),
        "must pace starts rather than burst"
    );
    let (sender, receiver) = mpsc::channel(1);
    drop(receiver);
    let error = scan(config, sender, CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}
