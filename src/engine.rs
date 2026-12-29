use crate::{Config, Event, PortResult, PortState, SCHEMA_VERSION, Status, Summary, service};
use futures::{StreamExt, stream, stream::FuturesUnordered};
use std::{collections::VecDeque, io, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    sync::{Mutex, mpsc},
    time::{Instant, MissedTickBehavior, interval, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

struct Pacer {
    rate: f64,
    capacity: f64,
    state: Mutex<(Instant, f64)>,
}

impl Pacer {
    fn new(rate: u32) -> Self {
        let capacity = f64::from(rate.div_ceil(1000));
        Self {
            rate: f64::from(rate),
            capacity,
            state: Mutex::new((Instant::now(), capacity)),
        }
    }

    async fn acquire(&self) {
        let mut state = self.state.lock().await;
        loop {
            let now = Instant::now();
            state.1 = (state.1 + (now - state.0).as_secs_f64() * self.rate).min(self.capacity);
            state.0 = now;
            if state.1 >= 1.0 {
                state.1 -= 1.0;
                return;
            }
            // Millisecond-sized token buckets avoid one timer wakeup per port at high rates.
            sleep(Duration::from_secs_f64((1.0 - state.1) / self.rate)).await;
        }
    }
}

async fn emit(events: &mpsc::Sender<Event>, event: Event) -> io::Result<()> {
    events
        .send(event)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "event consumer closed"))
}

async fn connect(
    config: Arc<Config>,
    port: u16,
    pacer: Arc<Pacer>,
) -> (PortResult, Option<TcpStream>, bool) {
    let started = Instant::now();
    let mut result = PortResult {
        address: config.target,
        port,
        transport: "tcp".into(),
        state: PortState::Error,
        connect_ms: 0.0,
        attempts: 0,
        error: None,
        identification: None,
    };
    for attempt in 0..=config.retries {
        pacer.acquire().await;
        result.attempts += 1;
        let dial_started = Instant::now();
        let connected = timeout(
            config.connect_timeout,
            TcpStream::connect((config.target, port)),
        )
        .await;
        result.connect_ms = dial_started.elapsed().as_secs_f64() * 1000.0;
        match connected {
            Ok(Ok(socket)) => {
                result.state = PortState::Open;
                return (result, Some(socket), false);
            }
            Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                result.state = PortState::Closed;
                return (result, None, false);
            }
            Err(_) => {
                result.state = PortState::NoResponse;
            }
            Ok(Err(error)) if error.kind() == io::ErrorKind::TimedOut => {
                result.state = PortState::NoResponse;
            }
            Ok(Err(error)) => {
                let resource_exhausted = matches!(error.raw_os_error(), Some(23 | 24))
                    || matches!(
                        error.kind(),
                        io::ErrorKind::AddrNotAvailable | io::ErrorKind::OutOfMemory
                    );
                result.error = Some(error.to_string());
                return (result, None, resource_exhausted);
            }
        }
        if attempt < config.retries {
            sleep(Duration::from_millis(20 << attempt)).await;
        }
    }
    result.error = Some(format!(
        "No TCP response after {} attempt(s), {:.0} ms including pacing",
        result.attempts,
        started.elapsed().as_secs_f64() * 1000.0
    ));
    (result, None, false)
}

/// One numeric target, bounded futures and queues; dropping the consumer stops the scan.
/// The caller confirms authorization before invoking this library.
pub async fn scan(
    config: Config,
    events: mpsc::Sender<Event>,
    cancel: CancellationToken,
) -> io::Result<Summary> {
    config
        .validate()
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    let started = Instant::now();
    let mut summary = Summary {
        ports_total: config.ports.len(),
        ..Summary::default()
    };
    emit(
        &events,
        Event::Started {
            schema_version: SCHEMA_VERSION,
            scanner_version: env!("CARGO_PKG_VERSION").into(),
            address: config.target,
            ports: config.ports.clone(),
            services: config.services,
        },
    )
    .await?;
    let pacer = Arc::new(Pacer::new(config.rate));
    let config = Arc::new(config);
    let tls = service::tls_connector();
    let mut discoveries = stream::iter(config.ports.iter().copied())
        .map(|port| connect(config.clone(), port, pacer.clone()))
        .buffer_unordered(config.concurrency);
    let mut pending = VecDeque::new();
    let mut identifications = FuturesUnordered::new();
    let mut discovery_done = false;
    let mut refresh = interval(Duration::from_millis(100));
    refresh.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut resource_failure = false;
    loop {
        while identifications.len() < config.service_concurrency {
            let Some((port, socket)) = pending.pop_front() else {
                break;
            };
            identifications.push(service::identify(config.clone(), tls.clone(), port, socket));
        }
        if discovery_done && pending.is_empty() && identifications.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = events.closed() => return Err(io::Error::new(io::ErrorKind::BrokenPipe, "event consumer closed")),
            result = identifications.next(), if !identifications.is_empty() => {
                if let Some((port, identification)) = result {
                    summary.services_finished += 1;
                    summary.service_errors += usize::from(identification.error.is_some());
                    emit(&events, Event::Service { address: config.target, port, identification }).await?;
                }
            }
            result = discoveries.next(), if !discovery_done && pending.len() < config.service_concurrency * 2 => {
                if let Some((result, socket, exhausted)) = result {
                    summary.checked += 1;
                    match result.state {
                        PortState::Open => summary.open += 1,
                        PortState::Closed => summary.closed += 1,
                        PortState::NoResponse => summary.no_response += 1,
                        PortState::Error => summary.errors += 1,
                    }
                    let port = result.port;
                    emit(&events, Event::Port { result }).await?;
                    if let Some(socket) = socket
                        && config.services
                    {
                        pending.push_back((port, socket));
                    }
                    if exhausted {
                        resource_failure = true;
                        break;
                    }
                } else {
                    discovery_done = true;
                }
            }
            _ = refresh.tick() => {
                summary.elapsed_ms = started.elapsed().as_millis() as u64;
                emit(&events, Event::Progress { summary: summary.clone() }).await?;
            }
        }
    }
    drop(discoveries);
    drop(identifications);
    drop(pending);
    summary.elapsed_ms = started.elapsed().as_millis() as u64;
    summary.status = if resource_failure {
        Status::Failed
    } else if cancel.is_cancelled() {
        Status::Interrupted
    } else {
        Status::Completed
    };
    emit(
        &events,
        Event::Finished {
            summary: summary.clone(),
        },
    )
    .await?;
    Ok(summary)
}
