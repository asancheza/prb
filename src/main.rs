mod tui;

use clap::{Args, Parser, Subcommand, ValueEnum};
use futures::StreamExt;
use prb::{
    CancellationToken, Config, Event, PortResult, PortState, Report, SCHEMA_VERSION, Status,
    Summary,
};
use std::{
    collections::BTreeMap,
    io::{self, BufWriter, IsTerminal, Write},
    net::IpAddr,
    process::ExitCode,
    time::Duration,
};
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(
    version,
    about = "Scoped TCP discovery and service evidence. Scan only authorized machines."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Scan(ScanArgs),
}

#[derive(Args)]
struct ScanArgs {
    /// One numeric IPv4/IPv6 address. No DNS lookups, CIDRs or automatic scope expansion.
    target: IpAddr,
    /// Confirm permission to scan this target.
    #[arg(long, required = true)]
    authorized: bool,
    #[arg(
        short,
        long,
        default_value = "1-1024,3000,3306,5432,6379,8000,8080,8443,9200,27017"
    )]
    ports: String,
    /// Maximum in-flight TCP connects (not one task per port).
    #[arg(long, default_value_t = 128, value_parser = clap::value_parser!(u16).range(1..=4096))]
    concurrency: u16,
    /// Global connection-start rate, including retries; bursts bounded to ceil(rate/1000).
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u32).range(1..=100_000))]
    rate: u32,
    #[arg(long, default_value_t = 750, value_parser = clap::value_parser!(u64).range(1..=120_000))]
    connect_timeout_ms: u64,
    /// Retry unanswered connections only; refusals and local errors are not retried.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=3))]
    retries: u8,
    /// Read greetings and send a bounded HEAD request if the service stays silent.
    #[arg(long)]
    services: bool,
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..=256))]
    service_concurrency: u16,
    /// Total per-service deadline, including TLS, greeting wait and reads.
    #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u64).range(1..=120_000))]
    service_timeout_ms: u64,
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u64).range(1..=120_000))]
    banner_wait_ms: u64,
    /// TLS-first hints, not service identification. Does not add ports to --ports.
    #[arg(long, default_value = "443,465,636,853,993,995,8443")]
    tls_ports: String,
    /// SNI, certificate validation name and HTTP Host. Never resolves to another IP.
    #[arg(long)]
    server_name: Option<String>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Draw on stderr; stdout remains available for JSON/JSONL.
    #[arg(long)]
    tui: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Jsonl,
}

pub(crate) struct View {
    pub target: IpAddr,
    pub results: BTreeMap<u16, PortResult>,
    pub summary: Summary,
}

impl View {
    fn accept(&mut self, event: &Event, all: bool, retain: bool) {
        match event {
            Event::Started { ports, .. } => self.summary.ports_total = ports.len(),
            Event::Port { result } => {
                self.summary.checked += 1;
                match result.state {
                    PortState::Open => self.summary.open += 1,
                    PortState::Closed => self.summary.closed += 1,
                    PortState::NoResponse => self.summary.no_response += 1,
                    PortState::Error => self.summary.errors += 1,
                }
                if retain && (all || result.state == PortState::Open) {
                    self.results.insert(result.port, result.clone());
                }
            }
            Event::Service {
                port,
                identification,
                ..
            } => {
                if let Some(result) = self.results.get_mut(port) {
                    result.identification = Some(identification.clone());
                }
                self.summary.services_finished += 1;
                self.summary.service_errors += usize::from(identification.error.is_some());
            }
            Event::Progress { summary } | Event::Finished { summary } => {
                self.summary = summary.clone()
            }
        }
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("prb: {error}");
            ExitCode::from(if error.kind() == io::ErrorKind::InvalidInput {
                2
            } else {
                1
            })
        }
    }
}

async fn run() -> io::Result<u8> {
    let Command::Scan(args) = Cli::parse().command;
    let mut config = Config::new(args.target, prb::parse_ports(&args.ports).map_err(invalid)?);
    config.concurrency = usize::from(args.concurrency);
    config.rate = args.rate;
    config.connect_timeout = Duration::from_millis(args.connect_timeout_ms);
    config.retries = args.retries;
    config.services = args.services;
    config.service_concurrency = usize::from(args.service_concurrency);
    config.service_timeout = Duration::from_millis(args.service_timeout_ms);
    config.banner_wait = Duration::from_millis(args.banner_wait_ms);
    config.tls_ports = prb::parse_ports(&args.tls_ports).map_err(invalid)?;
    config.server_name = args.server_name;
    config.validate().map_err(invalid)?;
    if args.tui && !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
        return Err(invalid(
            "--tui requires interactive stdin and stderr; pipe stdout for structured data",
        ));
    }
    let mut terminal = if args.tui {
        Some(tui::Screen::open()?)
    } else {
        None
    };
    let mut input = terminal
        .as_ref()
        .map(|_| crossterm::event::EventStream::new());
    let cancel = CancellationToken::new();
    let (sender, mut receiver) = mpsc::channel(256);
    let task = tokio::spawn(prb::scan(config, sender, cancel.clone()));
    let mut output = BufWriter::with_capacity(64 * 1024, io::stdout());
    let mut view = View {
        target: args.target,
        results: BTreeMap::new(),
        summary: Summary::default(),
    };
    let mut refresh = tokio::time::interval(Duration::from_millis(100));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let signal = tokio::signal::ctrl_c();
    tokio::pin!(signal);
    let mut signal_received = false;
    let consumed: io::Result<()> = async {
        loop {
            tokio::select! {
                event = receiver.recv() => {
                    let Some(event) = event else { break };
                    view.accept(&event, args.format == Format::Json, args.format != Format::Jsonl || args.tui);
                    if args.format == Format::Jsonl {
                        serde_json::to_writer(&mut output, &event)?;
                        output.write_all(b"\n")?;
                        if matches!(event, Event::Progress { .. } | Event::Started { .. } | Event::Finished { .. }) {
                            output.flush()?;
                        }
                    }
                    if !args.tui && args.format == Format::Text {
                        match &event {
                            Event::Port { result } if result.state == PortState::Error => {
                                eprintln!("prb: {}:{}: {}", result.address, result.port,
                                    clean(result.error.as_deref().unwrap_or("connection error")));
                            }
                            Event::Service { port, identification, .. } if identification.error.is_some() => {
                                eprintln!("prb: {}:{port}: {}", args.target,
                                    clean(identification.error.as_deref().unwrap_or("service error")));
                            }
                            _ => {}
                        }
                    }
                }
                signal = &mut signal, if !signal_received => {
                    signal?;
                    signal_received = true;
                    cancel.cancel();
                }
                event = next_key(&mut input), if input.is_some() => {
                    match event {
                        Some(Ok(crossterm::event::Event::Key(key))) => {
                            use crossterm::event::{KeyCode, KeyEventKind, KeyModifiers};
                            if key.kind == KeyEventKind::Press {
                                match key.code {
                                    KeyCode::Char('q') | KeyCode::Esc => cancel.cancel(),
                                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => cancel.cancel(),
                                    KeyCode::Down | KeyCode::Char('j') => {
                                        if let Some(screen) = &mut terminal { screen.scroll_down(); }
                                    }
                                    KeyCode::Up | KeyCode::Char('k') => {
                                        if let Some(screen) = &mut terminal { screen.scroll_up(); }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Some(Err(error)) => return Err(error),
                        None => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "terminal input closed")),
                        _ => {}
                    }
                }
                _ = refresh.tick(), if terminal.is_some() => {
                    if let Some(screen) = &mut terminal {
                        screen.draw(&view, cancel.is_cancelled())?;
                    }
                }
            }
        }
        Ok(())
    }.await;
    if consumed.is_err() {
        cancel.cancel();
        receiver.close();
    }
    let scanned = task.await.map_err(io::Error::other)?;
    if let Some(screen) = &mut terminal {
        screen.finish()?;
    }
    consumed?;
    let summary = scanned?;
    if args.format == Format::Json {
        serde_json::to_writer(
            &mut output,
            &Report {
                schema_version: SCHEMA_VERSION,
                scanner_version: env!("CARGO_PKG_VERSION").into(),
                address: args.target,
                results: view.results.into_values().collect(),
                summary: summary.clone(),
            },
        )?;
        output.write_all(b"\n")?;
    } else if args.format == Format::Text {
        writeln!(output, "ADDRESS\tPORT\tSTATE\tSERVICE\tPRODUCT\tVERSION")?;
        for result in view
            .results
            .values()
            .filter(|result| result.state == PortState::Open)
        {
            let id = result.identification.as_ref();
            writeln!(
                output,
                "{}\t{}/tcp\topen\t{}\t{}\t{}",
                result.address,
                result.port,
                clean(id.and_then(|id| id.service.as_deref()).unwrap_or("-")),
                clean(id.and_then(|id| id.product.as_deref()).unwrap_or("-")),
                clean(id.and_then(|id| id.version.as_deref()).unwrap_or("-"))
            )?;
        }
        writeln!(
            output,
            "{:?}: {}/{} checked; {} open; {} closed; {} unanswered; {} TCP errors; {} service errors; {} ms",
            summary.status,
            summary.checked,
            summary.ports_total,
            summary.open,
            summary.closed,
            summary.no_response,
            summary.errors,
            summary.service_errors,
            summary.elapsed_ms
        )?;
    }
    output.flush()?;
    Ok(match summary.status {
        Status::Interrupted => 130,
        Status::Failed | Status::Running => 2,
        Status::Completed if summary.errors > 0 || summary.service_errors > 0 => 2,
        Status::Completed => 0,
    })
}

async fn next_key(
    input: &mut Option<crossterm::event::EventStream>,
) -> Option<io::Result<crossterm::event::Event>> {
    match input {
        Some(input) => input.next().await,
        None => std::future::pending().await,
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub(crate) fn clean(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .collect()
}
