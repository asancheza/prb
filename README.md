# prb

A standalone Rust TCP scanner with a keyboard-driven TUI and clean JSON/JSONL
output. One numeric IPv4/IPv6 target, explicit ports, bounded resources, and
service identification based on response evidence, not port-number guesses.

[Website](https://alejandrosanchezacosta.com/prb/) /
[Field guide](https://alejandrosanchezacosta.com/prb/guide.html) /
[Source](https://github.com/asancheza/prb)

The static website and field guide live in [`docs/`](docs/index.html).
They use synthetic examples and do not scan anything.

## Build

Requires a Rust toolchain supporting edition 2024, a C compiler and CMake for
the AWS-LC TLS provider.

```sh
git clone https://github.com/asancheza/prb.git
cd prb
cargo build --release --locked
./target/release/prb --help
# Optional: install from this checkout.
cargo install --path . --locked
```

Only scan machines you own or have permission to assess. The authorization flag
is an operator confirmation, not proof of ownership.

```sh
# Replace the documentation address with an authorized machine.
prb scan 192.0.2.10 --authorized --ports 22,80,443,8000-8100 --services --tui
prb scan 192.0.2.10 --authorized --ports 1-65535 --format json > scan.json
prb scan 192.0.2.10 --authorized --ports 22,80,443 --services --format jsonl
prb scan 2001:db8::10 --authorized --ports 443 --services --server-name app.example
```

The TUI draws on stderr, leaving stdout available for `--format json` or
`--format jsonl`. It requires interactive stdin/stderr. Arrow keys or `j`/`k`
scroll; `q`, Escape or Ctrl-C cancel and preserve partial results. A normal
completion closes the TUI and exports the selected format.

## Performance model

- Tokio futures are bounded by `--concurrency` (default **128**), not spawned
  for all 65,535 ports at once.
- TCP discovery and service identification run as separate bounded pipelines.
  An open connection is **reused** for the service probe: no second TCP connect.
- `--service-concurrency` defaults to **16**, with a waiting queue of at most
  twice that value. Backpressure prevents unbounded sockets or queued banners.
- `--rate` defaults to **5,000 connection starts/second**, including retries.
  A token bucket permits microbursts of at most `ceil(rate / 1000)` starts
  (five by default). This is a ceiling plus burst allowance, not a throughput
  guarantee: RTT, descriptor limits, output consumers and service timeouts matter.
- TCP connect timeout: **750 ms**. There are **zero retries** by default;
  `--retries 1` can improve coverage on unreliable links. Only unanswered
  connections are retried; refusals and local errors are not.
- Each service has a **2-second total deadline**, a **100 ms greeting wait**
  and at most **4 KiB** of response evidence. One slow service cannot hold a
  discovery slot indefinitely.
- JSONL headless mode does not retain per-port results. A bounded event channel
  and buffered stdout limit memory; the producer slows down for slow consumers.
  JSON retains all results; text and TUI retain open endpoints only.

At most `concurrency + 3 * service_concurrency` TCP sockets are owned by the
pipeline, plus runtime/output descriptors. The kernel may retain TIME_WAIT
entries after sockets close. Descriptor or ephemeral-address exhaustion stops
the scan with `status: "failed"`, not a misleading completed inventory.
Reduce concurrency/rate or increase your own process limits if necessary.

To compare serial and parallel identification **only against locally created
fixtures**, run:

```sh
python3 scripts/bench_local.py
```

This is not a comparison with Nmap or a guarantee about real networks.

## Service evidence

`--services` enables active application probing. Without it, prb only connects
and closes TCP sockets. With it:

- SSH, SMTP, FTP, POP3 and IMAP can be identified from recognizable greetings.
  An ambiguous `220` greeting is kept as evidence without inventing a service.
- Silent endpoints receive one `HEAD / HTTP/1.0` request. HTTP/HTTPS identification
  requires a valid response status; `Server` is preserved as an unverified
  product/version claim. Redirects are never followed.
- TLS starts only on `--tls-ports` hints (443, 465, 636, 853, 993, 995 and 8443
  by default). These hints do not add scan ports or assert a detected service.
  Use `--tls-ports 9443` for a custom TLS listener.
- TLS uses the bundled public WebPKI trust roots, validates trust and hostname/IP,
  and records negotiated protocol, cipher, ALPN and the leaf certificate as
  base64 DER. Self-signed/untrusted certificates produce explicit errors;
  there is no verification bypass or custom-root option in this version.
- `--server-name` supplies SNI, certificate validation name and HTTP Host while
  connections stay pinned to the original IP. It does not resolve or expand scope.
- Application probing is excluded on TCP 9100-9107 to avoid printing probe text.
  These ports still receive TCP discovery and an explicit exclusion diagnostic.

No UDP, raw SYN scans, OS fingerprinting, CVE matching, authentication attempts,
NSE scripts, automatic subnet expansion or comprehensive Nmap signature database.
HTTP probes can still have effects on unusual or fragile services; review the
scope before enabling them. Unknown services remain `null`. A timeout means
`no_response`, never `closed` or proof of filtering.

## Output contract

All JSON uses schema version **1**. stdout contains only the requested format;
process/usage errors go to stderr. Remote claims are unverified. Response evidence
and certificates may be sensitive: store output with appropriate permissions.

`--format json` emits one report with `schema_version`, `scanner_version`,
`address`, `results` and `summary`. Results are sorted by port and include every
completed TCP check, including closed/unanswered/error states. A service failure
does not erase the observed open TCP state. The summary distinguishes TCP
completion from `services_finished` and `service_errors`.

`--format jsonl` emits events in completion order:

1. `started`: schema/scanner versions, address, explicit ports and service mode.
2. `port`: one initial `result` per completed TCP check.
3. `service`: an identification update keyed by `address` and `port`.
4. `progress`: counters during work.
5. `finished`: final summary, including `completed`, `interrupted` or `failed`.

Unknown `service`, `product`, `version`, `method`, `evidence` and `tls` fields
are explicitly `null`. Consumers merge service updates into the corresponding
port result. An open result with `identification: null` can mean services were
disabled or identification was interrupted; check `started.services` and the
final counters/status. Missing `finished` means truncated/failed transport, not
success. Buffered events flush at progress/lifecycle boundaries; the 100 ms
progress interval is best-effort, not a delivery deadline for blocked stdout.
Broken pipes and process failures return a nonzero exit code.

For a Python application such as a surface-inventory tool:

```python
import json
import subprocess

process = subprocess.Popen(
    ["prb", "scan", authorized_ip, "--authorized", "--ports", "22,80,443",
     "--services", "--format", "jsonl"],
    stdout=subprocess.PIPE,
    text=True,
)
finished = None
for line in process.stdout:
    event = json.loads(line)
    if event["type"] == "finished":
        finished = event["summary"]
    # Consume port/service events here; stderr remains visible.
code = process.wait()
if finished is None or code != 0:
    raise RuntimeError(f"Incomplete scan: exit={code}, summary={finished}")
```

This project remains independent; it does not modify or install into `srfc`.
The library API also exposes `scan(Config, Sender<Event>, CancellationToken)`.
Library callers validate authorization themselves and must drain/drop the event
receiver: intentional backpressure can otherwise stall progress and cancellation
delivery. Closing/dropping the consumer stops the producer.

Exit codes: **0** complete without TCP/service errors (unanswered ports are
valid observations); **2** invalid arguments, incomplete/resource-failed scans
or service/TCP errors; **1** runtime/output failures; **130** operator cancellation.

## Development

Tests create ephemeral loopback listeners only; no external hosts are scanned.

```sh
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo fmt --check
python3 -m unittest discover -s tests -p 'test_*.py'
```

Open `docs/index.html` directly or serve `docs/` with any static server.
The website requires no build, analytics, external assets or network APIs.
