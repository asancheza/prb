"""Compare service pipeline widths against disposable loopback HTTP fixtures."""

import asyncio
import json
import statistics
from pathlib import Path


async def main():
    binary = Path(__file__).resolve().parents[1] / "target/release/prb"
    if not binary.is_file():
        raise SystemExit("Build first: cargo build --release --locked")
    connections = 0
    requests = 0

    async def handle(reader, writer):
        nonlocal connections, requests
        connections += 1
        try:
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
            requests += 1
            await asyncio.sleep(0.02)
            writer.write(b"HTTP/1.1 200 OK\r\nServer: bench-fixture/1.0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    servers = []
    try:
        for _ in range(32):
            servers.append(await asyncio.start_server(handle, "127.0.0.1", 0))
        ports = ",".join(str(server.sockets[0].getsockname()[1]) for server in servers)
        measurements = []
        for width in [1, 16]:
            runs = []
            for _ in range(3):
                before = connections
                before_requests = requests
                process = await asyncio.create_subprocess_exec(
                    str(binary), "scan", "127.0.0.1", "--authorized",
                    "--ports", ports, "--services", "--service-concurrency", str(width),
                    "--banner-wait-ms", "5", "--rate", "10000", "--format", "json",
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                output, error = await asyncio.wait_for(process.communicate(), timeout=30)
                if process.returncode:
                    raise RuntimeError(error.decode() or f"Scanner exited {process.returncode}")
                report = json.loads(output)
                summary = report["summary"]
                if (summary["open"], summary["services_finished"], summary["service_errors"]) != (32, 32, 0):
                    raise RuntimeError(f"Unexpected scan result: {summary}")
                if connections - before != 32 or requests - before_requests != 32:
                    raise RuntimeError("Discovery must reuse exactly one connection per service")
                runs.append(summary["elapsed_ms"])
            measurements.append({
                "service_concurrency": width, "runs_ms": runs,
                "median_ms": statistics.median(runs), "connections_per_run": 32,
            })
        print(json.dumps({
            "fixture": "32 loopback HTTP listeners; 20 ms response delay; 5 ms greeting wait",
            "measurements": measurements,
            "median_speedup": round(measurements[0]["median_ms"] / measurements[1]["median_ms"], 2),
            "scope": "Local synthetic pipeline comparison, not a network or Nmap benchmark",
        }, indent=2))
    finally:
        for server in servers:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in servers))


if __name__ == "__main__":
    asyncio.run(main())
