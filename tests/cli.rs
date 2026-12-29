use prb::{Event, Report, Status};
use std::{
    io::{Read, Write},
    net::TcpListener,
    process::Command,
    thread,
};

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_prb"))
}

#[test]
fn json_contract_identifies_a_local_service_and_keeps_stdout_machine_readable() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = [0; 1024];
        assert!(socket.read(&mut request).unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nServer: contract-fixture/3.2\r\n\r\n")
            .unwrap();
    });
    let output = binary()
        .args([
            "scan",
            "127.0.0.1",
            "--authorized",
            "--ports",
            &port.to_string(),
            "--services",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let report: Report = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.summary.status, Status::Completed);
    assert_eq!(report.results.len(), 1);
    let service = report.results[0].identification.as_ref().unwrap();
    assert_eq!(service.product.as_deref(), Some("contract-fixture"));
    assert_eq!(service.version.as_deref(), Some("3.2"));
}

#[test]
fn jsonl_has_ordered_lifecycle_events_and_refusals_are_not_retried() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let output = binary()
        .args([
            "scan",
            "127.0.0.1",
            "--authorized",
            "--ports",
            &port.to_string(),
            "--retries",
            "3",
            "--format",
            "jsonl",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let events: Vec<Event> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(matches!(
        events.first(),
        Some(Event::Started {
            schema_version: 1,
            ..
        })
    ));
    assert!(
        matches!(events.last(), Some(Event::Finished { summary }) if summary.checked == 1 && summary.closed == 1)
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::Port { result } if result.attempts == 1))
    );
}

#[test]
fn authorization_invalid_scope_and_noninteractive_tui_fail_before_connecting() {
    for args in [
        vec!["scan", "127.0.0.1"],
        vec!["scan", "127.0.0.1", "--authorized", "--ports", "0"],
        vec!["scan", "127.0.0.1", "--authorized", "--tui"],
        vec!["scan", "0.0.0.0", "--authorized"],
        vec![
            "scan",
            "127.0.0.1",
            "--authorized",
            "--server-name",
            "example.test\r\nX: injected",
        ],
    ] {
        let output = binary().args(args).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}
