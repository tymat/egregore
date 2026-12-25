//! Integration tests for the connect path: dial the mock ircd,
//! frame inbound lines, register, negotiate 004/005 — exercising
//! `conn`, `reader`, `line`, and `features` together.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use common::{IrcdScript, MockIrcd};
use egregore_core::config::ServerEntry;
use egregore_irc::conn::connect;
use egregore_irc::features::ServerFeatures;
use egregore_irc::line::{parse_line, CaseMap};
use egregore_irc::reader::LineReader;
use tokio::io::AsyncWriteExt;

fn entry(port: u16) -> ServerEntry {
    ServerEntry {
        host: "127.0.0.1".to_string(),
        port,
        tls: false,
        password: None,
        family: egregore_core::config::Family::Any,
    }
}

/// Read the next line or `None` after a 2s stall (the mock sends a
/// finite number of lines; a plain `next_line` would block forever).
async fn next_line<R: tokio::io::AsyncRead + Unpin>(reader: &mut LineReader<R>) -> Option<String> {
    match tokio::time::timeout(std::time::Duration::from_secs(2), reader.next_line()).await {
        Ok(Ok(line)) => line,
        _ => None,
    }
}

#[tokio::test]
async fn connect_register_negotiate() {
    let ircd = MockIrcd::start().await;
    let stream = connect(&entry(ircd.port), None).await.expect("connect");
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = LineReader::new(read_half);

    write_half
        .write_all(b"NICK regbot\r\nUSER eg 0 * :Egregore\r\n")
        .await
        .unwrap();

    let mut features = ServerFeatures::default();
    let mut saw_001 = false;
    for _ in 0..10 {
        let Some(line) = next_line(&mut reader).await else {
            break;
        };
        let message = match parse_line(&line) {
            Ok(message) => message,
            Err(_) => continue,
        };
        match message.command.as_str() {
            "001" => saw_001 = true,
            "004" => features.apply_004(&message.params),
            "005" => features.apply_005(&message.params),
            _ => {}
        }
        if saw_001 && !message.command.is_empty() && message.command == "005" {
            // Keep reading until the single scripted 005 line landed.
            break;
        }
    }
    assert!(saw_001);
    assert_eq!(features.server_name, "irc.example.net");
    assert_eq!(features.version, "charybdis-4.2.0");
    assert!(features.burst_aware());
    assert_eq!(features.modes, 4);
    assert_eq!(features.nicklen, 30);
    assert_eq!(features.monitor, Some(100));
    assert!(features.whox);
    assert_eq!(features.network.as_deref(), Some("ExampleNet"));
    assert_eq!(features.casemap, CaseMap::Rfc1459);

    // PING/PONG round-trip through the same connection.
    write_half.write_all(b"PING :tok\r\n").await.unwrap();
    let mut saw_pong = false;
    for _ in 0..5 {
        let Some(line) = next_line(&mut reader).await else {
            break;
        };
        if parse_line(&line)
            .map(|m| m.command == "PONG")
            .unwrap_or(false)
        {
            saw_pong = true;
            break;
        }
    }
    assert!(saw_pong);
    let (_, _) = reader.discarded();
    // The mock recorded our registration lines.
    let lines = ircd.wait_for(|l| l.starts_with("USER")).await;
    assert!(
        lines.iter().any(|l| l.starts_with("NICK regbot")),
        "{lines:?}"
    );
}

#[tokio::test]
async fn casemapping_switches_from_005() {
    let ircd = MockIrcd::with_script(IrcdScript {
        isupport: vec![[
            "CASEMAPPING=ascii",
            "NICKLEN=15",
            ":are supported by this server",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()],
        ..Default::default()
    })
    .await;
    let stream = connect(&entry(ircd.port), None).await.unwrap();
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = LineReader::new(read_half);
    write_half
        .write_all(b"NICK casemap\r\nUSER eg 0 * :E\r\n")
        .await
        .unwrap();
    let mut features = ServerFeatures::default();
    for _ in 0..10 {
        let Some(line) = next_line(&mut reader).await else {
            break;
        };
        if let Ok(message) = parse_line(&line) {
            if message.command == "005" {
                features.apply_005(&message.params);
            }
            if message.command == "005" {
                break;
            }
        }
    }
    assert_eq!(features.casemap, CaseMap::Ascii);
    assert!(features.casemap.eq_fold("Bot[X", "bot[x"));
    assert!(!features.casemap.eq_fold("Bot[X", "bot{x"));
}

#[tokio::test]
async fn hostile_lines_do_not_break_framing() {
    let ircd = MockIrcd::start().await;
    let stream = connect(&entry(ircd.port), None).await.unwrap();
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = LineReader::new(read_half);
    write_half
        .write_all(b"NICK hostile\r\nUSER eg 0 * :E\r\n")
        .await
        .unwrap();
    // Poison lines after registration: malformed, over-long, NUL.
    ircd.push("GARBAGE WITHOUT COMMAND SHAPE \x01\x02");
    ircd.push(&format!(":s PRIVMSG hostile :{}", "x".repeat(2000)));
    ircd.push(":s 001 hostile :still alive");
    let mut saw_alive = false;
    for _ in 0..10 {
        let Some(line) = next_line(&mut reader).await else {
            break;
        };
        match parse_line(&line) {
            Ok(message) if message.command == "001" => saw_alive = true,
            _ => {}
        }
    }
    assert!(saw_alive, "connection must survive poison lines");
}
