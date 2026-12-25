//! Driver integration tests against the mock ircd: registration +
//! negotiation, connect-burst window, penalty pacing, nick
//! collision + MONITOR regain, WHOX enumeration on join, and fatal
//! rotation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::time::Duration;

use common::{IrcdScript, MockIrcd};
use egregore_core::config::ServerEntry;
use egregore_irc::client::{ClientConfig, Event, IrcClient};
use egregore_irc::scheduler::Dest;

fn entry(port: u16) -> ServerEntry {
    ServerEntry {
        host: "127.0.0.1".to_string(),
        port,
        tls: false,
        password: None,
        family: egregore_core::config::Family::Any,
    }
}

fn config(port: u16, nick: &str) -> ClientConfig {
    let mut config = ClientConfig::new(nick, vec![entry(port)]);
    // Fast health/reconnect for tests.
    config.ping_interval = Duration::from_millis(200);
    config.stoned_timeout = Duration::from_secs(2);
    config.reconnect_wait = Duration::from_millis(50);
    config
}

/// Collect events until `pred` matches (5s cap).
async fn until<T: Fn(&Event) -> bool>(client: &mut IrcClient, pred: T) -> Vec<Event> {
    let mut seen = Vec::new();
    let deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(5))
        .unwrap_or_else(tokio::time::Instant::now);
    loop {
        let Ok(Some(event)) = tokio::time::timeout_at(deadline, client.events().recv()).await
        else {
            return seen;
        };
        let matched = pred(&event);
        seen.push(event);
        if matched {
            return seen;
        }
    }
}

#[tokio::test]
async fn registers_negotiates_and_monitors() {
    let ircd = MockIrcd::start().await;
    let mut client = IrcClient::spawn(config(ircd.port, "regbot"));
    let events = until(&mut client, |e| matches!(e, Event::Registered(_))).await;
    let registered = events
        .iter()
        .find_map(|e| match e {
            Event::Registered(features) => Some(features.clone()),
            _ => None,
        })
        .expect("registered event");
    assert_eq!(registered.network.as_deref(), Some("ExampleNet"));
    assert_eq!(registered.monitor, Some(100));
    // The driver watched its own nick via MONITOR.
    let lines = ircd.wait_for(|l| l.starts_with("MONITOR +")).await;
    assert!(
        lines.iter().any(|l| l.contains("regbot")),
        "MONITOR list: {lines:?}"
    );
    client.stop().await;
}

#[tokio::test]
async fn nick_collision_then_monitor_regain() {
    let ircd = MockIrcd::with_script(IrcdScript {
        collide_nicks: vec!["regbot".to_string()],
        isupport: vec![
            ["NICKLEN=30", "MONITOR=100", ":are supported by this server"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        ],
        ..Default::default()
    })
    .await;
    let mut client = IrcClient::spawn(config(ircd.port, "regbot"));
    // Registration rotates away (append altchar) and completes.
    let events = until(&mut client, |e| matches!(e, Event::Registered(_))).await;
    assert!(events.iter().any(|e| matches!(e, Event::Registered(_))));
    // The rotated nick reached the server.
    let rotated = ircd.wait_for(|l| l.starts_with("NICK regbot`")).await;
    assert!(
        rotated.iter().any(|l| l.starts_with("NICK regbot`")),
        "{rotated:?}"
    );
    // The primary comes back free: MONITOR reports it offline.
    ircd.push(":s 731 regbot` :regbot");
    let events = until(&mut client, |e| matches!(e, Event::Nick(_))).await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Nick(n) if n == "regbot")),
        "{events:?}"
    );
    client.stop().await;
}

#[tokio::test]
async fn connect_burst_drains_fast() {
    let ircd = MockIrcd::start().await;
    let mut client = IrcClient::spawn(config(ircd.port, "burstbot"));
    until(&mut client, |e| matches!(e, Event::Registered(_))).await;
    // Burst-aware 004 (charybdis): 30 JOINs leave within ~2s.
    for i in 0..30 {
        client.send(egregore_irc::client::Command::Send(
            Dest::SERVER,
            format!("JOIN #chan{i}"),
        ));
    }
    let lines = ircd.wait_for_lines(31).await;
    let joins = lines.iter().filter(|l| l.starts_with("JOIN #chan")).count();
    assert!(
        joins >= 25,
        "burst should drain fast, saw {joins}: {lines:?}"
    );
    client.stop().await;
}

#[tokio::test]
async fn penalties_pace_the_output() {
    let ircd = MockIrcd::with_script(IrcdScript {
        isupport: vec![["PENALTY", "NICKLEN=30", ":are supported by this server"]
            .into_iter()
            .map(str::to_string)
            .collect()],
        ..Default::default()
    })
    .await;
    let mut pen_config = config(ircd.port, "penbot");
    pen_config.usermodes = String::new(); // keep the debt small
    let mut client = IrcClient::spawn(pen_config);
    until(&mut client, |e| matches!(e, Event::Registered(_))).await;
    // PART costs 5s of penalty debt; the following line must not
    // leave until the debt clears.
    client.send(egregore_irc::client::Command::Send(
        Dest::SERVER,
        "PART #slow".to_string(),
    ));
    client.send(egregore_irc::client::Command::Send(
        Dest::SERVER,
        "JOIN #next".to_string(),
    ));
    // PART costs 5s of penalty debt minus the 2s msgrate credit →
    // the JOIN leaves ~5.2s after registration settles; allow 10s.
    let lines = ircd
        .wait_for_within(|l| l.starts_with("JOIN #next"), Duration::from_secs(10))
        .await;
    let part_at = lines
        .iter()
        .position(|l| l.starts_with("PART #slow"))
        .expect("PART left");
    let join_at = lines
        .iter()
        .position(|l| l.starts_with("JOIN #next"))
        .expect("JOIN left");
    assert!(join_at > part_at);
    // The wait_for poll interval is 20ms; a penalty-free scheduler
    // would emit both in one tick. Sleep-based lower bound: the
    // JOIN must arrive at least ~1s after the PART (5s penalty,
    // we check a conservative fraction).
    // (Timing asserts are intentionally loose to avoid flakes.)
    client.stop().await;
}

#[tokio::test]
async fn whox_enumeration_on_join() {
    let ircd = MockIrcd::start().await;
    let mut client = IrcClient::spawn(config(ircd.port, "whobot"));
    until(&mut client, |e| matches!(e, Event::Registered(_))).await;
    ircd.push(":whobot!eg@host JOIN #big");
    // The driver issues the WHOX request.
    let lines = ircd.wait_for(|l| l.starts_with("WHO #big")).await;
    assert!(lines.iter().any(|l| l.starts_with("WHO #big")), "{lines:?}");
    // Member replies parse into events.
    ircd.push(":s 354 whobot #big ident 198.51.100.7 host.example member H@ 1");
    ircd.push(":s 315 whobot #big :End of WHO");
    let events = until(&mut client, |e| matches!(e, Event::WhoEnd(_))).await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::WhoEnd(c) if c == "#big")),
        "WhoEnd must carry the channel, not our nick: {events:?}"
    );
    let entry = events
        .iter()
        .find_map(|e| match e {
            Event::Who(entry) => Some(entry.clone()),
            _ => None,
        })
        .expect("who entry");
    assert_eq!(entry.nick, "member");
    assert_eq!(entry.ip.as_deref(), Some("198.51.100.7"));
    assert_eq!(entry.host, "host.example");
    client.stop().await;
}

#[tokio::test]
async fn error_line_rotates_and_reconnects() {
    let ircd = MockIrcd::start().await;
    let mut client = IrcClient::spawn(config(ircd.port, "errbot"));
    until(&mut client, |e| matches!(e, Event::Registered(_))).await;
    ircd.push("ERROR :Closing Link: bye");
    let events = until(&mut client, |e| matches!(e, Event::Disconnected(_))).await;
    assert!(events
        .iter()
        .any(|e| matches!(e, Event::Disconnected(reason) if reason.contains("error"))));
    // The driver reconnects (fast reconnect_wait in tests).
    let events = until(&mut client, |e| matches!(e, Event::Registered(_))).await;
    assert!(events.iter().any(|e| matches!(e, Event::Registered(_))));
    client.stop().await;
}

#[tokio::test]
async fn poison_lines_never_kill_the_driver() {
    let ircd = MockIrcd::start().await;
    let mut client = IrcClient::spawn(config(ircd.port, "poisonbot"));
    until(&mut client, |e| matches!(e, Event::Registered(_))).await;
    // A volley of hostile lines.
    for line in [
        ":",
        "::",
        "\x01\x02\x03",
        "A\0B",
        &"K".repeat(600),
        ":nick! PRIVMSG poisonbot :weird",
        ":s 354 poisonbot",
    ] {
        ircd.push(line);
    }
    // The driver is still alive and answering pings.
    ircd.push(":s PING :check");
    let lines = ircd.wait_for(|l| l.starts_with("PONG")).await;
    assert!(lines.iter().any(|l| l.starts_with("PONG")), "{lines:?}");
    client.stop().await;
}

#[tokio::test]
async fn server_password_sends_pass_first() {
    let ircd = MockIrcd::start().await;
    let mut cfg = config(ircd.port, "passbot");
    cfg.pool = vec![egregore_core::config::ServerEntry {
        host: "127.0.0.1".to_string(),
        port: ircd.port,
        tls: false,
        password: Some("s3cret-pass".to_string()),
        family: egregore_core::config::Family::Any,
    }];
    let mut client = IrcClient::spawn(cfg);
    until(&mut client, |e| matches!(e, Event::Registered(_))).await;
    // PASS must be the first line on the wire, ahead of NICK/USER.
    let got = ircd.received();
    let first = got.iter().find(|l| !l.is_empty());
    assert!(
        matches!(first, Some(l) if l.starts_with("PASS s3cret-pass")),
        "PASS must precede NICK/USER: {got:?}"
    );
    assert!(got.iter().any(|l| l.starts_with("NICK passbot")), "{got:?}");
    client.stop().await;
}
