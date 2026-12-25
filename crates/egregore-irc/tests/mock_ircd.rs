//! Mock-ircd smoke tests: the harness itself behaves (registration
//! burst, scripted 433, PONG, post-registration push).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use common::{IrcdScript, MockIrcd};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[tokio::test]
async fn registers_and_bursts_isupport() {
    let ircd = MockIrcd::start().await;
    let socket = TcpStream::connect(("127.0.0.1", ircd.port)).await.unwrap();
    let (read_half, mut write_half) = socket.into_split();
    let mut reader = BufReader::new(read_half);
    write_all(&mut write_half, "NICK testbot").await;
    write_all(&mut write_half, "USER eg 0 * :Egregore").await;
    let mut lines = Vec::new();
    let mut raw = String::new();
    while lines.len() < 3 {
        raw.clear();
        let n = reader.read_line(&mut raw).await.unwrap();
        assert!(n > 0, "server closed early");
        lines.push(raw.trim_end().to_string());
    }
    assert!(lines[0].contains("001 testbot"), "{lines:?}");
    assert!(
        lines[1].contains("004 testbot irc.example.net charybdis-4.2.0"),
        "{lines:?}"
    );
    assert!(lines[2].contains("005 testbot MODES=4"), "{lines:?}");
    // Line 3 is the MOTD end (burst completion).
    let mut motd_end = String::new();
    reader.read_line(&mut motd_end).await.unwrap();
    assert!(motd_end.contains("376 testbot"), "{motd_end:?}");
    // PING/PONG round-trip.
    write_all(&mut write_half, "PING :tok").await;
    let mut pong = String::new();
    reader.read_line(&mut pong).await.unwrap();
    assert!(pong.contains("PONG irc.example.net"), "{pong:?}");
    assert!(
        pong.ends_with("tok\r\n") || pong.ends_with(":tok\r\n"),
        "{pong:?}"
    );
    // Client-sent lines are captured.
    write_all(&mut write_half, "PRIVMSG #a :hi").await;
    let got = ircd.wait_for(|l| l.contains("PRIVMSG #a")).await;
    assert!(got.iter().any(|l| l == "PRIVMSG #a :hi"), "{got:?}");
}

#[tokio::test]
async fn scripted_433_and_push() {
    let ircd = MockIrcd::with_script(IrcdScript {
        collide_nicks: vec!["testbot".to_string()],
        on_registration: ["{nick} pushed-after-001"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        ..Default::default()
    })
    .await;
    let socket = TcpStream::connect(("127.0.0.1", ircd.port)).await.unwrap();
    let (read_half, mut write_half) = socket.into_split();
    let mut reader = BufReader::new(read_half);
    write_all(&mut write_half, "NICK testbot").await;
    let mut err = String::new();
    reader.read_line(&mut err).await.unwrap();
    assert!(err.contains("433"), "{err:?}");
    write_all(&mut write_half, "NICK testbot_").await;
    write_all(&mut write_half, "USER eg 0 * :E").await;
    let mut welcome = String::new();
    reader.read_line(&mut welcome).await.unwrap();
    assert!(welcome.contains("001 testbot_"), "{welcome:?}");
    // MOTD end, then the scripted push.
    let mut motd_end = String::new();
    reader.read_line(&mut motd_end).await.unwrap();
    assert!(motd_end.contains("376 testbot_"), "{motd_end:?}");
    let mut pushed = String::new();
    reader.read_line(&mut pushed).await.unwrap();
    assert!(pushed.contains("testbot_ pushed-after-001"), "{pushed:?}");
    // Post-registration push reaches the client.
    ircd.push(":someone!u@h PRIVMSG testbot_ :live");
    let mut msg = String::new();
    reader.read_line(&mut msg).await.unwrap();
    assert!(msg.contains("PRIVMSG testbot_ :live"), "{msg:?}");
}

async fn write_half_write(w: &mut tokio::net::tcp::OwnedWriteHalf, line: &str) {
    let mut out = line.to_string();
    out.push_str("\r\n");
    w.write_all(out.as_bytes()).await.unwrap();
}

// Small helper alias to keep call sites tidy above.
async fn write_all(w: &mut tokio::net::tcp::OwnedWriteHalf, line: &str) {
    write_half_write(w, line).await
}
