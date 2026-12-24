//! Multi-node tandem/2 topology tests over in-memory duplex streams
//! (openspec change `add-tandem-protocol`).

// Test-only crate: the no-panic lint gates apply to production code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::panic
)]

use std::time::Duration;

use egregore_botnet::codec::Frame;
use egregore_botnet::hub::{
    HubIdentity, HubOptions, HubTandemEvent, Link, StreamWriter, TandemHub,
};
use egregore_botnet::leaf::{LeafIdentity, LeafOptions, LeafSession, LeafTandemEvent};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

const FAST: Duration = Duration::from_millis(50);

fn hub_identity() -> HubIdentity {
    HubIdentity {
        nick: "hub1".to_string(),
        buildts: 1,
        commit: "test".to_string(),
        fflags: 0,
    }
}

fn leaf_identity(nick: &str) -> LeafIdentity {
    LeafIdentity {
        nick: nick.to_string(),
        buildts: 1,
        commit: "test".to_string(),
        fflags: 0,
    }
}

fn fast_leaf_options() -> LeafOptions {
    LeafOptions {
        ping_interval: FAST,
        handshake_timeout: Duration::from_secs(5),
    }
}

fn fast_hub_options() -> HubOptions {
    HubOptions {
        ping_interval: FAST,
        handshake_timeout: Duration::from_secs(5),
    }
}

/// A leaf attached to the hub over a duplex pipe, plus its session.
struct TestLeaf {
    session: LeafSession,
}

impl TestLeaf {
    async fn attach(hub: &TandemHub, nick: &str, user: &str) -> Self {
        let (leaf_side, hub_side) = tokio::io::duplex(8192);
        Self::attach_with_raw(hub, nick, user, leaf_side, hub_side).await
    }

    async fn attach_with_raw(
        hub: &TandemHub,
        nick: &str,
        user: &str,
        leaf_side: tokio::io::DuplexStream,
        hub_side: tokio::io::DuplexStream,
    ) -> Self {
        let (hub_r, hub_w) = tokio::io::split(hub_side);
        let (bytes_tx, bytes_rx) = mpsc::channel::<Vec<u8>>(64);
        tokio::spawn(async move {
            let mut hub_r = hub_r;
            let mut chunk = [0u8; 4096];
            loop {
                match hub_r.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if bytes_tx.send(chunk[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let link = Link {
            user: user.to_string(),
            reader: bytes_rx,
            writer: std::sync::Arc::new(StreamWriter::new(hub_w)),
        };
        hub.attach
            .send(link)
            .await
            .unwrap_or_else(|_| panic!("hub gone"));
        let session =
            egregore_botnet::leaf::run_leaf(leaf_side, leaf_identity(nick), fast_leaf_options())
                .await;
        Self { session }
    }
}

async fn next_leaf_event(session: &mut LeafSession) -> LeafTandemEvent {
    tokio::time::timeout(Duration::from_secs(5), session.next_event())
        .await
        .ok()
        .and_then(|event| event)
        .unwrap_or_else(|| panic!("leaf event timeout"))
}

async fn next_hub_event(hub: &mut TandemHub) -> HubTandemEvent {
    tokio::time::timeout(Duration::from_secs(5), hub.next_event())
        .await
        .ok()
        .and_then(|event| event)
        .unwrap_or_else(|| panic!("hub event timeout"))
}

async fn wait_leaf_linked(session: &mut LeafSession) -> LeafTandemEvent {
    loop {
        match next_leaf_event(session).await {
            event @ LeafTandemEvent::Linked { .. } => return event,
            LeafTandemEvent::Unlinked { reason } => {
                panic!("leaf failed to link: {reason}")
            }
            _ => continue,
        }
    }
}

async fn wait_hub_bot_up(hub: &mut TandemHub, nick: &str) {
    loop {
        match next_hub_event(hub).await {
            HubTandemEvent::BotUp { nick: up, .. } if up == nick => return,
            HubTandemEvent::HandshakeFailed { user, reason } => {
                panic!("hub handshake failed for {user}: {reason}")
            }
            _ => continue,
        }
    }
}

#[tokio::test]
async fn two_node_handshake_and_console_delivery() {
    let mut hub = egregore_botnet::hub::run_hub(hub_identity(), fast_hub_options()).await;
    let mut leaf = TestLeaf::attach(&hub, "rewound", "shell1/rewound").await;

    let linked = wait_leaf_linked(&mut leaf.session).await;
    let LeafTandemEvent::Linked {
        hub_nick,
        hub_version,
        known_bots,
    } = linked
    else {
        unreachable!()
    };
    assert_eq!(hub_nick, "hub1");
    assert!(hub_version.is_some());
    assert!(known_bots.is_empty());
    wait_hub_bot_up(&mut hub, "rewound").await;

    // Console frame from the leaf reaches the hub runtime.
    leaf.session
        .outbound
        .send(Frame::new("c", &["owner@rewound", "0", "hello", "net"]))
        .await
        .unwrap();
    loop {
        match next_hub_event(&mut hub).await {
            HubTandemEvent::Frame { from, frame } => {
                assert_eq!(from, "rewound");
                assert_eq!(frame.code, "c");
                break;
            }
            HubTandemEvent::Rtt { .. } => continue, // fast pings interleave
            other => panic!("unexpected hub event: {other:?}"),
        }
    }
    hub.stop().await;
    leaf.session.stop().await;
}

#[tokio::test]
async fn three_node_relay_and_announcements() {
    let mut hub = egregore_botnet::hub::run_hub(hub_identity(), fast_hub_options()).await;
    let mut a = TestLeaf::attach(&hub, "rewound", "shell1/rewound").await;
    wait_leaf_linked(&mut a.session).await;
    wait_hub_bot_up(&mut hub, "rewound").await;

    // Second leaf: the burst must announce `rewound`.
    let mut b = TestLeaf::attach(&hub, "soothed", "shell2/soothed").await;
    let linked = wait_leaf_linked(&mut b.session).await;
    let LeafTandemEvent::Linked { known_bots, .. } = linked else {
        unreachable!()
    };
    assert!(
        known_bots.contains(&"rewound".to_string()),
        "got {known_bots:?}"
    );
    wait_hub_bot_up(&mut hub, "soothed").await;

    // A's console frame is relayed to B and delivered to the runtime.
    a.session
        .outbound
        .send(Frame::new(
            "c",
            &["owner@rewound", "3", "ping", "from", "A"],
        ))
        .await
        .unwrap();
    loop {
        match next_leaf_event(&mut b.session).await {
            LeafTandemEvent::Frame(frame) if frame.code == "c" => {
                assert_eq!(frame.arg(0), Some("owner@rewound"));
                break;
            }
            LeafTandemEvent::Rtt { .. } | LeafTandemEvent::Frame(_) => continue,
            other => panic!("unexpected leaf event: {other:?}"),
        }
    }
    // ...and the hub runtime saw it too.
    loop {
        match next_hub_event(&mut hub).await {
            HubTandemEvent::Frame { from, frame } => {
                assert_eq!(from, "rewound");
                assert_eq!(frame.code, "c");
                break;
            }
            HubTandemEvent::Rtt { .. } | HubTandemEvent::BotUp { .. } => continue,
            other => panic!("unexpected hub event: {other:?}"),
        }
    }
    hub.stop().await;
    a.session.stop().await;
    b.session.stop().await;
}

#[tokio::test]
async fn concurrent_handshakes_do_not_leak_announcements() {
    // Regression: both leaves handshake at the same time. The hub must
    // not send one bot's `n` announcement to the other link before
    // that link has seen its own `v` (the leaf would fail the
    // handshake with "expected `v`, got `n`" and reconnect forever).
    let mut hub = egregore_botnet::hub::run_hub(hub_identity(), fast_hub_options()).await;
    let mut a = TestLeaf::attach(&hub, "rewound", "shell1/rewound").await;
    let mut b = TestLeaf::attach(&hub, "soothed", "shell2/soothed").await;
    let mut c = TestLeaf::attach(&hub, "founded", "shell3/founded").await;

    let linked_a = wait_leaf_linked(&mut a.session).await;
    let linked_b = wait_leaf_linked(&mut b.session).await;
    let linked_c = wait_leaf_linked(&mut c.session).await;
    if let LeafTandemEvent::Linked { known_bots, .. } = linked_c {
        assert!(
            known_bots.contains(&"rewound".to_string())
                && known_bots.contains(&"soothed".to_string()),
            "late handshaker learns the full net: {known_bots:?}"
        );
    }
    let _ = (linked_a, linked_b);
    wait_hub_bot_up(&mut hub, "rewound").await;
    wait_hub_bot_up(&mut hub, "soothed").await;
    wait_hub_bot_up(&mut hub, "founded").await;

    hub.stop().await;
    a.session.stop().await;
    b.session.stop().await;
    c.session.stop().await;
}

#[tokio::test]
async fn un_broadcast_on_disconnect() {
    let mut hub = egregore_botnet::hub::run_hub(hub_identity(), fast_hub_options()).await;
    let mut a = TestLeaf::attach(&hub, "rewound", "shell1/rewound").await;
    wait_leaf_linked(&mut a.session).await;
    wait_hub_bot_up(&mut hub, "rewound").await;
    let mut b = TestLeaf::attach(&hub, "soothed", "shell2/soothed").await;
    wait_leaf_linked(&mut b.session).await;
    wait_hub_bot_up(&mut hub, "soothed").await;

    // A disconnects (drop its session) -> hub announces BotDown, B
    // receives `un rewound`.
    a.session.stop().await;
    loop {
        match next_hub_event(&mut hub).await {
            HubTandemEvent::BotDown { nick, .. } if nick == "rewound" => break,
            _ => continue,
        }
    }
    loop {
        match next_leaf_event(&mut b.session).await {
            LeafTandemEvent::Frame(frame) if frame.code == "un" => {
                assert_eq!(frame.arg(0), Some("rewound"));
                break;
            }
            LeafTandemEvent::Rtt { .. } | LeafTandemEvent::Frame(_) => continue,
            other => panic!("unexpected leaf event: {other:?}"),
        }
    }
    hub.stop().await;
    b.session.stop().await;
}

#[tokio::test]
async fn origin_spoofing_is_blocked() {
    let mut hub = egregore_botnet::hub::run_hub(hub_identity(), fast_hub_options()).await;
    let mut a = TestLeaf::attach(&hub, "rewound", "shell1/rewound").await;
    wait_leaf_linked(&mut a.session).await;
    wait_hub_bot_up(&mut hub, "rewound").await;

    // A claims to be someone else in an origin-first message.
    a.session
        .outbound
        .send(Frame::new("p", &["evil@soothed", "victim@rewound", "hi"]))
        .await
        .unwrap();
    let mut saw_block = false;
    let mut saw_delivered = false;
    for _ in 0..8 {
        match next_hub_event(&mut hub).await {
            HubTandemEvent::ImposterBlocked { link_nick, claimed } => {
                assert_eq!(link_nick, "rewound");
                assert_eq!(claimed, "soothed");
                saw_block = true;
            }
            HubTandemEvent::Frame { .. } => saw_delivered = true,
            HubTandemEvent::Rtt { .. } => {}
            _ => {}
        }
    }
    assert!(saw_block, "imposter alert must fire");
    assert!(!saw_delivered, "spoofed frame must not be delivered");

    // Fake-message counters (§14): every spoofed frame counts, even
    // past the alert rate limit.
    for _ in 0..2 {
        a.session
            .outbound
            .send(Frame::new("p", &["evil@soothed", "victim@rewound", "hi"]))
            .await
            .unwrap();
    }
    let mut counted = false;
    let mut deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(5))
        .unwrap_or_else(tokio::time::Instant::now);
    while tokio::time::Instant::now() < deadline {
        let _ = tokio::time::timeout(FAST * 4, hub.next_event()).await;
        if hub.fake_counts() == vec![("rewound".to_string(), 3u64)] {
            counted = true;
            break;
        }
    }
    assert!(
        counted,
        "every spoofed frame must count: {:?}",
        hub.fake_counts()
    );
    hub.stop().await;
    a.session.stop().await;
}

#[tokio::test]
async fn duplicate_nick_displaces_the_old_link() {
    let mut hub = egregore_botnet::hub::run_hub(hub_identity(), fast_hub_options()).await;
    let mut first = TestLeaf::attach(&hub, "rewound", "shell1/rewound").await;
    wait_leaf_linked(&mut first.session).await;
    wait_hub_bot_up(&mut hub, "rewound").await;

    let mut second = TestLeaf::attach(&hub, "rewound", "shell1/rewound").await;
    wait_leaf_linked(&mut second.session).await;

    let mut saw_displaced = false;
    let mut deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(5))
        .unwrap_or_else(tokio::time::Instant::now);
    while tokio::time::Instant::now() < deadline {
        let event = tokio::time::timeout(FAST * 4, hub.next_event()).await;
        match event {
            Ok(Some(HubTandemEvent::Displaced { nick })) => {
                assert_eq!(nick, "rewound");
                saw_displaced = true;
                break;
            }
            Ok(Some(HubTandemEvent::BotUp { .. })) => {
                deadline = tokio::time::Instant::now()
                    .checked_add(Duration::from_secs(5))
                    .unwrap_or(deadline);
            }
            _ => {}
        }
    }
    assert!(saw_displaced, "displacement event must fire");

    // The first leaf received `bye` and reports Unlinked.
    loop {
        match next_leaf_event(&mut first.session).await {
            LeafTandemEvent::Unlinked { reason } => {
                assert!(reason.contains("displaced"), "got: {reason}");
                break;
            }
            _ => continue,
        }
    }
    hub.stop().await;
    second.session.stop().await;
}

#[tokio::test]
async fn handshake_rejects_bad_first_frame() {
    let mut hub = egregore_botnet::hub::run_hub(hub_identity(), fast_hub_options()).await;

    let (leaf_side, hub_side) = tokio::io::duplex(8192);
    let (hub_r, hub_w) = tokio::io::split(hub_side);
    let (bytes_tx, bytes_rx) = mpsc::channel::<Vec<u8>>(16);
    tokio::spawn(async move {
        let mut hub_r = hub_r;
        let mut chunk = [0u8; 4096];
        loop {
            match hub_r.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if bytes_tx.send(chunk[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let link = Link {
        user: "shell1/rogue".to_string(),
        reader: bytes_rx,
        writer: std::sync::Arc::new(StreamWriter::new(hub_w)),
    };
    hub.attach.send(link).await.unwrap();

    // Rogue speaks first with the wrong frame.
    use tokio::io::AsyncWriteExt;
    let mut rogue = leaf_side;
    let _ = rogue.write_all(b"c user@x 0 hi\n").await;

    let mut saw_failure = false;
    for _ in 0..4 {
        match next_hub_event(&mut hub).await {
            HubTandemEvent::HandshakeFailed { user, reason } => {
                assert!(user.contains("rogue"), "got: {user}");
                assert!(reason.contains("expected `v`"), "got: {reason}");
                saw_failure = true;
                break;
            }
            _ => continue,
        }
    }
    assert!(saw_failure, "handshake failure must fire");
    hub.stop().await;
}

#[tokio::test]
async fn rtt_measured_on_both_sides() {
    let mut hub = egregore_botnet::hub::run_hub(hub_identity(), fast_hub_options()).await;
    let mut leaf = TestLeaf::attach(&hub, "rewound", "shell1/rewound").await;
    wait_leaf_linked(&mut leaf.session).await;
    wait_hub_bot_up(&mut hub, "rewound").await;

    // Fast pings on both sides produce RTT events quickly.
    let mut hub_rtt = false;
    let mut leaf_rtt = false;
    let deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(3))
        .unwrap_or_else(tokio::time::Instant::now);
    while tokio::time::Instant::now() < deadline && !(hub_rtt && leaf_rtt) {
        tokio::select! {
            event = hub.next_event() => {
                if let Some(HubTandemEvent::Rtt { nick, .. }) = event {
                    if nick == "rewound" { hub_rtt = true; }
                }
            }
            event = leaf.session.next_event() => {
                if let Some(LeafTandemEvent::Rtt { .. }) = event {
                    leaf_rtt = true;
                }
            }
        }
    }
    assert!(hub_rtt, "hub must measure RTT");
    assert!(leaf_rtt, "leaf must measure RTT");
    hub.stop().await;
    leaf.session.stop().await;
}
