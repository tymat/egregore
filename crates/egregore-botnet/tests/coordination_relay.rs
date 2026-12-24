//! Coordination-frame relay tests (openspec change
//! `add-bot-coordination`): `gi`/`mr`/`df` frames from one leaf
//! reach the other leaves through the hub, and the hub runtime sees
//! them tagged with the sending link.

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
use egregore_botnet::hub::{HubIdentity, HubOptions, HubTandemEvent, Link, StreamWriter};
use egregore_botnet::leaf::{LeafIdentity, LeafOptions, LeafSession, LeafTandemEvent};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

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
        ping_interval: Duration::from_secs(60),
        handshake_timeout: Duration::from_secs(5),
    }
}

async fn attach_leaf(hub: &egregore_botnet::hub::TandemHub, nick: &str) -> LeafSession {
    let (leaf_side, hub_side) = tokio::io::duplex(8192);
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
        user: format!("leafhost/{nick}"),
        reader: bytes_rx,
        writer: std::sync::Arc::new(StreamWriter::new(hub_w)),
    };
    hub.attach.send(link).await.unwrap();
    egregore_botnet::leaf::run_leaf(leaf_side, leaf_identity(nick), fast_leaf_options()).await
}

async fn next_leaf_event(session: &mut LeafSession) -> LeafTandemEvent {
    tokio::time::timeout(Duration::from_secs(5), session.next_event())
        .await
        .ok()
        .and_then(|event| event)
        .unwrap_or_else(|| panic!("leaf event timeout"))
}

/// Collect leaf events until one matches `want` (or the timeout
/// panics inside next_leaf_event).
async fn until_leaf(session: &mut LeafSession, mut want: impl FnMut(&LeafTandemEvent) -> bool) {
    for _ in 0..64 {
        let event = next_leaf_event(session).await;
        if want(&event) {
            return;
        }
    }
    panic!("wanted event never arrived");
}

async fn next_hub_event(hub: &mut egregore_botnet::hub::TandemHub) -> HubTandemEvent {
    tokio::time::timeout(Duration::from_secs(5), hub.next_event())
        .await
        .ok()
        .and_then(|event| event)
        .unwrap_or_else(|| panic!("hub event timeout"))
}

async fn wait_hub_bot_up(hub: &mut egregore_botnet::hub::TandemHub, nick: &str) {
    loop {
        match next_hub_event(hub).await {
            HubTandemEvent::BotUp { nick: up, .. } if up == nick => return,
            HubTandemEvent::HandshakeFailed { user, reason } => {
                panic!("handshake failed for {user}: {reason}")
            }
            _ => continue,
        }
    }
}

#[tokio::test]
async fn coordination_frames_relay_between_leaves() {
    let mut hub = egregore_botnet::hub::run_hub(
        hub_identity(),
        HubOptions {
            ping_interval: Duration::from_secs(60),
            handshake_timeout: Duration::from_secs(5),
        },
    )
    .await;
    let mut leaf_a = attach_leaf(&hub, "alpha").await;
    let mut leaf_b = attach_leaf(&hub, "beta").await;
    wait_hub_bot_up(&mut hub, "alpha").await;
    wait_hub_bot_up(&mut hub, "beta").await;
    until_leaf(&mut leaf_a, |event| {
        matches!(event, LeafTandemEvent::Linked { .. })
    })
    .await;
    until_leaf(&mut leaf_b, |event| {
        matches!(event, LeafTandemEvent::Linked { .. })
    })
    .await;

    // A gi o request from alpha: beta receives it verbatim, and the
    // hub runtime sees it tagged with alpha.
    leaf_a
        .outbound
        .send(Frame::from_args(
            "gi",
            vec![
                "o".to_string(),
                "alpha".to_string(),
                "#lab".to_string(),
                "EFnet".to_string(),
                "42".to_string(),
                "bob!b@10.0.0.1".to_string(),
            ],
        ))
        .await
        .unwrap();
    until_leaf(&mut leaf_b, |event| {
        matches!(
            event,
            LeafTandemEvent::Frame(frame)
                if frame.code == "gi" && frame.arg(1) == Some("alpha")
        )
    })
    .await;
    loop {
        match next_hub_event(&mut hub).await {
            HubTandemEvent::Frame { from, frame } if frame.code == "gi" => {
                assert_eq!(from, "alpha");
                break;
            }
            _ => continue,
        }
    }

    // mr shares and df deflags ride the same relay.
    leaf_a
        .outbound
        .send(Frame::from_args(
            "mr",
            vec![
                "m".to_string(),
                "beta".to_string(),
                "#lab".to_string(),
                "+o".to_string(),
                "v1".to_string(),
            ],
        ))
        .await
        .unwrap();
    leaf_a
        .outbound
        .send(Frame::from_args(
            "df",
            vec!["#lab".to_string(), "mdop".to_string()],
        ))
        .await
        .unwrap();
    let mut saw_mr = false;
    let mut saw_df = false;
    until_leaf(&mut leaf_b, |event| match event {
        LeafTandemEvent::Frame(frame) => {
            saw_mr |= frame.code == "mr" && frame.arg(1) == Some("beta");
            saw_df |= frame.code == "df" && frame.arg(1) == Some("mdop");
            saw_mr && saw_df
        }
        _ => false,
    })
    .await;
}
