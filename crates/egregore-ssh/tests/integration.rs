//! In-process integration tests for the SSH botnet transport
//! (openspec change `add-ssh-botnet-transport`).

// Test-only crate: the no-panic lint gates apply to production code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::panic
)]

use std::sync::Arc;
use std::time::Duration;

use egregore_ssh::authorized_keys::{self, AuthorizedKeys};
use egregore_ssh::client::{self, ClientError};
use egregore_ssh::hostkey;
use egregore_ssh::server::{self, HubEvent, Shared, SubsystemLink};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// Test fixture: a hub listening on an ephemeral port plus the leaf
/// identity material.
struct Fixture {
    _dir: tempfile::TempDir,
    port: u16,
    hostkey_b64: String,
    leaf_key: russh::keys::PrivateKey,
    events: mpsc::Receiver<HubEvent>,
    subsystem_links: mpsc::Receiver<SubsystemLink>,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl Fixture {
    async fn start(handle: &str) -> Self {
        let hostkey = hostkey::generate();
        let hostkey_b64 = hostkey::public_key_base64(&hostkey);

        let leaf_key = hostkey::generate();
        let dir = tempfile::tempdir().unwrap();
        let ak_path = dir.path().join("authorized_keys");
        authorized_keys::append(&ak_path, leaf_key.public_key(), handle).unwrap();
        let keys = AuthorizedKeys::load(&ak_path).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let (events_tx, events_rx) = mpsc::channel(64);
        let (links_tx, links_rx) = mpsc::channel(16);
        let shared = Arc::new(Shared::new(keys));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _ =
                server::serve(listener, hostkey, shared, events_tx, links_tx, shutdown_rx).await;
        });

        Self {
            _dir: dir,
            port,
            hostkey_b64,
            leaf_key,
            events: events_rx,
            subsystem_links: links_rx,
            shutdown: shutdown_tx,
        }
    }

    /// Wait for a subsystem link offer with the given name.
    async fn wait_link(&mut self, subsystem: &str) -> SubsystemLink {
        loop {
            let link = tokio::time::timeout(Duration::from_secs(10), self.subsystem_links.recv())
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| panic!("no link offer arrived"));
            if link.subsystem == subsystem {
                return link;
            }
        }
    }

    fn pin(&self) -> String {
        self.hostkey_b64.clone()
    }

    async fn next_event(&mut self) -> Option<HubEvent> {
        tokio::time::timeout(Duration::from_secs(10), self.events.recv())
            .await
            .ok()
            .flatten()
    }

    /// Collect events until a predicate matches, returning the match.
    async fn wait_for(&mut self, predicate: impl Fn(&HubEvent) -> bool) -> HubEvent {
        loop {
            match self.next_event().await {
                Some(event) if predicate(&event) => return event,
                Some(_) => continue,
                None => panic!("timed out or event stream closed before match"),
            }
        }
    }
}

#[tokio::test]
async fn leaf_authenticates_and_opens_all_subsystems() {
    let mut fixture = Fixture::start("leaf-a").await;

    let mut connection = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap_or_else(|err| panic!("connect failed: {err}"));

    // Events queue in arrival order: auth, then the three subsystem
    // opens. Wait in that order — wait_for consumes non-matching
    // events while scanning.
    let auth = fixture
        .wait_for(|event| matches!(event, HubEvent::LeafAuthenticated { .. }))
        .await;
    let HubEvent::LeafAuthenticated {
        user,
        handle,
        fingerprint,
    } = auth
    else {
        unreachable!()
    };
    assert_eq!(user, "leaf-a");
    assert_eq!(handle, "leaf-a");
    assert!(fingerprint.starts_with("SHA256:"));

    for subsystem in [
        server::SUBSYSTEM_TANDEM,
        server::SUBSYSTEM_SYNC,
        server::SUBSYSTEM_UPDATE,
    ] {
        let opened = fixture
            .wait_for(|event| {
                matches!(
                    event,
                    HubEvent::SubsystemOpened { subsystem: s, .. } if s == subsystem
                )
            })
            .await;
        let _ = opened;
    }

    // Tandem bytes flow through the link feed (not ChannelData): the
    // server hands the channel to the tandem hub as a SubsystemLink.
    let mut link = fixture.wait_link(server::SUBSYSTEM_TANDEM).await;
    assert_eq!(link.user, "leaf-a");

    connection
        .tandem_data(b"pi 1\n")
        .await
        .unwrap_or_else(|err| panic!("tandem send failed: {err}"));
    let bytes = tokio::time::timeout(Duration::from_secs(10), link.reader.recv())
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| panic!("tandem feed timed out"));
    assert_eq!(bytes, b"pi 1\n");

    // And the writer side pushes bytes back down the same channel.
    link.writer
        .write(b"po 1\n")
        .await
        .unwrap_or_else(|err| panic!("tandem echo failed: {err}"));
    let mut stream = connection
        .take_tandem()
        .unwrap_or_else(|| panic!("tandem channel already taken"))
        .into_stream();
    use tokio::io::AsyncReadExt;
    let mut echoed = Vec::new();
    let mut chunk = [0u8; 64];
    let read = stream
        .read(&mut chunk)
        .await
        .unwrap_or_else(|err| panic!("read failed: {err}"));
    echoed.extend_from_slice(&chunk[..read]);
    assert_eq!(echoed, b"po 1\n");

    assert!(connection.is_alive());
    let _ = fixture.shutdown.send(true);
}

#[tokio::test]
async fn wrong_client_key_is_rejected() {
    let mut fixture = Fixture::start("leaf-a").await;
    let stranger = hostkey::generate();

    let err = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a",
        stranger,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, ClientError::AuthRejected { .. }),
        "expected auth rejection, got: {err}"
    );

    let rejected = fixture
        .wait_for(|event| matches!(event, HubEvent::AuthRejected { .. }))
        .await;
    let HubEvent::AuthRejected {
        user,
        fingerprint,
        reason,
    } = rejected
    else {
        unreachable!()
    };
    assert_eq!(user, "leaf-a");
    assert!(fingerprint.starts_with("SHA256:"));
    assert!(reason.contains("not in authorized_keys"), "got: {reason}");

    // The listener must still be alive and serving.
    client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap_or_else(|err| panic!("server died after bad auth: {err}"));
    let _ = fixture.shutdown.send(true);
}

#[tokio::test]
async fn handle_mismatch_is_rejected() {
    let mut fixture = Fixture::start("leaf-a").await;

    // Key authorized for leaf-a, but authenticating as someone else.
    let err = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-b",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, ClientError::AuthRejected { .. }),
        "expected auth rejection, got: {err}"
    );
    let rejected = fixture
        .wait_for(|event| matches!(event, HubEvent::AuthRejected { .. }))
        .await;
    if let HubEvent::AuthRejected { reason, .. } = &rejected {
        assert!(reason.contains("authorized for handle"), "got: {reason}");
    }
    let _ = fixture.shutdown.send(true);
}

#[tokio::test]
async fn changed_host_key_is_refused_with_fingerprints() {
    let fixture = Fixture::start("leaf-a").await;
    let wrong_pin = hostkey::public_key_base64(&hostkey::generate());

    let err = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &wrong_pin,
        "leaf-a",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap_err();

    match err {
        ClientError::HostKeyMismatch {
            pinned_fingerprint,
            presented_fingerprint,
            ..
        } => {
            assert!(pinned_fingerprint.starts_with("SHA256:"));
            assert!(presented_fingerprint.starts_with("SHA256:"));
            assert_ne!(pinned_fingerprint, presented_fingerprint);
        }
        other => panic!("expected HostKeyMismatch, got: {other}"),
    }
    let _ = fixture.shutdown.send(true);
}

#[tokio::test]
async fn garbage_on_the_listener_never_kills_the_server() {
    let mut fixture = Fixture::start("leaf-a").await;

    // Truncated/garbage handshakes.
    for payload in [
        &b"SSH-2.0-garbage\r\n\x00\x01\x02"[..],
        b"\xff\xfe\xfdNOT-SSH",
        b"SSH-2.0-",
    ] {
        let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", fixture.port))
            .await
            .unwrap();
        use tokio::io::AsyncWriteExt;
        let _ = sock.write_all(payload).await;
        let _ = sock.shutdown().await;
    }

    // The server must still accept a proper handshake afterwards.
    let connection = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap_or_else(|err| panic!("server did not survive garbage: {err}"));
    assert!(connection.is_alive());
    let _ = fixture
        .wait_for(|event| matches!(event, HubEvent::LeafAuthenticated { .. }))
        .await;
    let _ = fixture.shutdown.send(true);
}

#[tokio::test]
async fn unknown_subsystem_is_refused() {
    let mut fixture = Fixture::start("leaf-a").await;
    let connection = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap();

    // Open a fourth channel and request a bogus subsystem.
    let channel = connection
        .open_session_channel()
        .await
        .unwrap_or_else(|err| panic!("channel open failed: {err}"));
    channel
        .request_subsystem(true, "sftp")
        .await
        .unwrap_or_else(|err| panic!("subsystem request failed: {err}"));

    let refused = fixture
        .wait_for(|event| matches!(event, HubEvent::SubsystemRefused { .. }))
        .await;
    if let HubEvent::SubsystemRefused { subsystem, .. } = &refused {
        assert_eq!(subsystem, "sftp");
    }
    let _ = fixture.shutdown.send(true);
}

#[tokio::test]
async fn second_session_displaces_the_first() {
    let mut fixture = Fixture::start("leaf-a").await;

    let first = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap();
    fixture
        .wait_for(|event| matches!(event, HubEvent::LeafAuthenticated { .. }))
        .await;

    let _second = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap();

    let displaced = fixture
        .wait_for(|event| matches!(event, HubEvent::SessionDisplaced { .. }))
        .await;
    if let HubEvent::SessionDisplaced { user, reason } = &displaced {
        assert_eq!(user, "leaf-a");
        assert!(reason.contains("displaced"), "got: {reason}");
    }

    // The displaced session is no longer alive.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!first.is_alive(), "displaced session must be disconnected");
    let _ = fixture.shutdown.send(true);
}

#[tokio::test]
async fn sync_subsystem_is_captured_with_writer_and_feed() {
    let mut fixture = Fixture::start("leaf-a").await;
    let mut connection = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap_or_else(|err| panic!("connect failed: {err}"));

    let link = fixture.wait_link(server::SUBSYSTEM_SYNC).await;
    assert_eq!(link.user, "leaf-a");

    // The hub writes full-sync chunks; the leaf reads them from the
    // taken sync stream.
    link.writer
        .write(b"\x00\x00\x00\x0bhello-state")
        .await
        .unwrap_or_else(|err| panic!("sync write failed: {err}"));
    let mut stream = connection
        .take_sync()
        .unwrap_or_else(|| panic!("sync channel already taken"))
        .into_stream();
    use tokio::io::AsyncReadExt;
    let mut read = Vec::new();
    let mut chunk = [0u8; 64];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .unwrap_or_else(|err| panic!("sync read failed: {err}"));
        if n == 0 {
            break;
        }
        read.extend_from_slice(&chunk[..n]);
        if read.len() >= 15 {
            break;
        }
    }
    assert_eq!(read, b"\x00\x00\x00\x0bhello-state");
    let _ = fixture.shutdown.send(true);
}

/// Clone a private key by re-encoding it.
fn clone(key: &russh::keys::PrivateKey) -> russh::keys::PrivateKey {
    use russh::keys::ssh_key::LineEnding;
    let pem = key.to_openssh(LineEnding::LF).unwrap();
    russh::keys::PrivateKey::from_openssh(&pem).unwrap()
}

#[tokio::test]
async fn nick_suffix_users_authenticate_and_coexist() {
    let mut fixture = Fixture::start("leaf-a").await;

    // Two sibling bots from the same leaf: `handle/nick` users.
    let first = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a/rewound",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap_or_else(|err| panic!("first suffix connect failed: {err}"));
    let auth = fixture
        .wait_for(|event| matches!(event, HubEvent::LeafAuthenticated { .. }))
        .await;
    if let HubEvent::LeafAuthenticated { user, handle, .. } = &auth {
        assert_eq!(user, "leaf-a/rewound");
        assert_eq!(handle, "leaf-a", "authorized handle is the comment");
    }

    let second = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a/soothed",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap_or_else(|err| panic!("second suffix connect failed: {err}"));

    // Sibling users coexist: no displacement, both sessions alive.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(first.is_alive(), "sibling bot must not displace the first");
    assert!(second.is_alive());

    // But a malformed suffix is rejected outright.
    let err = client::connect_hub(
        "127.0.0.1",
        fixture.port,
        &fixture.pin(),
        "leaf-a//x",
        clone(&fixture.leaf_key),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, ClientError::AuthRejected { .. }),
        "expected auth rejection, got: {err}"
    );
    let _ = fixture.shutdown.send(true);
}
