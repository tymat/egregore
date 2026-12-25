//! Integration tests for the management plane (openspec change
//! `add-web-gui`): the RBAC matrix across personas, delegation
//! ceiling cases, self-service profile operations, the fleet
//! blocklist, and the enrollment wizard end-to-end (the emitted
//! config round-trips through the core leaf-config parser, and the
//! hub side-effects land).
//!
//! Tests run the real router (with the security-header layer) over a
//! real state actor on a tempdir — no HTTP/TLS socket needed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use egregore_store::actor::run_actor;
use egregore_store::doc::{ChanUserRec, Channel, Flags, StateDocument, UserRecord};
use egregore_web::auth::SessionStore;
use egregore_web::http::{self, BotLive, WebState};

const PASSWORD: &str = "Correct Horse Battery 7!";

struct Harness {
    app: axum::Router,
    state: Arc<WebState>,
    dir: tempfile::TempDir,
    /// Keep the delta receiver alive so actor sends never fail.
    _deltas_rx: tokio::sync::mpsc::Receiver<egregore_store::share::ShareDelta>,
    /// Keep the tandem hub alive for the sender handle.
    _hub: egregore_botnet::hub::TandemHub,
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut document = StateDocument::empty();
    let hash = egregore_core::crypto::hash_password(PASSWORD).unwrap();

    let mut persona = |handle: &str, flags: u64| {
        let record = UserRecord {
            email: format!("{handle}@test.invalid"),
            handle: handle.to_string(),
            bot: false,
            // Real records are created through add_user, which applies
            // the implication closure (m → o etc.) — grant checks
            // assume it has run.
            flags: egregore_store::users::apply_implications(flags),
            password_hash: Some(hash.clone()),
            added: (1, "seed".to_string()),
            ..Default::default()
        };
        document.users.insert(handle.to_string(), record);
    };
    persona("admin", Flags::ADMIN);
    persona("master", Flags::MASTER);
    persona("plain", Flags::PARTY);
    persona("chanop", 0);

    // #lab: chanop holds +o. #secret: private, admin-only.
    let mut lab = Channel {
        key: StateDocument::channel_key("#lab"),
        dname: "#lab".to_string(),
        ..Default::default()
    };
    lab.chan_users.insert(
        "chanop".to_string(),
        ChanUserRec {
            handle: "chanop".to_string(),
            flags: Flags::OP,
            ..Default::default()
        },
    );
    document.upsert_channel(lab);
    let mut secret = Channel {
        key: StateDocument::channel_key("#secret"),
        dname: "#secret".to_string(),
        ..Default::default()
    };
    secret
        .settings
        .insert("private".to_string(), "1".to_string());
    secret.chan_users.insert(
        "admin".to_string(),
        ChanUserRec {
            handle: "admin".to_string(),
            flags: Flags::OP,
            ..Default::default()
        },
    );
    document.upsert_channel(secret);

    // A bot record (unlinked).
    document.users.insert(
        "b1".to_string(),
        UserRecord {
            email: "b1@bot.invalid".to_string(),
            handle: "b1".to_string(),
            bot: true,
            flags: Flags::OP,
            added: (1, "seed".to_string()),
            ..Default::default()
        },
    );

    let key = [7u8; 32];
    let (deltas_tx, deltas_rx) = tokio::sync::mpsc::channel(64);
    let actor = Arc::new(run_actor(
        document,
        dir.path().join("state.bin"),
        key,
        deltas_tx,
    ));
    let hub = egregore_botnet::hub::run_hub(
        egregore_botnet::hub::HubIdentity {
            nick: "hub".to_string(),
            buildts: 0,
            commit: "test".to_string(),
            fflags: 0,
        },
        egregore_botnet::hub::HubOptions::default(),
    )
    .await;
    let state = Arc::new(WebState {
        actor: Arc::clone(&actor),
        hub_name: "hub".to_string(),
        sessions: tokio::sync::Mutex::new(SessionStore::new()),
        throttle: tokio::sync::Mutex::new(egregore_web::auth::LoginThrottle::new()),
        irc_auth: tokio::sync::Mutex::new(egregore_web::irc_auth::IrcAuth::new()),
        netview: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        tandem: hub.sender(),
        deploy: tokio::sync::mpsc::channel(1).0,
        telemetry: egregore_observability::logger::Telemetry::new(
            egregore_observability::logger::TelemetryConfig {
                console: false,
                json_path: None,
                filter: egregore_observability::classes::ClassSet::default_view(),
            },
        ),
        metrics: std::sync::Arc::new(egregore_observability::metrics::Metrics::new()),
        traffic: std::sync::Arc::new(egregore_observability::traffic::TrafficAccountant::new(0)),
        dns: std::sync::Arc::new(egregore_observability::dns::DnsCache::new(
            std::time::Duration::from_secs(60),
        )),
        timers: std::sync::Arc::new(egregore_observability::timers::TimerRegistry::new()),
        metrics_enabled: false,
        fake_counts: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        console: Arc::new(tokio::sync::Mutex::new(
            egregore_web::mgmt::ConsoleHub::new(),
        )),
        authorized_keys_path: dir.path().join("authorized_keys"),
        hostkey_path: dir.path().join("hostkey.ed25519"),
        hub_host: "hub.invalid".to_string(),
        hub_port: 4488,
    });
    Harness {
        app: http::router(Arc::clone(&state)),
        state,
        dir,
        _deltas_rx: deltas_rx,
        _hub: hub,
    }
}

impl Harness {
    /// Mint a session for a persona and return its cookie header.
    async fn session(&self, handle: &str) -> String {
        let email = format!("{handle}@test.invalid");
        let token = self.state.sessions.lock().await.create(handle, &email);
        format!("{}={}", http::SESSION_COOKIE, &*token)
    }

    async fn call(
        &self,
        cookie: Option<&str>,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value, axum::http::HeaderMap) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(cookie) = cookie {
            builder = builder.header("cookie", cookie);
        }
        let request = match body {
            Some(json) => builder
                .header("content-type", "application/json")
                .body(Body::from(json.to_string()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let response = self.app.clone().oneshot(request).await.unwrap();
        let headers = response.headers().clone();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, json, headers)
    }
}

/// One RBAC matrix case: persona cookie, request, expected status.
type Case = (
    Option<String>,
    &'static str,
    &'static str,
    Option<serde_json::Value>,
    u16,
);

/// The RBAC matrix: every management route × persona class.
#[tokio::test]
async fn rbac_matrix() {
    let h = harness().await;
    let anon = None;
    let plain = Some(h.session("plain").await);
    let master = Some(h.session("master").await);

    // (cookie, method, uri, body, expected status)
    let cases: Vec<Case> = vec![
        // Anonymous: every management route refuses (403, uniform).
        (anon.clone(), "GET", "/api/v1/users", None, 403),
        (anon.clone(), "GET", "/api/v1/audit", None, 403),
        (anon.clone(), "GET", "/api/v1/bots", None, 403),
        (anon.clone(), "GET", "/metrics", None, 403),
        (
            anon,
            "POST",
            "/api/v1/fleet",
            Some(serde_json::json!({"target": "*", "command": "status"})),
            403,
        ),
        // Plain party user: read-party surfaces only.
        (plain.clone(), "GET", "/api/v1/users", None, 403),
        (plain.clone(), "GET", "/api/v1/audit", None, 403),
        (plain.clone(), "GET", "/metrics", None, 403),
        (plain.clone(), "GET", "/api/v1/bots", None, 200),
        (
            plain.clone(),
            "POST",
            "/api/v1/users",
            Some(
                serde_json::json!({"email": "x@y.invalid", "handle": "x", "flags": "", "bot": false}),
            ),
            403,
        ),
        (plain.clone(), "DELETE", "/api/v1/users/plain", None, 403),
        (plain.clone(), "GET", "/api/v1/users/plain", None, 200),
        // Master: full management surface.
        (master.clone(), "GET", "/api/v1/users", None, 200),
        (master.clone(), "GET", "/api/v1/audit", None, 200),
        (master.clone(), "GET", "/metrics", None, 200),
        // Debug surfaces (§14): master-gated, refused for plain users.
        (plain.clone(), "GET", "/api/v1/debug/timers", None, 403),
        (plain.clone(), "GET", "/api/v1/debug/connections", None, 403),
        (plain.clone(), "GET", "/api/v1/debug/dns", None, 403),
        (plain.clone(), "GET", "/api/v1/debug/traffic", None, 403),
        (master.clone(), "GET", "/api/v1/debug/timers", None, 200),
        (
            master.clone(),
            "GET",
            "/api/v1/debug/connections",
            None,
            200,
        ),
        (master.clone(), "GET", "/api/v1/debug/dns", None, 200),
        (master.clone(), "GET", "/api/v1/debug/traffic", None, 200),
        // Per-user console-class subscriptions (§14): party users may
        // set their own view; anonymous is refused.
        (
            None,
            "POST",
            "/api/v1/profile/console-flags",
            Some(serde_json::json!({"flags": "eko"})),
            403,
        ),
        (
            plain.clone(),
            "POST",
            "/api/v1/profile/console-flags",
            Some(serde_json::json!({"flags": "eko"})),
            200,
        ),
        (
            master,
            "POST",
            "/api/v1/users",
            Some(serde_json::json!({
                "email": "new@test.invalid", "handle": "newu",
                "password": PASSWORD, "flags": "o", "bot": false
            })),
            200,
        ),
    ];
    for (cookie, method, uri, body, expected) in cases {
        let (status, json, _) = h.call(cookie.as_deref(), method, uri, body).await;
        assert_eq!(
            status.as_u16(),
            expected,
            "{method} {uri}: expected {expected}, got {status}: {json}"
        );
    }
}

/// Delegation ceiling: channel ops grant only within channels they
/// op, only bits they hold, never global flags; scoped account
/// creation produces a working login.
#[tokio::test]
async fn delegation_ceiling() {
    let h = harness().await;
    let chanop = h.session("chanop").await;

    // Grant +v on #lab (holds +o there): allowed.
    let (status, json, _) = h
        .call(
            Some(&chanop),
            "POST",
            "/api/v1/channels/%23lab/grant",
            Some(serde_json::json!({"handle": "plain", "flags": "v"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json:?}");
    // Grant +m (not held): refused.
    let (status, _, _) = h
        .call(
            Some(&chanop),
            "POST",
            "/api/v1/channels/%23lab/grant",
            Some(serde_json::json!({"handle": "plain", "flags": "m"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // Grant on a channel they do not op: refused.
    let (status, _, _) = h
        .call(
            Some(&chanop),
            "POST",
            "/api/v1/channels/%23other/grant",
            Some(serde_json::json!({"handle": "plain", "flags": "v"})),
        )
        .await;
    assert_ne!(status, StatusCode::OK);
    // Global flags via the channel surface: impossible (no route
    // effect) — and the global chflags route refuses them entirely.
    let (status, _, _) = h
        .call(
            Some(&chanop),
            "POST",
            "/api/v1/users/plain/flags",
            Some(serde_json::json!({"flags": "o"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Scoped account creation on #lab: one-time password returned
    // once, zero global flags, channel voice granted, login works.
    let (status, json, _) = h
        .call(
            Some(&chanop),
            "POST",
            "/api/v1/channels/%23lab/users",
            Some(serde_json::json!({"email": "scoped@test.invalid", "flags": "v"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json:?}");
    let otp = json["one_time_password"]
        .as_str()
        .expect("one-time password")
        .to_string();
    assert!(json["created"].as_bool().unwrap());
    let snapshot = h.state.actor.snapshot();
    let scoped = snapshot
        .user_by_email("scoped@test.invalid")
        .expect("scoped account");
    assert_eq!(scoped.flags, 0);
    let lab = snapshot
        .channels
        .get(&StateDocument::channel_key("#lab"))
        .expect("#lab");
    assert_eq!(
        lab.chan_users.get("scoped").map(|m| m.flags),
        Some(Flags::VOICE)
    );

    // The one-time password logs in.
    let (status, _, headers) = h
        .call(
            None,
            "POST",
            "/api/v1/auth/login",
            Some(serde_json::json!({"email": "scoped@test.invalid", "password": otp})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.starts_with(&format!("{}=", http::SESSION_COOKIE)))
        .unwrap_or(false));

    // Private channel isolation: plain cannot see #secret, chanop
    // (not a member) cannot either.
    let plain = h.session("plain").await;
    let (_, json, _) = h.call(Some(&plain), "GET", "/api/v1/channels", None).await;
    let names: Vec<&str> = json["channels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap_or(""))
        .collect();
    assert!(!names.contains(&"#secret"), "{names:?}");
    let (_, json, _) = h.call(Some(&chanop), "GET", "/api/v1/channels", None).await;
    let names: Vec<&str> = json["channels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap_or(""))
        .collect();
    assert!(!names.contains(&"#secret"), "{names:?}");
}

/// Self-service profile: nick/hostmask add-remove round-trips with
/// sanity rules and cross-account nick uniqueness.
#[tokio::test]
async fn profile_self_service() {
    let h = harness().await;
    let plain = h.session("plain").await;

    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/profile/nicks",
            Some(serde_json::json!({"nick": "mynick"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // Duplicate (other account in state? none) — same-account
    // duplicate add is idempotent at the store, but a *bad* nick
    // (whitespace) is refused.
    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/profile/nicks",
            Some(serde_json::json!({"nick": "bad nick"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Hostmask sanity.
    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/profile/hostmasks",
            Some(serde_json::json!({"hostmask": "nohost"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/profile/hostmasks",
            Some(serde_json::json!({"hostmask": "me!*@10.0.0.0/8"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // Removals.
    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/profile/nicks/remove",
            Some(serde_json::json!({"nick": "MYNICK"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/profile/nicks/remove",
            Some(serde_json::json!({"nick": "mynick"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/profile/hostmasks/remove",
            Some(serde_json::json!({"hostmask": "me!*@10.0.0.0/8"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // Cross-account nick uniqueness.
    let chanop = h.session("chanop").await;
    let (_, _, _) = h
        .call(
            Some(&chanop),
            "POST",
            "/api/v1/profile/nicks",
            Some(serde_json::json!({"nick": "taken"})),
        )
        .await;
    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/profile/nicks",
            Some(serde_json::json!({"nick": "taken"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

/// Fleet commands: dangerous blocklist requires opt-in; unresolvable
/// targets 404; a linked bot (netview) receives the send.
#[tokio::test]
async fn fleet_commands() {
    let h = harness().await;
    let master = h.session("master").await;
    let plain = h.session("plain").await;

    // Plain users cannot command the fleet.
    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/fleet",
            Some(serde_json::json!({"target": "*", "command": "status"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Dangerous without opt-in: 422.
    let (status, json, _) = h
        .call(
            Some(&master),
            "POST",
            "/api/v1/fleet",
            Some(serde_json::json!({"target": "*", "command": "die"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json:?}");
    // Unlinked target: 404.
    let (status, _, _) = h
        .call(Some(&master), "POST", "/api/v1/fleet",
              Some(serde_json::json!({"target": "b1", "command": "status", "confirm_dangerous": false}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Link b1 in the netview → exact target resolves and sends.
    h.state.netview.lock().await.insert(
        "b1".to_string(),
        BotLive {
            version: "0/dev".to_string(),
            rtt_ms: Some(12),
        },
    );
    let (status, json, _) = h
        .call(
            Some(&master),
            "POST",
            "/api/v1/fleet",
            Some(serde_json::json!({"target": "b1", "command": "status"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json:?}");
    assert_eq!(json["sent"].as_u64(), Some(1));
    // The bots view reflects the live state.
    let (_, json, _) = h.call(Some(&plain), "GET", "/api/v1/bots", None).await;
    let b1 = json["bots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["handle"] == "b1")
        .expect("b1 row");
    assert_eq!(b1["linked"].as_bool(), Some(true));
    assert_eq!(b1["rtt_ms"].as_u64(), Some(12));
}

/// Enrollment wizard end-to-end: authorized_keys gains the key, the
/// bot record appears, and the emitted config parses as a valid
/// leaf config with the hub hostkey populated.
#[tokio::test]
async fn enrollment_wizard_roundtrip() {
    let h = harness().await;
    let master = h.session("master").await;
    let plain = h.session("plain").await;

    let (status, _, _) = h
        .call(
            Some(&plain),
            "POST",
            "/api/v1/enroll",
            Some(serde_json::json!({"handle": "leaf1", "nicks": ["l1"]})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, json, _) = h
        .call(
            Some(&master),
            "POST",
            "/api/v1/enroll",
            Some(serde_json::json!({
                "handle": "leaf1",
                "nicks": ["leafbot", "secondbot"],
                "vhost": "+2001:db8::99",
                "vhost_by_nick": {"secondbot": "198.51.100.7"},
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json:?}");

    // authorized_keys on disk contains the new key.
    let ak = std::fs::read_to_string(h.dir.path().join("authorized_keys")).unwrap();
    assert!(ak.contains("leaf1"), "{ak}");

    // Bot record provisioned with link-peer rights.
    let snapshot = h.state.actor.snapshot();
    let bot = snapshot.user("leafbot").expect("bot record");
    assert!(bot.bot);
    assert!(bot.flags & Flags::OP != 0);

    // The emitted leaf config is a valid core LeafConfig with the
    // hub hostkey pinned and an inline private key.
    let config = json["leaf_config"].clone();
    let cfg = egregore_core::config::leaf::LeafConfig::from_json_str(&config.to_string())
        .expect("leaf config parses");
    cfg.validate("wizard.json").expect("leaf config validates");
    assert_eq!(cfg.handle.as_deref(), Some("leaf1"));
    let hub = cfg.hubs.first().unwrap();
    assert_eq!(hub.host, "hub.invalid");
    assert_eq!(hub.port, 4488);
    assert!(!hub.hostkey.is_empty());
    let privkey = cfg.privkey.as_deref().expect("inline privkey");
    assert!(privkey.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));

    // Vhost stamping: the blanket v6 vhost, and the per-nick override.
    let by_nick = |n: &str| {
        cfg.bots
            .iter()
            .find(|b| b.nick == n)
            .unwrap_or_else(|| panic!("missing bot {n}"))
            .host
            .clone()
    };
    assert_eq!(by_nick("leafbot").as_deref(), Some("+2001:db8::99"));
    assert_eq!(by_nick("secondbot").as_deref(), Some("198.51.100.7"));
}

/// The audit log records refusals and mutations (a/n gated viewing).
#[tokio::test]
async fn audit_trail_records_refusals() {
    let h = harness().await;
    let plain = h.session("plain").await;
    let master = h.session("master").await;

    let (_, _, _) = h.call(Some(&plain), "GET", "/api/v1/users", None).await;
    let (_, json, _) = h.call(Some(&master), "GET", "/api/v1/audit", None).await;
    let entries = json["entries"].as_array().expect("entries");
    assert!(
        entries
            .iter()
            .any(|e| e["action"].as_str().unwrap_or("") == "rbac-refused"),
        "refusal not audited: {entries:?}"
    );
}
