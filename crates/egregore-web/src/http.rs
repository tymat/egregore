//! The web management plane HTTP server (docs/ARCHITECTURE.md §8.4):
//! axum behind rustls (TLS 1.3 preferred, no plaintext listener), a
//! `/api/v1/auth/*` surface, opaque session cookies, and the shared
//! app state wired to the hub's state actor.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use askama::Template as _;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rand::RngCore;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::Service as _;

use egregore_store::actor::StateActor;

use crate::auth::{self, LoginError, LoginOk, SessionStore};
use crate::templates;

/// Shared web state: the state actor (snapshots + mutations), the
/// session store, the login throttle, the live-bot view, the tandem
/// sender for fleet commands, and the console hub.
pub struct WebState {
    pub actor: Arc<StateActor>,
    pub hub_name: String,
    pub sessions: Mutex<SessionStore>,
    pub throttle: Mutex<auth::LoginThrottle>,
    pub irc_auth: Mutex<crate::irc_auth::IrcAuth>,
    /// Live bot view: nick → version/rtt, maintained by the hub
    /// runtime from tandem events.
    pub netview: Mutex<HashMap<String, BotLive>>,
    /// Directed frame delivery (fleet commands, console relay).
    pub tandem: egregore_botnet::hub::TandemHubSender,
    /// WebSocket console clients.
    pub console: Arc<Mutex<crate::mgmt::ConsoleHub>>,
    /// Fleet deploy requests → the hub replication engine
    /// (verified + offered over the update subsystem).
    pub deploy: tokio::sync::mpsc::Sender<crate::mgmt::DeployJob>,
    /// Observability (§14): telemetry hub, metrics registry, traffic
    /// accounting, DNS cache, timer inventory.
    pub telemetry: std::sync::Arc<egregore_observability::logger::Telemetry>,
    pub metrics: std::sync::Arc<egregore_observability::metrics::Metrics>,
    pub traffic: std::sync::Arc<egregore_observability::traffic::TrafficAccountant>,
    pub dns: std::sync::Arc<egregore_observability::dns::DnsCache>,
    pub timers: std::sync::Arc<egregore_observability::timers::TimerRegistry>,
    /// Whether /metrics is served (flag-gated).
    pub metrics_enabled: bool,
    /// Botnet fake-message counters (spoofed-origin frames per link
    /// nick), shared with the tandem hub actor (wraith parity).
    pub fake_counts: std::sync::Arc<std::sync::Mutex<HashMap<String, u64>>>,
    /// Hub-side facts for the enrollment wizard.
    pub authorized_keys_path: PathBuf,
    pub hostkey_path: PathBuf,
    pub hub_host: String,
    pub hub_port: u16,
}

/// A live bot as seen by the hub.
#[derive(Debug, Clone)]
pub struct BotLive {
    pub version: String,
    pub rtt_ms: Option<u64>,
}

pub type SharedWeb = Arc<WebState>;

/// Cookie name for the session.
pub const SESSION_COOKIE: &str = "egregore_session";

pub fn router(state: SharedWeb) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/login", get(login_page))
        .route("/api/v1/auth/login", post(api_login))
        .route("/api/v1/auth/logout", post(api_logout))
        .route("/api/v1/auth/session", get(api_session))
        // Management (add-web-gui).
        .route(
            "/api/v1/users",
            get(crate::mgmt::users_list).post(crate::mgmt::user_create),
        )
        .route(
            "/api/v1/users/:handle",
            get(crate::mgmt::user_view).delete(crate::mgmt::user_delete),
        )
        .route(
            "/api/v1/users/:handle/flags",
            post(crate::mgmt::user_chflags),
        )
        .route(
            "/api/v1/channels",
            get(crate::mgmt::channels_list).post(crate::mgmt::channel_create),
        )
        .route(
            "/api/v1/channels/:chan/settings",
            post(crate::mgmt::channel_setting),
        )
        .route(
            "/api/v1/channels/:chan/grant",
            post(crate::mgmt::channel_grant),
        )
        .route(
            "/api/v1/channels/:chan/users",
            post(crate::mgmt::channel_user_add),
        )
        .route(
            "/api/v1/profile/password",
            post(crate::mgmt::profile_password),
        )
        .route("/api/v1/profile/nicks", post(crate::mgmt::profile_add_nick))
        .route(
            "/api/v1/profile/nicks/remove",
            post(crate::mgmt::profile_remove_nick),
        )
        .route(
            "/api/v1/profile/hostmasks",
            post(crate::mgmt::profile_add_hostmask),
        )
        .route(
            "/api/v1/profile/hostmasks/remove",
            post(crate::mgmt::profile_remove_hostmask),
        )
        .route("/api/v1/audit", get(crate::mgmt::audit_list))
        .route("/api/v1/bots", get(crate::mgmt::bots_view))
        .route("/api/v1/fleet", post(crate::mgmt::fleet_command))
        // Deploy uploads carry whole release binaries (base64):
        // bounded at 256 MiB on this route only.
        .route("/api/v1/debug/timers", get(crate::mgmt::debug_timers))
        .route(
            "/api/v1/debug/connections",
            get(crate::mgmt::debug_connections),
        )
        .route("/api/v1/debug/dns", get(crate::mgmt::debug_dns))
        .route(
            "/api/v1/debug/dns/flush",
            post(crate::mgmt::debug_dns_flush),
        )
        .route("/api/v1/debug/traffic", get(crate::mgmt::debug_traffic))
        .route(
            "/api/v1/profile/console-flags",
            post(crate::mgmt::profile_console_flags),
        )
        .route(
            "/api/v1/fleet/deploy",
            post(crate::mgmt::fleet_deploy)
                .layer(axum::extract::DefaultBodyLimit::max(256 * 1024 * 1024)),
        )
        .route("/api/v1/fleet/rollback", post(crate::mgmt::fleet_rollback))
        .route("/api/v1/fleet/versions", get(crate::mgmt::fleet_versions))
        .route("/api/v1/enroll", post(crate::mgmt::enroll_wizard))
        .route("/metrics", get(crate::mgmt::metrics))
        .route("/console", get(crate::mgmt::console))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

/// Security headers on every response (spec: CSP, HSTS, no framing).
async fn security_headers(
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let mut set = |name: &'static str, value: &'static str| {
        if let Ok(parsed) = HeaderValue::from_str(value) {
            headers.insert(header::HeaderName::from_static(name), parsed);
        }
    };
    set(
        "content-security-policy",
        "default-src 'self'; frame-ancestors 'none'",
    );
    set(
        "strict-transport-security",
        "max-age=63072000; includeSubDomains",
    );
    set("x-frame-options", "DENY");
    set("x-content-type-options", "nosniff");
    set("referrer-policy", "no-referrer");
    response
}

/// Whether the plane is serving a self-signed certificate (set by
/// `serve`, surfaced as the dashboard banner the spec requires).
static SELF_SIGNED_TLS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn index(State(state): State<SharedWeb>, headers: HeaderMap) -> Html<String> {
    let snapshot = state.actor.snapshot();
    let caller = crate::mgmt::caller(&state, &headers).await;
    let (caller_handle, caller_flags, is_manager) = match &caller {
        Some(caller) => (
            caller.handle.clone(),
            egregore_store::doc::Flags::render(caller.flags),
            caller.flags
                & (egregore_store::doc::Flags::ADMIN
                    | egregore_store::doc::Flags::OWNER
                    | egregore_store::doc::Flags::MASTER)
                != 0,
        ),
        None => (String::new(), String::new(), false),
    };
    let viewer = caller
        .as_ref()
        .map(|c| snapshot.user(&c.handle).cloned().unwrap_or_default())
        .unwrap_or_default();
    let users: Vec<templates::UserRow> = snapshot
        .users
        .values()
        .filter(|record| egregore_store::users::can_view_record(&viewer, record))
        .map(|record| templates::UserRow {
            handle: record.handle.clone(),
            email: record.email.clone(),
            flags: egregore_store::doc::Flags::render(record.flags),
            bot: record.bot,
        })
        .collect();
    let channels: Vec<templates::ChanRow> = snapshot
        .channels
        .values()
        .filter(|channel| egregore_store::users::can_view_channel(&snapshot, &viewer, channel))
        .map(|channel| templates::ChanRow {
            name: channel.dname.clone(),
        })
        .collect();
    let netview = state.netview.lock().await;
    let botrows: Vec<templates::BotRow> = snapshot
        .users
        .values()
        .filter(|record| record.bot)
        .map(|record| match netview.get(&record.handle) {
            Some(live) => templates::BotRow {
                nick: record.handle.clone(),
                state: "UP".to_string(),
                version: live.version.clone(),
                rtt: live
                    .rtt_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "—".to_string()),
            },
            None => templates::BotRow {
                nick: record.handle.clone(),
                state: "down".to_string(),
                version: "—".to_string(),
                rtt: "—".to_string(),
            },
        })
        .collect();
    let audit: Vec<templates::AuditRow> = if is_manager {
        snapshot
            .audit
            .iter()
            .rev()
            .take(20)
            .map(|entry| templates::AuditRow {
                ts: entry.ts,
                actor: entry.actor.clone(),
                action: entry.action.clone(),
                target: entry.target.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let anon_counts = format!(
        "{} user(s) · {} bot(s) · {} channel(s)",
        snapshot.users.len(),
        snapshot.users.values().filter(|u| u.bot).count(),
        snapshot.channels.len(),
    );
    let body = templates::DashboardPage {
        hub_name: state.hub_name.clone(),
        self_signed: SELF_SIGNED_TLS.load(std::sync::atomic::Ordering::Relaxed),
        has_session: caller.is_some(),
        caller_handle,
        caller_flags,
        is_manager,
        users,
        channels,
        audit,
        botrows,
        anon_counts,
    }
    .render()
    .unwrap_or_else(|_| "<html><body>render error</body></html>".to_string());
    Html(body)
}

async fn login_page() -> Html<&'static str> {
    Html(include_str!("../templates/login.html"))
}

#[derive(serde::Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
}

#[derive(serde::Serialize)]
struct LoginResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
}

/// Build the session cookie header value.
fn session_cookie(token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400")
}

fn clear_cookie() -> String {
    format!("{SESSION_COOKIE}=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
}

fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            headers
                .get(header::HeaderName::from_static("x-real-ip"))
                .and_then(|value| value.to_str().ok())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string())
}

pub fn extract_token(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in cookie.split(';') {
        let pair = pair.trim();
        if let Some(token) = pair.strip_prefix(&format!("{SESSION_COOKIE}=")) {
            return Some(token.to_string());
        }
    }
    None
}

async fn api_login(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> Response {
    let ip = client_ip(&headers);
    let snapshot = state.actor.snapshot();
    let mut sessions = state.sessions.lock().await;
    let mut throttle = state.throttle.lock().await;
    let outcome = auth::login(
        &snapshot,
        &mut sessions,
        &mut throttle,
        &request.email,
        &request.password,
        &ip,
        Instant::now(),
    );
    drop((sessions, throttle));
    let now_unix = unix_now();
    match outcome {
        Ok(LoginOk::Session(token)) => {
            let handle = state
                .actor
                .snapshot()
                .user_by_email(&request.email.to_ascii_lowercase())
                .map(|record| record.handle.clone());
            let _ = state
                .actor
                .mutate(Box::new(move |doc: &mut _| {
                    doc.audit(auth::audit_auth(now_unix, "login-ok", &request.email, &ip));
                    Ok(None)
                }))
                .await;
            let mut headers = HeaderMap::new();
            if let Ok(value) = HeaderValue::from_str(&session_cookie(&token)) {
                headers.insert(header::SET_COOKIE, value);
            }
            let body = Json(LoginResponse {
                ok: true,
                error: None,
                handle,
            });
            (StatusCode::OK, headers, body).into_response()
        }
        Err(err) => {
            let message = match &err {
                LoginError::Locked => {
                    let _ = state
                        .actor
                        .mutate(Box::new(move |doc: &mut _| {
                            doc.audit(auth::audit_auth(
                                now_unix,
                                "login-lockout",
                                &request.email,
                                &ip,
                            ));
                            Ok(None)
                        }))
                        .await;
                    err.to_string()
                }
                other => other.to_string(),
            };
            // Uniform status for credential failures.
            let status = match &err {
                LoginError::BadCredentials | LoginError::NoPassword => StatusCode::UNAUTHORIZED,
                LoginError::RateLimitedIp => StatusCode::TOO_MANY_REQUESTS,
                LoginError::Locked => StatusCode::LOCKED,
            };
            (
                status,
                Json(LoginResponse {
                    ok: false,
                    error: Some(message),
                    handle: None,
                }),
            )
                .into_response()
        }
    }
}

async fn api_logout(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_token(&headers) {
        state.sessions.lock().await.remove(&token);
    }
    let mut out = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&clear_cookie()) {
        out.insert(header::SET_COOKIE, value);
    }
    (StatusCode::OK, out, Json(serde_json::json!({"ok": true}))).into_response()
}

#[derive(serde::Serialize)]
struct SessionInfo {
    authenticated: bool,
    handle: Option<String>,
    email: Option<String>,
    sensitive_ok: bool,
}

async fn api_session(State(state): State<SharedWeb>, headers: HeaderMap) -> Json<SessionInfo> {
    match extract_token(&headers) {
        Some(token) => {
            let mut sessions = state.sessions.lock().await;
            match sessions.get(&token, Instant::now()) {
                Some(session) => Json(SessionInfo {
                    authenticated: true,
                    handle: Some(session.handle.clone()),
                    email: Some(session.email.clone()),
                    sensitive_ok: session.sensitive_ok(Instant::now()),
                }),
                None => Json(SessionInfo {
                    authenticated: false,
                    handle: None,
                    email: None,
                    sensitive_ok: false,
                }),
            }
        }
        None => Json(SessionInfo {
            authenticated: false,
            handle: None,
            email: None,
            sensitive_ok: false,
        }),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| dur.as_secs())
        .unwrap_or(0)
}

/// TLS server configuration: configured cert/key pair, or a
/// self-signed certificate generated on first start (flagged by the
/// caller for the UI).
pub enum TlsMaterial {
    Configured {
        cert: Vec<Vec<u8>>,
        key: Vec<Vec<u8>>,
        /// Source paths (cert, key) for mtime-watch hot reload.
        paths: Option<(PathBuf, PathBuf)>,
    },
    SelfSigned {
        cert: Vec<Vec<u8>>,
        key: Vec<Vec<u8>>,
    },
}

/// Build a TLS acceptor (ring provider, TLS 1.2/1.3, h2 + http/1.1
/// ALPN) from raw material.
fn build_acceptor(
    certs: Vec<Vec<u8>>,
    key: Vec<Vec<u8>>,
) -> Result<tokio_rustls::TlsAcceptor, String> {
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("TLS protocol versions: {err}"))?
        .with_no_client_auth()
        .with_single_cert(
            certs
                .into_iter()
                .map(rustls::pki_types::CertificateDer::from)
                .collect::<Vec<_>>(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(
                key.first().cloned().unwrap_or_default().into(),
            ),
        )
        .map_err(|err| format!("TLS config failed: {err}"))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Load TLS material from paths; falls back to a fresh self-signed
/// certificate when the config is absent.
pub fn load_tls(
    cert_path: Option<&std::path::Path>,
    key_path: Option<&std::path::Path>,
    names: &[String],
) -> Result<TlsMaterial, String> {
    if let (Some(cert_path), Some(key_path)) = (cert_path, key_path) {
        let cert_pem = std::fs::read(cert_path)
            .map_err(|err| format!("cannot read TLS cert `{}`: {err}", cert_path.display()))?;
        let key_pem = std::fs::read(key_path)
            .map_err(|err| format!("cannot read TLS key `{}`: {err}", key_path.display()))?;
        let certs: Vec<_> = rustls_pemfile::certs(&mut &cert_pem[..])
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("bad cert PEM: {err}"))?;
        let key = rustls_pemfile::private_key(&mut &key_pem[..])
            .map_err(|err| format!("bad key PEM: {err}"))?
            .ok_or("no private key in key PEM")?;
        return Ok(TlsMaterial::Configured {
            cert: certs.into_iter().map(|c| c.to_vec()).collect(),
            key: vec![key.secret_der().to_vec()],
            paths: Some((cert_path.to_path_buf(), key_path.to_path_buf())),
        });
    }
    // Self-signed fallback (rcgen): first name is the CN/SAN.
    let primary = names
        .first()
        .cloned()
        .unwrap_or_else(|| "egregore.local".to_string());
    let subject_alt_names: Vec<String> = if names.is_empty() {
        vec!["localhost".to_string(), primary]
    } else {
        names.to_vec()
    };
    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|err| format!("cannot generate a self-signed certificate: {err}"))?;
    let cert_der = certified.cert.der().to_vec();
    // Serialize the key to PKCS8 PEM, then re-parse for rustls.
    let key_pem = certified.key_pair.serialize_pem();
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .map_err(|err| format!("cannot parse the generated key: {err}"))?
        .ok_or("generated key missing")?;
    Ok(TlsMaterial::SelfSigned {
        cert: vec![cert_der],
        key: vec![key.secret_der().to_vec()],
    })
}

/// Run the HTTPS listener until `shutdown` fires.
pub async fn serve(
    state: SharedWeb,
    addr: SocketAddr,
    tls: TlsMaterial,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let (acceptor, self_signed, watch_paths) = match tls {
        TlsMaterial::Configured { cert, key, paths } => (build_acceptor(cert, key)?, false, paths),
        TlsMaterial::SelfSigned { cert, key } => (build_acceptor(cert, key)?, true, None),
    };
    SELF_SIGNED_TLS.store(self_signed, std::sync::atomic::Ordering::Relaxed);
    // The acceptor lives behind a shared cell so a renewal (mtime
    // watch) can swap it without dropping live connections.
    let acceptor_cell = Arc::new(tokio::sync::RwLock::new(acceptor));

    let listener = TcpListener::bind(addr)
        .await
        .map_err(|err| format!("cannot bind the web listener on {addr}: {err}"))?;
    if self_signed {
        eprintln!(
            "egregore: web plane on https://{addr} with a SELF-SIGNED \
             certificate — configure web_tls for production"
        );
    } else {
        eprintln!("egregore: web plane on https://{addr}");
    }

    // Hot reload: stat the configured PEMs once a minute; on a
    // changed mtime, rebuild the acceptor. A failed reload keeps
    // serving the previous certificate.
    let mut watcher_shutdown = shutdown.clone();
    let watcher_cell = Arc::clone(&acceptor_cell);
    let watcher = tokio::spawn(async move {
        let Some((cert_path, key_path)) = watch_paths else {
            return;
        };
        let mut seen = mtimes(&cert_path, &key_path);
        loop {
            tokio::select! {
                _ = watcher_shutdown.changed() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
            }
            let now = mtimes(&cert_path, &key_path);
            if now == seen {
                continue;
            }
            seen = now;
            match load_tls(Some(&cert_path), Some(&key_path), &[]) {
                Ok(TlsMaterial::Configured { cert, key, .. }) => match build_acceptor(cert, key) {
                    Ok(acceptor) => {
                        *watcher_cell.write().await = acceptor;
                        eprintln!(
                            "egregore: web TLS reloaded from `{}`/`{}`",
                            cert_path.display(),
                            key_path.display()
                        );
                    }
                    Err(err) => eprintln!(
                        "egregore: web TLS reload failed: {err} (keeping the old certificate)"
                    ),
                },
                Ok(_) => {}
                Err(err) => eprintln!(
                    "egregore: web TLS reload failed: {err} (keeping the old certificate)"
                ),
            }
        }
    });

    let app = router(state);
    loop {
        let accepted = tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => accepted,
        };
        let Ok((socket, _peer)) = accepted else {
            continue;
        };
        let acceptor = acceptor_cell.read().await.clone();
        let app = app.clone();
        tokio::spawn(async move {
            if let Ok(tls_stream) = acceptor.accept(socket).await {
                let io = hyper_util::rt::TokioIo::new(tls_stream);
                let service = hyper::service::service_fn(move |req| {
                    let mut app = app.clone();
                    async move { app.call(req).await }
                });
                // `with_upgrades` is what carries WebSocket 101
                // responses through to the hijacked connection.
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection_with_upgrades(io, service)
                .await;
            }
        });
    }
    watcher.abort();
    Ok(())
}

/// (cert mtime, key mtime) for the hot-reload watcher.
fn mtimes(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> (Option<std::time::SystemTime>, Option<std::time::SystemTime>) {
    let stat = |path: &std::path::Path| {
        std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .ok()
    };
    (stat(cert), stat(key))
}

/// 32 random bytes as a diagnostic id.
pub fn random_id() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    crate::auth::base64url(&bytes)
}

/// Where self-signed TLS material is cached (future persistence).
pub fn self_signed_cache_path(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join("web-selfsigned.json")
}
