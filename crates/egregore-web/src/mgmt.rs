//! Management routes (openspec change `add-web-gui`): RBAC-gated
//! user/channel/settings/audit administration, delegated channel
//! administration, self-service profiles, the enrollment wizard,
//! botnet views, metrics, and the REST surface. Every mutation is
//! audited; refusals are audited too.

use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;

use egregore_store::doc::{Flags, StateDocument};
use egregore_store::share::ShareDelta;
use egregore_store::users;

use crate::auth;
use crate::fleet;
use crate::http::{extract_token, SharedWeb};

/// Per-account hostmask cap (wraith sanity parity).
pub const HOSTMASK_CAP: usize = 20;

// ---------------------------------------------------------------------
// RBAC
// ---------------------------------------------------------------------

/// Who the session is (None = anonymous).
pub struct Caller {
    pub handle: String,
    pub email: String,
    pub flags: u64,
    pub sensitive_ok: bool,
}

/// Resolve the caller from cookies or an API token header.
pub async fn caller(state: &SharedWeb, headers: &HeaderMap) -> Option<Caller> {
    if let Some(token) = headers.get("x-api-token").and_then(|v| v.to_str().ok()) {
        let snapshot = state.actor.snapshot();
        return auth::resolve_api_token(&snapshot, token).and_then(|email| {
            snapshot.user_by_email(&email).map(|record| Caller {
                handle: record.handle.clone(),
                email,
                flags: record.flags,
                sensitive_ok: true,
            })
        });
    }
    let token = extract_token(headers)?;
    let mut sessions = state.sessions.lock().await;
    sessions
        .get(&token, std::time::Instant::now())
        .map(|session| Caller {
            sensitive_ok: session.sensitive_ok(std::time::Instant::now()),
            handle: session.handle.clone(),
            email: session.email.clone(),
            flags: state
                .actor
                .snapshot()
                .user_by_email(&session.email)
                .map(|record| record.flags)
                .unwrap_or(0),
        })
}

/// Refuse with an audit entry (spec: refusals are audited).
pub async fn refuse(state: &SharedWeb, caller: Option<&Caller>, what: &str) -> Response {
    if let Some(caller) = caller {
        audit(
            state,
            "rbac-refused",
            &format!("{what} by {}", caller.handle),
            &caller.email,
        )
        .await;
    }
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"ok": false, "error": "not authorized"})),
    )
        .into_response()
}

async fn audit(state: &SharedWeb, action: &str, target: &str, source: &str) {
    let now = unix_now();
    let action = action.to_string();
    let target = target.to_string();
    let source = source.to_string();
    let _ = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            doc.audit(auth::audit_auth(now, &action, &target, &source));
            Ok(None)
        }))
        .await;
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| dur.as_secs())
        .unwrap_or(0)
}

fn require(flags: u64, wanted: u64) -> bool {
    flags & wanted != 0
}

/// Global masters+ (a/n/m).
const GLOBAL_MANAGER: u64 = Flags::ADMIN | Flags::OWNER | Flags::MASTER;

// ---------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------

pub async fn users_list(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "users list").await;
    };
    if !require(caller.flags, GLOBAL_MANAGER) {
        return refuse(&state, Some(&caller), "users list").await;
    }
    let snapshot = state.actor.snapshot();
    let viewer = snapshot.user(&caller.handle).cloned().unwrap_or_default();
    let list: Vec<serde_json::Value> = snapshot
        .users
        .values()
        .filter(|record| users::can_view_record(&viewer, record))
        .map(|record| {
            serde_json::json!({
                "handle": record.handle,
                "email": record.email,
                "bot": record.bot,
                "flags": Flags::render(record.flags),
                "nicks": record.nicks,
                "hostmasks": record.hostmasks,
                "groups": record.groups,
                "hub_level": record.hub_level,
            })
        })
        .collect();
    Json(serde_json::json!({"ok": true, "users": list})).into_response()
}

pub async fn user_view(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Path(handle): Path<String>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "user view").await;
    };
    let snapshot = state.actor.snapshot();
    let Some(record) = snapshot.user(&handle) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"ok": false, "error": "no such user"})),
        )
            .into_response();
    };
    let viewer = snapshot.user(&caller.handle).cloned().unwrap_or_default();
    if !users::can_view_record(&viewer, record) {
        return refuse(&state, Some(&caller), "user view (level)").await;
    }
    Json(serde_json::json!({
        "ok": true,
        "handle": record.handle,
        "email": record.email,
        "bot": record.bot,
        "flags": Flags::render(record.flags),
        "nicks": record.nicks,
        "hostmasks": record.hostmasks,
        "groups": record.groups,
        "comment": record.comment,
        "laston": record.laston,
        "added": record.added,
        "channels": snapshot.channels.values().filter_map(|channel| {
            channel.chan_users.get(&record.handle).map(|member| {
                serde_json::json!({
                    "channel": channel.dname,
                    "flags": Flags::render(member.flags),
                })
            })
        }).collect::<Vec<_>>(),
    }))
    .into_response()
}

#[derive(serde::Deserialize)]
pub struct UserCreate {
    email: String,
    handle: String,
    password: Option<String>,
    flags: String,
    bot: bool,
}

#[derive(serde::Deserialize)]
pub struct FlagsChange {
    flags: String,
}

pub async fn user_chflags(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Path(handle): Path<String>,
    Json(request): Json<FlagsChange>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "chflags").await;
    };
    if !require(caller.flags, GLOBAL_MANAGER) {
        return refuse(&state, Some(&caller), "chflags").await;
    }
    let (bits, unknown) = Flags::parse(&request.flags);
    if !unknown.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "unknown flag letters"})),
        )
            .into_response();
    }
    let now = unix_now();
    let viewer_handle = caller.handle.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            let viewer = doc.user(&viewer_handle).cloned().unwrap_or_default();
            let flags =
                users::chflags(doc, &viewer, &handle, bits, now).map_err(|err| err.to_string())?;
            Ok(Some(ShareDelta::RecordEntry {
                handle,
                key: "flags".to_string(),
                value: Flags::render(flags),
            }))
        }))
        .await;
    match outcome {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err.to_string()})),
        )
            .into_response(),
    }
}

pub async fn user_delete(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Path(handle): Path<String>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "user delete").await;
    };
    if !require(caller.flags, GLOBAL_MANAGER) {
        return refuse(&state, Some(&caller), "user delete").await;
    }
    let now = unix_now();
    let viewer_handle = caller.handle.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            let viewer = doc.user(&viewer_handle).cloned().unwrap_or_default();
            users::del_user(doc, &viewer, &handle, now).map_err(|err| err.to_string())?;
            Ok(Some(ShareDelta::KillUser { handle }))
        }))
        .await;
    match outcome {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err.to_string()})),
        )
            .into_response(),
    }
}

// The three handlers above need viewer_handle/email/handle/etc. inside
// the boxed closures — implement them as thin wrappers over a shared
// internal helper that owns its captures.

pub async fn user_create(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<UserCreate>,
) -> Response {
    let caller = match caller(&state, &headers).await {
        Some(caller) => caller,
        None => return refuse(&state, None, "user create").await,
    };
    if !require(caller.flags, GLOBAL_MANAGER) {
        return refuse(&state, Some(&caller), "user create").await;
    }
    let UserCreate {
        email,
        handle,
        password,
        flags,
        bot,
    } = request;
    let (bits, unknown) = Flags::parse(&flags);
    if !unknown.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "unknown flag letters"})),
        )
            .into_response();
    }
    if let Some(password) = password.as_deref() {
        if !password.is_empty() && !auth::password_policy_ok(password) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"ok": false, "error": "password fails policy"})),
            )
                .into_response();
        }
    }
    let hash = match password.as_deref() {
        Some(password) if !password.is_empty() => {
            egregore_core::crypto::hash_password(password).ok()
        }
        _ => None,
    };
    let viewer_handle = caller.handle.clone();
    let now = unix_now();
    let new_handle = handle.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            let viewer = doc.user(&viewer_handle).cloned().unwrap_or_default();
            let created = users::add_user(
                doc,
                &viewer,
                users::NewUser {
                    email: &email,
                    handle: &new_handle,
                    password_hash: hash.as_deref(),
                    flags: bits,
                    is_bot: bot,
                    now,
                },
            )
            .map_err(|err| err.to_string())?;
            Ok(Some(ShareDelta::NewUser {
                bot,
                handle: created,
                hostmask: String::new(),
                password: hash.clone().unwrap_or_default(),
                flags: Flags::render(bits),
            }))
        }))
        .await;
    match outcome {
        Ok(()) => {
            audit(&state, "user-create", &handle, &caller.email).await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err.to_string()})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------

pub async fn channels_list(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "channels list").await;
    };
    let snapshot = state.actor.snapshot();
    let viewer = snapshot.user(&caller.handle).cloned().unwrap_or_default();
    let list: Vec<serde_json::Value> = snapshot
        .channels
        .values()
        .filter(|channel| users::can_view_channel(&snapshot, &viewer, channel))
        .map(|channel| {
            serde_json::json!({
                "name": channel.dname,
                "private": users::channel_is_private(channel),
                "settings": channel.settings,
                "masks": channel.masks.len(),
                "members": channel.chan_users.len(),
                "groups": channel.groups,
            })
        })
        .collect();
    Json(serde_json::json!({"ok": true, "channels": list})).into_response()
}

#[derive(serde::Deserialize)]
pub struct ChannelCreate {
    name: String,
}

pub async fn channel_create(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<ChannelCreate>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "channel create").await;
    };
    if !require(caller.flags, GLOBAL_MANAGER) {
        return refuse(&state, Some(&caller), "channel create").await;
    }
    let name = request.name.trim().to_string();
    if !name.starts_with('#') || name.len() < 2 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "channel names start with #"})),
        )
            .into_response();
    }
    let now = unix_now();
    let viewer = caller.handle.clone();
    let closure_name = name.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            let key = StateDocument::channel_key(&closure_name);
            if doc.channels.contains_key(&key) {
                return Err("channel already exists".to_string());
            }
            doc.upsert_channel(egregore_store::doc::Channel {
                key,
                dname: closure_name.clone(),
                added_by: (viewer.clone(), now),
                ..Default::default()
            });
            Ok(None)
        }))
        .await;
    match outcome {
        Ok(()) => {
            audit(&state, "channel-create", &name, &caller.email).await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err})),
        )
            .into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct ChannelSettingRequest {
    key: String,
    value: String,
}

/// Channel settings with validation (delegated: channel ops may edit
/// settings of channels they op; global managers anywhere).
pub async fn channel_setting(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Path(chan): Path<String>,
    Json(request): Json<ChannelSettingRequest>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "channel setting").await;
    };
    let snapshot = state.actor.snapshot();
    let Some(channel) = snapshot
        .channels
        .get(&StateDocument::channel_key(&chan))
        .cloned()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"ok": false, "error": "no such channel"})),
        )
            .into_response();
    };
    let global = require(caller.flags, GLOBAL_MANAGER);
    let channel_op = channel
        .chan_users
        .get(&caller.handle)
        .map(|m| users::channel_level(m.flags) >= 1)
        .unwrap_or(false);
    if !global && !channel_op {
        return refuse(&state, Some(&caller), "channel setting").await;
    }
    // Validate known numeric settings.
    for numeric in ["flood-chan", "flood-time", "deop-thresh", "ban-time"] {
        if request.key == numeric && request.value.parse::<u32>().is_err() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"ok": false, "error": format!("{} must be numeric", numeric)})),
            )
                .into_response();
        }
    }
    let key = StateDocument::channel_key(&chan);
    let setting = (request.key.clone(), request.value.clone());
    let dname = chan.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            if let Some(channel) = doc.channels.get_mut(&key) {
                channel.settings.insert(setting.0, setting.1);
                Ok(None)
            } else {
                Err("channel vanished".to_string())
            }
        }))
        .await;
    match outcome {
        Ok(()) => {
            audit(
                &state,
                "channel-setting",
                &format!("{dname}:{}", request.key),
                &caller.email,
            )
            .await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err})),
        )
            .into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct ChanGrant {
    handle: String,
    flags: String,
}

/// Delegated channel administration: grant per-channel flags within
/// the delegation ceiling (ops grant only bits they hold there, only
/// to members-below-them or new users; never global flags).
pub async fn channel_grant(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Path(chan): Path<String>,
    Json(request): Json<ChanGrant>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "channel grant").await;
    };
    let (bits, unknown) = Flags::parse(&request.flags);
    if !unknown.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "unknown flag letters"})),
        )
            .into_response();
    }
    let viewer = caller.handle.clone();
    let chan_key = StateDocument::channel_key(&chan);
    let now = unix_now();
    let handle = request.handle.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            let viewer = doc.user(&viewer).cloned().unwrap_or_default();
            users::chchan_flags(doc, &viewer, &handle, &chan_key, bits, now)
                .map_err(|err| err.to_string())?;
            Ok(Some(ShareDelta::AddChanAccess {
                handle,
                chan: chan_key,
                flags: Flags::render(bits),
            }))
        }))
        .await;
    match outcome {
        Ok(()) => {
            audit(
                &state,
                "channel-grant",
                &format!("{chan}:{} {}", request.handle, request.flags),
                &caller.email,
            )
            .await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err.to_string()})),
        )
            .into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct ChanUserAdd {
    email: String,
    /// Defaults to the e-mail local part when creating an account.
    handle: Option<String>,
    /// Omitted → a one-time password is generated and returned once.
    password: Option<String>,
    /// Per-channel flag letters (ceiling-enforced against the
    /// grantor's own channel flags).
    flags: String,
}

/// Delegated channel administration: a channel op adds a scoped
/// account to a channel they op — creating the account (e-mail +
/// one-time password, zero global flags) or granting an existing
/// one. The per-channel grant runs through the same delegation
/// ceiling as `/grant`; no global flags can ever be set here.
pub async fn channel_user_add(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Path(chan): Path<String>,
    Json(request): Json<ChanUserAdd>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "channel user add").await;
    };
    let email = request.email.trim().to_ascii_lowercase();
    if !users::valid_email(&email) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "bad e-mail"})),
        )
            .into_response();
    }
    let (bits, unknown) = Flags::parse(&request.flags);
    if !unknown.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "unknown flag letters"})),
        )
            .into_response();
    }
    let chan_key = StateDocument::channel_key(&chan);
    let viewer_handle = caller.handle.clone();
    let now = unix_now();
    let existing = state.actor.snapshot().user_by_email(&email).is_some();
    // Passwords only ever apply to freshly created accounts: a
    // channel op must not be able to reset an existing account's
    // password (that would be account takeover).
    let (password, generated) = if existing {
        (String::new(), false)
    } else {
        match request.password.as_deref() {
            Some(p) if !p.is_empty() => {
                if !auth::password_policy_ok(p) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"ok": false, "error": "password fails policy"})),
                    )
                        .into_response();
                }
                (p.to_string(), false)
            }
            _ => (auth::generate_password().to_string(), true),
        }
    };
    let created_handle = if existing {
        // Grant an existing account the channel flags.
        let handle = state
            .actor
            .snapshot()
            .user_by_email(&email)
            .map(|record| record.handle.clone())
            .unwrap_or_default();
        let closure_handle = handle.clone();
        let grant_viewer = viewer_handle.clone();
        let grant_key = chan_key.clone();
        let outcome = state
            .actor
            .mutate(Box::new(move |doc: &mut StateDocument| {
                let viewer = doc.user(&grant_viewer).cloned().unwrap_or_default();
                users::chchan_flags(doc, &viewer, &closure_handle, &grant_key, bits, now)
                    .map_err(|err| err.to_string())?;
                Ok(Some(ShareDelta::AddChanAccess {
                    handle: closure_handle,
                    chan: grant_key,
                    flags: Flags::render(bits),
                }))
            }))
            .await;
        match outcome {
            Ok(()) => None,
            Err(err) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({"ok": false, "error": err})),
                )
                    .into_response()
            }
        }
    } else {
        // Create the scoped account: zero global flags, non-bot.
        let handle = request
            .handle
            .clone()
            .unwrap_or_else(|| email.split('@').next().unwrap_or_default().to_string());
        let hash = match egregore_core::crypto::hash_password(&password) {
            Ok(hash) => hash,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"ok": false, "error": err.to_string()})),
                )
                    .into_response()
            }
        };
        let create_viewer = viewer_handle.clone();
        let closure_handle = handle.clone();
        let create_email = email.clone();
        let outcome = state
            .actor
            .mutate(Box::new(move |doc: &mut StateDocument| {
                let viewer = doc.user(&create_viewer).cloned().unwrap_or_default();
                users::add_user(
                    doc,
                    &viewer,
                    users::NewUser {
                        email: &create_email,
                        handle: &closure_handle,
                        password_hash: Some(hash.as_str()),
                        flags: 0,
                        is_bot: false,
                        now,
                    },
                )
                .map_err(|err| err.to_string())?;
                Ok(Some(ShareDelta::NewUser {
                    bot: false,
                    handle: closure_handle.clone(),
                    hostmask: String::new(),
                    password: hash.to_string(),
                    flags: Flags::render(0),
                }))
            }))
            .await;
        match outcome {
            Ok(()) => Some(handle),
            Err(err) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({"ok": false, "error": err})),
                )
                    .into_response()
            }
        }
    };
    // Channel flags for a freshly created account (second delta —
    // the create step above is independently replicable).
    if let Some(handle) = created_handle.as_deref() {
        let grant_viewer = viewer_handle;
        let closure_handle = handle.to_string();
        let grant_key = chan_key;
        let outcome = state
            .actor
            .mutate(Box::new(move |doc: &mut StateDocument| {
                let viewer = doc.user(&grant_viewer).cloned().unwrap_or_default();
                users::chchan_flags(doc, &viewer, &closure_handle, &grant_key, bits, now)
                    .map_err(|err| err.to_string())?;
                Ok(Some(ShareDelta::AddChanAccess {
                    handle: closure_handle,
                    chan: grant_key,
                    flags: Flags::render(bits),
                }))
            }))
            .await;
        if let Err(err) = outcome {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"ok": false, "error": err})),
            )
                .into_response();
        }
    }
    audit(
        &state,
        "channel-user-add",
        &format!("{chan}:{email} {}", request.flags),
        &caller.email,
    )
    .await;
    let mut body = serde_json::json!({
        "ok": true,
        "created": created_handle.is_some(),
        "flags": Flags::render(bits),
    });
    if generated {
        // Shown exactly once, never persisted in the audit log.
        if let Some(object) = body.as_object_mut() {
            object.insert("one_time_password".to_string(), serde_json::json!(password));
        }
    }
    Json(body).into_response()
}

// ---------------------------------------------------------------------
// Self-service profile
// ---------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct PasswordChange {
    current: String,
    new: String,
}

pub async fn profile_password(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<PasswordChange>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "password change").await;
    };
    if !auth::password_policy_ok(&request.new) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "new password fails policy"})),
        )
            .into_response();
    }
    let snapshot = state.actor.snapshot();
    let Some(record) = snapshot.user_by_email(&caller.email).cloned() else {
        return refuse(&state, Some(&caller), "password change (missing record)").await;
    };
    let ok = record
        .password_hash
        .as_ref()
        .map(|hash| egregore_core::crypto::verify_password(&request.current, hash).unwrap_or(false))
        .unwrap_or(false);
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok": false, "error": "current password wrong"})),
        )
            .into_response();
    }
    let new_hash = match egregore_core::crypto::hash_password(&request.new) {
        Ok(hash) => hash,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"ok": false, "error": err.to_string()})),
            )
                .into_response()
        }
    };
    let email = caller.email.clone();
    let handle = record.handle.clone();
    let now = unix_now();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            if let Some(record) = doc.users.get_mut(&handle) {
                record.password_hash = Some(new_hash);
                record.modified = Some((now, handle.clone()));
            }
            Ok(None)
        }))
        .await;
    match outcome {
        Ok(()) => {
            audit(&state, "password-change", &email, &email).await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "error": err.to_string()})),
        )
            .into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct NickRequest {
    nick: String,
}

pub async fn profile_add_nick(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<NickRequest>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "nick add").await;
    };
    let nick = request.nick.trim().to_string();
    if nick.is_empty() || nick.len() > 30 || nick.chars().any(|c| c.is_whitespace()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "bad nick"})),
        )
            .into_response();
    }
    let email = caller.email.clone();
    let now = unix_now();
    let closure_nick = nick.clone();
    let closure_email = email.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            // Uniqueness across accounts.
            for record in doc.users.values() {
                if record
                    .nicks
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&closure_nick))
                {
                    return Err(format!("nick `{closure_nick}` is already registered"));
                }
            }
            if let Some(record) = doc.user_by_email_mut(&closure_email) {
                record.add_nick(&closure_nick);
                record.modified = Some((now, record.handle.clone()));
            }
            Ok(None)
        }))
        .await;
    match outcome {
        Ok(()) => {
            audit(&state, "nick-add", &nick, &email).await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err})),
        )
            .into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct HostmaskRequest {
    hostmask: String,
}

pub async fn profile_add_hostmask(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<HostmaskRequest>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "hostmask add").await;
    };
    let viewer = caller.handle.clone();
    let hostmask = request.hostmask.trim().to_string();
    // wraith sanity: needs a `!` and `@` unless it is a bare CIDR.
    let is_cidr = hostmask.contains('/');
    if !is_cidr && (!hostmask.contains('!') || !hostmask.contains('@')) {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({"ok": false, "error": "hostmasks are nick!user@host (or CIDR)"}),
            ),
        )
            .into_response();
    }
    if hostmask.contains(' ') {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "no spaces in hostmasks"})),
        )
            .into_response();
    }
    let now = unix_now();
    let closure_hostmask = hostmask.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            let viewer = doc.user(&viewer).cloned().unwrap_or_default();
            // Per-account cap.
            if let Some(record) = doc.user_by_email(&viewer.email) {
                if record.hostmasks.len() >= HOSTMASK_CAP {
                    return Err(format!("hostmask cap reached ({HOSTMASK_CAP})"));
                }
            }
            users::add_hostmask(doc, &viewer, &viewer.handle, &closure_hostmask, now)
                .map_err(|err| err.to_string())?;
            Ok(Some(ShareDelta::AddHost {
                handle: viewer.handle.clone(),
                host: closure_hostmask,
            }))
        }))
        .await;
    match outcome {
        Ok(()) => {
            audit(&state, "hostmask-add", &hostmask, &caller.email).await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err.to_string()})),
        )
            .into_response(),
    }
}

/// Unregister one of the caller's own nicks (self-service).
pub async fn profile_remove_nick(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<NickRequest>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "nick remove").await;
    };
    let nick = request.nick.trim().to_string();
    if nick.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "bad nick"})),
        )
            .into_response();
    }
    let email = caller.email.clone();
    let closure_nick = nick.clone();
    let closure_email = email.clone();
    let now = unix_now();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            let Some(record) = doc.user_by_email_mut(&closure_email) else {
                return Err("no such account".to_string());
            };
            let before = record.nicks.len();
            record
                .nicks
                .retain(|n| !n.eq_ignore_ascii_case(&closure_nick));
            if record.nicks.len() == before {
                return Err(format!("nick `{closure_nick}` is not registered"));
            }
            record.modified = Some((now, record.handle.clone()));
            // Nicks replicate as a record entry (wraith `s c` key).
            Ok(Some(ShareDelta::RecordEntry {
                handle: record.handle.clone(),
                key: "nicks".to_string(),
                value: record.nicks.join(","),
            }))
        }))
        .await;
    match outcome {
        Ok(()) => {
            audit(&state, "nick-remove", &nick, &email).await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err})),
        )
            .into_response(),
    }
}

/// Remove one of the caller's own hostmasks (self-service; the
/// account keeps e-mail/password authentication).
pub async fn profile_remove_hostmask(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<HostmaskRequest>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "hostmask remove").await;
    };
    let hostmask = request.hostmask.trim().to_string();
    if hostmask.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "bad hostmask"})),
        )
            .into_response();
    }
    let email = caller.email.clone();
    let closure_hostmask = hostmask.clone();
    let closure_email = email.clone();
    let now = unix_now();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            let Some(record) = doc.user_by_email_mut(&closure_email) else {
                return Err("no such account".to_string());
            };
            let before = record.hostmasks.len();
            record
                .hostmasks
                .retain(|h| !h.eq_ignore_ascii_case(&closure_hostmask));
            if record.hostmasks.len() == before {
                return Err(format!("hostmask `{closure_hostmask}` is not registered"));
            }
            let handle = record.handle.clone();
            record.modified = Some((now, handle.clone()));
            Ok(Some(ShareDelta::DelHost {
                handle,
                host: closure_hostmask,
            }))
        }))
        .await;
    match outcome {
        Ok(()) => {
            audit(&state, "hostmask-remove", &hostmask, &email).await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"ok": false, "error": err})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------
// Audit viewer
// ---------------------------------------------------------------------

pub async fn audit_list(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "audit list").await;
    };
    // Same class as the user list — the audit exposes e-mail
    // addresses and account activity.
    if !require(caller.flags, GLOBAL_MANAGER) {
        return refuse(&state, Some(&caller), "audit list").await;
    }
    let snapshot = state.actor.snapshot();
    let tail: Vec<&egregore_store::doc::AuditEntry> =
        snapshot.audit.iter().rev().take(200).collect();
    Json(serde_json::json!({
        "ok": true,
        "entries": tail.into_iter().map(|entry| serde_json::json!({
            "ts": entry.ts,
            "actor": entry.actor,
            "action": entry.action,
            "target": entry.target,
            "source": entry.source,
        })).collect::<Vec<_>>(),
    }))
    .into_response()
}

// ---------------------------------------------------------------------
// Botnet views + metrics
// ---------------------------------------------------------------------

pub async fn bots_view(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "bots view").await;
    };
    if !require(caller.flags, Flags::PARTY | GLOBAL_MANAGER) {
        return refuse(&state, Some(&caller), "bots view").await;
    }
    let snapshot = state.actor.snapshot();
    let netview = state.netview.lock().await;
    let bots: Vec<serde_json::Value> = snapshot
        .users
        .values()
        .filter(|record| record.bot)
        .map(|record| {
            let live = netview.get(&record.handle);
            serde_json::json!({
                "handle": record.handle,
                "linked": live.is_some(),
                "version": live.map(|l| l.version.clone()).unwrap_or_default(),
                "rtt_ms": live.map(|l| l.rtt_ms),
                "groups": record.groups,
                "hub_level": record.hub_level,
                "uplink": record.uplink,
            })
        })
        .collect();
    Json(serde_json::json!({"ok": true, "bots": bots})).into_response()
}

/// Text-format metrics: the full registry when `metrics_enabled`
/// is set (public scrape, §14 flag-gating); otherwise the basic
/// series behind the admin gate as before.
pub async fn metrics(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    if state.metrics_enabled {
        let mut out = String::new();
        out.push_str(&basic_metrics(&state).await);
        out.push_str(&state.metrics.render());
        return (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            out,
        )
            .into_response();
    }
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "metrics").await;
    };
    if !require(caller.flags, Flags::ADMIN | Flags::OWNER | Flags::MASTER) {
        return refuse(&state, Some(&caller), "metrics").await;
    }
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        basic_metrics(&state).await,
    )
        .into_response()
}

/// The basic fleet/state series (both metrics paths share them).
async fn basic_metrics(state: &SharedWeb) -> String {
    let snapshot = state.actor.snapshot();
    let netview = state.netview.lock().await;
    let linked = netview.len();
    let bots = snapshot.users.values().filter(|record| record.bot).count();
    let audit_len = snapshot.audit.len();
    let mut out = String::new();
    out.push_str("# TYPE egregore_bots_total gauge\n");
    out.push_str(&format!("egregore_bots_total {bots}\n"));
    out.push_str("# TYPE egregore_bots_linked gauge\n");
    out.push_str(&format!("egregore_bots_linked {linked}\n"));
    out.push_str("# TYPE egregore_users_total gauge\n");
    out.push_str(&format!("egregore_users_total {}\n", snapshot.users.len()));
    out.push_str("# TYPE egregore_channels_total gauge\n");
    out.push_str(&format!(
        "egregore_channels_total {}\n",
        snapshot.channels.len()
    ));
    out.push_str("# TYPE egregore_audit_entries gauge\n");
    out.push_str(&format!("egregore_audit_entries {audit_len}\n"));
    out.push_str("# TYPE egregore_sessions_active gauge\n");
    let sessions = state.sessions.lock().await.len();
    out.push_str(&format!("egregore_sessions_active {sessions}\n"));
    // Role assignments: per-user access flags (the role bits) and the
    // bot flag (BTreeMap iteration is already sorted).
    out.push_str("# TYPE egregore_user_flags gauge\n");
    for (handle, record) in snapshot.users.iter() {
        let escaped = handle.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str(&format!(
            "egregore_user_flags{{handle=\"{escaped}\", bot=\"{}\"}} {}\n",
            record.bot, record.flags
        ));
    }
    for (nick, live) in netview.iter() {
        if let Some(rtt) = live.rtt_ms {
            out.push_str(&format!(
                "egregore_bot_rtt_milliseconds{{bot=\"{nick}\"}} {rtt}\n"
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------
// Fleet commands (REST)
// ---------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct FleetCommand {
    target: String,
    command: String,
    /// Explicit opt-in for dangerous commands.
    confirm_dangerous: Option<bool>,
}

pub async fn fleet_command(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<FleetCommand>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "fleet command").await;
    };
    if !require(caller.flags, Flags::ADMIN | Flags::OWNER | Flags::MASTER) {
        return refuse(&state, Some(&caller), "fleet command").await;
    }
    if fleet::is_dangerous(&request.command) && request.confirm_dangerous != Some(true) {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "ok": false,
                "error": "dangerous command — resend with confirm_dangerous=true"
            })),
        )
            .into_response();
    }
    let target = match fleet::parse_target(&request.target) {
        Ok(target) => target,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"ok": false, "error": err})),
            )
                .into_response()
        }
    };
    let snapshot = state.actor.snapshot();
    let linked: std::collections::HashSet<String> =
        state.netview.lock().await.keys().cloned().collect();
    let bots = fleet::resolve_target(&snapshot, &target, &linked);
    if bots.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"ok": false, "error": "target resolves to no linked bot"})),
        )
            .into_response();
    }
    // Send `rc` frames via the tandem hub.
    let origin = format!("web:{}", caller.handle);
    let mut sent: u64 = 0;
    for bot in &bots {
        let frame = egregore_botnet::codec::Frame::from_args(
            "rc",
            vec![
                format!("{origin}@hub"),
                format!("cmd@{bot}"),
                request.command.clone(),
            ],
        );
        if state.tandem.send_to(bot, frame).await.is_ok() {
            sent = sent.saturating_add(1);
        }
    }
    audit(
        &state,
        "fleet-command",
        &format!("{}`{}`", request.target, request.command),
        &caller.email,
    )
    .await;
    Json(serde_json::json!({"ok": true, "sent": sent, "bots": bots})).into_response()
}

// ---------------------------------------------------------------------
// Fleet updates (§14)
// ---------------------------------------------------------------------

/// A decoded deploy job for the hub engine channel.
#[derive(Debug, Clone)]
pub struct DeployJob {
    pub artifact: Vec<u8>,
    pub sig: String,
    pub version: String,
    pub force: bool,
    pub target: String,
}

/// A bare fleet target (rollback).
#[derive(serde::Deserialize)]
pub struct FleetTarget {
    pub target: String,
}

/// One deploy request from the web surface (the hub engine verifies
/// against the pinned release key, stores, and offers).
#[derive(Debug, serde::Deserialize)]
pub struct DeployRequest {
    /// Artifact bytes (base64).
    pub artifact_b64: String,
    /// Detached Ed25519 signature (hex).
    pub sig: String,
    /// Artifact version string (numeric = buildts).
    pub version: String,
    /// Re-offer even when a bot's buildts is not older.
    #[serde(default)]
    pub force: bool,
    /// Bot nick or `*` for every eligible linked bot.
    #[serde(default = "default_deploy_target")]
    pub target: String,
}

fn default_deploy_target() -> String {
    "*".to_string()
}

fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    // Standard alphabet, padded.
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for byte in text.bytes() {
        if byte == b'=' || byte == b'\n' || byte == b'\r' {
            continue;
        }
        let value = TABLE
            .iter()
            .position(|c| *c == byte)
            .ok_or_else(|| "artifact_b64 is not valid base64".to_string())?;
        acc = (acc << 6) | u32::try_from(value).unwrap_or(0);
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap_or(0));
        }
    }
    Ok(out)
}

pub async fn fleet_deploy(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<DeployRequest>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "fleet deploy").await;
    };
    if !require(caller.flags, Flags::ADMIN | Flags::OWNER | Flags::MASTER) {
        return refuse(&state, Some(&caller), "fleet deploy").await;
    }
    let artifact = match b64_decode(&request.artifact_b64) {
        Ok(bytes) => bytes,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"ok": false, "error": err})),
            )
                .into_response()
        }
    };
    if artifact.is_empty() || request.sig.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "artifact and sig are both required"
            })),
        )
            .into_response();
    }
    let artifact_len = artifact.len();
    // Transfer accounting (rx): the artifact upload as received.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    state.traffic.record(
        egregore_observability::traffic::TrafficClass::Transfer,
        egregore_observability::traffic::Dir::Rx,
        u64::try_from(artifact_len).unwrap_or(0),
        now,
    );
    let sent = state
        .deploy
        .send(DeployJob {
            artifact,
            sig: request.sig.trim().to_string(),
            version: request.version.clone(),
            force: request.force,
            target: request.target.clone(),
        })
        .await
        .is_ok();
    audit(
        &state,
        "fleet-deploy",
        &format!("{}→{}", request.version, request.target),
        &caller.email,
    )
    .await;
    Json(serde_json::json!({
        "ok": sent,
        "version": request.version,
        "target": request.target,
        "force": request.force,
        "artifact_bytes": artifact_len,
        "note": "verification happens hub-side against the pinned release key; watch the console for results"
    }))
    .into_response()
}

pub async fn fleet_rollback(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<FleetTarget>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "fleet rollback").await;
    };
    if !require(caller.flags, Flags::ADMIN | Flags::OWNER | Flags::MASTER) {
        return refuse(&state, Some(&caller), "fleet rollback").await;
    }
    // Fleet rollback rides the rc channel (`rollback` command).
    let Ok(target) = fleet::parse_target(&request.target) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "bad target"})),
        )
            .into_response();
    };
    let snapshot = state.actor.snapshot();
    let linked: std::collections::HashSet<String> =
        state.netview.lock().await.keys().cloned().collect();
    let bots = fleet::resolve_target(&snapshot, &target, &linked);
    if bots.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"ok": false, "error": "target resolves to no linked bot"})),
        )
            .into_response();
    }
    let origin = format!("web:{}", caller.handle);
    let mut sent: u64 = 0;
    for bot in &bots {
        let frame = egregore_botnet::codec::Frame::from_args(
            "rc",
            vec![
                format!("{origin}@hub"),
                format!("cmd@{bot}"),
                "rollback".to_string(),
            ],
        );
        if state.tandem.send_to(bot, frame).await.is_ok() {
            sent = sent.saturating_add(1);
        }
    }
    audit(&state, "fleet-rollback", &request.target, &caller.email).await;
    Json(serde_json::json!({"ok": true, "sent": sent, "bots": bots})).into_response()
}

/// The version matrix: bot × version × buildts × rtt (partial
/// deployments visible).
pub async fn fleet_versions(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "fleet versions").await;
    };
    if !require(caller.flags, GLOBAL_MANAGER) {
        return refuse(&state, Some(&caller), "fleet versions").await;
    }
    let view = state.netview.lock().await;
    let mut rows: Vec<serde_json::Value> = view
        .iter()
        .map(|(nick, live)| {
            // version strings are "{buildts}/{commit}".
            let (buildts, commit) = live
                .version
                .split_once('/')
                .map(|(b, c)| (b.to_string(), c.to_string()))
                .unwrap_or((live.version.clone(), "?".to_string()));
            serde_json::json!({
                "bot": nick,
                "buildts": buildts,
                "commit": commit,
                "version": live.version,
                "rtt_ms": live.rtt_ms,
            })
        })
        .collect();
    rows.sort_by(|a, b| {
        a.get("bot")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("bot").and_then(|v| v.as_str()).unwrap_or(""))
    });
    Json(serde_json::json!({"ok": true, "bots": rows, "linked": rows.len()})).into_response()
}

/// Set the caller's console-class subscription (letters).
#[derive(serde::Deserialize)]
pub struct ConsoleFlagsRequest {
    /// Class letters, e.g. "mjke" (wraith console flags parity).
    pub flags: String,
}

pub async fn profile_console_flags(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<ConsoleFlagsRequest>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "console flags").await;
    };
    let Some(set) = egregore_observability::classes::ClassSet::from_letters(&request.flags) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "flags must contain at least one valid class letter"
            })),
        )
            .into_response();
    };
    let handle = caller.handle.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            if let Some(record) = doc.users.get_mut(&handle) {
                record
                    .set
                    .insert("console-flags".to_string(), set.letters());
            }
            Ok(None)
        }))
        .await;
    if let Err(reason) = outcome {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "error": reason})),
        )
            .into_response();
    }
    audit(&state, "console-flags", &set.letters(), &caller.email).await;
    Json(serde_json::json!({"ok": true, "flags": set.letters()})).into_response()
}

// ---------------------------------------------------------------------
// Observability (§14): metrics + debug surfaces
// ---------------------------------------------------------------------

async fn debug_gate(state: &SharedWeb, headers: &HeaderMap, what: &str) -> Option<Response> {
    let caller = caller(state, headers).await;
    let Some(caller) = caller else {
        return Some(refuse(state, None, what).await);
    };
    if !require(caller.flags, GLOBAL_MANAGER) {
        return Some(refuse(state, Some(&caller), what).await);
    }
    None
}

pub async fn debug_timers(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    if let Some(refused) = debug_gate(&state, &headers, "debug timers").await {
        return refused;
    }
    let rows: Vec<serde_json::Value> = state
        .timers
        .snapshot()
        .into_iter()
        .map(|(name, interval, age)| {
            serde_json::json!({"name": name, "interval_s": interval, "age_s": age})
        })
        .collect();
    Json(serde_json::json!({"ok": true, "timers": rows})).into_response()
}

pub async fn debug_connections(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    if let Some(refused) = debug_gate(&state, &headers, "debug connections").await {
        return refused;
    }
    let view = state.netview.lock().await;
    // Botnet fake-message counters (wraith parity): cumulative
    // spoofed-origin frames per link nick.
    let fakes = match state.fake_counts.lock() {
        Ok(counts) => counts.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    let fake_total = fakes
        .values()
        .fold(0u64, |sum, count| sum.saturating_add(*count));
    let rows: Vec<serde_json::Value> = view
        .iter()
        .map(|(nick, live)| {
            serde_json::json!({
                "bot": nick,
                "version": live.version,
                "rtt_ms": live.rtt_ms,
                "state": "up",
                "fake_messages": fakes.get(nick.as_str()).copied().unwrap_or(0),
            })
        })
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "hub": {"name": state.hub_name, "ssh_port": state.hub_port},
        "connections": rows,
        "fake_messages_total": fake_total,
    }))
    .into_response()
}

pub async fn debug_dns(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    if let Some(refused) = debug_gate(&state, &headers, "debug dns").await {
        return refused;
    }
    let (rows, (total, hits)) = state.dns.snapshot();
    Json(serde_json::json!({
        "ok": true,
        "lookups": total,
        "cache_hits": hits,
        "entries": rows.into_iter().map(|(host, age, hits)| {
            serde_json::json!({"host": host, "age_s": age, "hits": hits})
        }).collect::<Vec<_>>(),
    }))
    .into_response()
}

pub async fn debug_dns_flush(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    if let Some(refused) = debug_gate(&state, &headers, "debug dns flush").await {
        return refused;
    }
    let flushed = state.dns.flush();
    audit(&state, "dns-flush", &format!("{flushed} entries"), "debug").await;
    Json(serde_json::json!({"ok": true, "flushed": flushed})).into_response()
}

/// Traffic accounting snapshot (today/lifetime per class × dir).
pub async fn debug_traffic(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    if let Some(refused) = debug_gate(&state, &headers, "debug traffic").await {
        return refused;
    }
    let rows: Vec<serde_json::Value> = state
        .traffic
        .snapshot()
        .into_iter()
        .map(|(class, dir, today, lifetime)| {
            serde_json::json!({
                "class": class.name(),
                "dir": dir.name(),
                "today": today,
                "today_h": egregore_observability::traffic::format_bytes(today),
                "lifetime": lifetime,
                "lifetime_h": egregore_observability::traffic::format_bytes(lifetime),
            })
        })
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "traffic": rows,
        // Leaf-plane IRC traffic (leaves own the IRC connections):
        // forwarded via lo into the registry with today/lifetime
        // scopes maintained leaf-side.
        "leaf_traffic": state
            .metrics
            .series("leaf_traffic_bytes")
            .into_iter()
            .map(|(labels, value)| {
                let label = |key: &str| {
                    labels
                        .iter()
                        .find(|(k, _)| k == key)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                };
                serde_json::json!({
                    "bot": label("bot"),
                    "class": label("class"),
                    "dir": label("dir"),
                    "scope": label("scope"),
                    "bytes": value,
                    "bytes_h": egregore_observability::traffic::format_bytes(value),
                })
            })
            .collect::<Vec<_>>(),
    }))
    .into_response()
}

// ---------------------------------------------------------------------
// Enrollment wizard
// ---------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct EnrollRequest {
    handle: String,
    nicks: Vec<String>,
    /// Vhost stamped into every generated bot entry (wraith
    /// convention: leading `+` = IPv6).
    vhost: Option<String>,
    /// Per-nick overrides (win over `vhost`).
    #[serde(default)]
    vhost_by_nick: std::collections::BTreeMap<String, String>,
}

pub async fn enroll_wizard(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    Json(request): Json<EnrollRequest>,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "enroll").await;
    };
    if !require(caller.flags, Flags::ADMIN | Flags::OWNER | Flags::MASTER) {
        return refuse(&state, Some(&caller), "enroll").await;
    }
    if request.nicks.is_empty() || request.nicks.iter().any(|nick| nick.is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "at least one nick is required"})),
        )
            .into_response();
    }
    // Keypair + hostkey.
    let leaf_key = egregore_ssh::hostkey::generate();
    let hostkey = match egregore_ssh::hostkey::load_or_generate(&state.hostkey_path) {
        Ok(key) => key,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"ok": false, "error": format!("hub hostkey: {err}")})),
            )
                .into_response()
        }
    };
    let hostkey_b64 = egregore_ssh::hostkey::public_key_base64(&hostkey);
    // authorized_keys append.
    if let Err(err) = egregore_ssh::authorized_keys::append(
        &state.authorized_keys_path,
        leaf_key.public_key(),
        &request.handle,
    ) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "error": format!("authorized_keys: {err}")})),
        )
            .into_response();
    }
    // Bot records.
    let now = unix_now();
    let nicks = request.nicks.clone();
    let outcome = state
        .actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            for nick in &nicks {
                users::ensure_bot_record(doc, nick, now);
            }
            Ok(None)
        }))
        .await;
    if let Err(err) = outcome {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "error": err})),
        )
            .into_response();
    }
    audit(&state, "enroll", &request.handle, &caller.email).await;
    // The complete leaf config (privkey inline; the operator ships the
    // file with 0600).
    let key_pem = leaf_key
        .to_openssh(egregore_ssh::russh::keys::ssh_key::LineEnding::LF)
        .unwrap_or_default();
    let config = serde_json::json!({
        "handle": request.handle,
        "privkey": key_pem.as_str(),
        "hubs": [{
            "host": state.hub_host,
            "port": state.hub_port,
            "hostkey": hostkey_b64,
        }],
        "servers": [],
        "bots": request.nicks.iter()
            .map(|nick| {
                let vhost = request
                    .vhost_by_nick
                    .get(nick)
                    .or(request.vhost.as_ref());
                match vhost {
                    Some(vhost) => serde_json::json!({"nick": nick, "host": vhost}),
                    None => serde_json::json!({"nick": nick}),
                }
            })
            .collect::<Vec<_>>(),
    });
    Json(serde_json::json!({
        "ok": true,
        "leaf_config": config,
        "note": "write the config to a 0600 file on the leaf and run \
                 `egregore -c <file>`; it links, syncs state, and joins \
                 the net",
    }))
    .into_response()
}

// ---------------------------------------------------------------------
// WebSocket console
// ---------------------------------------------------------------------

/// Connected console clients (broadcast hub).
pub struct ConsoleHub {
    clients: Vec<mpsc::Sender<String>>,
    /// Last console activity (dcc-autoaway idle anchor).
    last_activity: Option<std::time::Instant>,
}

impl ConsoleHub {
    pub fn new() -> Self {
        Self {
            clients: Vec::new(),
            last_activity: None,
        }
    }

    pub fn subscribe(&mut self) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::channel(64);
        self.clients.push(tx);
        rx
    }

    /// Record console activity (a client spoke).
    pub fn touch(&mut self) {
        self.last_activity = Some(std::time::Instant::now());
    }

    /// Seconds since the last console activity (0 when never used).
    pub fn idle_secs(&self, now: std::time::Instant) -> u64 {
        self.last_activity
            .map(|at| now.saturating_duration_since(at).as_secs())
            .unwrap_or(0)
    }

    /// Whether any console client is attached.
    pub fn has_clients(&self) -> bool {
        !self.clients.is_empty()
    }

    /// Broadcast a line; disconnected clients are dropped.
    pub async fn broadcast(&mut self, line: &str) {
        self.broadcast_class(line, 'o').await;
    }

    /// Broadcast a line tagged with a console class letter; clients
    /// filter by their own subscriptions at delivery.
    pub async fn broadcast_class(&mut self, line: &str, class: char) {
        let tagged = format!("{class}|{line}");
        self.clients.retain(|tx| {
            let _ = tx.try_send(tagged.clone());
            !tx.is_closed()
        });
    }
}

impl Default for ConsoleHub {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn console(
    State(state): State<SharedWeb>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let caller = caller(&state, &headers).await;
    let Some(caller) = caller else {
        return refuse(&state, None, "console").await;
    };
    if !require(caller.flags, Flags::PARTY | GLOBAL_MANAGER) {
        return refuse(&state, Some(&caller), "console").await;
    }
    let hub = Arc::clone(&state.console);
    // Per-user console classes: the user record's `console-flags`
    // set entry (letters), defaulting to the standard view.
    let flags = state
        .actor
        .snapshot()
        .user(&caller.handle)
        .and_then(|record| record.set.get("console-flags").cloned())
        .unwrap_or_default();
    let handle = caller.handle.clone();
    let traffic = std::sync::Arc::clone(&state.traffic);
    upgrade.on_upgrade(move |socket| console_session(socket, hub, handle, flags, traffic))
}

async fn console_session(
    socket: WebSocket,
    hub: Arc<tokio::sync::Mutex<ConsoleHub>>,
    handle: String,
    flags: String,
    traffic: std::sync::Arc<egregore_observability::traffic::TrafficAccountant>,
) {
    let subscription = egregore_observability::classes::ClassSet::from_letters(&flags)
        .unwrap_or_else(egregore_observability::classes::ClassSet::default_view);
    let mut rx = hub.lock().await.subscribe();
    let (mut sender, mut receiver) = socket.split();
    let console_tx = |bytes: usize| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        traffic.record(
            egregore_observability::traffic::TrafficClass::Console,
            egregore_observability::traffic::Dir::Tx,
            u64::try_from(bytes).unwrap_or(0),
            now,
        );
    };
    let welcome = format!("* welcome, {handle} (channel 0 main)");
    if sender.send(Message::Text(welcome.clone())).await.is_ok() {
        console_tx(welcome.len());
    }
    loop {
        tokio::select! {
            line = rx.recv() => {
                match line {
                    Some(line) => {
                        // Tagged "c|text" deliveries respect the
                        // user's console-class subscription.
                        let (class, text) = line.split_once('|').unwrap_or(("o", &line));
                        let allowed = class
                            .chars()
                            .next()
                            .and_then(egregore_observability::classes::Class::from_letter)
                            .map(|class| subscription.contains(class))
                            .unwrap_or(true);
                        if allowed {
                            let sent = sender.send(Message::Text(text.to_string())).await.is_ok();
                            if sent {
                                console_tx(text.len());
                            } else {
                                break;
                            }
                        }
                    }
                    None => break,
                }
            }
            message = receiver.next() => {
                match message {
                    Some(Ok(Message::Text(text))) => {
                        let line = format!("{handle}: {text}");
                        let mut locked = hub.lock().await;
                        locked.touch();
                        locked.broadcast(&line).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}
