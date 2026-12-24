//! Askama HTML templates (server-rendered surfaces, §8.4): the
//! landing/dashboard page and login form. All mutations go through
//! the REST surface (`/api/v1`) — the dashboard's forms fetch those
//! endpoints, so the REST layer stays the single authorization
//! point.

use askama::Template;

/// Row in the dashboard users table.
#[derive(Debug)]
pub struct UserRow {
    pub handle: String,
    pub email: String,
    pub flags: String,
    pub bot: bool,
}

/// Row in the dashboard channels table.
#[derive(Debug)]
pub struct ChanRow {
    pub name: String,
}

/// Row in the dashboard audit tail.
#[derive(Debug)]
pub struct AuditRow {
    pub ts: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
}

/// Row in the dashboard bots table.
#[derive(Debug)]
pub struct BotRow {
    pub nick: String,
    pub state: String,
    pub version: String,
    pub rtt: String,
}

/// Dashboard / landing page (flag-gated sections; anonymous visitors
/// only see counts).
#[derive(Debug, Template)]
#[template(path = "dashboard.html")]
pub struct DashboardPage {
    pub hub_name: String,
    pub self_signed: bool,
    /// Whether the request carries a session.
    pub has_session: bool,
    pub caller_handle: String,
    pub caller_flags: String,
    pub is_manager: bool,
    pub users: Vec<UserRow>,
    pub channels: Vec<ChanRow>,
    pub audit: Vec<AuditRow>,
    pub botrows: Vec<BotRow>,
    pub anon_counts: String,
}
