//! Egregore binary: CLI entry point.
//!
//! `-c <FILE>` selects a JSON config and implies `run`; the config's
//! shape decides the role (leaf launcher or hub). Subcommands carry
//! utility operations (`hash-password`).

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic
    )
)]

mod bot;
mod launcher;

use std::io::Read as _;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use egregore_core::config::{self, Role};
use egregore_core::crypto;

#[derive(Parser)]
#[command(name = "egregore", version, about = "A modern IRC bot network")]
struct Cli {
    /// Path to the JSON config file.
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Validate the config and exit without running.
    #[arg(long)]
    check: bool,

    /// Internal: run a single bot selected by nick (used by the
    /// launcher; must not be typed by hand).
    #[arg(long, hide = true, value_name = "NICK")]
    bot: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Read a password from stdin and print an Argon2id PHC hash.
    HashPassword,
    /// Generate a leaf keypair and a config skeleton; prints the
    /// authorized_keys line for the hub.
    Enroll {
        /// The leaf handle (the authorized_keys comment).
        #[arg(long)]
        handle: String,
        /// Directory for the generated key (default: current dir).
        #[arg(long, value_name = "DIR", default_value = ".")]
        keydir: PathBuf,
        /// Skeleton output path (default: egregore-leaf.json).
        #[arg(long, value_name = "FILE", default_value = "egregore-leaf.json")]
        out: PathBuf,
        /// Hub host to prefill.
        #[arg(long)]
        hub: Option<String>,
        /// Hub port to prefill.
        #[arg(long, default_value_t = egregore_core::config::leaf::DEFAULT_HUB_PORT)]
        hub_port: u16,
        /// Hub host key (base64) to prefill.
        #[arg(long)]
        hostkey: Option<String>,
    },
    /// Run on the hub: emit a complete leaf config with the hub's host
    /// key populated; optionally authorize the key.
    GenLeafConfig {
        /// Bot nick to declare (repeatable).
        #[arg(long = "nick", required = true)]
        nicks: Vec<String>,
        /// Leaf handle (default: leaf-<short hostname>).
        #[arg(long)]
        handle: Option<String>,
        /// Output path (default: <handle>.json in the current dir).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Directory for the generated key (default: current dir).
        #[arg(long, value_name = "DIR", default_value = ".")]
        keydir: PathBuf,
        /// Also append the public key to the hub's authorized_keys.
        #[arg(long)]
        authorize: bool,
    },
    /// Restore the retained previous binary (fleet updates §14).
    Rollback,
    /// Release tooling (fleet updates §14): sign an artifact with an
    /// Ed25519 seed and print the detached signature plus the
    /// verifying key to pin in hub/leaf configs.
    SignArtifact {
        /// 32-byte signing seed (64 hex chars).
        #[arg(long = "seed", value_name = "HEX")]
        seed: String,
        /// The artifact file to sign.
        file: PathBuf,
    },
    /// Run on the hub: decrypt the state file to JSON (requires the
    /// master secret; prompted for if not in the environment).
    ExportState {
        /// Output path (default: stdout).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Run on the hub: import a JSON state document, encrypt it, and
    /// write it atomically to the configured state path (requires the
    /// master secret; prompted for if not in the environment).
    ImportState {
        /// Input JSON path (default: stdin).
        #[arg(long, value_name = "FILE")]
        input: Option<PathBuf>,
    },
}

fn main() {
    if let Err(err) = run() {
        eprintln!("egregore: error: {err}");
        let mut source = err.source();
        while let Some(cause) = source {
            eprintln!("egregore:   caused by: {cause}");
            source = cause.source();
        }
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match &cli.command {
        Some(Command::HashPassword) => return cmd_hash_password(),
        Some(Command::Enroll {
            handle,
            keydir,
            out,
            hub,
            hub_port,
            hostkey,
        }) => {
            return cmd_enroll(
                handle,
                keydir,
                out,
                hub.as_deref(),
                *hub_port,
                hostkey.as_deref(),
            );
        }
        Some(Command::GenLeafConfig {
            nicks,
            handle,
            out,
            keydir,
            authorize,
        }) => {
            // gen-leaf-config requires a hub config via -c.
            let config_path = cli.config.clone().ok_or_else(|| {
                "gen-leaf-config runs on the hub: pass `-c <hub config>`".to_string()
            })?;
            return cmd_gen_leaf_config(
                &config_path,
                nicks,
                handle.as_deref(),
                out.as_deref(),
                keydir,
                *authorize,
            );
        }
        Some(Command::Rollback) => {
            return cmd_rollback();
        }
        Some(Command::SignArtifact { seed, file }) => {
            return cmd_sign_artifact(&seed, &file);
        }
        Some(Command::ExportState { out }) => {
            let config_path = cli.config.clone().ok_or_else(|| {
                "export-state runs on the hub: pass `-c <hub config>`".to_string()
            })?;
            return cmd_export_state(&config_path, out.as_deref());
        }
        Some(Command::ImportState { input }) => {
            let config_path = cli.config.clone().ok_or_else(|| {
                "import-state runs on the hub: pass `-c <hub config>`".to_string()
            })?;
            return cmd_import_state(&config_path, input.as_deref());
        }
        None => {}
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("cannot start the tokio runtime: {err}"))?;
    runtime.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let config_path = cli
        .config
        .clone()
        .ok_or_else(|| "a config is required: use `-c <FILE>`".to_string())?;
    let role = config::load(&config_path)?;

    if let Some(nick) = cli.bot.as_deref() {
        return match role {
            Role::Leaf(cfg) => bot::run_leaf_bot(cfg, nick).await,
            Role::Hub(_) => Err("`--bot` is only valid with a leaf config".into()),
        };
    }

    if cli.check {
        return cmd_check(role, &config_path);
    }

    match role {
        Role::Leaf(cfg) => launcher::run(config_path, cfg)
            .await
            .map_err(|err| Box::new(err) as Box<dyn std::error::Error>),
        Role::Hub(cfg) => bot::run_hub(cfg).await,
    }
}

/// `egregore -c <file> --check`: print a validation report.
fn cmd_check(role: Role, path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    match role {
        Role::Leaf(cfg) => {
            println!("config `{}`: leaf (launcher) — OK", path.display());
            println!("  hub failover order:");
            for hub in &cfg.hubs {
                let key_preview: String = hub.hostkey.chars().take(8).collect::<String>();
                println!("    {}:{} (hostkey {key_preview}…)", hub.host, hub.port);
            }
            println!("  bots:");
            for bot in &cfg.bots {
                let vhost = bot.host.as_deref().unwrap_or("<default>");
                let ircname = bot.ircname.as_deref().unwrap_or("<realname setting>");
                let pool = if bot.servers.is_some() {
                    " (own pool)"
                } else {
                    ""
                };
                println!("    {} vhost={vhost} ircname={ircname}{pool}", bot.nick);
            }
            if cfg.servers.is_empty() {
                println!(
                    "  warning: no shared `servers` pool; state must supply \
                     one before the bots can connect to IRC"
                );
            }
        }
        Role::Hub(cfg) => {
            println!("config `{}`: hub — OK", path.display());
            println!(
                "  ssh listener: {}:{} (name `{}`)",
                cfg.hubs.host, cfg.hubs.port, cfg.hubs.name
            );
            println!(
                "  web listener: {}:{} (tls: {})",
                cfg.web_listen.addr,
                cfg.web_listen.port,
                if cfg.web_tls.is_some() {
                    "configured"
                } else {
                    "self-signed fallback"
                }
            );
            println!("  master admin: {}", cfg.admin_email);
            println!(
                "  admin credential: {}",
                if cfg.master_password.is_some() {
                    "plaintext password (config must be 0600)"
                } else {
                    "Argon2id hash"
                }
            );
        }
    }
    Ok(())
}

/// `egregore hash-password`: read from stdin, print the hash. The
/// password is never echoed, logged, or included in error messages.
fn cmd_hash_password() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|err| format!("cannot read stdin: {err}"))?;
    // Take the first line; `lines()` strips terminators, so passwords
    // with leading/trailing spaces survive intact.
    let password = input.lines().next().unwrap_or("");
    let phc = crypto::hash_password(password)?;
    println!("{phc}");
    Ok(())
}

/// `egregore enroll`: keypair + skeleton + authorized_keys line.
fn cmd_enroll(
    handle: &str,
    keydir: &std::path::Path,
    out: &std::path::Path,
    hub: Option<&str>,
    hub_port: u16,
    hostkey: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = egregore_ssh::hostkey::generate();
    let key_path = keydir.join(format!("{handle}.ed25519"));
    egregore_ssh::hostkey::save(&key_path, &key)
        .map_err(|err| format!("cannot write `{}`: {err}", key_path.display()))?;
    let hostkey_b64 = hostkey.unwrap_or("REPLACE_WITH_HUB_HOSTKEY");

    let hub_entry = match hub {
        Some(hub) => serde_json::json!({
            "host": hub,
            "port": hub_port,
            "hostkey": hostkey_b64,
        }),
        None => serde_json::json!({
            "host": "REPLACE_WITH_HUB_HOST",
            "port": hub_port,
            "hostkey": hostkey_b64,
        }),
    };
    let hubs = vec![hub_entry];

    let skeleton = serde_json::json!({
        "handle": handle,
        "privkey_path": key_path.display().to_string(),
        "hubs": hubs,
        "servers": [],
        "bots": [],
    });
    let rendered = serde_json::to_string_pretty(&skeleton)
        .map_err(|err| format!("cannot render skeleton: {err}"))?;
    std::fs::write(out, rendered)
        .map_err(|err| format!("cannot write `{}`: {err}", out.display()))?;

    println!(
        "egregore: wrote leaf key `{}` and skeleton `{}`",
        key_path.display(),
        out.display()
    );
    println!(
        "egregore: add this line to the hub's authorized_keys \
         (comment = handle):"
    );
    println!(
        "{}",
        key.public_key()
            .to_openssh()
            .unwrap_or_else(|_| "<key render failed>".to_string())
    );
    println!(
        "egregore: the skeleton is incomplete by design — fill `bots` \
         (and ideally `servers`) before running it; `--check` will \
         validate it"
    );
    Ok(())
}

/// `egregore sign-artifact --seed <hex> <file>`: print the detached
/// Ed25519 signature (the `<file>.sig` content) and the verifying
/// key hex to pin as `release_key`.
fn cmd_sign_artifact(seed: &str, file: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let raw = hex_decode(seed)
        .ok_or_else(|| "seed must be 64 hex chars (32 bytes)".to_string())?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| "seed must be exactly 32 bytes (64 hex chars)".to_string())?;
    let artifact = std::fs::read(file)
        .map_err(|err| format!("cannot read `{}`: {err}", file.display()))?;
    let signer = egregore_updates::artifact::ReleaseSigner::from_bytes(&bytes);
    println!("{}", signer.sign(&artifact));
    eprintln!(
        "release_key (pin in hub + leaf configs): {}",
        signer.verifying_hex()
    );
    Ok(())
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let (pairs, _rest) = text.as_bytes().as_chunks::<2>();
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        let h = (hi as char).to_digit(16)?;
        let l = (lo as char).to_digit(16)?;
        out.push(u8::try_from((h << 4) | l).unwrap_or(0));
    }
    Some(out)
}

/// `egregore rollback`: restore the retained previous binary
/// (`<exe>.old` written by a fleet update install).
fn cmd_rollback() -> Result<(), Box<dyn std::error::Error>> {
    let exe = egregore_updates::install::current_exe()
        .map_err(|err| format!("cannot locate the running executable: {err}"))?;
    match egregore_updates::install::rollback(&exe) {
        Ok(()) => {
            println!(
                "egregore: rolled back `{}` — restart the process to \
                 run the previous version",
                exe.display()
            );
            Ok(())
        }
        Err(err) => Err(format!("rollback failed: {err}").into()),
    }
}

/// `egregore -c <hub> gen-leaf-config`: complete leaf config with the
/// real host key populated; `--authorize` appends the key.
fn cmd_gen_leaf_config(
    config_path: &std::path::Path,
    nicks: &[String],
    handle: Option<&str>,
    out: Option<&std::path::Path>,
    keydir: &std::path::Path,
    authorize: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let role = config::load(config_path)?;
    let Role::Hub(hub_cfg) = role else {
        return Err("gen-leaf-config requires a HUB config (`-c`)".into());
    };

    let handle = match handle {
        Some(handle) => handle.to_string(),
        None => format!(
            "leaf-{}",
            short_hostname().unwrap_or_else(|| "unknown".to_string())
        ),
    };

    // The hub's host key lives next to the state store.
    let state_dir = hub_cfg
        .state
        .path
        .parent()
        .map(PathBuf::from)
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));
    let hostkey_path = state_dir.join("hostkey.ed25519");
    let hostkey = egregore_ssh::hostkey::load_or_generate(&hostkey_path)
        .map_err(|err| format!("host key at `{}`: {err}", hostkey_path.display()))?;
    let hostkey_b64 = egregore_ssh::hostkey::public_key_base64(&hostkey);

    let leaf_key = egregore_ssh::hostkey::generate();
    let key_path = keydir.join(format!("{handle}.ed25519"));
    egregore_ssh::hostkey::save(&key_path, &leaf_key)
        .map_err(|err| format!("cannot write `{}`: {err}", key_path.display()))?;

    let bots: Vec<serde_json::Value> = nicks
        .iter()
        .map(|nick| serde_json::json!({ "nick": nick }))
        .collect();
    let leaf_config = serde_json::json!({
        "handle": handle,
        "privkey_path": key_path.display().to_string(),
        "hubs": [{
            "host": hub_cfg.hubs.host,
            "port": hub_cfg.hubs.port,
            "hostkey": hostkey_b64,
        }],
        "servers": [],
        "bots": bots,
    });

    let out_path = match out {
        Some(path) => path.to_path_buf(),
        None => PathBuf::from(format!("{handle}.json")),
    };
    let rendered = serde_json::to_string_pretty(&leaf_config)
        .map_err(|err| format!("cannot render config: {err}"))?;
    std::fs::write(&out_path, rendered)
        .map_err(|err| format!("cannot write `{}`: {err}", out_path.display()))?;

    if authorize {
        egregore_ssh::authorized_keys::append(
            &hub_cfg.hubs.authorized_keys_path,
            leaf_key.public_key(),
            &handle,
        )
        .map_err(|err| {
            format!(
                "cannot append to `{}`: {err}",
                hub_cfg.hubs.authorized_keys_path.display()
            )
        })?;
        provision_bot_records(&hub_cfg, nicks)?;
        println!(
            "egregore: authorized `{handle}` in {}",
            hub_cfg.hubs.authorized_keys_path.display()
        );
    }

    println!(
        "egregore: wrote leaf config `{}` (key: {}, hostkey populated, \
         {} bot(s))",
        out_path.display(),
        key_path.display(),
        nicks.len()
    );
    if !authorize {
        println!(
            "egregore: not authorized yet — rerun with `--authorize` or add \
             this line to {}:",
            hub_cfg.hubs.authorized_keys_path.display()
        );
        println!(
            "{}",
            leaf_key
                .public_key()
                .to_openssh()
                .unwrap_or_else(|_| "<key render failed>".to_string())
        );
    }
    Ok(())
}

/// Enrollment step (gen-leaf-config --authorize): create the bot
/// records for the declared nicks — bots with global op (the link
/// gate requires it), hub level 999 (leaf), default `main` group.
fn provision_bot_records(
    hub_cfg: &egregore_core::config::HubConfig,
    nicks: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let secret_ref = hub_cfg
        .state
        .master_secret_ref
        .clone()
        .unwrap_or_else(|| "env:EGREGORE_MASTER_SECRET".to_string());
    let secret = match egregore_store::crypto::resolve_secret_ref(&secret_ref) {
        Ok(secret) => secret,
        Err(_) => {
            eprintln!(
                "egregore: bot records live in the encrypted state — the \
                 master secret is needed to update it"
            );
            secret_for_tooling(hub_cfg)?
        }
    };
    let key = *egregore_store::crypto::derive_key(secret.as_str());
    let report = egregore_store::persist::load_or_empty(&hub_cfg.state.path, &key);
    let mut document = report.document;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| dur.as_secs())
        .unwrap_or(0);
    let mut created: u32 = 0;
    for nick in nicks {
        if egregore_store::users::ensure_bot_record(&mut document, nick, now) {
            created = created.saturating_add(1);
        }
    }
    if created == 0 {
        return Ok(());
    }
    egregore_store::persist::save(&hub_cfg.state.path, &document, &key)
        .map_err(|err| format!("cannot persist the bot records: {err}"))?;
    println!("egregore: provisioned {created} bot record(s) in the state");
    Ok(())
}

fn short_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let name = nix::unistd::gethostname().ok()?;
        let name = name.to_string_lossy().into_owned();
        let short = name.split('.').next().unwrap_or_default().to_string();
        if short.is_empty() {
            None
        } else {
            Some(short)
        }
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Resolve the master secret for export/import: from the configured
/// `env:` reference, or — when the variable is unset — a hidden
/// prompt on the tty (the export/import gate).
fn secret_for_tooling(
    hub_cfg: &egregore_core::config::HubConfig,
) -> Result<zeroize::Zeroizing<String>, Box<dyn std::error::Error>> {
    let reference = hub_cfg
        .state
        .master_secret_ref
        .clone()
        .unwrap_or_else(|| "env:EGREGORE_MASTER_SECRET".to_string());
    match egregore_store::crypto::resolve_secret_ref(&reference) {
        Ok(secret) => Ok(secret),
        Err(_) => {
            eprint!("egregore: master secret (hidden input): ");
            prompt_hidden_line()
        }
    }
}

/// Read one line from stdin without echo (unix termios; plain read
/// elsewhere, e.g. piped input).
fn prompt_hidden_line() -> Result<zeroize::Zeroizing<String>, Box<dyn std::error::Error>> {
    use std::io::BufRead;
    #[cfg(unix)]
    {
        use nix::sys::termios::{LocalFlags, SetArg};
        use std::os::fd::AsFd;
        let stdin = std::io::stdin();
        let saved = nix::sys::termios::tcgetattr(stdin.as_fd())
            .map_err(|err| format!("cannot read terminal settings: {err}"))?;
        let mut muted = saved.clone();
        muted.local_flags.remove(LocalFlags::ECHO);
        let _ = nix::sys::termios::tcsetattr(stdin.as_fd(), SetArg::TCSAFLUSH, &muted);
        let mut line = String::new();
        let outcome = stdin
            .lock()
            .read_line(&mut line)
            .map_err(|err| format!("cannot read the secret: {err}"));
        let _ = nix::sys::termios::tcsetattr(stdin.as_fd(), SetArg::TCSAFLUSH, &saved);
        eprintln!();
        outcome?;
        Ok(zeroize::Zeroizing::new(
            line.trim_end_matches(['\r', '\n']).to_string(),
        ))
    }
    #[cfg(not(unix))]
    {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|err| format!("cannot read the secret: {err}"))?;
        Ok(zeroize::Zeroizing::new(
            line.trim_end_matches(['\r', '\n']).to_string(),
        ))
    }
}

/// `egregore -c <hub> export-state`: decrypt the state file to JSON.
fn cmd_export_state(
    config_path: &std::path::Path,
    out: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let Role::Hub(hub_cfg) = config::load(config_path)? else {
        return Err("export-state requires a HUB config (`-c`)".into());
    };
    let secret = secret_for_tooling(&hub_cfg)?;
    let key = *egregore_store::crypto::derive_key(secret.as_str());
    let report = egregore_store::persist::load_with_fallback(&hub_cfg.state.path, &key)
        .map_err(|err| format!("cannot open state: {err}"))?;
    for alarm in &report.alarms {
        eprintln!("egregore: warning: {alarm}");
    }
    let json = serde_json::to_string_pretty(&report.document)
        .map_err(|err| format!("cannot render JSON: {err}"))?;
    match out {
        Some(path) => {
            let bytes = json.len();
            std::fs::write(path, json)
                .map_err(|err| format!("cannot write `{}`: {err}", path.display()))?;
            eprintln!(
                "egregore: exported {bytes} bytes to `{}` (source: {})",
                path.display(),
                report.source.display()
            );
        }
        None => println!("{json}"),
    }
    Ok(())
}

/// `egregore -c <hub> import-state`: encrypt a JSON state document
/// into the configured state path (atomically; the previous
/// generation rotates into the `~` backup).
fn cmd_import_state(
    config_path: &std::path::Path,
    input: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let Role::Hub(hub_cfg) = config::load(config_path)? else {
        return Err("import-state requires a HUB config (`-c`)".into());
    };
    let json = match input {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|err| format!("cannot read `{}`: {err}", path.display()))?,
        None => {
            let mut buffer = String::new();
            std::io::stdin()
                .read_to_string(&mut buffer)
                .map_err(|err| format!("cannot read stdin: {err}"))?;
            buffer
        }
    };
    let mut document: egregore_store::doc::StateDocument = serde_json::from_str(&json)
        .map_err(|err| format!("the input is not a valid state document: {err}"))?;
    egregore_store::doc::migrate(&mut document)
        .map_err(|err| format!("schema check failed: {err}"))?;
    let secret = secret_for_tooling(&hub_cfg)?;
    let key = *egregore_store::crypto::derive_key(secret.as_str());
    egregore_store::persist::save(&hub_cfg.state.path, &document, &key)
        .map_err(|err| format!("cannot persist the imported state: {err}"))?;
    eprintln!(
        "egregore: imported state ({} user(s), {} channel(s), schema v{}) \
         → `{}`",
        document.users.len(),
        document.channels.len(),
        document.schema_version,
        hub_cfg.state.path.display()
    );
    Ok(())
}
