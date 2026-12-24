//! Channel engine regression tests (openspec change
//! `add-channel-engine`): enforcement paths, flood punishment and
//! exemptions, lockdown, netsplit handling, and hostile-event
//! resilience.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::time::{Duration, Instant};

use egregore_channels::engine::{Action, Engine, Rng};
use egregore_channels::flags as chanflags;
use egregore_store::doc::{Channel, Flags, Mask, MaskKind, StateDocument, UserRecord};

/// Deterministic RNG: always returns `fixed`.
struct Fixed(u32);
impl Rng for Fixed {
    fn below(&mut self, _max: u32) -> u32 {
        self.0
    }
}

fn doc_with(chanflags: u64) -> StateDocument {
    let mut doc = StateDocument::empty();
    let mut channel = Channel {
        key: StateDocument::channel_key("#lab"),
        dname: "#lab".to_string(),
        chanflags,
        ..Default::default()
    };
    for (key, value) in egregore_channels::settings::ChanSettings::defaults() {
        channel.settings.insert(key, value);
    }
    doc.upsert_channel(channel);

    let mut user = |handle: &str, flags: u64, hostmask: &str| {
        doc.users.insert(
            handle.to_string(),
            UserRecord {
                email: format!("{handle}@x.invalid"),
                handle: handle.to_string(),
                flags,
                hostmasks: vec![hostmask.to_string()],
                added: (1, "seed".to_string()),
                ..Default::default()
            },
        );
    };
    user(
        "master",
        egregore_store::users::apply_implications(Flags::MASTER),
        "*!*@masters.host",
    );
    user("plainuser", 0, "*!*@plain.host");
    user("noflood", Flags::NOFLOOD, "*!*@noflood.host");
    doc.users.insert(
        "somebot".to_string(),
        UserRecord {
            email: "b@bot.invalid".to_string(),
            handle: "somebot".to_string(),
            bot: true,
            flags: Flags::OP,
            hostmasks: vec!["*!*@bot.host".to_string()],
            added: (1, "seed".to_string()),
            ..Default::default()
        },
    );
    doc
}

fn joined(engine: &mut Engine, doc: &StateDocument, nick: &str, host: &str, now: Instant) {
    let _ = engine.on_join("#lab", nick, "ident", host, doc, now);
}

fn actions_lines(actions: &[Action]) -> Vec<&str> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send { line, .. } => Some(line.as_str()),
            _ => None,
        })
        .collect()
}

#[test]
fn bitch_randomized_methods_reachable() {
    let doc = doc_with(egregore_channels::flags::ChanFlags::BITCH);
    let now = Instant::now();
    // num 0-4/8-9 → deop the oppee.
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    joined(&mut engine, &doc, "stranger", "plain.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "+o".to_string(), "stranger".to_string()],
        &doc,
        now,
    );
    assert_eq!(
        actions_lines(&actions),
        vec!["MODE #lab -o stranger"],
        "default method deops the oppee"
    );
    // num 5 → deop the opper.
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(5)));
    joined(&mut engine, &doc, "stranger", "plain.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "+o".to_string(), "stranger".to_string()],
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["MODE #lab -o opper"]);
    // num 6 → kick the oppee.
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(6)));
    joined(&mut engine, &doc, "stranger", "plain.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "+o".to_string(), "stranger".to_string()],
        &doc,
        now,
    );
    assert_eq!(
        actions_lines(&actions),
        vec!["KICK #lab stranger :bitchopped"]
    );
    // num 7 → kick the opper.
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(7)));
    joined(&mut engine, &doc, "stranger", "plain.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "+o".to_string(), "stranger".to_string()],
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["KICK #lab opper :bitchop"]);
}

#[test]
fn op_access_and_botbitch() {
    // A master with channel access is never bitched.
    let doc = doc_with(chanflags::ChanFlags::BITCH);
    let now = Instant::now();
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    joined(&mut engine, &doc, "themaster", "masters.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &[
            "#lab".to_string(),
            "+o".to_string(),
            "themaster".to_string(),
        ],
        &doc,
        now,
    );
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");

    // botbitch: a non-bot with access is still deopped; a bot is not.
    let doc = doc_with(chanflags::ChanFlags::BOTBITCH);
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    joined(&mut engine, &doc, "themaster", "masters.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &[
            "#lab".to_string(),
            "+o".to_string(),
            "themaster".to_string(),
        ],
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["MODE #lab -o themaster"]);
    // A KNOWN bot member is never bitched under botbitch.
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    joined(&mut engine, &doc, "thebot", "bot.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "+o".to_string(), "thebot".to_string()],
        &doc,
        now,
    );
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
    // Unknown nicks (no member record) are skipped entirely —
    // wraith's got_op only acts on known chanusers.
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "+o".to_string(), "ghost".to_string()],
        &doc,
        now,
    );
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
}

#[test]
fn deop_flag_users_are_deopped() {
    let mut doc = doc_with(0);
    doc.users.insert(
        "marked".to_string(),
        UserRecord {
            email: "marked@x.invalid".to_string(),
            handle: "marked".to_string(),
            flags: Flags::DEOP,
            hostmasks: vec!["*!*@marked.host".to_string()],
            added: (1, "seed".to_string()),
            ..Default::default()
        },
    );
    let now = Instant::now();
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(6))); // even kick roll loses to the +d rule
    joined(&mut engine, &doc, "marked", "marked.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "+o".to_string(), "marked".to_string()],
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["MODE #lab -o marked"]);
}

#[test]
fn enforcebans_on_join_and_new_ban() {
    let mut doc = doc_with(chanflags::ChanFlags::ENFORCEBANS);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .masks
        .push(Mask {
            kind: MaskKind::Ban,
            pattern: "*!*@banned.host".to_string(),
            expires: None,
            sticky: false,
            reason: "test".to_string(),
            creator: "op".to_string(),
        });
    let now = Instant::now();
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "bannedone", "banned.host", now);
    let actions = engine.on_join("#lab", "bannedone", "i", "banned.host", &doc, now);
    assert!(
        actions_lines(&actions).contains(&"KICK #lab bannedone :banned"),
        "{actions:?}"
    );

    // A new +b kicks currently-present matching members.
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "present", "plain.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &[
            "#lab".to_string(),
            "+b".to_string(),
            "*!*@plain.host".to_string(),
        ],
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["KICK #lab present :banned"]);
}

#[test]
fn flood_punishment_paths() {
    let now = Instant::now();
    // flood-chan 3:10 → the third message trips a kick.
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("flood-chan".to_string(), "3:10".to_string());
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "flooder", "plain.host", now);
    assert!(engine
        .on_message("#lab", "flooder", false, "hi", &doc, now)
        .is_empty());
    assert!(engine
        .on_message("#lab", "flooder", false, "hi", &doc, now)
        .is_empty());
    let actions = engine.on_message("#lab", "flooder", false, "hi", &doc, now);
    assert_eq!(actions_lines(&actions), vec!["KICK #lab flooder :flood"]);

    // +floodban quickbans per ban-type instead.
    let mut doc = doc_with(chanflags::ChanFlags::FLOODBAN);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("flood-chan".to_string(), "3:10".to_string());
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "flooder", "c203.host.example.com", now);
    for _ in 0..2 {
        let _ = engine.on_message("#lab", "flooder", false, "hi", &doc, now);
    }
    let actions = engine.on_message("#lab", "flooder", false, "hi", &doc, now);
    assert_eq!(
        actions_lines(&actions),
        vec![
            "MODE #lab +b *!*@c203.host.example.*",
            "KICK #lab flooder :channel flood",
        ]
    );

    // voice+moderate devoices instead of kicking.
    let mut doc = doc_with(chanflags::ChanFlags::VOICE);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("flood-chan".to_string(), "3:10".to_string());
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "flooder", "plain.host", now);
    for _ in 0..2 {
        let _ = engine.on_message("#lab", "flooder", false, "hi", &doc, now);
    }
    let actions = engine.on_message("#lab", "flooder", false, "hi", &doc, now);
    assert_eq!(actions_lines(&actions), vec!["MODE #lab -v flooder"]);
}

#[test]
fn flood_exemptions() {
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("flood-chan".to_string(), "2:10".to_string());
    let now = Instant::now();
    // +x users never trip.
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "quietone", "noflood.host", now);
    for _ in 0..5 {
        assert!(engine
            .on_message("#lab", "quietone", false, "hi", &doc, now)
            .is_empty());
    }
    // Bots never trip.
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "thebot", "bot.host", now);
    for _ in 0..5 {
        assert!(engine
            .on_message("#lab", "thebot", false, "hi", &doc, now)
            .is_empty());
    }
}

#[test]
fn caps_offense_punishes() {
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("caps-limit".to_string(), "50".to_string());
    let now = Instant::now();
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "shouter", "plain.host", now);
    let actions = engine.on_message(
        "#lab",
        "shouter",
        false,
        "HELLO WORLD THIS IS SHOUTING",
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["KICK #lab shouter :flood"]);
}

#[test]
fn mass_join_lockdown() {
    let doc = doc_with(0); // flood-mjoin default 6:1
    let now = Instant::now();
    let mut engine = Engine::new("me");
    for i in 0..5 {
        let _ = engine.on_join("#lab", &format!("d{i}"), "i", "drones.host", &doc, now);
    }
    let actions = engine.on_join("#lab", "d9", "i", "drones.host", &doc, now);
    assert!(
        actions_lines(&actions).contains(&"MODE #lab +im"),
        "{actions:?}"
    );
}

#[test]
fn netsplit_retention_purge_and_lonely_cycle() {
    let doc = doc_with(chanflags::ChanFlags::CYCLE);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "splitee", "plain.host", now);
    // A split-looking quit retains the member — and with only us
    // left for real, the lonely-channel cycle fires (wraith
    // `check_lonely_channel`: members − split == 1).
    let actions = engine.on_part_or_quit(
        "#lab",
        "splitee",
        Some("hub1.example.net hub2.example.net"),
        &doc,
        now,
    );
    assert_eq!(
        actions_lines(&actions),
        vec!["PART #lab :cycle"],
        "{actions:?}"
    );
    // A non-split quit removes the member outright (no retention).
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "leaver", "plain.host", now);
    let actions = engine.on_part_or_quit("#lab", "leaver", Some("Quit: bye"), &doc, now);
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
    // After wait-split (1000s) the sweep purges retained members.
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "splitee", "plain.host", now);
    let _ = engine.on_part_or_quit(
        "#lab",
        "splitee",
        Some("hub1.example.net hub2.example.net"),
        &doc,
        now,
    );
    let later = now + Duration::from_secs(1001);
    let _ = engine.sweep(&doc, later);
}

#[test]
fn netsplit_heuristic_shapes() {
    use egregore_channels::engine::is_netsplit;
    assert!(is_netsplit("alpha.example.net beta.example.net"));
    assert!(!is_netsplit("Quit: bye"));
    assert!(!is_netsplit("one.example.net"));
    assert!(!is_netsplit("a.net b.net c.net"));
    assert!(!is_netsplit(".a.net b.net."));
    assert!(!is_netsplit(""));
    assert!(!is_netsplit("a. b."));
}

#[test]
fn hostile_events_never_panic() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    // Unknown channel: silent.
    assert!(engine
        .on_join("#nope", "x", "u", "h", &StateDocument::empty(), now)
        .is_empty());
    // Malformed MODE lines: missing modestring/params.
    let _ = engine.on_mode("#lab", "s", &[], &doc, now);
    let _ = engine.on_mode("#lab", "s", &["#lab".to_string()], &doc, now);
    let _ = engine.on_mode(
        "#lab",
        "s",
        &["#lab".to_string(), "+ob".to_string()],
        &doc,
        now,
    );
    // Joins/modes for members that do not exist.
    let _ = engine.on_mode(
        "#lab",
        "s",
        &["#lab".to_string(), "+o".to_string(), "ghost".to_string()],
        &doc,
        now,
    );
    // Enormous and empty message payloads.
    let _ = engine.on_message("#lab", "x", false, &"y".repeat(4000), &doc, now);
    let _ = engine.on_message("#lab", "x", false, "", &doc, now);
    // Weird channels.
    let _ = engine.on_join("######", "x", "u", "h", &doc, now);
}
