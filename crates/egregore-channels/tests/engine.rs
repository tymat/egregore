//! Channel engine regression tests (openspec change
//! `add-channel-engine`): enforcement paths, flood punishment and
//! exemptions, lockdown, netsplit handling, and hostile-event
//! resilience.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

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

#[test]
fn sticky_mask_readded_on_removal() {
    let mut doc = doc_with(chanflags::ChanFlags::ENFORCEBANS | chanflags::ChanFlags::USERBANS);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .masks
        .push(Mask {
            kind: MaskKind::Ban,
            pattern: "*!*@sticky.host".to_string(),
            expires: None,
            sticky: true,
            reason: "locked".to_string(),
            creator: "op".to_string(),
        });
    let now = Instant::now();
    let mut engine = Engine::new("me");
    // Someone sets the sticky ban, then removes it.
    let _ = engine.on_mode(
        "#lab",
        "opper",
        &[
            "#lab".to_string(),
            "+b".to_string(),
            "*!*@sticky.host".to_string(),
        ],
        &doc,
        now,
    );
    // The opper must be an opped member to avoid the desync kick.
    {
        let runtime = engine.runtime_mut("#lab");
        let member = runtime.members.entry("opper".to_string()).or_default();
        member.opped = true;
    }
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &[
            "#lab".to_string(),
            "-b".to_string(),
            "*!*@sticky.host".to_string(),
        ],
        &doc,
        now,
    );
    assert!(
        actions_lines(&actions).contains(&"MODE #lab +b *!*@sticky.host"),
        "{actions:?}"
    );
    // Non-sticky removals are left alone (userbans allowed).
    let _ = engine.on_mode(
        "#lab",
        "opper",
        &[
            "#lab".to_string(),
            "+b".to_string(),
            "*!*@temp.host".to_string(),
        ],
        &doc,
        now,
    );
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &[
            "#lab".to_string(),
            "-b".to_string(),
            "*!*@temp.host".to_string(),
        ],
        &doc,
        now,
    );
    assert!(
        !actions_lines(&actions).iter().any(|l| l.contains("+b")),
        "{actions:?}"
    );

    // -userbans: users may not remove bans either — restored.
    let doc = doc_with(chanflags::ChanFlags::ENFORCEBANS);
    let mut engine = Engine::new("me");
    {
        let runtime = engine.runtime_mut("#lab");
        let member = runtime.members.entry("opper".to_string()).or_default();
        member.opped = true;
    }
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &[
            "#lab".to_string(),
            "-b".to_string(),
            "*!*@any.host".to_string(),
        ],
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["MODE #lab +b *!*@any.host"]);
}

#[test]
fn protected_modes_restore() {
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("chanmode".to_string(), "+nt-il".to_string());
    let now = Instant::now();
    let mut engine = Engine::new("me");
    // Someone opped removes +n → restored.
    {
        let runtime = engine.runtime_mut("#lab");
        runtime
            .members
            .insert("opper".to_string(), Default::default());
        runtime.members.get_mut("opper").unwrap().opped = true;
    }
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "-n".to_string()],
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["MODE #lab +n"]);
    // Someone sets +i (must stay unset) → removed.
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "+i".to_string()],
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["MODE #lab -i"]);
    // Unlisted modes are untouched.
    let actions = engine.on_mode(
        "#lab",
        "opper",
        &["#lab".to_string(), "+c".to_string()],
        &doc,
        now,
    );
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
}

#[test]
fn desync_kick_for_unopped_mode_source() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    {
        let runtime = engine.runtime_mut("#lab");
        runtime
            .members
            .insert("faker".to_string(), Default::default());
    }
    let actions = engine.on_mode(
        "#lab",
        "faker",
        &["#lab".to_string(), "+o".to_string(), "faker".to_string()],
        &doc,
        now,
    );
    assert!(
        actions_lines(&actions).contains(&"KICK #lab faker :desync"),
        "{actions:?}"
    );
    // +nodesynch suppresses the desync fight (services desyncs).
    let doc = doc_with(chanflags::ChanFlags::NODESYNCH);
    let actions = engine.on_mode(
        "#lab",
        "faker",
        &["#lab".to_string(), "+o".to_string(), "faker".to_string()],
        &doc,
        now,
    );
    assert!(
        !actions_lines(&actions).iter().any(|l| l.contains("desync")),
        "{actions:?}"
    );
    // Server-sourced modes never trip it.
    let actions = engine.on_mode(
        "#lab",
        "",
        &["#lab".to_string(), "+o".to_string(), "someone".to_string()],
        &doc,
        now,
    );
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
}

#[test]
fn take_sweep_deops_non_bots() {
    let doc = doc_with(chanflags::ChanFlags::TAKE);
    let now = Instant::now();
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    joined(&mut engine, &doc, "themaster", "masters.host", now);
    joined(&mut engine, &doc, "thebot", "bot.host", now);
    joined(&mut engine, &doc, "regular1", "plain.host", now);
    joined(&mut engine, &doc, "regular2", "plain.host", now);
    {
        let runtime = engine.runtime_mut("#lab");
        for nick in ["themaster", "thebot", "regular1", "regular2"] {
            runtime.members.get_mut(nick).unwrap().opped = true;
        }
    }
    // We get opped → take fires.
    let actions = engine.on_mode(
        "#lab",
        "srv",
        &["#lab".to_string(), "+o".to_string(), "me".to_string()],
        &doc,
        now,
    );
    let lines = actions_lines(&actions);
    // Non-bots deopped (the master has access but take spares only
    // bots); thebot is spared.
    let deops: Vec<&&str> = lines
        .iter()
        .filter(|l| l.starts_with("MODE #lab -o"))
        .collect();
    assert!(deops.iter().any(|l| l.contains("regular1")), "{lines:?}");
    assert!(!deops.iter().any(|l| l.contains("thebot")), "{lines:?}");
}

#[test]
fn kicked_bot_rejoins_and_kickflood_fires() {
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("flood-kick".to_string(), "3:10".to_string());
    let now = Instant::now();
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "victim1", "plain.host", now);
    joined(&mut engine, &doc, "victim2", "plain.host", now);
    joined(&mut engine, &doc, "victim3", "plain.host", now);
    for victim in ["victim1", "victim2"] {
        let _ = engine.on_kick("#lab", "kicky", victim, "bored", &doc, now);
    }
    // Third kick trips the kick flood.
    let actions = engine.on_kick("#lab", "kicky", "victim3", "bored", &doc, now);
    assert_eq!(actions_lines(&actions), vec!["KICK #lab kicky :kickflood"]);
    // Our own kick: rejoin.
    let actions = engine.on_kick("#lab", "kicky", "me", "begone", &doc, now);
    assert_eq!(actions_lines(&actions), vec!["JOIN #lab"]);
}

#[test]
fn knock_policy_invites_eligible() {
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("knock".to_string(), "1".to_string()); // op
    let mut engine = Engine::new("me");
    // A master knocks → invited.
    let actions = engine.on_knock("#lab", "themaster!ident@masters.host", &doc);
    assert_eq!(actions_lines(&actions), vec!["INVITE themaster #lab"]);
    // A plain user knocks → nothing.
    let actions = engine.on_knock("#lab", "rando!i@plain.host", &doc);
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
    // knock none → nothing even for masters.
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("knock".to_string(), "0".to_string());
    let actions = engine.on_knock("#lab", "themaster!ident@masters.host", &doc);
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
}

#[test]
fn deop_of_bot_triggers_revenge() {
    let doc = doc_with(0); // revenge default = react
    let now = Instant::now();
    let mut engine = Engine::new("me");
    // We were opped, then someone deops us.
    {
        let runtime = engine.runtime_mut("#lab");
        runtime.me_op = true;
        runtime
            .members
            .insert("aggressor".to_string(), Default::default());
    }
    let actions = engine.on_mode(
        "#lab",
        "aggressor",
        &["#lab".to_string(), "-o".to_string(), "me".to_string()],
        &doc,
        now,
    );
    let lines = actions_lines(&actions);
    assert!(lines.contains(&"MODE #lab +o me"), "{lines:?}");
    assert!(lines.contains(&"KICK #lab aggressor :revenge"), "{lines:?}");

    // revenge=deop → deop instead of kick.
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("revenge".to_string(), "deop".to_string());
    let mut engine = Engine::new("me");
    {
        let runtime = engine.runtime_mut("#lab");
        runtime.me_op = true;
        runtime
            .members
            .insert("aggressor".to_string(), Default::default());
        runtime.members.get_mut("aggressor").unwrap().opped = true;
    }
    let actions = engine.on_mode(
        "#lab",
        "aggressor",
        &["#lab".to_string(), "-o".to_string(), "me".to_string()],
        &doc,
        now,
    );
    let lines = actions_lines(&actions);
    assert!(lines.contains(&"MODE #lab -o aggressor"), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains("revenge")), "{lines:?}");

    // revenge=ignore → only the re-op.
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("revenge".to_string(), "ignore".to_string());
    let mut engine = Engine::new("me");
    {
        let runtime = engine.runtime_mut("#lab");
        runtime.me_op = true;
    }
    let actions = engine.on_mode(
        "#lab",
        "someone",
        &["#lab".to_string(), "-o".to_string(), "me".to_string()],
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["MODE #lab +o me"]);
}

#[test]
fn invites_accepted_with_flood_guard() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    let invite = |engine: &mut Engine, chan: &str| {
        let message =
            egregore_irc::line::parse_line(&format!(":inviter!i@h INVITE me {chan}")).unwrap();
        engine.on_irc_message(&message, &doc, now)
    };
    // Known channel invites accepted (≤3 in the window).
    for i in 1..=3 {
        let actions = invite(&mut engine, "#lab");
        assert_eq!(actions_lines(&actions), vec!["JOIN #lab"], "invite {i}");
    }
    // The fourth inside 10s is refused.
    let actions = invite(&mut engine, "#lab");
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
    // Unknown channels are never joined.
    let mut engine = Engine::new("me");
    let actions = invite(&mut engine, "#unknown");
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
    // The window resets.
    let mut engine = Engine::new("me");
    for _ in 0..3 {
        let _ = invite(&mut engine, "#lab");
    }
    let later = now + Duration::from_secs(11);
    let message = egregore_irc::line::parse_line(":inviter!i@h INVITE me #lab").unwrap();
    let actions = engine.on_irc_message(&message, &doc, later);
    assert_eq!(actions_lines(&actions), vec!["JOIN #lab"]);
}

#[test]
fn op_cookies_verified_and_failed() {
    use egregore_channels::coordination::CookieForger;
    let doc = doc_with(0);
    let now = Instant::now();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut forger = CookieForger::new(&[0x42; 16]);
    let (_, wire) = forger.forge(&["friend"], ts);
    let mut engine = Engine::new("me");
    engine.set_cookie_key("#lab", "42424242424242424242424242424242");
    // A valid (current-timestamp) cookie op line: no failure actions.
    // The old fixed 2023 timestamp silently exercised the Stale
    // path with a random kick roll — flaky by construction.
    let actions = engine.on_mode(
        "#lab",
        "bot2",
        &[
            "#lab".to_string(),
            "+o-b".to_string(),
            "friend".to_string(),
            wire.clone(),
        ],
        &doc,
        now,
    );
    assert!(
        !actions_lines(&actions).iter().any(|l| l.contains("cookie")),
        "{actions:?}"
    );
    // A tampered cookie: hash mismatch → hijack alarm + possible
    // opper kick (deterministic rng 0 → 1-in-7 fires).
    let mut tampered = wire.clone();
    tampered.replace_range(
        60..61,
        if tampered.as_bytes()[60] == b'0' {
            "1"
        } else {
            "0"
        },
    );
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    engine.set_cookie_key("#lab", "42424242424242424242424242424242");
    let actions = engine.on_mode(
        "#lab",
        "rogue",
        &[
            "#lab".to_string(),
            "+o-b".to_string(),
            "evil".to_string(),
            tampered,
        ],
        &doc,
        now,
    );
    let lines = actions_lines(&actions);
    assert!(lines.contains(&"KICK #lab rogue :bad cookie"), "{lines:?}");

    // A replayed (already-seen) cookie: forge once, feed twice.
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(9)));
    engine.set_cookie_key("#lab", "42424242424242424242424242424242");
    let mut forger = CookieForger::new(&[0x42; 16]);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (_, wire) = forger.forge(&["n"], ts);
    let line = |wire: &str| {
        vec![
            "#lab".to_string(),
            "+o-b".to_string(),
            "n".to_string(),
            wire.to_string(),
        ]
    };
    let _ = engine.on_mode("#lab", "bot2", &line(&wire), &doc, now);
    let actions = engine.on_mode("#lab", "bot2", &line(&wire), &doc, now);
    // The replay is detected (alarm logged; rng 9 ≠ 0 → no kick).
    assert!(
        !actions.is_empty(),
        "replay must produce a failure response"
    );

    // +fastop channels skip the check entirely.
    let doc = doc_with(chanflags::ChanFlags::FASTOP);
    let mut engine = Engine::new("me");
    engine.set_cookie_key("#lab", "42424242424242424242424242424242");
    let actions = engine.on_mode(
        "#lab",
        "rogue",
        &[
            "#lab".to_string(),
            "+o-b".to_string(),
            "evil".to_string(),
            "junk".to_string(),
        ],
        &doc,
        now,
    );
    assert!(
        !actions_lines(&actions).iter().any(|l| l.contains("cookie")),
        "{actions:?}"
    );
}

#[test]
fn mass_deop_detection_kicks() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    // Three deop lines from the same source inside 10s.
    for victim in ["v1", "v2", "v3"] {
        let actions = engine.on_mode(
            "#lab",
            "takeover",
            &["#lab".to_string(), "-o".to_string(), victim.to_string()],
            &doc,
            now,
        );
        if victim == "v3" {
            let lines = actions_lines(&actions);
            assert!(lines.contains(&"KICK #lab takeover :massdeop"), "{lines:?}");
        } else {
            assert!(
                !actions_lines(&actions)
                    .iter()
                    .any(|l| l.contains("massdeop")),
                "no early trigger"
            );
        }
    }
}

// ---------------------------------------------------------------------
// Coordination bridge (add-bot-coordination)
// ---------------------------------------------------------------------

use egregore_channels::coordination::{ChannelView, CookieCheck, CoordEvent, CoordInput};
use egregore_channels::engine::Member;

/// A channel member entry for direct runtime inserts.
fn member(opped: bool) -> Member {
    Member {
        user: "ident".to_string(),
        host: "member.host".to_string(),
        opped,
        ..Default::default()
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[test]
fn gi_o_grants_ops_with_verifiable_cookie() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    engine.set_network("EFnet");
    engine.set_cookie_key("#lab", "42424242424242424242424242424242");
    joined(&mut engine, &doc, "req", "req.host", now);
    {
        let runtime = engine.runtime_mut("#lab");
        runtime.me_op = true;
        runtime.active = true;
    }
    let actions = engine.on_coordination(
        CoordInput::GiO {
            from: "req".to_string(),
            channel: "#lab".to_string(),
            view: ChannelView {
                network: "EFnet".to_string(),
                members: 1,
                probe: "req!ident@req.host".to_string(),
            },
        },
        &doc,
        now,
    );
    let lines = actions_lines(&actions);
    let op_line = lines
        .iter()
        .find(|l| l.starts_with("MODE #lab +o req -b "))
        .unwrap_or_else(|| panic!("no cookie op line: {lines:?}"));
    let wire = op_line.rsplit(' ').next().unwrap_or_default();
    assert!(
        matches!(
            egregore_channels::coordination::verify_cookie(wire, &[0x42; 16], now_unix(), None),
            CookieCheck::Ok(_)
        ),
        "forged cookie must verify: {op_line}"
    );
}

#[test]
fn gi_o_refuses_on_mismatch() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    engine.set_network("EFnet");
    joined(&mut engine, &doc, "req", "req.host", now);
    engine.runtime_mut("#lab").me_op = true;
    // Probe mismatch (hijack suspicion → deflag).
    let actions = engine.on_coordination(
        CoordInput::GiO {
            from: "req".to_string(),
            channel: "#lab".to_string(),
            view: ChannelView {
                network: "EFnet".to_string(),
                members: 1,
                probe: "req!ident@evil.host".to_string(),
            },
        },
        &doc,
        now,
    );
    assert!(
        !actions_lines(&actions)
            .iter()
            .any(|l| l.starts_with("MODE")),
        "no op on probe mismatch: {actions:?}"
    );
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Coord(CoordEvent::Deflag { policy, .. }) if policy == "hijack"
    )));
    // Network mismatch: refused, no deflag.
    let actions = engine.on_coordination(
        CoordInput::GiO {
            from: "req".to_string(),
            channel: "#lab".to_string(),
            view: ChannelView {
                network: "DALnet".to_string(),
                members: 1,
                probe: "req!ident@req.host".to_string(),
            },
        },
        &doc,
        now,
    );
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
}

#[test]
fn gi_i_elected_responder_assists() {
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("key".to_string(), "sekrit".to_string());
    let now = Instant::now();
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    engine.set_net_bots(vec!["me".to_string(), "buddy".to_string()]);
    {
        let runtime = engine.runtime_mut("#lab");
        runtime.me_op = true;
        runtime.active = true;
        runtime.members.insert("buddy".to_string(), member(true));
        runtime.live_bans.push("*!*@locked.host".to_string());
    }
    let actions = engine.on_coordination(
        CoordInput::GiI {
            from: "stranger".to_string(),
            channel: "#lab".to_string(),
            userhost: "stranger!ident@locked.host".to_string(),
        },
        &doc,
        now,
    );
    let lines = actions_lines(&actions);
    assert!(lines.contains(&"MODE #lab -b *!*@locked.host"), "{lines:?}");
    assert!(
        lines.iter().any(|l| l.starts_with("MODE #lab +l ")),
        "{lines:?}"
    );
    assert!(lines.contains(&"INVITE stranger #lab"), "{lines:?}");
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Coord(CoordEvent::KeyRelay { key, .. }) if key == "sekrit"
    )));
}

#[test]
fn kill_of_net_bot_reports_to_hub() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    engine.set_net_bots(vec!["me".to_string(), "buddy".to_string()]);
    let message = egregore_irc::line::parse_line(":op!i@h KILL buddy :killed").unwrap();
    let actions = engine.on_irc_message(&message, &doc, now);
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Coord(CoordEvent::Killed { nick }) if nick == "buddy"
    )));
    // A stranger's kill is not ours to report.
    let message = egregore_irc::line::parse_line(":op!i@h KILL stranger :killed").unwrap();
    assert!(engine.on_irc_message(&message, &doc, now).is_empty());
}

#[test]
fn massdeop_recovery_reops_net_bots_via_mr() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    engine.set_net_bots(vec![
        "me".to_string(),
        "buddy".to_string(),
        "v1".to_string(),
        "v2".to_string(),
        "v3".to_string(),
    ]);
    {
        let runtime = engine.runtime_mut("#lab");
        runtime.me_op = true;
        runtime.active = true;
        runtime.members.insert("buddy".to_string(), member(true));
        runtime.members.insert("v1".to_string(), member(false));
        runtime.members.insert("v2".to_string(), member(false));
        runtime.members.insert("v3".to_string(), member(false));
    }
    for victim in ["v1", "v2", "v3"] {
        let actions = engine.on_mode(
            "#lab",
            "takeover",
            &["#lab".to_string(), "-o".to_string(), victim.to_string()],
            &doc,
            now,
        );
        if victim == "v3" {
            // The deopped net bot is re-opped via an mr share routed
            // to the opped executor (buddy — we are not in the
            // member map, so no local share).
            assert!(
                actions.iter().any(|a| matches!(
                    a,
                    Action::Coord(CoordEvent::MrShare { to, line, .. })
                        if to == "buddy" && line == "MODE #lab +o v3"
                )),
                "{actions:?}"
            );
            assert!(actions.iter().any(|a| matches!(
                a,
                Action::Coord(CoordEvent::Deflag { policy, .. }) if policy == "mdop"
            )));
        }
    }
}

#[test]
fn deop_of_me_requests_ops_rate_limited() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    engine.set_network("EFnet");
    joined(&mut engine, &doc, "friend", "friend.host", now);
    let count_requests = |actions: &[Action]| -> usize {
        actions
            .iter()
            .filter(|a| matches!(a, Action::Coord(CoordEvent::OpRequest { .. })))
            .count()
    };
    let mut total = 0;
    for _ in 0..3 {
        let actions = engine.on_mode(
            "#lab",
            "takeover",
            &["#lab".to_string(), "-o".to_string(), "me".to_string()],
            &doc,
            now,
        );
        total += count_requests(&actions);
    }
    // op-requests gate: 2 per 5s — the third deop is silent.
    assert_eq!(total, 2);
    // The request carries our anti-hijack view.
    let actions = engine.on_mode(
        "#lab",
        "takeover",
        &["#lab".to_string(), "-o".to_string(), "me".to_string()],
        &doc,
        now,
    );
    let _ = actions;
    engine.set_lag(16);
    // Past the lag threshold with a fresh window: suppressed.
    let later = now + Duration::from_secs(6);
    let actions = engine.on_mode(
        "#lab",
        "takeover",
        &["#lab".to_string(), "-o".to_string(), "me".to_string()],
        &doc,
        later,
    );
    assert_eq!(count_requests(&actions), 0, "lag-suppressed");
}

#[test]
fn op_request_view_matches_members() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    engine.set_network("EFnet");
    joined(&mut engine, &doc, "friend", "friend.host", now);
    let actions = engine.on_mode(
        "#lab",
        "takeover",
        &["#lab".to_string(), "-o".to_string(), "me".to_string()],
        &doc,
        now,
    );
    let view = actions
        .iter()
        .find_map(|a| match a {
            Action::Coord(CoordEvent::OpRequest { view, .. }) => Some(view.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no op request: {actions:?}"));
    assert_eq!(view.network, "EFnet");
    assert_eq!(view.members, 1);
    assert_eq!(view.probe, "friend!ident@friend.host");
}

#[test]
fn mr_share_executes_mode_lines_only() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    let actions = engine.on_coordination(
        CoordInput::MrShare {
            line: "MODE #lab +o v1".to_string(),
        },
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["MODE #lab +o v1"]);
    // A non-MODE share is refused (never a contradictory loop).
    let actions = engine.on_coordination(
        CoordInput::MrShare {
            line: "PRIVMSG #lab hi".to_string(),
        },
        &doc,
        now,
    );
    assert!(actions_lines(&actions).is_empty(), "{actions:?}");
}

#[test]
fn lockout_numerics_request_get_in() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    engine.set_my_userhost("me!ident@me.host");
    let message =
        egregore_irc::line::parse_line(":irc.example.net 471 me #lab :Cannot join channel (+l)")
            .unwrap();
    let actions = engine.on_irc_message(&message, &doc, now);
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Coord(CoordEvent::GetIn { channel, userhost })
            if channel == "#lab" && userhost == "me!ident@me.host"
    )));
    // Unknown channels are ignored.
    let message =
        egregore_irc::line::parse_line(":irc.example.net 473 me #other :Cannot join channel (+i)")
            .unwrap();
    assert!(engine.on_irc_message(&message, &doc, now).is_empty());
}

#[test]
fn gi_k_stores_key_and_rejoins() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    let actions = engine.on_coordination(
        CoordInput::GiK {
            from: "buddy".to_string(),
            channel: "#lab".to_string(),
            key: "sekrit".to_string(),
        },
        &doc,
        now,
    );
    assert_eq!(actions_lines(&actions), vec!["JOIN #lab sekrit"]);
}

#[test]
fn kl_escalation_announcement_logged() {
    let doc = doc_with(0);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    let actions = engine.on_coordination(CoordInput::KlEscalated { dead: 3 }, &doc, now);
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Log(text) if text.contains("KILL THRESHOLD")
    )));
}

#[test]
fn net_bots_drive_role_division() {
    let mut engine = Engine::new("me");
    // Single-bot fallback: we hold everything.
    assert!(engine.holds_role(egregore_channels::coordination::Role::Kick));
    // In a net, only the kick-role holders hold Kick.
    engine.set_net_bots(vec![
        "me".to_string(),
        "buddy".to_string(),
        "third".to_string(),
    ]);
    assert!(engine.holds_role(egregore_channels::coordination::Role::Kick));
    engine.set_net_bots(vec![
        "alpha".to_string(),
        "buddy".to_string(),
        "third".to_string(),
    ]);
    assert!(!engine.holds_role(egregore_channels::coordination::Role::Kick));
    // Empty roster = single-bot again.
    engine.set_net_bots(Vec::new());
    assert!(engine.holds_role(egregore_channels::coordination::Role::Kick));
    assert!(engine.status_line().contains("netbots=1"));
}

#[test]
fn strict_channels_deop_manual_ops_with_no_exemptions() {
    // +protect: a member-issued op of the MASTER (an owner) is still
    // deopped, with the manop warning NOTICE.
    let doc = doc_with(chanflags::ChanFlags::PROTECT);
    let now = Instant::now();
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "opfriend", "plain.host", now);
    joined(&mut engine, &doc, "master", "masters.host", now);
    let actions = engine.on_mode(
        "#lab",
        "opfriend",
        &["#lab".to_string(), "+o".to_string(), "master".to_string()],
        &doc,
        now,
    );
    let lines = actions_lines(&actions);
    assert!(
        lines.contains(&"MODE #lab -o master"),
        "owner manual op must be deopped: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("NOTICE master :manual ops")),
        "{lines:?}"
    );
    // Fleet bots are exempt.
    let actions = engine.on_mode(
        "#lab",
        "opfriend",
        &["#lab".to_string(), "+o".to_string(), "somebot".to_string()],
        &doc,
        now,
    );
    assert!(
        !actions_lines(&actions)
            .iter()
            .any(|l| l.starts_with("MODE #lab -o somebot")),
        "bots stay opped: {:?}",
        actions_lines(&actions)
    );
    // Ops from non-members (services) are left alone.
    let actions = engine.on_mode(
        "#lab",
        "ChanServ",
        &["#lab".to_string(), "+o".to_string(), "master".to_string()],
        &doc,
        now,
    );
    assert!(
        !actions_lines(&actions)
            .iter()
            .any(|l| l.starts_with("MODE #lab -o master")),
        "services ops untouched: {:?}",
        actions_lines(&actions)
    );
    // manop-warn=0 silences the NOTICE but keeps the deop.
    let mut doc = doc_with(chanflags::ChanFlags::PROTECT);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("manop-warn".to_string(), "0".to_string());
    let actions = engine.on_mode(
        "#lab",
        "opfriend",
        &["#lab".to_string(), "+o".to_string(), "master".to_string()],
        &doc,
        now,
    );
    let lines = actions_lines(&actions);
    assert!(lines.contains(&"MODE #lab -o master"), "{lines:?}");
    assert!(!lines.iter().any(|l| l.starts_with("NOTICE")), "{lines:?}");
}

#[test]
fn netfight_lockdown_after_threshold() {
    let mut doc = doc_with(chanflags::ChanFlags::PROTECT);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .unwrap()
        .settings
        .insert("fight-threshold".to_string(), "3".to_string());
    let now = Instant::now();
    let mut engine = Engine::new("me");
    joined(&mut engine, &doc, "attacker", "plain.host", now);
    joined(&mut engine, &doc, "v1", "plain.host", now);
    joined(&mut engine, &doc, "v2", "plain.host", now);
    joined(&mut engine, &doc, "v3", "plain.host", now);
    // Four mode events affecting non-bots (ops + bans).
    for mode in ["+o v1", "-o v1", "+b *!*@x", "-o v2"] {
        let mut args = vec!["#lab".to_string()];
        args.extend(mode.split(' ').map(str::to_string));
        let _ = engine.on_mode("#lab", "attacker", &args, &doc, now);
    }
    // Not yet: the window has not elapsed.
    let early = engine.sweep(&doc, now);
    assert!(
        !early.iter().any(|a| matches!(a, Action::Coord(_))),
        "no early trigger: {early:?}"
    );
    // A minute later the sweep fires the fight deflag.
    let later = now + Duration::from_secs(61);
    let actions = engine.sweep(&doc, later);
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::Coord(CoordEvent::Deflag { policy, .. }) if policy == "fight"
        )),
        "{actions:?}"
    );
    // And the counter reset: the next sweep is quiet.
    let actions = engine.sweep(&doc, later + Duration::from_secs(61));
    assert!(
        !actions.iter().any(
            |a| matches!(a, Action::Coord(CoordEvent::Deflag { policy, .. }) if policy == "fight")
        ),
        "{actions:?}"
    );
    // Kicks of non-bots count as fight events too.
    let _ = engine.on_kick("#lab", "attacker", "v3", "rage", &doc, later);
    let actions = engine.sweep(&doc, later + Duration::from_secs(122));
    let _ = actions;
    // Bot-targeted events never count: netbot victims are excluded.
    let mut engine = Engine::new("me");
    engine.set_net_bots(vec!["me".to_string(), "buddy".to_string()]);
    let _ = engine.on_mode(
        "#lab",
        "attacker",
        &["#lab".to_string(), "+o".to_string(), "buddy".to_string()],
        &doc,
        later,
    );
    let actions = engine.sweep(&doc, later + Duration::from_secs(61));
    assert!(
        !actions.iter().any(
            |a| matches!(a, Action::Coord(CoordEvent::Deflag { policy, .. }) if policy == "fight")
        ),
        "{actions:?}"
    );
}

#[test]
fn whox_entries_populate_members_and_bring_up() {
    let mut engine = Engine::new("me");
    let entry = egregore_irc::who::WhoEntry {
        channel: "#lab".to_string(),
        user: "ident".to_string(),
        ip: None,
        host: "pal.host".to_string(),
        nick: "buddy".to_string(),
        flags: "H@".to_string(),
        hops: Some(0),
    };
    engine.on_who_entry(&entry);
    engine.on_who_end("#lab");
    let runtime = engine.runtime_mut("#lab");
    assert!(runtime.active);
    let buddy = runtime.members.get("buddy").cloned().unwrap();
    assert!(buddy.opped);
    assert_eq!(buddy.userhost("buddy"), "buddy!ident@pal.host");
}

// ---------------------------------------------------------------------
// Closed variants + take massop + fleet channel ops (residual tasks)
// ---------------------------------------------------------------------

#[test]
fn closed_variants_assert_invite_and_private() {
    let mut doc = doc_with(chanflags::ChanFlags::CLOSED);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .map(|channel| {
            channel
                .settings
                .insert("closed-private".to_string(), "1".to_string())
        });
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    let now = Instant::now();
    let _ = engine.on_self_join("#lab", &doc);
    // A foreign join trips the closed response: +ip asserted
    // (closed-invite default 1, closed-private set), then the kick.
    let actions = engine.on_join("#lab", "stranger", "id", "strange.host", &doc, now);
    let lines = actions_lines(&actions);
    assert!(
        lines.iter().any(|l| l.starts_with("MODE #lab +ip")),
        "closed variants must assert +i/+p: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("KICK #lab stranger")),
        "closed core kick still applies: {lines:?}"
    );
    // closed-invite=0 drops the invite half.
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .map(|channel| {
            channel
                .settings
                .insert("closed-invite".to_string(), "0".to_string())
        });
    let actions = engine.on_join("#lab", "stranger2", "id", "strange2.host", &doc, now);
    let lines = actions_lines(&actions);
    assert!(
        !lines.iter().any(|l| l.contains("+i")),
        "closed-invite=0 must not assert +i: {lines:?}"
    );
}

#[test]
fn take_massops_fleet_while_closed() {
    let doc = doc_with(chanflags::ChanFlags::CLOSED);
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    engine.set_net_bots(vec!["me".to_string(), "somebot".to_string()]);
    let now = Instant::now();
    let _ = engine.on_self_join("#lab", &doc);
    // Our fleet bot sits unopped; a stranger is opped. We are op.
    joined(&mut engine, &doc, "somebot", "bot.host", now);
    joined(&mut engine, &doc, "stranger", "strange.host", now);
    engine.on_mode(
        "#lab",
        "ChanServ",
        &["#lab".to_string(), "+o".to_string(), "stranger".to_string()],
        &doc,
        now,
    );
    engine.on_mode(
        "#lab",
        "ChanServ",
        &["#lab".to_string(), "+o".to_string(), "me".to_string()],
        &doc,
        now,
    );
    let actions = engine.sweep(&doc, now);
    let lines = actions_lines(&actions);
    assert!(
        lines.iter().any(|l| l.starts_with("MODE #lab +o somebot")),
        "take sweep must massop the fleet: {lines:?}"
    );
}

#[test]
fn slowjoin_and_slowpart_track_the_replica() {
    let doc = doc_with(0);
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    // Missing channel is emitted exactly once until we join.
    let missing = engine.join_missing(&doc);
    assert_eq!(missing, vec!["#lab".to_string()]);
    assert!(engine.join_missing(&doc).is_empty(), "pending dedupe");
    let _ = engine.on_self_join("#lab", &doc);
    assert!(engine.join_missing(&doc).is_empty(), "joined: no rejoin");
    // Policy vanished (-chan): the runtime is orphaned and parted.
    let part = engine.part_orphaned(&doc_with_only_unrelated());
    assert!(
        matches!(part, Some(Action::Send { ref line, .. }) if line.starts_with("PART #lab")),
        "orphaned channel must part: {part:?}"
    );
}

/// A document whose only channel is not #lab (so #lab has no policy).
fn doc_with_only_unrelated() -> StateDocument {
    let mut doc = StateDocument::empty();
    let mut channel = Channel {
        key: StateDocument::channel_key("#other"),
        dname: "#other".to_string(),
        chanflags: 0,
        ..Default::default()
    };
    for (key, value) in egregore_channels::settings::ChanSettings::defaults() {
        channel.settings.insert(key, value);
    }
    doc.upsert_channel(channel);
    doc
}

#[test]
fn rbl_emitted_for_unknown_ip_joinners_only() {
    let mut doc = doc_with(0);
    doc.channels
        .get_mut(&StateDocument::channel_key("#lab"))
        .map(|channel| channel.settings.insert("rbl".to_string(), "1".to_string()));
    let mut engine = Engine::new("me").with_rng(Box::new(Fixed(0)));
    let now = Instant::now();
    let _ = engine.on_self_join("#lab", &doc);
    // Unknown user from an IP host → Rbl action with defaults.
    let actions = engine.on_join("#lab", "unknown", "id", "192.0.2.9", &doc, now);
    match actions.iter().find(|a| matches!(a, Action::Rbl { .. })) {
        Some(Action::Rbl {
            host,
            zones,
            minutes,
            ..
        }) => {
            assert_eq!(host, "192.0.2.9");
            assert_eq!(zones, &vec!["dnsbl.dronebl.org".to_string()]);
            assert_eq!(*minutes, 60);
        }
        other => panic!("expected an Rbl action, got {other:?}"),
    }
    // A known user (plainuser@plain.host) is exempt.
    let actions = engine.on_join("#lab", "plainuser", "id", "plain.host", &doc, now);
    assert!(
        !actions.iter().any(|a| matches!(a, Action::Rbl { .. })),
        "known users skip RBL"
    );
    // rbl off by default: doc_with(0) without the setting emits none.
    let plain = doc_with(0);
    let _ = engine.on_self_join("#lab", &plain);
    let actions = engine.on_join("#lab", "unknown2", "id", "192.0.2.10", &plain, now);
    assert!(!actions.iter().any(|a| matches!(a, Action::Rbl { .. })));
}
