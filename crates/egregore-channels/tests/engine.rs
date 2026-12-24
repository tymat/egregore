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
    let mut forger = CookieForger::new(&[0x42; 16]);
    let (_, wire) = forger.forge(&["friend"], 1_700_000_000);
    let mut engine = Engine::new("me");
    engine.set_cookie_key("#lab", "42424242424242424242424242424242");
    // A valid cookie op line: no failure actions.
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
