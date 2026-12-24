//! Fleet command targeting and the dangerous-command blocklist
//! (openspec change `add-web-gui`; wraith `botcmd` semantics).

use std::collections::HashSet;

use egregore_store::doc::StateDocument;
use egregore_store::users;

/// Commands that must never run fleet-wide without explicit opt-in.
pub const DANGEROUS: [&str; 9] = [
    "die", "restart", "suicide", "kill", "shutdown", "rehash", "jump", "update", "rollback",
];

/// Whether an opt-in is required for this command word.
pub fn is_dangerous(command: &str) -> bool {
    let head = command.split_whitespace().next().unwrap_or("");
    DANGEROUS.contains(&head)
}

/// A parsed fleet target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Exact bot nick.
    Exact(String),
    /// `*` — every linked bot.
    All,
    /// `?` — one random leaf.
    Random,
    /// `%group` — every bot in a group.
    Group(String),
}

/// Parse a target spec (exact / `*` / `?` / `%group`).
pub fn parse_target(spec: &str) -> Result<Target, String> {
    match spec {
        "*" => Ok(Target::All),
        "?" => Ok(Target::Random),
        _ if spec.starts_with('%') => {
            let group = spec.get(1..).unwrap_or_default();
            if group.is_empty() {
                Err("`%` needs a group name".to_string())
            } else {
                Ok(Target::Group(group.to_string()))
            }
        }
        _ => {
            if spec.is_empty()
                || spec.contains('*')
                || spec.contains('%')
                || spec.chars().any(|c| c.is_whitespace())
            {
                Err(format!("bad target `{spec}`"))
            } else {
                Ok(Target::Exact(spec.to_string()))
            }
        }
    }
}

/// Resolve a target to the bot handles it covers (intersection with
/// the currently linked set is the caller's job — this covers the
/// state's bot records).
pub fn resolve_target(
    document: &StateDocument,
    target: &Target,
    linked: &HashSet<String>,
) -> Vec<String> {
    let bots: Vec<String> = document
        .users
        .values()
        .filter(|record| record.bot)
        .map(|record| record.handle.clone())
        .collect();
    match target {
        Target::Exact(nick) => {
            if bots.contains(nick) && linked.contains(nick) {
                vec![nick.clone()]
            } else {
                Vec::new()
            }
        }
        Target::All => linked.iter().cloned().collect(),
        Target::Random => {
            // Deterministic-ish pick: lowest nick among linked leaves.
            let mut candidates: Vec<String> = linked
                .iter()
                .filter(|nick| bots.contains(nick))
                .cloned()
                .collect();
            candidates.sort();
            candidates.into_iter().take(1).collect()
        }
        Target::Group(group) => document
            .users
            .values()
            .filter(|record| record.bot && users::in_group(record, group))
            .filter(|record| linked.contains(&record.handle))
            .map(|record| record.handle.clone())
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egregore_store::doc::{Flags, UserRecord};

    fn doc() -> StateDocument {
        let mut doc = StateDocument::empty();
        for (nick, group) in [("b1", None), ("b2", Some("edge")), ("b3", Some("edge"))] {
            let mut record = UserRecord {
                email: format!("{nick}@bot.invalid"),
                handle: nick.to_string(),
                bot: true,
                flags: Flags::OP,
                ..Default::default()
            };
            if let Some(group) = group {
                record.groups = vec![group.to_string()];
            }
            doc.users.insert(nick.to_string(), record);
        }
        doc
    }

    fn linked() -> HashSet<String> {
        ["b1".to_string(), "b2".to_string()].into_iter().collect()
    }

    #[test]
    fn target_parsing() {
        assert_eq!(parse_target("*").unwrap(), Target::All);
        assert_eq!(parse_target("?").unwrap(), Target::Random);
        assert_eq!(parse_target("%edge").unwrap(), Target::Group("edge".into()));
        assert_eq!(parse_target("b1").unwrap(), Target::Exact("b1".into()));
        assert!(parse_target("").is_err());
        assert!(parse_target("%").is_err());
        assert!(parse_target("a b").is_err());
    }

    #[test]
    fn target_resolution() {
        let document = doc();
        let linked = linked();
        assert_eq!(
            resolve_target(&document, &Target::Exact("b1".into()), &linked),
            vec!["b1".to_string()]
        );
        // b3 exists but is not linked → excluded everywhere.
        assert!(resolve_target(&document, &Target::Exact("b3".into()), &linked).is_empty());
        let mut all = resolve_target(&document, &Target::All, &linked);
        all.sort();
        assert_eq!(all, vec!["b1".to_string(), "b2".to_string()]);
        assert_eq!(
            resolve_target(&document, &Target::Random, &linked),
            vec!["b1".to_string()]
        );
        assert_eq!(
            resolve_target(&document, &Target::Group("edge".into()), &linked),
            vec!["b2".to_string()]
        );
    }

    #[test]
    fn dangerous_blocklist() {
        assert!(is_dangerous("die"));
        assert!(is_dangerous("restart now"));
        assert!(!is_dangerous("status"));
        assert!(!is_dangerous(".bots"));
    }
}
