//! Wraith console classes (openspec change `add-observability`;
//! FEATURES §14, wraith `log.h` parity): the 19 one-letter classes,
//! per-user subscription sets, and parse/render helpers.

/// The wraith one-letter log classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// m — msgs/notice/ctcps.
    Msgs,
    /// p — public msg/notice/ctcps.
    Public,
    /// j — channel joins/parts/etc.
    Join,
    /// k — mode changes/kicks/bans.
    Modes,
    /// c — user dcc or msg commands.
    Cmds,
    /// o — other misc bot things.
    Misc,
    /// b — bot notices.
    Bots,
    /// r — raw server stuff coming in.
    Raw,
    /// x — file transfer commands and stats.
    Files,
    /// e — misc errors.
    Errors,
    /// g — op system (get-in).
    Getin,
    /// u — warnings.
    Warn,
    /// s — server information.
    Serv,
    /// d — debug.
    Debug,
    /// w — wallops.
    Wall,
    /// v — server output.
    Srvout,
    /// t — botnet traffic.
    Botnet,
    /// h — share traffic.
    Botshare,
}

impl Class {
    pub const ALL: [Class; 18] = [
        Class::Msgs,
        Class::Public,
        Class::Join,
        Class::Modes,
        Class::Cmds,
        Class::Misc,
        Class::Bots,
        Class::Raw,
        Class::Files,
        Class::Errors,
        Class::Getin,
        Class::Warn,
        Class::Serv,
        Class::Debug,
        Class::Wall,
        Class::Srvout,
        Class::Botnet,
        Class::Botshare,
    ];

    pub fn letter(self) -> char {
        match self {
            Class::Msgs => 'm',
            Class::Public => 'p',
            Class::Join => 'j',
            Class::Modes => 'k',
            Class::Cmds => 'c',
            Class::Misc => 'o',
            Class::Bots => 'b',
            Class::Raw => 'r',
            Class::Files => 'x',
            Class::Errors => 'e',
            Class::Getin => 'g',
            Class::Warn => 'u',
            Class::Serv => 's',
            Class::Debug => 'd',
            Class::Wall => 'w',
            Class::Srvout => 'v',
            Class::Botnet => 't',
            Class::Botshare => 'h',
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Class::Msgs => "msgs/notice/ctcps",
            Class::Public => "public msg/notice/ctcps",
            Class::Join => "channel joins/parts/etc",
            Class::Modes => "mode changes/kicks/bans",
            Class::Cmds => "user commands",
            Class::Misc => "misc bot things",
            Class::Bots => "bot notices",
            Class::Raw => "raw server input",
            Class::Files => "file transfers",
            Class::Errors => "errors",
            Class::Getin => "op system (get-in)",
            Class::Warn => "warnings",
            Class::Serv => "server information",
            Class::Debug => "debug",
            Class::Wall => "wallops",
            Class::Srvout => "server output",
            Class::Botnet => "botnet traffic",
            Class::Botshare => "share traffic",
        }
    }

    pub fn from_letter(letter: char) -> Option<Class> {
        Class::ALL
            .iter()
            .copied()
            .find(|class| class.letter() == letter.to_ascii_lowercase())
    }
}

/// A subscription set of classes (wraith console flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassSet(u32);

impl ClassSet {
    pub fn empty() -> Self {
        ClassSet(0)
    }

    /// Everything a sane operator wants by default: errors, warnings,
    /// server, botnet, misc, modes, join, cmds (wraith's default
    /// console view, less the raw firehose).
    pub fn default_view() -> Self {
        Self::from_letters("ekosbtjomcg").unwrap_or_else(|| Self::empty().with(Class::Errors))
    }

    pub fn with(mut self, class: Class) -> Self {
        let bit = Class::ALL.iter().position(|c| *c == class).unwrap_or(0);
        self.0 |= 1 << bit;
        self
    }

    pub fn contains(self, class: Class) -> bool {
        let Some(bit) = Class::ALL.iter().position(|c| *c == class) else {
            return false;
        };
        self.0 & (1 << bit) != 0
    }

    /// Parse a class-letter string; unknown letters are skipped.
    pub fn from_letters(letters: &str) -> Option<Self> {
        let mut set = Self::empty();
        let mut any = false;
        for letter in letters.chars() {
            if let Some(class) = Class::from_letter(letter) {
                set = set.with(class);
                any = true;
            }
        }
        any.then_some(set)
    }

    /// Render as sorted letters.
    pub fn letters(self) -> String {
        let mut out = String::new();
        for class in Class::ALL {
            if self.contains(class) {
                out.push(class.letter());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_round_trip_wraith_table() {
        for class in Class::ALL {
            assert_eq!(Class::from_letter(class.letter()), Some(class));
            assert!(!class.describe().is_empty());
        }
        assert_eq!(Class::ALL.len(), 18);
    }

    #[test]
    fn sets_parse_and_render() {
        let set = ClassSet::from_letters("mjk").unwrap();
        assert!(set.contains(Class::Msgs));
        assert!(set.contains(Class::Join));
        assert!(set.contains(Class::Modes));
        assert!(!set.contains(Class::Errors));
        assert_eq!(set.letters(), "mjk");
        // Unknown letters are skipped, not fatal.
        let set = ClassSet::from_letters("m?z!").unwrap();
        assert_eq!(set.letters(), "m");
        assert!(ClassSet::from_letters("??").is_none());
        let default = ClassSet::default_view();
        assert!(default.contains(Class::Errors));
        assert!(!default.contains(Class::Raw));
    }
}
