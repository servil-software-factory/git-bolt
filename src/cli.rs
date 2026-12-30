//! Reads the command line by the table in `help.rs`, and makes the texts of `git bolt help` from it.

use crate::help::{COMMANDS, EXIT_CODES, GONE};
use git_bolt::error::BoltError;
use std::ops::RangeInclusive;

/// Whether a CLI option is a boolean flag, takes one value, or may be repeated.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Arity {
    Flag,
    One(&'static str),
    Many(&'static str),
}

/// One CLI option declared in `help.rs` and parsed directly by [`Args::parse`].
#[derive(Clone, Copy)]
pub struct Opt {
    pub name: &'static str,
    pub arity: Arity,
    pub help: &'static str,
}

impl Opt {
    pub const fn flag(name: &'static str, help: &'static str) -> Self {
        Self { name, arity: Arity::Flag, help }
    }

    pub const fn one(name: &'static str, value: &'static str, help: &'static str) -> Self {
        Self { name, arity: Arity::One(value), help }
    }

    pub const fn many(name: &'static str, value: &'static str, help: &'static str) -> Self {
        Self { name, arity: Arity::Many(value), help }
    }

    fn label(&self) -> String {
        match self.arity {
            Arity::Flag => self.name.to_owned(),
            Arity::One(value) | Arity::Many(value) => format!("{} {value}", self.name),
        }
    }

    const fn has_value(&self) -> bool {
        !matches!(self.arity, Arity::Flag)
    }

    const fn repeatable(&self) -> bool {
        matches!(self.arity, Arity::Many(_))
    }
}

pub struct Command {
    /// One word, or two as in `verify tag`.
    pub name: &'static str,
    /// The line in the overview.
    pub summary: &'static str,
    /// What can follow the name, on one line or on several.
    pub usage: &'static [&'static str],
    pub about: &'static str,
    /// The options of this command: each entry drives both `--help` rendering and CLI parsing.
    pub options: &'static [Opt],
    /// What else there is to say.
    pub more: &'static str,
    /// How many arguments there can be besides the options.
    pub operands: RangeInclusive<usize>,
    pub run: fn(&Args) -> Result<(), BoltError>,
}

impl Command {
    fn usage(&self) -> String {
        let lines = self.usage.iter().enumerate();
        lines.map(|(n, line)| format!("{} git bolt {} {line}", if n == 0 { "usage:" } else { "      " }, self.name).trim_end().to_owned() + "\n").collect()
    }

    fn help(&self) -> String {
        let labels: Vec<String> = self.options.iter().map(Opt::label).collect();
        let width = labels.iter().map(String::len).max().unwrap_or(0) + 3;
        let indent = format!("\n{}", " ".repeat(width));
        let options: String = labels.iter().zip(self.options).map(|(label, opt)| format!("{label:width$}{}\n", opt.help.replace('\n', &indent))).collect();
        let parts = [self.usage(), format!("{}\n", self.about), options, format!("{}\n", self.more)];
        parts.into_iter().filter(|part| part.len() > 1).collect::<Vec<_>>().join("\n")
    }

    /// Look up an option declared on this command.
    fn option(&self, name: &str) -> Option<&'static Opt> {
        self.options.iter().find(|opt| opt.name == name)
    }
}

/// What follows the name of a command.
pub struct Args {
    command: &'static Command,
    options: Vec<(&'static str, String)>,
    pub operands: Vec<String>,
}

fn is_help(word: &str) -> bool {
    word == "-h" || word == "--help"
}

impl Args {
    /// `None` if the help is wanted. The value of an option can look like that too.
    fn parse(command: &'static Command, words: &[String]) -> Result<Option<Self>, String> {
        let mut args = Self { command, options: Vec::new(), operands: Vec::new() };
        let mut words = words.iter();
        while let Some(word) = words.next() {
            if word == "--" {
                args.operands.extend(words.by_ref().cloned());
            } else if is_help(word) {
                return Ok(None);
            } else if !word.starts_with('-') {
                args.operands.push(word.clone());
            } else {
                let (name, value) = word.split_once('=').filter(|_| word.starts_with("--")).map_or((word.as_str(), None), |(name, value)| (name, Some(value)));
                let opt = command.option(name).ok_or_else(|| format!("there is no option {name}"))?;
                let (name, has_value, repeatable) = (opt.name, opt.has_value(), opt.repeatable());
                let value = match (has_value, value) {
                    (false, None) => String::new(),
                    (false, Some(_)) => return Err(format!("{name} has no value")),
                    (true, Some(value)) => value.to_owned(),
                    // `--policy --check` is not about a file with the name `--check`, but `-m "---"` is a message.
                    (true, None) => words
                        .next()
                        .filter(|value| command.option(value.split('=').next().unwrap_or_default()).is_none())
                        .ok_or_else(|| format!("{name} needs a value"))?
                        .clone(),
                };
                if has_value && args.has(name) && !repeatable {
                    return Err(format!("{name} is there twice"));
                }
                args.options.push((name, value));
            }
        }
        match command.operands.contains(&args.operands.len()) {
            true => Ok(Some(args)),
            false if *command.operands.end() == 0 => Err(format!("`git bolt {}` has only options after it, not {:?}", command.name, args.operands[0])),
            false => Err("too few or too many arguments".to_owned()),
        }
    }

    pub fn has(&self, option: &str) -> bool {
        self.values(option).next().is_some()
    }

    /// The values of an option, which has to be one of this command.
    pub fn values(&self, option: &str) -> impl Iterator<Item = &str> {
        assert!(self.command.option(option).is_some(), "{} has no option {option}", self.command.name);
        self.options.iter().filter(move |(name, _)| *name == option).map(|(_, value)| value.as_str())
    }

    pub fn value(&self, option: &str) -> Option<&str> {
        self.values(option).next()
    }

    pub fn operand(&self, n: usize) -> Option<&str> {
        self.operands.get(n).map(String::as_str)
    }

    /// An error if more than one of these options is there.
    pub fn at_most_one(&self, options: &[&str]) -> Result<(), BoltError> {
        let used: Vec<&str> = options.iter().copied().filter(|option| self.has(option)).collect();
        if used.len() < 2 { Ok(()) } else { Err(self.wrong(&format!("{} cannot be used together", used.join(" and ")))) }
    }

    /// The error for a command that is not used as it has to be.
    pub fn wrong(&self, why: &str) -> BoltError {
        BoltError::policy(format!("{why}\n{}`git bolt help {}` says more.", self.command.usage(), self.command.name))
    }
}

pub fn overview() -> String {
    let width = COMMANDS.iter().map(|command| command.name.len()).max().unwrap_or(0) + 3;
    let commands: String = COMMANDS.iter().map(|command| format!("  git bolt {:width$}{}\n", command.name, command.summary)).collect();
    format!(
        "git-bolt gives every commit a second ID, its BLAKE3 digest, and says so when something does not fit it.\n\n{commands}\n{EXIT_CODES}\n`git bolt help <command>` says more about a command.\n"
    )
}

/// The help text of a command.
fn help(name: &str) -> Option<String> {
    COMMANDS.iter().find(|command| command.name == name).map(Command::help)
}

/// Runs a command, or returns the text that was asked for.
pub fn run(words: &[String]) -> Result<Option<String>, BoltError> {
    let no_command = |name: &str| match GONE.iter().find(|(gone, _)| *gone == name) {
        Some((_, instead)) => BoltError::policy(format!("`git bolt {name}` is no longer there: {instead}")),
        None => BoltError::policy(format!("there is no command {name:?}\n\n{}", overview())),
    };
    let first = match words.first().map(String::as_str) {
        None | Some("-h" | "--help") => return Ok(Some(overview())),
        Some("help") if words.len() == 1 => return Ok(Some(overview())),
        Some("help") => {
            let name = words[1..].join(" ");
            return help(&name).map(Some).ok_or_else(|| no_command(&name));
        }
        Some("-V" | "--version") => "version",
        Some(first) => first,
    };
    let two = words.get(1).map(|second| format!("{first} {second}"));
    let named = |name: &str| COMMANDS.iter().find(|command| command.name == name);
    let (command, rest) = match (two.as_deref().and_then(named), named(first)) {
        (Some(command), _) => (command, &words[2..]),
        (None, _) if two.as_deref().is_some_and(|two| GONE.iter().any(|(gone, _)| *gone == two)) => return Err(no_command(two.as_deref().unwrap_or_default())),
        (None, Some(command)) => (command, &words[1..]),
        (None, None) => return Err(no_command(first)),
    };
    let args = if command.name == "fetch" {
        // `git fetch` knows its own options.
        let is_asked = rest.iter().take_while(|word| *word != "--").any(|word| is_help(word));
        (!is_asked).then(|| Args { command, options: Vec::new(), operands: rest.to_vec() })
    } else {
        Args::parse(command, rest).map_err(|why| Args { command, options: Vec::new(), operands: Vec::new() }.wrong(&why))?
    };
    let Some(args) = args else { return Ok(Some(command.help())) };
    (command.run)(&args)?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(name: &str, words: &[&str]) -> Result<Args, String> {
        let command = COMMANDS.iter().find(|command| command.name == name).unwrap();
        Args::parse(command, &words.iter().map(|word| (*word).to_owned()).collect::<Vec<_>>()).map(|args| args.expect("nobody asks for help"))
    }

    #[test]
    fn options_and_arguments_are_read_by_the_table() {
        let args = parse("check", &["--expect", "a", "--json", "--expect=b", "HEAD"]).unwrap();
        assert_eq!((args.values("--expect").collect::<Vec<_>>(), args.operand(0)), (vec!["a", "b"], Some("HEAD")));
        assert!(args.has("--json") && !args.has("--strict") && args.at_most_one(&["--json", "--strict"]).is_ok());
        assert!(args.at_most_one(&["--json", "--expect"]).is_err());
        assert_eq!(parse("check", &["--", "--json"]).unwrap().operand(0), Some("--json"));
        assert!(parse("check", &["--json", "--json"]).is_ok(), "that says nothing else than once");
        assert_eq!(parse("tag", &["v1", "-m", "- one"]).unwrap().value("-m"), Some("- one"));
        assert_eq!(parse("tag", &["v1", "-m", "--- release ---"]).unwrap().value("-m"), Some("--- release ---"));
        for (name, words) in [
            ("check", &["--what"][..]),
            ("check", &["--expect"]),
            ("check", &["--expect", "--json"]),
            ("check", &["--json=yes"]),
            ("check", &["a", "b"]),
            ("verify", &["HEAD"]),
            ("lock", &["--policy", "a", "--policy", "b"]),
            ("verify tag", &[]),
        ] {
            assert!(parse(name, words).is_err(), "{name} {words:?}");
        }
    }

    /// The usage lines are written by hand, so they are compared with the options.
    #[test]
    fn the_usage_names_the_options_of_each_command() {
        for command in COMMANDS {
            let usage = command.usage.join(" ");
            let named: std::collections::BTreeSet<&str> = usage.split(['[', ']', '|', ' ']).filter(|word| word.starts_with('-')).collect();
            let known: std::collections::BTreeSet<&str> = command.options.iter().map(|opt| opt.name).collect();
            assert_eq!(named, known, "{}", command.name);
            for opt in command.options {
                assert!(opt.name.starts_with('-') && !opt.name.contains(' '), "{} bad opt name {:?}", command.name, opt.name);
                let mentions_repeat = opt.help.contains("Repeatable.") || opt.help.contains("more than once");
                assert_eq!(opt.repeatable(), mentions_repeat, "{} option {} arity/help mismatch", command.name, opt.name);
            }
            assert!(command.help().lines().all(|line| line.len() <= 110), "{} has a line that is too long", command.name);
        }
        assert!(overview().lines().all(|line| line.len() <= 110));
    }
}
