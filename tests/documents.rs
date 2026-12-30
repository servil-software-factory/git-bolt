//! What the documents and the messages of the program name has to be there: files, headings, commands, options,
//! settings, fields and first lines.

mod support;
use git_bolt::error::BoltError;
use git_bolt::git::ObjKind;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use support::*;

const HERE: &str = "https://github.com/servil-software-factory/git-bolt/blob/main/";

fn top() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn text_of(file: &str) -> String {
    fs::read_to_string(top().join(file)).unwrap()
}

type Text = (PathBuf, String);

/// All documents but those of the audits, which stay as they were published.
fn documents() -> Vec<Text> {
    let mut paths: Vec<PathBuf> = fs::read_dir(top()).unwrap().map(|entry| entry.unwrap().path()).collect();
    paths.push(top().join("lean/README.md"));
    paths.retain(|path| path.extension().is_some_and(|extension| extension == "md"));
    assert!(paths.len() > 9);
    paths.into_iter().map(|path| (path.clone(), fs::read_to_string(path).unwrap())).collect()
}

/// Those about this version. The other two tell how things were.
fn current_documents() -> Vec<Text> {
    documents().into_iter().filter(|(path, _)| !path.ends_with("CHANGELOG.md") && !path.ends_with("WHY-B31.md")).collect()
}

/// The code of the program, without the tests in it.
fn program() -> Vec<Text> {
    let (mut dirs, mut found) = (vec![top().join("src")], Vec::new());
    while let Some(dir) = dirs.pop() {
        for path in fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()) {
            if path.is_dir() {
                dirs.push(path)
            } else {
                found.push((path.clone(), fs::read_to_string(path).unwrap().split("#[cfg(test)]").next().unwrap().to_owned()))
            }
        }
    }
    found
}

/// The parts of a text that are between `open` and the next `close`.
fn between<'a>(text: &'a str, open: &'a str, close: &'a [char]) -> impl Iterator<Item = &'a str> {
    text.split(open).skip(1).map(move |rest| rest.split(close).next().unwrap())
}

/// What is between backticks.
fn in_backticks(text: &str) -> impl Iterator<Item = &str> {
    text.split('`').skip(1).step_by(2)
}

/// The addresses of the headings of a document, as GitHub makes them.
fn anchors(text: &str) -> BTreeSet<String> {
    let mut in_code = false;
    let headings = text.lines().filter(|line| {
        in_code ^= line.starts_with("```");
        !in_code && line.starts_with('#')
    });
    let address = |heading: &str| {
        let shown = heading.trim_start_matches('#').trim().to_lowercase();
        shown.chars().filter(|c| c.is_alphanumeric() || "-_ ".contains(*c)).map(|c| if c == ' ' { '-' } else { c }).collect()
    };
    headings.map(address).collect()
}

fn leads_somewhere(from: &Path, link: &str) -> bool {
    let (file, anchor) = link.split_once('#').map_or((link, None), |(file, anchor)| (file, Some(anchor)));
    let target = if file.is_empty() { from.to_owned() } else { from.parent().unwrap().join(file) };
    target.exists() && anchor.is_none_or(|anchor| anchors(&fs::read_to_string(target).unwrap()).contains(anchor))
}

#[test]
fn every_link_leads_somewhere() {
    let mut wrong = Vec::new();
    let mut try_out = |path: &Path, from: &Path, link: &str| {
        if !leads_somewhere(from, link) {
            wrong.push(format!("{}: {link}", path.display()));
        }
    };
    for (path, text) in documents() {
        between(&text, "](", &[')']).filter(|link| !link.contains("://")).for_each(|link| try_out(&path, &path, link));
    }
    for (path, text) in documents().into_iter().chain(program()) {
        between(&text, HERE, &['"', ')', '\n', ' ']).for_each(|link| try_out(&path, &top().join("README.md"), link));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn help(command: &[&str]) -> Option<String> {
    let sandbox = Sandbox::new();
    let said = sandbox.bolt(&sandbox.root, &[&["help"], command].concat());
    (said.code == Some(0)).then_some(said.out)
}

/// The words that begin with `start`, as they are in code or in a text.
fn words<'a>(text: &'a str, start: &'a str) -> BTreeSet<&'a str> {
    let belongs = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let found = text.match_indices(start).filter(|(at, _)| !text[..*at].ends_with(belongs));
    let word = |at: usize| text[at..].split_at(start.len() + text[at + start.len()..].find(|c| !belongs(c)).unwrap_or(text.len() - at - start.len())).0;
    found.map(|(at, _)| word(at)).filter(|word| word.len() > start.len()).collect()
}

/// Each `git bolt ...` in a line of code or between backticks, without what does not belong to it.
fn commands(text: &str) -> Vec<&str> {
    let (mut in_code, mut found) = (false, Vec::new());
    for line in text.lines() {
        in_code ^= line.starts_with("```");
        let code: Vec<&str> = if in_code { vec![line] } else { in_backticks(line).collect() };
        found.extend(code.into_iter().flat_map(|code| between(code, "git bolt ", &['|', ';', '&', '#'])).map(str::trim));
    }
    found
}

#[test]
fn every_command_that_is_named_exists_and_has_these_options() {
    let mut wrong = Vec::new();
    for (path, text) in current_documents().into_iter().chain(program()) {
        for command in commands(&text) {
            let is_name = |word: &&str| word.chars().all(|c| c.is_ascii_lowercase());
            let names: Vec<&str> = command.split_whitespace().take_while(is_name).skip_while(|word| *word == "help").take(2).collect();
            // The second word can also be a commit, or a tag, if there can be one.
            let takes_one = |help: &String| names.len() == 1 || help.contains("[<") || help.contains(&format!("git bolt {} <", names[0]));
            let known = help(&names).or_else(|| help(names.get(..1)?).filter(takes_one));
            // What `git bolt fetch` does not know goes to `git fetch`.
            let fits = known.is_some_and(|help| names.first() == Some(&"fetch") || words(command, "--").is_subset(&words(&help, "--")));
            if !fits {
                wrong.push(format!("{}: git bolt {command}", path.display()));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn every_command_and_every_setting_is_described() {
    let advanced = text_of("ADVANCED.md");
    let for_users = text_of("README.md") + &text_of("SECURITY.md") + &advanced;
    let overview = help(&[]).unwrap();
    let names: Vec<&str> = overview.lines().filter_map(|line| line.strip_prefix("  git bolt ")?.split("  ").next()).collect();
    assert!(names.len() > 15, "{names:?}");
    let missing: Vec<_> = names.iter().filter(|name| **name != "version" && !for_users.contains(&format!("git bolt {name}"))).collect();
    assert!(missing.is_empty(), "{missing:?}");

    let documents: String = current_documents().into_iter().map(|(_, text)| text).collect();
    let code: String = program().into_iter().map(|(_, text)| text).collect();
    // With the first two, `git bolt fetch` speaks to its own hook. The other is taken out if it is there: version 5 had it.
    let ours = ["GIT_BOLT_FETCH_RESULTS", "GIT_BOLT_FETCH_QUARANTINE", "bolt.notebook"];
    for start in ["GIT_BOLT_", "bolt."] {
        let used: BTreeSet<&str> = code.split('"').filter(|text| text.starts_with(start)).flat_map(|text| words(text, start)).collect();
        assert!(used.len() > 3, "{used:?}");
        assert_eq!(used.iter().filter(|name| !words(&advanced, start).contains(*name) && !ours.contains(name)).collect::<Vec<_>>(), Vec::<&&str>::new());
        assert_eq!(words(&documents, start).difference(&used).collect::<Vec<_>>(), Vec::<&&str>::new());
    }
}

/// What somebody looks up there: the fields of the JSON, the files, and the first line of an alarm.
#[test]
fn what_the_program_prints_and_writes_is_described() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a", "1\n");
    let json = repo.bolt(&["check", "--json"]).ok();
    let strings: Vec<&str> = json.split('"').collect();
    let printed: BTreeSet<&str> = strings.windows(2).filter(|pair| pair[1].starts_with(':')).map(|pair| pair[0]).collect();
    let advanced = text_of("ADVANCED.md");
    let table = advanced.split("| Field | Meaning |").nth(1).unwrap().split("\n\n").next().unwrap();
    assert_eq!(printed, table.lines().filter_map(|row| row.split('|').nth(1)).flat_map(in_backticks).collect());

    let security = text_of("SECURITY.md");
    repo.bolt(&["fetch", "-q", ".", "main:other"]).ok();
    let next = repo.commit("a", "2\n");
    repo.record(ObjKind::Commit, &next, [7; 32]);
    repo.bolt(&["verify"]).fails(2);
    let written = fs::read_dir(repo.git_dir()).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).filter(|name| name.contains("bolt"));
    let written: Vec<String> = written.collect();
    assert_eq!(written.len(), 5, "{written:?}");
    for name in written {
        assert!(security.contains(&format!("| `{name}/` |")) || security.contains(&format!("| `{name}` |")), "{name} is not in SECURITY.md");
    }

    let first_line = |error: BoltError| error.report().lines().next().unwrap().to_owned();
    for error in [BoltError::stated_digest("it"), BoltError::notebook_record("it"), BoltError::seen_twice("it")] {
        assert_has(&security, &[&format!("| `{}` |", first_line(error))]);
    }
    assert_has(&security, &[&format!("`{DAMAGED}`"), "`PROOF OF A HASH COLLISION`"]);
}

/// `tools/gen-ver.py` writes it there.
#[test]
fn the_readme_installs_this_version() {
    let (readme, number) = (text_of("README.md"), env!("CARGO_PKG_VERSION").split('+').next().unwrap());
    assert_eq!(between(&readme, "cargo install git-bolt@", &[' ']).collect::<Vec<_>>(), [number]);
}
