//! Signs a commit again. A stamp is a part of what the signature is about, and Git signs a commit before
//! any hook can stamp it. So the signature is taken out, the commit is stamped, and the same key signs
//! the result. Git has no command for that, so the program that it is configured to use is run here.
//!
//! Whether a signature is good, and whose it is, is left to that program, before and after.

use crate::canonical::{HeaderBlocks, join_header_body, split_header_body};
use crate::fsutil::{TempDir, home_dir};
use crate::git::{GitRepo, ObjectFormat, read_setting, run_cmd_with_input};
use crate::text::stderr_line;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    Ssh,
    OpenPgp,
    X509,
}

/// A signed commit, taken apart.
#[derive(Debug)]
pub(crate) struct Signed {
    /// Without its signature.
    pub(crate) commit: Vec<u8>,
    signature: String,
    backend: Backend,
    format: ObjectFormat,
}

fn field(format: ObjectFormat) -> &'static str {
    if format == ObjectFormat::Sha1 { "gpgsig " } else { "gpgsig-sha256 " }
}

/// Takes the signature out of a commit.
pub(crate) fn take_out(raw: &[u8], format: ObjectFormat) -> Result<Signed, String> {
    let (header, message) = split_header_body(raw);
    let (mut others, mut signature) = (Vec::new(), None);
    for block in HeaderBlocks::new(header) {
        let Some(line) = block.first.filter(|line| line.starts_with(b"gpgsig")) else {
            others.push(block.raw);
            continue;
        };
        if !line.starts_with(field(format).as_bytes()) {
            // Git signs both forms of a commit if `extensions.compatObjectFormat` is set.
            return Err("it has a signature of its form in another format (extensions.compatObjectFormat), and git-bolt can sign only one".to_owned());
        }
        let text = std::str::from_utf8(&block.raw[field(format).len()..]).map_err(|_| "its signature is not text")?;
        if signature.replace(text.replace("\n ", "\n")).is_some() {
            return Err("it has two signatures".to_owned());
        }
    }
    let signature = signature.ok_or("it has no signature")?;
    let backend = match signature.lines().next().unwrap_or_default().trim_end() {
        "-----BEGIN SSH SIGNATURE-----" => Backend::Ssh,
        "-----BEGIN PGP SIGNATURE-----" => Backend::OpenPgp,
        "-----BEGIN SIGNED MESSAGE-----" | "-----BEGIN SIGNATURE-----" => Backend::X509,
        _ => return Err("its signature is of an unknown kind".to_owned()),
    };
    Ok(Signed { commit: join_header_body(&others, message), signature, backend, format })
}

/// Puts a signature into a commit where Git does: at the end of its header.
fn put_in(commit: &[u8], signature: &str, format: ObjectFormat) -> Result<Vec<u8>, String> {
    let (header, message) = split_header_body(commit);
    let header = if message.is_some() { header } else { header.strip_suffix(b"\n").ok_or("the commit has no line end after its last field")? };
    let signature = signature.trim_end().replace("\r\n", "\n").replace('\n', "\n ");
    Ok([header, b"\n", field(format).as_bytes(), signature.as_bytes(), &commit[header.len()..]].concat())
}

/// Signs a commit with the key that has signed it before its stamp, and returns it with the signature.
pub(crate) fn sign_again(repo: &GitRepo, signed: &Signed, stamped: &[u8]) -> Result<Vec<u8>, String> {
    let configured = match repo.setting("gpg.format")?.as_deref().map(str::trim) {
        None | Some("" | "openpgp") => Backend::OpenPgp,
        Some("ssh") => Backend::Ssh,
        Some("x509") => Backend::X509,
        Some(other) => return Err(format!("gpg.format is {other:?}")),
    };
    if configured != signed.backend {
        return Err("it is signed in another way than gpg.format says".to_owned());
    }
    let signer = Signer { repo, backend: signed.backend, program: program(repo, signed.backend)?, dir: TempDir::create("sign")? };
    let before = signer.who(&signed.commit, &signed.signature).map_err(|why| format!("its signature was not found good: {why}"))?;
    let signature = signer.sign(stamped)?;
    let after = signer.who(stamped, &signature).map_err(|why| format!("the new signature was not found good: {why}"))?;
    if before != after {
        return Err("the configured key is another one than the one that signed it".to_owned());
    }
    put_in(stamped, &signature, signed.format)
}

struct Signer<'a> {
    repo: &'a GitRepo,
    backend: Backend,
    program: String,
    dir: TempDir,
}

impl Signer<'_> {
    /// The key that a signature on these bytes is from. It is an error if the signature is not good, or if
    /// there is more than one.
    fn who(&self, commit: &[u8], signature: &str) -> Result<String, String> {
        let file = self.file("signature", format!("{}\n", signature.trim_end()).as_bytes())?;
        if self.backend != Backend::Ssh {
            let mut cmd = Command::new(&self.program);
            cmd.args(["--status-fd=1", "--verify"]).arg(&file).arg("-");
            let said = run(cmd, Some(commit))?.stdout;
            let said = String::from_utf8_lossy(&said);
            let status = said.lines().filter_map(|line| line.strip_prefix("[GNUPG:] "));
            let mut keys = Vec::new();
            for line in status {
                match line.split_whitespace().collect::<Vec<_>>()[..] {
                    ["VALIDSIG", key, ..] => keys.push(key.to_ascii_uppercase()),
                    ["BADSIG" | "ERRSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG", ..] => return Err(format!("{} says: {line}", self.program)),
                    _ => {}
                }
            }
            return if let [key] = &keys[..] { Ok(key.clone()) } else { Err(format!("{} found {} good signatures", self.program, keys.len())) };
        }
        // Like Git itself (`git verify-commit`), SSH signature verification always uses `ssh-keygen`,
        // avoiding double failing spawns on signing-only helpers such as 1Password (`op-ssh-sign`).
        let mut cmd = Command::new("ssh-keygen");
        cmd.args(["-Y", "check-novalidate", "-n", "git", "-s"]).arg(&file);
        let out = run(cmd, Some(commit))?;
        let said = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        let key = said.lines().find_map(|line| line.trim().strip_prefix("Good \"git\" signature with "));
        key.map(str::to_owned).ok_or_else(|| "ssh-keygen named no key".to_owned())
    }

    /// Writes a file for the program.
    fn file(&self, name: &str, content: &[u8]) -> Result<PathBuf, String> {
        let path = self.dir.path().join(name);
        fs::write(&path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(path)
    }

    fn sign(&self, commit: &[u8]) -> Result<String, String> {
        if self.backend == Backend::Ssh {
            return self.sign_with_ssh(commit);
        }
        let key = match setting(self.repo, "user.signingkey")? {
            Some(key) => key,
            None => committer(commit)?,
        };
        if key.starts_with('-') {
            return Err(format!("{key:?} is no key"));
        }
        let mut cmd = Command::new(&self.program);
        cmd.args(["--status-fd=2", "-bsa", "-u", &key]);
        let out = run(cmd, Some(commit))?;
        if !String::from_utf8_lossy(&out.stderr).lines().any(|line| line.starts_with("[GNUPG:] SIG_CREATED ")) {
            return Err(format!("{} did not say that it has signed", self.program));
        }
        String::from_utf8(out.stdout).map_err(|_| format!("the signature of {} is not text", self.program))
    }

    fn sign_with_ssh(&self, commit: &[u8]) -> Result<String, String> {
        let file = self.file("commit", commit)?;
        let mut cmd = Command::new(&self.program);
        cmd.args(["-Y", "sign", "-n", "git", "-f"]);
        match ssh_key(self.repo)? {
            SshKey::Public(key) => cmd.arg(self.file("key.pub", format!("{key}\n").as_bytes())?).arg("-U"),
            SshKey::File(path) => cmd.arg(path),
        };
        cmd.arg(&file);
        run(cmd, None)?;
        fs::read_to_string(file.with_extension("sig")).map_err(|e| format!("read the new signature: {e}"))
    }
}

fn run(cmd: Command, input: Option<&[u8]>) -> Result<Output, String> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    let out = run_cmd_with_input(cmd, input)?;
    if out.status.success() { Ok(out) } else { Err(format!("{program} failed: {}", stderr_line(&out.stderr))) }
}

fn setting(repo: &GitRepo, key: &str) -> Result<Option<String>, String> {
    Ok(repo.setting(key)?.filter(|value| !value.is_empty()))
}

/// The same for a path, in which Git reads `~` as the home directory.
fn path_setting(repo: &GitRepo, key: &str) -> Result<Option<String>, String> {
    Ok(read_setting(repo.cmd(), &["--type=path"], key)?.filter(|value| !value.is_empty()))
}

fn program(repo: &GitRepo, backend: Backend) -> Result<String, String> {
    let (keys, default): (&[&str], _) = match backend {
        Backend::Ssh => (&["gpg.ssh.program"], "ssh-keygen"),
        Backend::X509 => (&["gpg.x509.program"], "gpgsm"),
        Backend::OpenPgp => (&["gpg.openpgp.program", "gpg.program"], "gpg"),
    };
    // Of two names for one setting, Git takes the one that comes last in the configuration.
    let mut last = keys[0].to_owned();
    if keys.len() > 1 {
        let out = repo.run_output(["config", "--null", "--name-only", "--get-regexp", r"^gpg\.(openpgp\.)?program$"])?;
        let names = String::from_utf8_lossy(&out.stdout);
        last = names.split('\0').rfind(|name| !name.is_empty()).unwrap_or(keys[0]).to_owned();
    }
    Ok(path_setting(repo, &last)?.unwrap_or_else(|| default.to_owned()))
}

enum SshKey {
    Public(String),
    File(String),
}

/// A key itself, and not the name of a file with one. Git tells the two apart in the same way.
fn public_key(text: &str) -> Option<String> {
    text.strip_prefix("key::").or(text.starts_with("ssh-").then_some(text)).map(str::to_owned)
}

fn ssh_key(repo: &GitRepo) -> Result<SshKey, String> {
    if let Some(key) = setting(repo, "user.signingkey")? {
        if let Some(key) = public_key(&key) {
            return Ok(SshKey::Public(key));
        }
        return Ok(SshKey::File(path_setting(repo, "user.signingkey")?.unwrap_or(key)));
    }
    let Some(line) = setting(repo, "gpg.ssh.defaultKeyCommand")? else { return Err("no SSH key is configured (user.signingkey)".to_owned()) };
    let mut words = split_command(&line)?.into_iter();
    let program = words.next().ok_or("gpg.ssh.defaultKeyCommand is empty")?;
    let program = match (program.strip_prefix("~/"), home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(program),
    };
    let mut cmd = Command::new(program);
    cmd.args(words);
    let out = run(cmd, None)?;
    let key = String::from_utf8_lossy(&out.stdout).lines().map(str::trim).find(|line| !line.is_empty()).and_then(public_key);
    key.map(SshKey::Public).ok_or_else(|| "gpg.ssh.defaultKeyCommand gave no SSH key".to_owned())
}

/// Splits a command into words like Git, which runs it without a shell.
fn split_command(line: &str) -> Result<Vec<String>, String> {
    let (mut words, mut word, mut quote) = (Vec::new(), None::<String>, None);
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if quote.is_none() && matches!(c, ' ' | '\t' | '\n' | '\r') {
            words.extend(word.take());
            continue;
        }
        let word = word.get_or_insert_default();
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(open), _) if open == c => quote = None,
            (None | Some('"'), '\\') => word.push(chars.next().ok_or("a command ends in a backslash")?),
            _ => word.push(c),
        }
    }
    if quote.is_some() {
        return Err("a quote in a command is not closed".to_owned());
    }
    words.extend(word);
    Ok(words)
}

/// Whom Git asks `gpg` for if no key is configured.
fn committer(commit: &[u8]) -> Result<String, String> {
    let header = String::from_utf8_lossy(split_header_body(commit).0).into_owned();
    let line = header.lines().find_map(|line| line.strip_prefix("committer "));
    line.and_then(|line| line.rfind('>').map(|end| line[..=end].to_owned())).ok_or_else(|| "the commit has no committer".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNATURE: &str = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----";

    #[test]
    fn a_signature_is_taken_out_and_put_in_as_git_does_it() {
        for message in ["\nmessage\n", ""] {
            let commit = format!("tree {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nencoding x\n{message}", "4b".repeat(20));
            let signed = put_in(commit.as_bytes(), &format!("{SIGNATURE}\n"), ObjectFormat::Sha1).unwrap();
            let shown = String::from_utf8(signed.clone()).unwrap();
            assert!(shown.contains("encoding x\ngpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n"), "{shown}");
            let taken = take_out(&signed, ObjectFormat::Sha1).unwrap();
            assert_eq!((taken.commit.as_slice(), taken.signature.as_str(), taken.backend), (commit.as_bytes(), SIGNATURE, Backend::Ssh));
            assert!(take_out(&signed, ObjectFormat::Sha256).unwrap_err().contains("compatObjectFormat"));
            assert!(take_out(commit.as_bytes(), ObjectFormat::Sha1).unwrap_err().contains("no signature"));
            let twice = put_in(&signed, SIGNATURE, ObjectFormat::Sha1).unwrap();
            assert!(take_out(&twice, ObjectFormat::Sha1).unwrap_err().contains("two signatures"));
        }
    }

    #[test]
    fn a_command_is_split_into_words_like_in_git() {
        assert_eq!(split_command(r#" a  'b c' "d \" e"f\ g '' "#).unwrap(), ["a", "b c", "d \" ef g", ""]);
        assert!(split_command("a 'b").is_err() && split_command("a \\").is_err());
    }
}
