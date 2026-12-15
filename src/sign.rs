//! Re-signing support for locally created signed commits (`bolt.resign`, enabled by default).
//!
//! Stock Git signs commits before `post-commit` runs, so adding `bolt-*` headers requires
//! stripping `gpgsig`, inserting the `bolt-tree` / `bolt-parent` / `bolt-gitlink` headers,
//! and re-signing the updated commit payload with Git's configured signing backend
//! (`gpg.format` = `ssh`, `openpgp`, or `x509`). The resulting `gpgsig` binds the 256-bit
//! BLAKE3 headers too, while `b3_commit` remains invariant under `gpgsig`.

use crate::canonical::{HeaderBlocks, join_header_body, split_header_body};
use crate::git::{GitRepo, ObjectFormat, TempDirGuard};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SigFormat {
    Ssh,
    OpenPgp,
    X509,
}

impl SigFormat {
    fn from_config(val: Option<&str>) -> Result<Self, String> {
        match val.map(str::trim) {
            None | Some("") | Some("openpgp") => Ok(Self::OpenPgp),
            Some("ssh") => Ok(Self::Ssh),
            Some("x509") => Ok(Self::X509),
            Some(other) => Err(format!("unsupported gpg.format {other:?}")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::OpenPgp => "openpgp",
            Self::X509 => "x509",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::OpenPgp => "openpgp",
            Self::X509 => "x509",
        }
    }

    fn armor_labels(self) -> &'static [&'static str] {
        match self {
            Self::Ssh => &["SSH SIGNATURE"],
            Self::OpenPgp => &["PGP SIGNATURE"],
            Self::X509 => &["SIGNED MESSAGE", "SIGNATURE"],
        }
    }

    fn is_marker(self, edge: &str, line: &str) -> bool {
        armor_marker(line, edge).is_some_and(|lbl| self.armor_labels().contains(&lbl))
    }

    fn program(self, repo: &GitRepo) -> Result<String, String> {
        let (keys, default): (&[&str], &str) = match self {
            Self::Ssh => (&["gpg.ssh.program"], "ssh-keygen"),
            Self::OpenPgp => (&["gpg.openpgp.program", "gpg.program"], "gpg"),
            Self::X509 => (&["gpg.x509.program", "gpgsm.program"], "gpgsm"),
        };
        for k in keys {
            if let Some(p) = cfg_path(repo, k)? {
                return Ok(p);
            }
        }
        Ok(default.to_owned())
    }
}

fn armor_marker<'a>(line: &'a str, edge: &str) -> Option<&'a str> {
    line.strip_prefix("-----")?.strip_prefix(edge)?.strip_prefix(' ')?.strip_suffix("-----")
}

fn armor_matches(norm: &str, labels: &[&str]) -> bool {
    let Some((first, _)) = norm.split_once('\n') else {
        return false;
    };
    let Some((_, last)) = norm.rsplit_once('\n') else {
        return false;
    };
    matches!((armor_marker(first, "BEGIN"), armor_marker(last, "END")), (Some(b), Some(e)) if b == e && labels.contains(&b))
}

/// Extracted `gpgsig` armor and the unsigned commit bytes (with `gpgsig` removed).
pub(crate) struct StrippedSig {
    pub(crate) format: SigFormat,
    pub(crate) orig_armor: String,
    pub(crate) unsigned_raw: Vec<u8>,
}

/// Extract and strip a single signature header block (`gpgsig` for SHA-1, `gpgsig-sha256` for SHA-256).
/// Returns `Ok(None)` if the commit carries no signature header.
/// Fails closed on a foreign signature header, duplicate signature headers, non-UTF-8 armor, or unrecognized format.
pub(crate) fn extract_and_strip_gpgsig(raw: &[u8], fmt: ObjectFormat) -> Result<Option<StrippedSig>, String> {
    let expected_prefix = fmt.sig_header_prefix();
    let foreign_prefix = fmt.foreign_sig_header_prefix();
    let (hdr, body_opt) = split_header_body(raw);
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut sig_lines: Vec<&[u8]> = Vec::new();

    for block in HeaderBlocks::new(hdr) {
        if let Some(first_line) = block.first {
            if first_line.starts_with(foreign_prefix) {
                return Err(format!("commit carries {} in {} repository (not re-signed)", String::from_utf8_lossy(foreign_prefix).trim(), fmt.as_str()));
            }
            if let Some(first_armor) = first_line.strip_prefix(expected_prefix) {
                if !sig_lines.is_empty() {
                    return Err(format!("commit carries duplicate {} headers", String::from_utf8_lossy(expected_prefix).trim()));
                }
                sig_lines.push(first_armor);
                sig_lines.extend(block.raw.split(|&b| b == b'\n').skip(1).map(|c| c.strip_prefix(b" ").unwrap_or(c)));
                continue;
            }
        }
        kept.push(block.raw);
    }

    let Some(&first_raw) = sig_lines.first() else {
        return Ok(None);
    };
    let first_str = std::str::from_utf8(first_raw.strip_suffix(b"\r").unwrap_or(first_raw)).ok();
    let format = [SigFormat::Ssh, SigFormat::OpenPgp, SigFormat::X509]
        .into_iter()
        .find(|f| first_str.is_some_and(|l| f.is_marker("BEGIN", l)))
        .ok_or_else(|| "unrecognized gpgsig armor header".to_string())?;

    let orig_armor = String::from_utf8(sig_lines.join(&b'\n')).map_err(|_| "non-UTF-8 gpgsig armor".to_string())?;
    let unsigned_raw = join_header_body(&kept, body_opt);
    Ok(Some(StrippedSig { format, orig_armor, unsigned_raw }))
}

/// Append a `gpgsig` (SHA-1) or `gpgsig-sha256` (SHA-256) header block at the end of
/// `unsigned_carrying`'s header section (matching Git's `add_header_signature`), immediately before `\n\n`.
pub(crate) fn attach_gpgsig_header(unsigned_carrying: &[u8], armor: &str, fmt: ObjectFormat) -> Result<Vec<u8>, String> {
    let norm = normalize_armor(armor);
    if norm.is_empty() || norm.starts_with('\n') {
        return Err("empty signature armor".into());
    }
    let (hdr, body_opt) = split_header_body(unsigned_carrying);
    let hdr = if body_opt.is_none() { hdr.strip_suffix(b"\n").unwrap_or(hdr) } else { hdr };
    let mut out = Vec::with_capacity(unsigned_carrying.len() + norm.len() + 32);
    out.extend_from_slice(hdr);
    out.push(b'\n');
    out.extend_from_slice(fmt.sig_header_prefix());
    out.extend_from_slice(norm.replace('\n', "\n ").as_bytes());
    out.extend_from_slice(&unsigned_carrying[hdr.len()..]);
    Ok(out)
}

fn ok_or_stderr(out: std::process::Output, what: &str) -> Result<std::process::Output, String> {
    if out.status.success() { Ok(out) } else { Err(format!("{what} failed: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}

/// Wire-structure check + cryptographic check; returns verified signer identity bytes.
fn verify_sig_identity(fmt: SigFormat, program: &str, tmp_dir: &TempDirGuard, label: &str, payload: &[u8], armor: &str) -> Result<Vec<u8>, String> {
    match fmt {
        SigFormat::Ssh => {
            let pk = extract_ssh_sig_pubkey(armor)?;
            verify_ssh_sig(program, tmp_dir, label, payload, armor)?;
            Ok(pk)
        }
        SigFormat::OpenPgp => {
            validate_openpgp_wire(armor)?;
            verify_gpg_like_sig(program, tmp_dir, label, payload, armor).map(String::into_bytes)
        }
        SigFormat::X509 => {
            validate_x509_wire(armor)?;
            verify_gpg_like_sig(program, tmp_dir, label, payload, armor).map(String::into_bytes)
        }
    }
}

/// Sign `unsigned_carrying` using Git's configured signing backend, verifying the original
/// signature over `stripped.unsigned_raw`, verifying the replacement signature over
/// `unsigned_carrying`, and enforcing signer-key identity equality.
pub(crate) fn resign_payload(repo: &GitRepo, stripped: &StrippedSig, unsigned_carrying: &[u8]) -> Result<String, String> {
    let fmt = stripped.format;
    let cfg_fmt = SigFormat::from_config(repo.config_get_checked("gpg.format")?.as_deref())?;
    if cfg_fmt != fmt {
        return Err(format!("commit uses {} signature but gpg.format is {}", fmt.as_str(), cfg_fmt.as_str()));
    }
    let program = fmt.program(repo)?;
    let tmp_dir = TempDirGuard::create_in(&repo.git_dir, "resign")?;
    let orig_id = verify_sig_identity(fmt, &program, &tmp_dir, "orig", &stripped.unsigned_raw, &stripped.orig_armor)
        .map_err(|e| format!("original {} commit signature did not verify over unsigned commit payload ({e})", fmt.label()))?;
    let raw_sig = match fmt {
        SigFormat::Ssh => ssh_sign_raw(repo, &program, &tmp_dir, unsigned_carrying)?,
        SigFormat::OpenPgp | SigFormat::X509 => gpg_sign_raw(repo, &program, unsigned_carrying)?,
    };
    let norm = normalize_armor(&raw_sig);
    if !armor_matches(&norm, fmt.armor_labels()) {
        return Err(format!("unexpected {} signature armor output", fmt.label()));
    }
    let new_id = verify_sig_identity(fmt, &program, &tmp_dir, "new", unsigned_carrying, &norm)?;
    if orig_id != new_id {
        return Err(format!("configured {} signing key differs from the key that signed the commit", fmt.label()));
    }
    Ok(norm)
}

fn normalize_armor(s: &str) -> String {
    s.replace("\r\n", "\n").trim_end_matches('\n').to_owned()
}

fn expand_home_tilde(raw: &str) -> String {
    let rest = if let Some(r) = raw.strip_prefix("~/") {
        Some(r)
    } else if cfg!(windows) {
        raw.strip_prefix("~\\")
    } else {
        None
    };
    let Some(rest) = rest else {
        return raw.to_owned();
    };
    let home =
        env::var_os("HOME").filter(|h| !h.is_empty()).or_else(|| if cfg!(windows) { env::var_os("USERPROFILE").filter(|h| !h.is_empty()) } else { None });
    match home {
        Some(h) => PathBuf::from(h).join(rest).to_string_lossy().into_owned(),
        None => raw.to_owned(),
    }
}

fn cfg_nonempty(repo: &GitRepo, key: &str) -> Result<Option<String>, String> {
    Ok(repo.config_get_checked(key)?.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()))
}

fn expand_cfg_path(repo: &GitRepo, key: &str, raw: String) -> Result<String, String> {
    if !raw.starts_with('~') {
        return Ok(raw);
    }
    let out = ok_or_stderr(repo.run_output(["config", "--type=path", "--get", "--", key])?, &format!("git config --type=path --get {key}"))?;
    let expanded = String::from_utf8(out.stdout).map_err(|_| format!("non-UTF-8 {key} path"))?.trim_end_matches(['\r', '\n']).to_owned();
    if expanded.is_empty() {
        return Err(format!("empty {key} path"));
    }
    Ok(expanded)
}

fn cfg_path(repo: &GitRepo, key: &str) -> Result<Option<String>, String> {
    cfg_nonempty(repo, key)?.map(|raw| expand_cfg_path(repo, key, raw)).transpose()
}

fn scrubbed_signer_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    for (k, _) in env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    cmd
}

enum SshKey {
    Literal(String),
    File(String),
}

fn literal_ssh_key(key: &str) -> Option<&str> {
    const PREFIXES: [&str; 4] = ["ssh-", "sk-ssh-", "ecdsa-sha2-", "sk-ecdsa-sha2-"];
    key.strip_prefix("key::").or_else(|| (PREFIXES.iter().any(|p| key.starts_with(p)) && key.contains(' ')).then_some(key))
}

/// Split a Git command line string into argv tokens using Git's `split_cmdline`
/// quoting rules (single quotes, double quotes, backslash escapes) without invoking a shell.
fn split_git_cmdline(s: &str) -> Result<Vec<String>, String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Quote {
        Bare,
        Single,
        Double,
    }
    let mut args = Vec::new();
    let mut token: Option<String> = None;
    let mut mode = Quote::Bare;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if mode == Quote::Bare && matches!(c, ' ' | '\t' | '\n' | '\r') {
            args.extend(token.take());
            continue;
        }
        let word = token.get_or_insert_with(String::new);
        match (mode, c) {
            (Quote::Bare, '\'') => mode = Quote::Single,
            (Quote::Bare, '"') => mode = Quote::Double,
            (Quote::Single, '\'') | (Quote::Double, '"') => mode = Quote::Bare,
            (Quote::Bare | Quote::Double, '\\') => word.push(chars.next().ok_or("unterminated backslash escape in command")?),
            _ => word.push(c),
        }
    }
    if mode != Quote::Bare {
        return Err("unclosed quote in command".into());
    }
    args.extend(token);
    Ok(args)
}

impl TempDirGuard {
    fn write_file(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        let path = self.path().join(name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path).map_err(|e| format!("create {}: {e}", path.display()))?;
        f.write_all(bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(path)
    }

    fn write_sig(&self, label: &str, armor: &str) -> Result<PathBuf, String> {
        self.write_file(&format!("{label}.sig"), format!("{}\n", normalize_armor(armor)).as_bytes())
    }
}

fn run_signer(mut cmd: Command, stdin_bytes: Option<&[u8]>, what: &str) -> Result<std::process::Output, String> {
    let prog = cmd.get_program().to_string_lossy().into_owned();
    let out = match stdin_bytes {
        None => cmd.output().map_err(|e| format!("spawn {prog}: {e}"))?,
        Some(bytes) => {
            let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("spawn {prog}: {e}"))?;
            let mut stdin = child.stdin.take().ok_or_else(|| format!("{prog}: missing stdin pipe"))?;
            let prog_ref = prog.as_str();
            std::thread::scope(|s| {
                let writer = s.spawn(move || stdin.write_all(bytes).map_err(|e| format!("write to {prog_ref} stdin: {e}")));
                let wait_res = child.wait_with_output().map_err(|e| format!("wait for {prog_ref}: {e}"));
                let write_res = writer.join().map_err(|_| format!("{prog_ref} stdin writer panicked"))?;
                let out = wait_res?;
                if out.status.success() {
                    write_res?;
                }
                Ok::<_, String>(out)
            })?
        }
    };
    ok_or_stderr(out, what)
}

fn resolve_ssh_key(repo: &GitRepo) -> Result<SshKey, String> {
    if let Some(raw) = cfg_nonempty(repo, "user.signingkey")? {
        if let Some(pk) = literal_ssh_key(&raw) {
            return Ok(SshKey::Literal(pk.to_owned()));
        }
        let path = expand_cfg_path(repo, "user.signingkey", raw)?;
        let safe_path = if path.starts_with('-') { format!("./{path}") } else { path };
        return Ok(SshKey::File(safe_path));
    }
    if let Some(cmd_str) = cfg_nonempty(repo, "gpg.ssh.defaultKeyCommand")? {
        let parts = split_git_cmdline(&cmd_str).map_err(|e| format!("gpg.ssh.defaultKeyCommand: {e}"))?;
        let Some((prog, args)) = parts.split_first() else {
            return Err("empty gpg.ssh.defaultKeyCommand".into());
        };
        let prog = expand_home_tilde(prog);
        let mut cmd = scrubbed_signer_cmd(&prog);
        cmd.args(args);
        let out = run_signer(cmd, None, "gpg.ssh.defaultKeyCommand")?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(first_line) = stdout.lines().map(str::trim).find(|l| !l.is_empty()) {
            let pk = literal_ssh_key(first_line).ok_or("gpg.ssh.defaultKeyCommand did not return a valid SSH public key")?;
            return Ok(SshKey::Literal(pk.to_owned()));
        }
    }
    Err("no SSH signing key configured (user.signingkey / gpg.ssh.defaultKeyCommand)".into())
}

fn verify_ssh_sig(program: &str, tmp_dir: &TempDirGuard, label: &str, payload: &[u8], armor: &str) -> Result<(), String> {
    let sig_path = tmp_dir.write_sig(label, armor)?;
    let run_one = |prog: &str| -> Result<(), String> {
        let mut cmd = scrubbed_signer_cmd(prog);
        cmd.args(["-Y", "check-novalidate", "-n", "git", "-s"]).arg(&sig_path);
        let _ = run_signer(cmd, Some(payload), &format!("{prog} -Y check-novalidate ({label})"))?;
        Ok(())
    };
    // Signing-only SSH wrappers (e.g. 1Password `op-ssh-sign`) implement `-Y sign` only,
    // matching Git's `gpg-interface.c` which verifies via stock `ssh-keygen`.
    run_one(program).or_else(|err| if program == "ssh-keygen" { Err(err) } else { run_one("ssh-keygen").map_err(|_| err) })
}

fn ssh_sign_raw(repo: &GitRepo, program: &str, tmp_dir: &TempDirGuard, unsigned: &[u8]) -> Result<String, String> {
    let key = resolve_ssh_key(repo)?;
    let payload_path = tmp_dir.write_file("payload", unsigned)?;

    let mut cmd = scrubbed_signer_cmd(program);
    cmd.args(["-Y", "sign", "-n", "git", "-f"]);
    match key {
        SshKey::Literal(pk) => {
            let key_path = tmp_dir.write_file("key.pub", format!("{pk}\n").as_bytes())?;
            cmd.arg(&key_path).arg("-U");
        }
        SshKey::File(path) => {
            cmd.arg(&path);
        }
    }
    cmd.arg(&payload_path);
    let _ = run_signer(cmd, None, &format!("{program} -Y sign"))?;
    fs::read_to_string(tmp_dir.path().join("payload.sig")).map_err(|e| format!("read ssh signature: {e}"))
}

fn extract_committer_ident(raw: &[u8]) -> Result<String, String> {
    let (hdr, _) = split_header_body(raw);
    for line in hdr.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"committer ") {
            let s = std::str::from_utf8(rest).map_err(|_| "non-UTF-8 committer header".to_string())?;
            if let Some(gt) = s.rfind('>') {
                return Ok(s[..=gt].to_owned());
            }
        }
    }
    Err("could not derive signing identity from committer header".into())
}

fn gnupg_status_lines(raw: &str) -> impl Iterator<Item = &str> {
    raw.lines().filter_map(|l| l.strip_prefix("[GNUPG:] "))
}

fn verify_gpg_like_sig(program: &str, tmp_dir: &TempDirGuard, label: &str, payload: &[u8], armor: &str) -> Result<String, String> {
    let sig_path = tmp_dir.write_sig(label, armor)?;
    let mut cmd = scrubbed_signer_cmd(program);
    // Isolate machine-readable `[GNUPG:]` status records on stdout (`--status-fd=1`), separate
    // from free-form `gpg:` diagnostics on stderr (matching Git's own `gpg-interface.c`).
    cmd.args(["--status-fd=1", "--verify"]).arg(&sig_path).arg("-");
    let out = run_signer(cmd, Some(payload), &format!("{program} --verify ({label})"))?;
    let status_out = String::from_utf8_lossy(&out.stdout);
    let mut valid_fpr: Option<String> = None;
    for status in gnupg_status_lines(&status_out) {
        if let Some(rest) = status.strip_prefix("VALIDSIG ") {
            let fpr = rest.split_whitespace().next().ok_or_else(|| format!("{program} --verify ({label}) emitted malformed VALIDSIG"))?;
            if valid_fpr.is_some() {
                return Err(format!("{program} --verify ({label}) reported multiple signatures; refusing to collapse multi-signature block"));
            }
            valid_fpr = Some(fpr.to_ascii_uppercase());
        } else if matches!(status.split_whitespace().next(), Some("BADSIG" | "ERRSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG")) {
            return Err(format!("{program} --verify ({label}) reported rejected signature status: {status}"));
        }
    }
    valid_fpr.ok_or_else(|| format!("{program} --verify ({label}) did not emit [GNUPG:] VALIDSIG"))
}

fn gpg_sign_raw(repo: &GitRepo, program: &str, unsigned: &[u8]) -> Result<String, String> {
    let key = match cfg_nonempty(repo, "user.signingkey")? {
        Some(k) => k,
        None => extract_committer_ident(unsigned)?,
    };
    if key.starts_with('-') {
        return Err("invalid signing key identifier starting with '-'".into());
    }
    let mut cmd = scrubbed_signer_cmd(program);
    cmd.args(["--status-fd=2", "-bsa", "-u", &key]);
    let out = run_signer(cmd, Some(unsigned), program)?;
    if !gnupg_status_lines(&String::from_utf8_lossy(&out.stderr)).any(|s| s.starts_with("SIG_CREATED ")) {
        return Err(format!("{program} did not emit [GNUPG:] SIG_CREATED"));
    }
    String::from_utf8(out.stdout).map_err(|_| format!("non-UTF-8 output from {program}"))
}

fn dearmor(armor: &str, fmt: SigFormat) -> Result<Vec<u8>, String> {
    let kind = fmt.as_str();
    let malformed = || format!("malformed {kind} signature armor");
    let norm = normalize_armor(armor);
    let lines: Vec<&str> = norm.lines().collect();
    let begin = lines.iter().position(|l| fmt.is_marker("BEGIN", l)).ok_or_else(malformed)?;
    let rest = &lines[begin + 1..];
    let end = rest.iter().position(|l| fmt.is_marker("END", l)).ok_or_else(malformed)?;
    if rest[end + 1..].iter().any(|l| !l.trim().is_empty()) {
        return Err(format!("{kind} signature armor contains trailing data after END marker"));
    }
    let is_pgp = fmt == SigFormat::OpenPgp;
    let mut body = &rest[..end];
    if is_pgp {
        let blank = body.iter().position(|l| l.is_empty()).ok_or_else(malformed)?;
        body = &body[blank + 1..];
    }
    let b64: Vec<u8> = body.iter().map(|l| l.trim()).filter(|l| !(is_pgp && l.starts_with('='))).flat_map(str::bytes).collect();
    if b64.is_empty() {
        return Err(malformed());
    }
    decode_base64(&b64)
}

fn take_bytes<'a>(input: &mut &'a [u8], n: usize, err: &str) -> Result<&'a [u8], String> {
    let (head, tail) = input.split_at_checked(n).ok_or_else(|| err.to_owned())?;
    *input = tail;
    Ok(head)
}

fn take_be_u32(input: &mut &[u8], width: usize, err: &str) -> Result<u32, String> {
    Ok(take_bytes(input, width, err)?.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b)))
}

fn take_be_len(input: &mut &[u8], width: usize, err: &str) -> Result<usize, String> {
    usize::try_from(take_be_u32(input, width, err)?).map_err(|_| err.to_owned())
}

fn take_len_prefixed<'a>(input: &mut &'a [u8], width: usize, err: &str) -> Result<&'a [u8], String> {
    let len = take_be_len(input, width, err)?;
    take_bytes(input, len, err)
}

/// OpenPGP variable-length integer: 1 octet (`0..=191`), 2 octets (`192..=max_two_byte`),
/// or 5 octets (`255 || u32be`). Packets set `max_two_byte = 223` (rejecting partial-length
/// `224..=254`); RFC 4880/9580 signature subpackets set `max_two_byte = 254`.
fn take_openpgp_len(input: &mut &[u8], max_two_byte: usize, err: &str) -> Result<usize, String> {
    match take_be_len(input, 1, err)? {
        n @ 0..=191 => Ok(n),
        255 => take_be_len(input, 4, err),
        n if n <= max_two_byte => Ok(((n - 192) << 8) + take_be_len(input, 1, err)? + 192),
        _ => Err("unsupported partial-length OpenPGP signature packet".into()),
    }
}

/// Validate an ASCII-armored OpenPGP signature packet (RFC 4880 / RFC 9580) carries
/// exactly one signature packet with an eligible issuer fingerprint or issuer key ID.
fn validate_openpgp_wire(armor: &str) -> Result<(), String> {
    let pkt = dearmor(armor, SigFormat::OpenPgp)?;
    let (tag, body) = parse_openpgp_packet(&pkt)?;
    if tag != 2 || body.is_empty() {
        return Err("expected OpenPGP signature packet (tag 2)".into());
    }
    match body[0] {
        3 => {
            if body.len() < 15 || body[1] != 5 {
                return Err("truncated OpenPGP v3 signature packet".into());
            }
            Ok(())
        }
        4 | 6 => {
            let width = if body[0] == 4 { 2 } else { 4 };
            let mut cur = body.get(4..).ok_or("truncated OpenPGP signature packet")?;
            let hashed = take_len_prefixed(&mut cur, width, "truncated OpenPGP hashed subpackets")?;
            let unhashed = take_len_prefixed(&mut cur, width, "truncated OpenPGP unhashed subpackets")?;
            // Only accept Issuer Fingerprint (subpacket 33) from the authenticated `hashed`
            // area; fall back to `unhashed` Issuer Key ID (16) for legacy v4 signatures only
            // when `hashed` carries neither 33 nor 16 (never scan `unhashed` for v6).
            let mut found_issuer = scan_openpgp_subpackets(hashed, true)?;
            if body[0] == 4 && !found_issuer {
                found_issuer = scan_openpgp_subpackets(unhashed, false)?;
            }
            if found_issuer { Ok(()) } else { Err("OpenPGP signature packet lacks issuer fingerprint or key ID".into()) }
        }
        v => Err(format!("unsupported OpenPGP signature version {v}")),
    }
}

fn parse_openpgp_packet(pkt: &[u8]) -> Result<(u8, &[u8]), String> {
    let (&b0, mut cur) = pkt.split_first().ok_or("empty OpenPGP packet")?;
    if b0 & 0x80 == 0 {
        return Err("invalid OpenPGP packet header bit".into());
    }
    let (tag, len) = if b0 & 0x40 != 0 {
        (b0 & 0x3f, take_openpgp_len(&mut cur, 223, "truncated new-format OpenPGP packet")?)
    } else {
        let len = match b0 & 0x03 {
            3 => cur.len(),
            w => take_be_len(&mut cur, 1usize << w, "truncated OpenPGP packet")?,
        };
        ((b0 >> 2) & 0x0f, len)
    };
    if len != cur.len() {
        return Err("OpenPGP signature armor must contain exactly one complete packet".into());
    }
    Ok((tag, cur))
}

fn scan_openpgp_subpackets(mut area: &[u8], allow_fp: bool) -> Result<bool, String> {
    let mut found_issuer = false;
    while !area.is_empty() {
        let len = take_openpgp_len(&mut area, 254, "truncated OpenPGP subpacket length")?;
        let (&sub_raw, data) = take_bytes(&mut area, len, "truncated OpenPGP subpacket")?.split_first().ok_or("truncated OpenPGP subpacket")?;
        let sub_type = sub_raw & 0x7f;
        if (allow_fp && sub_type == 33 && matches!((data.first(), data.len()), (Some(4), 21) | (Some(5 | 6), 33))) || (sub_type == 16 && data.len() == 8) {
            found_issuer = true;
        }
    }
    Ok(found_issuer)
}

const MAX_ASN1_DEPTH: usize = 16;

fn take_asn1_tag<'a>(input: &mut &'a [u8], expected: u8, depth: usize, err: &str) -> Result<&'a [u8], String> {
    let (tag, val) = take_asn1_tlv(input, depth)?;
    if tag != expected {
        return Err(err.to_owned());
    }
    Ok(val)
}

/// Validate an X.509 CMS `SignedData` signature carries exactly one `SignerInfo`
/// with a valid DER `SignerIdentifier` (`SEQUENCE` or `[0]`).
fn validate_x509_wire(armor: &str) -> Result<(), String> {
    let der = dearmor(armor, SigFormat::X509)?;
    let mut root = der.as_slice();
    let mut ci = take_asn1_tag(&mut root, 0x30, 0, "X.509 CMS ContentInfo is not a SEQUENCE")?;
    if !root.is_empty() {
        return Err("X.509 CMS ContentInfo has trailing bytes".into());
    }
    let _ = take_asn1_tag(&mut ci, 0x06, 1, "X.509 CMS missing contentType OID")?;
    let mut ctx_val = take_asn1_tag(&mut ci, 0xa0, 1, "X.509 CMS missing [0] SignedData wrapper")?;
    let mut sd = take_asn1_tag(&mut ctx_val, 0x30, 2, "X.509 CMS SignedData is not a SEQUENCE")?;
    for expected in [0x02u8, 0x31, 0x30] {
        let _ = take_asn1_tag(&mut sd, expected, 3, "unexpected X.509 CMS SignedData field")?;
    }
    while matches!(sd.first(), Some(0xa0 | 0xa1)) {
        let _ = take_asn1_tlv(&mut sd, 3)?;
    }
    let mut si_set = take_asn1_tag(&mut sd, 0x31, 3, "X.509 CMS missing signerInfos SET")?;
    let mut si = take_asn1_tag(&mut si_set, 0x30, 4, "X.509 CMS must contain exactly one SignerInfo")?;
    if !si_set.is_empty() {
        return Err("X.509 CMS must contain exactly one SignerInfo".into());
    }
    let _ = take_asn1_tag(&mut si, 0x02, 5, "X.509 CMS SignerInfo missing version")?;
    let (sid_t, _) = take_asn1_tlv(&mut si, 5)?;
    if sid_t != 0x30 && sid_t != 0x80 {
        return Err("unexpected X.509 CMS SignerIdentifier tag".into());
    }
    Ok(())
}

fn take_asn1_tlv<'a>(input: &mut &'a [u8], depth: usize) -> Result<(u8, &'a [u8]), String> {
    if depth > MAX_ASN1_DEPTH {
        return Err("ASN.1 nesting depth exceeded".into());
    }
    let hdr = take_bytes(input, 2, "truncated ASN.1 TLV")?;
    let (tag, len_byte) = (hdr[0], hdr[1]);
    if len_byte == 0x80 {
        if tag & 0x20 == 0 {
            return Err("indefinite ASN.1 length on primitive tag".into());
        }
        let body_start = *input;
        loop {
            if let Some(rest) = input.strip_prefix(&[0x00, 0x00]) {
                let consumed = body_start.len() - input.len();
                *input = rest;
                return Ok((tag, &body_start[..consumed]));
            }
            let _ = take_asn1_tlv(input, depth + 1)?;
        }
    }
    let len = if len_byte & 0x80 == 0 {
        usize::from(len_byte)
    } else {
        let nbytes = usize::from(len_byte & 0x7f);
        if nbytes == 0 || nbytes > 4 {
            return Err("invalid ASN.1 length encoding".into());
        }
        take_be_len(input, nbytes, "invalid ASN.1 length encoding")?
    };
    Ok((tag, take_bytes(input, len, "truncated ASN.1 value")?))
}

/// Extract the SSH public-key blob from an `SSHSIG` armored signature
/// (`"SSHSIG" || u32be(1) || u32be(pk_len) || pk_bytes`).
pub(crate) fn extract_ssh_sig_pubkey(armor: &str) -> Result<Vec<u8>, String> {
    let blob = dearmor(armor, SigFormat::Ssh)?;
    let mut cur = blob.strip_prefix(b"SSHSIG").ok_or("invalid SSHSIG magic header")?;
    let ver = take_be_u32(&mut cur, 4, "truncated SSHSIG version")?;
    if ver != 1 {
        return Err(format!("unsupported SSHSIG version {ver}"));
    }
    let pk = take_len_prefixed(&mut cur, 4, "truncated SSHSIG public key blob")?;
    if pk.is_empty() {
        return Err("truncated SSHSIG public key blob".into());
    }
    Ok(pk.to_vec())
}

fn b64_sextet(b: u8) -> Result<u8, String> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid base64 character".into()),
    }
}

fn decode_base64(input: &[u8]) -> Result<Vec<u8>, String> {
    let (chunks, rem) = input.as_chunks::<4>();
    if !rem.is_empty() {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (ci, &[c0, c1, c2, c3]) in chunks.iter().enumerate() {
        let is_last = ci + 1 == chunks.len();
        let (v0, v1) = (b64_sextet(c0)?, b64_sextet(c1)?);
        out.push((v0 << 2) | (v1 >> 4));
        match (c2, c3) {
            (b'=', b'=') if is_last => {}
            (c2, b'=') if is_last => out.push((v1 << 4) | (b64_sextet(c2)? >> 2)),
            (c2, c3) => {
                let (v2, v3) = (b64_sextet(c2)?, b64_sextet(c3)?);
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod bodyless_sig_tests {
    use super::*;
    use crate::canonical::{has_gpgsig_header, split_header_body};

    #[test]
    fn attach_gpgsig_header_keeps_header_section_intact_on_bodyless_commit() {
        let unsigned = concat!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n",
            "author A <a@b> 1700000000 +0000\n",
            "committer A <a@b> 1700000000 +0000\n",
            "bolt-tree blake3 4b825dc642cb6eb9a060e54bf8d69288fbee4904 ",
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262\n",
        );
        let armor = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";
        let signed = attach_gpgsig_header(unsigned.as_bytes(), armor, ObjectFormat::Sha1).expect("attach");
        let (hdr, body) = split_header_body(&signed);
        assert!(body.is_none(), "must NOT insert a blank line turning gpgsig into commit body: {:?}", String::from_utf8_lossy(&signed));
        assert!(has_gpgsig_header(&signed), "signed body-less commit must still have gpgsig header");
        assert!(hdr.ends_with(b"\n"), "body-less signed commit should preserve trailing newline");
        let stripped = extract_and_strip_gpgsig(&signed, ObjectFormat::Sha1).expect("strip").expect("had sig");
        assert_eq!(stripped.orig_armor, "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----");
    }
}
