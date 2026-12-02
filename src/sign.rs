//! Re-signing support for locally created signed commits (`bolt.resign`, enabled by default).
//!
//! Stock Git signs commits before `post-commit` runs, so adding `bolt-*` headers requires
//! stripping `gpgsig`, inserting the `bolt-tree` / `bolt-parent` / `bolt-gitlink` headers,
//! and re-signing the updated commit payload with Git's configured signing backend
//! (`gpg.format` = `ssh`, `openpgp`, or `x509`). The resulting `gpgsig` binds the 256-bit
//! BLAKE3 headers too, while `b3_commit` remains invariant under `gpgsig`.

use crate::canonical::split_header_body;
use crate::git::GitRepo;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
}

/// Extracted `gpgsig` armor and the unsigned commit bytes (with `gpgsig` removed).
pub(crate) struct StrippedSig {
    pub(crate) format: SigFormat,
    pub(crate) orig_armor: String,
    pub(crate) unsigned_raw: Vec<u8>,
}

/// Extract and strip a single `gpgsig` header block from `raw`.
/// Returns `Ok(None)` if the commit carries no signature header.
/// Fails closed on `gpgsig-sha256`, duplicate `gpgsig`, non-UTF-8 armor, or unrecognized format.
pub(crate) fn extract_and_strip_gpgsig(raw: &[u8]) -> Result<Option<StrippedSig>, String> {
    let (hdr, body_opt) = split_header_body(raw);
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut sig_lines: Vec<&[u8]> = Vec::new();
    let mut in_sig = false;
    let mut saw_sig = false;

    for line in hdr.split(|&b| b == b'\n') {
        if let Some(cont) = line.strip_prefix(b" ") {
            if in_sig {
                sig_lines.push(cont);
            } else {
                kept.push(line);
            }
            continue;
        }
        in_sig = false;
        if line.starts_with(b"gpgsig-sha256 ") {
            return Err("commit carries gpgsig-sha256 (not re-signed)".into());
        }
        if let Some(first) = line.strip_prefix(b"gpgsig ") {
            if saw_sig {
                return Err("commit carries duplicate gpgsig headers".into());
            }
            saw_sig = true;
            in_sig = true;
            sig_lines.push(first);
            continue;
        }
        kept.push(line);
    }

    if !saw_sig {
        return Ok(None);
    }

    let first_armor = sig_lines.first().copied().map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let format = match first_armor {
        Some(b"-----BEGIN SSH SIGNATURE-----") => SigFormat::Ssh,
        Some(b"-----BEGIN PGP SIGNATURE-----") => SigFormat::OpenPgp,
        Some(b"-----BEGIN SIGNED MESSAGE-----" | b"-----BEGIN SIGNATURE-----") => SigFormat::X509,
        _ => return Err("unrecognized gpgsig armor header".into()),
    };

    let mut armor_bytes = Vec::new();
    for (i, l) in sig_lines.iter().enumerate() {
        if i > 0 {
            armor_bytes.push(b'\n');
        }
        armor_bytes.extend_from_slice(l);
    }
    let orig_armor = String::from_utf8(armor_bytes).map_err(|_| "non-UTF-8 gpgsig armor".to_string())?;

    let mut unsigned_raw = Vec::with_capacity(raw.len());
    for (i, l) in kept.iter().enumerate() {
        if i > 0 {
            unsigned_raw.push(b'\n');
        }
        unsigned_raw.extend_from_slice(l);
    }
    if let Some(body) = body_opt {
        unsigned_raw.extend_from_slice(b"\n\n");
        unsigned_raw.extend_from_slice(body);
    }

    Ok(Some(StrippedSig { format, orig_armor, unsigned_raw }))
}

/// Append a `gpgsig` header block at the end of `unsigned_carrying`'s header section
/// (matching Git's `add_header_signature`), immediately before `\n\n`.
pub(crate) fn attach_gpgsig_header(unsigned_carrying: &[u8], armor: &str) -> Result<Vec<u8>, String> {
    let norm = normalize_armor(armor);
    let mut lines = norm.split('\n');
    let Some(first) = lines.next() else {
        return Err("empty signature armor".into());
    };
    if first.is_empty() {
        return Err("empty signature armor".into());
    }
    let (hdr, body_opt) = split_header_body(unsigned_carrying);
    let mut out = Vec::with_capacity(unsigned_carrying.len() + norm.len() + 32);
    out.extend_from_slice(hdr);
    out.extend_from_slice(b"\ngpgsig ");
    out.extend_from_slice(first.as_bytes());
    for line in lines {
        out.extend_from_slice(b"\n ");
        out.extend_from_slice(line.as_bytes());
    }
    if let Some(body) = body_opt {
        out.extend_from_slice(b"\n\n");
        out.extend_from_slice(body);
    }
    Ok(out)
}

/// Sign `unsigned_carrying` using Git's configured signing backend, verifying the original
/// signature over `stripped.unsigned_raw`, verifying the replacement signature over
/// `unsigned_carrying`, and enforcing signer-key identity equality.
pub(crate) fn resign_payload(repo: &GitRepo, stripped: &StrippedSig, unsigned_carrying: &[u8]) -> Result<String, String> {
    let cfg_fmt = SigFormat::from_config(repo.config_get_checked("gpg.format")?.as_deref())?;
    if cfg_fmt != stripped.format {
        return Err(format!("commit uses {} signature but gpg.format is {}", stripped.format.as_str(), cfg_fmt.as_str()));
    }
    match stripped.format {
        SigFormat::Ssh => sign_ssh(repo, stripped, unsigned_carrying),
        SigFormat::OpenPgp | SigFormat::X509 => sign_gpg_like(repo, stripped, unsigned_carrying),
    }
}

fn normalize_armor(s: &str) -> String {
    s.replace("\r\n", "\n").trim_end_matches('\n').to_owned()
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

fn is_literal_ssh_key(key: &str) -> bool {
    key.starts_with("key::")
        || ((key.starts_with("ssh-") || key.starts_with("sk-ssh-") || key.starts_with("ecdsa-sha2-") || key.starts_with("sk-ecdsa-sha2-")) && key.contains(' '))
}

/// Split a Git command line string into `(program, args)` using Git's `split_cmdline`
/// quoting rules (single quotes, double quotes, backslash escapes) without invoking a shell.
fn split_git_cmdline(s: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            Some('"') => match c {
                '"' => quote = None,
                '\\' => {
                    let next = chars.next().ok_or("unterminated backslash escape in command")?;
                    cur.push(next);
                }
                _ => cur.push(c),
            },
            None => match c {
                ' ' | '\t' | '\n' | '\r' => {
                    if in_token {
                        args.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                '\'' | '"' => {
                    quote = Some(c);
                    in_token = true;
                }
                '\\' => {
                    let next = chars.next().ok_or("unterminated backslash escape in command")?;
                    cur.push(next);
                    in_token = true;
                }
                _ => {
                    cur.push(c);
                    in_token = true;
                }
            },
            Some(_) => unreachable!(),
        }
    }
    if quote.is_some() {
        return Err("unclosed quote in command".into());
    }
    if in_token {
        args.push(cur);
    }
    Ok(args)
}

fn create_private_temp_dir(git_dir: &Path) -> Result<PathBuf, String> {
    let pid = std::process::id();
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    for _ in 0..32 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = git_dir.join(format!("bolt-resign-{pid}-{seq}-{nanos}"));
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp signing dir: {e}")),
        }
    }
    Err("could not allocate unique temp signing dir".into())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    f.write_all(bytes).map_err(|e| format!("write {}: {e}", path.display()))
}

fn run_with_stdin(mut cmd: Command, program: &str, stdin_bytes: &[u8]) -> Result<std::process::Output, String> {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("spawn {program}: {e}"))?;
    let mut stdin = child.stdin.take().ok_or_else(|| format!("{program}: missing stdin pipe"))?;
    std::thread::scope(|s| {
        let writer = s.spawn(move || stdin.write_all(stdin_bytes).map_err(|e| format!("write to {program} stdin: {e}")));
        let wait_res = child.wait_with_output().map_err(|e| format!("wait for {program}: {e}"));
        let write_res = writer.join().map_err(|_| format!("{program} stdin writer panicked"))?;
        let out = wait_res?;
        if out.status.success() {
            write_res?;
        }
        Ok(out)
    })
}

fn resolve_ssh_key(repo: &GitRepo) -> Result<(String, bool), String> {
    if let Some(raw) = repo.config_get_checked("user.signingkey")? {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if is_literal_ssh_key(trimmed) {
                let pubkey = trimmed.strip_prefix("key::").unwrap_or(trimmed).to_owned();
                return Ok((pubkey, true));
            }
            let out = repo.run_output(["config", "--type=path", "--get", "--", "user.signingkey"])?;
            let path = if out.status.success() {
                String::from_utf8(out.stdout).map_err(|_| "non-UTF-8 user.signingkey path".to_string())?.trim_end_matches(['\r', '\n']).to_owned()
            } else {
                trimmed.to_owned()
            };
            if path.is_empty() {
                return Err("empty user.signingkey path".into());
            }
            let safe_path = if path.starts_with('-') { format!("./{path}") } else { path };
            return Ok((safe_path, false));
        }
    }
    if let Some(cmd_str) = repo.config_get_checked("gpg.ssh.defaultKeyCommand")? {
        let cmd_str = cmd_str.trim();
        if !cmd_str.is_empty() {
            let parts = split_git_cmdline(cmd_str).map_err(|e| format!("gpg.ssh.defaultKeyCommand: {e}"))?;
            let Some((prog, args)) = parts.split_first() else {
                return Err("empty gpg.ssh.defaultKeyCommand".into());
            };
            let out = scrubbed_signer_cmd(prog).args(args).output().map_err(|e| format!("gpg.ssh.defaultKeyCommand: {e}"))?;
            if !out.status.success() {
                return Err(format!("gpg.ssh.defaultKeyCommand failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(first_line) = stdout.lines().map(str::trim).find(|l| !l.is_empty()) {
                if !is_literal_ssh_key(first_line) {
                    return Err("gpg.ssh.defaultKeyCommand did not return a valid SSH public key".into());
                }
                let pubkey = first_line.strip_prefix("key::").unwrap_or(first_line).to_owned();
                return Ok((pubkey, true));
            }
        }
    }
    Err("no SSH signing key configured (user.signingkey / gpg.ssh.defaultKeyCommand)".into())
}

fn verify_ssh_sig(program: &str, tmp_dir: &Path, label: &str, payload: &[u8], armor: &str) -> Result<(), String> {
    let sig_path = tmp_dir.join(format!("{label}.sig"));
    write_private_file(&sig_path, format!("{}\n", normalize_armor(armor)).as_bytes())?;
    let mut cmd = scrubbed_signer_cmd(program);
    cmd.args(["-Y", "check-novalidate", "-n", "git", "-s"]).arg(&sig_path);
    let out = run_with_stdin(cmd, program, payload)?;
    if !out.status.success() {
        return Err(format!("{program} -Y check-novalidate ({label}) failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn sign_ssh(repo: &GitRepo, stripped: &StrippedSig, unsigned: &[u8]) -> Result<String, String> {
    let orig_pk = extract_ssh_sig_pubkey(&stripped.orig_armor)?;
    let program = repo.config_get_checked("gpg.ssh.program")?.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "ssh-keygen".to_owned());
    let (key_val, is_literal) = resolve_ssh_key(repo)?;

    let tmp_dir = create_private_temp_dir(&repo.git_dir)?;
    let res = (|| -> Result<String, String> {
        if verify_ssh_sig(&program, &tmp_dir, "orig", &stripped.unsigned_raw, &stripped.orig_armor).is_err() {
            return Err("original SSH commit signature did not verify over unsigned commit payload".into());
        }
        let payload_path = tmp_dir.join("payload");
        write_private_file(&payload_path, unsigned)?;

        let mut cmd = scrubbed_signer_cmd(&program);
        cmd.args(["-Y", "sign", "-n", "git", "-f"]);
        if is_literal {
            let key_path = tmp_dir.join("key.pub");
            write_private_file(&key_path, format!("{key_val}\n").as_bytes())?;
            cmd.arg(&key_path).arg("-U");
        } else {
            cmd.arg(&key_val);
        }
        cmd.arg(&payload_path);

        let out = cmd.output().map_err(|e| format!("spawn {program}: {e}"))?;
        if !out.status.success() {
            return Err(format!("{program} -Y sign failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let sig_path = tmp_dir.join("payload.sig");
        let raw_sig = fs::read_to_string(&sig_path).map_err(|e| format!("read ssh signature: {e}"))?;
        let norm = normalize_armor(&raw_sig);
        if !norm.starts_with("-----BEGIN SSH SIGNATURE-----\n") || !norm.ends_with("\n-----END SSH SIGNATURE-----") {
            return Err("unexpected SSH signature armor output".into());
        }
        verify_ssh_sig(&program, &tmp_dir, "new", unsigned, &norm)?;
        let new_pk = extract_ssh_sig_pubkey(&norm)?;
        if orig_pk != new_pk {
            return Err("configured SSH signing key differs from the key that signed the commit".into());
        }
        Ok(norm)
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    res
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

fn verify_gpg_like_sig(program: &str, tmp_dir: &Path, label: &str, payload: &[u8], armor: &str) -> Result<String, String> {
    let sig_path = tmp_dir.join(format!("{label}.sig"));
    write_private_file(&sig_path, format!("{}\n", normalize_armor(armor)).as_bytes())?;
    let mut cmd = scrubbed_signer_cmd(program);
    cmd.args(["--status-fd=2", "--verify"]).arg(&sig_path).arg("-");
    let out = run_with_stdin(cmd, program, payload)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!("{program} --verify ({label}) failed: {}", stderr.trim()));
    }
    let fpr = stderr
        .lines()
        .find_map(|line| line.strip_prefix("[GNUPG:] VALIDSIG ").and_then(|rest| rest.split_whitespace().next()))
        .ok_or_else(|| format!("{program} --verify ({label}) did not emit [GNUPG:] VALIDSIG"))?;
    Ok(fpr.to_ascii_uppercase())
}

fn sign_gpg_like(repo: &GitRepo, stripped: &StrippedSig, unsigned: &[u8]) -> Result<String, String> {
    let format = stripped.format;
    let orig_signer = extract_gpg_like_signer_id(format, &stripped.orig_armor)?;
    let program = match format {
        SigFormat::OpenPgp => repo
            .config_get_checked("gpg.openpgp.program")?
            .filter(|s| !s.trim().is_empty())
            .or(repo.config_get_checked("gpg.program")?.filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "gpg".to_owned()),
        SigFormat::X509 => repo.config_get_checked("gpg.x509.program")?.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "gpgsm".to_owned()),
        SigFormat::Ssh => return Err("internal error: ssh passed to sign_gpg_like".into()),
    };
    let key = match repo.config_get_checked("user.signingkey")?.filter(|s| !s.trim().is_empty()) {
        Some(k) => k.trim().to_owned(),
        None => extract_committer_ident(unsigned)?,
    };
    if key.starts_with('-') {
        return Err("invalid signing key identifier starting with '-'".into());
    }

    let tmp_dir = create_private_temp_dir(&repo.git_dir)?;
    let res = (|| -> Result<String, String> {
        let orig_fpr = verify_gpg_like_sig(&program, &tmp_dir, "orig", &stripped.unsigned_raw, &stripped.orig_armor)
            .map_err(|_| format!("original {} commit signature did not verify over unsigned commit payload", format.as_str()))?;

        let mut cmd = scrubbed_signer_cmd(&program);
        cmd.args(["--status-fd=2", "-bsa", "-u", &key]);
        let out = run_with_stdin(cmd, &program, unsigned)?;
        if !out.status.success() {
            return Err(format!("{program} failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        if !String::from_utf8_lossy(&out.stderr).contains("[GNUPG:] SIG_CREATED ") {
            return Err(format!("{program} did not emit [GNUPG:] SIG_CREATED"));
        }
        let sig_str = String::from_utf8(out.stdout).map_err(|_| format!("non-UTF-8 output from {program}"))?;
        let norm = normalize_armor(&sig_str);
        let valid = match format {
            SigFormat::OpenPgp => norm.starts_with("-----BEGIN PGP SIGNATURE-----\n") && norm.ends_with("\n-----END PGP SIGNATURE-----"),
            SigFormat::X509 => {
                (norm.starts_with("-----BEGIN SIGNED MESSAGE-----\n") && norm.ends_with("\n-----END SIGNED MESSAGE-----"))
                    || (norm.starts_with("-----BEGIN SIGNATURE-----\n") && norm.ends_with("\n-----END SIGNATURE-----"))
            }
            SigFormat::Ssh => false,
        };
        if !valid {
            return Err(format!("unexpected {} signature armor output", format.as_str()));
        }
        let new_fpr = verify_gpg_like_sig(&program, &tmp_dir, "new", unsigned, &norm)?;
        let new_signer = extract_gpg_like_signer_id(format, &norm)?;
        if orig_fpr != new_fpr || orig_signer != new_signer {
            return Err(format!("configured {} signing key differs from the key that signed the commit", format.as_str()));
        }
        Ok(norm)
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

fn extract_gpg_like_signer_id(format: SigFormat, armor: &str) -> Result<Vec<u8>, String> {
    match format {
        SigFormat::OpenPgp => extract_openpgp_signer_id(armor),
        SigFormat::X509 => extract_x509_signer_id(armor),
        SigFormat::Ssh => extract_ssh_sig_pubkey(armor),
    }
}

/// Extract canonical signer identity (Issuer Fingerprint if present, else Issuer Key ID)
/// from an ASCII-armored OpenPGP signature packet (RFC 4880 / RFC 9580).
pub(crate) fn extract_openpgp_signer_id(armor: &str) -> Result<Vec<u8>, String> {
    let norm = normalize_armor(armor);
    let mut b64 = Vec::new();
    let mut saw_begin = false;
    let mut in_body = false;
    let mut saw_end = false;
    for line in norm.lines() {
        if !saw_begin {
            if line == "-----BEGIN PGP SIGNATURE-----" {
                saw_begin = true;
            }
            continue;
        }
        if line == "-----END PGP SIGNATURE-----" {
            saw_end = true;
            break;
        }
        if !in_body {
            if line.is_empty() {
                in_body = true;
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with('=') {
            continue;
        }
        b64.extend_from_slice(trimmed.as_bytes());
    }
    if !saw_begin || !in_body || !saw_end || b64.is_empty() {
        return Err("malformed OpenPGP signature armor".into());
    }
    let pkt = decode_base64(&b64)?;
    let (tag, body) = parse_openpgp_packet(&pkt)?;
    if tag != 2 || body.is_empty() {
        return Err("expected OpenPGP signature packet (tag 2)".into());
    }
    match body[0] {
        3 => {
            if body.len() < 15 || body[1] != 5 {
                return Err("truncated OpenPGP v3 signature packet".into());
            }
            let mut id = Vec::with_capacity(9);
            id.push(16);
            id.extend_from_slice(&body[7..15]);
            Ok(id)
        }
        4 | 6 => {
            let (hashed, rest) = if body[0] == 4 {
                if body.len() < 6 {
                    return Err("truncated OpenPGP v4 signature packet".into());
                }
                let hlen = usize::from(u16::from_be_bytes([body[4], body[5]]));
                let hend = 6usize.checked_add(hlen).ok_or("OpenPGP hashed length overflow")?;
                if hend > body.len() {
                    return Err("truncated OpenPGP v4 hashed subpackets".into());
                }
                (&body[6..hend], &body[hend..])
            } else {
                if body.len() < 8 {
                    return Err("truncated OpenPGP v6 signature packet".into());
                }
                let hlen = usize::try_from(u32::from_be_bytes([body[4], body[5], body[6], body[7]])).map_err(|_| "OpenPGP v6 length overflow")?;
                let hend = 8usize.checked_add(hlen).ok_or("OpenPGP v6 hashed length overflow")?;
                if hend > body.len() {
                    return Err("truncated OpenPGP v6 hashed subpackets".into());
                }
                (&body[8..hend], &body[hend..])
            };
            let unhashed = if body[0] == 4 {
                if rest.len() < 2 {
                    return Err("truncated OpenPGP v4 unhashed length".into());
                }
                let ulen = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                let uend = 2usize.checked_add(ulen).ok_or("OpenPGP unhashed length overflow")?;
                if uend > rest.len() {
                    return Err("truncated OpenPGP v4 unhashed subpackets".into());
                }
                &rest[2..uend]
            } else {
                if rest.len() < 4 {
                    return Err("truncated OpenPGP v6 unhashed length".into());
                }
                let ulen = usize::try_from(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]])).map_err(|_| "OpenPGP v6 unhashed length overflow")?;
                let uend = 4usize.checked_add(ulen).ok_or("OpenPGP v6 unhashed length overflow")?;
                if uend > rest.len() {
                    return Err("truncated OpenPGP v6 unhashed subpackets".into());
                }
                &rest[4..uend]
            };

            let mut fp: Option<Vec<u8>> = None;
            let mut key_id: Option<Vec<u8>> = None;
            // Only accept Issuer Fingerprint (subpacket 33) from the authenticated `hashed`
            // area; fall back to `unhashed` Issuer Key ID (16) for legacy v4 signatures only
            // when `hashed` carries neither 33 nor 16 (never scan `unhashed` for v6).
            scan_openpgp_subpackets(hashed, &mut fp, &mut key_id, true)?;
            if body[0] == 4 && fp.is_none() && key_id.is_none() {
                scan_openpgp_subpackets(unhashed, &mut fp, &mut key_id, false)?;
            }
            if let Some(f) = fp {
                let mut id = Vec::with_capacity(1 + f.len());
                id.push(33);
                id.extend_from_slice(&f);
                Ok(id)
            } else if let Some(k) = key_id {
                let mut id = Vec::with_capacity(1 + k.len());
                id.push(16);
                id.extend_from_slice(&k);
                Ok(id)
            } else {
                Err("OpenPGP signature packet lacks issuer fingerprint or key ID".into())
            }
        }
        v => Err(format!("unsupported OpenPGP signature version {v}")),
    }
}

fn parse_openpgp_packet(pkt: &[u8]) -> Result<(u8, &[u8]), String> {
    let Some(&b0) = pkt.first() else {
        return Err("empty OpenPGP packet".into());
    };
    if b0 & 0x80 == 0 {
        return Err("invalid OpenPGP packet header bit".into());
    }
    let (tag, len, hdr_len): (u8, usize, usize) = if b0 & 0x40 == 0 {
        let tag = (b0 >> 2) & 0x0f;
        match b0 & 0x03 {
            0 => {
                if pkt.len() < 2 {
                    return Err("truncated OpenPGP packet".into());
                }
                (tag, usize::from(pkt[1]), 2)
            }
            1 => {
                if pkt.len() < 3 {
                    return Err("truncated OpenPGP packet".into());
                }
                (tag, usize::from(u16::from_be_bytes([pkt[1], pkt[2]])), 3)
            }
            2 => {
                if pkt.len() < 5 {
                    return Err("truncated OpenPGP packet".into());
                }
                let l = usize::try_from(u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]])).map_err(|_| "OpenPGP length overflow")?;
                (tag, l, 5)
            }
            _ => (tag, pkt.len().saturating_sub(1), 1),
        }
    } else {
        let tag = b0 & 0x3f;
        if pkt.len() < 2 {
            return Err("truncated new-format OpenPGP packet".into());
        }
        match pkt[1] {
            0..=191 => (tag, usize::from(pkt[1]), 2),
            192..=223 => {
                if pkt.len() < 3 {
                    return Err("truncated new-format OpenPGP packet".into());
                }
                let l = ((usize::from(pkt[1]) - 192) << 8) + usize::from(pkt[2]) + 192;
                (tag, l, 3)
            }
            255 => {
                if pkt.len() < 6 {
                    return Err("truncated new-format OpenPGP packet".into());
                }
                let l = usize::try_from(u32::from_be_bytes([pkt[2], pkt[3], pkt[4], pkt[5]])).map_err(|_| "OpenPGP length overflow")?;
                (tag, l, 6)
            }
            _ => return Err("unsupported partial-length OpenPGP signature packet".into()),
        }
    };
    let end = hdr_len.checked_add(len).ok_or("OpenPGP packet bounds overflow")?;
    if end != pkt.len() {
        return Err("OpenPGP signature armor must contain exactly one complete packet".into());
    }
    Ok((tag, &pkt[hdr_len..end]))
}

fn scan_openpgp_subpackets(mut area: &[u8], fp: &mut Option<Vec<u8>>, key_id: &mut Option<Vec<u8>>, allow_fp: bool) -> Result<(), String> {
    while !area.is_empty() {
        let (len, hdr): (usize, usize) = match area[0] {
            0..=191 => (usize::from(area[0]), 1),
            192..=223 => {
                if area.len() < 2 {
                    return Err("truncated OpenPGP subpacket length".into());
                }
                (((usize::from(area[0]) - 192) << 8) + usize::from(area[1]) + 192, 2)
            }
            224..=254 => return Err("invalid OpenPGP subpacket length octet".into()),
            255 => {
                if area.len() < 5 {
                    return Err("truncated OpenPGP subpacket length".into());
                }
                let l = usize::try_from(u32::from_be_bytes([area[1], area[2], area[3], area[4]])).map_err(|_| "subpacket length overflow")?;
                (l, 5)
            }
        };
        let end = hdr.checked_add(len).ok_or("OpenPGP subpacket bounds overflow")?;
        if len == 0 || end > area.len() {
            return Err("truncated OpenPGP subpacket".into());
        }
        let body = &area[hdr..end];
        let sub_type = body[0] & 0x7f;
        let data = &body[1..];
        if allow_fp && sub_type == 33 && matches!((data.first(), data.len()), (Some(4), 21) | (Some(5 | 6), 33)) && fp.is_none() {
            *fp = Some(data.to_vec());
        } else if sub_type == 16 && data.len() == 8 && key_id.is_none() {
            *key_id = Some(data.to_vec());
        }
        area = &area[end..];
    }
    Ok(())
}

const MAX_ASN1_DEPTH: usize = 16;

/// Extract the exact raw DER `SignerIdentifier` (`sid`) from an X.509 CMS `SignedData` signature.
pub(crate) fn extract_x509_signer_id(armor: &str) -> Result<Vec<u8>, String> {
    let norm = normalize_armor(armor);
    let mut b64 = Vec::new();
    let mut in_body = false;
    let mut saw_end = false;
    for line in norm.lines() {
        if line == "-----BEGIN SIGNED MESSAGE-----" || line == "-----BEGIN SIGNATURE-----" {
            in_body = true;
            continue;
        }
        if line == "-----END SIGNED MESSAGE-----" || line == "-----END SIGNATURE-----" {
            saw_end = true;
            break;
        }
        if in_body {
            b64.extend_from_slice(line.trim().as_bytes());
        }
    }
    if !in_body || !saw_end || b64.is_empty() {
        return Err("malformed X.509 signature armor".into());
    }
    let der = decode_base64(&b64)?;
    let (t, content_info, ci_tail) = read_asn1_tlv(&der, 0)?;
    if t != 0x30 || !ci_tail.is_empty() {
        return Err("X.509 CMS ContentInfo is not a single SEQUENCE".into());
    }
    let (oid_t, _, rest) = read_asn1_tlv(content_info, 1)?;
    if oid_t != 0x06 {
        return Err("X.509 CMS missing contentType OID".into());
    }
    let (ctx_t, ctx_val, _) = read_asn1_tlv(rest, 1)?;
    if ctx_t != 0xa0 {
        return Err("X.509 CMS missing [0] SignedData wrapper".into());
    }
    let (sd_t, mut sd, _) = read_asn1_tlv(ctx_val, 2)?;
    if sd_t != 0x30 {
        return Err("X.509 CMS SignedData is not a SEQUENCE".into());
    }
    for expected in [0x02u8, 0x31, 0x30] {
        let (et, _, next) = read_asn1_tlv(sd, 3)?;
        if et != expected {
            return Err("unexpected X.509 CMS SignedData field".into());
        }
        sd = next;
    }
    while let Some(&b) = sd.first() {
        if b == 0xa0 || b == 0xa1 {
            let (_, _, next) = read_asn1_tlv(sd, 3)?;
            sd = next;
        } else {
            break;
        }
    }
    let (si_set_t, si_set, _) = read_asn1_tlv(sd, 3)?;
    if si_set_t != 0x31 {
        return Err("X.509 CMS missing signerInfos SET".into());
    }
    let (si_t, si, si_tail) = read_asn1_tlv(si_set, 4)?;
    if si_t != 0x30 || !si_tail.is_empty() {
        return Err("X.509 CMS must contain exactly one SignerInfo".into());
    }
    let (ver_t, _, after_ver) = read_asn1_tlv(si, 5)?;
    if ver_t != 0x02 {
        return Err("X.509 CMS SignerInfo missing version".into());
    }
    let (sid_t, _, after_sid) = read_asn1_tlv(after_ver, 5)?;
    if sid_t != 0x30 && sid_t != 0x80 {
        return Err("unexpected X.509 CMS SignerIdentifier tag".into());
    }
    let sid_len = after_ver.len().checked_sub(after_sid.len()).ok_or("X.509 sid length underflow")?;
    Ok(after_ver[..sid_len].to_vec())
}

fn read_asn1_tlv(input: &[u8], depth: usize) -> Result<(u8, &[u8], &[u8]), String> {
    if depth > MAX_ASN1_DEPTH {
        return Err("ASN.1 nesting depth exceeded".into());
    }
    if input.len() < 2 {
        return Err("truncated ASN.1 TLV".into());
    }
    let tag = input[0];
    let len_byte = input[1];
    if len_byte == 0x80 {
        if tag & 0x20 == 0 {
            return Err("indefinite ASN.1 length on primitive tag".into());
        }
        let mut cursor = &input[2..];
        let start_len = cursor.len();
        loop {
            if cursor.len() >= 2 && cursor[0] == 0x00 && cursor[1] == 0x00 {
                let consumed = start_len.checked_sub(cursor.len()).ok_or("ASN.1 indefinite underflow")?;
                return Ok((tag, &input[2..2 + consumed], &cursor[2..]));
            }
            let (_, _, next) = read_asn1_tlv(cursor, depth + 1)?;
            cursor = next;
        }
    }
    let (len, hdr) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2)
    } else {
        let nbytes = usize::from(len_byte & 0x7f);
        if nbytes == 0 || nbytes > 4 || input.len() < 2 + nbytes {
            return Err("invalid ASN.1 length encoding".into());
        }
        let mut l = 0usize;
        for &b in &input[2..2 + nbytes] {
            l = (l << 8) | usize::from(b);
        }
        (l, 2 + nbytes)
    };
    let end = hdr.checked_add(len).ok_or("ASN.1 length overflow")?;
    if end > input.len() {
        return Err("truncated ASN.1 value".into());
    }
    Ok((tag, &input[hdr..end], &input[end..]))
}

/// Extract the SSH public-key blob from an `SSHSIG` armored signature
/// (`"SSHSIG" || u32be(1) || u32be(pk_len) || pk_bytes`).
pub(crate) fn extract_ssh_sig_pubkey(armor: &str) -> Result<Vec<u8>, String> {
    let norm = normalize_armor(armor);
    let mut b64 = Vec::new();
    let mut in_body = false;
    let mut saw_end = false;
    for line in norm.lines() {
        if line == "-----BEGIN SSH SIGNATURE-----" {
            in_body = true;
            continue;
        }
        if line == "-----END SSH SIGNATURE-----" {
            saw_end = true;
            break;
        }
        if in_body {
            b64.extend_from_slice(line.trim().as_bytes());
        }
    }
    if !in_body || !saw_end || b64.is_empty() {
        return Err("malformed SSH signature armor".into());
    }
    let blob = decode_base64(&b64)?;
    if blob.len() < 14 || &blob[..6] != b"SSHSIG" {
        return Err("invalid SSHSIG magic header".into());
    }
    let ver = u32::from_be_bytes([blob[6], blob[7], blob[8], blob[9]]);
    if ver != 1 {
        return Err(format!("unsupported SSHSIG version {ver}"));
    }
    let pk_len = usize::try_from(u32::from_be_bytes([blob[10], blob[11], blob[12], blob[13]])).map_err(|_| "SSHSIG pubkey length overflow".to_string())?;
    let end = 14usize.checked_add(pk_len).ok_or_else(|| "SSHSIG pubkey bounds overflow".to_string())?;
    if pk_len == 0 || end > blob.len() {
        return Err("truncated SSHSIG public key blob".into());
    }
    Ok(blob[14..end].to_vec())
}

fn decode_base64(input: &[u8]) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(4) {
        return Err("invalid base64 length in SSHSIG".into());
    }
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    for (ci, chunk) in input.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (ci + 1) * 4 == input.len();
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if !is_last || i < 2 {
                    return Err("invalid base64 padding in SSHSIG".into());
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return Err("non-trailing base64 padding in SSHSIG".into());
                }
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err("invalid base64 character in SSHSIG".into()),
                };
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad == 0 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}
