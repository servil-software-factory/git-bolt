//! Digests as people state them: in a tag, in the name of a ref, in a lockfile or on the command line.

use crate::base32;
use crate::hex::{decode_lower_hex, to_hex};
use std::fmt;
use std::str::FromStr;

/// The digest of a file, a directory or a commit, as it was computed.
pub type B3Digest = [u8; 32];

/// How the digest of a commit is computed and written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// That of `SPEC.md`: `b3:` and 52 characters, of which the last is `1` or `h`.
    B31,
    /// That of `git-bolt` 5 (`LEGACY.md`): the same with `0` or `g`.
    V3,
    /// That of `git-bolt` 1 to 4 (`LEGACY.md`): `blake3:` and 64 hexadecimal digits.
    H1,
}

/// What the digest of a commit is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// Its files.
    Tree,
    /// All that belongs to the commit: its files, its message and its whole history.
    Commit,
}

/// Verification scope for tags and checkouts: makes requiring a commit-history stamp without
/// verifying history (`Tree` + `strict`/`stamp`) unrepresentable at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyScope {
    /// Verify only the commit's tree (files), without inspecting commit history or stamps.
    TreeOnly,
    /// Verify the full commit history, optionally requiring a complete stamp.
    Commit { require_stamp: bool },
}

impl VerifyScope {
    pub const fn scope(self) -> Scope {
        match self {
            Self::TreeOnly => Scope::Tree,
            Self::Commit { .. } => Scope::Commit,
        }
    }
}

impl Scope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::Commit => "commit",
        }
    }
}

impl FromStr for Scope {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "tree" => Ok(Self::Tree),
            "commit" => Ok(Self::Commit),
            _ => Err(format!("expected `tree` or `commit`, not {text:?}")),
        }
    }
}

/// A digest that is stated somewhere, in the format in which it is stated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Digest {
    pub format: Format,
    pub bytes: B3Digest,
}

impl Digest {
    /// One in the format of this version.
    pub const fn new(bytes: B3Digest) -> Self {
        Self { format: Format::B31, bytes }
    }

    /// Reads the 52 characters after `b3:`, or after `+b3-` in a name. The last one shows the format.
    pub fn from_b3(text: &str) -> Result<Self, String> {
        match base32::decode(text)? {
            (bytes, 1) => Ok(Self { format: Format::B31, bytes }),
            (bytes, 0) => Ok(Self { format: Format::V3, bytes }),
            (_, version) => Err(format!("{text:?} is a digest of version {version}, which this git-bolt does not know")),
        }
    }

    /// Reads the 64 digits after `blake3:`, or after `+blake3-` in a name.
    pub fn from_hex(text: &str) -> Result<Self, String> {
        Ok(Self { format: Format::H1, bytes: decode_lower_hex(text)? })
    }

    /// The text without `b3:` or `blake3:`.
    pub fn text(&self) -> String {
        match self.format {
            Format::B31 => base32::encode(&self.bytes, 1),
            Format::V3 => base32::encode(&self.bytes, 0),
            Format::H1 => to_hex(&self.bytes),
        }
    }

    /// The digest in the name of a ref (`SPEC.md §5.1`): the name ends in `+b3-` and 52 characters, or,
    /// from before version 5, in `+blake3-` and 64 hexadecimal digits. After such a word, in uppercase
    /// too, nothing else may follow. A name without one is an ordinary name.
    pub fn in_name(name: &str) -> Result<Option<Self>, String> {
        let lower = name.to_ascii_lowercase();
        let words: [(&str, fn(&str) -> Result<Self, String>); 2] = [("+b3-", Self::from_b3), ("+blake3-", Self::from_hex)];
        let first = words.into_iter().filter_map(|(word, read)| Some((lower.find(word)?, word, read))).min_by_key(|(at, ..)| *at);
        let Some((at, word, read)) = first else { return Ok(None) };
        let digest = name[at..].strip_prefix(word).ok_or_else(|| format!("`{word}` has to be in lowercase"));
        digest.and_then(read).map(Some).map_err(|why| format!("malformed digest in the name {name:?}: {why}"))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", if self.format == Format::H1 { "blake3" } else { "b3" }, self.text())
    }
}

/// Reads `b3:<52 characters>` or `blake3:<64 hexadecimal digits>`.
impl FromStr for Digest {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text.split_once(':') {
            Some(("b3", digest)) => Self::from_b3(digest),
            Some(("blake3", digest)) => Self::from_hex(digest),
            _ => Err(format!("expected b3:<52 characters> or blake3:<64 hexadecimal digits>, not {text:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BYTES: B3Digest = [0x5a; 32];

    #[test]
    fn a_digest_is_read_as_it_is_written() {
        for format in [Format::B31, Format::V3, Format::H1] {
            let digest = Digest { format, bytes: BYTES };
            assert_eq!(digest.to_string().parse(), Ok(digest));
            let word = if format == Format::H1 { "blake3" } else { "b3" };
            assert_eq!(Digest::in_name(&format!("refs/tags/v1.0+{word}-{}", digest.text())), Ok(Some(digest)));
        }
        for wrong in [base32::encode(&BYTES, 1), format!("b3:{}", base32::encode(&BYTES, 2)), format!("b3:{}", to_hex(&BYTES)), "blake3:".to_owned()] {
            assert!(wrong.parse::<Digest>().is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_name_holds_a_digest_only_after_a_plus_and_at_its_end() {
        let (b31, h1) = (base32::encode(&BYTES, 1), to_hex(&BYTES));
        for ordinary in [
            "refs/heads/b3-20260401".to_owned(),
            "refs/heads/feat/b3-speedup".to_owned(),
            "refs/heads/web3-0123456789abcdef0123456789abcdef01234567".to_owned(),
            "refs/heads/blake3+more".to_owned(),
            "refs/heads/blake3-\u{e9}t\u{e9}".to_owned(),
            format!("refs/heads/b3-{b31}"),
            format!("refs/tags/v1.b3-{b31}"),
            format!("refs/tags/v1-blake3-{h1}"),
        ] {
            assert_eq!(Digest::in_name(&ordinary), Ok(None), "{ordinary}");
        }
        for refused in [
            "refs/tags/v1+b3-".to_owned(),
            "refs/tags/v1+b3-short".to_owned(),
            "refs/tags/v1+blake3-notes".to_owned(),
            format!("refs/tags/v1+b3-{}", &b31[1..]),
            format!("refs/tags/v1+b3-{}", base32::encode(&BYTES, 2)),
            format!("refs/tags/v1+B3-{b31}"),
            format!("refs/tags/v1+b3-{}", b31.to_uppercase()),
            format!("refs/tags/v1+b3-{b31}-rc1"),
            format!("refs/tags/v1+b3-{b31}/x"),
            format!("refs/tags/v1+b3-{b31}+b3-{b31}"),
            format!("refs/tags/v1+blake3-{h1}+b3-{b31}"),
            // These name other commits.
            format!("v1+b3-{b31}~1"),
            format!("v1+b3-{b31}@{{1}}"),
        ] {
            assert!(Digest::in_name(&refused).is_err(), "{refused}");
        }
    }
}
