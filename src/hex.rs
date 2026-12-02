//! Strict lowercase hexadecimal codecs and optional advanced `+blake3-<64>` digest-pin parsing.

pub const BLAKE3_PREFIX: &str = "blake3-";
pub const BLAKE3_HEX_LEN: usize = 64;

pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        write!(&mut out, "{b:02x}").unwrap();
    }
    out
}

pub fn decode_lower_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != 2 * N {
        return Err(format!("expected {} lowercase hex chars, got {}", 2 * N, s.len()));
    }
    let b = s.as_bytes();
    let hex_nibble = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(format!("invalid lowercase hex character {:?}", c as char)),
        }
    };
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = (hex_nibble(b[2 * i])? << 4) | hex_nibble(b[2 * i + 1])?;
    }
    Ok(out)
}

/// Combine two independent optional expectations: equal values agree; distinct values fail.
pub fn agree<T: Eq>(a: Option<T>, b: Option<T>, on_conflict: impl FnOnce(&T, &T) -> String) -> Result<Option<T>, String> {
    match (a, b) {
        (Some(x), Some(y)) if x != y => Err(on_conflict(&x, &y)),
        (Some(x), _) => Ok(Some(x)),
        (None, y) => Ok(y),
    }
}

/// Optional advanced feature: extract an immutable `+blake3-<64-hex>` commit digest pin from a ref name.
/// Fails closed on any 64-char `blake3-` token with non-lowercase-hex chars, any token of
/// length >= 40, all-hex tokens of length >= 8 and != 64, conflicting pins, or walk operators (`^`, `~`, `..`).
pub fn extract_blake3_pin_from_refname(refname: &str) -> Result<Option<[u8; 32]>, String> {
    let mut found: Option<[u8; 32]> = None;
    for seg in refname.split('/') {
        for token in seg.split(['.', '+']) {
            if let Some(payload) = token.strip_prefix(BLAKE3_PREFIX) {
                if payload.len() == BLAKE3_HEX_LEN {
                    let dig = decode_lower_hex::<32>(payload)?;
                    found = agree(found, Some(dig), |_, _| format!("conflicting blake3 digest pins in refname {refname:?}"))?;
                } else if payload.len() >= 40
                    || (payload.len() >= 8 && payload.bytes().all(|b| b.is_ascii_hexdigit()))
                    || payload.contains(['~', '^', '@', ':'])
                {
                    return Err(format!("malformed blake3 digest pin token {token:?}"));
                }
            }
        }
    }
    if found.is_some() && (refname.contains('^') || refname.contains('~') || refname.contains("..")) {
        return Err(format!("ambiguous revision walk operator on digest-bound ref {refname:?}"));
    }
    Ok(found)
}
