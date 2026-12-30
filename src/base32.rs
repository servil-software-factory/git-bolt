//! The text of a digest (`SPEC.md §2.2`): 52 characters of lowercase Crockford Base32 hold its 256
//! bits, from the first on, and then the four bits of a version number.

/// In ascending order, so that texts are in the same order as their digests.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
pub const LEN: usize = 52;

const VALUES: [Option<u8>; 256] = {
    let mut values = [None; 256];
    let mut i = 0;
    while i < 32 {
        values[ALPHABET[i] as usize] = Some(i as u8);
        i += 1;
    }
    values
};

pub fn encode(digest: &[u8; 32], version: u8) -> String {
    assert!(version < 16, "a version has four bits");
    let mut bytes = [0; 33];
    bytes[..32].copy_from_slice(digest);
    bytes[32] = version << 4;
    let value = |i: usize| {
        let (at, shift) = (5 * i / 8, 5 * i % 8);
        let two = u16::from(bytes[at]) << 8 | u16::from(bytes.get(at + 1).copied().unwrap_or(0));
        two >> (11 - shift) & 31
    };
    (0..LEN).map(|i| char::from(ALPHABET[usize::from(value(i))])).collect()
}

/// The digest and the version in a text.
pub fn decode(text: &str) -> Result<([u8; 32], u8), String> {
    let value = |c: char| u8::try_from(c).ok().and_then(|c| VALUES[usize::from(c)]);
    if let Some(c) = text.chars().find(|c| value(*c).is_none()) {
        return Err(format!("there is no {c:?} in a digest, only 0 to 9 and lowercase letters without i, l, o and u"));
    }
    if text.len() != LEN {
        return Err(format!("a digest has {LEN} characters, not {}", text.len()));
    }
    let mut bytes = [0; 33];
    for (i, value) in text.chars().filter_map(value).enumerate() {
        let (at, shift) = (5 * i / 8, 5 * i % 8);
        let two = u16::from(value) << (11 - shift);
        bytes[at] |= (two >> 8) as u8;
        bytes[at + 1] |= two as u8;
    }
    let (digest, rest) = bytes.split_first_chunk().expect("there are 33");
    Ok((*digest, rest[0] >> 4))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_digest_and_version_has_one_text() {
        assert_eq!(encode(&[0; 32], 1), format!("{}1", "0".repeat(51)));
        assert_eq!(encode(&[0xff; 32], 1), format!("{}h", "z".repeat(51)));
        // The bits are taken from the highest on, so that this one starts with 00000 001.. .
        assert!(encode(&std::array::from_fn(|i| i as u8), 0).starts_with("000g40r40m30e209"));
        let mixed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(3));
        for digest in [[0; 32], [0xff; 32], mixed] {
            for version in 0..16 {
                let text = encode(&digest, version);
                assert_eq!((text.len(), decode(&text)), (LEN, Ok((digest, version))));
            }
        }
        let text = encode(&mixed, 1);
        for wrong in ['I', 'L', 'O', 'U', 'i', 'l', 'o', 'u', 'A', 'Z', '-', '='] {
            assert!(decode(&text.replacen(|_| true, &wrong.to_string(), 1)).is_err(), "{wrong}");
        }
        assert!(decode(&text[1..]).is_err() && decode(&format!("{text}0")).is_err() && decode("").is_err());
        assert!(decode(&format!("{}é", &text[..50])).unwrap_err().contains("no 'é'"), "it has as many bytes as a digest");
        assert!(decode(&format!("{}é", &text[..51])).unwrap_err().contains("no 'é'"), "it has as many characters as a digest");
    }
}
