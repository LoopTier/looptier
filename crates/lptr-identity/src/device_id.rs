//! Device ID: a self-certifying identifier derived from the X25519 public key.
//!
//! Format: lowercase base32 (RFC 4648, no padding) of SHA-256(public key).
//! The result is always 52 characters.

use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use std::fmt;

/// The number of characters in the full Device ID string.
pub const FULL_LEN: usize = 52;

/// The number of characters in the short form.
pub const SHORT_LEN: usize = 12;

/// The minimum prefix length (in characters) accepted for resolution.
pub const MIN_PREFIX_LEN: usize = 4;

/// A Device ID derived from the SHA-256 hash of an X25519 public key.
///
/// The inner bytes are the raw SHA-256 output (32 bytes). The display form is
/// lowercase base32, RFC 4648 alphabet, no padding, 52 characters.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DeviceId([u8; 32]);

impl DeviceId {
    /// Derive a Device ID from the raw 32-byte X25519 public key.
    pub fn from_public_key(public_key: &[u8; 32]) -> Self {
        let hash = Sha256::digest(public_key);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&hash);
        Self(bytes)
    }

    /// Build a Device ID from raw SHA-256 hash bytes.
    ///
    /// This constructor is for tests that need a Device ID with a chosen hash.
    /// Production code must use [`from_public_key`](Self::from_public_key).
    #[cfg(test)]
    pub(crate) fn from_hash_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Return the full 52-character lowercase base32 string.
    pub fn full(&self) -> String {
        BASE32_NOPAD.encode(&self.0).to_ascii_lowercase()
    }

    /// Return the short form: the first 12 characters of the full string.
    pub fn short(&self) -> String {
        self.full()[..SHORT_LEN].to_string()
    }

    /// Parse a full 52-character Device ID string.
    ///
    /// The string must be exactly 52 lowercase base32 characters (RFC 4648,
    /// no padding). Returns an error when the format is invalid.
    pub fn parse(s: &str) -> Result<Self, ParseIdError> {
        if s.len() != FULL_LEN {
            return Err(ParseIdError::WrongLength { len: s.len() });
        }
        // base32 alphabet check: decode the uppercase form. An invalid
        // character or wrong length produces a decode error.
        let upper = s.to_ascii_uppercase();
        let bytes = BASE32_NOPAD
            .decode(upper.as_bytes())
            .map_err(|_| ParseIdError::InvalidBase32)?;
        // The lowercase check happens after decode so we reject mixed-case
        // strings that would otherwise decode correctly.
        if s.as_bytes().iter().any(|&b| b.is_ascii_uppercase()) {
            return Err(ParseIdError::InvalidBase32);
        }
        let arr: [u8; 32] = bytes.try_into().map_err(|_| ParseIdError::InvalidBase32)?;
        Ok(Self(arr))
    }

    /// Return the raw SHA-256 hash bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Resolve a case-insensitive prefix against a set of known Device IDs.
    ///
    /// The prefix must be at least [`MIN_PREFIX_LEN`] characters. Returns:
    /// - `Ok(index)` when exactly one ID matches.
    /// - `Err(PrefixError::TooShort)` when the prefix is shorter than 4 characters.
    /// - `Err(PrefixError::NoMatch)` when no ID matches.
    /// - `Err(PrefixError::Ambiguous)` with the matching IDs when more than one matches.
    pub fn resolve_prefix(prefix: &str, known: &[DeviceId]) -> Result<usize, PrefixError> {
        if prefix.chars().count() < MIN_PREFIX_LEN {
            return Err(PrefixError::TooShort {
                len: prefix.chars().count(),
                min: MIN_PREFIX_LEN,
            });
        }
        let upper = prefix.to_ascii_uppercase();
        let mut matches: Vec<(usize, String)> = Vec::new();
        for (i, id) in known.iter().enumerate() {
            let full_upper = BASE32_NOPAD.encode(&id.0);
            if full_upper.starts_with(&upper) {
                // Reuse the already-encoded string instead of encoding again.
                matches.push((i, full_upper.to_ascii_lowercase()));
            }
        }
        match matches.len() {
            0 => Err(PrefixError::NoMatch {
                prefix: prefix.to_string(),
            }),
            1 => Ok(matches[0].0),
            _ => Err(PrefixError::Ambiguous {
                prefix: prefix.to_string(),
                matches: matches.into_iter().map(|(_, s)| s).collect(),
            }),
        }
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.full())
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({})", self.short())
    }
}

/// Errors from [`DeviceId::parse`].
#[derive(Debug, Clone, thiserror::Error)]
pub enum ParseIdError {
    /// The string length is not 52 characters.
    #[error("Device ID must be {FULL_LEN} characters, got {len}")]
    WrongLength {
        /// The actual length.
        len: usize,
    },

    /// The string contains characters outside the lowercase base32 alphabet.
    #[error("Device ID contains invalid base32 characters")]
    InvalidBase32,
}

/// Errors from [`DeviceId::resolve_prefix`].
#[derive(Debug, Clone, thiserror::Error)]
pub enum PrefixError {
    /// The prefix is shorter than the minimum length.
    #[error("prefix is {len} characters; the minimum is {min}")]
    TooShort {
        /// The actual length.
        len: usize,
        /// The required minimum.
        min: usize,
    },

    /// No known Device ID matches the prefix.
    #[error("no point matches the prefix \"{prefix}\"")]
    NoMatch {
        /// The prefix that was searched.
        prefix: String,
    },

    /// More than one Device ID matches the prefix.
    #[error("the prefix \"{prefix}\" matches {count} points: {matches}", count = matches.len(), matches = matches.join(", "))]
    Ambiguous {
        /// The prefix that was searched.
        prefix: String,
        /// The full IDs that matched.
        matches: Vec<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed public key always produces the same 52-character Device ID.
    #[test]
    fn derivation_vector() {
        let public_key: [u8; 32] = [
            0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77, 0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f,
            0x8e, 0x20, 0x08, 0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3, 0x90, 0x2a, 0x59, 0x1d,
            0x0d, 0x5f, 0x29, 0x25,
        ];
        let id = DeviceId::from_public_key(&public_key);
        let full = id.full();

        assert_eq!(
            full.len(),
            FULL_LEN,
            "full ID must be {FULL_LEN} characters"
        );
        assert_eq!(full, full.to_ascii_lowercase(), "must be lowercase");
        assert!(!full.contains('='), "must have no padding");

        // Deterministic: the same key always gives the same ID.
        let id2 = DeviceId::from_public_key(&public_key);
        assert_eq!(id, id2, "same key must produce the same ID");

        // Frozen expected value (computed once, pasted as a literal).
        assert_eq!(
            full, "fmznw3bmbjrdl6yts7ucexvilyhq43umpmjg2aawzs66bzthcupa",
            "derivation must match the frozen test vector"
        );
    }

    /// Short form is the first 12 characters.
    #[test]
    fn short_form() {
        let public_key = [0u8; 32];
        let id = DeviceId::from_public_key(&public_key);
        let full = id.full();
        let short = id.short();
        assert_eq!(short.len(), SHORT_LEN);
        assert_eq!(&full[..SHORT_LEN], short);
    }

    /// Prefix resolution with unique, short, and unknown prefixes.
    #[test]
    fn prefix_resolution() {
        let key_a = [0u8; 32];
        let key_b = [1u8; 32];
        let id_a = DeviceId::from_public_key(&key_a);
        let id_b = DeviceId::from_public_key(&key_b);
        let known = vec![id_a.clone(), id_b.clone()];

        // A unique prefix of 12 chars resolves to the correct index.
        let prefix_a = &id_a.full()[..12];
        let prefix_b = &id_b.full()[..12];
        assert_eq!(DeviceId::resolve_prefix(prefix_a, &known).unwrap(), 0);
        assert_eq!(DeviceId::resolve_prefix(prefix_b, &known).unwrap(), 1);

        // Case insensitive: uppercase prefix works.
        let upper_a = prefix_a.to_ascii_uppercase();
        assert_eq!(DeviceId::resolve_prefix(&upper_a, &known).unwrap(), 0);

        // A 3-character prefix fails with TooShort.
        let short = &id_a.full()[..3];
        assert!(matches!(
            DeviceId::resolve_prefix(short, &known),
            Err(PrefixError::TooShort { .. })
        ));

        // An unknown prefix fails with NoMatch.
        assert!(matches!(
            DeviceId::resolve_prefix("zzzzzzzz", &known),
            Err(PrefixError::NoMatch { .. })
        ));
    }

    /// An ambiguous prefix names both matching IDs in the error.
    #[test]
    fn prefix_resolution_ambiguous() {
        // Two distinct Device IDs that share the 4-character base32 prefix "vk54".
        // The raw hash bytes are chosen so that their base32 encodings match at
        // the first 4 characters but differ afterwards.
        let mut bytes_a = [0u8; 32];
        bytes_a[0] = 0xAA;
        bytes_a[1] = 0xBB;
        bytes_a[2] = 0xC0;

        let mut bytes_b = [0u8; 32];
        bytes_b[0] = 0xAA;
        bytes_b[1] = 0xBB;
        bytes_b[2] = 0xC1;

        let id_a = DeviceId::from_hash_bytes(bytes_a);
        let id_b = DeviceId::from_hash_bytes(bytes_b);

        // Verify the shared prefix.
        assert_eq!(
            &id_a.full()[..4],
            &id_b.full()[..4],
            "the two IDs must share a 4-character prefix"
        );
        assert_ne!(id_a, id_b, "the two IDs must be distinct");

        let prefix = &id_a.full()[..4];
        let known = vec![id_a.clone(), id_b.clone()];
        let err = DeviceId::resolve_prefix(prefix, &known).unwrap_err();

        match err {
            PrefixError::Ambiguous {
                prefix: _,
                ref matches,
            } => {
                assert_eq!(matches.len(), 2, "must report two matches");
                assert!(
                    matches.contains(&id_a.full()),
                    "error must name the first match"
                );
                assert!(
                    matches.contains(&id_b.full()),
                    "error must name the second match"
                );
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }

        // The Display text must contain both full IDs.
        let text = err.to_string();
        assert!(
            text.contains(&id_a.full()),
            "error text must contain the first match"
        );
        assert!(
            text.contains(&id_b.full()),
            "error text must contain the second match"
        );
    }
}
