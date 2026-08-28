//! DNS-SD advertisement schema: TXT record encoding and decoding.
//!
//! The advertisement carries three TXT keys:
//! - `v` — protocol version (always `"1"` in protocol v1).
//! - `id` — the full 52-character Device ID.
//! - `tgt` — `"1"` when the Point can be controlled, `"0"` otherwise.
//!
//! The instance name is the 12-character short Device ID. It is a label only;
//! the `id` value in TXT is authoritative.
//!
//! The advertisement must not carry the display name or functional
//! capabilities.

use lptr_identity::DeviceId;

/// TXT key for the protocol version.
const KEY_VERSION: &str = "v";

/// TXT key for the full Device ID.
const KEY_ID: &str = "id";

/// TXT key for the target-capable flag.
const KEY_TGT: &str = "tgt";

/// The protocol version advertised in TXT.
const PROTOCOL_VERSION: &str = "1";

/// The exact length of a valid full Device ID string.
const DEVICE_ID_LEN: usize = 52;

/// Maximum total size of TXT record data (bytes). DNS TXT records are limited
/// to 65535 bytes by the protocol, but a practical limit prevents abuse.
const MAX_TXT_SIZE: usize = 512;

/// A validated, decoded advertisement from a DNS-SD TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    /// The full Device ID.
    pub device_id: DeviceId,
    /// Whether the Point can be controlled.
    pub target_capable: bool,
}

/// Build the TXT key-value pairs for a DNS-SD advertisement.
///
/// Returns the pairs as `(key, value)` tuples.
pub fn encode_txt(device_id: &DeviceId, target_capable: bool) -> Vec<(String, String)> {
    let tgt_val = if target_capable { "1" } else { "0" };
    vec![
        (KEY_VERSION.to_string(), PROTOCOL_VERSION.to_string()),
        (KEY_ID.to_string(), device_id.full()),
        (KEY_TGT.to_string(), tgt_val.to_string()),
    ]
}

/// Build the DNS-SD instance name from a Device ID.
///
/// The instance name is the 12-character short form of the Device ID. It is
/// a human-readable label; the full ID in TXT is authoritative.
pub fn instance_name(device_id: &DeviceId) -> String {
    device_id.short()
}

/// Errors from TXT record decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeTxtError {
    /// A required TXT key is missing.
    MissingKey(&'static str),
    /// The protocol version is not supported.
    UnsupportedVersion(String),
    /// The `id` value is not a valid 52-character lowercase base32 string.
    InvalidId,
    /// The `tgt` value is not `"0"` or `"1"`.
    InvalidTgt(String),
    /// The total TXT data exceeds the size limit.
    Oversized,
}

/// Decode a DNS-SD TXT record into a validated `Advertisement`.
///
/// The input is a slice of `(key, value)` pairs. Returns `Err` for any
/// malformed or missing field. The caller must discard the advertisement
/// silently on error.
///
/// When duplicate keys exist, the first occurrence wins. This matches the
/// DNS-SD convention and the behavior of `Iterator::find`.
pub fn decode_txt(pairs: &[(String, String)]) -> Result<Advertisement, DecodeTxtError> {
    // Check total size: sum of key lengths + value lengths + overhead.
    let total_size: usize = pairs
        .iter()
        .map(|(k, v)| k.len() + v.len() + 1) // +1 for the '=' separator
        .sum();
    if total_size > MAX_TXT_SIZE {
        return Err(DecodeTxtError::Oversized);
    }

    let find = |key: &str| -> Option<&str> {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };

    // Protocol version.
    let version = find(KEY_VERSION).ok_or(DecodeTxtError::MissingKey(KEY_VERSION))?;
    if version != PROTOCOL_VERSION {
        return Err(DecodeTxtError::UnsupportedVersion(version.to_string()));
    }

    // Full Device ID.
    let id_str = find(KEY_ID).ok_or(DecodeTxtError::MissingKey(KEY_ID))?;
    if id_str.len() != DEVICE_ID_LEN {
        return Err(DecodeTxtError::InvalidId);
    }
    let device_id = DeviceId::parse(id_str).map_err(|_| DecodeTxtError::InvalidId)?;

    // Target-capable flag.
    let tgt_str = find(KEY_TGT).ok_or(DecodeTxtError::MissingKey(KEY_TGT))?;
    let target_capable = match tgt_str {
        "1" => true,
        "0" => false,
        other => return Err(DecodeTxtError::InvalidTgt(other.to_string())),
    };

    Ok(Advertisement {
        device_id,
        target_capable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: create a DeviceId from a fixed public key.
    fn test_device_id() -> DeviceId {
        let public_key: [u8; 32] = [
            0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77, 0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f,
            0x8e, 0x20, 0x08, 0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3, 0x90, 0x2a, 0x59, 0x1d,
            0x0d, 0x5f, 0x29, 0x25,
        ];
        DeviceId::from_public_key(&public_key)
    }

    /// Encode and decode round-trips with the correct content.
    #[test]
    fn txt_roundtrip_and_content() {
        let id = test_device_id();
        let pairs = encode_txt(&id, true);

        // The instance name is the 12-character short ID.
        let inst = instance_name(&id);
        assert_eq!(inst.len(), 12, "instance name must be 12 characters");
        assert_eq!(inst, id.short());

        // Exactly three TXT pairs.
        assert_eq!(pairs.len(), 3, "TXT must have exactly three pairs");

        // Check that the required keys exist with correct values.
        let find = |key: &str| -> &str {
            pairs
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
                .unwrap_or_else(|| panic!("key {key} must exist"))
        };
        assert_eq!(find("v"), "1", "protocol version must be 1");
        assert_eq!(find("id"), id.full(), "id must be the full Device ID");
        assert_eq!(find("id").len(), 52, "id must be 52 characters");
        assert_eq!(find("tgt"), "1", "tgt must be 1");

        // No display name or capability data.
        assert!(
            !pairs.iter().any(|(k, _)| k == "name" || k == "caps"),
            "TXT must not contain name or caps"
        );

        // Decode round-trip.
        let advert = decode_txt(&pairs).expect("decode must succeed");
        assert_eq!(advert.device_id, id, "round-trip device ID must match");
        assert!(advert.target_capable, "round-trip tgt must be true");
    }

    /// tgt=0 round-trips correctly.
    #[test]
    fn txt_roundtrip_tgt_zero() {
        let id = test_device_id();
        let pairs = encode_txt(&id, false);
        let advert = decode_txt(&pairs).expect("decode must succeed");
        assert!(!advert.target_capable, "tgt=0 must round-trip as false");
    }

    /// Missing 'v' key is rejected.
    #[test]
    fn missing_version_rejected() {
        let id = test_device_id();
        let pairs = vec![
            ("id".to_string(), id.full()),
            ("tgt".to_string(), "1".to_string()),
        ];
        assert_eq!(
            decode_txt(&pairs),
            Err(DecodeTxtError::MissingKey("v")),
            "missing v must be rejected"
        );
    }

    /// Missing 'id' key is rejected.
    #[test]
    fn missing_id_rejected() {
        let pairs = vec![
            ("v".to_string(), "1".to_string()),
            ("tgt".to_string(), "1".to_string()),
        ];
        assert_eq!(
            decode_txt(&pairs),
            Err(DecodeTxtError::MissingKey("id")),
            "missing id must be rejected"
        );
    }

    /// Missing 'tgt' key is rejected.
    #[test]
    fn missing_tgt_rejected() {
        let id = test_device_id();
        let pairs = vec![
            ("v".to_string(), "1".to_string()),
            ("id".to_string(), id.full()),
        ];
        assert_eq!(
            decode_txt(&pairs),
            Err(DecodeTxtError::MissingKey("tgt")),
            "missing tgt must be rejected"
        );
    }

    /// Unsupported protocol version is rejected.
    #[test]
    fn unsupported_version_rejected() {
        let id = test_device_id();
        let pairs = vec![
            ("v".to_string(), "2".to_string()),
            ("id".to_string(), id.full()),
            ("tgt".to_string(), "1".to_string()),
        ];
        assert!(
            matches!(
                decode_txt(&pairs),
                Err(DecodeTxtError::UnsupportedVersion(_))
            ),
            "version 2 must be rejected"
        );
    }

    /// An id with wrong length is rejected.
    #[test]
    fn short_id_rejected() {
        let pairs = vec![
            ("v".to_string(), "1".to_string()),
            ("id".to_string(), "abc".to_string()),
            ("tgt".to_string(), "1".to_string()),
        ];
        assert_eq!(
            decode_txt(&pairs),
            Err(DecodeTxtError::InvalidId),
            "short id must be rejected"
        );
    }

    /// An id with uppercase characters is rejected.
    #[test]
    fn uppercase_id_rejected() {
        let id = test_device_id();
        let upper = id.full().to_ascii_uppercase();
        let pairs = vec![
            ("v".to_string(), "1".to_string()),
            ("id".to_string(), upper),
            ("tgt".to_string(), "1".to_string()),
        ];
        assert_eq!(
            decode_txt(&pairs),
            Err(DecodeTxtError::InvalidId),
            "uppercase id must be rejected"
        );
    }

    /// An id with invalid base32 characters is rejected.
    #[test]
    fn invalid_base32_id_rejected() {
        // 52 characters but with invalid base32 chars ('1' is not in the base32 alphabet).
        let bad_id = "1111111111111111111111111111111111111111111111111111";
        assert_eq!(bad_id.len(), 52);
        let pairs = vec![
            ("v".to_string(), "1".to_string()),
            ("id".to_string(), bad_id.to_string()),
            ("tgt".to_string(), "1".to_string()),
        ];
        assert_eq!(
            decode_txt(&pairs),
            Err(DecodeTxtError::InvalidId),
            "invalid base32 id must be rejected"
        );
    }

    /// An invalid tgt value is rejected.
    #[test]
    fn invalid_tgt_rejected() {
        let id = test_device_id();
        let pairs = vec![
            ("v".to_string(), "1".to_string()),
            ("id".to_string(), id.full()),
            ("tgt".to_string(), "2".to_string()),
        ];
        assert!(
            matches!(decode_txt(&pairs), Err(DecodeTxtError::InvalidTgt(_))),
            "tgt=2 must be rejected"
        );
    }

    /// Oversized TXT data is rejected.
    #[test]
    fn oversized_txt_rejected() {
        let id = test_device_id();
        let mut pairs = encode_txt(&id, true);
        // Add a large extra value to exceed the size limit.
        pairs.push(("extra".to_string(), "x".repeat(600)));
        assert_eq!(
            decode_txt(&pairs),
            Err(DecodeTxtError::Oversized),
            "oversized TXT must be rejected"
        );
    }
}
