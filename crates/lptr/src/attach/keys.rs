//! The detach key of `terminal attach`.
//!
//! The key sequence uses the docker key format: a comma list of keys. A
//! key is one character, `ctrl-@` to `ctrl-_` (the control codes 0 to
//! 31), or `DEL`. The value `none` turns the detach key off. The default
//! is `ctrl-\` then `d`.
//!
//! The [`Matcher`] reads the keys of the local terminal. A key that starts
//! the sequence is held. The next key either goes on with the sequence or
//! sends the held keys and itself to the pane, as docker does. A terminal
//! that encodes keys as `CSI <code>;5u` sends a control key in that form,
//! so the matcher takes the `CSI 92;5u` form of `ctrl-\` too.

/// The default detach key sequence.
pub const DEFAULT_DETACH_KEYS: &str = "ctrl-\\,d";

/// The value that turns the detach key off.
pub const DETACH_KEYS_OFF: &str = "none";

/// The variable of the detach key sequence.
pub const DETACH_KEYS_VAR: &str = "LPTR_DETACH_KEYS";

/// The docker names of the control codes 0 to 31, in order.
const CONTROL_NAMES: [&str; 32] = [
    "ctrl-@", "ctrl-a", "ctrl-b", "ctrl-c", "ctrl-d", "ctrl-e", "ctrl-f", "ctrl-g", "ctrl-h",
    "ctrl-i", "ctrl-j", "ctrl-k", "ctrl-l", "ctrl-m", "ctrl-n", "ctrl-o", "ctrl-p", "ctrl-q",
    "ctrl-r", "ctrl-s", "ctrl-t", "ctrl-u", "ctrl-v", "ctrl-w", "ctrl-x", "ctrl-y", "ctrl-z",
    "ctrl-[", "ctrl-\\", "ctrl-]", "ctrl-^", "ctrl-_",
];

/// The detach key setting of one attach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetachKeys {
    /// The detach key is off.
    Off,
    /// The bytes of the sequence, in order. The list is never empty.
    Sequence(Vec<u8>),
}

/// A detach key sequence that the docker key format does not hold.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the detach key sequence \"{text}\" is not valid")]
pub struct KeysError {
    /// The text of the sequence.
    pub text: String,
}

/// Parse one detach key sequence.
pub fn parse_detach_keys(text: &str) -> Result<DetachKeys, KeysError> {
    if text == DETACH_KEYS_OFF {
        return Ok(DetachKeys::Off);
    }
    let invalid = || KeysError {
        text: text.to_string(),
    };
    let mut bytes = Vec::new();
    for key in text.split(',') {
        let mut chars = key.chars();
        let byte = match (chars.next(), chars.next()) {
            (Some(single), None) if single.is_ascii() => single as u8,
            _ if key == "DEL" => 0x7f,
            _ => CONTROL_NAMES
                .iter()
                .position(|name| *name == key)
                .and_then(|code| u8::try_from(code).ok())
                .ok_or_else(invalid)?,
        };
        bytes.push(byte);
    }
    Ok(DetachKeys::Sequence(bytes))
}

/// Pick the detach key sequence of one attach.
///
/// The flag comes first, then the variable, then the config key, then
/// the default.
pub fn pick_detach_keys<'a>(
    flag: Option<&'a str>,
    variable: Option<&'a str>,
    config: Option<&'a str>,
) -> &'a str {
    flag.or(variable).or(config).unwrap_or(DEFAULT_DETACH_KEYS)
}

/// The form of one control key in the `CSI <code>;5u` key encoding.
///
/// The code is the character of the key: `ctrl-\` is 92, `ctrl-a` is 97.
fn csi_u_form(byte: u8) -> Option<Vec<u8>> {
    if byte >= 0x20 {
        return None;
    }
    let character = (byte + 0x40).to_ascii_lowercase();
    Some(format!("\x1b[{character};5u").into_bytes())
}

/// What the attach does with the keys of one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAction {
    /// Send these bytes to the pane.
    Send(Vec<u8>),
    /// Show the hint of the pending sequence on the bottom row.
    ShowHint,
    /// Take the hint away: the sequence did not complete.
    HideHint,
    /// Leave the terminal session.
    Detach,
}

/// The matcher of the detach key sequence.
#[derive(Debug, Clone)]
pub struct Matcher {
    /// The sequence, or nothing when the detach key is off.
    keys: Option<Vec<u8>>,
    /// The raw bytes of the keys that match so far.
    held: Vec<u8>,
    /// The number of keys of the sequence that match so far.
    matched: usize,
}

impl Matcher {
    /// Build a matcher for one setting.
    pub fn new(keys: DetachKeys) -> Self {
        let keys = match keys {
            DetachKeys::Off => None,
            DetachKeys::Sequence(bytes) => Some(bytes),
        };
        Self {
            keys,
            held: Vec::new(),
            matched: 0,
        }
    }

    /// Report whether the start of a sequence is held.
    pub fn pending(&self) -> bool {
        self.matched > 0
    }

    /// Read the keys of one read of the local terminal.
    ///
    /// The answer lists the actions in order. After [`KeyAction::Detach`]
    /// the attach ends, and the rest of the read goes nowhere.
    pub fn feed(&mut self, input: &[u8]) -> Vec<KeyAction> {
        let Some(keys) = self.keys.clone() else {
            return vec![KeyAction::Send(input.to_vec())];
        };
        let mut actions = Vec::new();
        let mut plain = Vec::new();
        let mut at = 0;
        while at < input.len() {
            let expected = keys[self.matched];
            let csi_u = csi_u_form(expected).filter(|form| input[at..].starts_with(form));
            let taken = if input[at] == expected {
                Some(1)
            } else {
                csi_u.map(|form| form.len())
            };
            match taken {
                Some(length) => {
                    if !plain.is_empty() {
                        actions.push(KeyAction::Send(std::mem::take(&mut plain)));
                    }
                    self.held.extend_from_slice(&input[at..at + length]);
                    self.matched += 1;
                    at += length;
                    if self.matched == keys.len() {
                        if keys.len() > 1 {
                            actions.push(KeyAction::HideHint);
                        }
                        actions.push(KeyAction::Detach);
                        self.held.clear();
                        self.matched = 0;
                        return actions;
                    }
                    if self.matched == 1 {
                        actions.push(KeyAction::ShowHint);
                    }
                }
                None if self.matched > 0 => {
                    // A key that does not go on with the sequence sends
                    // the held keys and itself, as docker does.
                    actions.push(KeyAction::HideHint);
                    let mut both = std::mem::take(&mut self.held);
                    both.push(input[at]);
                    actions.push(KeyAction::Send(both));
                    self.matched = 0;
                    at += 1;
                }
                None => {
                    plain.push(input[at]);
                    at += 1;
                }
            }
        }
        if !plain.is_empty() {
            actions.push(KeyAction::Send(plain));
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key format, the source order, and the matcher rules.
    ///
    /// The default is `ctrl-\` then `d`. A key after `ctrl-\` that does not
    /// match sends both held keys. The `CSI 92;5u` form of `ctrl-\` counts
    /// as the key. The flag, the variable, and the config key choose the
    /// sequence in that order. The value `none` never detaches. A broken
    /// sequence gives an error.
    ///
    /// Falsification: let a mismatch send only the new key (drop the held
    /// keys). The `ctrl-\` then `x` case then sends one byte, and its
    /// assertion goes RED.
    #[test]
    fn sequence_rules() {
        assert_eq!(
            parse_detach_keys(DEFAULT_DETACH_KEYS),
            Ok(DetachKeys::Sequence(vec![0x1c, b'd']))
        );
        assert_eq!(
            parse_detach_keys("ctrl-a,q"),
            Ok(DetachKeys::Sequence(vec![0x01, b'q']))
        );
        assert_eq!(
            parse_detach_keys("ctrl-@,ctrl-_,DEL,,"),
            Err(KeysError {
                text: "ctrl-@,ctrl-_,DEL,,".to_string()
            })
        );
        assert_eq!(
            parse_detach_keys("ctrl-@,ctrl-_,DEL"),
            Ok(DetachKeys::Sequence(vec![0x00, 0x1f, 0x7f]))
        );
        assert_eq!(parse_detach_keys("none"), Ok(DetachKeys::Off));
        for broken in ["", "ctrl-", "ctrl-A", "alt-x", "ab", "é"] {
            assert!(
                parse_detach_keys(broken).is_err(),
                "{broken:?} is not valid"
            );
        }

        assert_eq!(pick_detach_keys(Some("f"), Some("v"), Some("c")), "f");
        assert_eq!(pick_detach_keys(None, Some("v"), Some("c")), "v");
        assert_eq!(pick_detach_keys(None, None, Some("c")), "c");
        assert_eq!(pick_detach_keys(None, None, None), DEFAULT_DETACH_KEYS);

        let default = || Matcher::new(DetachKeys::Sequence(vec![0x1c, b'd']));

        let mut matcher = default();
        assert_eq!(
            matcher.feed(b"ls\r"),
            vec![KeyAction::Send(b"ls\r".to_vec())]
        );
        assert_eq!(matcher.feed(b"\x1c"), vec![KeyAction::ShowHint]);
        assert!(matcher.pending());
        assert_eq!(
            matcher.feed(b"d"),
            vec![KeyAction::HideHint, KeyAction::Detach]
        );
        assert!(!matcher.pending());

        let mut matcher = default();
        assert_eq!(
            matcher.feed(b"\x1cx"),
            vec![
                KeyAction::ShowHint,
                KeyAction::HideHint,
                KeyAction::Send(b"\x1cx".to_vec())
            ]
        );

        let mut matcher = default();
        assert_eq!(
            matcher.feed(b"a\x1b[92;5ud"),
            vec![
                KeyAction::Send(b"a".to_vec()),
                KeyAction::ShowHint,
                KeyAction::HideHint,
                KeyAction::Detach
            ]
        );
        let mut matcher = default();
        assert_eq!(
            matcher.feed(b"\x1b[92;5uq"),
            vec![
                KeyAction::ShowHint,
                KeyAction::HideHint,
                KeyAction::Send(b"\x1b[92;5uq".to_vec())
            ]
        );
        // An escape key alone is never held.
        let mut matcher = default();
        assert_eq!(
            matcher.feed(b"\x1b"),
            vec![KeyAction::Send(b"\x1b".to_vec())]
        );

        let mut matcher = Matcher::new(DetachKeys::Sequence(vec![0x01, b'q']));
        assert_eq!(
            matcher.feed(b"\x1cd"),
            vec![KeyAction::Send(b"\x1cd".to_vec())]
        );
        assert_eq!(
            matcher.feed(b"\x01q"),
            vec![KeyAction::ShowHint, KeyAction::HideHint, KeyAction::Detach]
        );

        let mut matcher = Matcher::new(DetachKeys::Off);
        assert_eq!(
            matcher.feed(b"\x1cd"),
            vec![KeyAction::Send(b"\x1cd".to_vec())]
        );

        let mut matcher = Matcher::new(DetachKeys::Sequence(vec![b'x']));
        assert_eq!(
            matcher.feed(b"ax"),
            vec![KeyAction::Send(b"a".to_vec()), KeyAction::Detach]
        );
    }
}
