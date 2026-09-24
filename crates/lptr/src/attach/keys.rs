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
//!
//! A read can cut such a form. The matcher holds a cut start of the form,
//! from `ESC [` on, until the next read. The attach releases it after
//! [`CUT_BOUND`] without a next read, so `Alt-[` still reaches the pane. A
//! lone ESC is never held: it is also the Escape key.

use std::time::Duration;

use tokio::time::Instant;

use super::mouse::{MouseTranslator, MouseView};

/// The longest time that the matcher holds a cut start of a key form.
pub const CUT_BOUND: Duration = Duration::from_millis(50);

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
    /// The cut start of a `CSI <code>;5u` form at the end of the last
    /// read.
    cut: Vec<u8>,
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
            cut: Vec::new(),
        }
    }

    /// Report whether the start of a sequence is held.
    pub fn pending(&self) -> bool {
        self.matched > 0
    }

    /// Report whether the matcher holds a cut start of a key form.
    pub fn has_cut(&self) -> bool {
        !self.cut.is_empty()
    }

    /// Release a cut start of a key form that no read completed.
    ///
    /// The cut bytes do not go on with the sequence, so the mismatch rule
    /// applies. They go to the pane after the held keys.
    pub fn flush(&mut self) -> Vec<KeyAction> {
        if self.cut.is_empty() {
            return Vec::new();
        }
        let mut both = std::mem::take(&mut self.held);
        both.append(&mut self.cut);
        let mut actions = Vec::new();
        if self.matched > 0 {
            actions.push(KeyAction::HideHint);
        }
        self.matched = 0;
        actions.push(KeyAction::Send(both));
        actions
    }

    /// Read the keys of one read of the local terminal.
    ///
    /// The answer lists the actions in order. After [`KeyAction::Detach`]
    /// the attach ends, and the rest of the read goes nowhere.
    pub fn feed(&mut self, input: &[u8]) -> Vec<KeyAction> {
        let Some(keys) = self.keys.clone() else {
            return vec![KeyAction::Send(input.to_vec())];
        };
        let mut joined = std::mem::take(&mut self.cut);
        joined.extend_from_slice(input);
        let input = joined.as_slice();
        let mut actions = Vec::new();
        let mut plain = Vec::new();
        let mut at = 0;
        while at < input.len() {
            let expected = keys[self.matched];
            let form = csi_u_form(expected);
            let rest = &input[at..];
            // A cut start of the form waits for the next read. A lone ESC
            // never waits.
            if let Some(form) = &form
                && rest.len() >= 2
                && rest.len() < form.len()
                && form.starts_with(rest)
            {
                self.cut = rest.to_vec();
                break;
            }
            let csi_u = form.filter(|form| rest.starts_with(form));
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

/// What the keys of one read ask the attach to do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routed {
    /// The bytes for the pane.
    pub send: Vec<u8>,
    /// Whether the hint row changed.
    pub redraw: bool,
    /// Whether the client leaves now.
    pub detach: bool,
}

/// The way of the keys of the local terminal to the pane.
///
/// The detach matcher reads the keys first. The keys of one read then go
/// out together. A mouse report that the matcher split thus stays whole
/// for the translation. After the detach no key goes out: the client waits
/// only for the answer of the detach.
#[derive(Debug)]
pub struct KeyRouter {
    /// The matcher of the detach key sequence.
    matcher: Matcher,
    /// The translation of the mouse reports.
    mouse: MouseTranslator,
    /// Whether the client asked to leave.
    detached: bool,
}

impl KeyRouter {
    /// Build the router of one attach.
    pub fn new(matcher: Matcher) -> Self {
        Self {
            matcher,
            mouse: MouseTranslator::new(),
            detached: false,
        }
    }

    /// Report whether the start of the detach sequence is held.
    pub fn pending(&self) -> bool {
        self.matcher.pending()
    }

    /// Report whether a cut start of a key form waits.
    pub fn has_cut(&self) -> bool {
        self.matcher.has_cut()
    }

    /// Route the keys of one read.
    pub fn feed(&mut self, view: &MouseView, keys: &[u8]) -> Routed {
        let actions = self.matcher.feed(keys);
        self.route(view, actions)
    }

    /// Release a cut start of a key form after [`CUT_BOUND`].
    pub fn flush(&mut self, view: &MouseView) -> Routed {
        let actions = self.matcher.flush();
        self.route(view, actions)
    }

    /// Turn the actions of the matcher into one routed read.
    fn route(&mut self, view: &MouseView, actions: Vec<KeyAction>) -> Routed {
        let mut routed = Routed::default();
        if self.detached {
            return routed;
        }
        let mut outgoing = Vec::new();
        for action in actions {
            match action {
                KeyAction::Send(data) => outgoing.extend_from_slice(&data),
                KeyAction::ShowHint | KeyAction::HideHint => routed.redraw = true,
                KeyAction::Detach => routed.detach = true,
            }
        }
        routed.send = self.mouse.feed(view, &outgoing);
        self.detached = routed.detach;
        routed
    }
}

/// The key router of one attach with the release timer of a cut key form.
///
/// A read that ends in a cut start of a key form sets the timer to
/// [`CUT_BOUND`]. The loop of the attach waits for [`KeyInput::cut_due`],
/// and [`KeyInput::release`] then sends the cut bytes. Every later read
/// sets the timer again, or turns it off.
#[derive(Debug)]
pub struct KeyInput {
    /// The router of the keys.
    router: KeyRouter,
    /// The time of the release, while a cut start waits.
    cut_at: Option<Instant>,
}

impl KeyInput {
    /// Build the key input of one attach.
    pub fn new(router: KeyRouter) -> Self {
        Self {
            router,
            cut_at: None,
        }
    }

    /// Report whether the start of the detach sequence is held.
    pub fn pending(&self) -> bool {
        self.router.pending()
    }

    /// Route the keys of one read, and set the release timer.
    pub fn feed(&mut self, view: &MouseView, keys: &[u8]) -> Routed {
        let routed = self.router.feed(view, keys);
        self.cut_at = self.router.has_cut().then(|| Instant::now() + CUT_BOUND);
        routed
    }

    /// Wait until the release of a cut start is due.
    ///
    /// Without a cut start the wait never ends. The call is cancel safe.
    pub async fn cut_due(&self) {
        match self.cut_at {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    }

    /// Release the cut start of a key form, and turn the timer off.
    pub fn release(&mut self, view: &MouseView) -> Routed {
        self.cut_at = None;
        self.router.flush(view)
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

    /// A `CSI 92;5u` form that two reads cut still detaches.
    ///
    /// The matcher holds a cut start of the form from `ESC [` on until
    /// the next read. Every cut point from the second byte on then
    /// detaches, and no byte of the form reaches the pane. A cut right
    /// after ESC sends the ESC at once, because a lone ESC is never held.
    /// The rest of the form then reaches the pane.
    ///
    /// Falsification: let `feed` hold no cut start. The cut at the second
    /// byte then sends `ESC [`, and its assertion goes RED.
    #[test]
    fn cut_csi_u_form_detaches() {
        let default = || Matcher::new(DetachKeys::Sequence(vec![0x1c, b'd']));
        let whole = b"\x1b[92;5ud";
        for cut in 2..whole.len() {
            let mut matcher = default();
            let mut actions = matcher.feed(&whole[..cut]);
            actions.extend(matcher.feed(&whole[cut..]));
            assert!(
                actions.contains(&KeyAction::Detach),
                "cut at {cut}: {actions:?}"
            );
            assert!(
                !actions
                    .iter()
                    .any(|action| matches!(action, KeyAction::Send(_))),
                "cut at {cut}: no byte reaches the pane: {actions:?}"
            );
        }
        let mut matcher = default();
        assert_eq!(
            matcher.feed(b"\x1b"),
            vec![KeyAction::Send(b"\x1b".to_vec())]
        );
        assert_eq!(
            matcher.feed(b"[92;5ud"),
            vec![KeyAction::Send(b"[92;5ud".to_vec())]
        );

        // Alt-[ waits for the bound, and the release sends it.
        let mut matcher = default();
        assert_eq!(matcher.feed(b"\x1b["), Vec::<KeyAction>::new());
        assert!(matcher.has_cut());
        assert_eq!(matcher.flush(), vec![KeyAction::Send(b"\x1b[".to_vec())]);
        assert!(!matcher.has_cut());
        assert_eq!(matcher.flush(), Vec::<KeyAction>::new());

        // The second key of `ctrl-a,ctrl-q` has a form of its own. A cut of
        // it waits too. A cut that no read completes sends the held keys
        // and itself; a completed one detaches.
        let two_keys = || Matcher::new(DetachKeys::Sequence(vec![0x01, 0x11]));
        let mut matcher = two_keys();
        assert_eq!(matcher.feed(b"\x01"), vec![KeyAction::ShowHint]);
        assert_eq!(matcher.feed(b"\x1b[11"), Vec::<KeyAction>::new());
        assert_eq!(
            matcher.flush(),
            vec![
                KeyAction::HideHint,
                KeyAction::Send(b"\x01\x1b[11".to_vec())
            ]
        );
        assert!(!matcher.pending());
        let mut matcher = two_keys();
        assert_eq!(matcher.feed(b"\x01\x1b[11"), vec![KeyAction::ShowHint]);
        assert_eq!(
            matcher.feed(b"3;5u"),
            vec![KeyAction::HideHint, KeyAction::Detach]
        );
    }

    /// No key reaches the pane after the client sent its detach.
    ///
    /// The keys before the detach sequence go out, and the detach follows.
    /// The keys of the same read after the sequence, and of every later
    /// read and release, go nowhere.
    ///
    /// Falsification: let `feed` route the keys of a later read after the
    /// detach. The later read then sends its keys, and its assertion goes
    /// RED.
    #[test]
    fn keys_stop_at_the_detach() {
        let view = MouseView::default();
        let mut router = KeyRouter::new(Matcher::new(DetachKeys::Sequence(vec![0x1c, b'd'])));
        let routed = router.feed(&view, b"ls\x1cdrm");
        assert_eq!(routed.send, b"ls".to_vec());
        assert!(routed.detach);
        assert_eq!(router.feed(&view, b"echo late\r"), Routed::default());
        assert_eq!(router.feed(&view, b"\x1b["), Routed::default());
        assert_eq!(router.flush(&view), Routed::default());
    }

    /// The release timer sends a cut key form at the bound, and only then.
    ///
    /// The time of the runtime is paused. A read of `ESC [` sets the
    /// timer. The release is not due 1 millisecond before [`CUT_BOUND`],
    /// and it is due at the bound. It then sends both bytes to the pane,
    /// and the timer is off. A read that completes the form before the
    /// bound detaches, and no release follows.
    ///
    /// Falsification: let `KeyInput::feed` set no timer. The release then
    /// never comes, and the wait at the bound goes RED.
    #[tokio::test(start_paused = true)]
    async fn cut_form_release_timer() {
        let view = MouseView::default();
        let default = || {
            KeyInput::new(KeyRouter::new(Matcher::new(DetachKeys::Sequence(vec![
                0x1c, b'd',
            ]))))
        };
        let mut input = default();
        let fed = Instant::now();
        assert_eq!(input.feed(&view, b"\x1b["), Routed::default());
        let early =
            tokio::time::timeout(CUT_BOUND - Duration::from_millis(1), input.cut_due()).await;
        assert!(early.is_err(), "the release is not due before the bound");
        tokio::time::timeout(Duration::from_millis(2), input.cut_due())
            .await
            .expect("the release is due at the bound");
        assert!(fed.elapsed() >= CUT_BOUND, "due after {:?}", fed.elapsed());
        assert_eq!(input.release(&view).send, b"\x1b[".to_vec());
        let again = tokio::time::timeout(Duration::from_secs(1), input.cut_due()).await;
        assert!(again.is_err(), "the timer is off after the release");

        let mut input = default();
        assert_eq!(input.feed(&view, b"\x1b[92"), Routed::default());
        let routed = input.feed(&view, b";5ud");
        assert!(routed.detach, "the whole form detaches");
        assert!(routed.send.is_empty(), "no byte of the form goes out");
        let late = tokio::time::timeout(Duration::from_secs(1), input.cut_due()).await;
        assert!(late.is_err(), "no release after the whole form");
    }
}
