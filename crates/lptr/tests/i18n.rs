//! Integration tests for locale selection and the message catalog.
//!
//! Each test spawns the real `lptr` binary with `LC_ALL` set to a
//! specific locale and asserts one known translated string from that
//! locale's catalog. The command used is `lptr service status`, which
//! needs no running service (it prints "stopped" and exits 3), so the
//! tests are fast and hermetic.

mod common;

#[cfg(target_os = "linux")]
use common::FullBacklogService;
use common::lptr_cmd;
use tempfile::TempDir;

/// Build an `lptr service status` command with `LC_ALL` set and the
/// other locale variables removed so no host environment leaks in.
fn status_cmd(data_dir: &std::path::Path, lc_all: &str) -> assert_cmd::Command {
    let mut cmd = lptr_cmd(data_dir);
    cmd.args(["service", "status"])
        .env("LC_ALL", lc_all)
        .env_remove("LC_MESSAGES")
        .env_remove("LANG");
    cmd
}

/// Run `lptr service status` with the given `LC_ALL` and return the
/// combined stdout output as a string. The command exits 3 (stopped).
fn run_status(data_dir: &std::path::Path, lc_all: &str) -> String {
    let output = status_cmd(data_dir, lc_all)
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .code(lptr_ipc::EXIT_CODE_STOPPED);
    String::from_utf8_lossy(&output.get_output().stdout).to_string()
}

// ---------------------------------------------------------------------------
// Per-locale tests: each locale asserts one known translated substring.
// ---------------------------------------------------------------------------

/// The expected substring from `service-status-stopped` for each locale.
/// Each entry is (POSIX locale string, a unique substring from that
/// locale's catalog).
const LOCALE_CASES: &[(&str, &str)] = &[
    ("en_US.UTF-8", "service: stopped"),
    ("de_DE.UTF-8", "Dienst: gestoppt"),
    ("es_ES.UTF-8", "servicio: detenido"),
    ("fr_FR.UTF-8", "arrêté"),
    ("id_ID.UTF-8", "layanan: berhenti"),
    ("it_IT.UTF-8", "servizio: arrestato"),
    ("ja_JP.UTF-8", "停止中"),
    ("ko_KR.UTF-8", "중지됨"),
    ("pl_PL.UTF-8", "zatrzymana"),
    ("pt_BR.UTF-8", "parado"),
    ("ru_RU.UTF-8", "остановлена"),
    ("tr_TR.UTF-8", "durduruldu"),
    ("uk_UA.UTF-8", "зупинено"),
    ("vi_VN.UTF-8", "đã dừng"),
    ("zh_CN.UTF-8", "已停止"),
    ("zh_TW.UTF-8", "已停止"),
];

/// All 16 launch locales produce the expected translated text.
#[test]
fn all_locales_produce_translated_text() {
    let tmp = TempDir::new().unwrap();
    for &(locale, expected) in LOCALE_CASES {
        let stdout = run_status(tmp.path(), locale);
        assert!(
            stdout.contains(expected),
            "locale {locale}: expected output to contain \"{expected}\", got: {stdout}"
        );
    }
}

// ---------------------------------------------------------------------------
// Chinese mapping: zh_CN -> zh-Hans, zh_TW -> zh-Hant
// ---------------------------------------------------------------------------

/// `zh_CN.UTF-8` selects the simplified Chinese catalog.
#[test]
fn zh_cn_selects_simplified() {
    let tmp = TempDir::new().unwrap();
    let stdout = run_status(tmp.path(), "zh_CN.UTF-8");
    // The simplified catalog has the unique character for service.
    assert!(
        stdout.contains("\u{670d}\u{52a1}"), // 服务 (simplified)
        "zh_CN must select simplified Chinese, got: {stdout}"
    );
}

/// `zh_TW.UTF-8` selects the traditional Chinese catalog.
#[test]
fn zh_tw_selects_traditional() {
    let tmp = TempDir::new().unwrap();
    let stdout = run_status(tmp.path(), "zh_TW.UTF-8");
    // The traditional catalog has the unique character for service.
    assert!(
        stdout.contains("\u{670d}\u{52d9}"), // 服務 (traditional)
        "zh_TW must select traditional Chinese, got: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// Fallback cases
// ---------------------------------------------------------------------------

/// `LC_ALL=C` selects English immediately, even when `LANG` is set to
/// a non-English locale. Reverting the C-stops-immediately logic in
/// `locale_from_env` (letting it fall through to LANG) must go RED.
#[test]
fn lc_all_c_selects_english() {
    let tmp = TempDir::new().unwrap();
    // Set LANG to German so the test distinguishes "C stops immediately"
    // from "no locale variable set at all".
    let mut cmd = lptr_cmd(tmp.path());
    cmd.args(["service", "status"])
        .env("LC_ALL", "C")
        .env_remove("LC_MESSAGES")
        .env("LANG", "de_DE.UTF-8");
    let output = cmd
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .code(lptr_ipc::EXIT_CODE_STOPPED);
    let stdout = String::from_utf8_lossy(&output.get_output().stdout).to_string();
    assert!(
        stdout.contains("service: stopped"),
        "LC_ALL=C must select English even with LANG=de, got: {stdout}"
    );
}

/// `LC_ALL=POSIX` selects English immediately.
#[test]
fn lc_all_posix_selects_english() {
    let tmp = TempDir::new().unwrap();
    let stdout = run_status(tmp.path(), "POSIX");
    assert!(
        stdout.contains("service: stopped"),
        "LC_ALL=POSIX must select English, got: {stdout}"
    );
}

/// A garbage locale value selects English.
#[test]
fn garbage_locale_selects_english() {
    let tmp = TempDir::new().unwrap();
    let stdout = run_status(tmp.path(), "!!garbage!!");
    assert!(
        stdout.contains("service: stopped"),
        "garbage locale must select English, got: {stdout}"
    );
}

/// An unsupported locale selects English.
#[test]
fn unsupported_locale_selects_english() {
    let tmp = TempDir::new().unwrap();
    let stdout = run_status(tmp.path(), "fi_FI.UTF-8");
    assert!(
        stdout.contains("service: stopped"),
        "unsupported locale fi_FI must select English, got: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// Service status not-responding path
// ---------------------------------------------------------------------------

/// A socket that accepts but stays silent triggers the not-responding
/// exit code 1 within the read timeout (~2 s). A socket with a full
/// backlog is a busy service. It gives the same line and exit code, not
/// the stopped state. The busy step runs on Linux only: on macOS a full
/// backlog refuses the connect (`FullBacklogService`).
///
/// Falsification: read `ClientError::Busy` as `Stopped` in the probe of
/// `service status`. The busy step then exits 3, and the test goes RED.
#[test]
fn service_status_not_responding() {
    let tmp = TempDir::new().unwrap();
    // Create the data directory and bind a silent fixture socket.
    std::fs::create_dir_all(tmp.path()).unwrap();
    let sock_path = tmp.path().join("lptr.sock");
    let _listener =
        std::os::unix::net::UnixListener::bind(&sock_path).expect("bind fixture socket");

    let output = lptr_cmd(tmp.path())
        .args(["service", "status"])
        .env("LC_ALL", "en_US.UTF-8")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .code(1);

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("not responding"),
        "silent socket must produce not-responding, got: {stderr}"
    );

    drop(_listener);
    std::fs::remove_file(&sock_path).unwrap();
    #[cfg(target_os = "linux")]
    busy_service_is_not_responding(tmp.path());
}

/// The busy step of `service_status_not_responding`.
#[cfg(target_os = "linux")]
fn busy_service_is_not_responding(data_dir: &std::path::Path) {
    let _busy = FullBacklogService::listen(data_dir);
    let output = lptr_cmd(data_dir)
        .args(["service", "status"])
        .env("LC_ALL", "en_US.UTF-8")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "a busy service: {stderr}");
    assert!(
        stderr.contains("service: not responding"),
        "a busy service is not responding, got: {stderr}"
    );
    assert!(
        !stdout.contains("service: stopped"),
        "a busy service is no stopped service, got: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// Locale key coverage: every message key referenced from Rust code
// must exist in the English catalog
// ---------------------------------------------------------------------------

/// Collect all message keys defined in the English Fluent catalog.
///
/// The scan uses [`lptr::i18n::catalog_keys`], the same function that
/// the locale key-set test in the library uses. One scanner keeps the
/// two tests on one key grammar.
fn en_catalog_keys() -> std::collections::BTreeSet<String> {
    let en_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("locales")
        .join("en")
        .join("lptr.ftl");
    let content = std::fs::read_to_string(&en_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", en_path.display()));
    lptr::i18n::catalog_keys(&content)
}

/// Collect all message key string literals from the Rust source files
/// in the crates directory. A key literal is a double-quoted string
/// with one prefix of the catalog. The prefix list below holds every
/// one of them.
fn source_key_references() -> std::collections::HashSet<String> {
    use std::collections::HashSet;

    let crates_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("parent of lptr is crates/");
    let mut keys = HashSet::new();
    let prefixes = &[
        "error-",
        "msg-",
        "label-",
        "status-",
        "state-",
        "warn-",
        "header-",
        "bool-",
        "service-",
        "capabilities-",
        "emoji-",
        "residency-",
        "link-",
        "kind-",
        "usage-",
    ];

    fn walk_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk_rs_files(&path, out);
                } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    out.push(path);
                }
            }
        }
    }
    let mut rs_files = Vec::new();
    walk_rs_files(crates_dir, &mut rs_files);

    for path in &rs_files {
        // Skip the test file itself to avoid self-reference. The
        // library i18n.rs (src/i18n.rs) must be scanned because it
        // contains the Catalog helper methods that reference keys.
        if path.ends_with("tests/i18n.rs") {
            continue;
        }
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        // Find all double-quoted strings that look like Fluent keys.
        let mut start = 0;
        while let Some(q1) = content[start..].find('"') {
            let abs_q1 = start + q1 + 1;
            if abs_q1 >= content.len() {
                break;
            }
            if let Some(q2) = content[abs_q1..].find('"') {
                let candidate = &content[abs_q1..abs_q1 + q2];
                if prefixes.iter().any(|p| candidate.starts_with(p))
                    && candidate
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    keys.insert(candidate.to_string());
                }
                start = abs_q1 + q2 + 1;
            } else {
                break;
            }
        }
    }
    keys
}

/// Every message key referenced from Rust code must exist in the English
/// catalog. A missing key means the user sees "No localization for id".
///
/// Falsification: reference a bogus key `"error-bogus-test-key"` from
/// Rust source -> this test finds it missing -> RED.
#[test]
fn all_source_keys_exist_in_en_catalog() {
    let catalog = en_catalog_keys();
    let source = source_key_references();

    let mut missing: Vec<&str> = source
        .iter()
        .filter(|k| !catalog.contains(k.as_str()))
        .map(|s| s.as_str())
        .collect();
    missing.sort();

    assert!(
        missing.is_empty(),
        "message keys referenced from Rust code are missing from the English catalog:\n  {}",
        missing.join("\n  ")
    );
}

/// Every key in the English catalog must be referenced from at least
/// one Rust source file. Dead keys waste translator time and hide
/// stale code paths.
///
/// Keys built at runtime via `format!("emoji-{index:02}")` are
/// allow-listed because the scanner cannot see the constructed string.
/// Keys used only by Catalog helper methods or the service-run path
/// (pending full localization) are also allow-listed.
///
/// Falsification: add a dead key to en/lptr.ftl -> RED.
#[test]
fn no_dead_keys_in_en_catalog() {
    let catalog = en_catalog_keys();
    let source = source_key_references();

    // Allow-list: keys built at runtime. Each entry names the
    // construction site.
    let allowed: std::collections::HashSet<String> = (0..64)
        // emoji-00..emoji-63: format!("emoji-{index:02}") in
        // Catalog::emoji_name (i18n.rs:443).
        .map(|i| format!("emoji-{i:02}"))
        .collect();
    let mut dead: Vec<&str> = catalog
        .iter()
        .filter(|k| !source.contains(k.as_str()))
        .filter(|k| !allowed.contains(k.as_str()))
        .map(|s| s.as_str())
        .collect();
    dead.sort();

    assert!(
        dead.is_empty(),
        "keys in the English catalog are not referenced from any Rust source file:\n  {}",
        dead.join("\n  ")
    );
}

// ---------------------------------------------------------------------------
// Word check: the retired words leave the workspace
// ---------------------------------------------------------------------------

/// The locales whose catalog must hold the full English key set.
///
/// The library holds the same list. It names all sixteen launch
/// locales, because every catalog carries the full key set now.
const KEY_COMPLETE_LOCALES: &[&str] = lptr::i18n::TRANSLATED_LOCALES;

/// The stem of the retired relation word, built from two parts.
///
/// The scan below reads this file too, so a literal here would report
/// itself.
fn retired_stem() -> String {
    concat!("pa", "ir").to_string()
}

/// The three retired relation words, each built from two parts.
///
/// No source file of the workspace may hold one of these words. The scan
/// below reads this file too, so a literal here would report itself.
fn retired_words() -> [String; 3] {
    let stem = retired_stem();
    let past = format!("{stem}ed");
    let gerund = format!("{stem}ing");
    [stem, past, gerund]
}

/// Return true when `text` holds `word` as a whole word, in any case.
///
/// A whole word has no ASCII letter, digit, or underscore on either
/// side. `keypair` and `repair` therefore pass. A word that stands
/// alone does not.
fn holds_whole_word(text: &str, word: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(hit) = lower[from..].find(word) {
        let start = from + hit;
        let end = start + word.len();
        let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        let after_ok = end == bytes.len() || !is_word_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Return true when the byte belongs to a word.
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The file kinds that the word check reads.
const SCANNED_EXTENSIONS: &[&str] = &["rs", "ftl", "toml", "md", "go"];

/// The path prefixes that the word check leaves out.
///
/// `vendor/` holds the source of two other projects. LoopTier changes
/// no word of it. The Go package of the transport names the two file
/// descriptors of one connection with the POSIX socket term. That term
/// is not the relation word.
const EXEMPT_PREFIXES: &[&str] = &["vendor/", "crates/lptr-transport/go/"];

/// The catalog that translates the peer word with the retired stem.
///
/// The French word for a peer is the bare stem. That word is prose of
/// the translation, not the relation word. The scan of this file
/// therefore drops the bare stem and keeps the two other forms. The
/// command form check below still covers the command names.
const PROSE_STEM_CATALOG: &str = "crates/lptr/locales/fr/lptr.ftl";

/// The lowest number of files that the word check must read.
///
/// The floor guards the scan itself: a broken file list would leave the
/// test green with nothing to read.
const MIN_SCANNED_FILES: usize = 60;

/// The root of the `core` repository.
fn core_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the grandparent of the lptr crate is the repository root")
        .to_path_buf()
}

/// Collect every tracked file of the repository with a scanned kind.
///
/// The list comes from `git ls-files`, so no build output and no
/// untracked scratch file reaches the scan. The paths are relative to
/// the repository root.
fn tracked_scan_files() -> Vec<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(core_root())
        .args(["ls-files", "-z"])
        .output()
        .expect("run git ls-files in the repository");
    assert!(
        output.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .split('\0')
        .filter(|path| !path.is_empty())
        .filter(|path| {
            std::path::Path::new(path)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| SCANNED_EXTENSIONS.contains(&e))
        })
        .map(|path| path.to_string())
        .collect()
}

/// The path of the English catalog.
fn en_catalog_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("locales")
        .join("en")
        .join("lptr.ftl")
}

/// The result of one word scan.
struct ScanResult {
    /// One line for each finding. Each line starts with the path.
    hits: Vec<String>,
    /// The number of files that the scan read.
    files: usize,
}

/// Scan the given paths for the retired words.
///
/// `root` is the repository root, and every path is relative to it. The
/// scan checks the path itself, because the rule covers file names too.
/// It then reads the file and checks every line. A file that no read
/// can answer is a hit with its path. The scan passes over no file in
/// silence. A path with a prefix of [`EXEMPT_PREFIXES`] stays out.
fn scan_for_retired_words(root: &std::path::Path, paths: &[String]) -> ScanResult {
    let words = retired_words();
    let stem = retired_stem();
    let command_form = format!("lptr {stem}");
    let mut hits: Vec<String> = Vec::new();
    let mut files = 0usize;

    for relative in paths {
        if EXEMPT_PREFIXES
            .iter()
            .any(|prefix| relative.starts_with(prefix))
        {
            continue;
        }
        if words.iter().any(|word| holds_whole_word(relative, word)) {
            hits.push(format!("{relative}: the path holds a retired word"));
        }
        let content = match std::fs::read_to_string(root.join(relative)) {
            Ok(c) => c,
            Err(e) => {
                hits.push(format!("{relative}: the scan cannot read this file: {e}"));
                continue;
            }
        };
        files += 1;
        // The French catalog names a peer with the bare stem. That word
        // is prose of the translation. The scan of that file therefore
        // drops the stem and keeps the two other forms.
        let prose_stem = relative == PROSE_STEM_CATALOG;
        for (number, line) in content.lines().enumerate() {
            let mut found = false;
            for word in &words {
                if prose_stem && word == &stem {
                    continue;
                }
                found |= holds_whole_word(line, word);
            }
            found |= line.to_ascii_lowercase().contains(&command_form);
            if found {
                hits.push(format!("{relative}:{}: {}", number + 1, line.trim()));
            }
        }
    }
    hits.sort();
    ScanResult { hits, files }
}

/// No tracked text file of the repository holds a retired word.
///
/// The relation is the link. The scan reads every tracked file with a
/// kind of [`SCANNED_EXTENSIONS`]: Rust, the 16 catalogs, TOML,
/// Markdown, and Go. [`EXEMPT_PREFIXES`] names the two paths that stay
/// out. The match is case-insensitive and whole-word, so `keypair` and
/// `repair` pass. The scan also refuses the retired command form in
/// every file. That rule covers the catalog with the prose stem.
///
/// Falsification: write the retired past form in any source comment.
/// This test then finds it and goes RED.
#[test]
fn no_old_words_in_core() {
    let result = scan_for_retired_words(&core_root(), &tracked_scan_files());

    assert!(
        result.files >= MIN_SCANNED_FILES,
        "the scan read {} files, fewer than the floor {MIN_SCANNED_FILES}",
        result.files
    );
    assert!(
        result.hits.is_empty(),
        "the retired relation words are still in the workspace:\n  {}",
        result.hits.join("\n  ")
    );
}

/// A path whose file name holds a retired word is a hit.
///
/// The rule covers file names, not only the text inside a file.
///
/// Falsification: drop the path check of the scan. The scan then
/// reports nothing and this test goes RED.
#[test]
fn scan_catches_a_retired_file_name() {
    let tmp = TempDir::new().unwrap();
    let name = format!("{}-notes.md", retired_words()[2]);
    std::fs::write(tmp.path().join(&name), "this text holds no such word\n")
        .expect("write the fixture file");

    let result = scan_for_retired_words(tmp.path(), std::slice::from_ref(&name));
    assert_eq!(result.files, 1, "the scan reads the fixture file");
    assert!(
        result.hits.iter().any(|hit| hit.starts_with(&name)),
        "the scan must name the path: {:?}",
        result.hits
    );
}

/// A file that the scan cannot read is a hit with its path.
///
/// A silent skip would leave a file unchecked, and the check would stay
/// green with no coverage.
///
/// Falsification: skip a read error. The scan then reports nothing and
/// this test goes RED.
#[test]
fn scan_reports_a_read_error_with_the_path() {
    let tmp = TempDir::new().unwrap();
    let missing = "no-such-file.md".to_string();

    let result = scan_for_retired_words(tmp.path(), std::slice::from_ref(&missing));
    assert_eq!(result.files, 0, "the scan read no file");
    assert_eq!(
        result.hits.len(),
        1,
        "the read error is one hit: {:?}",
        result.hits
    );
    assert!(
        result.hits[0].starts_with(&missing),
        "the hit must name the path: {}",
        result.hits[0]
    );
}

/// The English catalog names no retired command group.
///
/// The two command groups are `control` and `grant`. The catalog must
/// not name the retired group as a command.
///
/// Falsification: add a catalog line that names the retired group ->
/// RED.
#[test]
fn no_old_command_word_in_en_catalog() {
    let retired = concat!("acc", "ess");
    let forms = [
        format!("lptr {retired}"),
        format!("`{retired}`"),
        format!("`{retired} "),
        format!("{retired} requests"),
        format!("{retired} allow"),
        format!("{retired} deny"),
    ];
    let content = std::fs::read_to_string(en_catalog_path()).expect("read the English catalog");
    let lower = content.to_ascii_lowercase();
    for form in &forms {
        assert!(
            !lower.contains(form.as_str()),
            "the English catalog names the retired command group: {form}"
        );
    }
}

/// No English key waits for its translation.
///
/// The two key-set checks let the translated locales miss a key of the
/// pending list. This strict check fails while the list holds a key.
/// The translation step empties the list.
///
/// Falsification: add one key to `PENDING_TRANSLATION_KEYS`. The
/// assertion then goes RED and names that key.
#[test]
fn pending_translation_list_is_empty() {
    assert!(
        lptr::i18n::PENDING_TRANSLATION_KEYS.is_empty(),
        "keys wait for their translation: {:?}",
        lptr::i18n::PENDING_TRANSLATION_KEYS
    );
}

/// Every key-complete locale holds the full English key set, and no
/// locale holds a key that English does not hold.
///
/// A locale outside [`KEY_COMPLETE_LOCALES`] may miss a key: the loader
/// falls back to English. A key that English does not hold is a stale
/// key of an earlier name.
///
/// Falsification: drop a key from the English catalog -> the stale key
/// of the other catalogs is reported -> RED.
#[test]
fn all_keys_in_sixteen_locales() {
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let en_keys = en_catalog_keys();

    let mut count = 0;
    for entry in std::fs::read_dir(&locales_dir).expect("read the locales directory") {
        let entry = entry.expect("read one locale entry");
        if !entry.path().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let content = std::fs::read_to_string(entry.path().join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {name}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        count += 1;

        let extra: Vec<_> = keys.difference(&en_keys).collect();
        assert!(extra.is_empty(), "{name}: keys outside English: {extra:?}");

        if KEY_COMPLETE_LOCALES.contains(&name.as_str()) {
            // A key that waits for its translation may be missing.
            let missing: Vec<_> = en_keys
                .difference(&keys)
                .filter(|key| !lptr::i18n::PENDING_TRANSLATION_KEYS.contains(&key.as_str()))
                .collect();
            assert!(missing.is_empty(), "{name}: missing keys: {missing:?}");
        }
    }
    assert!(count >= 16, "at least 16 locales must exist, found {count}");
}

/// The catalog keys of the clipboard commands.
const CLIPBOARD_KEYS: &[&str] = &[
    "error-clipboard-empty",
    "error-clipboard-image-only",
    "error-clipboard-not-text",
    "error-clipboard-not-png",
    "error-clipboard-hash-mismatch",
    "error-clipboard-no-display",
    "error-clipboard-no-data-control",
    "error-clipboard-pasteboard-denied",
    "error-clipboard-busy",
    "error-clipboard-empty-text",
    "error-clipboard-no-text",
    "error-clipboard-text-and-input",
];

/// Every clipboard key exists in English and in each other launch
/// locale, unless it waits for its translation. An unsupported locale
/// shows the English text, also in a `clipboard set` run.
///
/// The strict form of the first clause is
/// `pending_translation_list_is_empty`: it passes after the translation
/// step.
///
/// Falsification: remove `error-clipboard-empty-text` from the English
/// catalog. The English assertion goes RED. Drop a clipboard key from
/// the pending list. The locale loop goes RED until the translation.
#[test]
fn clipboard_keys_in_every_locale() {
    let en_keys = en_catalog_keys();
    for key in CLIPBOARD_KEYS {
        assert!(en_keys.contains(*key), "English misses {key}");
    }
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in CLIPBOARD_KEYS {
            assert!(
                keys.contains(*key) || lptr::i18n::PENDING_TRANSLATION_KEYS.contains(key),
                "{locale} misses {key}"
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");

    let en_content =
        std::fs::read_to_string(locales_dir.join("en").join("lptr.ftl")).expect("English");
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a valid language tag")]);
    let unsupported = lptr::i18n::Catalog::load(&[lptr::i18n::resolve_locale("fi_FI.UTF-8")]);
    for key in CLIPBOARD_KEYS {
        let en_value = catalog_value(&en_content, key).expect("the English value");
        let names = placeholders(&en_value);
        assert_eq!(
            render(&unsupported, key, &names),
            render(&english, key, &names),
            "fi_FI must give the English value of {key}"
        );
    }

    let tmp = TempDir::new().unwrap();
    let output = lptr_cmd(tmp.path())
        .env("LPTR_CONFIG_DIR", tmp.path().join("config"))
        .env_remove("LPTR_POINT")
        .env("LC_ALL", "xx_XX.UTF-8")
        .env("LANG", "xx_XX.UTF-8")
        .args(["clipboard", "set", "abcd", ""])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("clipboard set must run");
    assert_eq!(output.status.code(), Some(2), "empty text is a usage error");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&english.get("error-clipboard-empty-text")),
        "the unsupported locale shows English: {stderr}"
    );
}

/// The keys of the session holder commands, their result lines, their
/// refusal lines, and the install warnings.
const HOLDER_KEYS: &[&str] = &[
    "msg-holder-help",
    "msg-holder-restart-help",
    "msg-holder-restart-force-help",
    "msg-holder-restart-dry-run-help",
    "msg-holder-stop-help",
    "msg-holder-stop-force-help",
    "msg-holder-stop-dry-run-help",
    "msg-holder-restarted",
    "msg-holder-restart-forced",
    "msg-holder-none",
    "msg-holder-stopped",
    "msg-holder-stop-dry-run",
    "msg-holder-session",
    "msg-holder-session-terminal",
    "msg-holder-session-agent",
    "msg-holder-restart-dry-run",
    "msg-holder-restart-dry-run-failed",
    "msg-holder-old-runs",
    "warn-install-holder-socket-kept",
    "warn-install-holder-check",
    "error-restart-unsupported",
    "error-state-version",
    "error-restart-failed",
    "error-restart-running",
    "error-restart-input-stalled",
    "error-sessions-open",
    "error-service-holder-lock",
    "error-service-socket-path",
];

/// Every key of the session holder exists in English and in each other
/// launch locale. An unsupported locale shows the English text of each
/// key of one line.
///
/// The keys are the help of `holder restart` and `holder stop`, their
/// result lines, and their refusal lines. They are also the error lines
/// of the restart codes and the install warnings. No key waits for its
/// translation: the pending list holds none of them.
///
/// Falsification: remove `error-restart-unsupported` from one other
/// locale. The locale loop goes RED.
#[test]
fn holder_keys_in_every_locale() {
    let en_keys = en_catalog_keys();
    for key in HOLDER_KEYS {
        assert!(en_keys.contains(*key), "English misses {key}");
        assert!(
            !lptr::i18n::PENDING_TRANSLATION_KEYS.contains(key),
            "{key} waits for its translation"
        );
    }
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in HOLDER_KEYS {
            assert!(keys.contains(*key), "{locale} misses {key}");
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");

    let en_content =
        std::fs::read_to_string(locales_dir.join("en").join("lptr.ftl")).expect("English");
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a valid language tag")]);
    let unsupported = lptr::i18n::Catalog::load(&[lptr::i18n::resolve_locale("fi_FI.UTF-8")]);
    // A plural value spans lines, so the value reader takes the keys of
    // one line. The plural keys are in the locale loop above.
    let mut rendered = 0;
    for key in HOLDER_KEYS {
        let Some(en_value) = catalog_value(&en_content, key) else {
            continue;
        };
        let names = placeholders(&en_value);
        assert_eq!(
            render(&unsupported, key, &names),
            render(&english, key, &names),
            "fi_FI must give the English value of {key}"
        );
        rendered += 1;
    }
    assert!(rendered >= 20, "the one-line keys are checked: {rendered}");
}

/// The catalog keys of the default Point, of the network choice, and of
/// the active path column.
const DEFAULT_POINT_KEYS: &[&str] = &[
    "error-no-config-dir",
    "error-config-read",
    "error-config-syntax",
    "error-config-write",
    "error-no-default-point",
    "msg-point-from-config",
    "msg-point-from-env",
    "error-point-source-env",
    "error-point-source-config",
    "msg-default-point-set",
    "msg-default-point-show",
    "msg-default-point-show-env",
    "msg-default-point-none",
    "msg-default-point-cleared",
    "msg-default-point-none-set",
    "msg-default-point-removed",
    "error-point-unknown",
    "error-point-ambiguous",
    "error-no-path-on-network",
    "error-session-on-other-network",
    "header-active",
];

/// The keys of the default Point exist in the catalogs, and an unknown
/// locale shows English.
///
/// English and each other launch locale hold each key.
///
/// `point use` under an unsupported locale prints the English line.
///
/// Falsification: remove `msg-default-point-none` from the English
/// catalog. The first assertion goes RED. Remove `header-active` from
/// one other locale. The locale loop goes RED.
#[test]
fn default_point_keys_in_every_locale() {
    let en_keys = en_catalog_keys();
    for key in DEFAULT_POINT_KEYS {
        assert!(en_keys.contains(*key), "English misses {key}");
    }
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in DEFAULT_POINT_KEYS {
            assert!(keys.contains(*key), "{locale} misses {key}");
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");

    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config");
    let output = lptr_cmd(tmp.path())
        .env("LPTR_CONFIG_DIR", &config)
        .env_remove("LPTR_POINT")
        .env("LC_ALL", "xx_XX.UTF-8")
        .env("LANG", "xx_XX.UTF-8")
        .args(["point", "use"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("point use must run");
    assert_eq!(output.status.code(), Some(0), "point use exits 0");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        "no default Point is set",
        "the unsupported locale shows English"
    );
}

/// The catalog keys of the network management commands.
const NETWORK_MANAGEMENT_KEYS: &[&str] = &[
    "usage-network-duplicate-peer",
    "msg-network-state",
    "msg-network-restarted",
    "msg-network-sessions-closed",
    "error-network-stopped",
    "msg-network-up-help",
    "msg-network-down-help",
    "msg-network-reconnect-help",
    "msg-network-add-peer-help",
    "msg-network-set-help",
    "msg-network-set-name-help",
    "msg-network-set-secret-help",
    "msg-network-set-peer-help",
    "msg-network-set-address-help",
    "msg-network-remove-help",
    "usage-network-set-no-field",
    "msg-network-changed",
    "msg-network-peer-url",
    "msg-network-peer-status",
    "msg-network-peer-cause",
    "label-enabled",
    "header-path",
];

/// Every network management key exists in English and in each other
/// launch locale, unless it waits for its translation. An unsupported
/// locale shows the English refusal line of `network reconnect`.
///
/// The strict form of the first clause is
/// `pending_translation_list_is_empty`: it passes after the translation
/// step.
///
/// Falsification: remove `error-network-stopped` from the English
/// catalog. The English assertion goes RED.
#[test]
fn network_management_keys_in_every_locale() {
    let en_keys = en_catalog_keys();
    for key in NETWORK_MANAGEMENT_KEYS {
        assert!(en_keys.contains(*key), "English misses {key}");
    }
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in NETWORK_MANAGEMENT_KEYS {
            if lptr::i18n::PENDING_TRANSLATION_KEYS.contains(key) {
                continue;
            }
            assert!(keys.contains(*key), "{locale} misses {key}");
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");

    // A stopped profile without a stack: the file holds the flag off.
    let tmp = TempDir::new().unwrap();
    let file = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "easytier-0123456789abcdef",
            "type": "easytier",
            "display_name": "n",
            "origin": "configured",
            "enabled": false,
            "params": { "network_id": "x", "peers": [], "address": "auto" },
            "added_utc": 0
        }]
    });
    std::fs::write(tmp.path().join("networks.json"), file.to_string()).unwrap();
    let _svc = common::ServiceProcess::start(tmp.path());
    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "xx_XX.UTF-8")
        .env("LANG", "xx_XX.UTF-8")
        .args(["network", "reconnect", "n"])
        .timeout(std::time::Duration::from_secs(20))
        .output()
        .expect("network reconnect must run");
    assert_eq!(output.status.code(), Some(1), "the refusal exits 1");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("the network \"n\" is stopped. Run `lptr network up n` to start it."),
        "the unsupported locale shows the English refusal: {stderr}"
    );
}

/// The catalog keys of the Tailcat network type. They hold the help of
/// the type and of the relay option, and the notice of the public relay
/// servers. They also hold the warning of a relay change, the labels of
/// `network show`, and the error lines.
const TAILCAT_KEYS: &[&str] = &[
    "error-network-type-exists",
    "error-network-type-unsupported",
    "usage-network-relay",
    "msg-network-add-tailcat-help",
    "msg-network-add-relay-help",
    "msg-network-tailcat-notice",
    "label-cause",
    "label-tunnel-address",
    "label-relay",
    "label-relay-region",
    "msg-network-set-relay-help",
    "msg-network-relay-changed",
    "error-join-failed-relay-saved",
];

/// Return the whole value of one key in the text of a catalog.
///
/// A value can go on over the indented lines below its key. The result
/// joins those lines with a line break.
fn catalog_entry(content: &str, key: &str) -> Option<String> {
    let mut lines = content.lines();
    let first = lines.find_map(|line| line.strip_prefix(key)?.strip_prefix(" ="))?;
    let mut value = first.trim().to_string();
    for line in lines.take_while(|line| line.starts_with(' ')) {
        value.push('\n');
        value.push_str(line.trim());
    }
    Some(value)
}

/// Each key of the Tailcat texts is in each of the 16 catalogs. Its
/// value is not empty, and it has the placeholders of the English value.
///
/// Falsification: drop the placeholder `{ $detail }` from the German
/// value of `error-join-failed-relay-saved`. The placeholder assertion
/// goes RED.
#[test]
fn every_key_of_the_tailcat_texts_is_in_each_locale() {
    use std::collections::BTreeSet;
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let read = |locale: &str| {
        std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"))
    };
    let english = read("en");
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        let content = read(locale);
        for key in TAILCAT_KEYS {
            let english_value =
                catalog_entry(&english, key).unwrap_or_else(|| panic!("English misses {key}"));
            let value =
                catalog_entry(&content, key).unwrap_or_else(|| panic!("{locale} misses {key}"));
            assert!(!value.trim().is_empty(), "{locale}: {key} is empty");
            let expected: BTreeSet<String> = placeholders(&english_value).into_iter().collect();
            let found: BTreeSet<String> = placeholders(&value).into_iter().collect();
            assert_eq!(found, expected, "{locale}: the placeholders of {key}");
        }
        checked += 1;
    }
    assert_eq!(checked, 16, "the 16 launch locales must be checked");
}

/// The help output names the link commands and no retired command.
///
/// The top-level help names `control` and `grant`. No help line of the
/// three command groups holds a retired word.
///
/// Falsification: name a subcommand with the retired word -> RED.
#[test]
fn help_says_link_not_pair() {
    let tmp = TempDir::new().unwrap();
    let words = retired_words();
    let retired_group = concat!("acc", "ess");

    let top = help_text(tmp.path(), &[]);
    assert!(top.contains("control"), "the help must name control: {top}");
    assert!(top.contains("grant"), "the help must name grant: {top}");

    for args in [&[][..], &["control"][..], &["grant"][..], &["point"][..]] {
        let text = help_text(tmp.path(), args);
        for word in &words {
            assert!(
                !holds_whole_word(&text, word),
                "the help of {args:?} holds {word}: {text}"
            );
        }
        assert!(
            !holds_whole_word(&text, retired_group),
            "the help of {args:?} names the retired command group: {text}"
        );
    }
}

/// Run `lptr [args] --help` and return the standard output.
fn help_text(data_dir: &std::path::Path, args: &[&str]) -> String {
    let mut cmd = lptr_cmd(data_dir);
    cmd.args(args).arg("--help");
    let output = cmd
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .success();
    String::from_utf8_lossy(&output.get_output().stdout).to_string()
}

// ---------------------------------------------------------------------------
// Terminal session lines: the catalog in every locale, and remote text
// ---------------------------------------------------------------------------

/// The catalog keys of the terminal session lines.
///
/// The terminal commands, the attach client, and the process commands of
/// a terminal session print these keys.
const TERMINAL_KEYS: &[&str] = &[
    "header-shell",
    "header-directory",
    "header-created",
    "header-attached",
    "msg-terminal-list-empty",
    "msg-terminal-holder-needs-restart",
    "error-session-not-found",
    "error-result-not-found",
    "error-name-in-use",
    "error-shell-invalid",
    "error-pty-unavailable",
    "error-resource-exhausted",
    "error-size-too-large",
    "error-holder-version",
    "error-holder-lost",
    "error-holder-unavailable",
    "error-control-client",
    "error-not-a-terminal",
    "error-detach-keys-invalid",
    "error-config-invalid",
    "msg-attach-hint",
    "msg-attach-hint-off",
    "msg-detach-pending",
    "msg-detached",
    "msg-session-ended-code",
    "msg-session-ended-signal",
    "msg-session-stopped",
    "msg-session-ended-still-running",
    "label-session-id",
    "label-shell",
    "label-created",
    "label-attached",
    "label-client",
    "label-creator",
    "kind-interactive",
    "msg-process-exited",
    "msg-process-still-running",
    "label-session",
];

/// The values that keep the English word, as `(locale, key)`.
///
/// Each of these words is also the correct word in that language.
const SAME_WORD_VALUES: &[(&str, &str)] = &[
    ("de", "header-shell"),
    ("de", "label-shell"),
    ("de", "label-client"),
    ("fr", "label-client"),
    ("fr", "label-session"),
    ("id", "header-shell"),
    ("id", "label-shell"),
    ("it", "header-directory"),
    ("it", "label-client"),
];

/// The bound of one attach to the fake Target.
const LINE_BOUND: std::time::Duration = std::time::Duration::from_secs(20);

/// A session name of a hostile Target.
///
/// The protocol takes it: it holds no character of the control category.
/// It holds two bidirectional controls, a zero-width space, and a line
/// separator. No terminal must receive one of them.
const HIDDEN_NAME: &str = "evil\u{202e}txt\u{2066}\u{200b}name\u{2028}end";

/// The visible form of [`HIDDEN_NAME`]: each hidden character is its escape.
const SHOWN_NAME: &str = r"evil\u{202e}txt\u{2066}\u{200b}name\u{2028}end";

/// A session name with terminal control characters: a title sequence and
/// a bell.
///
/// The protocol refuses this name, so no terminal line may show it.
const CONTROL_NAME: &str = "evil\u{1b}]0;owned\u{7}";

/// The default detach key sequence, as the attach hint names it.
const DEFAULT_KEYS: &str = "ctrl-\\,d";

/// Return the value of one key in the text of a catalog.
fn catalog_value(content: &str, key: &str) -> Option<String> {
    content.lines().find_map(|line| {
        line.strip_prefix(key)?
            .strip_prefix(" = ")
            .map(str::to_string)
    })
}

/// Return the placeholder names of one catalog value, in their order.
///
/// A placeholder reads `{ $name }`. The spaces in the braces are optional.
fn placeholders(value: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = value;
    while let Some(open) = rest.find('{') {
        rest = &rest[open + 1..];
        if let Some(name) = rest.trim_start().strip_prefix('$') {
            let end = name
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(name.len());
            names.push(name[..end].to_string());
        }
    }
    names
}

/// The marker value of one placeholder.
///
/// A line that shows the marker shows the placeholder.
fn marker(name: &str) -> String {
    format!("<value-of-{name}>")
}

/// Return a catalog value with the marker in place of each placeholder.
///
/// The result is the line that the catalog must give for that value. A
/// brace that opens no placeholder stays as it is.
fn fill(value: &str) -> String {
    let mut line = String::new();
    let mut rest = value;
    while let Some(open) = rest.find('{') {
        line.push_str(&rest[..open]);
        let inner = &rest[open + 1..];
        let placeholder = inner.find('}').and_then(|close| {
            let name = inner[..close].trim().strip_prefix('$')?;
            Some((name, close))
        });
        match placeholder {
            Some((name, close)) => {
                line.push_str(&marker(name));
                rest = &inner[close + 1..];
            }
            None => {
                line.push('{');
                rest = inner;
            }
        }
    }
    line.push_str(rest);
    line.trim_end().to_string()
}

/// Render one key through the catalog, with a marker for each placeholder.
fn render(cat: &lptr::i18n::Catalog, key: &str, names: &[String]) -> String {
    match names {
        [] => cat.get(key),
        [one] => cat.get1(key, one, &marker(one)),
        [one, two] => cat.get2(key, one, &marker(one), two, &marker(two)),
        [one, two, three] => cat.get3(
            key,
            one,
            &marker(one),
            two,
            &marker(two),
            three,
            &marker(three),
        ),
        more => panic!("{key}: {} placeholders; extend the render", more.len()),
    }
}

/// The result of one attach to a fake Target.
struct AttachRun {
    /// The exit code of the client, or `None` when no end came.
    code: Option<i32>,
    /// Every byte that the client wrote to its terminal.
    raw: String,
    /// The screen of the terminal after the end of the client.
    screen: String,
    /// Whether the fake Target took the request and wrote its messages.
    served: bool,
}

/// Serve one fake Target on the IPC socket of a data directory.
///
/// The fake Service takes one request. It writes each body as one update.
/// It then reads until the client closes the connection. The accept waits
/// at most [`LINE_BOUND`]. The answer tells whether it wrote every body.
fn fake_target(data_dir: &std::path::Path, bodies: Vec<Vec<u8>>) -> std::thread::JoinHandle<bool> {
    use std::io::{Read, Write};
    let listener = std::os::unix::net::UnixListener::bind(data_dir.join("lptr.sock"))
        .expect("the fake Service must bind");
    listener
        .set_nonblocking(true)
        .expect("the listener must not block");
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + LINE_BOUND;
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => return false,
            }
        };
        if stream.set_nonblocking(false).is_err()
            || stream.set_read_timeout(Some(LINE_BOUND)).is_err()
        {
            return false;
        }
        let mut length = [0u8; 4];
        if stream.read_exact(&mut length).is_err() {
            return false;
        }
        let mut request = vec![0u8; u32::from_be_bytes(length) as usize];
        if stream.read_exact(&mut request).is_err() {
            return false;
        }
        for body in bodies {
            let frame = lptr_ipc::encode_frame(&lptr_ipc::ServerMsg::Update { body })
                .expect("the frame must encode");
            if stream.write_all(&frame).is_err() {
                return false;
            }
        }
        // The client ends the attach; the read then meets the end.
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        true
    })
}

/// Attach on a pty to a fake Target that sends the given bodies.
///
/// The client runs with `LC_ALL` set to `locale` on a terminal of 200 by
/// 24. A client that does not end within [`LINE_BOUND`] is killed.
fn attach_run(locale: &str, bodies: Vec<Vec<u8>>) -> AttachRun {
    let tmp = TempDir::new().expect("the data directory must exist");
    let service = fake_target(tmp.path(), bodies);
    let mut client = common::pty::PtyClient::spawn(
        tmp.path(),
        &["terminal", "attach", "p0000000000", "s"],
        &[("LC_ALL", locale)],
        200,
        24,
    );
    let status = client.wait_exit(LINE_BOUND);
    let raw = client.raw_text();
    let screen = client.screen_text();
    drop(client);
    let served = service.join().unwrap_or(false);
    AttachRun {
        code: status.and_then(|status| status.code()),
        raw,
        screen,
        served,
    }
}

/// The encoded `attached` answer of pane 3 for a session name.
///
/// The body skips the check of the protocol, so a test can send a name
/// that the check refuses.
fn attached_body(name: &str) -> Vec<u8> {
    lptr_ipc::encode_body(&lptr_cap_terminal::session_msg::SessionMsg::Attached {
        session: "0a1b2c3d".to_string(),
        name: name.to_string(),
        pane: 3,
        client: 1,
    })
    .expect("the attached message must encode")
}

/// The encoded `detached` message of the Target.
fn detached_body() -> Vec<u8> {
    lptr_cap_terminal::session_msg::encode(&lptr_cap_terminal::session_msg::SessionMsg::Detached {
        reason: "detach".to_string(),
    })
    .expect("the detached message must encode")
}

/// Every terminal session line comes from the catalog in the 16 launch
/// locales. A remote session name is shown escaped.
///
/// First, each key of [`TERMINAL_KEYS`] is in the catalog file of each
/// locale. The loader of the product gives the value of that file. A
/// locale other than English gives a value that differs from English.
/// [`SAME_WORD_VALUES`] names the only exceptions. Each placeholder of the
/// English value appears in the value of every locale.
///
/// Second, an unsupported locale gives the English value of every key.
///
/// Third, a fake Target sends a session name with hidden characters. The
/// attach hint and the detach line show the name escaped, in German. The
/// unsupported locale gives the same two lines in English. A name with
/// terminal control characters fails the protocol check. The client then
/// ends with the code 1 and shows no part of the name.
///
/// Falsification: drop the locale selection of `Catalog::load`. The
/// locales then give the text of one other catalog, and the first part
/// goes RED. Let `resolve_locale` give German for an unknown locale. The
/// second part goes RED. Print the name of the attach without its escape.
/// The third part goes RED.
#[test]
fn terminal_lines_in_every_locale() {
    use lptr::i18n::{Catalog, EXPECTED_LANGUAGE_COUNT, TRANSLATED_LOCALES, catalog_keys};

    let english = Catalog::english();
    let en_content = std::fs::read_to_string(en_catalog_path()).expect("read the English catalog");
    let locales_dir = en_catalog_path()
        .parent()
        .and_then(std::path::Path::parent)
        .expect("the locales directory holds the English catalog")
        .to_path_buf();

    // The scan of placeholders reads the braces of a value.
    let hint_value = catalog_value(&en_content, "msg-attach-hint").expect("the hint key");
    assert_eq!(placeholders(&hint_value), ["name", "keys"]);

    let mut launch = TRANSLATED_LOCALES.to_vec();
    launch.sort_unstable();
    assert_eq!(launch.len(), EXPECTED_LANGUAGE_COUNT, "the launch locales");
    assert_eq!(
        launch,
        lptr::i18n::discover_languages(),
        "the launch locales are the catalog folders"
    );

    // Part one: each key in each locale, translated, with its placeholders.
    // The loader must give the value of the catalog file of that locale.
    let mut faults: Vec<String> = Vec::new();
    for locale in TRANSLATED_LOCALES {
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = catalog_keys(&content);
        let cat = Catalog::load(&[locale.parse().expect("a valid language tag")]);
        for key in TERMINAL_KEYS {
            let own = catalog_value(&content, key).filter(|_| keys.contains(*key));
            let Some(own) = own else {
                faults.push(format!("{locale}: the key {key} is missing"));
                continue;
            };
            let en_value = catalog_value(&en_content, key)
                .unwrap_or_else(|| panic!("the English catalog holds {key}"));
            let names = placeholders(&en_value);
            let own_names = placeholders(&own);
            for name in &names {
                if !own_names.contains(name) {
                    faults.push(format!("{locale}: {key} drops ${name}: {own}"));
                }
            }
            let line = render(&cat, key, &names);
            if line != fill(&own) {
                faults.push(format!(
                    "{locale}: {key} gives {line:?}, the catalog holds {own:?}"
                ));
            }
            let en_line = render(&english, key, &names);
            assert_ne!(en_line, *key, "English renders {key}");
            let same_word = SAME_WORD_VALUES.contains(&(*locale, *key));
            if *locale != "en" && !same_word && line == en_line {
                faults.push(format!("{locale}: {key} gives the English text: {line}"));
            }
        }
    }
    assert!(
        faults.is_empty(),
        "the terminal lines of the catalog:\n  {}",
        faults.join("\n  ")
    );

    // Part two: an unsupported locale gives English.
    let unsupported = Catalog::load(&[lptr::i18n::resolve_locale("fi_FI.UTF-8")]);
    for key in TERMINAL_KEYS {
        let en_value = catalog_value(&en_content, key).expect("the English value");
        let names = placeholders(&en_value);
        assert_eq!(
            render(&unsupported, key, &names),
            render(&english, key, &names),
            "fi_FI must give the English value of {key}"
        );
    }

    // Part three: the name of a remote session, shown escaped.
    let german = Catalog::load(&["de".parse().expect("a valid language tag")]);
    for (locale, cat) in [("de_DE.UTF-8", &german), ("fi_FI.UTF-8", &english)] {
        let run = attach_run(locale, vec![attached_body(HIDDEN_NAME), detached_body()]);
        assert!(run.served, "{locale}: the fake Target served the attach");
        assert_eq!(run.code, Some(0), "{locale}: the exit code: {}", run.raw);
        let hint = cat.get2("msg-attach-hint", "name", SHOWN_NAME, "keys", DEFAULT_KEYS);
        assert!(
            run.raw.contains(&hint),
            "{locale}: the hint {hint:?} with the escaped name: {:?}",
            run.raw
        );
        let detached = cat.get1("msg-detached", "name", SHOWN_NAME);
        assert!(
            run.screen.contains(&detached),
            "{locale}: the line {detached:?} on the screen: {}",
            run.screen
        );
        for hidden in ['\u{202e}', '\u{2066}', '\u{200b}', '\u{2028}'] {
            assert!(
                !run.raw.contains(hidden),
                "{locale}: the terminal received {hidden:?}: {:?}",
                run.raw
            );
        }
    }
    let en_hint = english.get2("msg-attach-hint", "name", SHOWN_NAME, "keys", DEFAULT_KEYS);
    let de_hint = german.get2("msg-attach-hint", "name", SHOWN_NAME, "keys", DEFAULT_KEYS);
    assert_ne!(de_hint, en_hint, "the German hint is a translation");

    let run = attach_run("de_DE.UTF-8", vec![attached_body(CONTROL_NAME)]);
    assert!(run.served, "the fake Target sent the control name");
    assert_eq!(run.code, Some(1), "the control name: {:?}", run.raw);
    assert!(
        !run.raw.contains("owned"),
        "no part of the control name reaches the terminal: {:?}",
        run.raw
    );
}

/// The header of the block of the file commands in the English catalog.
const FILE_KEYS_HEADER: &str = "# -- The file commands --";

/// The catalog keys of the file commands, in the order of the English
/// block.
const FILE_KEYS: &[&str] = &[
    "header-size",
    "header-modified",
    "kind-folder",
    "kind-file",
    "kind-link",
    "kind-other",
    "label-path",
    "label-kind",
    "label-size",
    "label-mode",
    "label-modified",
    "label-target",
    "label-children",
    "error-file-not-found",
    "error-file-exists",
    "error-file-not-a-file",
    "error-file-not-a-folder",
    "error-file-not-empty",
    "error-file-special",
    "error-file-permission-denied",
    "error-file-protected-folder",
    "error-file-no-space",
    "error-file-name-invalid",
    "error-file-hash-mismatch",
    "error-file-io",
    "error-file-target-silent",
    "msg-file-progress",
    "usage-file-recursive-stdin",
    "usage-file-recursive-stdout",
    "msg-file-tree-skipped",
    "usage-file-json-stdout",
    "msg-file-moved",
    "msg-file-removed",
    "msg-file-plan-move",
    "msg-file-plan-remove",
    "msg-file-plan-more",
    "usage-file-rm-empty-path",
    "usage-file-mv-cross-point",
    "usage-file-mv-empty-path",
    "msg-file-rm-stopped",
    "msg-file-rm-stopped-no-count",
];

/// The keys of one block of a catalog.
///
/// The block starts after its header line. It ends at the next header
/// line or at the end of the catalog.
fn block_keys(content: &str, header: &str) -> std::collections::BTreeSet<String> {
    let (_, block) = content
        .split_once(&format!("{header}\n"))
        .unwrap_or_else(|| panic!("the catalog must hold the header {header}"));
    let block: String = block
        .lines()
        .take_while(|line| !line.starts_with("# --"))
        .map(|line| format!("{line}\n"))
        .collect();
    lptr::i18n::catalog_keys(&block)
}

/// The keys of the file commands exist in the 16 locales, and `file ls`
/// under an unsupported locale shows English.
///
/// The English block of the file commands holds the listed keys and no
/// other key. Each of the 15 other launch locales holds each of them.
/// `file ls` of a fixture home under `fi_FI.UTF-8` prints the English
/// header and kind words. Under `de_DE.UTF-8` the same listing prints
/// the German header. The English text is thus the fallback, not a
/// fixed text.
///
/// Falsification: remove `msg-file-progress` from the German catalog.
/// The locale loop goes RED. Let `resolve_locale` give German for a
/// language without a catalog. The `fi_FI` listing then prints German,
/// and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_keys_in_every_locale() {
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let english = std::fs::read_to_string(locales_dir.join("en").join("lptr.ftl"))
        .expect("read the English catalog");
    let listed: std::collections::BTreeSet<String> =
        FILE_KEYS.iter().map(|key| key.to_string()).collect();
    assert_eq!(
        block_keys(&english, FILE_KEYS_HEADER),
        listed,
        "the English block of the file commands holds the listed keys"
    );
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in FILE_KEYS {
            assert!(keys.contains(*key), "{locale} misses {key}");
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");

    let fixture = common::services::Fixture::start(1).await;
    let home = tempfile::TempDir::new().expect("the home must exist");
    std::fs::create_dir(home.path().join("docs")).expect("mkdir");
    std::fs::write(home.path().join("a.txt"), b"a").expect("write");
    fixture
        .target
        .daemon()
        .files()
        .set_home(home.path().to_path_buf());
    let remote = format!("{}:", fixture.target_prefix());
    let list = |locale: &'static str| {
        let mut command = common::services::Fixture::command(fixture.controllers[0].dir(), locale);
        command.env("TZ", "UTC").args(["file", "ls", &remote]);
        common::services::wait_for_output(common::services::Guard::new(
            command.spawn().expect("the lptr binary must start"),
        ))
    };
    let english = list("fi_FI.UTF-8").await;
    assert_eq!(english.code, 0, "{}", english.stderr);
    let lines = english.lines();
    assert!(
        lines[0].contains("SIZE") && lines[0].contains("MODIFIED"),
        "the unsupported locale shows the English header: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("docs") && line.contains(" folder "))
            && lines
                .iter()
                .any(|line| line.starts_with("a.txt") && line.contains(" file ")),
        "the unsupported locale shows the English kind words: {lines:?}"
    );
    let german = list("de_DE.UTF-8").await;
    assert_eq!(german.code, 0, "{}", german.stderr);
    assert!(
        german.lines()[0].contains("GRÖSSE"),
        "a launch locale shows its own header: {:?}",
        german.lines()
    );
}

/// Every catalog file ends with a newline. A key that a later change
/// appends then starts on a line of its own.
///
/// Falsification: drop the last newline of the English catalog. The
/// assertion goes RED and names the file.
#[test]
fn every_catalog_ends_with_a_newline() {
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        let path = locales_dir.join(locale).join("lptr.ftl");
        let content = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
        assert_eq!(content.last(), Some(&b'\n'), "{path:?} ends with a newline");
    }
}

/// The catalog keys of the service manager commands.
const SERVICE_KEYS: &[&str] = &[
    "service-unit-written",
    "service-unit-rewritten",
    "service-plist-rewritten",
    "service-linger-refused",
    "service-uninstalled",
    "service-manager-started",
    "service-manager-stopped",
    "service-manager-restarted",
    "service-manager-line",
    "service-manager-unknown",
    "service-manager-not-installed",
    "service-manager-installed",
    "service-manager-enabled",
    "service-manager-disabled",
    "service-manager-pid",
    "service-manager-restarts",
    "service-manager-last-exit",
    "service-manager-last-signal",
    "service-binary-line",
    "service-value-unknown",
    "service-manual-setup",
    "error-service-no-runtime-dir",
    "error-service-no-user-manager",
    "service-condition-no-systemctl",
    "service-condition-manager-state",
    "error-service-foreground",
    "error-service-not-installed",
    "error-service-manager-failed",
    "error-service-manager-failed-detail",
    "error-service-manager-unsupported",
    "error-service-start-silent",
    "error-service-bootout-past-bound",
    "error-service-sessions-open",
    "error-service-sessions-unknown",
    "service-force-help",
    "service-force-help-reinstall",
    "error-service-no-home",
    "error-service-io-run-tool",
    "error-service-io-binary-path",
    "error-service-io-create-folder",
    "error-service-io-write-file",
    "error-service-io-remove-file",
    "error-service-tool-missing",
    "service-help-example",
    "service-run-about",
    "service-run-log-level-help",
    "service-run-log-level-unknown",
    "service-logs-about",
    "service-logs-lines-help",
    "service-logs-follow-help",
    "service-logs-since-help",
    "service-logs-since-invalid",
    "service-logs-json-help",
    "error-service-busy",
];

/// Every service manager key exists in English and in each other
/// launch locale, unless it waits for its translation. An unsupported
/// locale shows the English text of `service status`.
///
/// The strict form of the first clause is
/// `pending_translation_list_is_empty`: it passes after the translation
/// step.
///
/// Falsification: remove `error-service-not-installed` from the English
/// catalog. The English assertion goes RED.
#[test]
fn service_keys_in_every_locale() {
    let en_keys = en_catalog_keys();
    for key in SERVICE_KEYS {
        assert!(en_keys.contains(*key), "English misses {key}");
    }
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in SERVICE_KEYS {
            assert!(
                keys.contains(*key) || lptr::i18n::PENDING_TRANSLATION_KEYS.contains(key),
                "{locale} misses {key}"
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");

    let tmp = tempfile::TempDir::new().unwrap();
    let mut command = common::lptr_cmd(tmp.path());
    command
        .env("LANG", "xx_XX.UTF-8")
        .env("LC_ALL", "xx_XX.UTF-8")
        .env_remove("XDG_RUNTIME_DIR");
    // On macOS the manager is launchd. A HOME without the plist gives the
    // launchd line with no tool call.
    #[cfg(target_os = "macos")]
    command.env("HOME", tmp.path());
    #[cfg(target_os = "macos")]
    let english = "manager: launchd, not installed";
    #[cfg(not(target_os = "macos"))]
    let english = "manager: unknown (XDG_RUNTIME_DIR is not set";
    let output = command.args(["service", "status"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(english),
        "an unsupported locale shows English: {stdout}"
    );
}

/// The catalog keys of the watch form. They are the kind words, the
/// CHANGE header, and the texts of the two `lost` ends. The `terminal
/// list --watch` texts follow.
const WATCH_KEYS: &[&str] = &[
    "header-change",
    "kind-change-added",
    "kind-change-updated",
    "kind-change-removed",
    lptr_ipc::KEY_WATCH_LAGGED,
    "error-service-stopped-mid-stream",
    "error-terminal-list-watch-point",
    "msg-terminal-holder-running",
    "msg-terminal-holder-absent",
    "msg-terminal-list-empty-here",
    "msg-terminal-holder-needs-restart-here",
    "msg-terminal-list-watch-help",
];

/// Assert that every key and every string value of one JSON value is
/// ASCII text. A value of a catalog other than English fails.
fn assert_ascii_json(value: &serde_json::Value, line: &str) {
    match value {
        serde_json::Value::String(text) => {
            assert!(text.is_ascii(), "an English value: {text:?} in {line}");
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_ascii_json(item, line);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                assert!(key.is_ascii(), "an English key: {key:?} in {line}");
                assert_ascii_json(item, line);
            }
        }
        _ => {}
    }
}

/// One mirror entry of a terminal session, with ASCII values.
fn watch_mirror_entry(id: &str) -> lptr_daemon::process::registry::HolderEntry {
    lptr_daemon::process::registry::HolderEntry {
        id: id.to_string(),
        controller_id: "a".repeat(52),
        controller_short_id: "a".repeat(12),
        controller_name: "desk".to_string(),
        started_at: 1_700_000_000,
        cwd: "/tmp".to_string(),
        command: "/bin/sh".to_string(),
        pid: 4242,
        session: None,
        child: false,
        handle: None,
        summary: None,
        kind: lptr_daemon::process::registry::ProcessKind::Terminal,
        agent: None,
    }
}

/// Every watch key exists in English and in each of the 15 other launch
/// locales. The pending list gives no exception here: the translation
/// step is done.
///
/// A JSON watch under `LANG=ja_JP.UTF-8` holds English keys and values
/// only. The `process list` watch prints the same bytes as the same
/// watch under the C locale. The lines are the snapshot, an `added`
/// row, and a `removed` row. Every line holds ASCII text only and no Japanese kind
/// word. The `point paths` watch ends with the English `lost` line when
/// a second CLI removes its Point.
///
/// Falsification: drop `kind-change-updated` from the Japanese catalog.
/// The locale loop goes RED. Let the JSON branch of `Feed::take`
/// (`crates/lptr/src/watch.rs`) write the kind word of the catalog. The
/// byte comparison goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watch_keys_in_every_locale() {
    let en_keys = en_catalog_keys();
    for key in WATCH_KEYS {
        assert!(en_keys.contains(*key), "English misses {key}");
    }
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in WATCH_KEYS {
            assert!(keys.contains(*key), "{locale} misses {key}");
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");

    const JAPANESE: &str = "ja_JP.UTF-8";
    const BOUND: std::time::Duration = std::time::Duration::from_secs(30);
    let ja = lptr::i18n::Catalog::load(&[lptr::i18n::resolve_locale(JAPANESE)]);
    // The first four watch keys are the CHANGE header and the kind words.
    let mut ja_words = Vec::new();
    for key in &WATCH_KEYS[..4] {
        let word = ja.get(key);
        assert!(!word.is_ascii(), "{key} has a Japanese word: {word}");
        ja_words.push(word);
    }

    let fixture = common::services::Fixture::start(1).await;
    let controller = &fixture.controllers[0];
    let dir = controller.dir();
    let mut english =
        common::watch::WatchChild::spawn(dir, &["process", "list", "--watch", "--json"], "C");
    let mut japanese =
        common::watch::WatchChild::spawn(dir, &["process", "list", "--watch", "--json"], JAPANESE);
    english.next(BOUND);
    japanese.next(BOUND);
    controller
        .daemon()
        .processes()
        .mirror_add(watch_mirror_entry("5e550001"));
    english.next(BOUND);
    japanese.next(BOUND);
    controller.daemon().processes().mirror_remove("5e550001");
    english.next(BOUND);
    japanese.next(BOUND);
    assert_eq!(
        japanese.seen, english.seen,
        "the Japanese watch prints the bytes of the C watch"
    );
    let events: Vec<String> = japanese
        .seen
        .iter()
        .map(|line| {
            let object: serde_json::Value =
                serde_json::from_str(line.trim_end()).expect("one JSON object per line");
            format!(
                "{}/{}",
                object["event"].as_str().unwrap_or_default(),
                object["kind"].as_str().unwrap_or_default()
            )
        })
        .collect();
    assert_eq!(
        events,
        ["snapshot/", "change/added", "change/removed"],
        "the event values and the kind words are English"
    );

    let prefix = fixture.target_prefix();
    let mut paths = common::watch::WatchChild::spawn(
        dir,
        &["point", "paths", &prefix, "--watch", "--json"],
        JAPANESE,
    );
    paths.next(BOUND);
    let mut remove = common::services::Fixture::command(dir, "C");
    remove.args(["point", "remove", &prefix]);
    let removed = common::services::wait_for_output(common::services::Guard::new(
        remove.spawn().expect("the lptr binary must start"),
    ))
    .await;
    assert_eq!(removed.code, 0, "the removal: {}", removed.stderr);
    let (_, lost) = paths.until(BOUND, |line| line.contains("\"event\":\"lost\""));
    assert_eq!(lost, "{\"event\":\"lost\",\"reason\":\"no_link\"}\n");
    assert_eq!(paths.wait(BOUND).code(), Some(1), "the lost end exits 1");

    let lines: Vec<&String> = japanese.seen.iter().chain(paths.seen.iter()).collect();
    assert!(lines.len() >= 5, "the case reads its lines: {lines:?}");
    for line in lines {
        let object: serde_json::Value =
            serde_json::from_str(line.trim_end()).expect("one JSON object per line");
        assert_ascii_json(&object, line);
        for word in &ja_words {
            assert!(!line.contains(word.as_str()), "no word {word} in {line}");
        }
    }
}

/// The catalog keys of the Tailscale login and logout.
const TAILSCALE_LOGIN_KEYS: &[&str] = &[
    "label-login-url",
    "label-control",
    "label-health",
    "label-control-server",
    "label-enabled",
    "label-hostname",
    "msg-network-login-help",
    "msg-network-logout-help",
    "msg-network-login-key-help",
    "msg-network-login-timeout-help",
    "msg-network-login-url",
    "msg-network-login-state",
    "msg-network-login-done",
    "msg-network-login-joined",
    "msg-network-login-hint",
    "msg-network-logout-done",
    "msg-network-logout-key-stays",
    "msg-network-identity-changed",
    "error-login-failed",
    "error-login-timeout",
    "error-logout-failed",
    "error-needs-auth",
    "error-control-server-change",
];

/// Every key of the Tailscale login exists in English. It exists in
/// each other launch locale, unless it waits for its translation. An
/// unsupported locale shows the English text of each key.
///
/// The strict form of the first clause is
/// `pending_translation_list_is_empty`: it passes after the translation
/// step.
///
/// Falsification: remove `msg-network-login-url` from the English
/// catalog. The English assertion goes RED.
#[test]
fn tailscale_login_keys_in_every_locale() {
    let en_keys = en_catalog_keys();
    for key in TAILSCALE_LOGIN_KEYS {
        assert!(en_keys.contains(*key), "English misses {key}");
    }
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in TAILSCALE_LOGIN_KEYS {
            assert!(
                keys.contains(*key) || lptr::i18n::PENDING_TRANSLATION_KEYS.contains(key),
                "{locale} misses {key}"
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");

    let en_content =
        std::fs::read_to_string(locales_dir.join("en").join("lptr.ftl")).expect("English");
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a valid language tag")]);
    let unsupported = lptr::i18n::Catalog::load(&[lptr::i18n::resolve_locale("fi_FI.UTF-8")]);
    for key in TAILSCALE_LOGIN_KEYS {
        let en_value = catalog_value(&en_content, key).expect("the English value");
        let names = placeholders(&en_value);
        assert_eq!(
            render(&unsupported, key, &names),
            render(&english, key, &names),
            "fi_FI must give the English value of {key}"
        );
    }
    // The URL line keeps the URL as it is.
    let url = "http://127.0.0.1:41641/register/abc123";
    assert_eq!(
        english.get1("msg-network-login-url", "url", url),
        format!("Log in at: {url}")
    );
}

/// The header of the block of the agent commands.
const AGENT_KEYS_HEADER: &str = "# -- The agent commands --";

/// The catalog keys of the agent commands.
const AGENT_KEYS: &[&str] = &[
    "msg-agent-help",
    "msg-agent-list-help",
    "msg-agent-show-help",
    "msg-agent-add-help",
    "msg-agent-set-help",
    "msg-agent-remove-help",
    "msg-agent-point-help",
    "msg-agent-id-help",
    "msg-agent-type-help",
    "msg-agent-name-help",
    "msg-agent-exec-help",
    "msg-agent-arg-help",
    "msg-agent-env-help",
    "msg-agent-no-args-help",
    "msg-agent-no-env-help",
    "msg-agent-json-help",
    "msg-agent-network-help",
    "msg-agent-codex-home-help",
    "msg-agent-profile-help",
    "msg-agent-config-dir-help",
    "msg-agent-permission-mode-help",
    "msg-agent-agent-dir-help",
    "msg-agent-session-dir-help",
    "msg-agent-provider-help",
    "msg-agent-pi-model-help",
    "msg-agent-thinking-help",
    "msg-agent-config-file-help",
    "msg-agent-added",
    "msg-agent-changed",
    "msg-agent-removed",
    "msg-agent-none",
    "header-agent",
    "header-agent-name",
    "header-availability",
    "header-version",
    "label-agent-id",
    "label-executable",
    "label-agent-codex-home",
    "label-agent-profile",
    "label-agent-config-dir",
    "label-agent-permission-mode",
    "label-agent-agent-dir",
    "label-agent-session-dir",
    "label-agent-provider",
    "label-agent-pi-model",
    "label-agent-thinking",
    "label-agent-config-file",
    "label-arguments",
    "label-environment",
    "label-availability",
    "error-agent-duplicate",
    "error-agent-duplicate-name",
    "error-agent-unknown",
    "error-agent-busy",
    "error-agent-unknown-type",
    "error-agent-invalid-params",
    "error-agent-registry-invalid",
    "usage-agent-id",
    "usage-agent-custom-exec",
    "usage-agent-exec-absolute",
    "usage-agent-foreign-field",
    "usage-agent-select",
    "usage-agent-env-form",
    "usage-agent-env-repeat",
    "usage-agent-set-no-field",
    "usage-agent-pi-model-needed",
    "usage-agent-size",
];

/// Run one `lptr agent` command under one locale, with an empty CLI
/// config and no `LPTR_POINT`.
fn agent_in_locale(
    data: &std::path::Path,
    config: &std::path::Path,
    locale: &str,
    args: &[&str],
) -> std::process::Output {
    lptr_cmd(data)
        .env("LPTR_CONFIG_DIR", config)
        .env_remove("LPTR_POINT")
        .env("LC_ALL", locale)
        .env("LANG", locale)
        .arg("agent")
        .args(args)
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("the command runs")
}

/// The header of the block of the Agent sessions in a catalog.
const AGENT_SESSION_KEYS_HEADER: &str = "# -- Agent sessions --";

/// The keys of the Agent session commands and of `file agent`.
const AGENT_SESSION_KEYS: &[&str] = &[
    "msg-agent-session-help",
    "msg-agent-session-new-help",
    "msg-agent-session-attach-help",
    "msg-agent-session-list-help",
    "msg-agent-session-show-help",
    "msg-agent-session-send-help",
    "msg-agent-session-interrupt-help",
    "msg-agent-session-stop-help",
    "msg-agent-session-agent-help",
    "msg-agent-session-cwd-help",
    "msg-agent-session-branch-help",
    "msg-agent-session-name-help",
    "msg-agent-session-detached-help",
    "msg-agent-session-selector-help",
    "msg-agent-session-attach-selector-help",
    "msg-agent-session-all-help",
    "msg-agent-session-detach-keys-help",
    "msg-agent-session-prompt-help",
    "msg-agent-session-stdin-help",
    "msg-agent-session-list-agent-help",
    "msg-file-agent-help",
    "msg-file-agent-directory-help",
    "header-branch",
    "header-native",
    "state-ended",
    "state-saved",
    "label-agent",
    "label-branch",
    "label-duration",
    "label-holder-session",
    "label-native-id",
    "msg-agent-session-started",
    "msg-agent-session-sent",
    "msg-agent-session-interrupted",
    "msg-agent-session-stopped-signal",
    "msg-agent-session-stopped-code",
    "msg-agent-session-stopped-running",
    "msg-agent-session-stopped-ended",
    "msg-agent-session-resumed",
    "msg-agent-attach-hint",
    "msg-agent-attach-hint-off",
    "msg-agent-session-detached",
    "msg-agent-session-ended-code",
    "msg-agent-session-ended-signal",
    "msg-agent-session-ended-early",
    "msg-agent-session-ended-early-resume",
    "msg-agent-session-closed",
    "msg-agent-session-list-empty",
    "msg-agent-session-list-empty-here",
    "msg-agent-holder-needs-restart",
    "msg-agent-holder-needs-restart-here",
    "msg-agent-store-warning",
    "msg-agent-saved-left-out",
    "error-agent-unavailable",
    "error-agent-not-a-terminal",
    "error-agent-holder-version",
    "error-agent-holder-lost",
    "error-agent-input-stalled",
    "error-agent-session-ended",
    "error-agent-no-resume-form",
    "error-agent-native-id-unknown",
    "error-agent-not-a-git-tree",
    "error-agent-tree-dirty",
    "error-agent-branch-not-found",
    "error-agent-checkout-failed",
    "error-agent-checkout-timeout",
    "error-agent-branch-name",
    "error-agent-git-unavailable",
    "error-agent-session-not-found",
    "error-agent-name-in-use",
    "usage-agent-session-cwd-absolute",
    "usage-agent-session-native-agent",
    "usage-agent-session-watch-point",
    "usage-agent-session-watch-all",
    "usage-agent-session-prompt-both",
    "usage-agent-session-prompt-none",
    "usage-agent-session-prompt-too-large",
];

/// The text of one key in a catalog: its line and its indented lines.
///
/// A key with plural forms holds its forms on indented lines.
fn entry_text(content: &str, key: &str) -> Option<String> {
    let mut lines = content.lines().skip_while(|line| {
        !line
            .strip_prefix(key)
            .is_some_and(|rest| rest.starts_with(" ="))
    });
    let mut text = lines.next()?[key.len() + " =".len()..].to_string();
    for line in lines.take_while(|line| line.starts_with(' ')) {
        text.push('\n');
        text.push_str(line);
    }
    Some(text)
}

/// The distinct placeholder names of one catalog text, in their order.
fn distinct_placeholders(text: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in placeholders(text) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// One `ended` record of the session file of a Service, as JSON text.
const ENDED_RECORD_FILE: &str = r#"{
  "v": 1,
  "sessions": [
    {
      "id": "0a1b2c3d",
      "name": "task-1",
      "agent": "a-1",
      "type": "codex",
      "directory": "/work",
      "created": 1794000000000,
      "creator": { "id": "c", "short_id": "cccccccc", "name": "desk" },
      "state": "ended"
    }
  ]
}
"#;

/// The keys of the Agent session commands exist in the 16 locales, and
/// the JSON form stays English.
///
/// The English block holds the listed keys and no other key. Each key
/// has a text. Each of the 15 other launch locales holds each key, unless
/// the key waits for its translation. A translated key keeps the
/// placeholders of the English text. The strict form of the locale
/// clause is `pending_translation_list_is_empty`.
///
/// Under `fi_FI` the no-session line of `agent session list` is the
/// English line. The record file of the Service then gets one `ended`
/// record. Under `de_DE` the JSON form has the English keys, the state
/// word `ended`, and the holder word `absent`. The table form of the same
/// list has the German DIRECTORY header, so the locale does apply there.
///
/// Falsification: remove `state-ended` from the English catalog. The
/// block assertion goes RED.
#[test]
fn agent_session_keys_in_every_locale() {
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let english = std::fs::read_to_string(locales_dir.join("en").join("lptr.ftl"))
        .expect("read the English catalog");
    let listed: std::collections::BTreeSet<String> = AGENT_SESSION_KEYS
        .iter()
        .map(|key| key.to_string())
        .collect();
    assert_eq!(
        block_keys(&english, AGENT_SESSION_KEYS_HEADER),
        listed,
        "the English block of the Agent sessions holds the listed keys"
    );
    let cat = lptr::i18n::Catalog::english();
    for key in AGENT_SESSION_KEYS {
        let text = entry_text(&english, key).unwrap_or_else(|| panic!("English holds {key}"));
        assert!(!text.trim().is_empty(), "{key} has a text");
        assert_ne!(
            render(&cat, key, &distinct_placeholders(&text)),
            *key,
            "English renders {key}"
        );
    }
    let mut checked = 0;
    let mut translated = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in AGENT_SESSION_KEYS {
            if lptr::i18n::PENDING_TRANSLATION_KEYS.contains(key) {
                continue;
            }
            assert!(keys.contains(*key), "{locale} misses {key}");
            let own = entry_text(&content, key)
                .unwrap_or_else(|| panic!("{locale} holds a text of {key}"));
            let own_names = placeholders(&own);
            let en_text =
                entry_text(&english, key).unwrap_or_else(|| panic!("English holds {key}"));
            for name in distinct_placeholders(&en_text) {
                assert!(own_names.contains(&name), "{locale}: {key} drops ${name}");
            }
            translated += 1;
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");
    let waiting = AGENT_SESSION_KEYS
        .iter()
        .filter(|key| lptr::i18n::PENDING_TRANSLATION_KEYS.contains(key))
        .count();
    assert_eq!(
        translated,
        15 * (AGENT_SESSION_KEYS.len() - waiting),
        "each key that does not wait is checked in each locale"
    );

    let fakes = common::agents::FakeAgents::with_all();
    let data = TempDir::new().expect("the data folder");
    let config = TempDir::new().expect("the config folder");
    let _service = common::ServiceProcess::builder(data.path())
        .env("PATH", &fakes.bin().display().to_string())
        .env("HOME", &fakes.home().display().to_string())
        .without_local_discovery()
        .start();
    let empty = agent_in_locale(
        data.path(),
        config.path(),
        "fi_FI.UTF-8",
        &["session", "list"],
    );
    assert_eq!(empty.status.code(), Some(0), "{empty:?}");
    assert_eq!(
        String::from_utf8_lossy(&empty.stdout).trim_end(),
        cat.get("msg-agent-session-list-empty"),
        "the unsupported locale shows the English no-session line"
    );

    std::fs::write(data.path().join("agent-sessions.json"), ENDED_RECORD_FILE)
        .expect("the record file writes");
    let listed = agent_in_locale(
        data.path(),
        config.path(),
        "de_DE.UTF-8",
        &["session", "list", "--json"],
    );
    assert_eq!(listed.status.code(), Some(0), "{listed:?}");
    let document: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("the list is one JSON document");
    let top: Vec<&String> = document.as_object().expect("an object").keys().collect();
    assert_eq!(top, ["holder", "saved", "sessions", "warnings"]);
    assert_eq!(
        document["holder"], "absent",
        "the holder word stays English"
    );
    let row = &document["sessions"][0];
    assert_eq!(row["state"], "ended", "the state word stays English");
    assert_eq!(row["type"], "codex");
    let row_keys: Vec<&String> = row.as_object().expect("a row").keys().collect();
    assert_eq!(
        row_keys,
        [
            "agent",
            "agent_name",
            "attached",
            "created",
            "creator_name",
            "creator_short_id",
            "directory",
            "id",
            "name",
            "state",
            "type"
        ]
    );
    let german = lptr::i18n::Catalog::load(&["de".parse().expect("a tag")]);
    assert_ne!(
        german.get("header-directory"),
        cat.get("header-directory"),
        "German has its own DIRECTORY header"
    );
    let table = agent_in_locale(
        data.path(),
        config.path(),
        "de_DE.UTF-8",
        &["session", "list"],
    );
    assert_eq!(table.status.code(), Some(0), "{table:?}");
    let table = String::from_utf8_lossy(&table.stdout).into_owned();
    let header = table.lines().next().unwrap_or_default();
    assert!(
        header.contains(&german.get("header-directory")),
        "the table header follows the locale: {table}"
    );
    let state = table
        .lines()
        .nth(1)
        .unwrap_or_default()
        .split_whitespace()
        .rev()
        .nth(1)
        .unwrap_or_default()
        .to_string();
    assert_eq!(
        state,
        german.get("state-ended"),
        "the state cell of the table comes from the catalog: {table}"
    );
}

/// The keys of the agent commands exist in the 16 locales, and an
/// unsupported locale shows English.
///
/// The English block holds the listed keys and no other key. Each of the
/// 15 other launch locales holds each key, unless the key waits for its
/// translation. Under `fi_FI` the no-entry line of `agent list` is the
/// English line. The JSON keys, the type words, and the availability
/// words stay English under a launch locale.
///
/// Under `zh-Hans` the no-entry line holds 智能体 and never 代理. The
/// strict form of the locale clause is `pending_translation_list_is_empty`.
///
/// Falsification: remove `msg-agent-none` from the English catalog. The
/// block assertion goes RED.
#[test]
fn agent_keys_in_every_locale() {
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let english = std::fs::read_to_string(locales_dir.join("en").join("lptr.ftl"))
        .expect("read the English catalog");
    let listed: std::collections::BTreeSet<String> =
        AGENT_KEYS.iter().map(|key| key.to_string()).collect();
    assert_eq!(
        block_keys(&english, AGENT_KEYS_HEADER),
        listed,
        "the English block of the agent commands holds the listed keys"
    );
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in AGENT_KEYS {
            if lptr::i18n::PENDING_TRANSLATION_KEYS.contains(key) {
                continue;
            }
            assert!(keys.contains(*key), "{locale} misses {key}");
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");

    let fakes = common::agents::FakeAgents::with_all();
    let data = TempDir::new().expect("the data folder");
    let config = TempDir::new().expect("the config folder");
    let _service = common::ServiceProcess::builder(data.path())
        .env("PATH", &fakes.bin().display().to_string())
        .env("HOME", &fakes.home().display().to_string())
        .without_local_discovery()
        .start();
    let cat = lptr::i18n::Catalog::english();
    let empty = agent_in_locale(data.path(), config.path(), "fi_FI.UTF-8", &["list"]);
    assert_eq!(empty.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&empty.stdout).trim_end(),
        cat.get("msg-agent-none"),
        "the unsupported locale shows the English no-entry line"
    );
    let chinese = agent_in_locale(data.path(), config.path(), "zh_CN.UTF-8", &["list"]);
    let line = String::from_utf8_lossy(&chinese.stdout).into_owned();
    assert!(
        line.contains("智能体") && !line.contains("代理"),
        "zh-Hans names the Agent with the glossary word: {line}"
    );
    let added = agent_in_locale(
        data.path(),
        config.path(),
        "de_DE.UTF-8",
        &["add", "a-1", "--type", "codex", "--name", "A"],
    );
    assert_eq!(added.status.code(), Some(0), "{added:?}");
    let listed = agent_in_locale(
        data.path(),
        config.path(),
        "de_DE.UTF-8",
        &["list", "--json"],
    );
    let document: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("the list is one JSON document");
    let row = &document["agents"][0];
    assert_eq!(row["type"], "codex", "the type word stays English");
    assert_eq!(
        row["availability"]["state"], "available",
        "the availability word stays English"
    );
    let keys: Vec<&String> = row.as_object().expect("a row").keys().collect();
    assert_eq!(keys, ["availability", "id", "name", "type"]);
}

/// The catalog keys of the packaging texts. They are the lines of
/// `service upgrade`, the notice of another build, and the help of the
/// two new commands. The holder line and the missing word of `service
/// status` are keys of the list too.
const PACKAGING_KEYS: &[&str] = &[
    "msg-service-upgrade-help",
    "msg-service-upgrade-json-help",
    "msg-service-upgrade-not-installed",
    "msg-service-upgrade-outside-manager",
    "msg-service-upgrade-other-binary",
    "msg-service-upgrade-current",
    "msg-service-upgraded",
    "msg-service-other-build-notice",
    "service-holder-line",
    "service-binary-missing-line",
    "error-service-upgrade-count-unknown",
    "error-service-upgrade-sessions-open",
    "error-service-socket-not-started",
    "service-count-doubt-other-process",
    "service-count-doubt-no-credential",
    "service-count-doubt-no-answer",
    "service-count-doubt-holder-lock",
    "service-count-doubt-holder-state",
    "msg-completions-help",
    "msg-completions-shell-help",
];

/// Every packaging key exists in English. Each other launch locale holds
/// it with each argument of the English text, unless the key waits for
/// its translation.
///
/// The strict form is `pending_translation_list_is_empty`: it passes
/// after the translation step.
///
/// Falsification: remove `msg-service-other-build-notice` from the English
/// catalog. The English assertion goes RED. Drop a packaging key from the
/// pending list. The locale loop goes RED until the translation.
#[test]
fn every_key_of_the_packaging_texts_is_in_each_locale() {
    let en_keys = en_catalog_keys();
    let locales_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let en_content =
        std::fs::read_to_string(locales_dir.join("en").join("lptr.ftl")).expect("English");
    for key in PACKAGING_KEYS {
        assert!(en_keys.contains(*key), "English misses {key}");
    }
    let mut checked = 0;
    for locale in lptr::i18n::TRANSLATED_LOCALES {
        if *locale == "en" {
            continue;
        }
        let content = std::fs::read_to_string(locales_dir.join(locale).join("lptr.ftl"))
            .unwrap_or_else(|e| panic!("read the catalog of {locale}: {e}"));
        let keys = lptr::i18n::catalog_keys(&content);
        for key in PACKAGING_KEYS {
            if !keys.contains(*key) {
                assert!(
                    lptr::i18n::PENDING_TRANSLATION_KEYS.contains(key),
                    "{locale} misses {key}"
                );
                continue;
            }
            if let (Some(en_value), Some(value)) = (
                catalog_value(&en_content, key),
                catalog_value(&content, key),
            ) {
                assert_eq!(
                    placeholders(&value),
                    placeholders(&en_value),
                    "{locale}: the arguments of {key}"
                );
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "the 15 other launch locales must be checked");
}
