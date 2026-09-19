//! Integration tests for locale selection and the message catalog.
//!
//! Each test spawns the real `lptr` binary with `LC_ALL` set to a
//! specific locale and asserts one known translated string from that
//! locale's catalog. The command used is `lptr service status`, which
//! needs no running service (it prints "stopped" and exits 3), so the
//! tests are fast and hermetic.

mod common;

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
/// exit code 1 within the read timeout (~2 s).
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
/// in the crates directory. A key literal is a double-quoted string that
/// matches the `error-*` / `msg-*` / `label-*` / `status-*` / `state-*` /
/// `warn-*` / `header-*` / `bool-*` / `service-*` / `emoji-*` /
/// `capabilities-*` / `residency-*` / `link-*` / `kind-*` / `usage-*`
/// pattern used by the project's Fluent catalog.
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
            let missing: Vec<_> = en_keys.difference(&keys).collect();
            assert!(missing.is_empty(), "{name}: missing keys: {missing:?}");
        }
    }
    assert!(count >= 16, "at least 16 locales must exist, found {count}");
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
