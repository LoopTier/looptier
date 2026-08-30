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
