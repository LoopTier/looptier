//! No plain copy of a login key or a join secret is freed by the IPC
//! server.
//!
//! A scanning allocator serves this test binary alone. While a test arms
//! it, each freed block is searched for the key of the test. A block
//! that still holds the key at its release is a plain copy that nobody
//! wiped. A wiped owner zeroes its bytes before the release, so the
//! search does not find them.
//!
//! Each case sends one login, add, or set request through the IPC server
//! of a real daemon, and reads the answer. The client half builds its bytes before
//! the arm and keeps them until after it.
//!
//! The allocator zeroes each block at its allocation. A freed block thus
//! holds only bytes that a write put into it after its allocation. The
//! system allocator recycles a freed chunk with its old bytes. Without the
//! zeroes, a later block could hold stale bytes of an earlier plain copy,
//! and the scan would count that block. The encode buffer of the client
//! half is such a copy: it is freed unwiped before the arm.
//!
//! What the scan cannot see: a copy that stays alive, a copy on the
//! stack, and a freed block that a later write changed before its
//! release. The cases observe the release of each heap copy only.
//!
//! The last cases read and write the key file of a Tailcat profile. The
//! scan also searches for the node key of that file.

use std::alloc::{GlobalAlloc, Layout, System};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use lptr_daemon::Daemon;
use lptr_daemon::ipc_server::IpcServer;
use lptr_ipc::{
    CMD_NETWORK_ADD, CMD_NETWORK_LOGIN, CMD_NETWORK_SET, ClientMsg, ERR_INVALID_PARAMS,
    ERR_JOIN_FAILED, ERR_UNKNOWN_NETWORK, IpcError, NetworkAddExtraParams, NetworkAddParams,
    NetworkLifecycleResult, NetworkLoginParams, NetworkSetParams, PROTOCOL_VERSION, ServerMsg,
    decode_body, decode_frame, encode_body, encode_frame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The login key or join secret of every case. No other value of the
/// process holds it.
const KEY: &str = "wipe-probe-key-5c1e7a93d0b4f";

/// The hex part of the node key of the key file cases. No other value
/// of the process holds it.
const FILE_KEY_HEX: &str = "7a3f9c1e5b2d8046e1c9a7f3b5d2086493c5e7a1f8b2d046c2e4a6f8b1d3e5a7";

/// Whether the allocator searches the freed blocks.
static ARMED: AtomicBool = AtomicBool::new(false);

/// The freed blocks that held the key while the allocator was armed.
static PLAIN_FREES: AtomicUsize = AtomicUsize::new(0);

/// One case at a time: the arm covers the whole process.
static SERIAL: Mutex<()> = Mutex::new(());

/// Take [`SERIAL`] for the whole case.
///
/// Each case takes it in its first line, before it builds a request that
/// holds the key. The frees of one case then never fall in the armed window
/// of another case. This holds also when the harness uses many threads.
fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The system allocator with a search of each freed block.
struct Scanning;

/// Whether the block at `block` of `size` bytes holds [`KEY`] or
/// [`FILE_KEY_HEX`].
///
/// # Safety
///
/// `block` must point to `size` readable bytes.
unsafe fn holds_key(block: *const u8, size: usize) -> bool {
    [KEY, FILE_KEY_HEX].iter().any(|key| {
        if size < key.len() {
            return false;
        }
        // SAFETY: the caller gives `size` readable bytes at `block`, and
        // the key is a static of `key.len()` bytes. `memmem` reads both
        // as unsigned bytes and writes nothing. It also reads a byte that
        // Rust treats as undefined, such as padding, without undefined
        // behavior.
        let found = unsafe { libc::memmem(block.cast(), size, key.as_ptr().cast(), key.len()) };
        !found.is_null()
    })
}

// SAFETY: each method passes its call to the system allocator with the
// same arguments and returns its answer. `alloc` asks for a zeroed block,
// which also holds the contract of `alloc`. The system allocator holds the
// contract of `GlobalAlloc`. The search in `dealloc` reads the block
// before its release, allocates nothing, takes no lock, and never
// panics. `realloc` keeps the method of the trait. That method
// allocates, copies, and frees through the two methods here. The search
// thus sees the old block too.
unsafe impl GlobalAlloc for Scanning {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // A recycled chunk keeps no stale byte of an earlier plain copy.
        // SAFETY: the caller holds the contract of `alloc` for `layout`,
        // and `alloc_zeroed` has the same contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller holds the contract of `alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller gives a live block of this allocator with
        // its layout, so `layout.size()` bytes at `pointer` are readable.
        if ARMED.load(Ordering::SeqCst) && unsafe { holds_key(pointer, layout.size()) } {
            PLAIN_FREES.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: this allocator got each block from the system one.
        unsafe { System.dealloc(pointer, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: Scanning = Scanning;

/// The observations of one served request.
struct Served {
    /// The freed blocks that held the key in the armed window.
    plain_frees: usize,
    /// The bytes that the server sent back before it closed.
    reply: Vec<u8>,
    /// The log lines of the serve.
    log: Vec<String>,
    /// The data folder of the daemon. It stays until the observations drop.
    folder: tempfile::TempDir,
}

/// Serve the framed request `bytes` on a real daemon with the arm on.
///
/// The arm starts before the server reads the request. It ends after
/// the task of the connection ended. The task holds a clone of the
/// daemon, so the count of the clones shows its end. The caller holds
/// [`serial`].
fn serve_armed(bytes: Vec<u8>) -> Served {
    serve_armed_after(bytes, |_, _| {})
}

/// Serve the framed request `bytes` as [`serve_armed`] does, after a step.
///
/// The step `prepare` gets the daemon and its data folder. It runs before
/// the arm, so its frees do not count. The caller holds [`serial`].
fn serve_armed_after(bytes: Vec<u8>, prepare: impl FnOnce(&Daemon, &Path)) -> Served {
    let folder = tempfile::TempDir::new().expect("a data folder");
    let uid = std::fs::metadata(folder.path())
        .expect("the folder has metadata")
        .uid();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let ((plain_frees, reply), lines) = lptr_log::capture::lines(|| {
        runtime.block_on(async {
            let daemon =
                Arc::new(Daemon::start(folder.path().to_path_buf()).expect("the daemon starts"));
            prepare(&daemon, folder.path());
            let server = IpcServer::new(Arc::clone(&daemon), uid);
            // Two connected streams: a listener in the data folder, and
            // one connect to it.
            let listener = tokio::net::UnixListener::bind(folder.path().join("wipe.sock"))
                .expect("the listener binds");
            let mut client = tokio::net::UnixStream::connect(folder.path().join("wipe.sock"))
                .await
                .expect("the client connects");
            let (accepted, _) = listener.accept().await.expect("the listener accepts");
            let clones = Arc::strong_count(&daemon);
            PLAIN_FREES.store(0, Ordering::SeqCst);
            ARMED.store(true, Ordering::SeqCst);
            server.handle_connection(accepted).await;
            client.write_all(&bytes).await.expect("the client writes");
            let mut reply = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut reply))
                .await
                .expect("the server closes inside the bound")
                .expect("the client reads");
            let bound = Instant::now() + Duration::from_secs(10);
            while Arc::strong_count(&daemon) > clones {
                assert!(Instant::now() < bound, "the connection task ends");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            ARMED.store(false, Ordering::SeqCst);
            (PLAIN_FREES.load(Ordering::SeqCst), reply)
        })
    });
    drop(bytes);
    Served {
        plain_frees,
        reply,
        log: lines.into_iter().map(|(_, line)| line).collect(),
        folder,
    }
}

/// The params of a login with [`KEY`], encoded.
fn login_params(network: &str) -> Vec<u8> {
    encode_body(&NetworkLoginParams {
        network: network.to_string(),
        auth_key: Some(KEY.to_string()),
    })
    .expect("the params encode")
}

/// The params of a login with [`KEY`] first and a long network name.
///
/// The key ends before byte 64, and the params hold more than 200 bytes.
/// A buffer of the decode that grows past 64 bytes thus moves the whole
/// key.
fn key_first_params() -> Vec<u8> {
    let mut params = Vec::new();
    ciborium::into_writer(
        &ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("auth_key".to_string()),
                ciborium::Value::Text(KEY.to_string()),
            ),
            (
                ciborium::Value::Text("network".to_string()),
                ciborium::Value::Text("n".repeat(200)),
            ),
        ]),
        &mut params,
    )
    .expect("the params encode");
    params
}

/// The CBOR of an indefinite-length text string of three chunks.
///
/// The chunks are the two halves of [`KEY`] and a short tail. The decoder
/// joins them in a plain string that grows at each chunk. The grow at the
/// tail frees a block that holds the whole key.
fn chunked_key() -> Vec<u8> {
    let (head, rest) = KEY.split_at(10);
    let mut cbor = vec![0x7f];
    for chunk in [head, rest, "-tail"] {
        ciborium::into_writer(&chunk, &mut cbor).expect("the chunk encodes");
    }
    cbor.push(0xff);
    cbor
}

/// The CBOR of a map: a head of `len` entries, then the encoded `parts`.
fn raw_map(len: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut cbor = vec![0xa0 | len];
    for part in parts {
        cbor.extend_from_slice(part);
    }
    cbor
}

/// The CBOR of one text.
fn text(value: &str) -> Vec<u8> {
    let mut cbor = Vec::new();
    ciborium::into_writer(&value, &mut cbor).expect("the text encodes");
    cbor
}

/// A frame of the CBOR `payload`: its length, then the bytes.
fn raw_frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len())
        .expect("a short frame")
        .to_be_bytes()
        .to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

/// The params of a whole EasyTier add with [`KEY`] as the secret.
///
/// The network ID holds a NUL byte. The add thus passes every check of
/// the Service, and the join refuses it before it reads the secret.
fn whole_add_params() -> Vec<u8> {
    encode_body(&NetworkAddParams {
        network_type: "easytier".to_string(),
        name: "wipe-net".to_string(),
        secret: Some(KEY.to_string()),
        params: Some(NetworkAddExtraParams {
            control_server: None,
            hostname: None,
            network_id: Some("wipe\0net".to_string()),
            peer: None,
            peers: Some(vec!["tcp://127.0.0.1:9".to_string()]),
            address: None,
            relay: None,
        }),
    })
    .expect("the params encode")
}

/// The bytes after a valid item: a reserved head, then an indefinite text.
///
/// The decoder reads the first item and stops, so it never reads these
/// bytes. The walk cannot read past the reserved head.
const RESERVED_SUFFIX: [u8; 3] = [0x1c, 0x7f, 0xff];

/// A framed CBOR map of text keys, in the order of `entries`.
fn framed_map(entries: Vec<(&str, ciborium::Value)>) -> Vec<u8> {
    let map = ciborium::Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
            .collect(),
    );
    encode_frame(&map).expect("the map encodes")
}

/// Whether `bytes` hold [`KEY`].
fn holds(bytes: &[u8]) -> bool {
    bytes.windows(KEY.len()).any(|w| w == KEY.as_bytes())
}

/// The error of the error final in `reply`.
fn error_final(reply: &[u8]) -> IpcError {
    let (msg, _): (ServerMsg, usize) = decode_frame(reply).expect("the reply is one frame");
    match msg {
        ServerMsg::Final {
            ok: false,
            error: Some(error),
            ..
        } => error,
        other => panic!("an error final: {other:?}"),
    }
}

/// The code of the error final in `reply`.
fn error_code(reply: &[u8]) -> String {
    error_final(reply).code
}

/// A framed request of `cmd` with the encoded `params`.
fn framed_request(cmd: &str, params: Vec<u8>) -> Vec<u8> {
    encode_frame(&ClientMsg::Request {
        v: PROTOCOL_VERSION,
        cmd: cmd.to_string(),
        params,
    })
    .expect("the request encodes")
}

/// The scan finds a plain copy of the key at its release.
///
/// The case frees one plain copy in the armed window. The count must be
/// one. Without this, a scan that never matches would let every other
/// case pass.
#[test]
fn the_scan_sees_a_plain_copy_at_its_release() {
    let _one = serial();
    PLAIN_FREES.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let copy = std::hint::black_box(KEY.as_bytes().to_vec());
    drop(copy);
    let wiped = std::hint::black_box(zeroize::Zeroizing::new(KEY.as_bytes().to_vec()));
    drop(wiped);
    ARMED.store(false, Ordering::SeqCst);
    assert_eq!(
        PLAIN_FREES.load(Ordering::SeqCst),
        1,
        "the plain copy counts, the wiped one does not"
    );
}

/// A request with the key before a missing `v` frees no plain copy.
///
/// The map holds `type`, `cmd`, and the `params` with the key, and no
/// `v`. The decode of the envelope fails after the params came. The
/// server closes without a reply and logs the missing field. No freed
/// block holds the key.
///
/// Falsification: decode the envelope with the derived decode of an
/// internally tagged enum. Its buffer of the params is plain, the error
/// frees it, and the count goes RED.
#[test]
fn a_key_before_a_missing_version_leaves_no_plain_copy() {
    let _one = serial();
    let bytes = framed_map(vec![
        ("type", ciborium::Value::Text("request".to_string())),
        ("cmd", ciborium::Value::Text(CMD_NETWORK_LOGIN.to_string())),
        ("params", ciborium::Value::Bytes(login_params("ts"))),
    ]);
    assert!(holds(&bytes), "the request holds the key");
    let served = serve_armed(bytes);
    assert!(served.reply.is_empty(), "no reply: {:?}", served.reply);
    assert!(
        served
            .log
            .iter()
            .any(|line| line.contains("IPC connection error") && line.contains("missing field `v`")),
        "the decode failed on the missing v: {:?}",
        served.log
    );
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
}

/// The array form of a request with an extra element frees no plain copy.
///
/// The array holds the tag, the version, the command, the params with
/// the key, and one more element. The decode of the envelope fails on the
/// length after the params came. The server closes without a reply. No
/// freed block holds the key.
///
/// Falsification: read the params of the array form into a plain byte
/// buffer. The error frees that buffer, and the count goes RED.
#[test]
fn an_array_request_with_an_extra_element_leaves_no_plain_copy() {
    let _one = serial();
    let value = ciborium::Value::Array(vec![
        ciborium::Value::Text("request".to_string()),
        ciborium::Value::Integer(PROTOCOL_VERSION.into()),
        ciborium::Value::Text(CMD_NETWORK_LOGIN.to_string()),
        ciborium::Value::Bytes(login_params("ts")),
        ciborium::Value::Integer(9.into()),
    ]);
    let bytes = encode_frame(&value).expect("the array encodes");
    assert!(holds(&bytes), "the request holds the key");
    let served = serve_armed(bytes);
    assert!(served.reply.is_empty(), "no reply: {:?}", served.reply);
    assert!(
        served
            .log
            .iter()
            .any(|line| line.contains("IPC connection error") && line.contains("invalid length")),
        "the decode failed on the length: {:?}",
        served.log
    );
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
}

/// Params as an array of byte values with no length free no plain copy.
///
/// The params come as an indefinite-length array of integers, one per
/// byte. The decode then grows its wiped buffer while the bytes come. The
/// key comes first in the params, and a long network name follows. A grow
/// thus moves a buffer that holds the whole key. The map has no `v`, so
/// the decode fails after the params came. No freed block holds the key.
///
/// Falsification: let the byte buffer of the array form grow in place.
/// A grow frees the old buffer unwiped, and the count goes RED.
#[test]
fn params_as_a_growing_byte_array_leave_no_plain_copy() {
    let _one = serial();
    let params = key_first_params();
    assert!(holds(&params), "the params hold the key");
    let mut payload = Vec::new();
    ciborium::into_writer(
        &ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("type".to_string()),
                ciborium::Value::Text("request".to_string()),
            ),
            (
                ciborium::Value::Text("cmd".to_string()),
                ciborium::Value::Text(CMD_NETWORK_LOGIN.to_string()),
            ),
        ]),
        &mut payload,
    )
    .expect("the map encodes");
    // The map gets a third entry: a 0xa2 head becomes 0xa3. Then the key
    // `params` and an indefinite-length array (0x9f) of byte values with
    // its break (0xff).
    payload[0] = 0xa3;
    ciborium::into_writer(&"params", &mut payload).expect("the key encodes");
    payload.push(0x9f);
    for byte in params {
        ciborium::into_writer(&byte, &mut payload).expect("the byte encodes");
    }
    payload.push(0xff);
    let served = serve_armed(raw_frame(&payload));
    assert!(served.reply.is_empty(), "no reply: {:?}", served.reply);
    assert!(
        served
            .log
            .iter()
            .any(|line| line.contains("IPC connection error") && line.contains("missing field `v`")),
        "the decode failed on the missing v: {:?}",
        served.log
    );
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
}

/// A login with the key before a missing `network` frees no plain copy.
///
/// The envelope is whole. Its params hold the key and no `network`.
/// The decode of the params fails after the key came, and the answer is
/// `invalid_params`. No freed block holds the key.
///
/// Falsification: decode the login params with the derived decode. Its
/// local of the key is plain, the error frees it, and the count goes
/// RED.
#[test]
fn a_key_before_a_missing_network_leaves_no_plain_copy() {
    let _one = serial();
    let mut params = Vec::new();
    ciborium::into_writer(
        &ciborium::Value::Map(vec![(
            ciborium::Value::Text("auth_key".to_string()),
            ciborium::Value::Text(KEY.to_string()),
        )]),
        &mut params,
    )
    .expect("the params encode");
    let bytes = encode_frame(&ClientMsg::Request {
        v: PROTOCOL_VERSION,
        cmd: CMD_NETWORK_LOGIN.to_string(),
        params,
    })
    .expect("the request encodes");
    assert!(holds(&bytes), "the request holds the key");
    let served = serve_armed(bytes);
    assert_eq!(error_code(&served.reply), ERR_INVALID_PARAMS);
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
}

/// The decoded params of a whole login are wiped at their release.
///
/// The request decodes, and the login names a network that does not
/// exist. The answer is `unknown_network`, and the server drops the
/// decoded params and the key. No freed block holds the key. The case
/// thus pins the wiped owner of the decoded params in the server.
///
/// Falsification: drop the `Zeroizing` owner of the params in
/// `serve_request`. The plain params are freed at the end of the serve,
/// and the count goes RED.
#[test]
fn the_params_of_a_whole_login_are_wiped_at_their_release() {
    let _one = serial();
    let bytes = encode_frame(&ClientMsg::Request {
        v: PROTOCOL_VERSION,
        cmd: CMD_NETWORK_LOGIN.to_string(),
        params: login_params("absent"),
    })
    .expect("the request encodes");
    assert!(holds(&bytes), "the request holds the key");
    let served = serve_armed(bytes);
    assert_eq!(error_code(&served.reply), ERR_UNKNOWN_NETWORK);
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
}

/// An add with the secret before a missing `name` frees no plain copy.
///
/// The envelope is whole. Its params hold the type and the secret, and
/// no `name`. The decode of the params fails after the secret came, on
/// the required field. The answer is `invalid_params`. No freed block
/// holds the secret.
///
/// Falsification: decode the add params with the derived decode. Its
/// local of the secret is plain, the error frees it, and the count goes
/// RED.
#[test]
fn a_secret_before_a_missing_name_leaves_no_plain_copy() {
    let _one = serial();
    let mut params = Vec::new();
    ciborium::into_writer(
        &ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("type".to_string()),
                ciborium::Value::Text("easytier".to_string()),
            ),
            (
                ciborium::Value::Text("secret".to_string()),
                ciborium::Value::Text(KEY.to_string()),
            ),
        ]),
        &mut params,
    )
    .expect("the params encode");
    let bytes = framed_request(CMD_NETWORK_ADD, params);
    assert!(holds(&bytes), "the request holds the secret");
    let served = serve_armed(bytes);
    assert_eq!(error_code(&served.reply), ERR_INVALID_PARAMS);
    assert_eq!(served.plain_frees, 0, "a freed block held the secret");
}

/// The secret of a whole add is freed only in a wiped form.
///
/// The add decodes and passes every check of the Service. The Service
/// adds the profile, writes the secret file, and hands the secret to
/// the join. The network ID holds a NUL byte, so the EasyTier join
/// refuses it before it reads the secret. A build without the EasyTier
/// stack refuses the type at the same point. The Service then rolls the
/// profile back and scrubs the error. The answer is `join_failed`, and
/// no freed block holds the secret. The case thus covers the secret
/// from the decode to its last use in the Service.
///
/// What it cannot see: the copies of a join that starts a node. The
/// stack code makes those copies, outside the Service.
///
/// Falsification: give the join thread a plain copy of the secret, as
/// the old code did. The thread frees that copy at its end, and the
/// count goes RED.
#[test]
fn the_secret_of_a_whole_add_is_wiped_at_its_release() {
    let _one = serial();
    let params = whole_add_params();
    let bytes = framed_request(CMD_NETWORK_ADD, params);
    assert!(holds(&bytes), "the request holds the secret");
    let served = serve_armed(bytes);
    let error = error_final(&served.reply);
    assert_eq!(error.code, ERR_JOIN_FAILED, "{error:?}");
    let detail = error.args.get("detail").cloned().unwrap_or_default();
    assert!(
        detail.contains("NUL") || detail.contains("unknown network"),
        "the join refused the add: {detail}"
    );
    assert!(!detail.contains(KEY), "the detail holds no secret");
    assert_eq!(served.plain_frees, 0, "a freed block held the secret");
}

/// Whether a log line names the refusal of the frame for the `form`.
fn names_the_refusal(log: &[String], form: &str) -> bool {
    log.iter()
        .any(|line| line.contains("IPC connection error") && line.contains(form))
}

/// Params in two chunks before a missing `v` are refused, with no plain copy.
///
/// The map holds `type`, `cmd`, and the params as an indefinite-length
/// byte string of two chunks. The first chunk holds the key, so a join
/// of the chunks would move it. The map has no `v`. The server refuses
/// the frame before the decode, closes without a reply, and logs the
/// refusal. No freed block holds the key.
///
/// Falsification: let the walk pass an indefinite-length string. The
/// decoder joins the chunks in a plain buffer, the grow frees the first
/// chunk, and the count goes RED.
#[test]
fn chunked_params_before_a_missing_version_are_refused() {
    let _one = serial();
    let params = key_first_params();
    let mut chunked = vec![0x5f];
    for chunk in [&params[..64], &params[64..]] {
        ciborium::into_writer(&ciborium::Value::Bytes(chunk.to_vec()), &mut chunked)
            .expect("the chunk encodes");
    }
    chunked.push(0xff);
    let payload = raw_map(
        3,
        &[
            &text("type"),
            &text("request"),
            &text("cmd"),
            &text(CMD_NETWORK_LOGIN),
            &text("params"),
            &chunked,
        ],
    );
    let served = serve_armed(raw_frame(&payload));
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
    assert!(served.reply.is_empty(), "no reply: {:?}", served.reply);
    assert!(
        names_the_refusal(&served.log, "indefinite-length"),
        "the refusal: {:?}",
        served.log
    );
}

/// A chunked key before a missing `network` is refused, with no plain copy.
///
/// The envelope is whole. Its params hold the key as an indefinite-length
/// text string, and no `network`. The answer is `invalid_params`, the
/// answer of malformed params. No freed block holds the key.
///
/// Falsification: let the walk pass an indefinite-length string. The
/// decoder joins the chunks in a plain string, a grow frees the whole
/// key, and the count goes RED.
#[test]
fn a_chunked_key_before_a_missing_network_is_refused() {
    let _one = serial();
    let params = raw_map(1, &[&text("auth_key"), &chunked_key()]);
    let served = serve_armed(framed_request(CMD_NETWORK_LOGIN, params));
    assert_eq!(error_code(&served.reply), ERR_INVALID_PARAMS);
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
}

/// A chunked secret before a missing `name` is refused, with no plain copy.
///
/// The envelope is whole. Its add params hold the type and the secret as
/// an indefinite-length text string, and no `name`. The answer is
/// `invalid_params`. No freed block holds the secret.
///
/// Falsification: let the add decode its params without the walk. The
/// decoder joins the chunks in a plain string, and the count goes RED.
#[test]
fn a_chunked_secret_before_a_missing_name_is_refused() {
    let _one = serial();
    let params = raw_map(
        2,
        &[
            &text("type"),
            &text("easytier"),
            &text("secret"),
            &chunked_key(),
        ],
    );
    let served = serve_armed(framed_request(CMD_NETWORK_ADD, params));
    assert_eq!(error_code(&served.reply), ERR_INVALID_PARAMS);
    assert_eq!(served.plain_frees, 0, "a freed block held the secret");
}

/// A whole login with a chunked key is refused, with no plain copy.
///
/// The params hold a network and the key as an indefinite-length text
/// string. Without the refusal the login would decode, and the answer
/// would be `unknown_network`. The answer is `invalid_params`. No freed
/// block holds the key.
///
/// Falsification: let the login decode its params without the walk. The
/// answer is then `unknown_network`, and the test goes RED.
#[test]
fn a_whole_login_with_a_chunked_key_is_refused() {
    let _one = serial();
    let params = raw_map(
        2,
        &[
            &text("network"),
            &text("absent"),
            &text("auth_key"),
            &chunked_key(),
        ],
    );
    let served = serve_armed(framed_request(CMD_NETWORK_LOGIN, params));
    assert_eq!(error_code(&served.reply), ERR_INVALID_PARAMS);
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
}

/// A whole request with a reserved head after it is refused.
///
/// The payload holds a whole login to a network that does not exist, then
/// [`RESERVED_SUFFIX`]. The decoder would read the login and answer
/// `unknown_network`. The server refuses the frame before the decode,
/// closes without a reply, and logs the refusal. No freed block holds the
/// key.
///
/// Falsification: let the walk return success at a reserved head. The
/// login is then served, and the reply is `unknown_network`.
#[test]
fn a_request_with_a_reserved_head_after_it_is_refused() {
    let _one = serial();
    let frame = framed_request(CMD_NETWORK_LOGIN, login_params("absent"));
    let mut payload = frame[4..].to_vec();
    payload.extend_from_slice(&RESERVED_SUFFIX);
    let served = serve_armed(raw_frame(&payload));
    assert!(served.reply.is_empty(), "no reply: {:?}", served.reply);
    assert!(
        names_the_refusal(&served.log, "reserved additional information"),
        "the refusal: {:?}",
        served.log
    );
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
}

/// Login params with a reserved head after them are refused.
///
/// The params hold a whole login to a network that does not exist, then
/// [`RESERVED_SUFFIX`]. The decoder would read the login and answer
/// `unknown_network`. The answer is `invalid_params`. No freed block
/// holds the key.
///
/// Falsification: let the walk return success at a reserved head. The
/// answer is then `unknown_network`, and the test goes RED.
#[test]
fn login_params_with_a_reserved_head_after_them_are_refused() {
    let _one = serial();
    let mut params = login_params("absent");
    params.extend_from_slice(&RESERVED_SUFFIX);
    let served = serve_armed(framed_request(CMD_NETWORK_LOGIN, params));
    assert_eq!(error_code(&served.reply), ERR_INVALID_PARAMS);
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
}

/// Add params with a reserved head after them are refused.
///
/// The params are the whole add of [`whole_add_params`], then
/// [`RESERVED_SUFFIX`]. The decoder would read the add, and the join would
/// answer `join_failed`. The answer is `invalid_params`. No freed block
/// holds the secret.
///
/// Falsification: let the walk return success at a reserved head. The
/// answer is then `join_failed`, and the test goes RED.
#[test]
fn add_params_with_a_reserved_head_after_them_are_refused() {
    let _one = serial();
    let mut params = whole_add_params();
    params.extend_from_slice(&RESERVED_SUFFIX);
    let served = serve_armed(framed_request(CMD_NETWORK_ADD, params));
    assert_eq!(error_code(&served.reply), ERR_INVALID_PARAMS);
    assert_eq!(served.plain_frees, 0, "a freed block held the secret");
}

/// A key text with a bad UTF-8 tail before a missing `network` is refused.
///
/// The params hold `auth_key` as a definite text: [`KEY`] and the byte
/// 0xff. They hold no `network`. The decoder would keep the valid start
/// of the text, the whole key, in a plain string, and then fail. The
/// walk refuses the text first. The answer is `invalid_params`, and no
/// freed block holds the key.
///
/// Falsification: let the walk pass a text that is not UTF-8. The decoder
/// frees its plain string of the key, and the count goes RED.
#[test]
fn a_key_text_with_a_bad_tail_is_refused() {
    let _one = serial();
    let mut bad = KEY.as_bytes().to_vec();
    bad.push(0xff);
    let mut key = vec![0x78, u8::try_from(bad.len()).expect("a short text")];
    key.extend_from_slice(&bad);
    let params = raw_map(1, &[&text("auth_key"), &key]);
    assert!(holds(&params), "the params hold the key");
    let served = serve_armed(framed_request(CMD_NETWORK_LOGIN, params));
    assert_eq!(served.plain_frees, 0, "a freed block held the key");
    assert_eq!(error_code(&served.reply), ERR_INVALID_PARAMS);
}

/// The ID and the name of the EasyTier profile of the set cases.
const SET_PROFILE: (&str, &str) = ("easytier-00112233445566f1", "wipe-net");

/// Add the EasyTier profile [`SET_PROFILE`] and its folder to `daemon`.
///
/// The profile has no stack, so a set changes its files and starts no
/// instance.
fn add_set_profile(daemon: &Daemon, folder: &Path) {
    let (id, name) = SET_PROFILE;
    daemon
        .network_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .add(
            id.to_string(),
            lptr_daemon::network::NetworkType::Easytier,
            name.to_string(),
            None,
        )
        .expect("the profile adds");
    std::fs::create_dir_all(folder.join("net").join(id)).expect("the profile folder");
}

/// The params of a set of `network` with [`KEY`] as the new secret.
fn set_params(network: &str) -> Vec<u8> {
    encode_body(&NetworkSetParams {
        network: network.to_string(),
        name: None,
        secret: Some(KEY.to_string()),
        peers: None,
        address: None,
        hostname: None,
        relay: None,
    })
    .expect("the params encode")
}

/// A set with the secret before a missing `network` frees no plain copy.
///
/// The envelope is whole. Its set params hold the secret and a new name,
/// and no `network`. The decode of the params fails after the secret
/// came, on the required field. The answer is `invalid_params`. No freed
/// block holds the secret.
///
/// Falsification: decode the set params with the derived decode. Its
/// local of the secret is plain, the error frees it, and the count goes
/// RED.
#[test]
fn a_secret_before_a_missing_network_leaves_no_plain_copy() {
    let _one = serial();
    let params = raw_map(
        2,
        &[&text("secret"), &text(KEY), &text("name"), &text("office")],
    );
    let bytes = framed_request(CMD_NETWORK_SET, params);
    assert!(holds(&bytes), "the request holds the secret");
    let served = serve_armed(bytes);
    let error = error_final(&served.reply);
    assert_eq!(error.code, ERR_INVALID_PARAMS, "{error:?}");
    assert_eq!(served.plain_frees, 0, "a freed block held the secret");
}

/// The secret of a whole set is freed only in a wiped form.
///
/// The daemon holds an EasyTier profile without a stack. The set names
/// it and carries a new secret. The set decodes, passes every check of
/// the Service, and writes the secret file of the profile. No instance
/// runs, so no restart follows. The answer is a success that names the
/// secret as the one changed field. The secret file holds the secret, and
/// no freed block holds it. The case thus covers the secret from the
/// decode to its last use in the Service.
///
/// What it cannot see: the read of the secret file by a later start of
/// the stack. The stack code makes that copy, outside the Service.
///
/// Falsification: let the router move the decoded secret into the
/// changes without its take. The decoded params then keep a plain copy,
/// the end of the set frees it, and the count goes RED.
#[test]
fn the_secret_of_a_whole_set_is_wiped_at_its_release() {
    let _one = serial();
    let bytes = framed_request(CMD_NETWORK_SET, set_params(SET_PROFILE.1));
    assert!(holds(&bytes), "the request holds the secret");
    let served = serve_armed_after(bytes, add_set_profile);
    let (msg, _): (ServerMsg, usize) = decode_frame(&served.reply).expect("the reply is one frame");
    let result: NetworkLifecycleResult = match msg {
        ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => decode_body(&body).expect("the result decodes"),
        other => panic!("a success final: {other:?}"),
    };
    assert_eq!(result.id, SET_PROFILE.0);
    assert_eq!(result.changed, vec!["secret".to_string()], "{result:?}");
    assert!(!result.restarted, "no instance restarts: {result:?}");
    let stored = std::fs::read(
        served
            .folder
            .path()
            .join("net")
            .join(SET_PROFILE.0)
            .join("secret"),
    )
    .expect("the secret file");
    assert_eq!(
        stored,
        KEY.as_bytes(),
        "the secret file holds the new secret"
    );
    assert_eq!(served.plain_frees, 0, "a freed block held the secret");
}

/// A whole set with a chunked secret is refused, with no plain copy.
///
/// The set params hold a network and the secret as an indefinite-length
/// text string. Without the refusal the set would decode, and the answer
/// would be `unknown_network`. The answer is `invalid_params`. No freed
/// block holds the secret.
///
/// Falsification: let the set decode its params without the walk. The
/// decoder joins the chunks in a plain string, a grow frees the whole
/// secret, and the answer is `unknown_network`. The test goes RED.
#[test]
fn a_whole_set_with_a_chunked_secret_is_refused() {
    let _one = serial();
    let params = raw_map(
        2,
        &[
            &text("network"),
            &text("absent"),
            &text("secret"),
            &chunked_key(),
        ],
    );
    let served = serve_armed(framed_request(CMD_NETWORK_SET, params));
    let error = error_final(&served.reply);
    assert_eq!(error.code, ERR_INVALID_PARAMS, "{error:?}");
    assert_eq!(served.plain_frees, 0, "a freed block held the secret");
}

/// A set to a network that does not exist frees no plain copy.
///
/// The set params hold a network name that no profile has, and the secret.
/// The params decode, and the Service finds no profile. The answer is
/// `unknown_network`. No freed block holds the secret. The case thus pins
/// the wiped owner of the secret before the first early return.
///
/// Falsification: let the router take the secret after the profile lookup.
/// The decoded params keep a plain copy, the early return frees it, and the
/// count goes RED.
#[test]
fn a_set_to_an_unknown_network_leaves_no_plain_copy() {
    let _one = serial();
    let bytes = framed_request(CMD_NETWORK_SET, set_params("absent"));
    assert!(holds(&bytes), "the request holds the secret");
    let served = serve_armed(bytes);
    assert_eq!(error_code(&served.reply), ERR_UNKNOWN_NETWORK);
    assert_eq!(served.plain_frees, 0, "a freed block held the secret");
}

/// The text of a key file with valid keys. The node key holds
/// [`FILE_KEY_HEX`].
fn key_file_text() -> String {
    serde_json::json!({
        "v": 1,
        "node_key": format!("privkey:{FILE_KEY_HEX}"),
        "psk": format!("psk:{}", "4d".repeat(32)),
        "region": null,
        "check_key": format!("privkey:{}", "3b".repeat(32)),
    })
    .to_string()
}

/// Count the plain frees of `work` with the arm on. The caller holds
/// [`serial`].
fn plain_frees_of<T>(work: impl FnOnce() -> T) -> (T, usize) {
    PLAIN_FREES.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let answer = work();
    ARMED.store(false, Ordering::SeqCst);
    (answer, PLAIN_FREES.load(Ordering::SeqCst))
}

/// A write of the key file frees no plain copy of a key.
///
/// The case reads a key file with valid keys, then saves a new region.
/// The write passes, and no freed block holds the node key.
///
/// Falsification: let `write_keys` of the Tailcat key file serialize
/// into a plain buffer. The release of that buffer then frees the node
/// key, and the count goes RED.
#[test]
fn a_key_file_write_leaves_no_plain_copy() {
    let _one = serial();
    let tmp = tempfile::TempDir::new().expect("a folder");
    let path = tmp.path().join(lptr_daemon::network::tailcat::KEYS_FILE);
    std::fs::write(&path, key_file_text()).expect("the key file");
    let mut keys = lptr_daemon::network::tailcat::read_keys(tmp.path()).expect("valid keys");
    let (saved, plain_frees) =
        plain_frees_of(|| lptr_daemon::network::tailcat::save_region(tmp.path(), &mut keys, 902));
    saved.expect("the write passes");
    drop(keys);
    assert_eq!(
        lptr_daemon::network::tailcat::read_region(tmp.path()),
        Some(902),
        "the file holds the new region"
    );
    assert_eq!(plain_frees, 0, "a freed block held the node key");
}

/// A failed decode of the key file frees no plain copy of a key.
///
/// The file holds the node key, then a pre-shared key that is a number.
/// The decode fails after it read the node key, and no freed block holds
/// that key.
///
/// Falsification: let the decode of a key field keep the decoded text in
/// a plain owner. The failed decode then frees the plain node key, and
/// the count goes RED.
#[test]
fn a_failed_key_file_decode_leaves_no_plain_copy() {
    let _one = serial();
    let tmp = tempfile::TempDir::new().expect("a folder");
    let path = tmp.path().join(lptr_daemon::network::tailcat::KEYS_FILE);
    let text = format!("{{\"v\":1,\"node_key\":\"privkey:{FILE_KEY_HEX}\",\"psk\":5}}");
    std::fs::write(&path, &text).expect("the key file");
    drop(text);
    let (keys, plain_frees) =
        plain_frees_of(|| lptr_daemon::network::tailcat::read_keys(tmp.path()).is_some());
    assert!(!keys, "the file reads as no keys");
    assert_eq!(plain_frees, 0, "a freed block held the node key");
}

/// Write the key file `bytes` into `folder`, then read the file with the
/// arm on. Give whether the read gave keys and the count of the plain
/// frees. The caller holds [`serial`].
fn read_armed(folder: &Path, bytes: Vec<u8>) -> (bool, usize) {
    let path = folder.join(lptr_daemon::network::tailcat::KEYS_FILE);
    std::fs::write(&path, &bytes).expect("the key file");
    drop(bytes);
    plain_frees_of(|| lptr_daemon::network::tailcat::read_keys(folder).is_some())
}

/// A key file whose node key holds an escape frees no plain copy of the
/// key. The file reads as no keys.
///
/// The escape names the colon of the key. The decode of an escape writes
/// the whole key into a scratch buffer of the parser. That buffer frees
/// its bytes unwiped.
///
/// Falsification: drop the backslash check of `parse_keys` of the
/// Tailcat key file. The decode then reads the escaped key through the
/// scratch buffer, and the count goes RED.
#[test]
fn an_escaped_key_in_the_key_file_leaves_no_plain_copy() {
    let _one = serial();
    let tmp = tempfile::TempDir::new().expect("a folder");
    let text = format!(
        "{{\"v\":1,\"node_key\":\"privkey\\u003a{FILE_KEY_HEX}\",\"psk\":\"psk:{}\",\
         \"region\":null,\"check_key\":\"privkey:{}\"}}",
        "4d".repeat(32),
        "3b".repeat(32)
    );
    let (keys, plain_frees) = read_armed(tmp.path(), text.into_bytes());
    assert_eq!(plain_frees, 0, "a freed block held the node key");
    assert!(!keys, "the file reads as no keys");
}

/// A key file with bytes that are not UTF-8 after the node key frees no
/// plain copy of the key. The file reads as no keys.
///
/// Falsification: let `parse_keys` of the Tailcat key file check the
/// UTF-8 of a plain copy of the bytes. The release of that copy then
/// frees the node key, and the count goes RED.
#[test]
fn a_key_before_bad_utf8_in_the_key_file_leaves_no_plain_copy() {
    let _one = serial();
    let tmp = tempfile::TempDir::new().expect("a folder");
    let mut bytes =
        format!("{{\"v\":1,\"node_key\":\"privkey:{FILE_KEY_HEX}\",\"psk\":\"").into_bytes();
    bytes.extend_from_slice(&[0xff, 0xfe]);
    bytes.extend_from_slice(b"\"}");
    let (keys, plain_frees) = read_armed(tmp.path(), bytes);
    assert_eq!(plain_frees, 0, "a freed block held the node key");
    assert!(!keys, "the file reads as no keys");
}

/// A key file whose `region` holds a key text frees no plain copy of the
/// key. The file reads as no keys.
///
/// Falsification: let the region field of the Tailcat key file take the
/// decode of serde. Its error then quotes the key text, and the count
/// goes RED.
#[test]
fn a_key_text_in_the_region_field_leaves_no_plain_copy() {
    let _one = serial();
    let tmp = tempfile::TempDir::new().expect("a folder");
    let text = format!(
        "{{\"v\":1,\"node_key\":\"privkey:{}\",\"psk\":\"psk:{}\",\
         \"region\":\"privkey:{FILE_KEY_HEX}\",\"check_key\":\"privkey:{}\"}}",
        "5c".repeat(32),
        "4d".repeat(32),
        "3b".repeat(32)
    );
    let (keys, plain_frees) = read_armed(tmp.path(), text.into_bytes());
    assert_eq!(plain_frees, 0, "a freed block held the node key");
    assert!(!keys, "the file reads as no keys");
}
