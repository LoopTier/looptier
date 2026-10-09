//! The clipboard command of the CLI.
//!
//! `clipboard get` prints the clipboard text of a Point to the standard
//! output, byte for byte, with no added newline. With `--image` it
//! writes the PNG image of the Point to a file or to the standard
//! output. With `--json` it prints one object with the sequence, the
//! origin, the types, the marks, and the text or the image path. The
//! command checks the hash of the received bytes.
//!
//! `clipboard set` writes a text to the clipboard of a Point. The text
//! comes from the command line, from the standard input, or from a file.
//! It must be valid UTF-8, and it must not be empty. A file that starts
//! with the PNG signature is sent as an image. A file of another image
//! format is refused as no PNG.
//!
//! `clipboard get --watch` prints the current item and then each change.
//! Each item gets one header line on stderr and its content on stdout.
//!
//! A large item shows a progress line on stderr when stderr is a
//! terminal.

use lptr::client::{self, ClientError, StreamEnd};
use lptr::defaults::ResolvedPoint;
use lptr::i18n::Catalog;
use lptr::output::{eprint_line, print_line};
use lptr_cap_clipboard::platform::PNG_SIGNATURE;
use lptr_ipc::*;
use sha2::{Digest, Sha256};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The smallest item that shows a progress line, in bytes.
pub const PROGRESS_FLOOR: u64 = 1 << 20;

/// The time between two draws of the progress line.
const PROGRESS_STEP: Duration = Duration::from_millis(200);

/// Where the text of a `clipboard set` comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetSource {
    /// The text of the command line.
    Text(String),
    /// The standard input.
    Stdin,
    /// A file.
    File(PathBuf),
}

/// One item that `clipboard set` sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetItem {
    /// The wire word of the type: `text` or `image`.
    pub kind: &'static str,
    /// The data.
    pub data: Vec<u8>,
}

/// Why the input of `clipboard set` cannot be sent.
#[derive(Debug)]
pub enum InputError {
    /// The text is empty: a usage error.
    Empty,
    /// The bytes are not valid UTF-8.
    NotText,
    /// The file holds an image of another format than PNG.
    NotPng,
    /// The input could not be read.
    Io(std::io::Error),
}

/// Read the item of a `clipboard set` from its source.
///
/// A file that starts with the PNG signature is an image. A file that
/// starts with the signature of another image format gives
/// [`InputError::NotPng`], also when its bytes are valid UTF-8. Every
/// other input is text and must be valid UTF-8.
pub fn read_item(source: &SetSource) -> Result<SetItem, InputError> {
    let (data, png_allowed) = match source {
        SetSource::Text(text) => (text.as_bytes().to_vec(), false),
        SetSource::Stdin => {
            let mut data = Vec::new();
            std::io::stdin()
                .read_to_end(&mut data)
                .map_err(InputError::Io)?;
            (data, false)
        }
        SetSource::File(path) => (std::fs::read(path).map_err(InputError::Io)?, true),
    };
    item_of(data, png_allowed)
}

/// Classify the bytes of an input.
fn item_of(data: Vec<u8>, png_allowed: bool) -> Result<SetItem, InputError> {
    if data.is_empty() {
        return Err(InputError::Empty);
    }
    if png_allowed && data.starts_with(PNG_SIGNATURE) {
        return Ok(SetItem {
            kind: "image",
            data,
        });
    }
    if png_allowed && is_other_image(&data) {
        return Err(InputError::NotPng);
    }
    if std::str::from_utf8(&data).is_err() {
        return Err(InputError::NotText);
    }
    Ok(SetItem { kind: "text", data })
}

/// Return true when the bytes start with the signature of an image
/// format other than PNG.
///
/// The formats are JPEG, GIF, WebP, TIFF, BMP, and the HEIF family
/// (HEIC and AVIF). Several of these signatures are valid UTF-8, so the
/// check comes before the text check.
fn is_other_image(data: &[u8]) -> bool {
    const HEIF_BRANDS: [&[u8]; 5] = [b"heic", b"heix", b"mif1", b"avif", b"avis"];
    data.starts_with(&[0xff, 0xd8, 0xff])
        || data.starts_with(b"GIF87a")
        || data.starts_with(b"GIF89a")
        || (data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP".as_slice()))
        || data.starts_with(b"II*\0")
        || data.starts_with(b"MM\0*")
        || is_bmp(data)
        || (data.get(4..8) == Some(b"ftyp".as_slice())
            && data
                .get(8..12)
                .is_some_and(|brand| HEIF_BRANDS.contains(&brand)))
}

/// Return true for the file header of a BMP image.
///
/// Plain text can start with `BM`. Bytes 2 to 6 of the header must
/// therefore hold the file length. Bytes 6 to 10 must be zero.
fn is_bmp(data: &[u8]) -> bool {
    let (Some(size), Some(reserved)) = (data.get(2..6), data.get(6..10)) else {
        return false;
    };
    let size = size
        .try_into()
        .map(u32::from_le_bytes)
        .ok()
        .and_then(|size| usize::try_from(size).ok());
    data.starts_with(b"BM") && size == Some(data.len()) && reserved == [0; 4]
}

/// The error of a text that is not valid UTF-8.
pub fn not_text_error() -> ClientError {
    ClientError::IpcError(IpcError::simple(
        ERR_NOT_TEXT,
        clipboard_error_key(ERR_NOT_TEXT).unwrap_or("error-clipboard-not-text"),
    ))
}

/// The error of a file that is neither a PNG nor UTF-8 text.
pub fn not_png_error() -> ClientError {
    ClientError::IpcError(IpcError::simple(
        ERR_NOT_PNG,
        clipboard_error_key(ERR_NOT_PNG).unwrap_or("error-clipboard-not-png"),
    ))
}

/// The error of bytes whose hash differs from the sent hash.
fn hash_mismatch_error() -> ClientError {
    ClientError::IpcError(IpcError::simple(
        ERR_HASH_MISMATCH,
        clipboard_error_key(ERR_HASH_MISMATCH).unwrap_or("error-clipboard-hash-mismatch"),
    ))
}

/// The parts of one received item.
#[derive(Debug, Default)]
struct Received {
    /// The header update.
    item: Option<ClipboardUpdate>,
    /// The bytes of the chunks.
    data: Vec<u8>,
    /// The end update: the type, the size, and the hash.
    end: Option<(String, u64, Vec<u8>)>,
}

impl Received {
    /// Take one update of the reply stream.
    ///
    /// The header gives the progress line the size of the wanted type.
    /// Each chunk moves the line on.
    fn take<W: Write>(
        &mut self,
        body: &[u8],
        want: &str,
        progress: &mut Progress<'_, W>,
    ) -> Result<(), ClientError> {
        match decode_body::<ClipboardUpdate>(body) {
            Ok(ClipboardUpdate::Ready) => {}
            Ok(item @ ClipboardUpdate::Item { .. }) => {
                if let ClipboardUpdate::Item { types, .. } = &item
                    && let Some(entry) = types.iter().find(|entry| entry.kind == want)
                {
                    progress.start(entry.size);
                }
                self.item = Some(item);
            }
            Ok(ClipboardUpdate::Chunk { data }) => {
                progress.add(data.len());
                self.data.extend_from_slice(&data);
            }
            Ok(ClipboardUpdate::End { kind, size, sha256 }) => {
                self.end = Some((kind, size, sha256));
            }
            Ok(ClipboardUpdate::Skip { .. }) => {
                return Err(ClientError::Protocol("a skip in a get".to_string()));
            }
            Err(error) => return Err(ClientError::Protocol(error.to_string())),
        }
        Ok(())
    }

    /// Check the size and the hash of the bytes against the end.
    fn verified(&self) -> Result<(), ClientError> {
        let Some((_, size, sha256)) = &self.end else {
            return Err(ClientError::Protocol("a reply without an end".to_string()));
        };
        let length = u64::try_from(self.data.len()).unwrap_or(u64::MAX);
        if length != *size || Sha256::digest(&self.data).as_slice() != sha256.as_slice() {
            return Err(hash_mismatch_error());
        }
        Ok(())
    }
}

/// Where `clipboard get --image` writes the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageOut {
    /// The standard output.
    Stdout,
    /// A file. The command creates it or replaces it.
    File(PathBuf),
}

impl ImageOut {
    /// The output of one `--image` value: `-` is the standard output.
    pub fn from_arg(path: PathBuf) -> Self {
        if path.as_os_str() == "-" {
            Self::Stdout
        } else {
            Self::File(path)
        }
    }

    /// The text of the output in the JSON object.
    fn label(&self) -> String {
        match self {
            Self::Stdout => "-".to_string(),
            Self::File(path) => path.to_string_lossy().into_owned(),
        }
    }
}

/// Read the clipboard of a Point and return the exit code.
///
/// Without `image` the command asks for the text and prints it. With
/// `image` it asks for the image and writes it to the output. The bytes
/// must pass the hash check, and an image must start with the PNG
/// signature. The command writes nothing before both checks pass.
pub async fn run_get(
    cat: &Catalog,
    data_dir: &Path,
    point: &ResolvedPoint,
    network: Option<String>,
    image: Option<ImageOut>,
    json: bool,
) -> i32 {
    let want = if image.is_some() { "image" } else { "text" };
    let params = match encode_body(&ClipboardGetParams {
        point: point.value.clone(),
        network,
        want: want.to_string(),
    }) {
        Ok(params) => params,
        Err(error) => return report(cat, point, &ClientError::Protocol(error.to_string())),
    };
    let mut received = Received::default();
    let mut progress = Progress::new(cat);
    let end = client::call_stream(
        data_dir,
        CMD_CLIPBOARD_GET,
        &params,
        |body| received.take(body, want, &mut progress),
        None,
    )
    .await;
    progress.finish();
    match end {
        Ok(StreamEnd::Final(_)) => {}
        Ok(StreamEnd::Stopped) => return EXIT_CODE_ERROR,
        Err(error) => return report(cat, point, &error),
    }
    if let Err(error) = received.verified() {
        return report(cat, point, &error);
    }
    if let Some(out) = image {
        if let Err(error) = checked_image(&received.data) {
            return report(cat, point, &error);
        }
        match &out {
            ImageOut::Stdout => {
                if write_stdout(&received.data).is_err() {
                    return EXIT_CODE_ERROR;
                }
            }
            ImageOut::File(path) => {
                if let Err(error) = std::fs::write(path, &received.data) {
                    return report(cat, point, &ClientError::Io(error));
                }
            }
        }
        if json {
            print_line(item_json(
                received.item.as_ref(),
                &[("image", &out.label())],
            ));
        }
        return 0;
    }
    if json {
        let Ok(text) = String::from_utf8(received.data) else {
            return report(cat, point, &not_text_error());
        };
        print_line(item_json(received.item.as_ref(), &[("text", &text)]));
    } else if write_stdout(&received.data).is_err() {
        return EXIT_CODE_ERROR;
    }
    0
}

/// Check that the received image is a PNG.
///
/// The Target checks its image too. A Target that sends other bytes
/// thus writes no file here.
fn checked_image(data: &[u8]) -> Result<(), ClientError> {
    if data.starts_with(PNG_SIGNATURE) {
        Ok(())
    } else {
        Err(not_png_error())
    }
}

/// Write bytes to the standard output unchanged.
fn write_stdout(data: &[u8]) -> std::io::Result<()> {
    let mut out = std::io::stdout();
    out.write_all(data)?;
    out.flush()
}

/// The options of `clipboard get --watch`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchOptions {
    /// Show the content of a concealed or transient item too.
    pub include_concealed: bool,
    /// The folder of the images: each image goes to `<seq>.png`.
    pub image_dir: Option<PathBuf>,
    /// Print one JSON object per item.
    pub json: bool,
}

/// Watch the clipboard of a Point and return the exit code.
///
/// The command prints the current item and then each change, until the
/// person stops it. A revoke and a lost Session end it with exit 1. The
/// command does not connect again. When the reader of the standard
/// output goes away, the command ends quietly with exit 0.
pub async fn run_watch(
    cat: &Catalog,
    data_dir: &Path,
    point: &ResolvedPoint,
    network: Option<String>,
    options: WatchOptions,
) -> i32 {
    let params = match encode_body(&ClipboardWatchParams {
        point: point.value.clone(),
        network,
        include_concealed: options.include_concealed,
    }) {
        Ok(params) => params,
        Err(error) => return report(cat, point, &ClientError::Protocol(error.to_string())),
    };
    let mut feed = WatchFeed {
        cat,
        options,
        current: None,
        closed: false,
    };
    let end = client::call_stream(
        data_dir,
        CMD_CLIPBOARD_WATCH,
        &params,
        |body| feed.take(body),
        None,
    )
    .await;
    if feed.closed {
        return 0;
    }
    match end {
        Ok(StreamEnd::Final(_)) => 0,
        Ok(StreamEnd::Stopped) => EXIT_CODE_ERROR,
        Err(error) => report(cat, point, &error),
    }
}

/// The state of one watch feed in the CLI.
struct WatchFeed<'a> {
    /// The catalog of the header lines.
    cat: &'a Catalog,
    /// The options of the command.
    options: WatchOptions,
    /// The item that arrives now.
    current: Option<WatchItem>,
    /// The reader of the standard output went away.
    closed: bool,
}

/// One item of a watch while its types arrive.
struct WatchItem {
    /// The header update.
    header: ClipboardUpdate,
    /// The number of types that the header lists.
    expected: usize,
    /// The bytes of the type that arrives now.
    data: Vec<u8>,
    /// Each type that passed its check, with its bytes.
    parts: Vec<(String, Vec<u8>)>,
}

impl WatchFeed<'_> {
    /// Take one update of the watch.
    ///
    /// A header that the Target sends alone gets the skip line. Every
    /// other item prints after the end of its last type. Each type must
    /// pass the hash check first.
    fn take(&mut self, body: &[u8]) -> Result<(), ClientError> {
        let update = decode_body::<ClipboardUpdate>(body)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        match update {
            ClipboardUpdate::Ready => {}
            item @ ClipboardUpdate::Item { .. } => {
                let ClipboardUpdate::Item {
                    concealed,
                    transient,
                    types,
                    ..
                } = &item
                else {
                    return Ok(());
                };
                if (*concealed || *transient) && !self.options.include_concealed {
                    self.current = None;
                    self.print_skipped(&item)?;
                } else {
                    self.current = Some(WatchItem {
                        expected: types.len(),
                        header: item,
                        data: Vec::new(),
                        parts: Vec::new(),
                    });
                }
            }
            ClipboardUpdate::Chunk { data } => match self.current.as_mut() {
                Some(current) => current.data.extend_from_slice(&data),
                None => return Err(ClientError::Protocol("a chunk out of an item".to_string())),
            },
            ClipboardUpdate::End { kind, size, sha256 } => {
                let Some(current) = self.current.as_mut() else {
                    return Err(ClientError::Protocol("an end out of an item".to_string()));
                };
                let data = std::mem::take(&mut current.data);
                let length = u64::try_from(data.len()).unwrap_or(u64::MAX);
                if length != size || Sha256::digest(&data).as_slice() != sha256.as_slice() {
                    return Err(hash_mismatch_error());
                }
                current.parts.push((kind, data));
                if current.parts.len() >= current.expected
                    && let Some(item) = self.current.take()
                {
                    self.print_item(item)?;
                }
            }
            ClipboardUpdate::Skip { .. } => {
                eprint_line(self.cat.get("msg-clipboard-watch-busy"));
            }
        }
        Ok(())
    }

    /// Write bytes to the standard output.
    ///
    /// A reader that went away ends the feed: the command then exits
    /// quietly with 0.
    fn out(&mut self, data: &[u8]) -> Result<(), ClientError> {
        match write_stdout(data) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.closed = error.kind() == std::io::ErrorKind::BrokenPipe;
                Err(ClientError::Io(error))
            }
        }
    }

    /// Write one JSON line to the standard output.
    fn out_json(&mut self, value: &serde_json::Value) -> Result<(), ClientError> {
        self.out(format!("{value}\n").as_bytes())
    }

    /// Print the skip line of an item that the Target sent alone.
    ///
    /// The line goes to stderr. With `--json` the object of the item
    /// follows on stdout with `skipped: true` and no content.
    fn print_skipped(&mut self, item: &ClipboardUpdate) -> Result<(), ClientError> {
        let (seq, origin) = header_words(item);
        eprint_line(self.cat.get2(
            "msg-clipboard-watch-skipped",
            "seq",
            &seq,
            "origin",
            &origin,
        ));
        if self.options.json {
            let mut value = item_json(Some(item), &[]);
            value["skipped"] = true.into();
            self.out_json(&value)?;
        }
        Ok(())
    }

    /// Print one item whose types passed the hash check.
    ///
    /// The header line goes to stderr in both modes. Text goes to stdout
    /// with a newline at its end. An image goes to its file in the image
    /// folder, or nowhere. An item with text and an image does both.
    fn print_item(&mut self, item: WatchItem) -> Result<(), ClientError> {
        let WatchItem { header, parts, .. } = item;
        let (seq, origin) = header_words(&header);
        let part = |kind: &str| {
            parts
                .iter()
                .find(|(name, _)| name == kind)
                .map(|(_, data)| data.as_slice())
        };
        let (text, image) = (part("text"), part("image"));
        let mut image_path = None;
        if let Some(image) = image {
            checked_image(image)?;
            if let Some(dir) = &self.options.image_dir {
                std::fs::create_dir_all(dir).map_err(ClientError::Io)?;
                let path = dir.join(format!("{seq}.png"));
                std::fs::write(&path, image).map_err(ClientError::Io)?;
                image_path = Some(path.to_string_lossy().into_owned());
            }
        }
        let size = |data: &[u8]| data.len().to_string();
        let line = match (text, image) {
            (Some(text), Some(image)) => self.cat.get4(
                "msg-clipboard-watch-mixed",
                [
                    ("seq", &seq),
                    ("origin", &origin),
                    ("text", &size(text)),
                    ("image", &size(image)),
                ],
            ),
            _ => {
                let (kind, data) = parts
                    .first()
                    .map(|(kind, data)| (kind.as_str(), data.as_slice()))
                    .unwrap_or_default();
                self.cat.get4(
                    "msg-clipboard-watch-item",
                    [
                        ("seq", &seq),
                        ("origin", &origin),
                        ("type", kind),
                        ("size", &size(data)),
                    ],
                )
            }
        };
        eprint_line(line);
        if self.options.json {
            let text = match text {
                Some(text) => Some(std::str::from_utf8(text).map_err(|_| not_text_error())?),
                None => None,
            };
            let mut contents = Vec::new();
            if let Some(text) = text {
                contents.push(("text", text));
            }
            if let Some(path) = image_path.as_deref() {
                contents.push(("image", path));
            }
            return self.out_json(&item_json(Some(&header), &contents));
        }
        if let Some(text) = text {
            let mut out = text.to_vec();
            if !out.ends_with(b"\n") {
                out.push(b'\n');
            }
            self.out(&out)?;
        }
        Ok(())
    }
}

/// The sequence and the origin of a header as words of a line.
///
/// The origin reads `target`, or `controller` with the short ID.
fn header_words(item: &ClipboardUpdate) -> (String, String) {
    match item {
        ClipboardUpdate::Item { seq, origin, .. } => {
            let origin = match &origin.short_id {
                Some(short_id) => format!("{} {short_id}", origin.kind),
                None => origin.kind.clone(),
            };
            (seq.to_string(), origin)
        }
        _ => (String::new(), String::new()),
    }
}

/// The JSON object of one item: the header fields and the content.
///
/// Each entry of `contents` names the field of one content and its
/// value. The value is the text, or the path of the image. An item with no content
/// has no such field.
fn item_json(item: Option<&ClipboardUpdate>, contents: &[(&str, &str)]) -> serde_json::Value {
    let mut fields = serde_json::Map::new();
    if let Some(ClipboardUpdate::Item {
        seq,
        origin,
        types,
        concealed,
        transient,
    }) = item
    {
        fields.insert("seq".into(), (*seq).into());
        let mut kind = serde_json::Map::new();
        kind.insert("kind".into(), origin.kind.clone().into());
        if let Some(id) = &origin.id {
            kind.insert("id".into(), id.clone().into());
        }
        if let Some(short_id) = &origin.short_id {
            kind.insert("short_id".into(), short_id.clone().into());
        }
        fields.insert("origin".into(), kind.into());
        let types: Vec<serde_json::Value> = types
            .iter()
            .map(|entry| serde_json::json!({ "item_type": entry.kind, "size": entry.size }))
            .collect();
        fields.insert("types".into(), types.into());
        fields.insert("concealed".into(), (*concealed).into());
        fields.insert("transient".into(), (*transient).into());
    }
    for (name, value) in contents {
        fields.insert((*name).into(), (*value).into());
    }
    serde_json::Value::Object(fields)
}

/// Write one item to the clipboard of a Point and return the exit code.
///
/// With `json` the command prints the sequence of the Target. Without
/// it the command prints nothing.
pub async fn run_set(
    cat: &Catalog,
    data_dir: &Path,
    point: &ResolvedPoint,
    network: Option<String>,
    item: SetItem,
    json: bool,
) -> i32 {
    let size = u64::try_from(item.data.len()).unwrap_or(u64::MAX);
    let params = encode_body(&ClipboardSetParams {
        point: point.value.clone(),
        network,
        kind: item.kind.to_string(),
        size,
    });
    let inputs = set_inputs(&item.data);
    let (params, inputs) = match (params, inputs) {
        (Ok(params), Ok(inputs)) => (params, inputs),
        (Err(error), _) | (_, Err(error)) => {
            return report(cat, point, &ClientError::Protocol(error.to_string()));
        }
    };
    let mut progress = Progress::new(cat);
    progress.start(size);
    let sent = Arc::new(AtomicU64::new(0));
    let call = client::call_with_counted_inputs(
        data_dir,
        CMD_CLIPBOARD_SET,
        &params,
        inputs,
        Some(Arc::clone(&sent)),
    );
    let answer = progress.follow(call, &sent).await;
    progress.finish();
    let body = match answer {
        Ok(Some(body)) => body,
        Ok(None) => {
            let error = ClientError::Protocol("a reply without a result".to_string());
            return report(cat, point, &error);
        }
        Err(error) => return report(cat, point, &error),
    };
    let result: ClipboardSetResult = match decode_body(&body) {
        Ok(result) => result,
        Err(error) => return report(cat, point, &ClientError::Protocol(error.to_string())),
    };
    if json {
        print_line(serde_json::json!({ "seq": result.seq }));
    }
    0
}

/// The input bodies of one item: the chunks, then the end with the hash.
fn set_inputs(data: &[u8]) -> Result<Vec<Vec<u8>>, CodecError> {
    let mut inputs = Vec::new();
    for part in data.chunks(CLIPBOARD_CHUNK_LIMIT) {
        inputs.push(encode_body(&ClipboardInput::Chunk {
            data: part.to_vec(),
        })?);
    }
    inputs.push(encode_body(&ClipboardInput::End {
        sha256: Sha256::digest(data).to_vec(),
    })?);
    Ok(inputs)
}

/// The progress line of one large item.
///
/// The line shows the bytes, the total, the rate, and the time. It is
/// rewritten in place on stderr, and only when stderr is a terminal. An
/// item below [`PROGRESS_FLOOR`] shows no line. [`Progress::finish`]
/// draws the last state and ends the line.
struct Progress<'a, W: Write> {
    /// The catalog of the line.
    cat: &'a Catalog,
    /// Where the line goes, when it shows.
    out: Option<W>,
    /// True while the line shows: the item is large.
    shown: bool,
    /// The start of the transfer.
    start: Instant,
    /// The last draw.
    drawn: Option<Instant>,
    /// The size of the item.
    total: u64,
    /// The bytes so far.
    done: u64,
}

impl<'a> Progress<'a, std::io::Stderr> {
    /// A progress line on stderr that shows only on a terminal.
    fn new(cat: &'a Catalog) -> Self {
        let stderr = std::io::stderr();
        let out = stderr.is_terminal().then_some(stderr);
        Self::to(cat, out)
    }
}

impl<'a, W: Write> Progress<'a, W> {
    /// A progress line to one writer, or a hidden one.
    fn to(cat: &'a Catalog, out: Option<W>) -> Self {
        Self {
            cat,
            out,
            shown: false,
            start: Instant::now(),
            drawn: None,
            total: 0,
            done: 0,
        }
    }

    /// Start the line for an item of `total` bytes.
    fn start(&mut self, total: u64) {
        self.total = total;
        self.start = Instant::now();
        self.shown = total >= PROGRESS_FLOOR;
    }

    /// Count bytes and draw the line at most once per step.
    fn add(&mut self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.set(self.done.saturating_add(bytes));
    }

    /// Set the bytes so far and draw the line at most once per step.
    fn set(&mut self, done: u64) {
        self.done = done.min(self.total);
        let now = Instant::now();
        if self.drawn.is_none_or(|drawn| now - drawn >= PROGRESS_STEP) {
            self.draw(now);
        }
    }

    /// Run one call and draw the line from a byte counter meanwhile.
    async fn follow<T>(
        &mut self,
        call: impl std::future::Future<Output = T>,
        counter: &AtomicU64,
    ) -> T {
        if !self.shown || self.out.is_none() {
            return call.await;
        }
        tokio::pin!(call);
        let mut tick = tokio::time::interval(PROGRESS_STEP);
        loop {
            tokio::select! {
                answer = &mut call => return answer,
                _ = tick.tick() => self.set(counter.load(Ordering::Relaxed)),
            }
        }
    }

    /// The text of the line.
    #[allow(clippy::cast_precision_loss)]
    fn line(&self, now: Instant) -> String {
        let secs = (now - self.start).as_secs_f64();
        let rate = if secs > 0.0 {
            (self.done as f64 / secs) as u64
        } else {
            0
        };
        self.cat.get3(
            "msg-clipboard-progress",
            "bytes",
            &format!("{}/{}", self.done, self.total),
            "rate",
            &rate.to_string(),
            "secs",
            &format!("{secs:.1}"),
        )
    }

    /// Draw the line in place. The erase clears the tail of a longer
    /// line.
    fn draw(&mut self, now: Instant) {
        if !self.shown {
            return;
        }
        self.drawn = Some(now);
        let line = self.line(now);
        if let Some(out) = self.out.as_mut() {
            let _ = write!(out, "\r{line}\x1b[K");
            let _ = out.flush();
        }
    }

    /// Draw the last state and end the line.
    ///
    /// An error text that follows then starts on a line of its own.
    fn finish(&mut self) {
        if self.drawn.is_some() {
            self.draw(Instant::now());
            if let Some(out) = self.out.as_mut() {
                let _ = writeln!(out);
            }
        }
        self.shown = false;
    }
}

/// Print one failure of this command and return its exit code.
///
/// A failure that names the Point gets the source of the Point as a
/// second line. A Service that stops under the command carries its own
/// code.
pub fn report(cat: &Catalog, point: &ResolvedPoint, error: &ClientError) -> i32 {
    let _ = std::io::stdout().flush();
    eprint_line(format!(
        "{}: {}",
        cat.error_prefix(),
        cat.render_client_error(error)
    ));
    point.print_error_note(cat, error);
    match error {
        ClientError::ServiceStopped => EXIT_CODE_STOPPED,
        _ => EXIT_CODE_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Empty input, bad UTF-8, text, and a PNG file each get their form.
    ///
    /// Falsification: drop the UTF-8 check in `item_of`. The bad bytes
    /// assertion goes RED.
    #[test]
    fn inputs_get_their_forms() {
        assert!(matches!(item_of(Vec::new(), true), Err(InputError::Empty)));
        assert!(matches!(
            item_of(vec![0xff, 0xfe], true),
            Err(InputError::NotText)
        ));
        let text = item_of("héllo".as_bytes().to_vec(), false).expect("text");
        assert_eq!(text.kind, "text");
        let mut png = PNG_SIGNATURE.to_vec();
        png.push(0xff);
        assert_eq!(item_of(png.clone(), true).expect("png").kind, "image");
        // Only a file may carry an image.
        assert!(matches!(item_of(png, false), Err(InputError::NotText)));
    }

    /// A large item draws its progress line and ends it. A small item
    /// draws nothing.
    ///
    /// Falsification: show the line for every item in
    /// `Progress::start`. The small item then draws, and the last
    /// assertion goes RED.
    #[test]
    fn a_large_item_draws_its_progress() {
        let cat = Catalog::load(&["en".parse().expect("a language tag")]);
        let total = 2 * PROGRESS_FLOOR;
        let mut screen = Vec::new();
        {
            let mut progress = Progress::to(&cat, Some(&mut screen));
            progress.start(total);
            progress.add(usize::try_from(PROGRESS_FLOOR).expect("a size"));
            progress.add(usize::try_from(PROGRESS_FLOOR).expect("a size"));
            progress.finish();
        }
        let text = String::from_utf8(screen).expect("UTF-8 text");
        assert!(text.starts_with('\r'), "{text:?}");
        assert!(text.contains(&format!("{total}/{total} bytes")), "{text:?}");
        assert!(text.ends_with('\n'), "{text:?}");

        let mut quiet = Vec::new();
        {
            let mut progress = Progress::to(&cat, Some(&mut quiet));
            progress.start(PROGRESS_FLOOR - 1);
            progress.add(1000);
            progress.finish();
        }
        assert!(quiet.is_empty(), "{:?}", String::from_utf8_lossy(&quiet));
    }

    /// A file of another image format gives `not_png`. The same bytes
    /// on the standard input give `not_text`. A file of other bytes that
    /// are no UTF-8 gives `not_text` too.
    ///
    /// Falsification: give `NotText` for every input in `item_of`. The
    /// first assertion goes RED.
    #[test]
    fn a_file_of_another_image_format_is_no_png() {
        let jpeg = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10];
        assert!(matches!(
            item_of(jpeg.clone(), true),
            Err(InputError::NotPng)
        ));
        let mut heic = vec![0, 0, 0, 0x18];
        heic.extend_from_slice(b"ftypheic\xff");
        assert!(matches!(item_of(heic, true), Err(InputError::NotPng)));
        let mut webp = b"RIFF\xff\0\0\0WEBP".to_vec();
        webp.push(0xff);
        assert!(matches!(item_of(webp, true), Err(InputError::NotPng)));
        assert!(matches!(item_of(jpeg, false), Err(InputError::NotText)));
        assert!(matches!(
            item_of(vec![0x00, 0xff, 0xd8], true),
            Err(InputError::NotText)
        ));
    }

    /// A GIF and a BMP whose bytes are valid UTF-8 still give `not_png`.
    /// A text that starts with `BM` stays text.
    ///
    /// Falsification: check UTF-8 before the image signatures in
    /// `item_of`. The GIF assertion goes RED. Take every `BM` start as a
    /// BMP in `is_bmp`. The text assertion goes RED.
    #[test]
    fn image_signatures_come_before_the_text_check() {
        // An unchanged GIF header of a 1x1 image with its trailer.
        let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec();
        assert!(std::str::from_utf8(&gif).is_ok(), "the GIF is valid UTF-8");
        assert!(matches!(item_of(gif, true), Err(InputError::NotPng)));
        // A 2x2 black BMP of 70 bytes: the file and DIB headers first.
        // Two rows of 6 bytes follow, each with 2 bytes of padding.
        let mut bmp = b"BM\x46\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00".to_vec();
        bmp.extend_from_slice(b"\x28\x00\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00");
        bmp.extend_from_slice(b"\x01\x00\x18\x00\x00\x00\x00\x00\x10\x00\x00\x00");
        bmp.extend_from_slice(&[0; 16]);
        bmp.extend_from_slice(&[0; 16]);
        assert_eq!(bmp.len(), 70);
        assert!(std::str::from_utf8(&bmp).is_ok(), "the BMP is valid UTF-8");
        assert!(matches!(item_of(bmp, true), Err(InputError::NotPng)));
        let text = item_of(b"BMW makes cars.".to_vec(), true).expect("a text");
        assert_eq!(text.kind, "text");
    }

    /// The strict BMP rule needs the file length in the size field. A
    /// BMP whose size field is wrong is therefore no BMP. Its bytes then
    /// meet the text check. Bytes that are no UTF-8 give `not_text`.
    /// Bytes below 0x80 go as text. The same bytes with the right size
    /// field give `not_png`.
    ///
    /// Falsification: drop the size check in `is_bmp`. The wrong size
    /// field then gives `not_png`, and the case goes RED.
    #[test]
    fn a_bmp_with_a_wrong_size_field_is_no_bmp() {
        let bmp = |size: u8, pixel: u8| {
            let mut bmp = b"BM".to_vec();
            bmp.extend_from_slice(&[size, 0, 0, 0, 0, 0, 0, 0, 0x36, 0, 0, 0]);
            bmp.extend_from_slice(&[0x28; 40]);
            bmp.extend_from_slice(&[pixel; 16]);
            bmp
        };
        assert_eq!(bmp(70, 0).len(), 70);
        assert!(matches!(
            item_of(bmp(70, 0xff), true),
            Err(InputError::NotPng)
        ));
        assert!(matches!(
            item_of(bmp(71, 0xff), true),
            Err(InputError::NotText)
        ));
        let text = item_of(bmp(71, 0x20), true).expect("bytes below 0x80 go as text");
        assert_eq!(text.kind, "text");
    }

    /// A received image must start with the PNG signature.
    ///
    /// Falsification: pass every image in `checked_image`. The JPEG
    /// assertion goes RED.
    #[test]
    fn a_received_image_must_be_a_png() {
        let mut png = PNG_SIGNATURE.to_vec();
        png.push(0);
        assert!(checked_image(&png).is_ok());
        assert!(matches!(
            checked_image(&[0xff, 0xd8, 0xff, 0xe0]),
            Err(ClientError::IpcError(error)) if error.code == ERR_NOT_PNG
        ));
    }

    /// A large text splits into bounded chunks and one end.
    #[test]
    fn inputs_split_into_bounded_chunks() {
        let data = vec![b'a'; CLIPBOARD_CHUNK_LIMIT * 2 + 1];
        let inputs = set_inputs(&data).expect("inputs");
        assert_eq!(inputs.len(), 4);
        let mut joined = Vec::new();
        for body in &inputs[..3] {
            let Ok(ClipboardInput::Chunk { data }) = decode_body(body) else {
                panic!("a chunk");
            };
            assert!(data.len() <= CLIPBOARD_CHUNK_LIMIT);
            joined.extend(data);
        }
        assert_eq!(joined, data);
        assert!(matches!(
            decode_body(&inputs[3]),
            Ok(ClipboardInput::End { sha256 }) if sha256 == Sha256::digest(&data).to_vec()
        ));
    }
}
