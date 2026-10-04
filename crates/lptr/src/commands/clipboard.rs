//! The clipboard command of the CLI.
//!
//! `clipboard get` prints the clipboard text of a Point to the standard
//! output, byte for byte, with no added newline. With `--json` it prints
//! one object with the sequence, the origin, the types, the marks, and
//! the text. The command checks the hash of the received bytes.
//!
//! `clipboard set` writes a text to the clipboard of a Point. The text
//! comes from the command line, from the standard input, or from a file.
//! It must be valid UTF-8, and it must not be empty. A file that starts
//! with the PNG signature is sent as an image.

use lptr::client::{self, ClientError, StreamEnd};
use lptr::defaults::ResolvedPoint;
use lptr::i18n::Catalog;
use lptr::output::{eprint_line, print_line};
use lptr_cap_clipboard::platform::PNG_SIGNATURE;
use lptr_ipc::*;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::PathBuf;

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
    /// The input could not be read.
    Io(std::io::Error),
}

/// Read the item of a `clipboard set` from its source.
///
/// A file that starts with the PNG signature is an image. Every other
/// input is text and must be valid UTF-8.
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
    if std::str::from_utf8(&data).is_err() {
        return Err(InputError::NotText);
    }
    Ok(SetItem { kind: "text", data })
}

/// The error of a text that is not valid UTF-8.
pub fn not_text_error() -> ClientError {
    ClientError::IpcError(IpcError::simple(
        ERR_NOT_TEXT,
        clipboard_error_key(ERR_NOT_TEXT).unwrap_or("error-clipboard-not-text"),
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
    fn take(&mut self, body: &[u8]) -> Result<(), ClientError> {
        match decode_body::<ClipboardUpdate>(body) {
            Ok(ClipboardUpdate::Ready) => {}
            Ok(item @ ClipboardUpdate::Item { .. }) => self.item = Some(item),
            Ok(ClipboardUpdate::Chunk { data }) => self.data.extend_from_slice(&data),
            Ok(ClipboardUpdate::End { kind, size, sha256 }) => {
                self.end = Some((kind, size, sha256));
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

/// Read the clipboard text of a Point and return the exit code.
pub async fn run_get(
    cat: &Catalog,
    data_dir: &std::path::Path,
    point: &ResolvedPoint,
    network: Option<String>,
    json: bool,
) -> i32 {
    let params = match encode_body(&ClipboardGetParams {
        point: point.value.clone(),
        network,
        want: "text".to_string(),
    }) {
        Ok(params) => params,
        Err(error) => return report(cat, point, &ClientError::Protocol(error.to_string())),
    };
    let mut received = Received::default();
    let end = client::call_stream(
        data_dir,
        CMD_CLIPBOARD_GET,
        &params,
        |body| received.take(body),
        None,
    )
    .await;
    match end {
        Ok(StreamEnd::Final(_)) => {}
        Ok(StreamEnd::Stopped) => return EXIT_CODE_ERROR,
        Err(error) => return report(cat, point, &error),
    }
    if let Err(error) = received.verified() {
        return report(cat, point, &error);
    }
    if json {
        let Ok(text) = String::from_utf8(received.data) else {
            return report(cat, point, &not_text_error());
        };
        print_line(item_json(received.item.as_ref(), &text));
    } else {
        let mut out = std::io::stdout();
        if out
            .write_all(&received.data)
            .and_then(|()| out.flush())
            .is_err()
        {
            return EXIT_CODE_ERROR;
        }
    }
    0
}

/// The JSON object of one item: the header fields and the text.
fn item_json(item: Option<&ClipboardUpdate>, text: &str) -> serde_json::Value {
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
    fields.insert("text".into(), text.into());
    serde_json::Value::Object(fields)
}

/// Write one item to the clipboard of a Point and return the exit code.
///
/// With `json` the command prints the sequence of the Target. Without
/// it the command prints nothing.
pub async fn run_set(
    cat: &Catalog,
    data_dir: &std::path::Path,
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
    let answer = client::call_with_inputs(data_dir, CMD_CLIPBOARD_SET, &params, inputs).await;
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
