//! Key storage trait and file-based backend.
//!
//! The `KeyStore` trait loads, creates, or stores a `DeviceIdentity`. The
//! `FileKeyStore` backend stores one identity file with atomic writes and
//! strict permissions.

use crate::device_id::DeviceId;
use data_encoding::{BASE32_NOPAD, BASE64};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// Expected Unix permission mode for the identity directory.
const DIR_MODE: u32 = 0o700;

/// Expected Unix permission mode for the identity file.
const FILE_MODE: u32 = 0o600;

/// Name of the identity subdirectory inside the data directory.
const IDENTITY_DIR: &str = "identity";

/// Name of the identity file inside the identity directory.
const IDENTITY_FILE: &str = "identity.toml";

/// Name of the trust file. When this file exists, the service refuses to create
/// a new identity.
const TRUST_FILE: &str = "trust.json";

/// Name of the advisory lock file used to serialize concurrent creates.
const LOCK_FILE: &str = ".identity.lock";

/// macOS extended attribute for Time Machine exclusion.
#[cfg(target_os = "macos")]
const TM_EXCLUDE_ATTR: &str = "com.apple.metadata:com_apple_backup_excludeItem";

/// Binary plist encoding of the string "com.apple.backupd".
/// Time Machine (backupd) expects this format for the exclusion attribute.
#[cfg(target_os = "macos")]
const TM_EXCLUDE_VALUE: &[u8] = &[
    0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, // bplist00
    0x5f, 0x10, 0x11, // CFString marker, length 17
    0x63, 0x6f, 0x6d, 0x2e, 0x61, 0x70, 0x70, 0x6c, 0x65, 0x2e, // com.apple.
    0x62, 0x61, 0x63, 0x6b, 0x75, 0x70, 0x64, // backupd
    0x08, // offset table offset
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, // offset table
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // trailer: num objects
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // trailer: top object
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c, // trailer: offset table offset
];

/// Errors from key storage operations.
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    /// An I/O operation failed.
    #[error("{context}: {source}")]
    Io {
        /// What the operation tried to do.
        context: String,
        /// The underlying I/O error.
        source: std::io::Error,
    },

    /// The identity file has invalid content.
    #[error("the identity file is corrupt: {path}: {detail}")]
    CorruptIdentity {
        /// Path to the corrupt file.
        path: PathBuf,
        /// What is wrong.
        detail: String,
    },

    /// The key file is missing but trust.json exists. The service must not
    /// create a new key pair.
    #[error(
        "the key file is missing: {path}. A trust file exists, so the service \
         will not create a new identity. Restore the key file or remove the \
         trust file to start fresh."
    )]
    MissingKeyWithTrust {
        /// Path to the missing key file.
        path: PathBuf,
    },

    /// The key file has group or other access.
    #[error(
        "the key file {path} has mode {actual:04o}; group and other access \
         must be removed. Run: chmod go= {path}"
    )]
    LoosePermissions {
        /// Path to the file.
        path: PathBuf,
        /// The actual mode bits.
        actual: u32,
    },

    /// The identity directory has group or other access.
    #[error(
        "the identity directory {path} has mode {actual:04o}; group and other \
         access must be removed. Run: chmod go= {path}"
    )]
    LooseDirPermissions {
        /// Path to the directory.
        path: PathBuf,
        /// The actual mode bits.
        actual: u32,
    },

    /// The identity file already exists. Creating a new identity would destroy
    /// the existing one.
    #[error("the identity file already exists: {path}")]
    IdentityExists {
        /// Path to the existing file.
        path: PathBuf,
    },
}

/// A device identity: the key pair, the derived Device ID, and metadata.
pub struct DeviceIdentity {
    secret: Zeroizing<[u8; 32]>,
    public_key: [u8; 32],
    device_id: DeviceId,
    display_name: String,
    created_unix: u64,
}

impl DeviceIdentity {
    /// The derived Device ID.
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// The display name.
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The raw public key bytes.
    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// The public key as a lowercase base32 string (no padding).
    pub fn public_key_base32(&self) -> String {
        BASE32_NOPAD.encode(&self.public_key).to_ascii_lowercase()
    }

    /// The creation time as a Unix timestamp.
    pub fn created_unix(&self) -> u64 {
        self.created_unix
    }

    /// The raw secret key bytes. Use only for cryptographic operations inside
    /// the secure channel. Never log or display these bytes.
    pub fn secret_key_bytes(&self) -> &[u8; 32] {
        &self.secret
    }
}

// Redact the secret key from Debug output.
impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id)
            .field("display_name", &self.display_name)
            .field("created_unix", &self.created_unix)
            .finish_non_exhaustive()
    }
}

/// Trait for loading, creating, and storing a device identity.
///
/// Implementations store the private key. A backend change must keep the same
/// key bytes so that the Device ID stays the same.
pub trait KeyStore {
    /// Load the stored identity. Return `None` when no identity exists yet.
    fn load(&self) -> Result<Option<DeviceIdentity>, KeyStoreError>;

    /// Create a new identity. When `display_name` is `None`, the backend
    /// chooses a default (the short Device ID). The call must fail when an
    /// identity file already exists.
    fn create(&self, display_name: Option<&str>) -> Result<DeviceIdentity, KeyStoreError>;

    /// Write an existing identity to the store. This is the import path for a
    /// future Keychain or TPM migration.
    fn store(&self, identity: &DeviceIdentity) -> Result<(), KeyStoreError>;
}

/// A hostname provider. Production code uses the real hostname; tests inject a
/// fake.
pub trait HostnameProvider {
    /// Return the hostname or `None` when it cannot be read.
    fn hostname(&self) -> Option<String>;
}

/// The real hostname provider that reads the system hostname.
pub struct SystemHostname;

impl HostnameProvider for SystemHostname {
    fn hostname(&self) -> Option<String> {
        hostname::get().ok().and_then(|h| h.into_string().ok())
    }
}

/// File-based key store backend.
///
/// Stores one identity file at `<data_dir>/identity/identity.toml` with
/// 0600 permissions. The identity directory gets 0700 permissions.
pub struct FileKeyStore {
    data_dir: PathBuf,
}

impl FileKeyStore {
    /// Create a new file key store for the given data directory.
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    /// Return the path to the identity directory.
    pub fn identity_dir(&self) -> PathBuf {
        self.data_dir.join(IDENTITY_DIR)
    }

    /// Return the path to the identity file.
    pub fn identity_file(&self) -> PathBuf {
        self.identity_dir().join(IDENTITY_FILE)
    }

    /// Return the path to the trust file.
    pub fn trust_file(&self) -> PathBuf {
        self.data_dir.join(TRUST_FILE)
    }

    /// Check whether a broken-identity condition exists.
    ///
    /// Call this before `load_or_create` in the service startup path. The
    /// method returns an error when:
    /// - The key file is missing but trust.json exists.
    /// - The key file exists but trust.json exists and the key is corrupt.
    /// - The key file has group or other access.
    /// - The identity directory has group or other access (only checked when
    ///   a key file exists; an empty directory is repaired by `create`).
    pub fn check_integrity(&self) -> Result<(), KeyStoreError> {
        let id_file = self.identity_file();
        let trust = self.trust_file();

        // Trust file present, key file absent.
        if trust.exists() && !id_file.exists() {
            return Err(KeyStoreError::MissingKeyWithTrust { path: id_file });
        }

        // Check file permissions only when the file exists.
        if id_file.exists() {
            self.check_file_permissions(&id_file)?;
        }

        // Check directory permissions only when a key file exists. An empty
        // directory with wrong permissions is repaired by create().
        let id_dir = self.identity_dir();
        if id_dir.exists() && id_file.exists() {
            self.check_dir_permissions(&id_dir)?;
        }

        // Trust file present, key file exists but corrupt: detect early.
        if trust.exists() && id_file.exists() {
            self.load()?;
        }

        Ok(())
    }

    /// Load or create the identity. This is the main entry point for service
    /// startup. The caller must run `check_integrity` first.
    ///
    /// An exclusive file lock serializes concurrent callers. The loser of a
    /// create race loads the winner's identity.
    pub fn load_or_create(
        &self,
        hostname_provider: &dyn HostnameProvider,
    ) -> Result<DeviceIdentity, KeyStoreError> {
        // Ensure the directory exists before locking (the lock file lives
        // inside the identity directory).
        self.ensure_identity_dir()?;

        // Acquire an exclusive lock across the load-then-create window.
        let _lock = self.acquire_lock()?;

        // Under the lock: try to load an existing identity.
        if let Some(identity) = self.load()? {
            return Ok(identity);
        }

        // No identity exists; create one.
        let name = hostname_provider.hostname();
        self.create(name.as_deref())
    }

    /// Create the identity directory with 0700 permissions and set the backup
    /// exclusion attribute (macOS only). Idempotent.
    fn ensure_identity_dir(&self) -> Result<(), KeyStoreError> {
        let id_dir = self.identity_dir();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(&id_dir)
            .map_err(|e| KeyStoreError::Io {
                context: format!("create directory {}", id_dir.display()),
                source: e,
            })?;

        // Repair permissions on a pre-existing directory (e.g. created by
        // another tool with 0755).
        fs::set_permissions(&id_dir, fs::Permissions::from_mode(DIR_MODE)).map_err(|e| {
            KeyStoreError::Io {
                context: format!("set permissions on {}", id_dir.display()),
                source: e,
            }
        })?;

        Self::set_backup_exclusion(&id_dir)?;
        Ok(())
    }

    /// Acquire an exclusive advisory lock inside the identity directory.
    /// The lock is released when the returned `File` is dropped.
    fn acquire_lock(&self) -> Result<fs::File, KeyStoreError> {
        let lock_path = self.identity_dir().join(LOCK_FILE);
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .mode(FILE_MODE)
            .open(&lock_path)
            .map_err(|e| KeyStoreError::Io {
                context: format!("open lock file {}", lock_path.display()),
                source: e,
            })?;
        lock_file.lock().map_err(|e| KeyStoreError::Io {
            context: format!("acquire lock on {}", lock_path.display()),
            source: e,
        })?;
        Ok(lock_file)
    }

    /// Reject the file when group or other bits are set.
    fn check_file_permissions(&self, path: &Path) -> Result<(), KeyStoreError> {
        let meta = fs::metadata(path).map_err(|e| KeyStoreError::Io {
            context: format!("read metadata of {}", path.display()),
            source: e,
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeyStoreError::LoosePermissions {
                path: path.to_path_buf(),
                actual: mode,
            });
        }
        Ok(())
    }

    /// Reject the directory when group or other bits are set.
    fn check_dir_permissions(&self, path: &Path) -> Result<(), KeyStoreError> {
        let meta = fs::metadata(path).map_err(|e| KeyStoreError::Io {
            context: format!("read metadata of {}", path.display()),
            source: e,
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeyStoreError::LooseDirPermissions {
                path: path.to_path_buf(),
                actual: mode,
            });
        }
        Ok(())
    }

    /// Write `content` to `target` atomically via a unique temp file.
    /// On any failure the temp file is removed (it may hold live key material).
    fn atomic_write(&self, content: &[u8], target: &Path) -> Result<(), KeyStoreError> {
        let id_dir = self.identity_dir();

        // Build a temp name with the PID and 4 random bytes (hex) to avoid
        // wedging after a crash followed by PID reuse.
        let mut rand_bytes = [0u8; 4];
        getrandom::fill(&mut rand_bytes).map_err(|e| KeyStoreError::Io {
            context: "generate random bytes for temp file name".to_string(),
            source: std::io::Error::other(e),
        })?;
        let rand_hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let temp_path = id_dir.join(format!(
            ".identity.toml.{}.{rand_hex}.tmp",
            std::process::id()
        ));

        // Remove a stale temp file left by a previous crash. The exclusive
        // lock is already held, so no other writer can own this path.
        let _ = fs::remove_file(&temp_path);

        let mut temp = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&temp_path)
            .map_err(|e| KeyStoreError::Io {
                context: format!("create temp file {}", temp_path.display()),
                source: e,
            })?;

        if let Err(e) = temp.write_all(content) {
            let _ = fs::remove_file(&temp_path);
            return Err(KeyStoreError::Io {
                context: format!("write to {}", temp_path.display()),
                source: e,
            });
        }

        if let Err(e) = temp.sync_all() {
            let _ = fs::remove_file(&temp_path);
            return Err(KeyStoreError::Io {
                context: format!("fsync {}", temp_path.display()),
                source: e,
            });
        }
        drop(temp);

        if let Err(e) = fs::rename(&temp_path, target) {
            let _ = fs::remove_file(&temp_path);
            return Err(KeyStoreError::Io {
                context: format!("rename {} to {}", temp_path.display(), target.display()),
                source: e,
            });
        }

        // Fsync the directory so the new directory entry survives a power
        // loss. This file is unrecoverable by design.
        fs::File::open(&id_dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| KeyStoreError::Io {
                context: format!("fsync directory {}", id_dir.display()),
                source: e,
            })?;

        Ok(())
    }

    /// Set the Time Machine exclusion attribute on the identity directory.
    /// This is a no-op on non-macOS platforms.
    ///
    /// Returns `Ok` when the filesystem does not support extended attributes
    /// (ENOTSUP). Backup exclusion is defense-in-depth; it must not deny
    /// service on exFAT, SMB, or NFS volumes.
    #[cfg(target_os = "macos")]
    fn set_backup_exclusion(dir: &Path) -> Result<(), KeyStoreError> {
        match xattr::set(dir, TM_EXCLUDE_ATTR, TM_EXCLUDE_VALUE) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(()),
            Err(e) => Err(KeyStoreError::Io {
                context: format!("set backup exclusion on {}", dir.display()),
                source: e,
            }),
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn set_backup_exclusion(_dir: &Path) -> Result<(), KeyStoreError> {
        Ok(())
    }
}

/// Compute a safe detail string for a TOML parse error.
///
/// Never includes the raw error message (which may echo the file content,
/// including the base64 private key). Reports at most the line and column.
fn toml_error_detail(content: &str, err: &toml::de::Error) -> String {
    if let Some(span) = err.span() {
        let byte_offset = span.start.min(content.len());
        let prefix = content.get(..byte_offset).unwrap_or("");
        let line = prefix.chars().filter(|&c| c == '\n').count() + 1;
        // Compute the column in characters, not bytes.
        let last_line = match prefix.rfind('\n') {
            Some(nl) => &prefix[nl + 1..],
            None => prefix,
        };
        let col = last_line.chars().count() + 1;
        format!("the file is not valid TOML (line {line}, column {col})")
    } else {
        "the file is not valid TOML".to_string()
    }
}

/// On-disk TOML schema for the identity file.
#[derive(Serialize, Deserialize)]
struct IdentityFile {
    schema_version: u32,
    private_key: String,
    display_name: String,
    created_unix: u64,
}

/// Zeroize the private key field when the struct is dropped.
impl Drop for IdentityFile {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

impl KeyStore for FileKeyStore {
    fn load(&self) -> Result<Option<DeviceIdentity>, KeyStoreError> {
        let path = self.identity_file();
        if !path.exists() {
            return Ok(None);
        }

        // Check permissions before reading.
        self.check_file_permissions(&path)?;

        // Wrap the file content in Zeroizing so it is cleared on drop.
        let content = Zeroizing::new(fs::read_to_string(&path).map_err(|e| KeyStoreError::Io {
            context: format!("read {}", path.display()),
            source: e,
        })?);

        let file: IdentityFile =
            toml::from_str(&content).map_err(|e| KeyStoreError::CorruptIdentity {
                path: path.clone(),
                detail: toml_error_detail(&content, &e),
            })?;

        if file.schema_version != 1 {
            return Err(KeyStoreError::CorruptIdentity {
                path,
                detail: format!("unsupported schema version {}", file.schema_version),
            });
        }

        // Wrap the decoded bytes in Zeroizing.
        let secret_bytes =
            Zeroizing::new(BASE64.decode(file.private_key.as_bytes()).map_err(|e| {
                KeyStoreError::CorruptIdentity {
                    path: path.clone(),
                    detail: format!("private key base64 is invalid: {e}"),
                }
            })?);

        if secret_bytes.len() != 32 {
            return Err(KeyStoreError::CorruptIdentity {
                path,
                detail: format!("private key is {} bytes; expected 32", secret_bytes.len()),
            });
        }

        let mut secret_arr = Zeroizing::new([0u8; 32]);
        secret_arr.copy_from_slice(&secret_bytes);

        let static_secret = StaticSecret::from(*secret_arr);
        let public = PublicKey::from(&static_secret);
        let public_bytes = public.to_bytes();
        let device_id = DeviceId::from_public_key(&public_bytes);

        Ok(Some(DeviceIdentity {
            secret: secret_arr,
            public_key: public_bytes,
            device_id,
            display_name: file.display_name.clone(),
            created_unix: file.created_unix,
        }))
        // `file` is dropped here; its private_key field is zeroized.
        // `content` and `secret_bytes` are zeroized by Zeroizing.
    }

    fn create(&self, display_name: Option<&str>) -> Result<DeviceIdentity, KeyStoreError> {
        self.ensure_identity_dir()?;

        // Refuse to overwrite an existing identity.
        let id_file = self.identity_file();
        if id_file.exists() {
            return Err(KeyStoreError::IdentityExists { path: id_file });
        }

        // Generate the key pair.
        let mut secret_arr = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *secret_arr).map_err(|e| KeyStoreError::Io {
            context: "generate random key bytes".to_string(),
            source: std::io::Error::other(e),
        })?;

        let static_secret = StaticSecret::from(*secret_arr);
        let public = PublicKey::from(&static_secret);
        let public_bytes = public.to_bytes();

        let device_id = DeviceId::from_public_key(&public_bytes);

        // Use the provided name, or fall back to the short Device ID.
        let final_name = match display_name {
            Some(name) if !name.is_empty() => name.to_string(),
            _ => device_id.short(),
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let file = IdentityFile {
            schema_version: 1,
            private_key: BASE64.encode(&*secret_arr),
            display_name: final_name.clone(),
            created_unix: now,
        };

        // Wrap the serialized TOML in Zeroizing (it contains the base64 key).
        let content =
            Zeroizing::new(
                toml::to_string_pretty(&file).map_err(|e| KeyStoreError::Io {
                    context: "serialize identity".to_string(),
                    source: std::io::Error::other(e),
                })?,
            );
        // `file` dropped here; private_key zeroized by Drop impl.

        self.atomic_write(content.as_bytes(), &id_file)?;
        // `content` zeroized by Zeroizing on drop.

        Ok(DeviceIdentity {
            secret: secret_arr,
            public_key: public_bytes,
            device_id,
            display_name: final_name,
            created_unix: now,
        })
    }

    fn store(&self, identity: &DeviceIdentity) -> Result<(), KeyStoreError> {
        self.ensure_identity_dir()?;

        let file = IdentityFile {
            schema_version: 1,
            private_key: BASE64.encode(identity.secret_key_bytes()),
            display_name: identity.display_name().to_string(),
            created_unix: identity.created_unix(),
        };

        let content =
            Zeroizing::new(
                toml::to_string_pretty(&file).map_err(|e| KeyStoreError::Io {
                    context: "serialize identity".to_string(),
                    source: std::io::Error::other(e),
                })?,
            );

        self.atomic_write(content.as_bytes(), &self.identity_file())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// File mode is 0600 and directory mode is 0700 after creation.
    #[test]
    fn sets_unix_permissions() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store.create(Some("test-device")).unwrap();

        let dir_meta = fs::metadata(store.identity_dir()).unwrap();
        let dir_mode = dir_meta.permissions().mode() & 0o777;
        assert_eq!(dir_mode, DIR_MODE, "directory must be 0700");

        let file_meta = fs::metadata(store.identity_file()).unwrap();
        let file_mode = file_meta.permissions().mode() & 0o777;
        assert_eq!(file_mode, FILE_MODE, "file must be 0600");
    }

    /// Default display name equals the hostname; fallback is the short ID.
    #[test]
    fn default_name_hostname() {
        struct FakeHostname(Option<String>);
        impl HostnameProvider for FakeHostname {
            fn hostname(&self) -> Option<String> {
                self.0.clone()
            }
        }

        // With a readable hostname.
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let identity = store
            .load_or_create(&FakeHostname(Some("myhost".to_string())))
            .unwrap();
        assert_eq!(identity.display_name(), "myhost");

        // With an unreadable hostname: the name falls back to the short Device ID.
        let tmp2 = TempDir::new().unwrap();
        let store2 = FileKeyStore::new(tmp2.path().to_path_buf());
        let identity2 = store2.load_or_create(&FakeHostname(None)).unwrap();
        assert_eq!(
            identity2.display_name(),
            identity2.device_id().short(),
            "fallback name must be the short Device ID"
        );
    }

    /// Roundtrip: create then load produces the same identity.
    #[test]
    fn roundtrip() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let created = store.create(Some("roundtrip-host")).unwrap();
        let loaded = store.load().unwrap().expect("identity must exist");

        assert_eq!(created.device_id(), loaded.device_id());
        assert_eq!(created.public_key_bytes(), loaded.public_key_bytes());
        assert_eq!(created.display_name(), loaded.display_name());
        assert_eq!(created.created_unix(), loaded.created_unix());
    }

    /// Backup exclusion on macOS uses the correct binary plist.
    #[cfg(target_os = "macos")]
    #[test]
    fn sets_backup_exclusion() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store.create(Some("tm-test")).unwrap();

        // Host-independent check: read the xattr back and compare with the
        // expected binary plist constant.
        let value = xattr::get(store.identity_dir(), TM_EXCLUDE_ATTR)
            .expect("xattr::get must succeed")
            .expect("the exclusion attribute must exist");
        assert_eq!(
            value, TM_EXCLUDE_VALUE,
            "xattr value must match TM_EXCLUDE_VALUE"
        );

        // Use tmutil to verify the exclusion, as the acceptance plan requires.
        let output = std::process::Command::new("tmutil")
            .args(["isexcluded", &store.identity_dir().display().to_string()])
            .output()
            .expect("tmutil must be available on macOS");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("[Excluded]"),
            "tmutil must report the directory as excluded, got: {stdout}"
        );
    }

    /// `create` fails when the identity file already exists.
    #[test]
    fn create_refuses_existing() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store.create(Some("first")).unwrap();

        let err = store
            .create(Some("second"))
            .expect_err("second create must fail");
        assert!(
            matches!(err, KeyStoreError::IdentityExists { .. }),
            "error must be IdentityExists, got: {err:?}"
        );
    }

    /// `store` writes an existing identity to disk.
    #[test]
    fn store_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let created = store.create(Some("store-test")).unwrap();

        // Overwrite with store and verify the roundtrip.
        store.store(&created).unwrap();
        let loaded = store.load().unwrap().expect("identity must exist");

        assert_eq!(created.device_id(), loaded.device_id());
        assert_eq!(created.public_key_bytes(), loaded.public_key_bytes());
        assert_eq!(created.display_name(), loaded.display_name());
        assert_eq!(created.created_unix(), loaded.created_unix());
    }

    /// Permission check rejects group or other access, accepts owner-only modes.
    #[test]
    fn permission_check_rejects_group_other() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store.create(Some("perm-test")).unwrap();

        let id_file = store.identity_file();

        // 0400 (owner read-only): allowed, no group/other access.
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(
            store.check_file_permissions(&id_file).is_ok(),
            "0400 must be accepted"
        );

        // 0644 (group and other read): rejected.
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            store.check_file_permissions(&id_file).is_err(),
            "0644 must be rejected"
        );

        // Restore for cleanup.
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// An empty directory at 0755 does not block the first start.
    #[test]
    fn empty_dir_with_wrong_mode_does_not_block() {
        let tmp = TempDir::new().unwrap();
        let id_dir = tmp.path().join(IDENTITY_DIR);
        fs::create_dir_all(&id_dir).unwrap();
        fs::set_permissions(&id_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let store = FileKeyStore::new(tmp.path().to_path_buf());

        // check_integrity must pass (no key file, so dir mode is not checked).
        store
            .check_integrity()
            .expect("check_integrity must pass for an empty directory");

        // load_or_create must succeed and repair the directory mode.
        struct FakeHostname;
        impl HostnameProvider for FakeHostname {
            fn hostname(&self) -> Option<String> {
                Some("test".to_string())
            }
        }

        store
            .load_or_create(&FakeHostname)
            .expect("load_or_create must succeed");

        let mode = fs::metadata(&id_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, DIR_MODE, "directory mode must be repaired to 0700");
    }

    /// Directory at 0755 WITH a key file present triggers a refusal that names
    /// the directory.
    #[test]
    fn loose_dir_permissions_refused_with_key() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store.create(Some("dir-perm-test")).unwrap();

        // Loosen the directory permissions after the key file exists.
        let id_dir = store.identity_dir();
        fs::set_permissions(&id_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let err = store
            .check_integrity()
            .expect_err("check_integrity must fail for a loose directory");
        match err {
            KeyStoreError::LooseDirPermissions { ref path, actual } => {
                assert_eq!(path, &id_dir, "error must name the identity directory");
                assert_eq!(actual, 0o755, "error must report the actual mode");
            }
            other => panic!("expected LooseDirPermissions, got: {other:?}"),
        }

        // Restore for cleanup.
        fs::set_permissions(&id_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// The `toml_error_detail` sanitizer must not include key material
    /// from the corrupt file content in the error detail. A file whose
    /// content contains a known key-like byte pattern must produce an
    /// error that does not echo that pattern.
    ///
    /// Falsification: make `toml_error_detail` append the file content
    /// to the detail string -> this test fails (RED).
    #[test]
    fn corrupt_identity_does_not_leak_key() {
        // Build a corrupt identity file that contains a known key-like
        // pattern. The base64 of a 32-byte key is 44 characters.
        let fake_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let corrupt = format!(
            "schema_version = 1\nprivate_key = \"{fake_key}\"\n\
             display_name = 42\ncreated_unix = \"not a number\""
        );

        // Simulate the toml parse error.
        let err = match toml::from_str::<super::IdentityFile>(&corrupt) {
            Ok(_) => panic!("corrupt identity must fail to parse"),
            Err(e) => e,
        };
        let detail = toml_error_detail(&corrupt, &err);

        // The detail must not contain the fake key.
        assert!(
            !detail.contains(fake_key),
            "error detail must not leak key material, got: {detail}"
        );
        // The detail must contain a useful location.
        assert!(
            detail.contains("line") || detail.contains("not valid TOML"),
            "error detail must contain a location or a description, got: {detail}"
        );
    }

    /// Eight threads with their own `FileKeyStore` on one shared directory all
    /// call `load_or_create`. Exactly one identity must exist at the end, and
    /// every thread must see the same Device ID.
    #[test]
    fn concurrent_load_or_create() {
        use std::collections::HashSet;
        use std::sync::{Arc, Barrier};

        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let barrier = Arc::new(Barrier::new(8));

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let d = dir.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    struct FakeHostname;
                    impl HostnameProvider for FakeHostname {
                        fn hostname(&self) -> Option<String> {
                            Some("concurrent".to_string())
                        }
                    }
                    let store = FileKeyStore::new(d);
                    b.wait();
                    store
                        .load_or_create(&FakeHostname)
                        .expect("load_or_create must succeed")
                        .device_id()
                        .full()
                })
            })
            .collect();

        let ids: HashSet<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();

        assert_eq!(ids.len(), 1, "all threads must see the same Device ID");

        // Exactly one identity file must exist.
        let entries: Vec<_> = fs::read_dir(dir.join(IDENTITY_DIR))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name() == IDENTITY_FILE)
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "exactly one identity file must exist after the race"
        );
    }
}
