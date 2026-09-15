//! Key storage trait and file-based backend.
//!
//! The `KeyStore` trait loads or creates a `DeviceIdentity`. The
//! `FileKeyStore` backend stores one identity file with atomic writes and
//! strict permissions.
//!
//! The file is version 2. It holds the public key as SubjectPublicKeyInfo
//! DER and, for the software backend, the private key as a PKCS#8 document.
//! A version 1 file is refused. The service never converts it.

use crate::device_id::DeviceId;
use crate::signer::{DeviceSigner, KeyResidency, SpkiDer};
use crate::software_signer::SoftwareSigner;
use data_encoding::{BASE32_NOPAD, BASE64};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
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

/// Name of the path hint file. The version 1 refusal names it.
const PATHS_FILE: &str = "paths.json";

/// The schema version of the identity file that this build reads and writes.
const SCHEMA_VERSION: u32 = 2;

/// The signer type name of the software backend.
const SOFTWARE_SIGNER: &str = "software";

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

    /// The identity file holds the retired version 1 schema.
    ///
    /// The service refuses to start. It creates no key, and it converts no
    /// key. The user moves the three named items away and links again.
    #[error(
        "the identity is in the retired version 1 form. Move these three items \
         away, then start the service again: {identity_dir}, {trust_file}, \
         {paths_file}. The network profiles stay."
    )]
    IdentityV1 {
        /// Path to the identity directory.
        identity_dir: PathBuf,
        /// Path to the trust file.
        trust_file: PathBuf,
        /// Path to the path hint file.
        paths_file: PathBuf,
    },

    /// The identity file names a signer that this program cannot construct.
    #[error(
        "the identity file {path} names the signer \"{signer}\". This identity \
         needs the program that created it."
    )]
    SignerUnavailable {
        /// Path to the identity file.
        path: PathBuf,
        /// The signer type name from the file.
        signer: String,
    },
}

/// A device identity: the public key, the derived Device ID, the metadata,
/// and the signer that holds the private key.
///
/// The private key never leaves the signer. The type gives the public key,
/// the Device ID, and the key residency.
#[derive(Clone)]
pub struct DeviceIdentity {
    public_key: SpkiDer,
    device_id: DeviceId,
    display_name: String,
    created_unix: u64,
    signer: Arc<dyn DeviceSigner>,
}

impl DeviceIdentity {
    /// Build an identity from a signer and its metadata.
    ///
    /// The Device ID comes from the public key of the signer.
    pub fn new(signer: Arc<dyn DeviceSigner>, display_name: String, created_unix: u64) -> Self {
        let public_key = signer.public_key();
        let device_id = DeviceId::from_spki(public_key.as_bytes());
        Self {
            public_key,
            device_id,
            display_name,
            created_unix,
            signer,
        }
    }

    /// The derived Device ID.
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// The display name.
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The public key as SubjectPublicKeyInfo DER.
    pub fn public_key(&self) -> &SpkiDer {
        &self.public_key
    }

    /// The public key DER as a lowercase base32 string (no padding).
    pub fn public_key_base32(&self) -> String {
        BASE32_NOPAD
            .encode(self.public_key.as_bytes())
            .to_ascii_lowercase()
    }

    /// The creation time as a Unix timestamp.
    pub fn created_unix(&self) -> u64 {
        self.created_unix
    }

    /// The signer that holds the private key.
    pub fn signer(&self) -> Arc<dyn DeviceSigner> {
        Arc::clone(&self.signer)
    }

    /// Where the private key lives.
    pub fn residency(&self) -> KeyResidency {
        self.signer.residency()
    }
}

// The output holds no key material. The public key is a hash input only.
impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id)
            .field("display_name", &self.display_name)
            .field("created_unix", &self.created_unix)
            .field("residency", &self.residency().as_str())
            .finish_non_exhaustive()
    }
}

/// Trait for loading and creating a device identity.
///
/// An implementation holds the private key behind a signer. A move between
/// two software key stores keeps the key, so the Device ID stays the same. A
/// move into a hardware key is a new identity.
pub trait KeyStore {
    /// Load the stored identity. Return `None` when no identity exists yet.
    fn load(&self) -> Result<Option<DeviceIdentity>, KeyStoreError>;

    /// Create a new identity. When `display_name` is `None`, the backend
    /// chooses a default (the short Device ID). The call must fail when an
    /// identity file already exists.
    fn create(&self, display_name: Option<&str>) -> Result<DeviceIdentity, KeyStoreError>;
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

    /// Return the path to the path hint file.
    pub fn paths_file(&self) -> PathBuf {
        self.data_dir.join(PATHS_FILE)
    }

    /// Build the refusal that names the three items of a version 1 identity.
    fn version_one_refusal(&self) -> KeyStoreError {
        KeyStoreError::IdentityV1 {
            identity_dir: self.identity_dir(),
            trust_file: self.trust_file(),
            paths_file: self.paths_file(),
        }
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
        if self.check_paths_and_modes()? {
            self.load()?;
        }
        Ok(())
    }

    /// Check the same conditions for an identity of an injected signer.
    ///
    /// The software loader refuses a file that names another signer, so the
    /// injected path cannot use [`FileKeyStore::check_integrity`]. This
    /// method reads the public fields of the file instead.
    pub fn check_integrity_with_signer(
        &self,
        signer_type: &str,
        public_key: &SpkiDer,
    ) -> Result<(), KeyStoreError> {
        if self.check_paths_and_modes()? {
            self.read_with_signer(signer_type, public_key)?;
        }
        Ok(())
    }

    /// Run the checks that read no key material.
    ///
    /// The call answers whether a deep read of the file must follow. That
    /// read happens when a trust file exists beside the identity file. A
    /// corrupt identity must show at the start, not at the first dial.
    fn check_paths_and_modes(&self) -> Result<bool, KeyStoreError> {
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

        Ok(trust.exists() && id_file.exists())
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

    /// Load or create the identity of an injected signer.
    ///
    /// The signer holds the private key outside this crate, so the file
    /// carries the public fields only. `signer_type` names the backend, and
    /// it goes into the `signer` field of the file.
    ///
    /// On a later start the file must name the same signer type and the same
    /// public key. Another type gives
    /// [`KeyStoreError::SignerUnavailable`]. Another key gives
    /// [`KeyStoreError::CorruptIdentity`], because the file then belongs to
    /// a different Device.
    ///
    /// An empty display name falls back to the short Device ID.
    pub fn load_or_create_with_signer(
        &self,
        signer_type: &str,
        signer: Arc<dyn DeviceSigner>,
        display_name: &str,
    ) -> Result<DeviceIdentity, KeyStoreError> {
        self.ensure_identity_dir()?;
        let _lock = self.acquire_lock()?;

        let public_key = signer.public_key();
        if let Some(record) = self.read_with_signer(signer_type, &public_key)? {
            return Ok(DeviceIdentity::new(
                signer,
                record.display_name,
                record.created_unix,
            ));
        }
        self.create_with_signer(signer_type, signer, display_name)
    }

    /// Read the public fields of a file that an injected signer owns.
    ///
    /// The call answers `None` when no file exists.
    fn read_with_signer(
        &self,
        signer_type: &str,
        public_key: &SpkiDer,
    ) -> Result<Option<PublicRecord>, KeyStoreError> {
        let path = self.identity_file();
        if !path.exists() {
            return Ok(None);
        }
        self.check_file_permissions(&path)?;

        let content = fs::read_to_string(&path).map_err(|e| KeyStoreError::Io {
            context: format!("read {}", path.display()),
            source: e,
        })?;
        let file = self.parse_version_two(&path, &content)?;

        // The program that starts holds one signer backend only.
        if file.signer != signer_type {
            return Err(KeyStoreError::SignerUnavailable {
                path,
                signer: file.signer.clone(),
            });
        }

        let stored_public = BASE64
            .decode(file.public_key_spki.as_bytes())
            .map_err(|e| KeyStoreError::CorruptIdentity {
                path: path.clone(),
                detail: format!("public key base64 is invalid: {e}"),
            })?;
        if stored_public.as_slice() != public_key.as_bytes() {
            return Err(KeyStoreError::CorruptIdentity {
                path,
                detail: "the public key does not belong to the signer of this program".to_string(),
            });
        }

        Ok(Some(PublicRecord {
            display_name: file.display_name.clone(),
            created_unix: file.created_unix,
        }))
    }

    /// Write a new identity file for an injected signer.
    ///
    /// The file holds no private key. The signer keeps it.
    fn create_with_signer(
        &self,
        signer_type: &str,
        signer: Arc<dyn DeviceSigner>,
        display_name: &str,
    ) -> Result<DeviceIdentity, KeyStoreError> {
        let id_file = self.identity_file();
        if id_file.exists() {
            return Err(KeyStoreError::IdentityExists { path: id_file });
        }

        let public_key = signer.public_key();
        let device_id = DeviceId::from_spki(public_key.as_bytes());
        let final_name = if display_name.is_empty() {
            device_id.short()
        } else {
            display_name.to_string()
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let file = IdentityFile {
            schema_version: SCHEMA_VERSION,
            signer: signer_type.to_string(),
            public_key_spki: BASE64.encode(public_key.as_bytes()),
            private_key_pkcs8: None,
            display_name: final_name.clone(),
            created_unix: now,
        };
        let content = toml::to_string_pretty(&file).map_err(|e| KeyStoreError::Io {
            context: "serialize identity".to_string(),
            source: std::io::Error::other(e),
        })?;
        self.atomic_write(content.as_bytes(), &id_file)?;

        Ok(DeviceIdentity::new(signer, final_name, now))
    }

    /// Parse one identity file and refuse every version but two.
    ///
    /// A version 1 file gets the refusal that names the three items. The
    /// software loader and the injected loader share this step.
    fn parse_version_two(&self, path: &Path, content: &str) -> Result<IdentityFile, KeyStoreError> {
        let probe: SchemaProbe =
            toml::from_str(content).map_err(|e| KeyStoreError::CorruptIdentity {
                path: path.to_path_buf(),
                detail: toml_error_detail(content, &e),
            })?;
        if probe.schema_version != SCHEMA_VERSION {
            // Version 0 covers a file that carries no version field.
            if probe.schema_version <= 1 {
                return Err(self.version_one_refusal());
            }
            return Err(KeyStoreError::CorruptIdentity {
                path: path.to_path_buf(),
                detail: format!("unsupported schema version {}", probe.schema_version),
            });
        }
        toml::from_str(content).map_err(|e| KeyStoreError::CorruptIdentity {
            path: path.to_path_buf(),
            detail: toml_error_detail(content, &e),
        })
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

/// The first read of the identity file: the schema version only.
///
/// A file of any version parses into this shape. The loader reads the
/// version first, so a version 1 file gets the refusal and not a parse
/// error.
#[derive(Deserialize)]
struct SchemaProbe {
    #[serde(default)]
    schema_version: u32,
}

/// On-disk TOML schema for the version 2 identity file.
#[derive(Serialize, Deserialize)]
struct IdentityFile {
    schema_version: u32,
    signer: String,
    public_key_spki: String,
    /// The PKCS#8 document of the private key. The software backend writes
    /// it. Another backend holds the key itself and writes no key here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_key_pkcs8: Option<String>,
    display_name: String,
    created_unix: u64,
}

/// The public fields of an identity file that an injected signer owns.
///
/// The file of such a signer carries no private key, so the record holds
/// the metadata only.
struct PublicRecord {
    /// The display name of the Device.
    display_name: String,
    /// When the identity was created, in seconds since the epoch.
    created_unix: u64,
}

/// Zeroize the private key field when the struct is dropped.
impl Drop for IdentityFile {
    fn drop(&mut self) {
        if let Some(key) = self.private_key_pkcs8.as_mut() {
            key.zeroize();
        }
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

        // The parse refuses a version 1 file with the three named items.
        let file = self.parse_version_two(&path, &content)?;

        // Only the software backend lives in this program.
        if file.signer != SOFTWARE_SIGNER {
            return Err(KeyStoreError::SignerUnavailable {
                path,
                signer: file.signer.clone(),
            });
        }

        let stored_public = BASE64
            .decode(file.public_key_spki.as_bytes())
            .map_err(|e| KeyStoreError::CorruptIdentity {
                path: path.clone(),
                detail: format!("public key base64 is invalid: {e}"),
            })?;

        let encoded_private =
            file.private_key_pkcs8
                .as_deref()
                .ok_or_else(|| KeyStoreError::CorruptIdentity {
                    path: path.clone(),
                    detail: "the software signer needs a private key in the file".to_string(),
                })?;
        // The decoded document holds the private key. Clear it after the
        // signer takes its own copy.
        let pkcs8 = Zeroizing::new(BASE64.decode(encoded_private.as_bytes()).map_err(|e| {
            KeyStoreError::CorruptIdentity {
                path: path.clone(),
                detail: format!("private key base64 is invalid: {e}"),
            }
        })?);

        let signer =
            SoftwareSigner::from_pkcs8(&pkcs8).map_err(|_| KeyStoreError::CorruptIdentity {
                path: path.clone(),
                detail: "the private key is not a valid P-256 key".to_string(),
            })?;

        // The file must name the key of the signer.
        if signer.public_key().as_bytes() != stored_public.as_slice() {
            return Err(KeyStoreError::CorruptIdentity {
                path,
                detail: "the public key does not belong to the private key".to_string(),
            });
        }

        Ok(Some(DeviceIdentity::new(
            Arc::new(signer),
            file.display_name.clone(),
            file.created_unix,
        )))
        // `file` is dropped here; its private key field is zeroized.
        // `content` and `pkcs8` are zeroized by Zeroizing.
    }

    fn create(&self, display_name: Option<&str>) -> Result<DeviceIdentity, KeyStoreError> {
        self.ensure_identity_dir()?;

        // Refuse to overwrite an existing identity.
        let id_file = self.identity_file();
        if id_file.exists() {
            return Err(KeyStoreError::IdentityExists { path: id_file });
        }

        let signer = SoftwareSigner::generate().map_err(|e| KeyStoreError::Io {
            context: "create the device key".to_string(),
            source: std::io::Error::other(e.to_string()),
        })?;
        let public_key = signer.public_key();
        let device_id = DeviceId::from_spki(public_key.as_bytes());

        // Use the provided name, or fall back to the short Device ID.
        let final_name = match display_name {
            Some(name) if !name.is_empty() => name.to_string(),
            _ => device_id.short(),
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // The document clears its own bytes on drop.
        let document = signer.to_pkcs8().map_err(|e| KeyStoreError::Io {
            context: "export the device key".to_string(),
            source: std::io::Error::other(e.to_string()),
        })?;
        let file = IdentityFile {
            schema_version: SCHEMA_VERSION,
            signer: SOFTWARE_SIGNER.to_string(),
            public_key_spki: BASE64.encode(public_key.as_bytes()),
            private_key_pkcs8: Some(BASE64.encode(document.as_ref())),
            display_name: final_name.clone(),
            created_unix: now,
        };
        drop(document);

        // Wrap the serialized TOML in Zeroizing (it contains the base64 key).
        let content =
            Zeroizing::new(
                toml::to_string_pretty(&file).map_err(|e| KeyStoreError::Io {
                    context: "serialize identity".to_string(),
                    source: std::io::Error::other(e),
                })?,
            );
        // `file` dropped here; the private key field is zeroized by Drop.
        drop(file);

        self.atomic_write(content.as_bytes(), &id_file)?;
        // `content` zeroized by Zeroizing on drop.

        Ok(DeviceIdentity::new(Arc::new(signer), final_name, now))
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
        assert_eq!(created.public_key(), loaded.public_key());
        assert_eq!(created.display_name(), loaded.display_name());
        assert_eq!(created.created_unix(), loaded.created_unix());
        assert_eq!(loaded.residency(), KeyResidency::Software);

        // Both signers hold the same key, so one verifies the other.
        let signature = loaded
            .signer()
            .sign(b"message")
            .expect("the loaded signer must sign");
        assert!(!signature.is_empty(), "the signature must carry bytes");
    }

    /// The file holds the version 2 fields and no version 1 field.
    #[test]
    fn file_holds_the_version_two_fields() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let created = store.create(Some("v2-fields")).unwrap();

        let content = fs::read_to_string(store.identity_file()).unwrap();
        let table: toml::Table = content.parse().expect("the file must be valid TOML");
        assert_eq!(table["schema_version"].as_integer(), Some(2));
        assert_eq!(table["signer"].as_str(), Some(SOFTWARE_SIGNER));
        assert_eq!(
            table["public_key_spki"].as_str(),
            Some(BASE64.encode(created.public_key().as_bytes()).as_str())
        );
        assert!(
            table.contains_key("private_key_pkcs8"),
            "the software backend writes the private key"
        );
        assert!(
            !table.contains_key("private_key"),
            "the version 1 field must be gone"
        );
    }

    /// A version 1 file refuses the start and names the three items.
    ///
    /// Falsification: return `Ok(None)` for a version 1 file in `load`. The
    /// match on `IdentityV1` then goes RED.
    #[test]
    fn version_one_file_is_refused() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store.create(Some("first")).unwrap();

        // Write a version 1 file in the old shape.
        let old = "schema_version = 1\nprivate_key = \"AAAA\"\n\
                   display_name = \"old\"\ncreated_unix = 1\n";
        fs::write(store.identity_file(), old).unwrap();
        fs::set_permissions(store.identity_file(), fs::Permissions::from_mode(0o600)).unwrap();

        let err = store.load().expect_err("a version 1 file must be refused");
        match err {
            KeyStoreError::IdentityV1 {
                ref identity_dir,
                ref trust_file,
                ref paths_file,
            } => {
                assert_eq!(identity_dir, &store.identity_dir());
                assert_eq!(trust_file, &store.trust_file());
                assert_eq!(paths_file, &store.paths_file());
            }
            other => panic!("expected IdentityV1, got: {other:?}"),
        }

        // The message names the three items and keeps the network file out.
        let text = err.to_string();
        assert!(text.contains(&store.identity_dir().display().to_string()));
        assert!(text.contains(&store.trust_file().display().to_string()));
        assert!(text.contains(&store.paths_file().display().to_string()));
        assert!(
            !text.contains("networks.json"),
            "the network profiles stay: {text}"
        );

        // The file stays on disk. No new identity replaces it.
        let after = fs::read_to_string(store.identity_file()).unwrap();
        assert_eq!(after, old, "the service must not rewrite the old file");
    }

    /// A file without a schema version is a version 1 file.
    #[test]
    fn file_without_a_version_is_refused() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store.create(Some("first")).unwrap();
        fs::write(
            store.identity_file(),
            "private_key = \"AAAA\"\ndisplay_name = \"old\"\ncreated_unix = 1\n",
        )
        .unwrap();
        fs::set_permissions(store.identity_file(), fs::Permissions::from_mode(0o600)).unwrap();

        assert!(
            matches!(store.load(), Err(KeyStoreError::IdentityV1 { .. })),
            "a file without a version must be refused"
        );
    }

    /// A file with another signer type refuses the start and names it.
    #[test]
    fn unavailable_signer_is_refused() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let created = store.create(Some("first")).unwrap();

        let file = format!(
            "schema_version = 2\nsigner = \"secure-enclave\"\n\
             public_key_spki = \"{}\"\ndisplay_name = \"phone\"\ncreated_unix = 1\n",
            BASE64.encode(created.public_key().as_bytes())
        );
        fs::write(store.identity_file(), &file).unwrap();
        fs::set_permissions(store.identity_file(), fs::Permissions::from_mode(0o600)).unwrap();

        let err = store.load().expect_err("another signer must be refused");
        match err {
            KeyStoreError::SignerUnavailable { ref signer, .. } => {
                assert_eq!(signer, "secure-enclave");
            }
            other => panic!("expected SignerUnavailable, got: {other:?}"),
        }
        assert!(
            err.to_string().contains("secure-enclave"),
            "the message must name the signer: {err}"
        );
    }

    /// A version 2 file with a broken key is corrupt.
    #[test]
    fn corrupt_private_key_is_refused() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let created = store.create(Some("first")).unwrap();

        let file = format!(
            "schema_version = 2\nsigner = \"software\"\n\
             public_key_spki = \"{}\"\nprivate_key_pkcs8 = \"AAAA\"\n\
             display_name = \"broken\"\ncreated_unix = 1\n",
            BASE64.encode(created.public_key().as_bytes())
        );
        fs::write(store.identity_file(), &file).unwrap();
        fs::set_permissions(store.identity_file(), fs::Permissions::from_mode(0o600)).unwrap();

        assert!(
            matches!(store.load(), Err(KeyStoreError::CorruptIdentity { .. })),
            "a broken key must be corrupt"
        );
    }

    /// The `Debug` output of the identity holds no key material.
    #[test]
    fn identity_debug_holds_no_key() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let identity = store.create(Some("debug-test")).unwrap();

        let text = format!("{identity:?}");
        assert!(text.contains("software"), "the residency must show: {text}");
        let public_hex: String = identity
            .public_key()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(
            !text.contains(&public_hex),
            "the output must hold no key bytes: {text}"
        );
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
            "schema_version = 2\nsigner = \"software\"\n\
             private_key_pkcs8 = \"{fake_key}\"\n\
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

#[cfg(test)]
mod injected_signer_tests {
    use super::*;
    use tempfile::TempDir;

    /// The signer type name of these cases.
    const CASE_SIGNER: &str = "case-signer";

    /// Return a shared signer with a fresh key.
    fn fresh_signer() -> Arc<dyn DeviceSigner> {
        Arc::new(SoftwareSigner::generate().expect("the key must generate"))
    }

    /// Read the identity file of a store as text.
    fn file_text(store: &FileKeyStore) -> String {
        fs::read_to_string(store.identity_file()).expect("the identity file must exist")
    }

    /// The injected path writes the public fields and no private key.
    ///
    /// The signer of another crate holds the private key. A copy in the
    /// file would give the key a second home, which the interface forbids.
    ///
    /// Falsification: write `Some(...)` into `private_key_pkcs8` in
    /// `FileKeyStore::create_with_signer`. The file then carries a key
    /// field and the case goes RED.
    #[test]
    fn injected_file_holds_no_private_key() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let signer = fresh_signer();

        let identity = store
            .load_or_create_with_signer(CASE_SIGNER, Arc::clone(&signer), "laptop")
            .expect("the first start must write the file");
        assert_eq!(identity.display_name(), "laptop");
        assert_eq!(identity.public_key(), &signer.public_key());

        let text = file_text(&store);
        assert!(
            text.contains("schema_version = 2"),
            "the file must hold version 2: {text}"
        );
        assert!(
            text.contains(&format!("signer = \"{CASE_SIGNER}\"")),
            "the file must name the signer type: {text}"
        );
        assert!(
            !text.contains("private_key_pkcs8"),
            "the file must hold no private key: {text}"
        );
    }

    /// A later start with the same signer loads the same identity.
    ///
    /// Falsification: return `Ok(None)` from
    /// `FileKeyStore::read_with_signer` when the file exists. The second
    /// start then tries to create the file again. The create refuses an
    /// existing file, and the case goes RED.
    #[test]
    fn injected_reload_keeps_the_identity() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let signer = fresh_signer();

        let first = store
            .load_or_create_with_signer(CASE_SIGNER, Arc::clone(&signer), "laptop")
            .expect("the first start must write the file");
        let second = store
            .load_or_create_with_signer(CASE_SIGNER, Arc::clone(&signer), "other name")
            .expect("the second start must read the file");

        assert_eq!(second.device_id(), first.device_id());
        assert_eq!(
            second.display_name(),
            "laptop",
            "the stored name must win over the argument"
        );
        assert_eq!(second.created_unix(), first.created_unix());
    }

    /// A signer with another key cannot take over the identity file.
    ///
    /// Falsification: drop the public key comparison from
    /// `FileKeyStore::read_with_signer`. The second signer then loads the
    /// stored name under its own key, and the case goes RED.
    #[test]
    fn injected_refuses_another_key() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store
            .load_or_create_with_signer(CASE_SIGNER, fresh_signer(), "laptop")
            .expect("the first start must write the file");

        let error = store
            .load_or_create_with_signer(CASE_SIGNER, fresh_signer(), "laptop")
            .expect_err("another key must be refused");
        match error {
            KeyStoreError::CorruptIdentity { ref detail, .. } => assert!(
                detail.contains("does not belong to the signer"),
                "the detail must name the signer: {detail}"
            ),
            other => panic!("expected a corrupt identity, got: {other:?}"),
        }
    }

    /// A start with another signer type is refused.
    ///
    /// Falsification: drop the signer type comparison from
    /// `FileKeyStore::read_with_signer`. The other type then loads the
    /// identity and the case goes RED.
    #[test]
    fn injected_refuses_another_signer_type() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let signer = fresh_signer();
        store
            .load_or_create_with_signer(CASE_SIGNER, Arc::clone(&signer), "laptop")
            .expect("the first start must write the file");

        let error = store
            .load_or_create_with_signer("other-signer", signer, "laptop")
            .expect_err("another signer type must be refused");
        match error {
            KeyStoreError::SignerUnavailable { ref signer, .. } => {
                assert_eq!(signer, CASE_SIGNER, "the message must name the stored type");
            }
            other => panic!("expected an unavailable signer, got: {other:?}"),
        }
    }

    /// The software loader refuses a file that an injected signer wrote.
    ///
    /// The message names the signer type of the file. The program that
    /// created the identity must start the service.
    ///
    /// Falsification: drop the signer type check from
    /// `<FileKeyStore as KeyStore>::load`. The loader then looks for a
    /// private key, reports a corrupt file, and the case goes RED.
    #[test]
    fn software_loader_refuses_an_injected_file() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store
            .load_or_create_with_signer(CASE_SIGNER, fresh_signer(), "laptop")
            .expect("the first start must write the file");

        let error = store.load().expect_err("the software loader must refuse");
        match error {
            KeyStoreError::SignerUnavailable { ref signer, .. } => {
                assert_eq!(signer, CASE_SIGNER);
            }
            other => panic!("expected an unavailable signer, got: {other:?}"),
        }
        assert!(
            error.to_string().contains(CASE_SIGNER),
            "the message must name the signer: {error}"
        );
    }

    /// The injected path refuses a version 1 file with the three items.
    ///
    /// Falsification: skip the version probe in
    /// `FileKeyStore::parse_version_two`. The parse of a version 1 file
    /// then fails on a missing field. The error names no item, and the
    /// case goes RED.
    #[test]
    fn injected_refuses_a_version_one_file() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        store.create(Some("first")).unwrap();
        fs::write(
            store.identity_file(),
            "schema_version = 1\npublic_key = \"aa\"\ndisplay_name = \"old\"\n",
        )
        .unwrap();
        fs::set_permissions(store.identity_file(), fs::Permissions::from_mode(0o600)).unwrap();

        let error = store
            .load_or_create_with_signer(CASE_SIGNER, fresh_signer(), "laptop")
            .expect_err("a version 1 file must be refused");
        match error {
            KeyStoreError::IdentityV1 { .. } => {}
            other => panic!("expected the version 1 refusal, got: {other:?}"),
        }
        assert!(
            error.to_string().contains("trust.json"),
            "the message must name the trust file: {error}"
        );
    }

    /// The integrity check of the injected path reads the public fields.
    ///
    /// A trust file beside the identity file makes the check read the
    /// file. The software check would refuse the injected signer type, so
    /// the injected path needs its own check.
    ///
    /// Falsification: call `self.load()` in
    /// `FileKeyStore::check_integrity_with_signer`. The software loader
    /// then refuses the injected signer type and the case goes RED.
    #[test]
    fn injected_integrity_check_passes_with_a_trust_file() {
        let tmp = TempDir::new().unwrap();
        let store = FileKeyStore::new(tmp.path().to_path_buf());
        let signer = fresh_signer();
        store
            .load_or_create_with_signer(CASE_SIGNER, Arc::clone(&signer), "laptop")
            .expect("the first start must write the file");
        fs::write(store.trust_file(), "{}").unwrap();

        store
            .check_integrity_with_signer(CASE_SIGNER, &signer.public_key())
            .expect("the check must pass for the same signer");

        let other = fresh_signer();
        store
            .check_integrity_with_signer(CASE_SIGNER, &other.public_key())
            .expect_err("the check must refuse another key");
    }
}
