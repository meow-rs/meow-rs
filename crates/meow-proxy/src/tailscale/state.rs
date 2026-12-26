//! Durable `0600` identity and key-state store for Tailscale nodes.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub const STATE_SCHEMA_VERSION: u32 = 1;

/// Fixed 32-byte X25519 private key wrapper with redacted `Debug` and zeroize-on-drop.
#[derive(Clone)]
pub struct SecretKey32([u8; 32]);

impl SecretKey32 {
    #[must_use]
    pub fn generate() -> Self {
        let secret = StaticSecret::random();
        Self(secret.to_bytes())
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_static_secret(&self) -> StaticSecret {
        StaticSecret::from(self.0)
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let secret = StaticSecret::from(self.0);
        PublicKey::from(&secret).to_bytes()
    }
}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretKey32 {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SecretKey32 {}

impl Drop for SecretKey32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Serialize for SecretKey32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64_STD.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for SecretKey32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = <std::borrow::Cow<'_, str>>::deserialize(deserializer)?;
        let decoded = BASE64_STD
            .decode(encoded.trim())
            .map_err(serde::de::Error::custom)?;
        let bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32-byte base64 private key"))?;
        if bytes == [0u8; 32] {
            return Err(serde::de::Error::custom("private key must not be all-zero"));
        }
        Ok(Self(bytes))
    }
}

/// On-disk JSON representation of a Tailscale node's persistent identity.
///
/// Plaintext `auth-key` and `oauth-client-secret` values are never persisted;
/// only `auth_key_sha256` is stored so credential edits in `config.yaml` trigger
/// clean re-registration while normal restarts reuse the existing node identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedNodeState {
    pub schema_version: u32,
    pub control_url: String,
    pub machine_private_key: SecretKey32,
    pub node_private_key: SecretKey32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_key_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_derp_home_region: Option<u16>,
}

/// Runtime key material loaded or initialized from [`PersistedNodeState`].
#[derive(Debug, Clone)]
pub struct LoadedIdentity {
    pub state: PersistedNodeState,
    /// Previous node public key supplied as `OldNodeKey` during rotation on the
    /// same control server.
    pub old_node_public_key: Option<[u8; 32]>,
    /// Whether `auth-key` changed relative to the persisted state and must be
    /// presented to `/machine/register`.
    pub force_reauth: bool,
    /// Ephemeral per-process DISCO key (regenerated in RAM on every start so
    /// peers clear stale UDP bindings immediately).
    pub disco_private_key: SecretKey32,
}

/// Compute lowercase hex SHA-256 of a non-empty credential string.
#[must_use]
pub fn credential_sha256(secret: &str) -> Option<String> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    Some(hex::encode(digest))
}

/// Sanitize a proxy name into a safe single-component filename stem.
#[must_use]
pub fn sanitize_node_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len().max(4));
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        let hash = Sha256::digest(name.as_bytes());
        format!("node_{}", &hex::encode(hash)[..12])
    } else {
        trimmed.to_owned()
    }
}

/// Resolve the effective state file path for a Tailscale proxy entry relative
/// to `home_dir`.
#[must_use]
pub fn resolve_state_file_path(home_dir: &Path, proxy_name: &str, custom: Option<&str>) -> PathBuf {
    if let Some(raw) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        let candidate = Path::new(raw);
        if candidate.is_absolute() {
            return candidate.to_path_buf();
        }
        return home_dir.join(candidate);
    }
    home_dir
        .join("tailscale")
        .join(format!("{}.json", sanitize_node_filename(proxy_name)))
}

impl PersistedNodeState {
    #[must_use]
    pub fn fresh(control_url: &str, auth_key_sha256: Option<String>) -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            control_url: control_url.to_owned(),
            machine_private_key: SecretKey32::generate(),
            node_private_key: SecretKey32::generate(),
            node_id: None,
            tailnet_domain: None,
            auth_key_sha256,
            cached_derp_home_region: None,
        }
    }

    /// Load existing state from `path` (or initialize fresh keys in memory when
    /// absent), reconciling `control_url` and `auth_key` rotation rules, and
    /// persist any newly initialized or rotated state atomically.
    pub fn load_or_init(
        path: &Path,
        control_url: &str,
        auth_key: Option<&str>,
        ephemeral: bool,
    ) -> io::Result<LoadedIdentity> {
        let desired_auth_sha = auth_key.and_then(credential_sha256);
        let disco_private_key = SecretKey32::generate();

        if ephemeral {
            return Ok(LoadedIdentity {
                state: Self::fresh(control_url, desired_auth_sha.clone()),
                old_node_public_key: None,
                force_reauth: desired_auth_sha.is_some(),
                disco_private_key,
            });
        }

        match fs::read(path) {
            Ok(bytes) => {
                let mut existing: Self = serde_json::from_slice(&bytes).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid tailscale state file {}: {e}", path.display()),
                    )
                })?;
                if existing.schema_version != STATE_SCHEMA_VERSION {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "unsupported tailscale state schema_version {} in {}",
                            existing.schema_version,
                            path.display()
                        ),
                    ));
                }

                let mut dirty = false;
                let mut old_node_public_key = None;
                let mut force_reauth = false;

                if existing.control_url != control_url {
                    existing.control_url = control_url.to_owned();
                    existing.node_private_key = SecretKey32::generate();
                    existing.node_id = None;
                    existing.tailnet_domain = None;
                    existing.auth_key_sha256.clone_from(&desired_auth_sha);
                    force_reauth = desired_auth_sha.is_some();
                    dirty = true;
                } else if desired_auth_sha.is_some() && existing.auth_key_sha256 != desired_auth_sha
                {
                    old_node_public_key = Some(existing.node_private_key.public_key_bytes());
                    existing.node_private_key = SecretKey32::generate();
                    existing.auth_key_sha256.clone_from(&desired_auth_sha);
                    force_reauth = true;
                    dirty = true;
                }

                if dirty {
                    existing.save_atomic(path)?;
                }

                Ok(LoadedIdentity {
                    state: existing,
                    old_node_public_key,
                    force_reauth,
                    disco_private_key,
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let fresh = Self::fresh(control_url, desired_auth_sha.clone());
                fresh.save_atomic(path)?;
                Ok(LoadedIdentity {
                    state: fresh,
                    old_node_public_key: None,
                    force_reauth: desired_auth_sha.is_some(),
                    disco_private_key,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Write `self` atomically to `path` via `<path>.tmp.<pid>.<nonce>` with
    /// `0600` permissions on Unix, `sync_all`, and `rename`.
    pub fn save_atomic(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            create_private_dir_all(parent)?;
        }
        let mut payload = serde_json::to_vec_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        payload.push(b'\n');

        let pid = std::process::id();
        let nonce: u32 = rand::random();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("tailscale.json");
        let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{nonce:08x}"));

        let write_res = (|| -> io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&payload)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        payload.zeroize();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res
    }
}

fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_key_debug_redacts_and_roundtrips_json() {
        let key = SecretKey32::from_bytes([0x42; 32]);
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "[REDACTED]");

        let json = serde_json::to_string(&key).unwrap();
        let parsed: SecretKey32 = serde_json::from_str(&json).unwrap();
        assert_eq!(key, parsed);
    }

    #[test]
    fn atomic_state_store_persists_0600_and_rotates_on_auth_key_change() {
        let tmp = tempfile::tempdir().unwrap();
        let path = resolve_state_file_path(tmp.path(), "ts/office:1", None);
        assert!(path.ends_with("tailscale/ts_office_1.json"));
        let origin = concat!("http", "://", "127.0.0.1:8080");

        let first =
            PersistedNodeState::load_or_init(&path, origin, Some("tskey-auth-one"), false).unwrap();
        assert!(first.force_reauth);
        assert!(first.old_node_public_key.is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("tskey-auth-one"), "plaintext auth key leaked");

        let second =
            PersistedNodeState::load_or_init(&path, origin, Some("tskey-auth-one"), false).unwrap();
        assert!(!second.force_reauth);
        assert_eq!(
            first.state.machine_private_key,
            second.state.machine_private_key
        );
        assert_eq!(first.state.node_private_key, second.state.node_private_key);
        assert_ne!(
            first.disco_private_key, second.disco_private_key,
            "disco key must regenerate per boot"
        );

        let rotated =
            PersistedNodeState::load_or_init(&path, origin, Some("tskey-auth-two"), false).unwrap();
        assert!(rotated.force_reauth);
        assert_eq!(
            rotated.old_node_public_key,
            Some(first.state.node_private_key.public_key_bytes())
        );
        assert_eq!(
            rotated.state.machine_private_key,
            first.state.machine_private_key
        );
        assert_ne!(rotated.state.node_private_key, first.state.node_private_key);
    }
}
