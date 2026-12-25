// SPDX-License-Identifier: MIT OR Apache-2.0
//! Node identity (`ed25519-compact` Ed25519 + X25519), signed mesh registry,
//! per-origin verify token bucket, and E3 single-epoch negotiation (`O5`, Veer v0.6.0).

use crate::types::NodeId;
use ed25519_compact::{x25519, KeyPair, PublicKey, Seed, Signature};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Node identity enforcement mode (`[identity].mode`, default `off` for v0.5.0 compatibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum IdentityMode {
    #[default]
    Off,
    Observe,
    Enforce,
}

impl IdentityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }
}

/// Configured wire-epoch negotiation policy (`[identity].wire_epoch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WireEpochMode {
    /// Pin TX to `veer/v2` (disables automatic v3 upgrade).
    V2,
    /// E3 negotiation: upgrade to `veer/v3` once all live origins advertise `V3_READY`,
    /// revert immediately to `v2` if any v0.5.0 origin joins.
    #[default]
    Auto,
}

/// Active transmit wire epoch exported on `te_wire_epoch{epoch="v2|v3"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveWireEpoch {
    #[default]
    V2,
    V3,
}

impl ActiveWireEpoch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V2 => "v2",
            Self::V3 => "v3",
        }
    }
}

/// Optional `[identity]` section in `veerd.toml` (all keys `#[serde(default)]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    #[serde(default)]
    pub mode: IdentityMode,
    #[serde(default = "default_node_key_path")]
    pub node_key_path: String,
    #[serde(default = "default_registry_path")]
    pub registry_path: String,
    #[serde(default)]
    pub mesh_admin_pk: String,
    #[serde(default)]
    pub wire_epoch: WireEpochMode,
    /// Persistent anti-rollback generation floor file (`W5 #6`, default `/var/lib/veer/registry.generation`).
    #[serde(default = "default_registry_state_path")]
    pub registry_state_path: String,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            mode: IdentityMode::Off,
            node_key_path: default_node_key_path(),
            registry_path: default_registry_path(),
            mesh_admin_pk: String::new(),
            wire_epoch: WireEpochMode::Auto,
            registry_state_path: default_registry_state_path(),
        }
    }
}

fn default_node_key_path() -> String {
    "/etc/veer/node.key".to_string()
}
fn default_registry_path() -> String {
    "/etc/veer/registry.toml".to_string()
}
fn default_registry_state_path() -> String {
    "/var/lib/veer/registry.generation".to_string()
}

impl IdentityConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.mode == IdentityMode::Off {
            return Ok(());
        }
        if self.node_key_path.trim().is_empty() {
            return Err(
                "identity.node_key_path must not be empty when identity.mode != off".to_string(),
            );
        }
        if self.registry_path.trim().is_empty() {
            return Err(
                "identity.registry_path must not be empty when identity.mode != off".to_string(),
            );
        }
        if self.registry_state_path.trim().is_empty() {
            return Err(
                "identity.registry_state_path must not be empty when identity.mode != off"
                    .to_string(),
            );
        }
        parse_hex_32(&self.mesh_admin_pk)
            .map_err(|e| format!("invalid identity.mesh_admin_pk: {e}"))?;
        Ok(())
    }
}

/// Persisted anti-rollback registry floor (`W5 #6` + Gate W1 P2-5).
/// Stores generation plus optional BLAKE3 digest of canonical registry bytes so a restart cannot
/// silently accept differing content at the same generation number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedRegistryState {
    pub generation: u64,
    pub canonical_hash: Option<[u8; 32]>,
}

/// Reads the persisted anti-rollback registry state (`W5 #6` + Gate W1 P2-5).
/// Accepts both legacy single-integer files (`"<gen>\n"`) and hash-pinned files
/// (`"<gen> <blake3_hex64>\n"`). Returns `Ok(None)` when the file does not yet exist.
pub fn read_persisted_registry_state(
    path: &Path,
) -> Result<Option<PersistedRegistryState>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("read registry state {}: {e}", path.display()))?;
    let trimmed = raw.trim();
    let mut parts = trimmed.split_whitespace();
    let gen_s = parts.next().ok_or_else(|| {
        format!(
            "corrupted registry generation in {} ('{}')",
            path.display(),
            trimmed
        )
    })?;
    let gen_val = gen_s.parse::<u64>().map_err(|e| {
        format!(
            "corrupted registry generation in {} ('{}'): {e}",
            path.display(),
            trimmed
        )
    })?;
    let canonical_hash = match parts.next() {
        Some(hex) => Some(parse_hex_32(hex).map_err(|e| {
            format!(
                "corrupted registry hash in {} ('{}'): {e}",
                path.display(),
                hex
            )
        })?),
        None => None,
    };
    if parts.next().is_some() {
        return Err(format!(
            "corrupted registry state in {}: unexpected trailing fields",
            path.display()
        ));
    }
    Ok(Some(PersistedRegistryState {
        generation: gen_val,
        canonical_hash,
    }))
}

/// Reads the persisted anti-rollback registry generation floor (`W5 #6`).
/// Returns `Ok(None)` when the state file does not yet exist (first `v0.7.0` run).
pub fn read_persisted_registry_generation(path: &Path) -> Result<Option<u64>, String> {
    Ok(read_persisted_registry_state(path)?.map(|s| s.generation))
}

/// Atomically persists the registry generation floor and optional canonical BLAKE3 hash
/// (`W5 #6` + P2-5).
pub fn write_persisted_registry_state_atomic(
    path: &Path,
    generation: u64,
    canonical_hash: Option<&[u8; 32]>,
) -> Result<(), String> {
    let body = match canonical_hash {
        Some(h) => format!("{generation} {}\n", encode_hex(h)),
        None => format!("{generation}\n"),
    };
    write_state_file_atomic(path, &body)
}

/// Replaces a daemon state file via sibling tmp file + `fsync` + `rename` (+ parent directory
/// `fsync` on Unix), so readers see the old or the new content, never a partial one.
pub fn write_state_file_atomic(path: &Path, body: &str) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("create state file dir {}: {e}", parent.display()))?;
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("state");
    let tmp_path = parent.join(format!(".{fname}.tmp.{}", std::process::id()));
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("open tmp state file {}: {e}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o640));
        }
        f.write_all(body.as_bytes())
            .map_err(|e| format!("write tmp state file {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync tmp state file {}: {e}", tmp_path.display()))?;
    }
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("rename {} -> {}: {e}", tmp_path.display(), path.display())
    })?;
    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Atomically persists the registry generation floor (`W5 #6`).
pub fn write_persisted_registry_generation_atomic(
    path: &Path,
    generation: u64,
) -> Result<(), String> {
    write_persisted_registry_state_atomic(path, generation, None)
}

/// Parses a 64-character hex string into 32 bytes.
pub fn parse_hex_32(raw: &str) -> Result<[u8; 32], String> {
    let s = raw.trim();
    if s.len() != 64 {
        return Err(format!("expected 64 hex chars (32 bytes), got {}", s.len()));
    }
    // The byte-pair slices below need every byte to be a char boundary.
    if !s.is_ascii() {
        return Err("non-ASCII byte in hex string".to_string());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("non-hex byte at offset {}", i * 2))?;
    }
    Ok(out)
}

/// Parses a 128-character hex string into 64 bytes (Ed25519 signature).
pub fn parse_hex_64(raw: &str) -> Result<[u8; 64], String> {
    let s = raw.trim();
    if s.len() != 128 {
        return Err(format!(
            "expected 128 hex chars (64 bytes), got {}",
            s.len()
        ));
    }
    // The byte-pair slices below need every byte to be a char boundary.
    if !s.is_ascii() {
        return Err("non-ASCII byte in hex string".to_string());
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("non-hex byte at offset {}", i * 2))?;
    }
    Ok(out)
}

/// Encodes bytes as lowercase hex.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Local node cryptographic identity holding Ed25519 signing keys and derived X25519 DH keys.
pub struct NodeIdentity {
    ed_kp: KeyPair,
    x_kp: x25519::KeyPair,
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("ed25519_pk", &encode_hex(self.ed_kp.pk.as_ref()))
            .field("x25519_pk", &encode_hex(self.x_kp.pk.as_ref()))
            .finish()
    }
}

impl NodeIdentity {
    /// Derives Ed25519 and X25519 keypairs from a 32-byte private seed.
    pub fn from_seed(seed_bytes: [u8; 32]) -> Result<Self, String> {
        let seed = Seed::new(seed_bytes);
        let ed_kp = KeyPair::from_seed(seed);
        let x_kp = x25519::KeyPair::from_ed25519(&ed_kp)
            .map_err(|e| format!("failed to derive X25519 keypair from Ed25519 seed: {e:?}"))?;
        Ok(Self { ed_kp, x_kp })
    }

    /// Loads a 32-byte seed file (raw 32 bytes or 64-hex-char ASCII text).
    /// On Unix, refuses files readable by group or other (`mode & 0o077 != 0`).
    pub fn load_seed_file(path: &Path) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(path)
                .map_err(|e| format!("stat key file {}: {e}", path.display()))?;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "key file {} has overly permissive mode {:04o} (must be 0600 or 0400)",
                    path.display(),
                    mode
                ));
            }
        }
        let raw =
            std::fs::read(path).map_err(|e| format!("read key file {}: {e}", path.display()))?;
        let seed = if raw.len() == 32 {
            let mut s = [0u8; 32];
            s.copy_from_slice(&raw);
            s
        } else {
            let txt = std::str::from_utf8(&raw).map_err(|_| {
                format!(
                    "key file {} is neither 32 raw bytes nor valid UTF-8 hex",
                    path.display()
                )
            })?;
            parse_hex_32(txt).map_err(|e| format!("invalid hex seed in {}: {e}", path.display()))?
        };
        Self::from_seed(seed)
    }

    pub fn ed25519_pk(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.ed_kp.pk.as_ref());
        out
    }

    pub fn x25519_pk(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.x_kp.pk.as_ref());
        out
    }

    /// Signs `msg` with Ed25519 (deterministic RFC 8032).
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sig = self.ed_kp.sk.sign(msg, None);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }

    /// Derives the symmetric 32-byte `veer/v3/pair-mac` key for `(my_id, peer_id)` using
    /// X25519 DH over Ed25519 keys:
    /// `blake3::derive_key("veer/v3/pair-mac", X25519(sk, pk_peer) || min_id || max_id)`.
    pub fn derive_pair_mac_key(
        &self,
        my_id: NodeId,
        peer_id: NodeId,
        peer_ed25519_pk: &[u8; 32],
    ) -> Result<[u8; 32], String> {
        let ed_pk = PublicKey::from_slice(peer_ed25519_pk)
            .map_err(|e| format!("invalid peer Ed25519 public key: {e:?}"))?;
        let peer_x = x25519::PublicKey::from_ed25519(&ed_pk)
            .map_err(|e| format!("failed to convert peer Ed25519 pk to X25519: {e:?}"))?;
        let shared = peer_x
            .dh(&self.x_kp.sk)
            .map_err(|e| format!("X25519 DH failed (low-order peer key): {e:?}"))?;
        let (min_id, max_id) = if my_id <= peer_id {
            (my_id.get(), peer_id.get())
        } else {
            (peer_id.get(), my_id.get())
        };
        let mut kdf_in = [0u8; 36];
        kdf_in[..32].copy_from_slice(shared.as_ref());
        kdf_in[32..34].copy_from_slice(&min_id.to_be_bytes());
        kdf_in[34..36].copy_from_slice(&max_id.to_be_bytes());
        let derived = blake3::derive_key("veer/v3/pair-mac", &kdf_in);
        for b in &mut kdf_in {
            // SAFETY: `b` points to valid owned stack memory.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        Ok(derived)
    }
}

/// Computes the ephemeral X25519 public key from a 32-byte secret scalar (`veer-pqk/1`).
pub fn x25519_public_from_secret(sk_bytes: &[u8; 32]) -> Result<[u8; 32], String> {
    let sk = x25519::SecretKey::new(*sk_bytes);
    let pk = sk
        .recover_public_key()
        .map_err(|e| format!("X25519 recover_public_key failed: {e:?}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(pk.as_ref());
    Ok(out)
}

/// Computes an ephemeral X25519 Diffie-Hellman shared secret, rejecting low-order public keys (`veer-pqk/1`).
pub fn x25519_diffie_hellman(
    sk_bytes: &[u8; 32],
    peer_pk_bytes: &[u8; 32],
) -> Result<[u8; 32], String> {
    let sk = x25519::SecretKey::new(*sk_bytes);
    let pk = x25519::PublicKey::new(*peer_pk_bytes);
    let shared = pk
        .dh(&sk)
        .map_err(|e| format!("X25519 DH failed (low-order peer key): {e:?}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(shared.as_ref());
    Ok(out)
}

/// Derives the 0-byte post-quantum hybrid `veer/v3/pair-mac-pq` key from the static classical
/// `veer/v3/pair-mac` key (`classic_pair_key`) and the latest `veer-pqk/1` PRIMARY epoch secret
/// `s_e` (`v0.7.0` Wave 2 PR 6):
/// `blake3::derive_key("veer/v3/pair-mac-pq", classic_pair_key || s_e || min_id || max_id)`.
///
/// Hybrid security: strictly combines classical X25519+BLAKE3 with ML-KEM-768+ephemeral-X25519,
/// never weaker than `classic_pair_key`.
pub fn derive_pair_mac_pq_key(
    classic_pair_key: &[u8; 32],
    s_e: &[u8; 32],
    my_id: NodeId,
    peer_id: NodeId,
) -> [u8; 32] {
    let (min_id, max_id) = if my_id <= peer_id {
        (my_id.get(), peer_id.get())
    } else {
        (peer_id.get(), my_id.get())
    };
    let mut kdf_in = [0u8; 68];
    kdf_in[..32].copy_from_slice(classic_pair_key);
    kdf_in[32..64].copy_from_slice(s_e);
    kdf_in[64..66].copy_from_slice(&min_id.to_be_bytes());
    kdf_in[66..68].copy_from_slice(&max_id.to_be_bytes());
    let derived = blake3::derive_key("veer/v3/pair-mac-pq", &kdf_in);
    for b in &mut kdf_in {
        // SAFETY: `b` points to valid owned stack memory.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    derived
}

/// Verifies an Ed25519 signature over `msg` against a 32-byte public key.
pub fn verify_ed25519_sig(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(pubk) = PublicKey::from_slice(pk) else {
        return false;
    };
    let Ok(s) = Signature::from_slice(sig) else {
        return false;
    };
    pubk.verify(msg, &s).is_ok()
}

/// Single node record in `registry.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryNodeRecord {
    pub node_id: u16,
    pub ed25519_pk: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub revoked: bool,
}

/// Signed `registry.toml` file loaded by `veerd` and rendered by `veerctl mesh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshRegistry {
    pub generation: u64,
    pub admin_sig: String,
    #[serde(default)]
    pub nodes: Vec<RegistryNodeRecord>,
}

impl MeshRegistry {
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        basic_toml::from_str(raw).map_err(|e| format!("parse registry TOML: {e}"))
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("read registry {}: {e}", path.display()))?;
        Self::from_toml_str(&raw)
    }

    /// Deterministic canonical byte encoding signed by the mesh admin Ed25519 key.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let mut sorted: Vec<(u16, [u8; 32], bool, Vec<&str>)> =
            Vec::with_capacity(self.nodes.len());
        let mut seen_ids = std::collections::BTreeSet::new();
        for n in &self.nodes {
            let _ = NodeId::new(n.node_id)?;
            if !seen_ids.insert(n.node_id) {
                return Err(format!("duplicate node_id {} in registry", n.node_id));
            }
            let pk = parse_hex_32(&n.ed25519_pk)
                .map_err(|e| format!("node {} invalid ed25519_pk: {e}", n.node_id))?;
            let mut roles: Vec<&str> = n.roles.iter().map(String::as_str).collect();
            roles.sort_unstable();
            roles.dedup();
            sorted.push((n.node_id, pk, n.revoked, roles));
        }
        sorted.sort_by_key(|x| x.0);

        let mut out = Vec::with_capacity(32 + sorted.len() * 48);
        out.extend_from_slice(b"veer/v3/registry\0");
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
        for (nid, pk, revoked, roles) in sorted {
            out.extend_from_slice(&nid.to_be_bytes());
            out.extend_from_slice(&pk);
            out.push(u8::from(revoked));
            out.extend_from_slice(&(roles.len() as u16).to_be_bytes());
            for r in roles {
                let rb = r.as_bytes();
                let rlen = u16::try_from(rb.len()).map_err(|_| "role name too long".to_string())?;
                out.extend_from_slice(&rlen.to_be_bytes());
                out.extend_from_slice(rb);
            }
        }
        Ok(out)
    }

    /// Signs the canonical registry encoding with the loaded admin `NodeIdentity`.
    pub fn sign_with_admin_identity(&mut self, admin: &NodeIdentity) -> Result<(), String> {
        let msg = self.canonical_bytes()?;
        self.admin_sig = encode_hex(&admin.sign(&msg));
        Ok(())
    }

    /// Signs the canonical registry encoding with the admin Ed25519 seed.
    pub fn sign_with_admin(&mut self, admin_seed: [u8; 32]) -> Result<(), String> {
        let admin = NodeIdentity::from_seed(admin_seed)?;
        self.sign_with_admin_identity(&admin)
    }

    /// Renders this registry back to canonical TOML (never emits private keys).
    pub fn to_toml_string(&self) -> Result<String, String> {
        basic_toml::to_string(self).map_err(|e| format!("serialize registry TOML: {e}"))
    }

    /// Verifies `admin_sig` against `mesh_admin_pk` and validates all node records.
    pub fn verify_admin_sig(&self, mesh_admin_pk: &[u8; 32]) -> Result<(), String> {
        let sig = parse_hex_64(&self.admin_sig)
            .map_err(|e| format!("invalid registry admin_sig: {e}"))?;
        let msg = self.canonical_bytes()?;
        if !verify_ed25519_sig(mesh_admin_pk, &msg, &sig) {
            return Err("registry admin_sig verification failed".to_string());
        }
        Ok(())
    }
}

/// Verified per-node entry in runtime `VerifiedRegistry`.
/// Custom `Debug` implementation redacts `pair_mac_key` (Gate W2 P2-13).
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedNodeEntry {
    pub node_id: NodeId,
    pub ed25519_pk: [u8; 32],
    pub pair_mac_key: Option<[u8; 32]>,
    pub roles: Vec<String>,
    pub revoked: bool,
}

impl std::fmt::Debug for VerifiedNodeEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedNodeEntry")
            .field("node_id", &self.node_id)
            .field("ed25519_pk", &encode_hex(&self.ed25519_pk))
            .field(
                "pair_mac_key",
                &self.pair_mac_key.as_ref().map(|_| "<redacted>"),
            )
            .field("roles", &self.roles)
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// Result of looking up a sender `node_id` in `VerifiedRegistry` BEFORE running crypto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryLookup<'a> {
    Active(&'a VerifiedNodeEntry),
    Revoked,
    Unknown,
}

/// Runtime verified node registry with pre-derived per-peer X25519-BLAKE3 pair MAC keys.
#[derive(Debug, Default)]
pub struct VerifiedRegistry {
    pub generation: u64,
    nodes: BTreeMap<NodeId, VerifiedNodeEntry>,
    /// Local identity the cached `pair_mac_key` values were derived under.
    local_id: Option<NodeId>,
    local_ed25519_pk: [u8; 32],
}

impl VerifiedRegistry {
    fn wipe_pair_keys(&mut self) {
        for key in self
            .nodes
            .values_mut()
            .filter_map(|e| e.pair_mac_key.as_mut())
        {
            for b in key {
                // SAFETY: `b` points into a key owned by this registry.
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for VerifiedRegistry {
    fn drop(&mut self) {
        self.wipe_pair_keys();
    }
}

impl VerifiedRegistry {
    pub fn build(
        reg: &MeshRegistry,
        mesh_admin_pk: &[u8; 32],
        my_id: NodeId,
        my_identity: &NodeIdentity,
    ) -> Result<Self, String> {
        Self::build_reusing(reg, mesh_admin_pk, my_id, my_identity, None)
    }

    /// Like [`Self::build`], but copies pair keys from `prev` instead of re-running X25519 DH for
    /// peers whose Ed25519 key is unchanged. Every input of
    /// [`NodeIdentity::derive_pair_mac_key`] must match: local id, local key, peer id, peer key.
    pub fn build_reusing(
        reg: &MeshRegistry,
        mesh_admin_pk: &[u8; 32],
        my_id: NodeId,
        my_identity: &NodeIdentity,
        prev: Option<&VerifiedRegistry>,
    ) -> Result<Self, String> {
        reg.verify_admin_sig(mesh_admin_pk)?;
        let local_ed25519_pk = my_identity.ed25519_pk();
        let prev =
            prev.filter(|p| p.local_id == Some(my_id) && p.local_ed25519_pk == local_ed25519_pk);
        // Built in place so that keys are wiped on the error returns too.
        let mut out = Self {
            generation: reg.generation,
            nodes: BTreeMap::new(),
            local_id: Some(my_id),
            local_ed25519_pk,
        };
        for rec in &reg.nodes {
            let nid = NodeId::new(rec.node_id)?;
            let pk = parse_hex_32(&rec.ed25519_pk)?;
            let pair_mac_key = if nid == my_id || rec.revoked {
                None
            } else {
                let cached = prev
                    .and_then(|p| p.nodes.get(&nid))
                    .filter(|e| e.ed25519_pk == pk)
                    .and_then(|e| e.pair_mac_key);
                Some(match cached {
                    Some(key) => key,
                    None => my_identity.derive_pair_mac_key(my_id, nid, &pk)?,
                })
            };
            out.nodes.insert(
                nid,
                VerifiedNodeEntry {
                    node_id: nid,
                    ed25519_pk: pk,
                    pair_mac_key,
                    roles: rec.roles.clone(),
                    revoked: rec.revoked,
                },
            );
        }
        // Verify local node is present, non-revoked, and its pk matches local seed!
        match out.nodes.get(&my_id) {
            None => {
                return Err(format!(
                    "local node_id {my_id} missing from verified registry"
                ))
            }
            Some(e) if e.revoked => {
                return Err(format!("local node_id {my_id} is revoked in registry"))
            }
            Some(e) if e.ed25519_pk != local_ed25519_pk => {
                return Err(format!(
                    "local node_id {my_id} public key does not match registry"
                ));
            }
            Some(_) => {}
        }
        Ok(out)
    }

    pub fn lookup(&self, node_id: NodeId) -> RegistryLookup<'_> {
        match self.nodes.get(&node_id) {
            None => RegistryLookup::Unknown,
            Some(e) if e.revoked => RegistryLookup::Revoked,
            Some(e) => RegistryLookup::Active(e),
        }
    }

    pub fn pair_mac_key(&self, peer_id: NodeId) -> Option<[u8; 32]> {
        match self.lookup(peer_id) {
            RegistryLookup::Active(e) => e.pair_mac_key,
            _ => None,
        }
    }

    pub fn is_active(&self, node_id: NodeId) -> bool {
        matches!(self.lookup(node_id), RegistryLookup::Active(_))
    }

    pub fn has_role(&self, node_id: NodeId, role: &str) -> bool {
        match self.lookup(node_id) {
            RegistryLookup::Active(e) => e.roles.iter().any(|r| r == role),
            _ => false,
        }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns `true` iff any non-revoked node holds `role`.
    pub fn any_active_with_role(&self, role: &str) -> bool {
        self.nodes
            .values()
            .any(|e| !e.revoked && e.roles.iter().any(|r| r == role))
    }

    pub fn iter_nodes(&self) -> impl Iterator<Item = (&NodeId, &VerifiedNodeEntry)> {
        self.nodes.iter()
    }
}

/// Fixed-cardinality `te_identity_verify_*` metrics (`O5` + `W5 #5`, 7 series independent of N).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdentityVerifyCounters {
    pub ok: u64,
    pub bad_sig: u64,
    pub unknown_node: u64,
    pub revoked: u64,
    pub budget: u64,
    pub ingress_damped: u64,
    pub verify_us_total: u64,
}

/// Per-origin Ed25519 verification token bucket (`64/s` refill, burst `128`, `O5`).
#[derive(Debug, Clone)]
pub struct OriginVerifyLimiter {
    rate_per_s: u64,
    burst: u64,
    max_origins: usize,
    /// `origin -> (tokens_scaled_by_1e9, last_refill_raw_ns)`
    buckets: BTreeMap<NodeId, (u128, i64)>,
}

impl Default for OriginVerifyLimiter {
    fn default() -> Self {
        Self::new(64, 128, 2048)
    }
}

impl OriginVerifyLimiter {
    pub fn new(rate_per_s: u64, burst: u64, max_origins: usize) -> Self {
        Self {
            rate_per_s: rate_per_s.max(1),
            burst: burst.max(1),
            max_origins: max_origins.max(16),
            buckets: BTreeMap::new(),
        }
    }

    /// Consumes 1 verify token for `origin` at monotonic timestamp `now_raw_ns`.
    /// Returns `true` if allowed, `false` if per-origin verify budget is exhausted.
    pub fn allow(&mut self, origin: NodeId, now_raw_ns: i64) -> bool {
        const SCALE: u128 = 1_000_000_000;
        let max_scaled = (self.burst as u128) * SCALE;
        if !self.buckets.contains_key(&origin) && self.buckets.len() >= self.max_origins {
            // Evict the stalest bucket so memory stays strictly bounded.
            if let Some(oldest) = self
                .buckets
                .iter()
                .min_by_key(|(_, &(_, ts))| ts)
                .map(|(&k, _)| k)
            {
                self.buckets.remove(&oldest);
            }
        }
        let entry = self
            .buckets
            .entry(origin)
            .or_insert((max_scaled, now_raw_ns));
        let dt_ns = now_raw_ns.saturating_sub(entry.1).max(0) as u128;
        let refill = dt_ns.saturating_mul(self.rate_per_s as u128);
        entry.0 = entry.0.saturating_add(refill).min(max_scaled);
        entry.1 = now_raw_ns;
        if entry.0 >= SCALE {
            entry.0 -= SCALE;
            true
        } else {
            false
        }
    }

    /// Removes the verify-budget bucket for `origin` (used on registry revocation reload, W5 #6).
    pub fn purge_origin(&mut self, origin: NodeId) {
        self.buckets.remove(&origin);
    }
}

/// Per-`(ingress_peer, origin)` verify damping (`W5 #5` + Gate W1 P1-6).
///
/// Tracks a bad-signature token bucket per `(from_peer, origin)` pair (`burst = 8`, `refill = 0.2/s`,
/// bounded to `max_entries = 2048`). When `(from_peer, origin)` exhausts its bucket, relayed frames
/// (`hdr.node_id != from_peer`) for that `(from_peer, origin)` are damped for `30 s` BEFORE touching
/// the origin verify budget or Ed25519 crypto, while own-origin frames (`hdr.node_id == from_peer`)
/// and unrelated origins relayed by `from_peer` (e.g. during rolling key rotation) remain unaffected.
#[derive(Debug, Clone)]
pub struct IngressVerifyDamper {
    burst: u64,
    damp_duration_ns: i64,
    max_entries: usize,
    /// `(from_peer, origin) -> (tokens_scaled_by_1e10, last_refill_raw_ns, damped_until_raw_ns)`
    entries: BTreeMap<(NodeId, NodeId), (u128, i64, i64)>,
}

impl Default for IngressVerifyDamper {
    fn default() -> Self {
        Self::new(8, 30_000_000_000, 2048)
    }
}

impl IngressVerifyDamper {
    /// Scale `1e10` makes `0.2 tokens/s` exactly `2` scaled units per nanosecond (zero rounding loss).
    const SCALE: u128 = 10_000_000_000;
    const REFILL_PER_NS: u128 = 2; // 0.2 tokens/s = 2e9 / 1e9 ns

    pub fn new(burst: u64, damp_duration_ns: i64, max_entries: usize) -> Self {
        Self {
            burst: burst.max(1),
            damp_duration_ns: damp_duration_ns.max(1_000_000_000),
            max_entries: max_entries.max(16),
            entries: BTreeMap::new(),
        }
    }

    /// Returns `true` iff relayed frames for `origin` arriving via `from_peer` are damped at `now_raw_ns`.
    #[inline]
    pub fn is_damped(&self, from_peer: NodeId, origin: NodeId, now_raw_ns: i64) -> bool {
        self.entries
            .get(&(from_peer, origin))
            .is_some_and(|&(_, _, until)| now_raw_ns < until)
    }

    /// Records a bad-signature verification failure for `(from_peer, origin)` at `now_raw_ns`.
    /// Returns `true` if the bucket reached exhaustion and entered the 30 s damp window.
    pub fn record_bad_sig(&mut self, from_peer: NodeId, origin: NodeId, now_raw_ns: i64) -> bool {
        let key = (from_peer, origin);
        let max_scaled = (self.burst as u128).saturating_mul(Self::SCALE);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, &(_, ts, _))| ts)
                .map(|(&k, _)| k)
            {
                self.entries.remove(&oldest);
            }
        }
        let entry = self
            .entries
            .entry(key)
            .or_insert((max_scaled, now_raw_ns, i64::MIN));
        let dt_ns = now_raw_ns.saturating_sub(entry.1).max(0) as u128;
        let refill = dt_ns.saturating_mul(Self::REFILL_PER_NS);
        entry.0 = entry.0.saturating_add(refill).min(max_scaled);
        entry.1 = now_raw_ns;
        if entry.0 >= Self::SCALE {
            entry.0 -= Self::SCALE;
            if entry.0 < Self::SCALE {
                entry.2 = now_raw_ns.saturating_add(self.damp_duration_ns);
                return true;
            }
            false
        } else {
            entry.0 = 0;
            entry.2 = now_raw_ns.saturating_add(self.damp_duration_ns);
            true
        }
    }

    /// Removes all damping entries referencing `node` as either ingress peer or origin (W5 #6 + P1-5).
    pub fn purge_peer(&mut self, node: NodeId) {
        self.entries
            .retain(|&(from_peer, origin), _| from_peer != node && origin != node);
    }
}

/// E3 single-epoch negotiation state machine (`v2 <-> v3`).
///
/// - Starts in `V2`, or in `V3` via [`Self::starting_in_v3`] when no origin may use `veer/v2`.
/// - Upgrades `V2 -> V3` only when `mode != Off && wire_epoch == Auto`, at least one remote
///   live origin exists, and EVERY live origin advertises `LSA_CAP_V3_READY` and is active in
///   `VerifiedRegistry` continuously for `upgrade_hold_s` seconds. The first upgrade after a start
///   skips the hold once [`Self::note_v3_frame`] has seen authenticated `veer/v3` traffic.
/// - Reverts `V3 -> V2` IMMEDIATELY (zero hold delay) on the first tick where any live origin
///   lacks `LSA_CAP_V3_READY` (e.g. a v0.5.0 node joins/rejoins).
#[derive(Debug, Clone)]
pub struct WireEpochController {
    active: ActiveWireEpoch,
    upgrade_hold_s: u64,
    ready_since_mono_s: Option<u64>,
    v3_frame_seen: bool,
    pub transitions_to_v3: u64,
    pub transitions_to_v2: u64,
}

impl Default for WireEpochController {
    fn default() -> Self {
        Self::new(5)
    }
}

impl WireEpochController {
    pub fn new(upgrade_hold_s: u64) -> Self {
        Self {
            active: ActiveWireEpoch::V2,
            upgrade_hold_s,
            ready_since_mono_s: None,
            v3_frame_seen: false,
            transitions_to_v3: 0,
            transitions_to_v2: 0,
        }
    }

    /// Controller that is on `V3` from the first frame, for nodes that ignore flooded `veer/v2`.
    pub fn starting_in_v3(upgrade_hold_s: u64) -> Self {
        Self {
            active: ActiveWireEpoch::V3,
            ..Self::new(upgrade_hold_s)
        }
    }

    /// Records an authenticated `veer/v3` frame from a peer: that peer has either held the whole fleet
    /// ready itself or its registry allows no `veer/v2` origin. A node that has just started then need
    /// not wait while Enforce peers ignore its `veer/v2` floods. If a `veer/v2` origin shows up after
    /// all, the usual immediate downgrade applies, and so does the full hold from then on.
    #[inline]
    pub fn note_v3_frame(&mut self) {
        self.v3_frame_seen = true;
    }

    #[inline]
    pub fn active(&self) -> ActiveWireEpoch {
        self.active
    }

    /// Evaluates E3 epoch state for the current tick.
    /// Returns `Some(new_epoch)` if the active TX epoch transitioned on this tick.
    pub fn evaluate(
        &mut self,
        mode: IdentityMode,
        wire_epoch_cfg: WireEpochMode,
        has_valid_identity: bool,
        has_remote_origins: bool,
        all_origins_v3_ready: bool,
        mono_s: u64,
    ) -> Option<ActiveWireEpoch> {
        let eligible = mode != IdentityMode::Off
            && wire_epoch_cfg == WireEpochMode::Auto
            && has_valid_identity
            && has_remote_origins
            && all_origins_v3_ready;

        if !eligible {
            self.ready_since_mono_s = None;
            // Immediate fail-safe downgrade when any origin lacks V3_READY or identity is disabled.
            if self.active == ActiveWireEpoch::V3
                && (!all_origins_v3_ready
                    || mode == IdentityMode::Off
                    || wire_epoch_cfg == WireEpochMode::V2
                    || !has_valid_identity)
            {
                self.active = ActiveWireEpoch::V2;
                self.transitions_to_v2 += 1;
                return Some(ActiveWireEpoch::V2);
            }
            return None;
        }

        if self.active == ActiveWireEpoch::V3 {
            return None;
        }
        let since = *self.ready_since_mono_s.get_or_insert(mono_s);
        let first_upgrade = self.transitions_to_v3 == 0 && self.transitions_to_v2 == 0;
        let hold_s = if first_upgrade && self.v3_frame_seen {
            0
        } else {
            self.upgrade_hold_s
        };
        if mono_s.saturating_sub(since) >= hold_s {
            self.active = ActiveWireEpoch::V3;
            self.transitions_to_v3 += 1;
            return Some(ActiveWireEpoch::V3);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official RFC 8032 Section 7.1 Ed25519 Test Vectors 1 and 2.
    #[test]
    fn rfc8032_ed25519_test_vectors() {
        // Test 1: empty message
        let seed1 =
            parse_hex_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let expected_pk1 =
            parse_hex_32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let expected_sig1 = parse_hex_64(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();
        let id1 = NodeIdentity::from_seed(seed1).unwrap();
        assert_eq!(id1.ed25519_pk(), expected_pk1);
        let sig1 = id1.sign(b"");
        assert_eq!(sig1, expected_sig1);
        assert!(verify_ed25519_sig(&expected_pk1, b"", &sig1));
        assert!(!verify_ed25519_sig(&expected_pk1, b"x", &sig1));

        // Test 2: single byte 0x72
        let seed2 =
            parse_hex_32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
                .unwrap();
        let expected_pk2 =
            parse_hex_32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .unwrap();
        let expected_sig2 = parse_hex_64(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        let id2 = NodeIdentity::from_seed(seed2).unwrap();
        assert_eq!(id2.ed25519_pk(), expected_pk2);
        let sig2 = id2.sign(&[0x72]);
        assert_eq!(sig2, expected_sig2);
        assert!(verify_ed25519_sig(&expected_pk2, &[0x72], &sig2));
    }

    /// Official RFC 7748 Section 6.1 X25519 Diffie-Hellman test vector plus symmetric pair MAC KDF.
    #[test]
    fn rfc7748_x25519_and_symmetric_pair_mac() {
        let a_sk = x25519::SecretKey::from_slice(
            &parse_hex_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap(),
        )
        .unwrap();
        let b_pk = x25519::PublicKey::from_slice(
            &parse_hex_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap(),
        )
        .unwrap();
        let shared = b_pk.dh(&a_sk).unwrap();
        let expected_shared =
            parse_hex_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .unwrap();
        assert_eq!(shared.as_ref(), &expected_shared[..]);

        // Pair MAC derived from Ed25519 seeds MUST be symmetric across (1, 2) and (2, 1).
        let id1 = NodeIdentity::from_seed([0x11; 32]).unwrap();
        let id2 = NodeIdentity::from_seed([0x22; 32]).unwrap();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let k12 = id1.derive_pair_mac_key(n1, n2, &id2.ed25519_pk()).unwrap();
        let k21 = id2.derive_pair_mac_key(n2, n1, &id1.ed25519_pk()).unwrap();
        assert_eq!(k12, k21);
        assert_ne!(k12, [0u8; 32]);
    }

    #[test]
    fn signed_registry_verify_revocation_and_tamper() {
        let admin_seed = [0xAA; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let id1 = NodeIdentity::from_seed([0x01; 32]).unwrap();
        let id2 = NodeIdentity::from_seed([0x02; 32]).unwrap();
        let id3 = NodeIdentity::from_seed([0x03; 32]).unwrap();

        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: vec![
                RegistryNodeRecord {
                    node_id: 1,
                    ed25519_pk: encode_hex(&id1.ed25519_pk()),
                    roles: vec!["headend".to_string()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 2,
                    ed25519_pk: encode_hex(&id2.ed25519_pk()),
                    roles: vec!["relay".to_string()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 3,
                    ed25519_pk: encode_hex(&id3.ed25519_pk()),
                    roles: vec![],
                    revoked: true,
                },
            ],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let vr = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), NodeId::new(1).unwrap(), &id1)
            .unwrap();
        assert!(matches!(
            vr.lookup(NodeId::new(2).unwrap()),
            RegistryLookup::Active(_)
        ));
        assert_eq!(vr.lookup(NodeId::new(3).unwrap()), RegistryLookup::Revoked);
        assert_eq!(vr.lookup(NodeId::new(99).unwrap()), RegistryLookup::Unknown);
        assert!(vr.pair_mac_key(NodeId::new(2).unwrap()).is_some());
        assert!(vr.pair_mac_key(NodeId::new(3).unwrap()).is_none());

        // Tampering any field fails admin_sig verification.
        let mut bad = reg.clone();
        bad.generation = 2;
        assert!(bad.verify_admin_sig(&admin.ed25519_pk()).is_err());
    }

    #[test]
    fn origin_verify_limiter_enforces_burst_128_and_refill_64_per_s() {
        let mut lim = OriginVerifyLimiter::default();
        let n2 = NodeId::new(2).unwrap();
        let t0 = 10_000_000_000i64;
        for _ in 0..128 {
            assert!(lim.allow(n2, t0));
        }
        assert!(
            !lim.allow(n2, t0),
            "129th verify at same ns must hit budget"
        );
        // After 500 ms, 32 tokens refill.
        let t1 = t0 + 500_000_000;
        for _ in 0..32 {
            assert!(lim.allow(n2, t1));
        }
        assert!(!lim.allow(n2, t1));
    }

    #[test]
    fn e3_epoch_negotiation_hold_upgrade_and_immediate_v05_downgrade() {
        let mut ctl = WireEpochController::new(5);
        assert_eq!(ctl.active(), ActiveWireEpoch::V2);
        // Mixed cluster (v0.5 present -> all_origins_v3_ready = false) stays V2 forever.
        for t in 0..20 {
            assert_eq!(
                ctl.evaluate(
                    IdentityMode::Enforce,
                    WireEpochMode::Auto,
                    true,
                    true,
                    false,
                    t
                ),
                None
            );
            assert_eq!(ctl.active(), ActiveWireEpoch::V2);
        }
        // All-v0.6 cluster upgrades after continuous 5 s hold.
        for t in 20..25 {
            assert_eq!(
                ctl.evaluate(
                    IdentityMode::Enforce,
                    WireEpochMode::Auto,
                    true,
                    true,
                    true,
                    t
                ),
                None
            );
            assert_eq!(ctl.active(), ActiveWireEpoch::V2);
        }
        assert_eq!(
            ctl.evaluate(
                IdentityMode::Enforce,
                WireEpochMode::Auto,
                true,
                true,
                true,
                25
            ),
            Some(ActiveWireEpoch::V3)
        );
        assert_eq!(ctl.active(), ActiveWireEpoch::V3);

        // v0.5 rejoin reverts to V2 IMMEDIATELY (within 1 tick / refresh).
        assert_eq!(
            ctl.evaluate(
                IdentityMode::Enforce,
                WireEpochMode::Auto,
                true,
                true,
                false,
                26
            ),
            Some(ActiveWireEpoch::V2)
        );
        assert_eq!(ctl.active(), ActiveWireEpoch::V2);
        assert_eq!(ctl.transitions_to_v3, 1);
        assert_eq!(ctl.transitions_to_v2, 1);
    }

    #[test]
    fn e3_restart_joins_v3_fleet_without_hold_but_later_upgrades_wait() {
        let step = |ctl: &mut WireEpochController, ready: bool, t: u64| {
            ctl.evaluate(
                IdentityMode::Observe,
                WireEpochMode::Auto,
                true,
                true,
                ready,
                t,
            )
        };
        let mut ctl = WireEpochController::new(30);
        ctl.note_v3_frame();
        // A live origin that is not ready still wins over the hint.
        assert_eq!(step(&mut ctl, false, 1), None);
        assert_eq!(step(&mut ctl, true, 2), Some(ActiveWireEpoch::V3));
        assert_eq!(step(&mut ctl, false, 3), Some(ActiveWireEpoch::V2));
        // After a downgrade the full hold applies again.
        ctl.note_v3_frame();
        assert_eq!(step(&mut ctl, true, 4), None);
        assert_eq!(step(&mut ctl, true, 33), None);
        assert_eq!(step(&mut ctl, true, 34), Some(ActiveWireEpoch::V3));
    }

    /// W5 #6: Atomic persistence of registry generation floor (tmp + fsync + rename) leaves no
    /// stray tmp files and parses cleanly across monotonic updates.
    #[test]
    fn registry_generation_persist_atomic() {
        let uniq = format!(
            "veer-reg-gen-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(uniq);
        let state_path = dir.join("registry.generation");
        assert_eq!(
            read_persisted_registry_generation(&state_path).unwrap(),
            None
        );

        write_persisted_registry_generation_atomic(&state_path, 7).unwrap();
        assert_eq!(
            read_persisted_registry_generation(&state_path).unwrap(),
            Some(7)
        );
        write_persisted_registry_generation_atomic(&state_path, 42).unwrap();
        assert_eq!(
            read_persisted_registry_generation(&state_path).unwrap(),
            Some(42)
        );

        // Verify no leftover .tmp files remain in parent directory.
        let entries: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["registry.generation".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const SENTINEL: [u8; 32] = [0x5E; 32];

    fn nid(n: u16) -> NodeId {
        NodeId::new(n).unwrap()
    }

    fn ident(seed: u8) -> NodeIdentity {
        NodeIdentity::from_seed([seed; 32]).unwrap()
    }

    fn admin_pk() -> [u8; 32] {
        ident(0xAA).ed25519_pk()
    }

    /// `(node_id, key seed, revoked)` records signed by the test admin.
    fn signed_reg(generation: u64, nodes: &[(u16, u8, bool)]) -> MeshRegistry {
        let mut reg = MeshRegistry {
            generation,
            admin_sig: String::new(),
            nodes: nodes
                .iter()
                .map(|&(node_id, seed, revoked)| RegistryNodeRecord {
                    node_id,
                    ed25519_pk: encode_hex(&ident(seed).ed25519_pk()),
                    roles: vec!["old".to_string()],
                    revoked,
                })
                .collect(),
        };
        reg.sign_with_admin([0xAA; 32]).unwrap();
        reg
    }

    /// Node 1's view with every cached key replaced by a value no derivation yields.
    fn poisoned(reg: &MeshRegistry) -> VerifiedRegistry {
        let mut vr = VerifiedRegistry::build(reg, &admin_pk(), nid(1), &ident(1)).unwrap();
        for e in vr.nodes.values_mut() {
            if let Some(k) = e.pair_mac_key.as_mut() {
                *k = SENTINEL;
            }
        }
        vr
    }

    fn reuse(reg: &MeshRegistry, prev: &VerifiedRegistry) -> VerifiedRegistry {
        VerifiedRegistry::build_reusing(reg, &admin_pk(), nid(1), &ident(1), Some(prev)).unwrap()
    }

    fn fresh_key(reg: &MeshRegistry, peer: u16) -> Option<[u8; 32]> {
        VerifiedRegistry::build(reg, &admin_pk(), nid(1), &ident(1))
            .unwrap()
            .pair_mac_key(nid(peer))
    }

    #[test]
    fn build_reusing_carries_cached_pair_key_for_unchanged_pk() {
        let prev = poisoned(&signed_reg(1, &[(1, 1, false), (2, 2, false)]));
        let mut reg = signed_reg(2, &[(1, 1, false), (2, 2, false)]);
        reg.nodes[1].roles = vec!["relay".to_string()];
        reg.sign_with_admin([0xAA; 32]).unwrap();
        let next = reuse(&reg, &prev);
        assert_eq!(next.generation, 2);
        assert_eq!(
            next.pair_mac_key(nid(2)),
            Some(SENTINEL),
            "DH must be skipped"
        );
        assert!(next.has_role(nid(2), "relay") && !next.has_role(nid(2), "old"));
        assert_eq!(next.pair_mac_key(nid(1)), None);
    }

    #[test]
    fn build_reusing_recomputes_on_rotation_unrevoke_and_new_node() {
        let prev = poisoned(&signed_reg(
            1,
            &[(1, 1, false), (2, 2, false), (3, 3, true)],
        ));
        let reg = signed_reg(
            2,
            &[(1, 1, false), (2, 22, false), (3, 3, false), (4, 4, false)],
        );
        let next = reuse(&reg, &prev);
        for peer in [2, 3, 4] {
            assert_eq!(
                next.pair_mac_key(nid(peer)),
                fresh_key(&reg, peer),
                "peer {peer}"
            );
            assert!(next.pair_mac_key(nid(peer)).is_some_and(|k| k != SENTINEL));
        }
    }

    #[test]
    fn build_reusing_drops_key_on_revoke_or_removal_and_rederives_on_readd() {
        let prev = poisoned(&signed_reg(
            1,
            &[(1, 1, false), (2, 2, false), (3, 3, false)],
        ));
        let cut = signed_reg(2, &[(1, 1, false), (2, 2, true)]);
        let next = reuse(&cut, &prev);
        for peer in [2, 3] {
            assert_eq!(next.pair_mac_key(nid(peer)), None);
        }
        assert!(next.nodes[&nid(2)].pair_mac_key.is_none());
        assert!(!next.nodes.contains_key(&nid(3)));

        let back = signed_reg(3, &[(1, 1, false), (2, 2, false), (3, 3, false)]);
        let readded = reuse(&back, &next);
        for peer in [2, 3] {
            assert_eq!(readded.pair_mac_key(nid(peer)), fresh_key(&back, peer));
        }
    }

    #[test]
    fn build_reusing_ignores_cache_from_other_local_identity() {
        let reg = signed_reg(1, &[(1, 1, false), (2, 2, false), (3, 3, false)]);

        // Same registry, different local node_id.
        let mut other_id = VerifiedRegistry::build(&reg, &admin_pk(), nid(3), &ident(3)).unwrap();
        other_id.nodes.get_mut(&nid(2)).unwrap().pair_mac_key = Some(SENTINEL);
        assert_eq!(
            reuse(&reg, &other_id).pair_mac_key(nid(2)),
            fresh_key(&reg, 2)
        );

        // Different local node_id holding the same local key: only the id check rejects it.
        let twin = signed_reg(1, &[(1, 1, false), (2, 2, false), (3, 1, false)]);
        let mut same_key = VerifiedRegistry::build(&twin, &admin_pk(), nid(3), &ident(1)).unwrap();
        same_key.nodes.get_mut(&nid(2)).unwrap().pair_mac_key = Some(SENTINEL);
        assert_eq!(
            reuse(&twin, &same_key).pair_mac_key(nid(2)),
            fresh_key(&twin, 2)
        );

        // Same local node_id, different local secret.
        let old_reg = signed_reg(1, &[(1, 11, false), (2, 2, false)]);
        let mut other_key =
            VerifiedRegistry::build(&old_reg, &admin_pk(), nid(1), &ident(11)).unwrap();
        other_key.nodes.get_mut(&nid(2)).unwrap().pair_mac_key = Some(SENTINEL);
        assert_eq!(
            reuse(&reg, &other_key).pair_mac_key(nid(2)),
            fresh_key(&reg, 2)
        );
    }

    #[test]
    fn verified_registry_wipes_cached_pair_keys() {
        let mut vr = poisoned(&signed_reg(1, &[(1, 1, false), (2, 2, false)]));
        vr.wipe_pair_keys();
        assert_eq!(vr.pair_mac_key(nid(2)), Some([0u8; 32]));
    }

    #[test]
    fn build_reusing_still_rejects_bad_admin_sig() {
        let mut reg = signed_reg(1, &[(1, 1, false), (2, 2, false)]);
        let prev = poisoned(&reg);
        reg.generation = 2;
        let res =
            VerifiedRegistry::build_reusing(&reg, &admin_pk(), nid(1), &ident(1), Some(&prev));
        assert!(res.is_err_and(|e| e.contains("admin_sig")));
    }

    #[test]
    fn non_ascii_hex_of_the_right_length_is_an_error_not_a_panic() {
        // Two-byte 'e-acute' at an odd offset: a byte-pair slice would split it.
        let h32 = format!("0\u{e9}{}", "0".repeat(61));
        let h64 = format!("0\u{e9}{}", "0".repeat(125));
        assert_eq!((h32.len(), h64.len()), (64, 128));
        assert!(parse_hex_32(&h32).is_err());
        assert!(parse_hex_64(&h64).is_err());

        // Both are read from a registry whose signature is not yet verified.
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: h64,
            nodes: Vec::new(),
        };
        assert!(reg
            .verify_admin_sig(&[0u8; 32])
            .unwrap_err()
            .contains("admin_sig"));
        reg.admin_sig = "00".repeat(64);
        reg.nodes.push(RegistryNodeRecord {
            node_id: 1,
            ed25519_pk: h32,
            roles: Vec::new(),
            revoked: false,
        });
        assert!(reg
            .verify_admin_sig(&[0u8; 32])
            .unwrap_err()
            .contains("ed25519_pk"));
    }
}
