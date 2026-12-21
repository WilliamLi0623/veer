// SPDX-License-Identifier: MIT OR Apache-2.0
//! `veerctl mesh` CLI (`O5` `keygen` in PR 11; `validate`/`plan`/`render` added in PR 13).
//! Zero `tokio` and zero `veerd` dependency.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use veer_common::{encode_hex, MeshRegistry, NodeIdentity};

/// Returns `true` if `path` (or its nearest existing canonical ancestor) lies inside a Git
/// working tree (has any ancestor containing `.git`), preventing accidental key commits.
pub fn is_inside_git_repo(path: &Path) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    // Canonicalize the nearest existing ancestor so `..` and symlinks cannot evade the guard.
    let mut probe: Option<PathBuf> = None;
    for anc in abs.ancestors() {
        if anc.exists() {
            probe = Some(anc.canonicalize().unwrap_or_else(|_| anc.to_path_buf()));
            break;
        }
    }
    let start = probe.unwrap_or(abs);
    for anc in start.ancestors() {
        if anc.join(".git").exists() {
            return true;
        }
    }
    false
}

/// Generates a fresh 32-byte OS CSPRNG Ed25519 node seed at `out_path` (`0600`, no overwrite),
/// refusing paths inside a Git repository working tree. Returns `(ed25519_pk_hex, x25519_pk_hex)`.
pub fn generate_node_key(out_path: &Path) -> Result<(String, String), String> {
    if is_inside_git_repo(out_path) {
        return Err(format!(
            "refusing to write private key inside a Git repository working tree: {}",
            out_path.display()
        ));
    }
    if out_path.exists() {
        return Err(format!(
            "refusing to overwrite existing key file: {}",
            out_path.display()
        ));
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    let id = NodeIdentity::from_seed(seed)?;
    let seed_hex = format!("{}\n", encode_hex(&seed));
    // Best-effort zeroize stack seed copy before returning.
    seed.fill(0);

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create parent dir {}: {e}", parent.display()))?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(out_path)
        .map_err(|e| format!("create key file {}: {e}", out_path.display()))?;
    f.write_all(seed_hex.as_bytes())
        .map_err(|e| format!("write key file {}: {e}", out_path.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync key file {}: {e}", out_path.display()))?;

    Ok((encode_hex(&id.ed25519_pk()), encode_hex(&id.x25519_pk())))
}

pub fn run_mesh_cli(args: &[String]) -> Result<i32, String> {
    let sub = args.first().map(String::as_str).unwrap_or("--help");
    match sub {
        "keygen" => {
            let mut out: Option<&str> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--out" | "-o" => {
                        out = Some(
                            args.get(i + 1)
                                .ok_or_else(|| "missing value for --out".to_string())?
                                .as_str(),
                        );
                        i += 2;
                    }
                    "-h" | "--help" => {
                        println!("veerctl mesh keygen --out <path>");
                        return Ok(0);
                    }
                    other => return Err(format!("unknown mesh keygen arg: {other}")),
                }
            }
            let out_path = Path::new(out.ok_or_else(|| "missing required --out <path>".to_string())?);
            let (ed_pk, x_pk) = generate_node_key(out_path)?;
            println!("wrote 0600 Ed25519 seed to {}", out_path.display());
            println!("ed25519_pk = \"{ed_pk}\"");
            println!("x25519_pk  = \"{x_pk}\"");
            Ok(0)
        }
        "sign-registry" => {
            let mut admin_key: Option<&str> = None;
            let mut in_path: Option<&str> = None;
            let mut out_path: Option<&str> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--admin-key" => {
                        admin_key = Some(
                            args.get(i + 1)
                                .ok_or_else(|| "missing value for --admin-key".to_string())?
                                .as_str(),
                        );
                        i += 2;
                    }
                    "--in" => {
                        in_path = Some(
                            args.get(i + 1)
                                .ok_or_else(|| "missing value for --in".to_string())?
                                .as_str(),
                        );
                        i += 2;
                    }
                    "--out" | "-o" => {
                        out_path = Some(
                            args.get(i + 1)
                                .ok_or_else(|| "missing value for --out".to_string())?
                                .as_str(),
                        );
                        i += 2;
                    }
                    "-h" | "--help" => {
                        println!("veerctl mesh sign-registry --admin-key <path> --in <registry.toml> --out <registry.toml>");
                        return Ok(0);
                    }
                    other => return Err(format!("unknown mesh sign-registry arg: {other}")),
                }
            }
            let ak = Path::new(admin_key.ok_or_else(|| "missing required --admin-key <path>".to_string())?);
            let inp = Path::new(in_path.ok_or_else(|| "missing required --in <path>".to_string())?);
            let outp = Path::new(out_path.ok_or_else(|| "missing required --out <path>".to_string())?);
            let admin = NodeIdentity::load_seed_file(ak)?;
            let mut reg = MeshRegistry::from_file(inp)?;
            reg.sign_with_admin_identity(&admin)?;
            let rendered = reg.to_toml_string()?;
            std::fs::write(outp, rendered)
                .map_err(|e| format!("write signed registry {}: {e}", outp.display()))?;
            println!("signed registry generation={} nodes={} mesh_admin_pk={}", reg.generation, reg.nodes.len(), encode_hex(&admin.ed25519_pk()));
            Ok(0)
        }
        "-h" | "--help" | "help" => {
            println!("veerctl mesh <keygen|sign-registry>");
            println!("  keygen --out <path>   Generate a 0600 Ed25519/X25519 node seed outside any Git working tree");
            println!("  sign-registry --admin-key <path> --in <registry.toml> --out <registry.toml>   Sign a mesh registry with admin key");
            Ok(0)
        }
        other => Err(format!("unknown mesh subcommand '{other}' (expected: keygen, sign-registry)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_keygen_writes_valid_seed_and_refuses_overwrite_and_repo_tree() {
        // 1) Refuses paths inside current Git repository working tree.
        let in_repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("should-never-exist.key");
        assert!(is_inside_git_repo(&in_repo));
        assert!(generate_node_key(&in_repo).is_err());
        assert!(!in_repo.exists());

        // 2) Generates valid seed outside repo (std::env::temp_dir), refuses overwrite, loads cleanly.
        let uniq = format!(
            "veer-test-keygen-{}-{}.key",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let out = std::env::temp_dir().join(&uniq);
        if is_inside_git_repo(&out) {
            return; // defensive if runner tmp itself is inside a git repo
        }
        let (ed_pk, x_pk) = generate_node_key(&out).unwrap();
        assert_eq!(ed_pk.len(), 64);
        assert_eq!(x_pk.len(), 64);
        // Refuses overwrite.
        assert!(generate_node_key(&out).is_err());
        // Seed loads back to the exact same Ed25519 and X25519 public keys.
        let loaded = NodeIdentity::load_seed_file(&out).unwrap();
        assert_eq!(encode_hex(&loaded.ed25519_pk()), ed_pk);
        assert_eq!(encode_hex(&loaded.x25519_pk()), x_pk);

        // 3) Sign a registry with an admin key and verify signature loads cleanly.
        let admin_path = std::env::temp_dir().join(format!("{uniq}.admin.key"));
        let reg_in = std::env::temp_dir().join(format!("{uniq}.reg.in.toml"));
        let reg_out = std::env::temp_dir().join(format!("{uniq}.reg.out.toml"));
        let (admin_pk, _) = generate_node_key(&admin_path).unwrap();
        std::fs::write(
            &reg_in,
            format!(
                "generation = 1\nadmin_sig = \"\"\n\n[[nodes]]\nnode_id = 1\ned25519_pk = \"{ed_pk}\"\nroles = [\"node\"]\nrevoked = false\n"
            ),
        )
        .unwrap();
        let rc = run_mesh_cli(&[
            "sign-registry".into(),
            "--admin-key".into(),
            admin_path.to_string_lossy().into_owned(),
            "--in".into(),
            reg_in.to_string_lossy().into_owned(),
            "--out".into(),
            reg_out.to_string_lossy().into_owned(),
        ])
        .unwrap();
        assert_eq!(rc, 0);
        let signed = MeshRegistry::from_file(&reg_out).unwrap();
        let admin_pk_bytes = veer_common::parse_hex_32(&admin_pk).unwrap();
        signed.verify_admin_sig(&admin_pk_bytes).unwrap();
        let _ = std::fs::remove_file(&out);
        let _ = std::fs::remove_file(&admin_path);
        let _ = std::fs::remove_file(&reg_in);
        let _ = std::fs::remove_file(&reg_out);
    }
}
