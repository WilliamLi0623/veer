// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn version_flag_prints_name_and_version() {
    // bench/manifest.py records this line and rejects a binary without it.
    for flag in ["--version", "-V"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_veer-ab-probe"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            concat!("veer-ab-probe ", env!("CARGO_PKG_VERSION"))
        );
    }
}
