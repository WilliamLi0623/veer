// SPDX-License-Identifier: MIT OR Apache-2.0
//! A script that the build workflow runs in a path-gated job must itself open that gate.

#[test]
fn every_script_ci_runs_is_matched_by_a_path_filter() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/ci.yml");
    let yml = std::fs::read_to_string(path).unwrap();
    // The `rust` and `ebpf` filters come first, as `grep -qE '^(a|b|c$)'`: prefixes, or exact paths.
    let gates: Vec<String> = yml
        .lines()
        .filter_map(|l| l.split_once("grep -qE '^(")?.1.split_once(")'"))
        .take(2)
        .flat_map(|(alts, _)| alts.split('|'))
        .map(|a| a.replace('\\', ""))
        .collect();
    let scripts: Vec<&str> = yml
        .split_whitespace()
        .filter(|t| t.starts_with("scripts/"))
        .collect();
    assert!(
        !gates.is_empty() && !scripts.is_empty(),
        "workflow layout changed"
    );
    for script in scripts {
        let matched = gates.iter().any(|g| match g.strip_suffix('$') {
            Some(exact) => script == exact,
            None => script.starts_with(g.as_str()),
        });
        assert!(
            matched,
            "a change to {script} alone would skip the job that runs it"
        );
    }
}
