// SPDX-License-Identifier: MIT OR Apache-2.0
//! A script that the build workflow runs in a path-gated job must itself open that gate.
//! The skip list of kernel-t2.yml is tested by scripts/ci/test_t2_gate.py.

use std::collections::BTreeSet;
use std::path::Path;

/// `scripts/*.sh` and `*.py` named outside comment lines, whatever stands before the `scripts/`
/// (`./`, `"$PWD/`, `${REPO_ROOT}/`, nothing).
fn script_refs(text: &str) -> Vec<&str> {
    let word = |c: char| c.is_ascii_alphanumeric() || "_.-/".contains(c);
    let mut refs = Vec::new();
    for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
        for (at, _) in line.match_indices("scripts/") {
            let before = line[..at].chars().next_back();
            if before.is_some_and(|c| c != '/' && word(c)) {
                continue;
            }
            let rest = &line[at..];
            let path = &rest[..rest.find(|c| !word(c)).unwrap_or(rest.len())];
            if path.ends_with(".sh") || path.ends_with(".py") {
                refs.push(path);
            }
        }
    }
    refs
}

/// The scripts a workflow names, and those they name in turn.
fn scripts_run(root: &Path, workflow: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![workflow.to_owned()];
    while let Some(text) = todo.pop() {
        for name in script_refs(&text) {
            if let Ok(body) = std::fs::read_to_string(root.join(name)) {
                if seen.insert(name.to_owned()) {
                    todo.push(body);
                }
            }
        }
    }
    seen
}

/// The jobs that the `changes` job can skip. The others run on every pull request.
fn path_gated_jobs(yml: &str) -> String {
    let mut jobs: Vec<String> = Vec::new();
    for line in yml.lines() {
        if line.starts_with("  ") && !line.starts_with("   ") && line.ends_with(':') {
            jobs.push(String::new());
        }
        if let Some(job) = jobs.last_mut() {
            job.push_str(line);
            job.push('\n');
        }
    }
    jobs.retain(|job| job.contains("needs.changes.outputs."));
    jobs.concat()
}

#[test]
fn every_way_of_naming_a_script_is_seen() {
    let text = "bash scripts/a.sh\n./scripts/b.sh\nsudo \"$PWD/scripts/ci/c.py\" x\n\
                \"${REPO_ROOT}/scripts/d.sh\"\n# scripts/comment.sh\nmyscripts/e.sh scripts/f\\.sh";
    assert_eq!(
        script_refs(text),
        [
            "scripts/a.sh",
            "scripts/b.sh",
            "scripts/ci/c.py",
            "scripts/d.sh"
        ]
    );
}

#[test]
fn every_script_ci_runs_is_matched_by_a_path_filter() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let yml = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    // The `rust` and `ebpf` filters come first, as `grep -qE '^(a|b|c$)'`: prefixes, or exact paths.
    let gates: Vec<String> = yml
        .lines()
        .filter_map(|l| l.split_once("grep -qE '^(")?.1.split_once(")'"))
        .take(2)
        .flat_map(|(alts, _)| alts.split('|'))
        .map(|a| a.replace('\\', ""))
        .collect();
    let scripts = scripts_run(&root, &path_gated_jobs(&yml));
    assert!(
        !gates.is_empty() && !scripts.is_empty(),
        "workflow layout changed"
    );
    for script in &scripts {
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
