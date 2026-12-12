use crate::config::Config;
use crate::rules::{builtin_rules, Finding, Rule, ScannedFile};
use anyhow::{Context, Result};
use ignore::WalkBuilder;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Max text file size to read into memory for line-based scanning (2 MiB).
const MAX_TEXT_SCAN_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug)]
pub struct ScanReport {
    pub root: PathBuf,
    pub files_scanned: usize,
    pub rules_executed: usize,
    pub findings: Vec<Finding>,
}

/// Scans a repository (or only git-diff changed files when `diff_base` is provided).
pub fn scan_repository(
    root: &Path,
    config: &Config,
    diff_base: Option<&str>,
) -> Result<ScanReport> {
    let all_rules = builtin_rules();
    let active_rules: Vec<Box<dyn Rule>> = all_rules
        .into_iter()
        .filter(|r| !config.is_rule_disabled(r.meta().id))
        .collect();

    let mut findings = Vec::new();

    // 1. Repository-wide checks (always run unless disabled)
    for rule in &active_rules {
        findings.extend(rule.check_repo(root, config));
    }

    // 2. Collect candidate files
    let files = if let Some(base_ref) = diff_base {
        collect_diff_files(root, base_ref)?
    } else {
        collect_all_files(root)
    };

    let mut files_scanned = 0;

    for abs_path in files {
        let rel_path = match abs_path.strip_prefix(root) {
            Ok(p) => p.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };

        if rel_path.is_empty() || config.is_path_ignored(&rel_path) {
            continue;
        }

        let metadata = match std::fs::metadata(&abs_path) {
            Ok(m) if m.is_file() => m,
            _ => continue,
        };
        let size_bytes = metadata.len();

        let text_content = if size_bytes <= MAX_TEXT_SCAN_BYTES {
            std::fs::read(&abs_path).ok().and_then(|bytes| {
                // Skip binary files containing NUL bytes
                if bytes.iter().take(4096).any(|&b| b == 0) {
                    None
                } else {
                    String::from_utf8(bytes).ok()
                }
            })
        } else {
            None
        };

        let scanned = ScannedFile {
            rel_path: &rel_path,
            abs_path: &abs_path,
            size_bytes,
            content: text_content.as_deref(),
        };

        for rule in &active_rules {
            findings.extend(rule.check_file(&scanned, config));
        }

        files_scanned += 1;
    }

    // Deterministic output ordering: file -> line -> rule_id
    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    Ok(ScanReport {
        root: root.to_path_buf(),
        files_scanned,
        rules_executed: active_rules.len(),
        findings,
    })
}

fn collect_all_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(false) // include .github/workflows!
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != "target" && name != "node_modules"
        })
        .build();

    for entry in walker.flatten() {
        if entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            out.push(entry.into_path());
        }
    }
    out
}

fn collect_diff_files(root: &Path, base_ref: &str) -> Result<Vec<PathBuf>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["diff", "--name-only", "--diff-filter=ACMRTUXB", base_ref])
        .output()
        .context("Failed to execute `git diff` for --diff mode")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("`git diff {base_ref}` failed: {}", stderr.trim());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
            continue;
        }
        let full = root.join(trimmed);
        if full.is_file() {
            paths.push(full);
        }
    }
    Ok(paths)
}
