use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};
use regex::Regex;
use std::sync::OnceLock;

/// GHA003: Detects untrusted GitHub expression interpolation inside `run:` shell commands.
pub struct ScriptInjectionRule;

fn untrusted_expr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits|pages)|github\.head_ref|inputs\.)[^}]*\}\}",
        )
        .unwrap()
    })
}

fn is_gha_yaml(rel_path: &str) -> bool {
    (rel_path.starts_with(".github/workflows/")
        && (rel_path.ends_with(".yml") || rel_path.ends_with(".yaml")))
        || rel_path == "action.yml"
        || rel_path == "action.yaml"
}

impl Rule for ScriptInjectionRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "GHA003",
            name: "gha-script-injection",
            category: "supply-chain",
            default_severity: Severity::Critical,
            description: "Detect untrusted `${{ github.event.* }}` or `${{ inputs.* }}` interpolation inside `run:` shell blocks.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        if !is_gha_yaml(file.rel_path) {
            return Vec::new();
        }
        let Some(content) = file.content else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        let mut in_run_block = false;
        let mut run_indent: usize = 0;

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = line.len() - line.trim_start().len();

            if in_run_block && indent <= run_indent {
                in_run_block = false;
            }

            let is_run_line = trimmed.starts_with("run:") || trimmed.starts_with("- run:");
            if is_run_line {
                if trimmed.ends_with('|') || trimmed.ends_with('>') || trimmed.ends_with("|-") {
                    in_run_block = true;
                    run_indent = indent;
                }
                if let Some(m) = untrusted_expr_regex().find(line) {
                    findings.push(make_finding(file.rel_path, idx + 1, m.as_str()));
                }
                continue;
            }

            if in_run_block {
                if let Some(m) = untrusted_expr_regex().find(line) {
                    findings.push(make_finding(file.rel_path, idx + 1, m.as_str()));
                }
            }
        }

        findings
    }
}

fn make_finding(file: &str, line: usize, expr: &str) -> Finding {
    Finding {
        rule_id: "GHA003".to_string(),
        severity: Severity::Critical,
        file: file.to_string(),
        line: Some(line),
        message: format!(
            "Potential GitHub Actions script injection via `{expr}` inside `run:`."
        ),
        remediation: "Pass untrusted expressions through an `env:` variable (e.g. `env: { TITLE: ${{ github.event.pull_request.title }} }`) and reference `\"$TITLE\"` in the shell script.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn catches_script_injection_in_run_and_allows_env() {
        let yaml = r#"
steps:
  - name: Safe
    env:
      TITLE: ${{ github.event.pull_request.title }}
    run: echo "$TITLE"
  - name: Unsafe
    run: |
      echo "${{ github.event.issue.title }}"
"#;
        let file = ScannedFile {
            rel_path: ".github/workflows/pr.yml",
            abs_path: Path::new(".github/workflows/pr.yml"),
            size_bytes: yaml.len() as u64,
            content: Some(yaml),
        };
        let findings = ScriptInjectionRule.check_file(&file, &Config::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(9));
    }
}
