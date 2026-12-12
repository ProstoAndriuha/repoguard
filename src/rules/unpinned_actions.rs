use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};
use regex::Regex;
use std::sync::OnceLock;

/// GHA001: Flags third-party GitHub Actions not pinned to a full 40-char commit SHA.
pub struct UnpinnedActionsRule;

fn uses_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^\s*(?:-\s*)?uses:\s*["']?([^"'\s#]+)["']?"#).unwrap())
}

fn sha_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{40}$").unwrap())
}

fn is_workflow_file(rel_path: &str) -> bool {
    (rel_path.starts_with(".github/workflows/")
        && (rel_path.ends_with(".yml") || rel_path.ends_with(".yaml")))
        || rel_path == "action.yml"
        || rel_path == "action.yaml"
}

impl Rule for UnpinnedActionsRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "GHA001",
            name: "unpinned-github-action",
            category: "supply-chain",
            default_severity: Severity::Error,
            description:
                "Require third-party GitHub Actions to be pinned to a full 40-character commit SHA.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        if !is_workflow_file(file.rel_path) {
            return Vec::new();
        }
        let Some(content) = file.content else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            let Some(caps) = uses_regex().captures(line) else {
                continue;
            };
            let target = &caps[1];

            // Local composite actions (`./...`) are pinned by the repository commit itself.
            if target.starts_with("./") {
                continue;
            }
            // Docker digest pinning (`docker://image@sha256:...`)
            if target.starts_with("docker://") {
                if !target.contains("@sha256:") {
                    findings.push(Finding {
                        rule_id: self.meta().id.to_string(),
                        severity: Severity::Error,
                        file: file.rel_path.to_string(),
                        line: Some(idx + 1),
                        message: format!(
                            "Docker action `{target}` is not pinned to a `@sha256:` digest."
                        ),
                        remediation:
                            "Pin Docker actions to an immutable `@sha256:<digest>` reference."
                                .to_string(),
                    });
                }
                continue;
            }

            let is_pinned = target
                .split_once('@')
                .map(|(_, git_ref)| sha_regex().is_match(git_ref))
                .unwrap_or(false);

            if !is_pinned {
                findings.push(Finding {
                    rule_id: self.meta().id.to_string(),
                    severity: Severity::Error,
                    file: file.rel_path.to_string(),
                    line: Some(idx + 1),
                    message: format!(
                        "GitHub Action `{target}` is not pinned to a full 40-character commit SHA."
                    ),
                    remediation: "Pin third-party actions to a full commit SHA (e.g. `uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`) to prevent tag-hijacking supply-chain attacks.".to_string(),
                });
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn flags_tag_pinned_and_allows_sha_pinned() {
        let yaml = r#"
steps:
  - uses: actions/checkout@v4
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
  - uses: ./local-action
"#;
        let file = ScannedFile {
            rel_path: ".github/workflows/ci.yml",
            abs_path: Path::new(".github/workflows/ci.yml"),
            size_bytes: yaml.len() as u64,
            content: Some(yaml),
        };
        let findings = UnpinnedActionsRule.check_file(&file, &Config::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(3));
        assert_eq!(findings[0].rule_id, "GHA001");
    }
}
