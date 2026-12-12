use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};

/// GHA002: Require explicit minimal `permissions:` in GitHub Actions workflows
/// and forbid `permissions: write-all`.
pub struct WorkflowPermissionsRule;

fn is_workflow_yaml(rel_path: &str) -> bool {
    rel_path.starts_with(".github/workflows/")
        && (rel_path.ends_with(".yml") || rel_path.ends_with(".yaml"))
}

impl Rule for WorkflowPermissionsRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "GHA002",
            name: "workflow-permissions",
            category: "supply-chain",
            default_severity: Severity::Error,
            description: "Require explicit least-privilege `permissions:` blocks in GitHub Actions workflows.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        if !is_workflow_yaml(file.rel_path) {
            return Vec::new();
        }
        let Some(content) = file.content else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        let mut has_permissions = false;

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with("permissions:") {
                has_permissions = true;
                if trimmed.contains("write-all") {
                    findings.push(Finding {
                        rule_id: self.meta().id.to_string(),
                        severity: Severity::Critical,
                        file: file.rel_path.to_string(),
                        line: Some(idx + 1),
                        message: "Workflow grants overly broad `permissions: write-all`.".to_string(),
                        remediation: "Set top-level `permissions: { contents: read }` and grant narrower write scopes only on the specific jobs that need them.".to_string(),
                    });
                }
            }
        }

        if !has_permissions {
            findings.push(Finding {
                rule_id: self.meta().id.to_string(),
                severity: Severity::Warning,
                file: file.rel_path.to_string(),
                line: Some(1),
                message: "Workflow is missing an explicit `permissions:` block.".to_string(),
                remediation: "Add top-level `permissions: { contents: read }` to enforce least privilege on `GITHUB_TOKEN`.".to_string(),
            });
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn flags_missing_and_write_all_permissions() {
        let missing = "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n";
        let f1 = ScannedFile {
            rel_path: ".github/workflows/ci.yml",
            abs_path: Path::new(".github/workflows/ci.yml"),
            size_bytes: missing.len() as u64,
            content: Some(missing),
        };
        let res1 = WorkflowPermissionsRule.check_file(&f1, &Config::default());
        assert_eq!(res1.len(), 1);
        assert_eq!(res1[0].severity, Severity::Warning);

        let write_all = "name: Bad\npermissions: write-all\n";
        let f2 = ScannedFile {
            rel_path: ".github/workflows/bad.yml",
            abs_path: Path::new(".github/workflows/bad.yml"),
            size_bytes: write_all.len() as u64,
            content: Some(write_all),
        };
        let res2 = WorkflowPermissionsRule.check_file(&f2, &Config::default());
        assert_eq!(res2.len(), 1);
        assert_eq!(res2[0].severity, Severity::Critical);
    }
}
