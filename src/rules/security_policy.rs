use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, Severity};
use std::path::Path;

/// HYG003: Checks that the repository publishes a `SECURITY.md` vulnerability reporting policy.
pub struct SecurityPolicyRule;

const CANDIDATES: &[&str] = &["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"];

impl Rule for SecurityPolicyRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "HYG003",
            name: "security-policy",
            category: "hygiene",
            default_severity: Severity::Warning,
            description: "Ensure a `SECURITY.md` file exists so researchers can responsibly disclose vulnerabilities.",
        }
    }

    fn check_repo(&self, root: &Path, _config: &Config) -> Vec<Finding> {
        let exists = CANDIDATES.iter().any(|p| root.join(p).is_file());
        if exists {
            return Vec::new();
        }
        vec![Finding {
            rule_id: self.meta().id.to_string(),
            severity: Severity::Warning,
            file: "SECURITY.md".to_string(),
            line: None,
            message: "Repository is missing a `SECURITY.md` vulnerability disclosure policy."
                .to_string(),
            remediation: "Add `SECURITY.md` (or `.github/SECURITY.md`) documenting supported versions and private vulnerability reporting instructions.".to_string(),
        }]
    }
}
