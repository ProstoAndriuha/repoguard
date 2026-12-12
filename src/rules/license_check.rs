use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, Severity};
use std::path::Path;

/// HYG002: Verifies the repository contains a valid, non-template LICENSE file.
pub struct LicenseCheckRule;

const LICENSE_CANDIDATES: &[&str] = &[
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "COPYING",
];

const TEMPLATE_PLACEHOLDERS: &[&str] = &[
    "[year]",
    "[yyyy]",
    "[fullname]",
    "[name of copyright owner]",
    "<copyright holders>",
    "<year>",
];

impl Rule for LicenseCheckRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "HYG002",
            name: "valid-license",
            category: "hygiene",
            default_severity: Severity::Error,
            description: "Ensure a valid, non-empty LICENSE file exists without unreplaced copyright placeholders.",
        }
    }

    fn check_repo(&self, root: &Path, _config: &Config) -> Vec<Finding> {
        let found = LICENSE_CANDIDATES
            .iter()
            .map(|name| (*name, root.join(name)))
            .find(|(_, path)| path.is_file());

        let Some((name, path)) = found else {
            return vec![Finding {
                rule_id: self.meta().id.to_string(),
                severity: Severity::Error,
                file: "LICENSE".to_string(),
                line: None,
                message: "Repository is missing a LICENSE file.".to_string(),
                remediation: "Add an OSI-approved license (e.g. MIT or Apache-2.0) in `LICENSE` at the repository root.".to_string(),
            }];
        };

        let content = std::fs::read_to_string(&path).unwrap_or_default();
        if content.trim().len() < 40 {
            return vec![Finding {
                rule_id: self.meta().id.to_string(),
                severity: Severity::Error,
                file: name.to_string(),
                line: Some(1),
                message: format!("`{name}` appears empty or truncated."),
                remediation:
                    "Populate `LICENSE` with the full text of your chosen open-source license."
                        .to_string(),
            }];
        }

        let mut findings = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            for placeholder in TEMPLATE_PLACEHOLDERS {
                if lower.contains(placeholder) {
                    findings.push(Finding {
                        rule_id: self.meta().id.to_string(),
                        severity: Severity::Warning,
                        file: name.to_string(),
                        line: Some(idx + 1),
                        message: format!(
                            "License file contains unreplaced template placeholder `{placeholder}`."
                        ),
                        remediation: "Replace template placeholders with the actual copyright year and author/organization name.".to_string(),
                    });
                }
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn flags_missing_license_and_template_placeholder() {
        let dir = tempdir().unwrap();
        let res = LicenseCheckRule.check_repo(dir.path(), &Config::default());
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].rule_id, "HYG002");

        std::fs::write(
            dir.path().join("LICENSE"),
            "MIT License\n\nCopyright (c) [year] [fullname]\n\nPermission is hereby granted...",
        )
        .unwrap();
        let res2 = LicenseCheckRule.check_repo(dir.path(), &Config::default());
        assert_eq!(res2.len(), 2);
    }
}
