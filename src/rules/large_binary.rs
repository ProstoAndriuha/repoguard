use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};

/// HYG004: Flags oversized files or accidental committed binaries (> 2 MiB by default).
pub struct LargeBinaryRule;

const DEFAULT_MAX_BYTES: u64 = 2 * 1024 * 1024;

impl Rule for LargeBinaryRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "HYG004",
            name: "large-file-or-binary",
            category: "hygiene",
            default_severity: Severity::Warning,
            description: "Flag oversized files or accidental binaries committed to the repository.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, config: &Config) -> Vec<Finding> {
        let limit = config.max_file_bytes.unwrap_or(DEFAULT_MAX_BYTES);
        if file.size_bytes <= limit {
            return Vec::new();
        }
        let mb = file.size_bytes as f64 / (1024.0 * 1024.0);
        let limit_mb = limit as f64 / (1024.0 * 1024.0);
        vec![Finding {
            rule_id: self.meta().id.to_string(),
            severity: Severity::Warning,
            file: file.rel_path.to_string(),
            line: None,
            message: format!(
                "File `{}` is {:.2} MiB (exceeds {:.2} MiB limit).",
                file.rel_path, mb, limit_mb
            ),
            remediation: "Avoid committing build artifacts or large blobs directly to Git; use Git LFS, release assets, or add the path to `.gitignore`.".to_string(),
        }]
    }
}
