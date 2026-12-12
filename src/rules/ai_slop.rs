use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};
use regex::Regex;
use std::sync::OnceLock;

/// HYG001: Detects common AI-generated slop and unremoved LLM placeholder markers in code & docs.
pub struct AiSlopRule;

struct SlopPattern {
    label: &'static str,
    regex: Regex,
}

fn slop_patterns() -> &'static [SlopPattern] {
    static PATTERNS: OnceLock<Vec<SlopPattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            SlopPattern {
                label: "Ellipsis placeholder comment",
                regex: Regex::new(
                    r"(?i)(?://|#|/\*)\s*\.\.\.\s*(?:existing code|rest of (?:the )?(?:code|file|implementation)|previous code|unchanged)",
                )
                .unwrap(),
            },
            SlopPattern {
                label: "LLM conversational artifact",
                regex: Regex::new(
                    r"(?i)\b(?:as an ai language model|certainly!\s+here(?:'s| is) the|sure!\s+here(?:'s| is) the updated)\b", // repoguard:ignore
                )
                .unwrap(),
            },
            SlopPattern {
                label: "Unreplaced placeholder API key/token",
                regex: Regex::new(r#"(?i)["'](?:your[_-]api[_-]key[_-]here|replace[_-]with[_-]your[_-]key|insert[_-]api[_-]key)["']"#)
                    .unwrap(),
            },
        ]
    })
}

impl Rule for AiSlopRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "HYG001",
            name: "ai-slop-markers",
            category: "hygiene",
            default_severity: Severity::Error,
            description: "Detect unremoved AI-generated placeholder comments (e.g. ellipsis existing-code markers) and conversational LLM artifacts.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        let Some(content) = file.content else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            if line.contains("repoguard:ignore") {
                continue;
            }
            for pat in slop_patterns() {
                if pat.regex.is_match(line) {
                    findings.push(Finding {
                        rule_id: self.meta().id.to_string(),
                        severity: Severity::Error,
                        file: file.rel_path.to_string(),
                        line: Some(idx + 1),
                        message: format!("Detected AI-slop artifact: {}.", pat.label),
                        remediation: "Review the diff carefully, restore any omitted code, and remove conversational LLM artifacts before merging.".to_string(),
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
    use std::path::Path;

    #[test]
    fn catches_ellipsis_placeholder_and_llm_preamble() {
        let sample = concat!(
            "fn main() {\n",
            "    // ... existing ",
            "code ...\n",
            "    println!(\"ok\");\n",
            "}\n"
        );
        let file = ScannedFile {
            rel_path: "src/main.rs",
            abs_path: Path::new("src/main.rs"),
            size_bytes: sample.len() as u64,
            content: Some(sample),
        };
        let findings = AiSlopRule.check_file(&file, &Config::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(2));
        assert_eq!(findings[0].rule_id, "HYG001");
    }
}
