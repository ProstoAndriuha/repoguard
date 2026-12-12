use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};
use regex::Regex;
use std::sync::OnceLock;

/// SEC001: Scans repository text files for leaked API keys, tokens, and private keys.
pub struct SecretLeakRule;

struct Pattern {
    name: &'static str,
    regex: Regex,
}

fn patterns() -> &'static [Pattern] {
    static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            Pattern {
                name: "OpenAI / Anthropic API Key",
                regex: Regex::new(r"\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{24,}\b").unwrap(),
            },
            Pattern {
                name: "xAI API Key",
                regex: Regex::new(r"\bxai-[A-Za-z0-9_-]{24,}\b").unwrap(),
            },
            Pattern {
                name: "GitHub Token",
                regex: Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{24,}\b").unwrap(),
            },
            Pattern {
                name: "Google API Key",
                regex: Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap(),
            },
            Pattern {
                name: "AWS Access Key ID",
                regex: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
            },
            Pattern {
                name: "Stripe Secret Key",
                regex: Regex::new(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b").unwrap(),
            },
            Pattern {
                name: "Slack Bot/User Token",
                regex: Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b").unwrap(),
            },
            Pattern {
                name: "Private Key Material",
                regex: Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
                    .unwrap(),
            },
        ]
    })
}

fn redact(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 10 {
        return "***".to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}...{tail}")
}

impl Rule for SecretLeakRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "SEC001",
            name: "secret-leak",
            category: "security",
            default_severity: Severity::Critical,
            description: "Detect hardcoded API keys, cloud tokens, and private keys committed to the repository.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        let Some(content) = file.content else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            // Allow explicit inline suppression comment for test fixtures
            if line.contains("repoguard:ignore") {
                continue;
            }
            for pat in patterns() {
                if let Some(m) = pat.regex.find(line) {
                    findings.push(Finding {
                        rule_id: self.meta().id.to_string(),
                        severity: Severity::Critical,
                        file: file.rel_path.to_string(),
                        line: Some(idx + 1),
                        message: format!(
                            "Potential {} leaked (`{}`).",
                            pat.name,
                            redact(m.as_str())
                        ),
                        remediation: "Remove the secret from source control, load it from environment variables / secret manager, and rotate the compromised credential immediately.".to_string(),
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
    fn detects_and_redacts_secret_and_respects_ignore() {
        let secret_line = format!("TOKEN=ghp_{}\n", "A".repeat(36)); // repoguard:ignore
        let ignored_line = format!("TEST=ghp_{} # repoguard:ignore\n", "B".repeat(36));
        let body = format!("{secret_line}{ignored_line}");
        let file = ScannedFile {
            rel_path: "src/app.rs",
            abs_path: Path::new("src/app.rs"),
            size_bytes: body.len() as u64,
            content: Some(&body),
        };
        let findings = SecretLeakRule.check_file(&file, &Config::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(1));
        assert!(!findings[0].message.contains("AAAAAAAAAA"));
    }
}
