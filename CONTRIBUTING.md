# Contributing to repoguard

We love community contributions! `repoguard` is intentionally designed so that **each rule is a single self-contained file** under `src/rules/` — making new rules ideal first contributions.

## Local Development

```bash
git clone https://github.com/ProstoAndriuha/repoguard.git
cd repoguard

cargo test --all-targets
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# Run repoguard on itself!
cargo run -- check . --fail-on warning
```

## How to Add a New Rule in 3 Steps

1. Create a new file `src/rules/<your_rule>.rs` implementing `Rule`:

```rust
use crate::config::Config;
use crate::rules::{Finding, Rule, RuleMeta, ScannedFile, Severity};

pub struct MyRule;

impl Rule for MyRule {
    fn meta(&self) -> RuleMeta {
        RuleMeta {
            id: "HYG005",
            name: "my-rule-name",
            category: "hygiene",
            default_severity: Severity::Warning,
            description: "One-line description of what this rule detects.",
        }
    }

    fn check_file(&self, file: &ScannedFile<'_>, _config: &Config) -> Vec<Finding> {
        // Inspect file.rel_path, file.content, file.size_bytes
        Vec::new()
    }
}
```

2. Export the module and register it in `builtin_rules()` inside `src/rules/mod.rs`.
3. Add unit tests right inside your rule file and update the rule table in `README.md`.

## Pull Request Checklist

- Link the issue (`Closes #...`)
- One logical change per PR
- Pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `cargo run -- check . --fail-on warning`
