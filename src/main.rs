use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use repoguard::config::Config;
use repoguard::output::{format_report, OutputFormat};
use repoguard::rules::{builtin_rules, Severity};
use repoguard::scanner::scan_repository;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "repoguard",
    version,
    about = "Fast CLI & GitHub Action for PR and repository security & anti-AI-slop hygiene"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliFormat {
    Pretty,
    Github,
    Sarif,
    Json,
}

impl From<CliFormat> for OutputFormat {
    fn from(value: CliFormat) -> Self {
        match value {
            CliFormat::Pretty => OutputFormat::Pretty,
            CliFormat::Github => OutputFormat::Github,
            CliFormat::Sarif => OutputFormat::Sarif,
            CliFormat::Json => OutputFormat::Json,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Info,
    Warning,
    Error,
    Critical,
    Never,
}

impl FailOn {
    fn threshold(self) -> Option<Severity> {
        match self {
            FailOn::Info => Some(Severity::Info),
            FailOn::Warning => Some(Severity::Warning),
            FailOn::Error => Some(Severity::Error),
            FailOn::Critical => Some(Severity::Critical),
            FailOn::Never => None,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a repository or PR diff for security, supply-chain, and hygiene issues
    Check {
        /// Target repository directory
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format
        #[arg(long, value_enum, default_value = "pretty")]
        format: CliFormat,

        /// Optional path to write SARIF/JSON/text output instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,

        /// Minimum severity that causes a non-zero exit code
        #[arg(long, value_enum, default_value = "error")]
        fail_on: FailOn,

        /// Path to repoguard.toml configuration file
        #[arg(long)]
        config: Option<PathBuf>,

        /// Scan only files changed relative to a git ref (e.g. origin/main...HEAD)
        #[arg(long)]
        diff: Option<String>,
    },

    /// List all built-in rules
    Rules,

    /// Generate a starter repoguard.toml in the current directory
    Init {
        /// Overwrite existing repoguard.toml
        #[arg(long)]
        force: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Check {
            path,
            format,
            out,
            fail_on,
            config,
            diff,
        } => {
            let cfg_path = config.unwrap_or_else(|| path.join("repoguard.toml"));
            let cfg = if cfg_path.is_file() {
                Config::load_from_path(&cfg_path)?
            } else {
                Config::default()
            };

            let report = scan_repository(&path, &cfg, diff.as_deref())?;
            let rendered = format_report(&report, format.into());

            if let Some(out_path) = out {
                std::fs::write(&out_path, &rendered)?;
            } else {
                print!("{rendered}");
            }

            if let Some(threshold) = fail_on.threshold() {
                let failed = report.findings.iter().any(|f| f.severity >= threshold);
                if failed {
                    std::process::exit(1);
                }
            }
        }

        Commands::Rules => {
            println!(
                "{:<8} {:<24} {:<14} {:<10} DESCRIPTION",
                "ID", "NAME", "CATEGORY", "SEVERITY"
            );
            for rule in builtin_rules() {
                let m = rule.meta();
                println!(
                    "{:<8} {:<24} {:<14} {:<10} {}",
                    m.id,
                    m.name,
                    m.category,
                    m.default_severity.as_str(),
                    m.description
                );
            }
        }

        Commands::Init { force } => {
            let dest = PathBuf::from("repoguard.toml");
            if dest.exists() && !force {
                anyhow::bail!("repoguard.toml already exists (pass --force to overwrite)");
            }
            let template = r#"# repoguard configuration
# Disable specific rule IDs if needed (e.g. ["HYG003"])
disable = []

# Ignore paths containing these substrings
ignore_paths = ["tests/fixtures"]

# Maximum allowed file size in bytes for HYG004 (default: 2 MiB)
max_file_bytes = 2097152
"#;
            std::fs::write(&dest, template)?;
            println!("Created repoguard.toml");
        }
    }

    Ok(())
}
