use crate::rules::{builtin_rules, Finding, Severity};
use crate::scanner::ScanReport;
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Pretty,
    Github,
    Sarif,
    Json,
}

pub fn format_report(report: &ScanReport, format: OutputFormat) -> String {
    match format {
        OutputFormat::Pretty => format_pretty(report),
        OutputFormat::Github => format_github(report),
        OutputFormat::Sarif => format_sarif(report),
        OutputFormat::Json => format_json(report),
    }
}

fn format_pretty(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "repoguard scanned {} files with {} rules\n",
        report.files_scanned, report.rules_executed
    ));

    if report.findings.is_empty() {
        out.push_str("✓ All checks passed — 0 findings.\n");
        return out;
    }

    out.push('\n');
    for f in &report.findings {
        let loc = match f.line {
            Some(l) => format!("{}:{l}", f.file),
            None => f.file.clone(),
        };
        let badge = match f.severity {
            Severity::Critical => "CRIT",
            Severity::Error => "ERR ",
            Severity::Warning => "WARN",
            Severity::Info => "INFO",
        };
        out.push_str(&format!(
            "[{badge}] {} ({}) {}\n  -> {}\n  fix: {}\n\n",
            f.rule_id,
            f.severity.as_str(),
            loc,
            f.message,
            f.remediation
        ));
    }

    let crit = count_sev(&report.findings, Severity::Critical);
    let err = count_sev(&report.findings, Severity::Error);
    let warn = count_sev(&report.findings, Severity::Warning);
    out.push_str(&format!(
        "Summary: {} finding(s) ({crit} critical, {err} error, {warn} warning)\n",
        report.findings.len()
    ));
    out
}

fn format_github(report: &ScanReport) -> String {
    let mut out = String::new();
    for f in &report.findings {
        let cmd = f.severity.gha_command();
        let line_part = f.line.map(|l| format!(",line={l}")).unwrap_or_default();
        let msg = escape_gha(&format!("{} — {}", f.message, f.remediation));
        out.push_str(&format!(
            "::{cmd} file={}{line_part},title=repoguard {}::{msg}\n",
            f.file, f.rule_id
        ));
    }
    if report.findings.is_empty() {
        out.push_str(&format!(
            "::notice title=repoguard::All checks passed ({} files scanned, 0 findings).\n",
            report.files_scanned
        ));
    }
    out
}

fn format_json(report: &ScanReport) -> String {
    let payload = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "files_scanned": report.files_scanned,
        "rules_executed": report.rules_executed,
        "finding_count": report.findings.len(),
        "findings": report.findings,
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

fn format_sarif(report: &ScanReport) -> String {
    let rules_meta: Vec<_> = builtin_rules()
        .into_iter()
        .map(|r| {
            let m = r.meta();
            json!({
                "id": m.id,
                "name": m.name,
                "shortDescription": { "text": m.description },
                "properties": {
                    "category": m.category,
                    "tags": [m.category, "repoguard"]
                }
            })
        })
        .collect();

    let results: Vec<_> = report
        .findings
        .iter()
        .map(|f| {
            let mut physical = json!({
                "artifactLocation": { "uri": f.file }
            });
            if let Some(line) = f.line {
                physical["region"] = json!({ "startLine": line });
            }
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{} ({})", f.message, f.remediation) },
                "locations": [{ "physicalLocation": physical }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "repoguard",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/ProstoAndriuha/repoguard",
                    "rules": rules_meta
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}

fn count_sev(findings: &[Finding], sev: Severity) -> usize {
    findings.iter().filter(|f| f.severity == sev).count()
}

fn escape_gha(input: &str) -> String {
    input
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}
