mod checks;

use checks::{all_checks, run_checks, CheckContext, Finding, Severity};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser, Debug)]
#[command(name = "vps-guard", version = VERSION, about = "Read-only local-first Linux VPS audit")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the read-only audit
    Audit {
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = MinSeverity::Low)]
        min_severity: MinSeverity,
        #[arg(long, value_enum, default_value_t = FailOn::High)]
        fail_on: FailOn,
        /// Prefix every filesystem read (and command mocks) with DIR
        #[arg(long, default_value = "/")]
        root: PathBuf,
        /// Comma-separated check ids to run
        #[arg(long, value_delimiter = ',')]
        checks: Option<Vec<String>>,
    },
    /// List built-in checks
    ListChecks,
    /// Print version
    Version,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Md,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum MinSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<MinSeverity> for Severity {
    fn from(v: MinSeverity) -> Self {
        match v {
            MinSeverity::Info => Severity::Info,
            MinSeverity::Low => Severity::Low,
            MinSeverity::Medium => Severity::Medium,
            MinSeverity::High => Severity::High,
            MinSeverity::Critical => Severity::Critical,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FailOn {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl FailOn {
    fn threshold(self) -> Option<Severity> {
        match self {
            FailOn::None => None,
            FailOn::Low => Some(Severity::Low),
            FailOn::Medium => Some(Severity::Medium),
            FailOn::High => Some(Severity::High),
            FailOn::Critical => Some(Severity::Critical),
        }
    }
}

#[derive(Serialize)]
struct Report {
    version: String,
    host: String,
    generated_at: String,
    checks_run: Vec<String>,
    summary: Summary,
    findings: Vec<Finding>,
}

struct TextExtras {
    notes: Vec<String>,
    one_fix_today: Option<OneFix>,
}

#[derive(Serialize)]
struct Summary {
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
    info: usize,
}

#[derive(Serialize)]
struct OneFix {
    id: String,
    title: String,
    score: u32,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Version => {
            println!("vps-guard {VERSION}");
            ExitCode::SUCCESS
        }
        Commands::ListChecks => {
            for c in all_checks() {
                println!(
                    "{}\t{}\t{}",
                    c.meta.id,
                    c.meta.default_severity.as_str(),
                    c.meta.title
                );
            }
            ExitCode::SUCCESS
        }
        Commands::Audit {
            format,
            out,
            min_severity,
            fail_on,
            root,
            checks,
        } => match run_audit(format, out, min_severity, fail_on, root, checks) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        },
    }
}

fn run_audit(
    format: OutputFormat,
    out: Option<PathBuf>,
    min_severity: MinSeverity,
    fail_on: FailOn,
    root: PathBuf,
    checks: Option<Vec<String>>,
) -> Result<ExitCode, String> {
    if !root.exists() {
        return Err(format!("root path does not exist: {}", root.display()));
    }

    let ctx = CheckContext::new(&root);
    let filter = checks.as_deref();
    let result = run_checks(&ctx, filter);

    let min: Severity = min_severity.into();
    let mut findings: Vec<Finding> = result
        .findings
        .into_iter()
        .filter(|f| f.severity >= min)
        .collect();
    findings.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.title.cmp(&b.title))
    });

    let checks_run: Vec<String> = all_checks()
        .iter()
        .filter(|c| {
            filter
                .map(|ids| ids.iter().any(|id| id.eq_ignore_ascii_case(c.meta.id)))
                .unwrap_or(true)
        })
        .map(|c| c.meta.id.to_string())
        .collect();

    let summary = Summary {
        critical: findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count(),
        high: findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count(),
        medium: findings
            .iter()
            .filter(|f| f.severity == Severity::Medium)
            .count(),
        low: findings
            .iter()
            .filter(|f| f.severity == Severity::Low)
            .count(),
        info: findings
            .iter()
            .filter(|f| f.severity == Severity::Info)
            .count(),
    };

    let one = one_fix_today(&findings);
    let host = hostname_for(&root);
    let generated_at = iso8601_now();

    let report = Report {
        version: VERSION.to_string(),
        host,
        generated_at,
        checks_run,
        summary,
        findings: findings.clone(),
    };
    let extras = TextExtras {
        notes: result.notes,
        one_fix_today: one,
    };

    let rendered = match format {
        OutputFormat::Json => serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
        OutputFormat::Text => render_text(&report, &extras),
        OutputFormat::Md => render_md(&report, &extras),
    };

    if let Some(path) = out {
        let mut f =
            std::fs::File::create(&path).map_err(|e| format!("write {}: {e}", path.display()))?;
        f.write_all(rendered.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
    } else {
        print!("{rendered}");
        if !rendered.ends_with('\n') {
            println!();
        }
    }

    let code = match fail_on.threshold() {
        None => ExitCode::SUCCESS,
        Some(th) => {
            if findings.iter().any(|f| f.severity >= th) {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
    };
    Ok(code)
}

fn one_fix_today(findings: &[Finding]) -> Option<OneFix> {
    // Highest score wins; on tie, lexicographically first id.
    findings
        .iter()
        .max_by(|a, b| a.score.cmp(&b.score).then_with(|| b.id.cmp(&a.id)))
        .map(|f| OneFix {
            id: f.id.clone(),
            title: f.title.clone(),
            score: f.score,
        })
}

fn hostname_for(root: &std::path::Path) -> String {
    let p = if root == std::path::Path::new("/") {
        PathBuf::from("/etc/hostname")
    } else {
        root.join("etc/hostname")
    };
    if let Ok(s) = std::fs::read_to_string(p) {
        let h = s.trim();
        if !h.is_empty() {
            return h.to_string();
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".into())
}

fn iso8601_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Minimal UTC timestamp YYYY-MM-DDTHH:MM:SSZ
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (y, m, d) = civil_from_days(days as i64);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

fn render_text(r: &Report, x: &TextExtras) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "vps-guard {}  host={}  at={}\n",
        r.version, r.host, r.generated_at
    ));
    out.push_str(&format!(
        "summary: critical={} high={} medium={} low={} info={}\n",
        r.summary.critical, r.summary.high, r.summary.medium, r.summary.low, r.summary.info
    ));
    if !x.notes.is_empty() {
        out.push_str("notes:\n");
        for n in &x.notes {
            out.push_str(&format!("  - {n}\n"));
        }
    }
    out.push('\n');
    if r.findings.is_empty() {
        out.push_str("No findings at or above min-severity.\n");
    } else {
        for f in &r.findings {
            out.push_str(&format!(
                "[{}] {}  score={}  exposure={}\n",
                f.severity, f.id, f.score, f.exposure
            ));
            out.push_str(&format!("  {}\n", f.title));
            for e in &f.evidence {
                out.push_str(&format!("  evidence: {e}\n"));
            }
            out.push_str(&format!("  fix: {}\n", f.fix));
            if !f.refs.is_empty() {
                out.push_str(&format!("  refs: {}\n", f.refs.join(", ")));
            }
            out.push('\n');
        }
    }
    match &x.one_fix_today {
        Some(o) => out.push_str(&format!("ONE FIX TODAY: {} {}\n", o.id, o.title)),
        None => out.push_str("ONE FIX TODAY: none\n"),
    }
    out
}

fn render_md(r: &Report, x: &TextExtras) -> String {
    let mut out = String::new();
    out.push_str(&format!("# vps-guard {}\n\n", r.version));
    out.push_str(&format!("- host: `{}`\n", r.host));
    out.push_str(&format!("- generated: `{}`\n\n", r.generated_at));
    out.push_str(&format!(
        "| critical | high | medium | low | info |\n| --- | --- | --- | --- | --- |\n| {} | {} | {} | {} | {} |\n\n",
        r.summary.critical, r.summary.high, r.summary.medium, r.summary.low, r.summary.info
    ));
    for f in &r.findings {
        out.push_str(&format!(
            "## {} ({}) score {}\n\n{}\n\n",
            f.id, f.severity, f.score, f.title
        ));
        out.push_str("Evidence:\n\n");
        for e in &f.evidence {
            out.push_str(&format!("- `{e}`\n"));
        }
        out.push_str(&format!("\nFix: `{}`\n\n", f.fix));
    }
    match &x.one_fix_today {
        Some(o) => out.push_str(&format!("ONE FIX TODAY: {} {}\n", o.id, o.title)),
        None => out.push_str("ONE FIX TODAY: none\n"),
    }
    out
}
