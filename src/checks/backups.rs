use super::{expand_glob, walk_files, CheckContext, CheckResult, Exposure, Finding, Severity};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_AGE_SECS: u64 = 7 * 86_400;

pub fn stale_or_missing(ctx: &CheckContext) -> CheckResult {
    let mut dirs: Vec<PathBuf> = vec![ctx.path("/var/backups"), ctx.path("/root/backups")];
    dirs.extend(expand_glob(ctx, "/home/*/backups"));
    dirs.extend(expand_glob(ctx, "/opt/*/backups"));

    let existing: Vec<_> = dirs.into_iter().filter(|d| d.is_dir()).collect();
    if existing.is_empty() {
        return CheckResult::finding(Finding::new(
            "VG-BAK-001",
            "Backup missing or older than 7 days",
            Severity::Medium,
            Exposure::Local,
            vec!["no backup directories found under common paths".into()],
            "Create a backup directory and write a fresh backup within 7 days",
            vec![],
        ));
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut newest: Option<(PathBuf, u64)> = None;
    for dir in &existing {
        let mut files = Vec::new();
        walk_files(dir, &mut files);
        for f in files {
            if let Ok(meta) = std::fs::metadata(&f) {
                if let Ok(modified) = meta.modified() {
                    if let Ok(dur) = modified.duration_since(UNIX_EPOCH) {
                        let ts = dur.as_secs();
                        if newest.as_ref().map(|(_, t)| ts > *t).unwrap_or(true) {
                            newest = Some((f, ts));
                        }
                    }
                }
            }
        }
    }

    let Some((path, ts)) = newest else {
        return CheckResult::finding(Finding::new(
            "VG-BAK-001",
            "Backup missing or older than 7 days",
            Severity::Medium,
            Exposure::Local,
            vec![format!(
                "backup dirs exist but contain no files ({})",
                existing
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )],
            "Write a fresh backup into a common backup directory",
            vec![],
        ));
    };

    if now.saturating_sub(ts) > MAX_AGE_SECS {
        let age_days = now.saturating_sub(ts) / 86_400;
        return CheckResult::finding(Finding::new(
            "VG-BAK-001",
            "Backup missing or older than 7 days",
            Severity::Medium,
            Exposure::Local,
            vec![format!(
                "newest backup {} is {age_days} day(s) old",
                path.display()
            )],
            "Run your backup job; keep newest backup file under 7 days old",
            vec![],
        ));
    }

    CheckResult::empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_backup_finding() {
        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.push("tests/fixtures/host-a");
        let r = stale_or_missing(&CheckContext::new(root));
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].id, "VG-BAK-001");
    }
}
