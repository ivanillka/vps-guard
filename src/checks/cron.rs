use super::{
    is_world_writable, walk_files, CheckContext, CheckResult, Exposure, Finding, Severity,
};
use std::path::PathBuf;

pub fn world_writable(ctx: &CheckContext) -> CheckResult {
    let mut roots: Vec<PathBuf> = Vec::new();
    for pattern in [
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron",
        "/var/spool/cron/crontabs",
    ] {
        let p = ctx.path(pattern);
        if p.exists() {
            roots.push(p);
        }
    }
    // Also check /etc/crontab itself and /etc/cron* files
    let etc = ctx.path("/etc");
    if etc.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&etc) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let n = name.to_string_lossy();
                if n == "crontab" || n.starts_with("cron") {
                    roots.push(ent.path());
                }
            }
        }
    }

    let mut evidence = Vec::new();
    let mut notes = Vec::new();
    let mut walk_capped = false;
    let mut seen = std::collections::HashSet::new();
    for root in roots {
        let mut files = Vec::new();
        if root.is_file() {
            files.push(root);
        } else if walk_files(&root, &mut files) {
            walk_capped = true;
        }
        for f in files {
            let key = f.display().to_string();
            if !seen.insert(key.clone()) {
                continue;
            }
            match std::fs::metadata(&f) {
                Ok(meta) => {
                    if is_world_writable(&meta) {
                        use std::os::unix::fs::PermissionsExt;
                        evidence.push(format!(
                            "{key} mode {:o}",
                            meta.permissions().mode() & 0o777
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return CheckResult::note(format!(
                        "VG-CRON-001: permission denied on {key}; skipped"
                    ));
                }
                Err(_) => {}
            }
        }
    }

    if walk_capped {
        notes.push("walk capped at 50000 entries".into());
    }

    if evidence.is_empty() {
        return if notes.is_empty() {
            CheckResult::empty()
        } else {
            CheckResult {
                findings: vec![],
                notes,
            }
        };
    }

    let mut result = CheckResult::finding(Finding::new(
        "VG-CRON-001",
        "World-writable cron files",
        Severity::High,
        Exposure::Local,
        evidence,
        "chmod o-w on world-writable cron files and directories",
        vec![],
    ));
    result.notes = notes;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn finds_world_writable_cron() {
        // Build a private fixture: chmod on tracked fixtures dirties the checkout.
        let tmp = std::env::temp_dir().join(format!("vps-guard-cron-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let cron_d = tmp.join("etc/cron.d");
        std::fs::create_dir_all(&cron_d).unwrap();
        let evil = cron_d.join("evil");
        std::fs::write(&evil, "* * * * * root /tmp/evil\n").unwrap();
        let mut perms = std::fs::metadata(&evil).unwrap().permissions();
        perms.set_mode(0o666);
        std::fs::set_permissions(&evil, perms).unwrap();
        let r = world_writable(&CheckContext::new(&tmp));
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].id, "VG-CRON-001");
    }
}
