use super::{is_world_readable, CheckContext, CheckResult, Exposure, Finding, Severity};

pub fn shadow_and_uid0(ctx: &CheckContext) -> CheckResult {
    let shadow = ctx.path("/etc/shadow");
    let passwd = ctx.path("/etc/passwd");

    let shadow_text = match std::fs::read_to_string(&shadow) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return CheckResult::note(
                "VG-USR-001: permission denied reading /etc/shadow (needs root); skipped",
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CheckResult::note("VG-USR-001: /etc/shadow not found; skipped");
        }
        Err(e) => {
            return CheckResult::note(format!("VG-USR-001: read /etc/shadow: {e}; skipped"));
        }
    };

    let mut evidence = Vec::new();
    for (idx, line) in shadow_text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(':');
        let user = parts.next().unwrap_or("");
        let hash = parts.next().unwrap_or("");
        if hash.is_empty() {
            evidence.push(format!(
                "{}:{}: empty password for {user}",
                shadow.display(),
                idx + 1
            ));
        }
    }

    match std::fs::read_to_string(&passwd) {
        Ok(s) => {
            let mut uid0 = Vec::new();
            for (idx, line) in s.lines().enumerate() {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() < 3 {
                    continue;
                }
                if parts[2] == "0" {
                    uid0.push((parts[0].to_string(), idx + 1));
                }
            }
            if uid0.len() > 1 {
                for (name, line_no) in uid0.iter().filter(|(n, _)| *n != "root") {
                    evidence.push(format!(
                        "{}:{}: extra uid 0 account {name}",
                        passwd.display(),
                        line_no
                    ));
                }
                // If somehow root missing but multiple uid0, still report all non-first
                if !uid0.iter().any(|(n, _)| n == "root") {
                    for (name, line_no) in uid0.iter().skip(1) {
                        evidence.push(format!(
                            "{}:{}: extra uid 0 account {name}",
                            passwd.display(),
                            line_no
                        ));
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return CheckResult::note("VG-USR-001: permission denied reading /etc/passwd; skipped");
        }
        Err(_) => {}
    }

    if evidence.is_empty() {
        return CheckResult::empty();
    }

    CheckResult::finding(Finding::new(
        "VG-USR-001",
        "Empty password or extra uid 0",
        Severity::Critical,
        Exposure::Local,
        evidence,
        "Lock empty-password accounts (passwd -l USER) and remove extra uid 0 users",
        vec!["CIS 5.4".into()],
    ))
}

pub fn nopasswd_sudo(ctx: &CheckContext) -> CheckResult {
    let mut files = vec![ctx.path("/etc/sudoers")];
    let drop_in = ctx.path("/etc/sudoers.d");
    if drop_in.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&drop_in) {
            let mut extras: Vec<_> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            extras.sort();
            files.extend(extras);
        }
    }

    let mut evidence = Vec::new();
    let mut denied = false;
    for f in files {
        match std::fs::read_to_string(&f) {
            Ok(text) => {
                for (idx, line) in text.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if trimmed.to_ascii_uppercase().contains("NOPASSWD") {
                        evidence.push(format!("{}:{}: {trimmed}", f.display(), idx + 1));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                denied = true;
            }
            Err(_) => {}
        }
    }

    if evidence.is_empty() {
        if denied {
            return CheckResult::note("VG-USR-002: permission denied reading sudoers; skipped");
        }
        return CheckResult::empty();
    }

    CheckResult::finding(Finding::new(
        "VG-USR-002",
        "NOPASSWD sudoers entries",
        Severity::Medium,
        Exposure::Local,
        evidence,
        "Remove NOPASSWD tags from sudoers or restrict them to specific commands",
        vec![],
    ))
}

pub fn world_readable_sensitive(ctx: &CheckContext) -> CheckResult {
    let mut evidence = Vec::new();
    let mut notes = Vec::new();

    check_world_readable(
        ctx.path("/etc/crontab"),
        "/etc/crontab",
        &mut evidence,
        &mut notes,
    );
    check_world_readable(ctx.path("/root"), "/root", &mut evidence, &mut notes);

    if !evidence.is_empty() {
        return CheckResult::finding(Finding::new(
            "VG-SVC-001",
            "World-readable /etc/crontab or /root",
            Severity::Low,
            Exposure::Local,
            evidence,
            "chmod o-r /etc/crontab; chmod 700 /root",
            vec![],
        ));
    }
    if !notes.is_empty() {
        return CheckResult {
            findings: vec![],
            notes,
        };
    }
    CheckResult::empty()
}

fn check_world_readable(
    path: std::path::PathBuf,
    label: &str,
    evidence: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    match std::fs::metadata(&path) {
        Ok(meta) => {
            if is_world_readable(&meta) {
                use std::os::unix::fs::PermissionsExt;
                evidence.push(format!(
                    "{label} mode {:o}",
                    meta.permissions().mode() & 0o777
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            notes.push(format!(
                "VG-SVC-001: permission denied on {label} (needs root); skipped"
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            notes.push(format!("VG-SVC-001: {label} not found; skipped"));
        }
        Err(e) => notes.push(format!("VG-SVC-001: {label}: {e}; skipped")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_empty_password_and_uid0() {
        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.push("tests/fixtures/host-a");
        let ctx = CheckContext::new(root);
        let r = shadow_and_uid0(&ctx);
        assert_eq!(r.findings.len(), 1);
        assert!(r.findings[0]
            .evidence
            .iter()
            .any(|e| e.contains("empty password")));
        assert!(r.findings[0]
            .evidence
            .iter()
            .any(|e| e.contains("extra uid 0")));
    }

    #[test]
    fn detects_nopasswd() {
        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.push("tests/fixtures/host-a");
        let ctx = CheckContext::new(root);
        let r = nopasswd_sudo(&ctx);
        assert_eq!(r.findings.len(), 1);
        assert!(r.findings[0]
            .evidence
            .iter()
            .any(|e| e.to_ascii_uppercase().contains("NOPASSWD")));
    }
}
