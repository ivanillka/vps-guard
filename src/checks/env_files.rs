use super::{
    expand_glob, is_world_readable, walk_files, CheckContext, CheckResult, Exposure, Finding,
    Severity,
};
use std::path::PathBuf;

pub fn world_readable_env(ctx: &CheckContext) -> CheckResult {
    let mut roots: Vec<PathBuf> = vec![ctx.path("/opt"), ctx.path("/home")];
    // expand home and opt children for walk
    let mut walk_roots = Vec::new();
    for r in roots.drain(..) {
        if r.is_dir() {
            walk_roots.push(r);
        }
    }
    // also cover /home/* and /opt/* explicitly
    walk_roots.extend(expand_glob(ctx, "/home/*"));
    walk_roots.extend(expand_glob(ctx, "/opt/*"));

    let mut seen = std::collections::HashSet::new();
    let mut evidence = Vec::new();
    let mut notes = Vec::new();
    let mut walk_capped = false;
    for root in walk_roots {
        if !seen.insert(root.display().to_string()) {
            continue;
        }
        let mut files = Vec::new();
        if walk_files(&root, &mut files) {
            walk_capped = true;
        }
        for f in files {
            let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name != ".env" {
                continue;
            }
            match std::fs::metadata(&f) {
                Ok(meta) => {
                    if is_world_readable(&meta) {
                        use std::os::unix::fs::PermissionsExt;
                        evidence.push(format!(
                            "{} mode {:o}",
                            f.display(),
                            meta.permissions().mode() & 0o777
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return CheckResult::note(format!(
                        "VG-ENV-001: permission denied on {}; skipped",
                        f.display()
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
        "VG-ENV-001",
        "World-readable .env under /opt or /home",
        Severity::Medium,
        Exposure::Local,
        evidence,
        "chmod 600 on world-readable .env files",
        vec![],
    ));
    result.notes = notes;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_world_readable_env() {
        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.push("tests/fixtures/host-a");
        let r = world_readable_env(&CheckContext::new(root));
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].id, "VG-ENV-001");
    }
}
