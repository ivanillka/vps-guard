use super::{expand_glob, CheckContext, CheckResult, Exposure, Finding, Severity};
use std::path::PathBuf;

const SENSITIVE: &[&str] = &[".env", ".git/config", ".htpasswd"];

pub fn sensitive_web_files(ctx: &CheckContext) -> CheckResult {
    let mut roots: Vec<PathBuf> = vec![
        ctx.path("/var/www"),
        ctx.path("/srv"),
        ctx.path("/usr/share/nginx/html"),
    ];
    roots.extend(expand_glob(ctx, "/opt/*/public"));

    let mut evidence = Vec::new();
    for root in roots {
        if !root.exists() {
            continue;
        }
        for rel in SENSITIVE {
            let p = root.join(rel);
            if p.is_file() {
                evidence.push(p.display().to_string());
            }
        }
        // Also scan one level of subdirs under web roots (common vhost layout)
        if let Ok(rd) = std::fs::read_dir(&root) {
            for ent in rd.flatten() {
                let sub = ent.path();
                if !sub.is_dir() {
                    continue;
                }
                for rel in SENSITIVE {
                    let p = sub.join(rel);
                    if p.is_file() {
                        evidence.push(p.display().to_string());
                    }
                }
            }
        }
    }

    if evidence.is_empty() {
        return CheckResult::empty();
    }

    CheckResult::finding(Finding::new(
        "VG-WEB-001",
        "Sensitive files in web roots",
        Severity::High,
        Exposure::Public,
        evidence,
        "Remove .env / .git / .htpasswd from web roots or deny HTTP access to them",
        vec![],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_env_in_www() {
        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.push("tests/fixtures/host-a");
        let r = sensitive_web_files(&CheckContext::new(root));
        assert_eq!(r.findings.len(), 1);
        assert!(r.findings[0].evidence.iter().any(|e| e.contains(".env")));
    }
}
