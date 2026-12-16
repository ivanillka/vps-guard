use super::{CheckContext, CheckResult, CmdOutcome, Exposure, Finding, Severity};

pub fn no_firewall(ctx: &CheckContext) -> CheckResult {
    let mut evidence = Vec::new();
    let mut notes = Vec::new();
    let mut ufw_active = false;
    let mut firewalld_active = false;
    let mut nft_has_rules = false;

    match ctx.cmd_or_mock("ufw-status", "ufw", &["status"]) {
        CmdOutcome::Output(s) => {
            let lower = s.to_ascii_lowercase();
            if lower.contains("status: active") {
                ufw_active = true;
            } else {
                evidence.push(first_status_line(&s, "ufw inactive or missing status"));
            }
        }
        CmdOutcome::Missing(n) => evidence.push(n),
        CmdOutcome::Error(n) => evidence.push(n),
        CmdOutcome::Timeout(n) => notes.push(format!("VG-FW-001: {n}")),
    }

    match ctx.cmd_or_mock("firewalld-active", "systemctl", &["is-active", "firewalld"]) {
        CmdOutcome::Output(s) => {
            let t = s.trim();
            if t == "active" {
                firewalld_active = true;
            } else {
                evidence.push(format!("firewalld: {t}"));
            }
        }
        CmdOutcome::Missing(n) => evidence.push(n),
        CmdOutcome::Error(n) => evidence.push(n),
        CmdOutcome::Timeout(n) => notes.push(format!("VG-FW-001: {n}")),
    }

    // No `nft` subprocess in v0: infer from mock capture or /etc/nftables.conf only.
    let nft_mock = ctx.path(".vps-guard/nft-ruleset");
    let nft_conf = ctx.path("/etc/nftables.conf");
    if nft_mock.is_file() {
        match std::fs::read_to_string(&nft_mock) {
            Ok(s) => {
                if nft_text_has_rules(&s) {
                    nft_has_rules = true;
                } else {
                    evidence.push("nft ruleset empty".into());
                }
            }
            Err(e) => evidence.push(format!("nft mock: {e}")),
        }
    } else if nft_conf.is_file() {
        match std::fs::read_to_string(&nft_conf) {
            Ok(s) => {
                if nft_text_has_rules(&s) {
                    nft_has_rules = true;
                } else {
                    evidence.push("nftables.conf has no active rules".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                evidence.push("permission denied reading /etc/nftables.conf".into());
            }
            Err(e) => evidence.push(format!("nftables.conf: {e}")),
        }
    } else {
        evidence.push("no nftables.conf / nft mock (treating as no nft rules)".into());
    }

    if ufw_active || firewalld_active || nft_has_rules {
        return if notes.is_empty() {
            CheckResult::empty()
        } else {
            CheckResult {
                findings: vec![],
                notes,
            }
        };
    }

    if evidence.is_empty() && !notes.is_empty() {
        return CheckResult {
            findings: vec![],
            notes,
        };
    }

    if evidence.is_empty() {
        evidence.push("no active host firewall detected".into());
    }

    let mut result = CheckResult::finding(Finding::new(
        "VG-FW-001",
        "No host firewall active",
        Severity::High,
        Exposure::Public,
        evidence,
        "Enable a host firewall: ufw enable  (or start firewalld / add nft rules)",
        vec!["CIS 3.5".into()],
    ));
    result.notes = notes;
    result
}

fn first_status_line(s: &str, fallback: &str) -> String {
    s.lines()
        .find(|l| l.to_ascii_lowercase().contains("status"))
        .unwrap_or(fallback)
        .trim()
        .to_string()
}

fn nft_text_has_rules(s: &str) -> bool {
    s.lines().any(|l| {
        let t = l.trim();
        !t.is_empty()
            && !t.starts_with('#')
            && (t.contains("hook")
                || t.contains("accept")
                || t.contains("drop")
                || t.contains("jump")
                || t.contains("queue"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inactive_ufw_triggers() {
        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.push("tests/fixtures/host-a");
        let ctx = CheckContext::new(root);
        let r = no_firewall(&ctx);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].id, "VG-FW-001");
    }
}
