use super::{CheckContext, CheckResult, CmdOutcome, Exposure, Finding, Severity};
use std::collections::HashMap;
use std::path::Path;

pub fn permit_root_login(ctx: &CheckContext) -> CheckResult {
    ssh_key_is(
        ctx,
        SshKeyCheck {
            id: "VG-SSH-001",
            title: "PermitRootLogin is yes",
            key: "PermitRootLogin",
            bad: &["yes"],
            severity: Severity::High,
            fix: "Set PermitRootLogin no (or prohibit-password) in sshd_config and reload sshd",
            refs: vec!["CIS 5.2.10".into()],
        },
    )
}

pub fn password_auth(ctx: &CheckContext) -> CheckResult {
    ssh_key_is(
        ctx,
        SshKeyCheck {
            id: "VG-SSH-002",
            title: "PasswordAuthentication is yes",
            key: "PasswordAuthentication",
            bad: &["yes"],
            severity: Severity::High,
            fix: "Set PasswordAuthentication no in sshd_config and reload sshd",
            refs: vec!["CIS 5.2.11".into()],
        },
    )
}

struct SshKeyCheck {
    id: &'static str,
    title: &'static str,
    key: &'static str,
    bad: &'static [&'static str],
    severity: Severity,
    fix: &'static str,
    refs: Vec<String>,
}

fn ssh_key_is(ctx: &CheckContext, c: SshKeyCheck) -> CheckResult {
    let settings = match collect_sshd_settings(ctx) {
        Ok(s) => s,
        Err(note) => return CheckResult::note(note),
    };
    let Some(val) = settings.get(c.key) else {
        return CheckResult::empty();
    };
    if c.bad.iter().any(|b| val.eq_ignore_ascii_case(b)) {
        let evidence = settings
            .get(&format!("{}__src", c.key))
            .cloned()
            .unwrap_or_else(|| format!("{} {val}", c.key));
        return CheckResult::finding(Finding::new(
            c.id,
            c.title,
            c.severity,
            Exposure::Public,
            vec![evidence],
            c.fix,
            c.refs,
        ));
    }
    CheckResult::empty()
}

pub fn ssh_exposure(ctx: &CheckContext) -> CheckResult {
    let ss_out = match ctx.cmd_or_mock("ss-lntup", "ss", &["-lntup"]) {
        CmdOutcome::Output(s) => s,
        CmdOutcome::Missing(n) | CmdOutcome::Error(n) | CmdOutcome::Timeout(n) => {
            return CheckResult::note(format!("VG-SSH-003: {n}"));
        }
    };
    let listeners = crate::checks::ports::parse_ss_lntup(&ss_out);
    let ssh_ports: Vec<_> = listeners
        .iter()
        .filter(|l| {
            (l.port == 22 || l.process.to_ascii_lowercase().contains("sshd"))
                && (l.addr == "0.0.0.0" || l.addr == "*" || l.addr == "::")
        })
        .collect();
    if ssh_ports.is_empty() {
        return CheckResult::empty();
    }

    let fw_limits = firewall_limits_ssh(ctx);
    if fw_limits {
        return CheckResult::empty();
    }

    let evidence: Vec<String> = ssh_ports
        .iter()
        .map(|l| format!("{}:{} ({})", l.addr, l.port, l.process))
        .collect();
    CheckResult::finding(Finding::new(
        "VG-SSH-003",
        "SSH reachable on 0.0.0.0 without firewall limit",
        Severity::Medium,
        Exposure::Public,
        evidence,
        "Restrict SSH with ufw allow from <admin-ip> to any port 22 and deny others",
        vec![],
    ))
}

fn firewall_limits_ssh(ctx: &CheckContext) -> bool {
    match ctx.cmd_or_mock("ufw-status", "ufw", &["status"]) {
        CmdOutcome::Output(s) => {
            let lower = s.to_ascii_lowercase();
            if lower.contains("status: active") {
                // Any allow/deny involving 22 or OpenSSH counts as a limiting rule present.
                return lower.lines().any(|l| {
                    (l.contains("22") || l.contains("openssh"))
                        && (l.contains("allow") || l.contains("deny") || l.contains("limit"))
                });
            }
        }
        CmdOutcome::Missing(_) | CmdOutcome::Error(_) | CmdOutcome::Timeout(_) => {}
    }
    match ctx.cmd_or_mock("firewalld-active", "systemctl", &["is-active", "firewalld"]) {
        CmdOutcome::Output(s) if s.trim() == "active" => return true,
        _ => {}
    }
    for path in [
        ctx.path(".vps-guard/nft-ruleset"),
        ctx.path("/etc/nftables.conf"),
    ] {
        if let Ok(s) = std::fs::read_to_string(path) {
            if s.to_ascii_lowercase().contains("22")
                && s.lines().any(|l| {
                    let t = l.to_ascii_lowercase();
                    t.contains("drop") || t.contains("reject") || t.contains("accept")
                })
            {
                return true;
            }
        }
    }
    false
}

/// Effective sshd settings: last Match-less directive wins; includes drop-in dirs.
pub fn collect_sshd_settings(ctx: &CheckContext) -> Result<HashMap<String, String>, String> {
    let main = ctx.path("/etc/ssh/sshd_config");
    if !main.exists() {
        return Err("VG-SSH: /etc/ssh/sshd_config not found".into());
    }
    let mut map = HashMap::new();
    parse_sshd_file(&main, &mut map)?;
    let include_dirs = [
        "/etc/ssh/sshd_config.d",
        "/etc/ssh/ssh_config.d", // not typically used for sshd; keep primary
    ];
    // Also honor Include directives discovered in main file via side channel
    let include_globs = map.remove("__includes").unwrap_or_default();
    for dir in include_dirs {
        let p = ctx.path(dir);
        if p.is_dir() {
            let mut files: Vec<_> = std::fs::read_dir(&p)
                .map_err(|e| format!("VG-SSH: read {}: {e}", p.display()))?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().map(|e| e == "conf").unwrap_or(false))
                .collect();
            files.sort();
            for f in files {
                parse_sshd_file(&f, &mut map)?;
            }
        }
    }
    for inc in include_globs.split('\n').filter(|s| !s.is_empty()) {
        let path = if Path::new(inc).is_absolute() {
            ctx.path(inc)
        } else {
            ctx.path(&format!("/etc/ssh/{inc}"))
        };
        if path.is_file() {
            parse_sshd_file(&path, &mut map)?;
        } else if let Some(parent) = path.parent() {
            if let Ok(rd) = std::fs::read_dir(parent) {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                for ent in rd.flatten() {
                    let fp = ent.path();
                    if let Some(fname) = fp.file_name().and_then(|n| n.to_str()) {
                        if wildcard_match(name, fname) {
                            let _ = parse_sshd_file(&fp, &mut map);
                        }
                    }
                }
            }
        }
    }
    Ok(map)
}

fn wildcard_match(pat: &str, name: &str) -> bool {
    if let Some((pre, post)) = pat.split_once('*') {
        name.starts_with(pre) && name.ends_with(post)
    } else {
        pat == name
    }
}

fn parse_sshd_file(path: &Path, map: &mut HashMap<String, String>) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            format!("VG-SSH: permission denied reading {}", path.display())
        } else {
            format!("VG-SSH: read {}: {e}", path.display())
        }
    })?;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.to_ascii_lowercase().starts_with("match ") {
            // Ignore Match blocks for v0 (conservative: stop applying global keys)
            break;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next() else { continue };
        if key.eq_ignore_ascii_case("Include") {
            let entry = map.entry("__includes".into()).or_default();
            if !entry.is_empty() {
                entry.push('\n');
            }
            entry.push_str(val);
            continue;
        }
        map.insert(key.to_string(), val.to_string());
        map.insert(
            format!("{key}__src"),
            format!("{}:{}: {key} {val}", path.display(), idx + 1),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture_ctx() -> CheckContext {
        let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.push("tests/fixtures/host-a");
        CheckContext::new(root)
    }

    #[test]
    fn parses_permit_root_yes() {
        let ctx = fixture_ctx();
        let s = collect_sshd_settings(&ctx).unwrap();
        assert_eq!(s.get("PermitRootLogin").map(|s| s.as_str()), Some("yes"));
        assert_eq!(
            s.get("PasswordAuthentication").map(|s| s.as_str()),
            Some("yes")
        );
    }
}
