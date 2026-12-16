use super::{CheckContext, CheckResult, Exposure, Finding, Severity};
use std::path::Path;

pub fn unattended_upgrades(ctx: &CheckContext) -> CheckResult {
    let conf = ctx.path("/etc/apt/apt.conf.d/20auto-upgrades");
    let timer = ctx.path("/etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer");
    let pkg_marker = ctx.path("/usr/bin/unattended-upgrade");
    let alt_conf = ctx.path("/etc/apt/apt.conf.d/50unattended-upgrades");

    let mut present = pkg_marker.exists() || alt_conf.exists() || conf.exists();
    let mut enabled = false;
    let mut evidence = Vec::new();

    if conf.exists() {
        present = true;
        match std::fs::read_to_string(&conf) {
            Ok(s) => {
                evidence.push(format!(
                    "{}: {}",
                    conf.display(),
                    s.lines().next().unwrap_or("").trim()
                ));
                enabled = parse_auto_upgrades_enabled(&s);
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return CheckResult::note(format!(
                    "VG-UPD-001: permission denied reading {}",
                    conf.display()
                ));
            }
            Err(e) => evidence.push(format!("read {}: {e}", conf.display())),
        }
    }

    if timer.exists() {
        present = true;
        enabled = true;
        evidence.push(format!("timer present: {}", timer.display()));
    }

    // systemd drop-in style enablement under fixture mock
    let mock_active = ctx.path(".vps-guard/unattended-upgrades-active");
    if mock_active.is_file() {
        present = true;
        if let Ok(s) = std::fs::read_to_string(&mock_active) {
            enabled = s.trim() == "1" || s.trim().eq_ignore_ascii_case("active");
            evidence.push(format!("mock active={}", s.trim()));
        }
    }

    if !present {
        return CheckResult::finding(Finding::new(
            "VG-UPD-001",
            "unattended-upgrades absent or disabled",
            Severity::Medium,
            Exposure::Local,
            vec!["unattended-upgrades package/config not found".into()],
            "apt-get install -y unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades",
            vec![],
        ));
    }

    if !enabled {
        if evidence.is_empty() {
            evidence.push(format!(
                "config present but auto-upgrades disabled ({})",
                display_path(&conf)
            ));
        }
        return CheckResult::finding(Finding::new(
            "VG-UPD-001",
            "unattended-upgrades absent or disabled",
            Severity::Medium,
            Exposure::Local,
            evidence,
            "Set APT::Periodic::Unattended-Upgrade \"1\" in /etc/apt/apt.conf.d/20auto-upgrades",
            vec![],
        ));
    }

    CheckResult::empty()
}

pub fn parse_auto_upgrades_enabled(text: &str) -> bool {
    for line in text.lines() {
        let l = line.trim();
        if l.contains("Unattended-Upgrade") {
            return l.contains('1');
        }
    }
    false
}

pub fn pending_security(ctx: &CheckContext) -> CheckResult {
    let path = ctx.path("/var/lib/update-notifier/updates-available");
    if !path.exists() {
        return CheckResult::note(
            "VG-UPD-002: /var/lib/update-notifier/updates-available not present",
        );
    }
    let text = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return CheckResult::note(format!(
                "VG-UPD-002: permission denied reading {}",
                path.display()
            ));
        }
        Err(e) => {
            return CheckResult::note(format!("VG-UPD-002: read {}: {e}", path.display()));
        }
    };
    let summary = parse_updates_available(&text);
    if summary.security == 0 && summary.total == 0 {
        return CheckResult::empty();
    }
    if summary.security == 0 {
        return CheckResult::empty();
    }
    CheckResult::finding(Finding::new(
        "VG-UPD-002",
        "Pending security updates",
        Severity::Low,
        Exposure::Local,
        vec![format!(
            "{}: {} security update(s) ({} total)",
            path.display(),
            summary.security,
            summary.total
        )],
        "apt-get update && apt-get upgrade -y",
        vec![],
    ))
}

#[derive(Debug, PartialEq, Eq)]
pub struct UpdatesSummary {
    pub total: u32,
    pub security: u32,
}

pub fn parse_updates_available(text: &str) -> UpdatesSummary {
    let mut total = 0u32;
    let mut security = 0u32;
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(n) = first_number(&lower) {
            if lower.contains("security") {
                security = security.max(n);
            } else if lower.contains("update") || lower.contains("can be applied") {
                total = total.max(n);
            }
        }
    }
    if total == 0 {
        total = security;
    }
    UpdatesSummary { total, security }
}

fn first_number(s: &str) -> Option<u32> {
    let mut num = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
        } else if !num.is_empty() {
            break;
        }
    }
    if num.is_empty() {
        None
    } else {
        num.parse().ok()
    }
}

fn display_path(p: &Path) -> String {
    p.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_notifier() {
        let t = "5 updates can be applied immediately.\n2 of these are security updates.\n";
        let s = parse_updates_available(t);
        assert_eq!(s.total, 5);
        assert_eq!(s.security, 2);
    }

    #[test]
    fn auto_upgrades_flag() {
        assert!(parse_auto_upgrades_enabled(
            "APT::Periodic::Unattended-Upgrade \"1\";\n"
        ));
        assert!(!parse_auto_upgrades_enabled(
            "APT::Periodic::Unattended-Upgrade \"0\";\n"
        ));
    }
}
