use super::{CheckContext, CheckResult, Exposure, Finding, Severity};

struct Expect {
    key: &'static str,
    bad: &'static str,
    path: &'static str,
}

const CHECKS: &[Expect] = &[
    Expect {
        key: "net.ipv4.tcp_syncookies",
        bad: "0",
        path: "/proc/sys/net/ipv4/tcp_syncookies",
    },
    Expect {
        key: "net.ipv4.conf.all.rp_filter",
        bad: "0",
        path: "/proc/sys/net/ipv4/conf/all/rp_filter",
    },
    Expect {
        key: "kernel.dmesg_restrict",
        bad: "0",
        path: "/proc/sys/kernel/dmesg_restrict",
    },
    Expect {
        key: "kernel.kptr_restrict",
        bad: "0",
        path: "/proc/sys/kernel/kptr_restrict",
    },
    Expect {
        key: "net.ipv4.conf.all.accept_redirects",
        bad: "1",
        path: "/proc/sys/net/ipv4/conf/all/accept_redirects",
    },
];

pub fn hardening(ctx: &CheckContext) -> CheckResult {
    let mut evidence = Vec::new();
    let mut notes = Vec::new();

    for c in CHECKS {
        let p = ctx.path(c.path);
        match std::fs::read_to_string(&p) {
            Ok(s) => {
                let val = s.trim();
                if val == c.bad {
                    evidence.push(format!("{}={} ({})", c.key, val, p.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                notes.push(format!("VG-SYS-001: permission denied reading {}", c.path));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                notes.push(format!("VG-SYS-001: {} not found", c.path));
            }
            Err(e) => notes.push(format!("VG-SYS-001: {}: {e}", c.path)),
        }
    }

    if evidence.is_empty() {
        if notes.is_empty() {
            return CheckResult::empty();
        }
        return CheckResult {
            findings: vec![],
            notes,
        };
    }

    let mut result = CheckResult::finding(Finding::new(
        "VG-SYS-001",
        "Weak kernel sysctl hardening",
        Severity::Low,
        Exposure::Local,
        evidence,
        "sysctl -w net.ipv4.tcp_syncookies=1 net.ipv4.conf.all.rp_filter=1 kernel.dmesg_restrict=1 kernel.kptr_restrict=2 net.ipv4.conf.all.accept_redirects=0",
        vec![],
    ));
    result.notes = notes;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_weak_sysctls() {
        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.push("tests/fixtures/host-a");
        let r = hardening(&CheckContext::new(root));
        assert_eq!(r.findings.len(), 1);
        assert!(r.findings[0].evidence.len() >= 3);
    }
}
