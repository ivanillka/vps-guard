use super::{
    is_sensitive_port, CheckContext, CheckResult, CmdOutcome, Exposure, Finding, Severity,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub addr: String,
    pub port: u16,
    pub process: String,
}

pub fn listening_ports(ctx: &CheckContext) -> CheckResult {
    let out = match ctx.cmd_or_mock("ss-lntup", "ss", &["-lntup"]) {
        CmdOutcome::Output(s) => s,
        CmdOutcome::Missing(n) | CmdOutcome::Error(n) | CmdOutcome::Timeout(n) => {
            return CheckResult::note(format!("VG-PORT-001: {n}"));
        }
    };
    let listeners = parse_ss_lntup(&out);
    let public: Vec<_> = listeners
        .into_iter()
        .filter(|l| l.addr == "0.0.0.0" || l.addr == "*" || l.addr == "::")
        .collect();
    if public.is_empty() {
        return CheckResult::empty();
    }

    let mut sensitive = Vec::new();
    let mut other = Vec::new();
    for l in public {
        let line = format!("{}:{} ({})", l.addr, l.port, l.process);
        if is_sensitive_port(l.port) {
            sensitive.push(line);
        } else {
            other.push(line);
        }
    }

    let mut findings = Vec::new();
    if !sensitive.is_empty() {
        findings.push(Finding::new(
            "VG-PORT-001",
            "Sensitive ports listening on 0.0.0.0 or ::",
            Severity::High,
            Exposure::Public,
            sensitive,
            "Bind database/admin ports to 127.0.0.1 or restrict with the host firewall",
            vec![],
        ));
    }
    if !other.is_empty() {
        findings.push(Finding::new(
            "VG-PORT-001",
            "Ports listening on 0.0.0.0 or ::",
            Severity::Info,
            Exposure::Public,
            other,
            "Confirm each public listener is intentional; prefer localhost bind where possible",
            vec![],
        ));
    }
    CheckResult::findings(findings)
}

/// Parse `ss -lntup` output into listeners.
pub fn parse_ss_lntup(text: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let local = parts[4];
        let Some((addr, port_s)) = split_host_port(local) else {
            continue;
        };
        let Ok(port) = port_s.parse::<u16>() else {
            continue;
        };
        let process = parts
            .iter()
            .find(|p| p.contains("users:("))
            .map(|s| extract_proc(s))
            .unwrap_or_else(|| "-".into());
        out.push(Listener {
            addr: addr.to_string(),
            port,
            process,
        });
    }
    out
}

fn split_host_port(local: &str) -> Option<(&str, &str)> {
    if let Some(rest) = local.strip_prefix('[') {
        let (addr, rest) = rest.split_once(']')?;
        let port = rest.strip_prefix(':')?;
        return Some((addr, port));
    }
    local.rsplit_once(':')
}

fn extract_proc(s: &str) -> String {
    // users:(("sshd",pid=123,fd=3))
    if let Some(start) = s.find("((\"") {
        let rest = &s[start + 3..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ss_sample() {
        let sample = "\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128        0.0.0.0:22       0.0.0.0:*    users:((\"sshd\",pid=1,fd=3))
tcp   LISTEN 0      128        0.0.0.0:5432     0.0.0.0:*    users:((\"postgres\",pid=2,fd=3))
tcp   LISTEN 0      128          [::]:80          [::]:*    users:((\"nginx\",pid=3,fd=3))
";
        let l = parse_ss_lntup(sample);
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].port, 22);
        assert_eq!(l[0].process, "sshd");
        assert_eq!(l[1].port, 5432);
        assert!(is_sensitive_port(l[1].port));
        assert_eq!(l[2].addr, "::");
        assert_eq!(l[2].port, 80);
    }
}
