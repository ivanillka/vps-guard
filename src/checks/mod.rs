mod backups;
mod cron;
mod docker;
mod env_files;
mod firewall;
mod ports;
mod ssh;
mod sysctl;
mod tls;
mod updates;
mod users;
mod web;

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn weight(self) -> u32 {
        match self {
            Self::Critical => 100,
            Self::High => 70,
            Self::Medium => 40,
            Self::Low => 15,
            Self::Info => 5,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    Public,
    Local,
    Unknown,
}

impl Exposure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Local => "local",
            Self::Unknown => "unknown",
        }
    }

    pub fn multiplier(self) -> f64 {
        match self {
            Self::Public => 1.0,
            Self::Local => 0.6,
            Self::Unknown => 0.8,
        }
    }
}

impl std::fmt::Display for Exposure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn score(severity: Severity, exposure: Exposure) -> u32 {
    (f64::from(severity.weight()) * exposure.multiplier()).round() as u32
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub score: u32,
    pub exposure: Exposure,
    pub evidence: Vec<String>,
    pub fix: String,
    pub refs: Vec<String>,
}

impl Finding {
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        exposure: Exposure,
        evidence: Vec<String>,
        fix: impl Into<String>,
        refs: Vec<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            score: score(severity, exposure),
            severity,
            exposure,
            evidence,
            fix: fix.into(),
            refs,
        }
    }
}

#[derive(Debug, Default)]
pub struct CheckResult {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

impl CheckResult {
    pub fn finding(f: Finding) -> Self {
        Self {
            findings: vec![f],
            notes: vec![],
        }
    }

    pub fn findings(findings: Vec<Finding>) -> Self {
        Self {
            findings,
            notes: vec![],
        }
    }

    pub fn note(msg: impl Into<String>) -> Self {
        Self {
            findings: vec![],
            notes: vec![msg.into()],
        }
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn merge(&mut self, other: CheckResult) {
        self.findings.extend(other.findings);
        self.notes.extend(other.notes);
    }
}

pub struct CheckContext {
    pub root: PathBuf,
}

impl CheckContext {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Map an absolute host path to a path under `--root`.
    pub fn path(&self, abs: &str) -> PathBuf {
        let trimmed = abs.trim_start_matches('/');
        if trimmed.is_empty() {
            self.root.clone()
        } else {
            self.root.join(trimmed)
        }
    }

    pub fn is_fixture_root(&self) -> bool {
        self.root != Path::new("/")
    }

    /// Read a mock command capture under `{root}/.vps-guard/<name>`, or run a real command
    /// when auditing the live root (`/`).
    pub fn cmd_or_mock(&self, mock_name: &str, program: &str, args: &[&str]) -> CmdOutcome {
        let mock = self.path(&format!(".vps-guard/{mock_name}"));
        if mock.is_file() {
            return match std::fs::read_to_string(&mock) {
                Ok(s) => CmdOutcome::Output(s),
                Err(e) => CmdOutcome::Error(format!("read {}: {e}", mock.display())),
            };
        }
        if self.is_fixture_root() {
            return CmdOutcome::Missing(format!(
                "{program} skipped under --root (no mock at {})",
                mock.display()
            ));
        }
        match Command::new(program).args(args).output() {
            Ok(out) => {
                let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
                if !out.stderr.is_empty() {
                    if !s.is_empty() && !s.ends_with('\n') {
                        s.push('\n');
                    }
                    s.push_str(&String::from_utf8_lossy(&out.stderr));
                }
                CmdOutcome::Output(s)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                CmdOutcome::Missing(format!("{program} not found"))
            }
            Err(e) => CmdOutcome::Error(format!("{program}: {e}")),
        }
    }
}

pub enum CmdOutcome {
    Output(String),
    Missing(String),
    Error(String),
}

pub struct CheckMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub default_severity: Severity,
}

pub struct Check {
    pub meta: CheckMeta,
    pub run: fn(&CheckContext) -> CheckResult,
}

pub fn all_checks() -> &'static [Check] {
    &[
        Check {
            meta: CheckMeta {
                id: "VG-SSH-001",
                title: "PermitRootLogin is yes",
                default_severity: Severity::High,
            },
            run: ssh::permit_root_login,
        },
        Check {
            meta: CheckMeta {
                id: "VG-SSH-002",
                title: "PasswordAuthentication is yes",
                default_severity: Severity::High,
            },
            run: ssh::password_auth,
        },
        Check {
            meta: CheckMeta {
                id: "VG-SSH-003",
                title: "SSH reachable on 0.0.0.0 without firewall limit",
                default_severity: Severity::Medium,
            },
            run: ssh::ssh_exposure,
        },
        Check {
            meta: CheckMeta {
                id: "VG-FW-001",
                title: "No host firewall active",
                default_severity: Severity::High,
            },
            run: firewall::no_firewall,
        },
        Check {
            meta: CheckMeta {
                id: "VG-PORT-001",
                title: "Ports listening on 0.0.0.0 or ::",
                default_severity: Severity::Info,
            },
            run: ports::listening_ports,
        },
        Check {
            meta: CheckMeta {
                id: "VG-UPD-001",
                title: "unattended-upgrades absent or disabled",
                default_severity: Severity::Medium,
            },
            run: updates::unattended_upgrades,
        },
        Check {
            meta: CheckMeta {
                id: "VG-UPD-002",
                title: "Pending security updates",
                default_severity: Severity::Low,
            },
            run: updates::pending_security,
        },
        Check {
            meta: CheckMeta {
                id: "VG-USR-001",
                title: "Empty password or extra uid 0",
                default_severity: Severity::Critical,
            },
            run: users::shadow_and_uid0,
        },
        Check {
            meta: CheckMeta {
                id: "VG-USR-002",
                title: "NOPASSWD sudoers entries",
                default_severity: Severity::Medium,
            },
            run: users::nopasswd_sudo,
        },
        Check {
            meta: CheckMeta {
                id: "VG-SYS-001",
                title: "Weak kernel sysctl hardening",
                default_severity: Severity::Low,
            },
            run: sysctl::hardening,
        },
        Check {
            meta: CheckMeta {
                id: "VG-CRON-001",
                title: "World-writable cron files",
                default_severity: Severity::High,
            },
            run: cron::world_writable,
        },
        Check {
            meta: CheckMeta {
                id: "VG-DOC-001",
                title: "docker.sock mounted in a container",
                default_severity: Severity::Critical,
            },
            run: docker::docker_sock,
        },
        Check {
            meta: CheckMeta {
                id: "VG-DOC-002",
                title: "Privileged container running",
                default_severity: Severity::High,
            },
            run: docker::privileged,
        },
        Check {
            meta: CheckMeta {
                id: "VG-DOC-003",
                title: "Host network or NET_ADMIN capability",
                default_severity: Severity::Medium,
            },
            run: docker::host_net_or_netadmin,
        },
        Check {
            meta: CheckMeta {
                id: "VG-DOC-004",
                title: "Sensitive port published on 0.0.0.0",
                default_severity: Severity::High,
            },
            run: docker::sensitive_published,
        },
        Check {
            meta: CheckMeta {
                id: "VG-DOC-005",
                title: "Running image tagged :latest or untagged",
                default_severity: Severity::Info,
            },
            run: docker::latest_tag,
        },
        Check {
            meta: CheckMeta {
                id: "VG-TLS-001",
                title: "Certificate expiring within 21 days",
                default_severity: Severity::Medium,
            },
            run: tls::expiring_certs,
        },
        Check {
            meta: CheckMeta {
                id: "VG-WEB-001",
                title: "Sensitive files in web roots",
                default_severity: Severity::High,
            },
            run: web::sensitive_web_files,
        },
        Check {
            meta: CheckMeta {
                id: "VG-BAK-001",
                title: "Backup missing or older than 7 days",
                default_severity: Severity::Medium,
            },
            run: backups::stale_or_missing,
        },
        Check {
            meta: CheckMeta {
                id: "VG-SVC-001",
                title: "World-readable /etc/crontab or /root",
                default_severity: Severity::Low,
            },
            run: users::world_readable_sensitive,
        },
        Check {
            meta: CheckMeta {
                id: "VG-ENV-001",
                title: "World-readable .env under /opt or /home",
                default_severity: Severity::Medium,
            },
            run: env_files::world_readable_env,
        },
    ]
}

pub fn run_checks(ctx: &CheckContext, filter: Option<&[String]>) -> CheckResult {
    let mut out = CheckResult::empty();
    for check in all_checks() {
        if let Some(ids) = filter {
            if !ids.iter().any(|id| id.eq_ignore_ascii_case(check.meta.id)) {
                continue;
            }
        }
        out.merge((check.run)(ctx));
    }
    out
}

pub fn sensitive_ports() -> &'static [u16] {
    &[3306, 5432, 6379, 27017, 9200, 11211]
}

pub fn is_sensitive_port(port: u16) -> bool {
    sensitive_ports().contains(&port)
}

/// Walk directory entries matching a simple glob like `/home/*/backups` relative to root.
pub fn expand_glob(ctx: &CheckContext, pattern: &str) -> Vec<PathBuf> {
    let parts: Vec<&str> = pattern.trim_start_matches('/').split('/').collect();
    let mut currents = vec![ctx.root.clone()];
    for part in parts {
        if part == "*" {
            let mut next = Vec::new();
            for cur in &currents {
                if let Ok(rd) = std::fs::read_dir(cur) {
                    for ent in rd.flatten() {
                        if ent.path().is_dir() {
                            next.push(ent.path());
                        }
                    }
                }
            }
            currents = next;
        } else {
            currents = currents.into_iter().map(|c| c.join(part)).collect();
        }
    }
    currents
}

pub fn is_world_writable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o002 != 0
}

pub fn is_world_readable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o004 != 0
}

pub fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            walk_files(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}
