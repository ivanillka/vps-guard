use super::{
    is_sensitive_port, CheckContext, CheckResult, CmdOutcome, Exposure, Finding, Severity,
};
use serde_json::Value;

pub fn docker_sock(ctx: &CheckContext) -> CheckResult {
    match containers(ctx) {
        Ok(list) => {
            let mut evidence = Vec::new();
            for c in &list {
                for m in &c.mounts {
                    if m.contains("docker.sock") {
                        evidence.push(format!("container {} mounts {m}", c.name));
                    }
                }
            }
            if evidence.is_empty() {
                CheckResult::empty()
            } else {
                CheckResult::finding(Finding::new(
                    "VG-DOC-001",
                    "docker.sock mounted in a container",
                    Severity::Critical,
                    Exposure::Local,
                    evidence,
                    "Remove /var/run/docker.sock bind mounts from container configs",
                    vec![],
                ))
            }
        }
        Err(n) => CheckResult::note(n),
    }
}

pub fn privileged(ctx: &CheckContext) -> CheckResult {
    match containers(ctx) {
        Ok(list) => {
            let evidence: Vec<_> = list
                .iter()
                .filter(|c| c.privileged)
                .map(|c| format!("container {} Privileged=true", c.name))
                .collect();
            if evidence.is_empty() {
                CheckResult::empty()
            } else {
                CheckResult::finding(Finding::new(
                    "VG-DOC-002",
                    "Privileged container running",
                    Severity::High,
                    Exposure::Local,
                    evidence,
                    "Recreate containers without --privileged",
                    vec![],
                ))
            }
        }
        Err(n) => CheckResult::note(n),
    }
}

pub fn host_net_or_netadmin(ctx: &CheckContext) -> CheckResult {
    match containers(ctx) {
        Ok(list) => {
            let mut evidence = Vec::new();
            for c in &list {
                if c.network_mode == "host" {
                    evidence.push(format!("container {} NetworkMode=host", c.name));
                }
                if c.cap_add.iter().any(|c| c == "NET_ADMIN") {
                    evidence.push(format!("container {} CapAdd=NET_ADMIN", c.name));
                }
            }
            if evidence.is_empty() {
                CheckResult::empty()
            } else {
                CheckResult::finding(Finding::new(
                    "VG-DOC-003",
                    "Host network or NET_ADMIN capability",
                    Severity::Medium,
                    Exposure::Public,
                    evidence,
                    "Avoid --network=host and CapAdd NET_ADMIN unless required",
                    vec![],
                ))
            }
        }
        Err(n) => CheckResult::note(n),
    }
}

pub fn sensitive_published(ctx: &CheckContext) -> CheckResult {
    match containers(ctx) {
        Ok(list) => {
            let mut evidence = Vec::new();
            for c in &list {
                for p in &c.ports {
                    if (p.ip.is_empty() || p.ip == "0.0.0.0" || p.ip == "::")
                        && is_sensitive_port(p.public_port)
                    {
                        evidence.push(format!(
                            "container {} publishes {}:{} -> {}",
                            c.name, p.ip, p.public_port, p.private_port
                        ));
                    }
                }
            }
            if evidence.is_empty() {
                CheckResult::empty()
            } else {
                CheckResult::finding(Finding::new(
                    "VG-DOC-004",
                    "Sensitive port published on 0.0.0.0",
                    Severity::High,
                    Exposure::Public,
                    evidence,
                    "Publish DB ports on 127.0.0.1 only or remove the publish",
                    vec![],
                ))
            }
        }
        Err(n) => CheckResult::note(n),
    }
}

pub fn latest_tag(ctx: &CheckContext) -> CheckResult {
    match containers(ctx) {
        Ok(list) => {
            let evidence: Vec<_> = list
                .iter()
                .filter(|c| image_is_latest_or_untagged(&c.image))
                .map(|c| format!("container {} image {}", c.name, c.image))
                .collect();
            if evidence.is_empty() {
                CheckResult::empty()
            } else {
                CheckResult::finding(Finding::new(
                    "VG-DOC-005",
                    "Running image tagged :latest or untagged",
                    Severity::Info,
                    Exposure::Local,
                    evidence,
                    "Pin images to immutable digests or version tags",
                    vec![],
                ))
            }
        }
        Err(n) => CheckResult::note(n),
    }
}

#[derive(Debug, Clone)]
struct PortMap {
    ip: String,
    public_port: u16,
    private_port: u16,
}

#[derive(Debug, Clone)]
struct ContainerInfo {
    name: String,
    image: String,
    privileged: bool,
    network_mode: String,
    cap_add: Vec<String>,
    mounts: Vec<String>,
    ports: Vec<PortMap>,
}

fn containers(ctx: &CheckContext) -> Result<Vec<ContainerInfo>, String> {
    let mock = ctx.path(".vps-guard/docker-inspect.json");
    if mock.is_file() {
        let text = std::fs::read_to_string(&mock)
            .map_err(|e| format!("VG-DOC: read {}: {e}", mock.display()))?;
        return parse_inspect_json(&text);
    }
    if ctx.is_fixture_root() {
        return Err(format!(
            "VG-DOC: docker skipped under --root (no mock at {})",
            mock.display()
        ));
    }

    let ids = match ctx.cmd_or_mock("docker-ps", "docker", &["ps", "-q"]) {
        CmdOutcome::Output(s) => s,
        CmdOutcome::Missing(n) | CmdOutcome::Error(n) | CmdOutcome::Timeout(n) => {
            return Err(format!("VG-DOC: {n}"));
        }
    };
    let ids: Vec<&str> = ids.split_whitespace().filter(|s| !s.is_empty()).collect();
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let mut args = vec!["inspect"];
    args.extend(ids);
    let out = match ctx.cmd_or_mock("docker-inspect.json", "docker", &args) {
        CmdOutcome::Output(s) => s,
        CmdOutcome::Missing(n) | CmdOutcome::Error(n) | CmdOutcome::Timeout(n) => {
            return Err(format!("VG-DOC: {n}"));
        }
    };
    parse_inspect_json(&out)
}

fn parse_inspect_json(text: &str) -> Result<Vec<ContainerInfo>, String> {
    let v: Value =
        serde_json::from_str(text).map_err(|e| format!("VG-DOC: invalid inspect JSON: {e}"))?;
    let arr = v
        .as_array()
        .ok_or_else(|| "VG-DOC: inspect JSON must be an array".to_string())?;
    let mut out = Vec::new();
    for item in arr {
        out.push(parse_one(item));
    }
    Ok(out)
}

fn parse_one(v: &Value) -> ContainerInfo {
    let name = v
        .get("Name")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim_start_matches('/')
        .to_string();
    let image = v
        .pointer("/Config/Image")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let privileged = v
        .pointer("/HostConfig/Privileged")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let network_mode = v
        .pointer("/HostConfig/NetworkMode")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let cap_add = v
        .pointer("/HostConfig/CapAdd")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let mut mounts = Vec::new();
    if let Some(arr) = v.get("Mounts").and_then(|x| x.as_array()) {
        for m in arr {
            let src = m.get("Source").and_then(|x| x.as_str()).unwrap_or("");
            let dst = m.get("Destination").and_then(|x| x.as_str()).unwrap_or("");
            mounts.push(format!("{src} -> {dst}"));
        }
    }
    let mut ports = Vec::new();
    if let Some(obj) = v
        .pointer("/NetworkSettings/Ports")
        .and_then(|x| x.as_object())
    {
        for (key, bindings) in obj {
            let private = key
                .split('/')
                .next()
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(0);
            if let Some(arr) = bindings.as_array() {
                for b in arr {
                    let ip = b
                        .get("HostIp")
                        .and_then(|x| x.as_str())
                        .unwrap_or("0.0.0.0")
                        .to_string();
                    let public = b
                        .get("HostPort")
                        .and_then(|x| x.as_str())
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(0);
                    ports.push(PortMap {
                        ip,
                        public_port: public,
                        private_port: private,
                    });
                }
            }
        }
    }
    ContainerInfo {
        name,
        image,
        privileged,
        network_mode,
        cap_add,
        mounts,
        ports,
    }
}

pub fn image_is_latest_or_untagged(image: &str) -> bool {
    if image.is_empty() {
        return true;
    }
    if image.contains('@') {
        return false;
    }
    match image.rsplit_once(':') {
        None => true,
        Some((_, tag)) => tag == "latest",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inspect_and_flags() {
        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.push("tests/fixtures/host-a");
        let ctx = CheckContext::new(root);
        assert_eq!(docker_sock(&ctx).findings[0].id, "VG-DOC-001");
        assert_eq!(privileged(&ctx).findings[0].id, "VG-DOC-002");
        assert_eq!(host_net_or_netadmin(&ctx).findings[0].id, "VG-DOC-003");
        assert_eq!(sensitive_published(&ctx).findings[0].id, "VG-DOC-004");
        assert_eq!(latest_tag(&ctx).findings[0].id, "VG-DOC-005");
    }

    #[test]
    fn latest_detection() {
        assert!(image_is_latest_or_untagged("nginx"));
        assert!(image_is_latest_or_untagged("nginx:latest"));
        assert!(!image_is_latest_or_untagged("nginx:1.25"));
        assert!(!image_is_latest_or_untagged("nginx@sha256:abc"));
    }
}
