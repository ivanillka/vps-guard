use std::process::Command;

#[test]
fn audit_root_fixtures_json() {
    let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    root.push("tests/fixtures/host-a");
    let bin = env!("CARGO_BIN_EXE_vps-guard");
    let out = Command::new(bin)
        .args([
            "audit",
            "--root",
            root.to_str().unwrap(),
            "--format",
            "json",
            "--min-severity",
            "info",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run vps-guard");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(v.get("version").and_then(|x| x.as_str()), Some("0.2.0"));
    assert!(v.get("host").is_some());
    assert!(v.get("generated_at").is_some());
    assert!(v.get("checks_run").unwrap().as_array().unwrap().len() >= 20);
    assert!(v.get("summary").is_some());
    let findings = v.get("findings").unwrap().as_array().unwrap();
    assert!(!findings.is_empty());
    let ids: Vec<_> = findings
        .iter()
        .filter_map(|f| f.get("id").and_then(|i| i.as_str()))
        .collect();
    assert!(ids.contains(&"VG-SSH-001"));
    assert!(ids.contains(&"VG-FW-001"));
    assert!(ids.contains(&"VG-DOC-001"));
    // Critical outranks high even when local score (60) is below public high (70).
    assert_eq!(ids[0], "VG-DOC-001");

    let text = Command::new(bin)
        .args([
            "audit",
            "--root",
            root.to_str().unwrap(),
            "--format",
            "text",
            "--min-severity",
            "info",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run vps-guard text");
    assert!(text.status.success());
    let text_out = String::from_utf8_lossy(&text.stdout);
    assert!(
        text_out.contains("ONE FIX TODAY: VG-DOC-001"),
        "ONE FIX TODAY should be VG-DOC-001; got:\n{text_out}"
    );
}
