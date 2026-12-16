use super::{CheckContext, CheckResult, Exposure, Finding, Severity};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const DAY_SECS: u64 = 86_400;

pub fn expiring_certs(ctx: &CheckContext) -> CheckResult {
    let mut paths = Vec::new();
    collect_letsencrypt(ctx, &mut paths);
    collect_caddy(ctx, &mut paths);

    if paths.is_empty() {
        return CheckResult::note("VG-TLS-001: no certificate paths found; skipped");
    }

    let now = now_unix();
    let mut high = Vec::new();
    let mut medium = Vec::new();
    let mut notes = Vec::new();

    for p in paths {
        match cert_not_after_unix(&p) {
            Ok(not_after) => {
                let days = days_until(now, not_after);
                if days <= 7 {
                    high.push(format!(
                        "{} expires in {days} day(s) (notAfter={})",
                        p.display(),
                        format_unix(not_after)
                    ));
                } else if days <= 21 {
                    medium.push(format!(
                        "{} expires in {days} day(s) (notAfter={})",
                        p.display(),
                        format_unix(not_after)
                    ));
                }
            }
            Err(e) => notes.push(format!("VG-TLS-001: {}: {e}", p.display())),
        }
    }

    let mut findings = Vec::new();
    if !high.is_empty() {
        findings.push(Finding::new(
            "VG-TLS-001",
            "Certificate expiring within 7 days",
            Severity::High,
            Exposure::Public,
            high,
            "Renew certificates now (certbot renew / caddy reload)",
            vec![],
        ));
    }
    if !medium.is_empty() {
        findings.push(Finding::new(
            "VG-TLS-001",
            "Certificate expiring within 21 days",
            Severity::Medium,
            Exposure::Public,
            medium,
            "Schedule certificate renewal before expiry",
            vec![],
        ));
    }

    CheckResult { findings, notes }
}

fn collect_letsencrypt(ctx: &CheckContext, out: &mut Vec<PathBuf>) {
    let live = ctx.path("/etc/letsencrypt/live");
    if !live.is_dir() {
        return;
    }
    if let Ok(rd) = std::fs::read_dir(&live) {
        for ent in rd.flatten() {
            let p = ent.path().join("fullchain.pem");
            if p.is_file() {
                out.push(p);
            }
        }
    }
}

fn collect_caddy(ctx: &CheckContext, out: &mut Vec<PathBuf>) {
    let base = ctx.path("/var/lib/caddy/.local/share/caddy/certificates");
    if !base.is_dir() {
        return;
    }
    walk_crt(&base, out);
}

fn walk_crt(dir: &Path, out: &mut Vec<PathBuf>) {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            walk_crt(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("crt") {
            out.push(p);
        }
    }
}

pub fn days_until(now: u64, not_after: u64) -> i64 {
    if not_after >= now {
        ((not_after - now) / DAY_SECS) as i64
    } else {
        -(((now - not_after) / DAY_SECS) as i64)
    }
}

fn now_unix() -> u64 {
    // Allow fixture override for deterministic tests
    if let Ok(v) = std::env::var("VPS_GUARD_NOW_UNIX") {
        if let Ok(n) = v.parse() {
            return n;
        }
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_unix(ts: u64) -> String {
    // YYYY-MM-DD only via manual civil date (no chrono dep)
    let (y, m, d) = civil_date(ts);
    format!("{y:04}-{m:02}-{d:02}")
}

fn civil_date(ts: u64) -> (i32, u32, u32) {
    // Algorithm from civil_from_days (Howard Hinnant), days since 1970-01-01
    let z = (ts / DAY_SECS) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

/// Extract notAfter as unix seconds from a PEM certificate (pure Rust, no C deps).
pub fn cert_not_after_unix(path: &Path) -> Result<u64, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let der = pem_to_der(&text)?;
    let (tag, bytes) = find_not_after(&der)?;
    parse_time(tag, &bytes)
}

fn pem_to_der(text: &str) -> Result<Vec<u8>, String> {
    let mut b64 = String::new();
    let mut in_cert = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            in_cert = true;
            continue;
        }
        if line.starts_with("-----END CERTIFICATE-----") {
            break;
        }
        if in_cert {
            b64.push_str(line);
        }
    }
    if b64.is_empty() {
        return Err("no PEM certificate block".into());
    }
    base64_decode(&b64)
}

fn find_not_after(der: &[u8]) -> Result<(u8, Vec<u8>), String> {
    // Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, ... }
    // TBSCertificate ::= SEQUENCE { version?, serial, signature, issuer, validity, ... }
    // Validity ::= SEQUENCE { notBefore Time, notAfter Time }
    let (cert_body, _) = take_seq(der)?;
    let (tbs_body, _) = take_seq(cert_body)?;
    let mut rest = tbs_body;
    // optional [0] version
    if rest.first() == Some(&0xA0) {
        rest = skip_tlv(rest)?;
    }
    // serialNumber, signature, issuer
    rest = skip_tlv(rest)?;
    rest = skip_tlv(rest)?;
    rest = skip_tlv(rest)?;
    // validity
    let (val_body, _) = take_seq(rest)?;
    let (_not_before, after_before) =
        take_time(val_body).ok_or_else(|| "notBefore missing".to_string())?;
    let (not_after, _) = take_time(after_before).ok_or_else(|| "notAfter missing".to_string())?;
    Ok(not_after)
}

fn skip_tlv(data: &[u8]) -> Result<&[u8], String> {
    if data.is_empty() {
        return Err("truncated DER while skipping".into());
    }
    let (len, hdr) = read_len(&data[1..]).ok_or("bad DER length")?;
    let start = 1 + hdr;
    if data.len() < start + len {
        return Err("truncated DER value".into());
    }
    Ok(&data[start + len..])
}

type TimeField = (u8, Vec<u8>);

fn take_time(data: &[u8]) -> Option<(TimeField, &[u8])> {
    if data.is_empty() {
        return None;
    }
    let tag = data[0];
    if tag != 0x17 && tag != 0x18 {
        return None;
    }
    let (len, hdr) = read_len(&data[1..])?;
    let start = 1 + hdr;
    if data.len() < start + len {
        return None;
    }
    Some((
        (tag, data[start..start + len].to_vec()),
        &data[start + len..],
    ))
}

fn take_seq(data: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if data.is_empty() || data[0] != 0x30 {
        return Err("not a SEQUENCE".into());
    }
    let (len, hdr) = read_len(&data[1..]).ok_or("bad length")?;
    let start = 1 + hdr;
    if data.len() < start + len {
        return Err("truncated SEQUENCE body".into());
    }
    Ok((&data[start..start + len], &data[start + len..]))
}

fn read_len(data: &[u8]) -> Option<(usize, usize)> {
    if data.is_empty() {
        return None;
    }
    let b0 = data[0];
    if b0 & 0x80 == 0 {
        return Some((b0 as usize, 1));
    }
    let n = (b0 & 0x7f) as usize;
    if n == 0 || n > 4 || data.len() < 1 + n {
        return None;
    }
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | data[1 + i] as usize;
    }
    Some((len, 1 + n))
}

fn parse_time(tag: u8, bytes: &[u8]) -> Result<u64, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| "time not utf8".to_string())?;
    let s = s.trim_end_matches('Z');
    let (year, rest) = if tag == 0x17 {
        // UTCTime YYMMDDHHMMSS
        if s.len() < 12 {
            return Err("UTCTime too short".into());
        }
        let yy: i32 = s[0..2].parse().map_err(|_| "bad year")?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (year, &s[2..])
    } else {
        if s.len() < 14 {
            return Err("GeneralizedTime too short".into());
        }
        let year: i32 = s[0..4].parse().map_err(|_| "bad year")?;
        (year, &s[4..])
    };
    if rest.len() < 10 {
        return Err("time too short".into());
    }
    let month: u32 = rest[0..2].parse().map_err(|_| "bad month")?;
    let day: u32 = rest[2..4].parse().map_err(|_| "bad day")?;
    let hour: u32 = rest[4..6].parse().map_err(|_| "bad hour")?;
    let min: u32 = rest[6..8].parse().map_err(|_| "bad min")?;
    let sec: u32 = rest[8..10].parse().map_err(|_| "bad sec")?;
    unix_from_civil(year, month, day, hour, min, sec)
}

fn unix_from_civil(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Result<u64, String> {
    if !(1..=12).contains(&month) || day == 0 || hour > 23 || min > 59 || sec > 60 {
        return Err("invalid date".into());
    }
    // days_from_civil
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era as i64) * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return Err("date before epoch".into());
    }
    Ok(days as u64 * DAY_SECS + u64::from(hour) * 3600 + u64::from(min) * 60 + u64::from(sec))
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("bad base64 length".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let (a, b, c, d) = (chunk[0], chunk[1], chunk[2], chunk[3]);
        let pad = (c == b'=') as usize + (d == b'=') as usize;
        let av = val(a).ok_or("bad base64")?;
        let bv = val(b).ok_or("bad base64")?;
        let cv = if c == b'=' {
            0
        } else {
            val(c).ok_or("bad base64")?
        };
        let dv = if d == b'=' {
            0
        } else {
            val(d).ok_or("bad base64")?
        };
        let n = ((av as u32) << 18) | ((bv as u32) << 12) | ((cv as u32) << 6) | dv as u32;
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_math() {
        assert_eq!(days_until(1_000_000, 1_000_000 + DAY_SECS * 10), 10);
        assert_eq!(days_until(1_000_000 + DAY_SECS * 3, 1_000_000), -3);
    }

    #[test]
    fn parses_fixture_cert() {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.push("tests/fixtures/host-a/etc/letsencrypt/live/example.com/fullchain.pem");
        let ts = cert_not_after_unix(&p).expect("parse cert");
        assert!(ts > 1_700_000_000);
    }
}
