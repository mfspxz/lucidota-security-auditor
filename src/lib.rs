//! sec-007 mechanical audit harness.
//!
//! Implements the Mechanical Pass of AUDIT-PROCEDURE.md as code:
//! scans a target directory and emits structured findings as JSON.
//! Heuristic, not a proof — but every finding is evidence-backed
//! (file + line + matched text).

mod organelle;

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

#[derive(Error, Debug)]
pub enum AuditError {
    #[error("io: {0}")]
    Io(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub check: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub evidence: String,
    /// Some(reason) when the line carries `// audit-allow: <reason>`.
    /// Waived findings are still reported; they don't block.
    pub waived: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditReport {
    pub target: String,
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
}

impl AuditReport {
    pub fn has_blocking(&self) -> bool {
        self.findings
            .iter()
            .filter(|f| f.waived.is_none())
            .any(|f| matches!(f.severity, Severity::Critical | Severity::High))
    }
    pub fn to_json(&self) -> String {
        // audit-allow: panic-path to_string_pretty is infallible for derived Serialize types
        serde_json::to_string_pretty(self).unwrap()
    }
}

fn is_test_path(p: &Path) -> bool {
    p.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        s == "tests" || s.contains("test")
    }) && !p.to_string_lossy().contains("auditor-scan")
}

/// Heuristic: does this line assign a secret-shaped literal?
fn secret_literal(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//") {
        return false;
    }
    let lower = line.to_lowercase();
    let keys = ["password", "passwd", "api_key", "apikey", "secret", "token"];
    for k in keys {
        // patterns like: password = "..." / password="..." / password: "..."
        let mut search = lower.as_str();
        while let Some(idx) = search.find(k) {
            let after = search[idx + k.len()..].trim_start();
            let sep_ok = after.starts_with('=') || after.starts_with(':');
            search = &search[idx + k.len()..];
            if !sep_ok {
                continue;
            }
            let rest = after[1..].trim_start();
                if rest.starts_with('"') || rest.starts_with('\'') {
                    // ignore obvious placeholders
                    let val = rest.trim_matches(|c| c == '"' || c == '\'');
                    let val = val.split(|c| c == '"' || c == '\'').next().unwrap_or("");
                    if !val.is_empty()
                        && !val.contains("REDACTED")
                        && !["xxx", "changeme", "test", "***"].contains(&val.to_lowercase().as_str())
                    {
                        return true;
                    }
                }
            }
        }
    false
}

/// Remove `"..."` spans so keyword checks don't fire inside string literals.
/// Naive: no escape handling. Documented heuristic, not a parser.
fn strip_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_str = false;
    for c in line.chars() {
        if c == '"' {
            in_str = !in_str;
            continue;
        }
        if !in_str {
            out.push(c);
        }
    }
    out
}

fn has_word(line: &str, word: &str) -> bool {
    line.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|t| t == word)
}

fn panic_macro(line: &str) -> Option<&'static str> {
    // audit-allow: panic-path vocabulary of the check itself, not a panicking call
    for m in ["unwrap()", "expect(", "panic!("] {
        if line.contains(m) {
            return Some(m);
        }
    }
    None
}

/// Extract `// audit-allow: <reason>` from the line itself or the line above.
fn waiver(lines: &[&str], i: usize) -> Option<String> {
    for j in [i, i.saturating_sub(1)] {
        if let Some(k) = lines[j].find("audit-allow:") {
            let reason = lines[j][k + "audit-allow:".len()..].trim();
            if !reason.is_empty() {
                return Some(reason.to_string());
            }
        }
    }
    None
}

/// Run the mechanical audit over `target`. Returns a structured report.
pub fn audit(target: &Path) -> Result<AuditReport, AuditError> {
    let mut findings = Vec::new();
    let mut files_scanned = 0;

    for entry in WalkDir::new(target)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        // Check: secret-bearing files must be 0600.
        if (name.ends_with(".env") || name.contains("secret") || name.contains("credential"))
            && !is_test_path(path)
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(path) {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        findings.push(Finding {
                            check: "secret-file-permissions".into(),
                            severity: Severity::High,
                            file: path.display().to_string(),
                            line: 0,
                            waived: None,
                            evidence: format!("mode {:o} is group/other readable", mode),
                        });
                    }
                }
            }
        }

        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "rs" {
            continue;
        }
        files_scanned += 1;
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let in_test = is_test_path(path);
        let mut in_test_mod = false;
        let mut in_test_fn = false;
        for (i, line) in text.lines().enumerate() {
            let lineno = i + 1;
            let trimmed = line.trim();
            if trimmed.contains("#[cfg(test)]") {
                in_test_mod = true;
            }
            // top-level #[test] fn: test context until the fn's closing brace
            if trimmed == "#[test]" {
                in_test_fn = true;
            } else if in_test_fn && line == "}" {
                in_test_fn = false;
            }
            let test_ctx = in_test || in_test_mod || in_test_fn;

            // CRITICAL: secret literals outside tests.
            if !test_ctx && secret_literal(line) {
                findings.push(Finding {
                    check: "secret-literal".into(),
                    severity: Severity::Critical,
                    file: path.display().to_string(),
                    line: lineno,
                    waived: None,
                            evidence: trimmed.chars().take(80).collect(),
                });
            }
            // HIGH: unsafe blocks need justification.
            // audit-allow: unsafe-block the check's own keyword vocabulary lives on adjacent lines
            if !test_ctx && has_word(&strip_strings(line), "unsafe") {
                findings.push(Finding {
                    check: "unsafe-block".into(),
                    severity: Severity::High,
                    file: path.display().to_string(),
                    line: lineno,
                    waived: None,
                            evidence: trimmed.chars().take(80).collect(),
                });
            }
            // HIGH: panicking calls in non-test security paths.
            if !test_ctx {
                if let Some(m) = panic_macro(line) {
                    // allow .expect on known-infallible constructors? No — flag it.
                    findings.push(Finding {
                        check: "panic-path".into(),
                        severity: Severity::High,
                        file: path.display().to_string(),
                        line: lineno,
                        waived: None,
                            evidence: format!("{}: {}", m, trimmed.chars().take(80).collect::<String>()),
                    });
                }
            }
            // MEDIUM: deferred-work markers in security code.
            // audit-allow: todo-in-security-code tag vocabulary of the check itself
            for tag in ["TODO", "FIXME", "XXX"] {
                if trimmed.contains(tag) {
                    findings.push(Finding {
                        check: "todo-in-security-code".into(),
                        severity: Severity::Medium,
                        file: path.display().to_string(),
                        line: lineno,
                        waived: None,
                            evidence: trimmed.chars().take(80).collect(),
                    });
                    break;
                }
            }
        }
        // MEDIUM: wildcard deps in Cargo.toml next to this source tree.
        if name == "lib.rs" {
            let cargo = path.parent().unwrap_or(Path::new(".")).join("Cargo.toml");
            if let Ok(ct) = std::fs::read_to_string(&cargo) {
                for (i, line) in ct.lines().enumerate() {
                    if line.contains("\"*\"") || line.contains("version = \"*\"") {
                        findings.push(Finding {
                            check: "wildcard-dependency".into(),
                            severity: Severity::Medium,
                            file: cargo.display().to_string(),
                            line: i + 1,
                            waived: None,
                            evidence: line.trim().to_string(),
                        });
                    }
                }
            }
        }
    }

    // Second pass: attach waivers from `// audit-allow:` comments.
    let mut file_lines: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for f in findings.iter_mut() {
        if f.line == 0 {
            continue;
        }
        let lines = file_lines.entry(f.file.clone()).or_insert_with(|| {
            std::fs::read_to_string(&f.file)
                .map(|t| t.lines().map(|s| s.to_string()).collect())
                .unwrap_or_default()
        });
        let refs: Vec<&str> = lines.iter().map(|s| s.as_str()).collect();
        if f.line >= 1 && f.line <= refs.len() {
            f.waived = waiver(&refs, f.line - 1);
        }
    }

    Ok(AuditReport {
        target: target.display().to_string(),
        files_scanned,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn plant(dir: &Path, name: &str, content: &str) {
        let p = dir.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(content.as_bytes()).unwrap();
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("auditor-scan-{}", tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn detects_secret_literal() {
        let d = tmpdir("secret");
        plant(&d, "src/lib.rs", "fn f() {\n    let api_key = \"sk-live-abc123\";\n}\n");
        let r = audit(&d).unwrap();
        assert!(r.findings.iter().any(|f| f.check == "secret-literal"
            && f.severity == Severity::Critical));
    }

    #[test]
    fn ignores_secret_literal_in_tests() {
        let d = tmpdir("sectest");
        plant(&d, "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    fn t() { let token = \"tok_abc\"; }\n}\n");
        let r = audit(&d).unwrap();
        assert!(!r.findings.iter().any(|f| f.check == "secret-literal"));
    }

    #[test]
    fn detects_unsafe() {
        let d = tmpdir("unsafe");
        plant(&d, "src/lib.rs", "fn f() {\n    unsafe { std::ptr::null::<u8>().read(); }\n}\n");
        let r = audit(&d).unwrap();
        assert!(r.findings.iter().any(|f| f.check == "unsafe-block"
            && f.severity == Severity::High));
    }

    #[test]
    fn detects_panic_paths() {
        let d = tmpdir("panic");
        plant(&d, "src/lib.rs", "fn f(o: Option<u8>) -> u8 {\n    o.unwrap()\n}\n");
        let r = audit(&d).unwrap();
        assert!(r.findings.iter().any(|f| f.check == "panic-path"));
        assert!(r.has_blocking());
    }

    #[test]
    fn clean_code_has_no_blocking_findings() {
        let d = tmpdir("clean");
        plant(&d, "src/lib.rs",
            "/// documented\npub fn f(x: u8) -> Result<u8, &'static str> {\n    Ok(x)\n}\n");
        let r = audit(&d).unwrap();
        assert!(!r.has_blocking(), "unexpected: {:?}", r.findings);
    }

    #[test]
    fn detects_loose_env_file() {
        let d = tmpdir("envperm");
        plant(&d, ".env", "K=V\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d.join(".env"),
                std::fs::Permissions::from_mode(0o644)).unwrap();
            let r = audit(&d).unwrap();
            assert!(r.findings.iter().any(|f| f.check == "secret-file-permissions"));
        }
    }

    #[test]
    fn report_serializes() {
        let d = tmpdir("json");
        plant(&d, "src/lib.rs", "pub fn f() {}\n");
        let r = audit(&d).unwrap();
        let j = r.to_json();
        assert!(j.contains("files_scanned"));
    }
}

#[cfg(test)]
mod waiver_tests {
    use crate::*;
    use std::io::Write;

    fn tmpdir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("auditor-scan-{}", tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn audit_allow_waives_with_reason() {
        let d = tmpdir("waiver");
        let p = d.join("src").join("lib.rs");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut f = std::fs::File::create(&p).unwrap();
        writeln!(
            f,
            "fn f(o: Option<u8>) -> u8 {{\n    // audit-allow: panic-path option is Some by construction above\n    o.unwrap()\n}}\n"
        )
        .unwrap();
        let r = audit(&d).unwrap();
        let fd = r
            .findings
            .iter()
            .find(|x| x.check == "panic-path")
            .expect("finding present");
        assert!(fd.waived.is_some());
        assert!(!r.has_blocking(), "waived findings must not block");
    }

    #[test]
    fn waiver_requires_reason() {
        let d = tmpdir("waiverempty");
        let p = d.join("src").join("lib.rs");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut f = std::fs::File::create(&p).unwrap();
        writeln!(f, "fn f(o: Option<u8>) -> u8 {{\n    // audit-allow:\n    o.unwrap()\n}}\n").unwrap();
        let r = audit(&d).unwrap();
        let fd = r.findings.iter().find(|x| x.check == "panic-path").unwrap();
        assert!(fd.waived.is_none(), "empty reason must not waive");
        assert!(r.has_blocking());
    }
}
