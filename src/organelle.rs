//! auditor as an organelle (Tier A native migration).
//!
//! The mechanical audit harness through the host:
//!   scan {target} -> {target, files_scanned, findings:[...], blocking}
//!
//! ReadOnly: scans the target directory, never modifies it. Every finding is
//! evidence-backed (check, severity, file, line, evidence, waiver). Heuristic,
//! not a proof — valence is honestly Candidate.
//!
//! Execution personality: fs read-only, per-call target allowlist (walkdir
//! scan); no network, no secrets. Stateless: suspend = no-op, kill = drop.
//! Resource envelope: 1 cpu, 256 MB, 120 s wall-time.
//!
//! Private module by design: the host registers the organelle; the crate's
//! own API (audit()) and the `audit` CLI binary are unchanged.

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::sync::Arc;

fn manifest() -> OrganelleManifest {
    let scan_schema = serde_json::json!({
        "type": "object",
        "required": ["target"],
        "properties": {"target": {"type": "string"}}
    });
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "auditor".to_string(),
        codon: "ad".to_string(),
        version: "0.1.0".to_string(),
        description: "mechanical audit harness: heuristic security scan of a source tree (organelle)"
            .to_string(),
        contracts: vec![Contract {
            op: "scan".to_string(),
            description: "scan target dir; returns structured findings (secret-literal, unsafe-block, panic-path, todo-in-security-code, secret-file-permissions, wildcard-dependency)".to_string(),
            input_schema: scan_schema,
            mutation_class: None, // organelle-level ReadOnly
            required_capability: None,
        }],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            // Heuristic checks, explicitly "not a proof" in the crate docs.
            // Findings are evidence-backed but the scan is not exhaustive.
            declared_valence: Valence::Candidate,
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct Auditor {
    manifest: OrganelleManifest,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(Auditor { manifest: manifest() })
}

fn finding_json(f: &crate::Finding) -> Value {
    serde_json::json!({
        "check": f.check,
        "severity": format!("{:?}", f.severity),
        "file": f.file,
        "line": f.line,
        "evidence": f.evidence,
        "waived": f.waived,
    })
}

impl Organelle for Auditor {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "scan" => {
                let target = input
                    .get("target")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| OrganelleError::failed("missing required input: target"))?;
                let report = crate::audit(std::path::Path::new(target))
                    .map_err(|e| OrganelleError::failed(format!("audit failed: {e}")))?;
                let findings: Vec<Value> = report.findings.iter().map(finding_json).collect();
                Ok(serde_json::json!({
                    "target": report.target,
                    "files_scanned": report.files_scanned,
                    "findings": findings,
                    "blocking": report.has_blocking(),
                }))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;
    use std::io::Write;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/auditor.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    fn plant_case() -> std::path::PathBuf {
        let d = std::env::temp_dir().join("auditor-organelle-case");
        let _ = std::fs::remove_dir_all(&d);
        let src = d.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let mut f = std::fs::File::create(src.join("lib.rs")).unwrap();
        writeln!(f, "fn f() {{\n    let api_key = \"sk-live-abc123\";\n}}\n").unwrap();
        d
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "auditor");
        assert_eq!(m.codon, "ad");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let ctx = CallContext::new("ad-test", vec![]);

        let d = plant_case();
        let out = host
            .call(
                &ctx,
                "ad",
                "scan",
                serde_json::json!({"target": d.to_string_lossy()}),
            )
            .expect("scan call");
        assert_eq!(out.output["files_scanned"], 1);
        assert_eq!(out.output["blocking"], true);
        let findings = out.output["findings"].as_array().unwrap();
        assert!(
            findings.iter().any(|f| f["check"] == "secret-literal"
                && f["severity"] == "Critical"),
            "expected a Critical secret-literal finding, got {findings:?}"
        );
        let _ = std::fs::remove_dir_all(&d);

        // missing required input -> clean failure, still receipted
        assert!(host
            .call(&ctx, "ad", "scan", serde_json::json!({}))
            .is_err());

        // unknown op -> clean failure
        assert!(host
            .call(
                &ctx,
                "ad",
                "bogus",
                serde_json::json!({"target": "/tmp"})
            )
            .is_err());

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 4, "register + scan + 2 failures = >=4 receipts, got {n}");
    }
}
