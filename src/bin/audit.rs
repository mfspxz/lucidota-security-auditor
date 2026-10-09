use std::path::PathBuf;

fn main() {
    let target = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    match auditor::audit(&target) {
        Ok(report) => {
            println!("{}", report.to_json());
            let blocking = report.findings.iter().filter(|f| f.waived.is_none()).count();
            let waived = report.findings.iter().filter(|f| f.waived.is_some()).count();
            eprintln!(
                "scanned={} findings={} (blocking={}, waived={}) blocking={}",
                report.files_scanned,
                report.findings.len(),
                blocking,
                waived,
                report.has_blocking()
            );
            std::process::exit(if report.has_blocking() { 1 } else { 0 });
        }
        Err(e) => {
            eprintln!("audit error: {}", e);
            std::process::exit(2);
        }
    }
}
