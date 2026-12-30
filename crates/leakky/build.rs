//! Embeds the default rules without their tests (see rules/strip-tests.awk).
use std::process::Command;

fn main() {
    let script = "../../rules/strip-tests.awk";
    println!("cargo:rerun-if-changed={script}");
    for name in ["default.yaml", "linux.yaml", "macos.yaml"] {
        let rules = format!("../../rules/{name}");
        println!("cargo:rerun-if-changed={rules}");
        let out = Command::new("awk")
            .args(["-f", script, &rules])
            .output()
            .expect("running awk");
        assert!(out.status.success(), "awk failed");
        let to = std::path::Path::new(&std::env::var_os("OUT_DIR").unwrap()).join(name);
        std::fs::write(to, out.stdout).unwrap();
    }
}
