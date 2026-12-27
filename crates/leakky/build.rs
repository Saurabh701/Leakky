//! Embeds the default rules without their tests (see rules/strip-tests.awk).
use std::process::Command;

fn main() {
    let rules = "../../rules/default.yaml";
    let script = "../../rules/strip-tests.awk";
    println!("cargo:rerun-if-changed={rules}");
    println!("cargo:rerun-if-changed={script}");
    let out = Command::new("/usr/bin/awk")
        .args(["-f", script, rules])
        .output()
        .expect("running awk");
    assert!(out.status.success(), "awk failed");
    let to = std::path::Path::new(&std::env::var_os("OUT_DIR").unwrap()).join("default.yaml");
    std::fs::write(to, out.stdout).unwrap();
}
