//! Compiles the kernel part of the Linux sensor (needs clang). Does nothing
//! on macOS.
use std::process::Command;

fn main() {
    let src = "bpf/leakky.bpf.c";
    println!("cargo:rerun-if-changed={src}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let out = std::path::Path::new(&std::env::var_os("OUT_DIR").unwrap()).join("leakky.bpf.o");
    let done = Command::new("clang")
        .args([
            "-target", "bpf", "-mcpu=v3", "-g", "-O2", "-Wall", "-Werror",
        ])
        .args(["-c", src, "-o"])
        .arg(&out)
        .status()
        .expect("building Leakky on Linux needs clang: sudo apt install clang");
    assert!(done.success(), "clang couldn't compile {src}");
}
