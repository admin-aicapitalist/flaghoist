//! Records the compiler version, so every bench receipt says what built the binary.
fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let v = std::process::Command::new(rustc)
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    println!("cargo:rustc-env=FH_RUSTC={v}");
    println!("cargo:rerun-if-changed=build.rs");
}
