// Only the repository contains the external test fixtures.
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-cfg=repository_tests");
}
