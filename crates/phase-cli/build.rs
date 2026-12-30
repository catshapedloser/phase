//! Windows gives a program 1 MB for nested calls, and Linux and a Mac give 8. Checking a long Phase
//! program needs more than 1.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let is = |name: &str, value: &str| std::env::var(name).is_ok_and(|v| v == value);
    if is("CARGO_CFG_TARGET_OS", "windows") {
        let room = if is("CARGO_CFG_TARGET_ENV", "msvc") { "/STACK:67108864" } else { "-Wl,--stack,67108864" };
        println!("cargo:rustc-link-arg-bins={room}");
    }
}
