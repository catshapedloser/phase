//! A `.wasm` asks nothing of the page to multiply, and a check that fails in it stops it.
//! Reading past the end used to give 0 there. Needs `wasm-ld` and `node`; says so when they're gone.

use std::process::Command;

const PROGRAM: &str = "pub fn mul(a: i64, b: i64) -> i64 { a * b }
pub fn at(i: i64) -> i64 { let xs = [1, 2, 3]
  xs[i] }
pub fn small(a: i64) -> i64 ensures result < 100 { a }
";

const PAGE: &str = r#"
import fs from "fs";
const m = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
const f = new WebAssembly.Instance(m, {}).exports;
const says = g => { try { return String(g()); } catch { return "stopped"; } };
const big = 1n << 62n;
console.log([WebAssembly.Module.imports(m).length, says(() => f.at(2n)), says(() => f.at(700n)),
  says(() => f.mul(-20n, -11256193090106020n)), says(() => f.mul(big, -2n)), says(() => f.mul(big, 2n)),
  says(() => f.mul(-big, 3n)), says(() => f.small(7n)), says(() => f.small(700n))].join(" "));
"#;

#[test]
fn a_wasm_needs_no_imports_and_its_checks_stop_it() {
    let here = |tool: &str| Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success());
    if !here("wasm-ld") || !here("node") {
        eprintln!("not tested: wasm-ld or node isn't here");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (src, page, out) = (dir.path().join("k.ph"), dir.path().join("ref_page.mjs"), dir.path().join("out"));
    std::fs::write(&src, PROGRAM).unwrap();
    std::fs::write(&page, PAGE).unwrap();
    let made = Command::new(env!("CARGO_BIN_EXE_phasec"))
        .args(["blend", src.to_str().unwrap(), "-o", out.to_str().unwrap(), "--targets", "node", "--no-dylib"])
        .output()
        .unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let ran = Command::new("node").arg(&page).arg(out.join("k.wasm")).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout).trim(),
        "0 3 stopped 225123861802120400 -9223372036854775808 stopped stopped 7 stopped",
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
}
