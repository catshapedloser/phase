//! A `.wasm` asks nothing of the page to multiply, and a check that fails in it stops it.
//! Reading past the end used to give 0 there. Needs `wasm-ld` and `node`; says so when they're gone.

use std::process::Command;

const PROGRAM: &str = "pub fn mul(a: i64, b: i64) -> i64 { a * b }
pub fn at(i: i64) -> i64 { let xs = [1, 2, 3]
  xs[i] }
pub fn small(a: i64) -> i64 ensures result < 100 { a }
pub fn far(i: u64) -> i64 { let xs = [1, 2, 3]
  xs[i] }
";

const PAGE: &str = r#"
import fs from "fs";
const m = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
const f = new WebAssembly.Instance(m, {}).exports;
const says = g => { try { return String(g()); } catch { return "stopped"; } };
const big = 1n << 62n;
console.log([WebAssembly.Module.imports(m).length, says(() => f.at(2n)), says(() => f.at(700n)),
  says(() => f.mul(-20n, -11256193090106020n)), says(() => f.mul(big, -2n)), says(() => f.mul(big, 2n)),
  says(() => f.mul(-big, 3n)), says(() => f.small(7n)), says(() => f.small(700n)),
  // A place past what the page can hold isn't cut down to one that fits.
  says(() => f.far(1n)), says(() => f.far((1n << 32n) + 1n))].join(" "));
"#;

const SIZED: &str = "pub fn sized(n: u64, i: u64) -> i64 {
  region r {
    let xs: &mut [i64] = alloc<i64>(n) in r
    if i < n { return xs[i] + 1 }
  }
  return 0 }
";

/// A region is made by the page. This one hands out the same empty place each time, which is enough here.
const SIZED_PAGE: &str = r#"
import fs from "fs";
const m = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
const f = new WebAssembly.Instance(m, { env: new Proxy({}, { get: () => () => 1024 }) }).exports;
const says = g => { try { return String(g()); } catch (e) { return e.message; } };
console.log([says(() => f.sized(4n, 1n)), says(() => f.sized((1n << 32n) + 4n, 80000n))].join(" "));
"#;

/// What `page` says about `program` built for node, or nothing when the tools for it aren't here.
fn ran(program: &str, page: &str) -> Option<(String, String)> {
    let here = |tool: &str| Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success());
    if !here("wasm-ld") || !here("node") {
        eprintln!("not tested: wasm-ld or node isn't here");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let (src, js, out) = (dir.path().join("k.ph"), dir.path().join("ref_page.mjs"), dir.path().join("out"));
    std::fs::write(&src, program).unwrap();
    std::fs::write(&js, page).unwrap();
    let made = Command::new(env!("CARGO_BIN_EXE_phasec"))
        .args(["blend", src.to_str().unwrap(), "-o", out.to_str().unwrap(), "--targets", "node", "--no-dylib"])
        .output()
        .unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let ran = Command::new("node").arg(&js).arg(out.join("k.wasm")).output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
    Some((text(&ran.stdout), text(&ran.stderr)))
}

#[test]
fn a_wasm_needs_no_imports_and_its_checks_stop_it() {
    let Some((said, wrong)) = ran(PROGRAM, PAGE) else { return };
    assert_eq!(
        said,
        "0 3 stopped 225123861802120400 -9223372036854775808 stopped stopped 7 stopped 2 stopped",
        "{wrong}"
    );
}

/// 2^32 + 4 numbers don't fit in a page. Cut down, that was a list of 4, and place 80000 was past it.
#[test]
fn a_list_too_big_for_the_page_stops_it() {
    let Some((said, wrong)) = ran(SIZED, SIZED_PAGE) else { return };
    assert_eq!(said, "1 unreachable", "{wrong}");
}
