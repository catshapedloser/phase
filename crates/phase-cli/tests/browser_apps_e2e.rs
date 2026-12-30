//! What a browser page gets from a `.wasm` built by phasec: the program's `pub fn`s, and nothing it
//! has to bring itself.
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn build(src: &Path, out: &Path) -> Vec<u8> {
    let o = Command::new(env!("CARGO_BIN_EXE_phasec"))
        .args(["build", "--target", "wasm32", "--opt-level", "3"])
        .arg(src)
        .arg("-o")
        .arg(out)
        .output()
        .expect("run phasec build");
    assert!(
        o.status.success(),
        "{}: {}",
        src.display(),
        String::from_utf8_lossy(&o.stderr)
    );
    fs::read(out).expect("read .wasm")
}

fn leb(b: &[u8], at: &mut usize) -> usize {
    let (mut v, mut shift) = (0usize, 0);
    loop {
        let byte = b[*at];
        *at += 1;
        v |= ((byte & 0x7f) as usize) << shift;
        if byte & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

fn name(b: &[u8], at: &mut usize) -> String {
    let n = leb(b, at);
    *at += n;
    String::from_utf8(b[*at - n..*at].to_vec()).expect("utf-8 name")
}

/// Function names the module asks for, and function names it hands out.
fn functions(wasm: &[u8]) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut asks, mut gives) = (BTreeSet::new(), BTreeSet::new());
    let mut at = 8;
    while at < wasm.len() {
        let id = wasm[at];
        at += 1;
        let size = leb(wasm, &mut at);
        let mut p = at;
        at += size;
        if id == 2 {
            for _ in 0..leb(wasm, &mut p) {
                let _module = name(wasm, &mut p);
                let field = name(wasm, &mut p);
                assert_eq!(wasm[p], 0, "`{field}` is an import that isn't a function");
                p += 1;
                leb(wasm, &mut p);
                asks.insert(field);
            }
        } else if id == 7 {
            for _ in 0..leb(wasm, &mut p) {
                let field = name(wasm, &mut p);
                let kind = wasm[p];
                p += 1;
                leb(wasm, &mut p);
                if kind == 0 {
                    gives.insert(field);
                }
            }
        }
    }
    (asks, gives)
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

#[test]
fn a_page_gets_the_pub_functions_and_supplies_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("both.ph");
    let out = dir.path().join("both.wasm");
    // One file that is a page's program and a command line: the shape of phase_blackhole_wasm.
    fs::write(
        &src,
        r#"
fn helper(x: i32) -> i32 { x + 1i32 }

pub fn clear(buf: &mut [u8]) -> i32 {
  for i in 0usize..buf.len { buf[i] = 0u8 }
  helper(1i32)
}

fn main() -> i32 {
  println("only on the command line")
  0i32
}
"#,
    )
    .unwrap();
    let (asks, gives) = functions(&build(&src, &out));
    assert_eq!(asks, set(&[]), "the page would have to supply these");
    assert_eq!(gives, set(&["clear"]));

    // With no other `pub fn`, or with `pub fn main`, main is what the page came for.
    for (text, want) in [
        ("fn main() -> i32 { 42i32 }\n", vec!["main"]),
        (
            "pub fn main() -> i32 { 42i32 }\npub fn two() -> i32 { 2i32 }\n",
            vec!["main", "two"],
        ),
    ] {
        fs::write(&src, text).unwrap();
        assert_eq!(functions(&build(&src, &out)).1, set(&want), "{text}");
    }
}

#[test]
fn every_browser_app_opens_without_outside_functions() {
    let apps = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../apps");
    let dir = tempfile::tempdir().expect("tempdir");
    let mut seen = 0;
    for entry in fs::read_dir(&apps).expect("apps") {
        let app = entry.unwrap().file_name().into_string().unwrap();
        let page = apps.join(&app).join("index.html");
        let src = apps.join(&app).join(format!("{app}.ph"));
        if !(app.ends_with("_wasm") || app == "phase_quantum_arena") || !page.exists() {
            continue;
        }
        seen += 1;
        let (asks, _) = functions(&build(&src, &dir.path().join("app.wasm")));
        assert_eq!(asks, set(&[]), "{app} would show an empty page");

        // Address 65536 is inside the program's own stack. A page's memory starts where the
        // module's ends.
        let html = fs::read_to_string(&page).unwrap();
        for bad in ["P=65536", "P=131072", "need=65536"] {
            assert!(
                !html.contains(bad),
                "{app}/index.html puts its data on the program's stack: {bad}"
            );
        }
    }
    assert!(seen >= 21, "only {seen} browser apps found");
}
