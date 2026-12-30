//! The best parts of other languages that work here keep working. Every program in tests/best_parts
//! says on its second line what has to happen; the ones still missing are named below, and the list
//! may only get shorter.

use std::path::Path;
use std::process::Command;

const MISSING: [&str; 12] = [
    "erlang-actor", "go-channel", "haskell-traits-generic", "js-async", "js-closure", "julia-broadcast",
    "rust-question", "sql-query", "swift-named", "swift-optional", "ts-union", "zig-comptime",
];

fn does_what_it_says(file: &Path, dir: &Path) -> Result<(), String> {
    let source = std::fs::read_to_string(file).unwrap();
    let says = source.lines().nth(1).unwrap_or_default().trim_start_matches("// ");
    let phasec = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_phasec")).args(args).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr))
    };
    let path = file.to_str().unwrap();
    if let Some(code) = says.strip_prefix("refused: ") {
        let (ok, said) = phasec(&["check", path]);
        return if !ok && said.contains(code) { Ok(()) } else { Err(format!("not refused with {code}: {said}")) };
    }
    let exe = dir.join(file.file_stem().unwrap());
    let (ok, said) = phasec(&["build", path, "-o", exe.to_str().unwrap()]);
    if !ok {
        return Err(said);
    }
    let run = Command::new(&exe).output().unwrap();
    let printed = String::from_utf8_lossy(&run.stdout);
    match says.strip_prefix("prints: ") {
        Some(want) if run.status.success() && printed.trim_end() == want => Ok(()),
        Some(want) => Err(format!("wanted {want}, got {printed}")),
        None if !run.status.success() => Ok(()),
        None => Err("ran to the end, and it has to stop".to_string()),
    }
}

#[test]
fn best_parts_do_what_they_say() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/best_parts");
    let dir = tempfile::tempdir().unwrap();
    let mut wrong = Vec::new();
    for entry in std::fs::read_dir(folder).unwrap() {
        let file = entry.unwrap().path();
        if file.extension().is_none_or(|e| e != "ph") {
            continue;
        }
        let name = file.file_stem().unwrap().to_string_lossy().to_string();
        match (does_what_it_says(&file, dir.path()), MISSING.contains(&name.as_str())) {
            (Err(why), false) => wrong.push(format!("{name}: {why}")),
            (Ok(()), true) => wrong.push(format!("{name} works now: take it off the list")),
            _ => {}
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
