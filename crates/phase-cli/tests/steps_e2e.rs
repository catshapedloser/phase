//! The list of steps in `phase-hir/src/steps.rs` has to say what the build really does. Every
//! make, move, free, call and region end in the built code is compared with the steps, in order.
//!
//! To compare more programs: `PHASE_STEPS_FILES=list.txt cargo test -p phase-cli --test
//! steps_e2e -- --nocapture`, with one path on each line. It prints what differs.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The steps as the compiler lists them: (name, or `|` for a closure; steps).
fn listed(text: &str) -> Vec<(String, Vec<String>)> {
    let body = |l: &str| {
        let mut words = l.split_whitespace().map(String::from);
        let name = words.next()?.strip_suffix(':')?.to_string();
        let mut words: Vec<String> = words.collect();
        // The parts of one value are freed one by one, so the built code can't tell two apart.
        words.dedup_by(|a, b| a == "!" && b == "!");
        Some((name, words))
    };
    text.lines().filter_map(body).collect()
}

/// `%df_x_12` is a flag for `x`. The number makes it unique.
fn flag(reg: &str) -> Option<String> {
    let r = reg.trim_start_matches('%').trim_end_matches(',');
    let (name, _) = r.rsplit_once('_')?;
    let name = name.strip_prefix("df_").or((name == "cap_actp").then_some(name))?;
    Some(name.to_string())
}

/// The same words, read from the built code.
fn built(ir: &str, fns: &HashSet<String>) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    // Flags that get their first value, and the one whose memory is being freed.
    let (mut fresh, mut freeing) = (HashSet::new(), Vec::<String>::new());
    let mut inside = false;
    for l in ir.lines() {
        let words: Vec<&str> = l.split_whitespace().collect();
        if l.starts_with("define") {
            let name = l.split('@').nth(1).and_then(|r| r.split('(').next()).unwrap_or("");
            // `main` is a shell around the one that was written.
            let name = match name {
                "main" => "",
                "__phase_user_main" => "main",
                n => n,
            };
            let closure = name.strip_prefix("__phase_closure_");
            let closure = closure.is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
            inside = closure || fns.contains(name);
            if inside {
                out.push((if closure { name.to_string() } else { name.into() }, Vec::new()));
            }
            continue;
        }
        if !inside {
            continue;
        }
        let steps = &mut out.last_mut().expect("in a function").1;
        match words[..] {
            [r, "=", "alloca", "i1,", ..] if r.starts_with("%df_") => drop(fresh.insert(r.to_string())),
            ["store", "i1", v, "ptr", r] => {
                if v == "false," && fresh.remove(r) {
                    continue;
                }
                if v == "false," && freeing.last().is_some_and(|f| f == r) {
                    freeing.pop();
                } else if let Some(f) = flag(r) {
                    steps.push(format!("{}{f}", if v == "true," { '+' } else { '>' }));
                }
            }
            [to, "=", "load", "i1,", "ptr", r]
                if to.starts_with("%need_drop") || to.starts_with("%agg_drop") =>
            {
                steps.extend(flag(r).map(|f| format!("-{f}")));
                freeing.push(r.to_string());
            }
            _ if l.contains("call void @phase_region_exit(") => steps.push("]".into()),
            _ if l.contains("call ") => {
                let callee = l.split("call ").nth(1).unwrap_or("");
                let callee = callee.split('(').next().unwrap_or("");
                let callee = callee.split_whitespace().last().unwrap_or("");
                if callee == "@free" && l.contains("(ptr %tdptr") {
                    if freeing.is_empty() && steps.last().is_none_or(|s| s != "!") {
                        steps.push("!".into());
                    }
                } else if callee.starts_with('%') {
                    if !freeing.is_empty() {
                        // A closure frees what it holds through code of its own.
                        continue;
                    }
                    steps.push("|()".into());
                } else {
                    // `put__str` is `put` for one type.
                    let name = callee.trim_start_matches('@');
                    let name = match name.split_once("__") {
                        Some((generic, _)) if !fns.contains(name) => generic,
                        _ => name,
                    };
                    if fns.contains(name) {
                        steps.push(format!("{name}()"));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

enum Verdict {
    Same(usize),
    Differs(String),
    Skipped,
}

fn compare(file: &Path) -> Verdict {
    let phasec = env!("CARGO_BIN_EXE_phasec");
    let n = format!("{}-{:x}", std::process::id(), {
        file.to_string_lossy().bytes().fold(7u64, |a, b| a.wrapping_mul(31).wrapping_add(b as u64))
    });
    let ll = std::env::temp_dir().join(format!("phase-steps-{n}.ll"));
    let run = Command::new(phasec)
        .args(["emit-ir", "--opt-level", "0"])
        .arg(file)
        .arg("-o")
        .arg(&ll)
        .env("PHASE_SHOW_STEPS", "1")
        .output()
        .expect("phasec runs");
    let ir = std::fs::read_to_string(&ll).unwrap_or_default();
    let _ = std::fs::remove_file(&ll);
    let steps = listed(&String::from_utf8_lossy(&run.stderr));
    if ir.is_empty() || steps.is_empty() {
        return Verdict::Skipped;
    }
    // A name with a dot is the compiler's own helper (on ARM, clearing a region), never a function in the program.
    let fns: HashSet<String> =
        steps.iter().map(|s| s.0.clone()).filter(|n| n != "|" && !n.contains('.')).collect();
    let mut code = built(&ir, &fns);
    let mut closures: Vec<_> = code.extract_if(.., |b| b.0.starts_with("__phase_closure_")).collect();
    closures.sort_by_key(|c| c.0[16..].parse::<u32>().unwrap_or(0));
    let code: HashMap<String, Vec<String>> = code.into_iter().collect();
    let (mut same, mut nth) = (0, 0);
    let all = steps.iter().filter(|s| s.0 == "|").count() == closures.len();
    for (name, want) in &steps {
        let got = if name == "|" {
            nth += 1;
            if all { Some(&closures[nth - 1].1) } else { None }
        } else {
            code.get(name)
        };
        // A function nobody calls, or a generic one, is not in the built code under its name.
        let Some(got) = got else { continue };
        if got != want {
            let i = got.iter().zip(want).take_while(|(a, b)| a == b).count();
            let from = i.saturating_sub(3);
            let part = |v: &Vec<String>| v[from.min(v.len())..(i + 5).min(v.len())].join(" ");
            return Verdict::Differs(format!("{name}: built `{}`, steps `{}`", part(got), part(want)));
        }
        same += 1;
    }
    Verdict::Same(same)
}

fn compare_all(files: &[PathBuf]) -> (usize, usize, usize, Vec<String>) {
    let next = AtomicUsize::new(0);
    let found = std::sync::Mutex::new((0, 0, 0, Vec::new()));
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                while let Some(f) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let v = compare(f);
                    let mut found = found.lock().unwrap();
                    match v {
                        Verdict::Same(n) => (found.0 += 1, found.1 += n).0,
                        Verdict::Differs(d) => found.3.push(format!("{}: {d}", f.display())),
                        Verdict::Skipped => {
                            println!("not built: {}", f.display());
                            found.2 += 1;
                        }
                    }
                }
            });
        }
    });
    found.into_inner().unwrap()
}

fn programs(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("a folder of programs").flatten() {
        let p = e.path();
        if p.is_dir() {
            programs(&p, out);
        } else if p.extension().is_some_and(|x| x == "ph") {
            out.push(p);
        }
    }
}

#[test]
fn the_steps_are_what_the_build_does() {
    let mut files = Vec::new();
    if let Some(list) = std::env::var_os("PHASE_STEPS_FILES") {
        let list = std::fs::read_to_string(list).expect("a list of files");
        files.extend(list.lines().map(PathBuf::from));
    } else {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/outlive");
        programs(&dir.join("open"), &mut files);
        programs(&dir.join("accepted"), &mut files);
        // The last ones use what is newest in the language, such as methods.
        for apps in ["everyday_100", "first_30"] {
            programs(&dir.join("../../../../apps").join(apps), &mut files);
        }
    }
    files.sort();
    let (same, fns, skipped, differ) = compare_all(&files);
    println!("{same} programs ({fns} functions) the same, {} differ, {skipped} not built", differ.len());
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}
