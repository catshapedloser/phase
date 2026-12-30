//! Keys for keeping finished build outputs between runs.
//!
//! A kept output may only be used again when nothing that could change it has changed. The key
//! therefore holds the whole question that was put to clang: the LLVM IR, every argument, the
//! text of every C file after its includes are pulled in, and clang's own account (`clang -###`)
//! of the exact commands it would run. That account names the clang version, the processor
//! features `-march=native` stands for, config files, search paths and the linker line with its
//! start files and libraries, so a different machine, toolchain or environment gives another key.
//!
//! Anything this file does not recognise means "no key", and the build runs as it always did.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildOutput {
    /// A runtime part written in Phase, compiled to an object file.
    RuntimeObject,
    /// A finished native program.
    Program,
}

/// Everything that decides what a build output looks like, as named parts.
pub struct BuildKey<'a> {
    pub output: BuildOutput,
    parts: Vec<(&'static str, Cow<'a, [u8]>)>,
}

impl<'a> BuildKey<'a> {
    pub(crate) fn new(output: BuildOutput) -> Self {
        Self { output, parts: Vec::new() }
    }

    pub fn parts(&self) -> impl Iterator<Item = (&'static str, &[u8])> {
        self.parts.iter().map(|(name, bytes)| (*name, bytes.as_ref()))
    }

    pub(crate) fn borrow(&mut self, name: &'static str, bytes: &'a [u8]) {
        self.parts.push((name, Cow::Borrowed(bytes)));
    }

    /// Adds the flags of a side command that shares `work_dir` with the main one.
    pub(crate) fn add_flags(&mut self, cmd: &Command, work_dir: &Path) {
        for arg in cmd.get_args().filter(|a| !Path::new(a).starts_with(work_dir)) {
            self.own("side_flag", arg.as_encoded_bytes());
        }
    }

    pub(crate) fn add_text(&mut self, name: &'static str, text: &str) {
        self.own(name, text);
    }

    fn own(&mut self, name: &'static str, bytes: impl Into<Vec<u8>>) {
        self.parts.push((name, Cow::Owned(bytes.into())));
    }
}

/// Where finished outputs are kept. The implementer owns the folder, its size and its checks.
pub trait BuildCache {
    /// Writes the kept output for `key` to `out`. Returns false when there is none that is sound.
    fn restore(&self, key: &BuildKey, out: &Path) -> bool;
    /// Keeps `built` for next time. Never fails the build.
    fn store(&self, key: &BuildKey, built: &Path);
}

/// Settings that clang and the linker read without showing them on a command line.
const HIDDEN_ENV_PREFIXES: &[&str] = &["LD", "DYLD", "GNUTARGET", "CCC_", "ZERO_AR_DATE"];

/// Adds what `cmd` (a `clang` command that writes `out`) depends on. `covered` lists the inputs
/// whose contents the caller has put in the key already. Returns `None` when any input is of a
/// kind that can't be covered in full.
pub(crate) fn add_clang_command(
    key: &mut BuildKey,
    cmd: &Command,
    work_dir: &Path,
    out: &Path,
    covered: &[&Path],
) -> Option<()> {
    let args: Vec<&OsStr> = cmd.get_args().collect();
    let names = Names { work_dir: work_dir.to_str()?, out: out.to_str()? };
    if names.work_dir.is_empty() || names.out.is_empty() {
        return None;
    }
    // A script standing in for clang can read anything it likes, so only a real program will do.
    require_real_program(&find_on_path("clang")?)?;

    key.own("out_name", out.file_name()?.to_str()?);
    for arg in &args {
        key.own("arg", names.stable(arg.to_str()?));
    }
    let read_in_full = add_inputs(key, &args, work_dir, covered)?;
    add_toolchain(key, &args, work_dir, &names, &read_in_full)?;

    let mut hidden: Vec<_> = std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            HIDDEN_ENV_PREFIXES.iter().any(|p| name.starts_with(p))
        })
        .collect();
    hidden.sort();
    for (name, value) in hidden {
        key.own("env_name", name.into_encoded_bytes());
        key.own("env_value", value.into_encoded_bytes());
    }
    Some(())
}

/// Whether every file `key` was made from is still the same, asked once the build is done. An
/// edit or a toolchain update halfway would otherwise keep the new output under the old key.
pub(crate) fn still_holds(
    key: &BuildKey,
    cmd: &Command,
    work_dir: &Path,
    out: &Path,
    covered: &[&Path],
) -> bool {
    let mut again = BuildKey::new(key.output);
    if key.parts.iter().any(|(name, _)| matches!(*name, "c_text" | "binary_input")) {
        return add_clang_command(&mut again, cmd, work_dir, out, covered).is_some()
            && key.parts.ends_with(&again.parts);
    }
    let tool_files = || key.parts.iter().filter(|(name, _)| name.starts_with("tool_file"));
    for (_, path) in tool_files().filter(|(name, _)| *name == "tool_file") {
        add_file_identity(&mut again, Path::new(String::from_utf8_lossy(path).as_ref()));
    }
    tool_files().eq(again.parts.iter())
}

/// Folder and file names that differ on every run without changing the result.
struct Names<'n> {
    work_dir: &'n str,
    out: &'n str,
}

impl Names<'_> {
    fn stable(&self, text: &str) -> String {
        text.replace(self.out, "<out>").replace(self.work_dir, "<work>")
    }

    /// Like `stable`, for a word clang printed: its own scratch files have random names.
    fn stable_word(&self, word: &str) -> String {
        let is_scratch = Path::new(word).starts_with(self.work_dir) && !word.starts_with(self.out);
        match Path::new(word).extension().and_then(|e| e.to_str()) {
            Some(ext) if is_scratch => format!("<work>/scratch.{ext}"),
            _ => self.stable(word),
        }
    }
}

/// Adds the contents of the files named on the command line and returns the ones it read.
fn add_inputs<'p>(
    key: &mut BuildKey,
    args: &[&'p OsStr],
    work_dir: &Path,
    covered: &[&Path],
) -> Option<Vec<&'p Path>> {
    let mut read_in_full: Vec<&Path> = Vec::new();
    let mut c_files: Vec<&Path> = Vec::new();
    let mut flags: Vec<&OsStr> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        let text = arg.to_str()?;
        if matches!(text, "-x" | "-o") {
            i += 2;
            continue;
        }
        if matches!(text, "-I" | "-framework" | "-mllvm") {
            flags.push(arg);
            flags.push(*args.get(i + 1)?);
            i += 2;
            continue;
        }
        i += 1;
        if text.starts_with('-') {
            flags.push(arg);
            continue;
        }
        let path = Path::new(arg);
        if covered.contains(&path) {
            continue;
        }
        match path.extension().and_then(|e| e.to_str()) {
            Some("c") if path.is_file() => c_files.push(path),
            Some("o") | Some("a") => {
                let bytes = fs::read(path).ok()?;
                if !is_self_contained_binary(&bytes) {
                    return None;
                }
                key.own("binary_input", bytes);
                read_in_full.push(path);
            }
            _ => return None,
        }
    }
    if c_files.is_empty() {
        return Some(read_in_full);
    }
    let expanded = Command::new("clang")
        .args(&flags)
        .arg("-E")
        .args(&c_files)
        .env("TMPDIR", work_dir)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !expanded.status.success() || pulls_in_files_later(&expanded.stdout) {
        return None;
    }
    key.own("c_text", expanded.stdout);
    Some(read_in_full)
}

/// Objects and full archives. Linker scripts and thin archives point at other files.
fn is_self_contained_binary(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"\xcf\xfa\xed\xfe")
        || bytes.starts_with(b"BC\xc0\xde")
        || bytes.starts_with(b"!<arch>\n")
}

/// Inline assembly can read a file after the C includes are done.
fn pulls_in_files_later(c_text: &[u8]) -> bool {
    [b".incbin".as_slice(), b".include".as_slice()]
        .iter()
        .any(|word| c_text.windows(word.len()).any(|w| w == *word))
}

fn add_toolchain(
    key: &mut BuildKey,
    args: &[&OsStr],
    work_dir: &Path,
    names: &Names,
    read_in_full: &[&Path],
) -> Option<()> {
    let plan = Command::new("clang")
        .arg("-###")
        .args(args)
        .env("TMPDIR", work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()
        .ok()?;
    if !plan.status.success() {
        return None;
    }
    // Only debug info records the folder a build ran in, and builds with debug info are not kept.
    let folder_notes = ["-fdebug-compilation-dir=", "-fcoverage-compilation-dir="];
    let mut steps = 0;
    for line in std::str::from_utf8(&plan.stderr).ok()?.lines() {
        if !line.starts_with(" \"") {
            key.own("clang_says", names.stable(line));
            continue;
        }
        steps += 1;
        let words = split_quoted(line)?;
        require_real_program(Path::new(words.first()?))?;
        let mut lib_dirs: Vec<&str> = Vec::new();
        for word in &words {
            if folder_notes.iter().any(|p| word.starts_with(p)) {
                continue;
            }
            key.own("clang_runs", names.stable_word(word));
            if let Some(dir) = word.strip_prefix("-L") {
                lib_dirs.push(dir);
            }
            let path = Path::new(word);
            let is_ours = path.starts_with(work_dir) || word == names.out;
            if path.is_absolute() && !is_ours && !read_in_full.contains(&path) {
                add_file_identity(key, path);
                // Apple's SDK is a folder; this file inside it carries its version.
                add_file_identity(key, &path.join("SDKSettings.json"));
            }
        }
        for lib in words.iter().filter_map(|w| w.strip_prefix("-l")) {
            for dir in &lib_dirs {
                for ext in ["so", "a", "dylib", "tbd"] {
                    add_file_identity(key, &Path::new(dir).join(format!("lib{lib}.{ext}")));
                }
            }
        }
    }
    (steps > 0).then_some(())
}

/// Splits a `clang -###` line: every word is in double quotes, with `\` before `"`, `\` and `$`.
fn split_quoted(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = line.chars();
    loop {
        match chars.next() {
            None => return Some(words),
            Some(' ') => continue,
            Some('"') => {}
            Some(_) => return None,
        }
        let mut word = String::new();
        loop {
            match chars.next()? {
                '"' => break,
                '\\' => word.push(chars.next()?),
                c => word.push(c),
            }
        }
        words.push(word);
    }
}

/// Adds a file's place, size and time of change. Does nothing for a missing file or a folder.
fn add_file_identity(key: &mut BuildKey, path: &Path) {
    let Ok(real) = fs::canonicalize(path) else { return };
    let Ok(meta) = fs::metadata(&real) else { return };
    if !meta.is_file() {
        return;
    }
    let changed = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    key.own("tool_file", path.to_string_lossy().as_bytes());
    key.own("tool_file_real", real.to_string_lossy().as_bytes());
    key.own("tool_file_len", meta.len().to_le_bytes());
    key.own("tool_file_changed", changed.to_le_bytes());
}

fn find_on_path(program: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(format!("{program}{}", std::env::consts::EXE_SUFFIX)))
        .find(|p| p.is_file())
}

fn require_real_program(path: &Path) -> Option<()> {
    use std::io::Read;
    let mut start = [0u8; 2];
    fs::File::open(path).ok()?.read_exact(&mut start).ok()?;
    (&start != b"#!").then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_the_words_clang_prints() {
        assert_eq!(
            split_quoted(r#" "/usr/bin/ld" "-o" "a b\"c\\d\$e" """#),
            Some(vec!["/usr/bin/ld".into(), "-o".into(), r#"a b"c\d$e"#.into(), String::new()])
        );
        assert_eq!(split_quoted(r#" "unfinished"#), None);
        assert_eq!(split_quoted(" bare"), None);
    }

    #[test]
    fn random_scratch_names_do_not_reach_the_key() {
        let names = Names { work_dir: "/tmp/w1", out: "/tmp/w1/prog" };
        assert_eq!(names.stable_word("/tmp/w1/module-5faba4.o"), "<work>/scratch.o");
        assert_eq!(names.stable_word("/tmp/w1/prog"), "<out>");
        assert_eq!(names.stable_word("/lib/crt1.o"), "/lib/crt1.o");
    }

    #[test]
    fn linker_scripts_thin_archives_and_late_reads_are_refused() {
        assert!(is_self_contained_binary(b"\x7fELF\x02"));
        assert!(is_self_contained_binary(b"!<arch>\nx"));
        assert!(!is_self_contained_binary(b"!<thin>\nx"));
        assert!(!is_self_contained_binary(b"INPUT(other.o)"));
        assert!(pulls_in_files_later(b"asm(\".incbin \\\"x\\\"\");"));
        assert!(!pulls_in_files_later(b"# 1 \"a.inc\"\nint x;"));
    }
}
