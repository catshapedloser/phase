//! Programs built for Windows, and run: on Windows itself, or in Wine on a computer that has MinGW,
//! lld and Wine. Elsewhere these tests say that they were skipped. What needs none of that is in
//! `safety_lists_e2e.rs` (`windows_answers_what_phase_asks_for`), which runs before every push.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const WINE: &str = "/usr/lib/wine/wine64";

fn root() -> PathBuf {
    // Not `canonicalize`: on Windows that gives `\\?\D:\...`, where clang finds no headers.
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap().to_path_buf()
}

fn there(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn can_run() -> bool {
    let yes = cfg!(windows) || (there("x86_64-w64-mingw32-gcc") && there("ld.lld") && Path::new(WINE).exists());
    if !yes {
        println!("skipped: no Windows, and no MinGW, lld and Wine here");
    }
    yes
}

fn build(src: &Path, exe: &Path) {
    build_with(src, exe, &[]);
}

fn build_with(src: &Path, exe: &Path, more: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_phasec"))
        .args(["build", "--target", "windows"])
        .arg(src)
        .arg("-o")
        .arg(exe)
        .args(more)
        .env("PHASE_HOME", root())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}: {}", src.display(), String::from_utf8_lossy(&out.stderr));
}

fn run(exe: &Path, args: &[&str], at: &Path) -> Output {
    if cfg!(windows) {
        return Command::new(exe).args(args).current_dir(at).output().unwrap();
    }
    // Wine stops at once when it gets a big environment.
    let home = std::env::temp_dir().join("phase-wine-home");
    std::fs::create_dir_all(&home).unwrap();
    let mut cmd = Command::new(WINE);
    cmd.arg(exe).args(args).current_dir(at).env_clear();
    cmd.env("PATH", "/usr/bin:/bin").env("LC_ALL", "C.UTF-8").env("HOME", home).env("WINEDEBUG", "-all");
    cmd.output().unwrap()
}

fn prints(src: &str, want: &str) {
    let dir = tempfile::tempdir().unwrap();
    let (file, exe) = (dir.path().join("p.ph"), dir.path().join("p.exe"));
    std::fs::write(&file, src).unwrap();
    build(&file, &exe);
    let out = run(&exe, &[], dir.path());
    let said = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    assert!(out.status.success() && said.trim() == want, "{:?}: {said}{}", out.status, String::from_utf8_lossy(&out.stderr));
}

#[test]
fn memory_from_every_call_can_be_grown_and_given_back() {
    if !can_run() {
        return;
    }
    prints(
        r#"extern "C" {
  fn malloc(n: usize) -> *mut u8;
  fn calloc(n: usize, s: usize) -> *mut u8;
  fn realloc(p: *mut u8, n: usize) -> *mut u8;
  fn aligned_alloc(a: usize, n: usize) -> *mut u8;
  fn free(p: *mut u8);
  fn memset(p: *mut u8, c: i32, n: usize) -> *mut u8;
  fn memcmp(a: *u8, b: *u8, n: usize) -> i32;
}
fn main() -> i32 {
  let mut bad: i64 = 0i64
  for round in 0usize..50usize {
    let mut align: usize = 16usize
    while align <= 65536usize {
      let n: usize = align * (1usize + round % 3usize)
      let p = aligned_alloc(align, n)
      if (p as usize) == 0usize || (p as usize) % align != 0usize { bad += 1i64 }
      let _ = memset(p, 7i32, n)
      let q = realloc(p, n * 2usize)
      let m = malloc(n)
      let _ = memset(m, 7i32, n)
      if memcmp(q as *u8, m as *u8, n) != 0i32 { bad += 1i64 }
      let m2 = realloc(m, 100000usize + n)
      if memcmp(q as *u8, m2 as *u8, n) != 0i32 { bad += 1i64 }
      let z = calloc(n, 3usize)
      let _ = memset(m2, 0i32, n)
      if memcmp(z as *u8, m2 as *u8, n) != 0i32 { bad += 1i64 }
      free(q)
      free(m2)
      free(z)
      align = align * 2usize
    }
  }
  if (calloc(9223372036854775807usize, 4usize) as usize) != 0usize { bad += 1i64 }
  free(0usize as *mut u8)
  println("bad {bad}")
  0i32
}
"#,
        "bad 0",
    );
}

/// Phase and C code that somebody brings along hand each other memory, both ways.
#[test]
fn c_code_can_grow_and_free_memory_from_phase() {
    if !can_run() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (file, c, exe) = (dir.path().join("p.ph"), dir.path().join("lib.c"), dir.path().join("p.exe"));
    std::fs::write(
        &c,
        r#"#include <malloc.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
/* What a ready-made DLL gets: the C library's own calls, past the names this program was linked with. */
typedef void *(*grow_fn)(void *, size_t);
typedef void (*free_fn)(void *);
static void *from_dll(const char *name) {
  return (void *)GetProcAddress(LoadLibraryA("ucrtbase.dll"), name);
}
/* Windows gives the C library the heap of the program. Wine gives it one of its own, so there the
   parts with a DLL can't be tried. */
int64_t dll_shares_heap(void) { return ((void *(*)(void))from_dll("_get_heap_handle"))() == (void *)GetProcessHeap(); }
/* Wine's `free` says nothing about a piece it doesn't know, so ask the heap itself first. */
static int known(void *p) { return HeapValidate(GetProcessHeap(), 0, p) != 0; }
static int all(unsigned char *p, int c, size_t n) { for (size_t i = 0; i < n; i++) if (p[i] != c) return 0; return 1; }
int64_t c_grow(unsigned char *p, size_t n) {
  memset(p, 7, n);
  unsigned char *q = realloc(p, n * 3);
  if (!q || !known(q) || !all(q, 7, n)) return 1;
  memset(q, 8, n * 3);
  free(q);
  return 0;
}
int64_t c_free(unsigned char *p, size_t n) { memset(p, 7, n); free(p); return 0; }
int64_t dll_grow_and_free(unsigned char *p, size_t n) {
  if (!known(p)) return 1;
  memset(p, 7, n);
  unsigned char *q = ((grow_fn)from_dll("realloc"))(p, n * 3);
  if (!q || !all(q, 7, n)) return 1;
  ((free_fn)from_dll("free"))(q);
  return 0;
}
/* The one way C on Windows gives back memory that is lined up to more than 16 bytes. */
int64_t dll_free_lined_up(unsigned char *p, size_t n) { memset(p, 7, n); ((free_fn)from_dll("_aligned_free"))(p); return 0; }
unsigned char *c_make(size_t n) { unsigned char *p = malloc(n); memset(p, 9, n); return p; }
unsigned char *dll_make(size_t n) { unsigned char *p = ((void *(*)(size_t))from_dll("malloc"))(n); memset(p, 9, n); return p; }
"#,
    )
    .unwrap();
    std::fs::write(
        &file,
        r#"extern "C" {
  fn malloc(n: usize) -> *mut u8;
  fn calloc(n: usize, s: usize) -> *mut u8;
  fn realloc(p: *mut u8, n: usize) -> *mut u8;
  fn aligned_alloc(a: usize, n: usize) -> *mut u8;
  fn free(p: *mut u8);
  fn c_grow(p: *mut u8, n: usize) -> i64;
  fn c_free(p: *mut u8, n: usize) -> i64;
  fn dll_grow_and_free(p: *mut u8, n: usize) -> i64;
  fn dll_free_lined_up(p: *mut u8, n: usize) -> i64;
  fn c_make(n: usize) -> *mut u8;
  fn dll_make(n: usize) -> *mut u8;
  fn dll_shares_heap() -> i64;
}
fn main() -> i32 {
  let mut bad: [i64; 5] = [0i64; 5]
  let dll = dll_shares_heap() == 1i64
  for round in 0usize..200usize {
    let n: usize = 1usize + round * round * 37usize
    bad[0] += c_grow(malloc(n), n) + c_grow(calloc(n, 2usize), n)
    bad[1] += c_free(malloc(n), n) + c_free(calloc(n, 2usize), n) + c_free(realloc(malloc(3usize), n), n)
    if dll { bad[2] += dll_grow_and_free(malloc(n), n) + dll_grow_and_free(realloc(malloc(3usize), n), n) }
    let mut align: usize = 32usize
    while align <= 65536usize {
      let size: usize = (n + align - 1usize) / align * align
      bad[3] += c_free(aligned_alloc(align, size), size) + c_grow(aligned_alloc(align, size), size)
      if dll { bad[3] += dll_free_lined_up(aligned_alloc(align, size), size) }
      // An ordinary piece can now start where a lined up one did.
      free(malloc(size))
      align = align * 4usize
    }
    let ours = realloc(c_make(n), n * 2usize)
    if n > 1usize && (unsafe { *((ours as usize + n - 1usize) as *u8) }) != 9u8 { bad[4] += 1i64 }
    free(ours)
    free(c_make(n))
    if dll {
      free(realloc(dll_make(n), n * 2usize))
      free(dll_make(n))
    }
  }
  println("{bad[0]} {bad[1]} {bad[2]} {bad[3]} {bad[4]} dll {dll}")
  0i32
}
"#,
    )
    .unwrap();
    build_with(&file, &exe, &["--link-c", c.to_str().unwrap()]);
    let out = run(&exe, &[], dir.path());
    let said = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    println!("a DLL {}", if said.contains("dll true") { "was tried too" } else { "could not be tried: Wine" });
    assert!(
        out.status.success() && (said.trim() == "0 0 0 0 0 dll true" || (!cfg!(windows) && said.trim() == "0 0 0 0 0 dll false")),
        "C grows, C frees, a DLL does both, lined up memory, memory from C: {said}{:?} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_setting_keeps_its_exact_value_or_says_no() {
    if !can_run() {
        return;
    }
    prints(
        r#"use std::env::{ env_set, env_get_bytes, env_set_bytes }
fn show(k: str) {
  let mut b = tensor<u8>[64usize](0u8)
  let n = env_get_bytes(k, b.as_flat_mut())
  for i in 0usize..(n as usize) { print("{b[i] as char}") }
  println(" {n}")
}
fn main() -> i32 {
  println(env_set("A_ONE", "/tmp/foo"))
  show("A_ONE")
  println(env_set("A_ONE", "/dev/null"))
  show("A_ONE")
  println(env_set("/tmp/x", "a:b"))
  show("/tmp/x")
  let big = tensor<u8>[40000usize](120u8)
  let key = tensor<u8>[6usize](66u8)
  println(env_set_bytes(key.as_flat(), "kept".as_bytes()))
  println(env_set_bytes(key.as_flat(), big.as_flat()))
  show("BBBBBB")
  println("tell me @setenv now")
  0i32
}
"#,
        "0\n/tmp/foo 8\n0\n/dev/null 9\n0\na:b 3\n0\n-1\nkept 4\ntell me @setenv now",
    );
}

fn tar(name: &str, link: Option<&str>) -> Vec<u8> {
    let mut head = vec![0u8; 512];
    let text = b"hello";
    let mut put = |at: usize, what: &[u8]| head[at..at + what.len()].copy_from_slice(what);
    put(0, name.as_bytes());
    put(100, b"0000644\0");
    put(108, b"0000000\0");
    put(116, b"0000000\0");
    put(124, if link.is_some() { b"00000000000\0" } else { b"00000000005\0" });
    put(136, b"00000000000\0");
    put(148, b"        ");
    put(156, if link.is_some() { b"2" } else { b"0" });
    put(157, link.unwrap_or("").as_bytes());
    put(257, b"ustar\x0000");
    let sum: u32 = head.iter().map(|b| *b as u32).sum();
    head[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    if link.is_none() {
        head.extend_from_slice(text);
        head.resize(1024, 0);
    }
    head.resize(head.len() + 1024, 0);
    head
}

fn cpio_of(entries: &[(&str, u32, &str)]) -> Vec<u8> {
    let mut all = Vec::new();
    for (name, mode, text) in entries.iter().chain(&[("TRAILER!!!", 0, "")]) {
        let mut out = b"070701".to_vec();
        for n in [1, *mode, 0, 0, 1, 0, text.len() as u32, 0, 0, 0, 0, name.len() as u32 + 1, 0] {
            out.extend_from_slice(format!("{n:08X}").as_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(text.as_bytes());
        out.resize(out.len().next_multiple_of(4), 0);
        all.extend(out);
    }
    all
}

/// A tar archive with links (mode 0o120777, the text says where to) and files, like `cpio_of`.
fn tar_of(entries: &[(&str, u32, &str)]) -> Vec<u8> {
    let mut all = Vec::new();
    for (name, mode, text) in entries {
        let one = tar(name, (*mode == 0o120777).then_some(*text));
        all.extend_from_slice(&one[..one.len() - 1024]);
    }
    all.resize(all.len() + 1024, 0);
    all
}

fn cpio(name: &str) -> Vec<u8> {
    cpio_of(&[(name, 0o100644, "hello")])
}

fn ar(name: &str) -> Vec<u8> {
    format!("!<arch>\n{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\nhello\n", format!("{name}/"), 0, 0, 0, 100644, 5).into_bytes()
}

fn gzip(name: &str) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3];
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&[0, 1, 5, 0, 0xfa, 0xff]);
    out.extend_from_slice(b"hello");
    out.extend_from_slice(&0x3610_a686u32.to_le_bytes());
    out.extend_from_slice(&5u32.to_le_bytes());
    out
}

fn patch(name: &str) -> Vec<u8> {
    format!("--- {name}\n+++ {name}\n@@ -1 +1 @@\n-hello\n+changed\n").into_bytes()
}

/// Names that Windows, and only Windows, reads as a way out of the folder or into something hidden.
const WAYS_OUT: &[&str] = &["..\\out.txt", "a\\..\\..\\out.txt", "C:\\out.txt", "C:out.txt", "\\out.txt", "in.txt:out", "nul"];

#[test]
fn unpacking_stays_inside_the_folder() {
    if !can_run() {
        return;
    }
    type Make = fn(&str) -> Vec<u8>;
    let tools: &[(&str, Make, &[&str])] = &[
        ("tar", |n| tar(n, None), &["-xf", "it"]),
        ("cpio", cpio, &["-i", "-d", "-I", "it"]),
        ("ar", ar, &["x", "it"]),
        ("patch", patch, &["-i", "it"]),
        ("gzip", gzip, &["-d", "-N", "it.gz"]),
        ("pack", |n| tar(n, None), &["unpack", "it.tar", "."]),
    ];
    // The public copy of Phase doesn't bring all of them.
    let source = |tool: &str| root().join(format!("apps/phase_{tool}/phase_{tool}.ph"));
    let (tools, not_here): (Vec<&(&str, Make, &[&str])>, Vec<_>) = tools.iter().partition(|t| source(t.0).exists());
    println!("not in this copy of Phase: {:?}", not_here.iter().map(|t| t.0).collect::<Vec<_>>());
    assert!(tools.len() >= 3, "only {} unpacking tools found", tools.len());
    let bin = tempfile::tempdir().unwrap();
    std::thread::scope(|all| {
        for (tool, ..) in &tools {
            let (src, exe) = (source(tool), bin.path().join(format!("{tool}.exe")));
            all.spawn(move || build(&src, &exe));
        }
    });
    let mut wrong = String::new();
    for (tool, make, args) in &tools {
        let archive = args.iter().find(|a| a.starts_with("it")).unwrap();
        for name in WAYS_OUT.iter().chain(&["fine.txt"]) {
            let dir = tempfile::tempdir().unwrap();
            let inside = dir.path().join("inside");
            std::fs::create_dir(&inside).unwrap();
            std::fs::write(inside.join(archive), make(name)).unwrap();
            if *tool == "patch" {
                std::fs::write(inside.join("fine.txt"), "hello\n").unwrap();
                std::fs::write(dir.path().join("out.txt"), "hello\n").unwrap();
            }
            let out = run(&bin.path().join(format!("{tool}.exe")), args, &inside);
            let mut said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            said.truncate(200);
            let outside = std::fs::read(dir.path().join("out.txt")).ok();
            let left_alone = if *tool == "patch" { outside.as_deref() == Some(b"hello\n") } else { outside.is_none() };
            let made = std::fs::read(inside.join("fine.txt")).unwrap_or_default();
            // gzip then keeps the archive's own name, as it does for any name it can't use.
            let ok = if *name == "fine.txt" {
                out.status.success() && made.starts_with(if *tool == "patch" { b"changed" } else { b"hello" })
            } else {
                left_alone && if *tool == "gzip" { inside.join("it").exists() } else { !out.status.success() }
            };
            if !ok {
                wrong += &format!("{tool} {name}: {:?} {said}\n", out.status.code());
            }
        }
    }
    // A link that leads out is the same thing in two steps.
    for target in ["..\\..", "C:\\", "\\"] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("it"), tar("way", Some(target))).unwrap();
        if run(&bin.path().join("tar.exe"), &["-xf", "it"], dir.path()).status.success() {
            wrong += &format!("tar made a link to {target}\n");
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}");
}

/// Links that an archive brings. Only real Windows can say something here: Wine says that it made a
/// link, and there is none.
#[cfg(windows)]
#[test]
fn links_from_an_archive_are_made_and_lead_nowhere_else() {
    let bin = tempfile::tempdir().unwrap();
    if let Err(no) = std::os::windows::fs::symlink_file("there", bin.path().join("try")) {
        println!("skipped: this account may not make links: {no}");
        return;
    }
    type Make = fn(&[(&str, u32, &str)]) -> Vec<u8>;
    let mut tried = Vec::new();
    for (tool, make, args) in [
        ("tar", tar_of as Make, &["-xf", "it"][..]),
        ("cpio", cpio_of, &["-i", "-d", "-I", "it"]),
        ("pack", tar_of, &["unpack", "it", "."]),
    ] {
        let src = root().join(format!("apps/phase_{tool}/phase_{tool}.ph"));
        if !src.exists() {
            continue;
        }
        let exe = bin.path().join(format!("{tool}.exe"));
        build(&src, &exe);
        let unpack = |entries: &[(&str, u32, &str)]| {
            let dir = tempfile::tempdir().unwrap();
            let inside = dir.path().join("inside");
            std::fs::create_dir(&inside).unwrap();
            std::fs::write(inside.join("it"), make(entries)).unwrap();
            let out = run(&exe, args, &inside);
            (dir, inside, format!("{tool} {entries:?}: {:?} {}", out.status, String::from_utf8_lossy(&out.stderr)))
        };
        let (_dir, inside, said) = unpack(&[("real.txt", 0o100644, "hello"), ("way", 0o120777, "real.txt")]);
        let kind = std::fs::symlink_metadata(inside.join("way")).map(|m| m.file_type().is_symlink());
        assert!(kind.as_ref().is_ok_and(|link| *link), "no link was made: {kind:?} {said}");
        assert_eq!(std::fs::read(inside.join("way")).unwrap(), b"hello", "{said}");
        for entries in [
            [("l", 0o120777, ".."), ("l/out.txt", 0o100644, "hello")],
            [("l", 0o120777, "..\\"), ("l\\out.txt", 0o100644, "hello")],
            [("l", 0o120777, "../out.txt"), ("l", 0o100644, "hello")],
            [("L", 0o120777, "../out.txt"), ("l", 0o100644, "hello")],
        ] {
            let (dir, _inside, said) = unpack(&entries);
            assert!(!dir.path().join("out.txt").exists(), "wrote outside the folder: {said}");
        }
        tried.push(tool);
    }
    println!("links tried with {tried:?}");
    assert!(tried.contains(&"tar"));
}

/// The same way out on a Mac and Linux: the archive makes a link, then writes a file through it.
#[cfg(unix)]
#[test]
fn cpio_does_not_write_through_a_link_from_the_archive() {
    let src = root().join("apps/phase_cpio/phase_cpio.ph");
    if !src.exists() {
        println!("skipped: this copy of Phase has no cpio");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("cpio");
    let built = Command::new(env!("CARGO_BIN_EXE_phasec")).arg("build").arg(&src).arg("-o").arg(&tool).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    for (n, entries) in [
        [("l", 0o120777, ".."), ("l/out.txt", 0o100644, "hello")],
        [("l", 0o120777, "../out.txt"), ("l", 0o100644, "hello")],
    ]
    .iter()
    .enumerate()
    {
        let inside = dir.path().join(format!("inside{n}"));
        std::fs::create_dir(&inside).unwrap();
        std::fs::write(inside.join("it"), cpio_of(entries)).unwrap();
        Command::new(&tool).args(["-i", "-d", "-I", "it"]).current_dir(&inside).output().unwrap();
        assert!(!dir.path().join("out.txt").exists(), "archive {n} wrote outside the folder");
    }
}
