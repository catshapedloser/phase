use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn phasec_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_phasec"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn ref_splitmix64_mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn ref_prng_f64(seed: u64, iter: u64) -> f64 {
    let g: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut s = (seed ^ g).wrapping_add(g);
    let _ = ref_splitmix64_mix(s);
    s = s.wrapping_add(iter.wrapping_mul(0xbf58_476d_1ce4_e5b9));
    s = s.wrapping_add(g);
    let r = ref_splitmix64_mix(s);
    ((r >> 11) as f64) * (1.0 / 9_007_199_254_740_992.0)
}

#[cfg(target_os = "macos")]
#[test]
fn cli_args_and_core_rt_abi_link_with_empty_phase_rt_c() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_rt = tmp.path().join("phase_rt.c");
    fs::write(&empty_rt, "").unwrap();

    let src = r#"
pub fn main() -> i32 {
  let n = cli_arg_count()
  println("{n}")
  let mut buf: [u8; 64] = [0u8; 64]
  let mut i: usize = 1usize
  while (i as i64) < n {
    let got = cli_arg_bytes(i, &mut buf)
    if got > 0 {
      let _ = write_stdout_bytes(&buf[0..(got as usize)])
      stdout_write_byte(10)
    }
    i += 1usize
  }
  let mut tiny: [u8; 3] = [0u8; 3]
  let trunc = cli_arg_bytes(1usize, &mut tiny)
  println("trunc={trunc}")
  let oob = cli_arg_bytes(99usize, &mut buf)
  println("oob={oob}")
  0i32
}
"#;
    let src_path = tmp.path().join("cli_rt_abi.ph");
    let exe_path = tmp.path().join("cli_rt_abi");
    fs::write(&src_path, src).unwrap();

    let std_dir = repo_root().join("std");
    let build = Command::new(phasec_bin())
        .env("PHASE_NO_RT_CACHE", "1")
        .env("PHASE_STD_DIR", &std_dir)
        .env("PHASE_RUNTIME_C", &empty_rt)
        .args([
            "build",
            "--opt-level",
            "2",
            src_path.to_str().unwrap(),
            "-o",
            exe_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "build failed with empty phase_rt.c:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&exe_path)
        .args(["alpha", "beta-42", "gamma"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "run failed: status={:?} stderr={}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "4\nalpha\nbeta-42\ngamma\ntrunc=3\noob=-1\n"
    );

    let nm = Command::new("nm").arg(&exe_path).output().unwrap();
    assert!(nm.status.success());
    let nm_text = String::from_utf8_lossy(&nm.stdout);
    for forbidden in [
        "phase_region_enter",
        "phase_region_alloc",
        "phase_region_exit",
        "phase_file_size_bytes",
        "phase_par_for_ranges",
        "phase_write_ppm",
    ] {
        assert!(
            !nm_text.contains(forbidden),
            "unexpected C runtime symbol {forbidden} in nm output"
        );
    }
}

#[test]
fn hw_cacheline_and_prng_f64_link_with_empty_phase_rt_c() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_rt = tmp.path().join("phase_rt.c");
    fs::write(&empty_rt, "").unwrap();

    let src = r#"
extern "C" {
  fn phase_hw_cacheline_bytes() -> usize;
  fn phase_prng_f64(seed: u64, iter: u64) -> f64;
}
pub fn main() -> i32 {
  let cl = phase_hw_cacheline_bytes()
  println("cl={cl}")
  let p0 = phase_prng_f64(42u64, 0u64)
  let p1 = phase_prng_f64(42u64, 1u64)
  let p2 = phase_prng_f64(99u64, 7u64)
  println("p0={p0:.12}")
  println("p1={p1:.12}")
  println("p2={p2:.12}")
  0i32
}
"#;
    let src_path = tmp.path().join("hw_prng_rt_abi.ph");
    let exe_path = tmp.path().join("hw_prng_rt_abi");
    fs::write(&src_path, src).unwrap();

    let std_dir = repo_root().join("std");
    let build = Command::new(phasec_bin())
        .env("PHASE_NO_RT_CACHE", "1")
        .env("PHASE_STD_DIR", &std_dir)
        .env("PHASE_RUNTIME_C", &empty_rt)
        .args([
            "build",
            "--opt-level",
            "2",
            src_path.to_str().unwrap(),
            "-o",
            exe_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "build failed with empty phase_rt.c:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&exe_path).output().unwrap();
    assert!(
        run.status.success(),
        "run failed: status={:?} stderr={}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    let expected_cl: usize = if cfg!(target_arch = "x86_64") {
        64
    } else {
        128
    };
    let expected = format!(
        "cl={expected_cl}\np0={:.12}\np1={:.12}\np2={:.12}\n",
        ref_prng_f64(42, 0),
        ref_prng_f64(42, 1),
        ref_prng_f64(99, 7)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout), expected);
}

/// Builds a program from `tests/runtime`. With `c_runtime` it also opens a region, which needs the
/// runtime in C.
#[cfg(unix)]
fn build_runtime_test(name: &str, c_runtime: bool, dir: &std::path::Path) -> PathBuf {
    let mut src = fs::read_to_string(repo_root().join("tests/runtime").join(name)).unwrap();
    if c_runtime {
        src = src.replace(
            "fn main() {\n",
            "fn main() {\n  region r {\n    let mut one = alloc<i64>(1usize) in r\n    one[0] = 1\n  }\n",
        );
    }
    let (src_path, exe_path) = (dir.join(name), dir.join("program"));
    fs::write(&src_path, src).unwrap();
    let build = Command::new(phasec_bin())
        .env("PHASE_STD_DIR", repo_root().join("std"))
        .env("PHASE_RUNTIME_DIR", repo_root().join("runtime"))
        .arg("build")
        .arg(&src_path)
        .arg("-o")
        .arg(&exe_path)
        .output()
        .unwrap();
    assert!(build.status.success(), "build failed: {}", String::from_utf8_lossy(&build.stderr));
    exe_path
}

#[cfg(unix)]
const TYPED: &str = "first line\nAbcde and more\nlast\n";
#[cfg(unix)]
const TYPED_ANSWERS: &str =
    "line first line\nbyte 65\nbytes 4 98 101\nstart of a line 3 110\nname? ask last\n";

/// A datagram is gone after one read, however few bytes that read asked for. So this works only if
/// one read takes all there is and every reader shares it.
#[cfg(unix)]
#[test]
fn one_read_of_the_input_serves_every_reader() {
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};
    let tmp = tempfile::tempdir().unwrap();
    let exe = build_runtime_test("typed_lines.ph", false, tmp.path());
    let (ours, theirs) = UnixDatagram::pair().unwrap();
    ours.send(TYPED.as_bytes()).unwrap();
    ours.send(b"").unwrap();
    let run = Command::new(&exe).stdin(OwnedFd::from(theirs)).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&run.stdout), TYPED_ANSWERS);
}

/// Reading ahead must not take a file's next lines from the program that reads it afterwards.
#[cfg(unix)]
#[test]
fn a_file_is_left_where_the_program_stopped_reading() {
    use std::io::Read;
    let tmp = tempfile::tempdir().unwrap();
    let exe = build_runtime_test("typed_lines.ph", false, tmp.path());
    let input = tmp.path().join("input");
    fs::write(&input, format!("{TYPED}for the next one\n")).unwrap();
    let mut file = fs::File::open(&input).unwrap();
    let run = Command::new(&exe).stdin(file.try_clone().unwrap()).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&run.stdout), TYPED_ANSWERS);
    let mut rest = String::new();
    file.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "for the next one\n");
}

/// Every write to a datagram socket arrives on its own, so this sees each write.
#[cfg(unix)]
#[test]
fn a_printed_line_is_one_write() {
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};
    let tmp = tempfile::tempdir().unwrap();
    let exe = build_runtime_test("printed_lines.ph", false, tmp.path());
    let (ours, theirs) = UnixDatagram::pair().unwrap();
    ours.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
    let mut child = Command::new(&exe)
        .stdout(OwnedFd::from(theirs))
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut writes = Vec::new();
    let mut buf = [0u8; 8192];
    while writes.last().is_none_or(|w: &String| !w.starts_with("no 3")) {
        let n = ours.recv(&mut buf).unwrap_or_else(|e| panic!("{e} after {writes:?}"));
        writes.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    assert!(!child.wait().unwrap().success(), "reading past the end has to stop the program");
    assert_eq!(
        writes,
        [
            "plain\n",
            "x=1 y=20 z=0.5 true text\n",
            "a=",
            "noise\n",
            "2 b\n",
            "20\n",
            "no 1: 20\n",
            "no 2: 30\n",
            "no 3: ",
        ]
    );
}

/// What was printed before a stop comes out, with the runtime in Phase and with the one in C.
#[cfg(unix)]
#[test]
fn a_stop_loses_nothing_that_was_printed() {
    for c_runtime in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let exe = build_runtime_test("printed_lines.ph", c_runtime, tmp.path());
        let run = Command::new(&exe).output().unwrap();
        assert!(!run.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run.stdout),
            "plain\nx=1 y=20 z=0.5 true text\na=noise\n2 b\n20\nno 1: 20\nno 2: 30\nno 3: ",
            "runtime in C: {c_runtime}"
        );
        assert!(String::from_utf8_lossy(&run.stderr).contains("index out of bounds"));
    }
}

#[test]
fn write_and_read_bytes_link_with_empty_phase_rt_c() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_rt = tmp.path().join("phase_rt.c");
    fs::write(&empty_rt, "").unwrap();
    let target_file = tmp.path().join("roundtrip.bin");
    let target_bytes = target_file.to_str().unwrap().as_bytes();
    let target_len = target_bytes.len();
    let target_arr = target_bytes
        .iter()
        .map(|b| format!("{b}u8"))
        .collect::<Vec<_>>()
        .join(", ");

    let src = format!(
        r#"
extern "C" {{
  fn phase_write_bytes(path: *u8, path_len: usize, data: *u8, data_len: usize) -> i64;
  fn phase_read_bytes(path: *u8, path_len: usize, buf: *mut u8, buf_len: usize) -> i64;
}}
pub fn main() -> i32 {{
  let p: [u8; {target_len}] = [{target_arr}]
  let tmp_dir: [u8; 4] = [47u8, 116u8, 109u8, 112u8]
  let payload: [u8; 6] = [0u8, 65u8, 127u8, 128u8, 254u8, 255u8]
  let w = phase_write_bytes(&p[0] as *u8, {target_len}usize, &payload[0] as *u8, 6usize)
  let mut buf: [u8; 16] = [0xAAu8; 16]
  let r = phase_read_bytes(&p[0] as *u8, {target_len}usize, &mut buf[0] as *mut u8, 16usize)
  let d0 = phase_read_bytes(&tmp_dir[0] as *u8, 4usize, &mut buf[0] as *mut u8, 0usize)
  let d8 = phase_read_bytes(&tmp_dir[0] as *u8, 4usize, &mut buf[0] as *mut u8, 8usize)
  let wd = phase_write_bytes(&tmp_dir[0] as *u8, 4usize, &payload[0] as *u8, 0usize)
  let ok = if w == 6i64 && r == 6i64 && buf[0] == 0u8 && buf[1] == 65u8 && buf[2] == 127u8 && buf[3] == 128u8 && buf[4] == 254u8 && buf[5] == 255u8 {{ 1 }} else {{ 0 }}
  println("w={{w}} r={{r}} d0={{d0}} d8={{d8}} wd={{wd}} ok={{ok}}")
  0i32
}}
"#
    );
    let src_path = tmp.path().join("rw_rt_abi.ph");
    let exe_path = tmp.path().join("rw_rt_abi");
    fs::write(&src_path, src).unwrap();

    let std_dir = repo_root().join("std");
    let build = Command::new(phasec_bin())
        .env("PHASE_NO_RT_CACHE", "1")
        .env("PHASE_STD_DIR", &std_dir)
        .env("PHASE_RUNTIME_C", &empty_rt)
        .args([
            "build",
            "--opt-level",
            "2",
            src_path.to_str().unwrap(),
            "-o",
            exe_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "build failed with empty phase_rt.c:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&exe_path).output().unwrap();
    assert!(
        run.status.success(),
        "run failed: status={:?} stderr={}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "w=6 r=6 d0=-6 d8=-6 wd=-6 ok=1\n"
    );

    let nm = Command::new("nm").arg(&exe_path).output().unwrap();
    assert!(nm.status.success());
    let nm_text = String::from_utf8_lossy(&nm.stdout);
    for forbidden in [
        "fopen",
        "fread",
        "fwrite",
        "fclose",
        "fstat",
        "phase_region_enter",
        "phase_par_for_ranges",
    ] {
        assert!(
            !nm_text.contains(forbidden),
            "unexpected C stdio/runtime symbol {forbidden} in nm output"
        );
    }
}
