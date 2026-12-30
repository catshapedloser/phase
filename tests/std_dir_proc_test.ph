// Combined verification test for std/dir.ph, std/proc.ph, std/time.ph, std/env.ph, std/fs.ph.
// Covers normal, empty, missing-path, embedded-NUL, and >4096-byte fail-closed inputs.

use std::dir::{dir_open, dir_open_str, dir_next_name, dir_close};
use std::proc::{proc_pid, proc_ppid, proc_spawn_exec, proc_wait, proc_kill, pipe_pair, signal_ignore, wait_status_exit_code};
use std::time::{monotonic_ns, clock_monotonic_ns, sleep_us};
use std::env::{env_is_nonempty, env_is_nonempty_bytes, env_get_bytes};
use std::fs::{creat_file, open_ro, unlink_path, lseek_fd, read_fd, write_fd, close_fd, seek_set, seek_end};

fn put_str(dst: &mut [u8], s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    dst[i] = str_byte(s, i)
  }
  n
}

fn main() -> i32 {
  let empty = tensor<u8>[0usize](0u8)
  let mut big = tensor<u8>[4200usize](97u8) // 4200 bytes (>4096)
  let mut nul_path = tensor<u8>[3usize](65u8)
  nul_path[1usize] = 0u8

  // 1. std/env.ph
  let mut ebuf = tensor<u8>[512usize](0u8)
  if env_is_nonempty("") { return 1i32 }
  if env_is_nonempty_bytes(empty.as_flat()) { return 2i32 }
  if env_is_nonempty_bytes(big.as_flat()) { return 3i32 }
  if env_is_nonempty_bytes(nul_path.as_flat()) { return 4i32 }
  if env_get_bytes("PHASE_MISSING_ENV_XYZ_08", ebuf.as_flat_mut()) != -1i64 { return 5i32 }
  if !env_is_nonempty("PATH") { return 6i32 }
  if env_get_bytes("PATH", ebuf.as_flat_mut()) <= 0i64 { return 7i32 }

  // 2. std/time.ph
  let t0: i64 = monotonic_ns()
  let c0: i64 = clock_monotonic_ns()
  if sleep_us(2000u32) != 0i32 { return 8i32 }
  let t1: i64 = monotonic_ns()
  let c1: i64 = clock_monotonic_ns()
  if t1 < t0 || c0 < 0i64 || c1 < c0 { return 9i32 }

  // 3. std/dir.ph
  let mut dname = tensor<u8>[256usize](0u8)
  if dir_open(empty.as_flat()) != 0i64 { return 10i32 }
  if dir_open(big.as_flat()) != 0i64 { return 11i32 }
  if dir_open(nul_path.as_flat()) != 0i64 { return 12i32 }
  if dir_open_str("") != 0i64 { return 13i32 }
  if dir_next_name(0i64, dname.as_flat_mut()) >= 0i64 { return 14i32 }

  let mut miss = tensor<u8>[42usize](0u8)
  let _ = put_str(miss.as_flat_mut(), "/tmp/agents/tmp/08/no_such_dir_z")
  if dir_open(miss.as_flat()) != 0i64 { return 15i32 }

  let dh: i64 = dir_open_str("/tmp/agents/tmp/08")
  if dh == 0i64 { return 16i32 }
  let mut cnt: i32 = 0i32
  while true {
    let n: i64 = dir_next_name(dh, dname.as_flat_mut())
    if n == 0i64 { break }
    if n < 0i64 {
      let _ = dir_close(dh)
      return 17i32
    }
    cnt = cnt + 1i32
  }
  if dir_close(dh) != 0i32 { return 18i32 }
  if cnt < 2i32 { return 19i32 }

  // 4. std/fs.ph dynamic fd helpers (normal, empty, missing, >4096-byte path & payload)
  if creat_file(empty.as_flat(), 420i32) >= 0i32 { return 20i32 }
  if creat_file(big.as_flat(), 420i32) >= 0i32 { return 21i32 }
  if unlink_path(empty.as_flat()) != -1i32 { return 22i32 }
  if unlink_path(big.as_flat()) != -1i32 { return 23i32 }
  if unlink_path(miss.as_flat()) != -1i32 { return 24i32 }
  if lseek_fd(-1i32, 0i64, seek_set()) != -1i64 { return 25i32 }

  let mut fpath = tensor<u8>[43usize](0u8)
  let _ = put_str(fpath.as_flat_mut(), "/tmp/agents/tmp/08/fs_dp_test.dat")
  let wfd: i32 = creat_file(fpath.as_flat(), 420i32)
  if wfd < 0i32 { return 26i32 }
  if write_fd(wfd, big.as_flat()) != 4200i64 { return 27i32 }
  if close_fd(wfd) != 0i32 { return 28i32 }

  let rfd: i32 = open_ro(fpath.as_flat())
  if rfd < 0i32 { return 29i32 }
  if lseek_fd(rfd, 0i64, seek_end()) != 4200i64 { return 30i32 }
  if lseek_fd(rfd, 0i64, seek_set()) != 0i64 { return 31i32 }
  let mut big_in = tensor<u8>[4200usize](0u8)
  if read_fd(rfd, big_in.as_flat_mut()) != 4200i64 { return 32i32 }
  if big_in[0usize] != 97u8 || big_in[4199usize] != 97u8 { return 33i32 }
  if close_fd(rfd) != 0i32 { return 34i32 }
  if unlink_path(fpath.as_flat()) != 0i32 { return 35i32 }

  // 5. std/proc.ph
  if proc_pid() <= 0i32 { return 36i32 }
  if proc_ppid() <= 0i32 { return 37i32 }
  if proc_kill(-1i32, 0i32) != -1i32 { return 38i32 }
  if signal_ignore(0i32) != -1i32 { return 39i32 }
  let empty_args = tensor<str>[0usize]("")
  if proc_spawn_exec(empty.as_flat(), empty_args.as_flat()) >= 0i32 { return 40i32 }
  if proc_spawn_exec(big.as_flat(), empty_args.as_flat()) >= 0i32 { return 41i32 }

  let mut fds = tensor<i32>[2usize](0i32)
  if pipe_pair(fds.as_flat_mut()) != 0i32 { return 42i32 }
  let mut payload = tensor<u8>[5usize](0u8)
  let _ = put_str(payload.as_flat_mut(), "phase")
  if write_fd(fds[1usize], payload.as_flat()) != 5i64 { return 43i32 }
  let mut rbuf = tensor<u8>[16usize](0u8)
  if read_fd(fds[0usize], rbuf.as_flat_mut()) != 5i64 { return 44i32 }
  if rbuf[0usize] != 112u8 || rbuf[4usize] != 101u8 { return 45i32 }
  if close_fd(fds[0usize]) != 0i32 { return 46i32 }
  if close_fd(fds[1usize]) != 0i32 { return 47i32 }

  let mut prog = tensor<u8>[13usize](0u8)
  let _ = put_str(prog.as_flat_mut(), "/usr/bin/true")
  let cpid: i32 = proc_spawn_exec(prog.as_flat(), empty_args.as_flat())
  if cpid <= 0i32 { return 48i32 }
  let mut status = tensor<i32>[1usize](0i32)
  if proc_wait(cpid, 0i32, status.as_flat_mut()) != cpid { return 49i32 }
  if wait_status_exit_code(status[0usize]) != 0i32 { return 50i32 }

  println("STD_DIR_PROC_TEST_PASS checks=50 entries={} dt_ns={}", cnt, c1 - c0)
  0i32
}
