// Self-contained unit tests for std/proc.ph safe POSIX process, pipe, and signal helpers.

use std::proc::{
  proc_pid,
  proc_ppid,
  proc_spawn_exec,
  proc_wait,
  proc_wait_packed,
  wait_status_exit_code,
  proc_kill,
  pipe_pair,
  signal_ignore,
  signal_default,
  sig_pipe
};
use std::fs::{read_fd, write_fd, close_fd};

fn str_bytes(s: str, out: &mut [u8]) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { out[i] = str_byte(s, i) }
  n
}

fn main() -> i32 {
  // Case 1: valid PID and PPID
  let pid: i32 = proc_pid()
  let ppid: i32 = proc_ppid()
  if pid <= 0i32 || ppid <= 0i32 { return 1i32 }

  // Case 2: signal ignore/default valid and invalid
  if signal_ignore(sig_pipe()) != 0i32 { return 2i32 }
  if signal_default(sig_pipe()) != 0i32 { return 3i32 }
  if signal_ignore(0i32) != -1i32 { return 4i32 }
  if proc_kill(-1i32, 15i32) != -1i32 { return 5i32 }

  // Case 3: pipe_pair round-trip
  let mut too_short = tensor<i32>[1usize](0i32)
  if pipe_pair(too_short.as_flat_mut()) != -1i32 { return 6i32 }
  let mut fds = tensor<i32>[2usize](-1i32)
  if pipe_pair(fds.as_flat_mut()) != 0i32 { return 7i32 }
  let mut payload = tensor<u8>[4usize](0u8)
  let _ = str_bytes("ping", payload.as_flat_mut())
  if write_fd(fds[1usize], payload.as_flat()) != 4i64 { return 8i32 }
  let mut got = tensor<u8>[8usize](0u8)
  if read_fd(fds[0usize], got.as_flat_mut()) != 4i64 { return 9i32 }
  if got[0usize] != 112u8 || got[3usize] != 103u8 { return 10i32 }
  if close_fd(fds[0usize]) != 0i32 || close_fd(fds[1usize]) != 0i32 { return 11i32 }

  // Case 4: posix_spawn /usr/bin/true -> exit 0
  let mut p_true = tensor<u8>[32usize](0u8)
  let tn: usize = str_bytes("/usr/bin/true", p_true.as_flat_mut())
  let arg_holder: [str; 1] = ["ok"]
  let c1: i32 = proc_spawn_exec(&p_true[0usize..tn], &arg_holder[0usize..0usize])
  if c1 <= 0i32 { return 12i32 }
  let mut st = tensor<i32>[1usize](0i32)
  if proc_wait(c1, 0i32, st.as_flat_mut()) != c1 { return 13i32 }
  if wait_status_exit_code(st[0usize]) != 0i32 { return 14i32 }

  // Case 5: posix_spawn /usr/bin/false -> exit 1 (via proc_wait_packed)
  let mut p_false = tensor<u8>[32usize](0u8)
  let fn_: usize = str_bytes("/usr/bin/false", p_false.as_flat_mut())
  let c2: i32 = proc_spawn_exec(&p_false[0usize..fn_], &arg_holder[0usize..0usize])
  if c2 <= 0i32 { return 15i32 }
  let packed: i64 = proc_wait_packed(c2, 0i32)
  if (packed as i32) != c2 { return 16i32 }
  let st2: i32 = (packed >> 32i64) as i32
  if wait_status_exit_code(st2) != 1i32 { return 17i32 }

  // Case 6: nonexistent executable fails closed (< 0)
  let mut p_miss = tensor<u8>[32usize](0u8)
  let mn: usize = str_bytes("/no/such/phase_bin_xyz", p_miss.as_flat_mut())
  if proc_spawn_exec(&p_miss[0usize..mn], &arg_holder[0usize..0usize]) >= 0i32 { return 18i32 }

  // Case 7: posix_spawn with real argv argument (/bin/test ok = ok -> exit 0; ok = no -> exit 1)
  let mut p_test = tensor<u8>[32usize](0u8)
  let ttn: usize = str_bytes("/bin/test", p_test.as_flat_mut())
  let args_eq: [str; 3] = ["ok", "=", "ok"]
  let c3: i32 = proc_spawn_exec(&p_test[0usize..ttn], &args_eq)
  if c3 <= 0i32 { return 19i32 }
  let mut st3 = tensor<i32>[1usize](0i32)
  if proc_wait(c3, 0i32, st3.as_flat_mut()) != c3 { return 20i32 }
  if wait_status_exit_code(st3[0usize]) != 0i32 { return 21i32 }
  let args_ne: [str; 3] = ["ok", "=", "no"]
  let c4: i32 = proc_spawn_exec(&p_test[0usize..ttn], &args_ne)
  if c4 <= 0i32 { return 22i32 }
  if proc_wait(c4, 0i32, st3.as_flat_mut()) != c4 { return 23i32 }
  if wait_status_exit_code(st3[0usize]) != 1i32 { return 24i32 }

  println("STD_PROC_TEST_PASS cases=7 pid={} ppid={}", pid, ppid)
  0i32
}
