// std/proc.ph: Safe POSIX process lifecycle, pipe, and signal helpers.
// Zero unsafe, zero extern "C", zero raw pointers.
// Delegates OS boundary calls to audited adapters in std/core/posix_proc.ph.

use std::core::posix_proc::{
  rt_proc_pid,
  rt_proc_ppid,
  rt_proc_fork,
  rt_proc_exit,
  rt_proc_kill,
  rt_proc_wait,
  rt_proc_spawn_exec,
  rt_proc_exec_path,
  rt_proc_execvp_buf,
  rt_proc_execve_buf,
  rt_proc_dup2,
  rt_proc_last_errno,
  rt_pipe_pair,
  rt_signal_ignore,
  rt_signal_default,
  rt_fd_is_tty,
  rt_user_exists_bytes,
  rt_group_exists_bytes,
  rt_proc_list_all_pids,
  rt_proc_pidinfo,
  rt_proc_pidpath,
  rt_proc_setpgid,
  rt_poll_fds,
  rt_proc_list_pids_bytes,
  rt_proc_info_size,
  rt_get_euid,
  rt_tty_winsize,
  rt_tty_tcgetattr,
  rt_tty_tcsetattr,
  rt_proc_setrlimit,
  rt_macos_sandbox_init
};

pub fn sig_int() -> i32 { 2i32 }
pub fn sig_kill() -> i32 { 9i32 }
pub fn sig_pipe() -> i32 { 13i32 }
pub fn sig_term() -> i32 { 15i32 }
pub fn wait_nohang() -> i32 { 1i32 }

pub fn proc_pid() -> i32 {
  rt_proc_pid()
}

pub fn proc_ppid() -> i32 {
  rt_proc_ppid()
}

// Spawns `path` with argv = [path, args...] via posix_spawn (inherits environment).
// Returns child PID (> 0) on success, or negative error code on failure.
pub fn proc_spawn_exec(path: &[u8], args: &[str]) -> i32 {
  rt_proc_spawn_exec(path, args)
}

// Low-level fork wrapper. Prefer proc_spawn_exec for spawning subprocesses.
pub fn proc_fork() -> i32 {
  rt_proc_fork()
}

// Replaces current process image with `path` (argv = [path, NULL]). Returns -1 on error.
pub fn proc_exec_path(path: &[u8]) -> i32 {
  rt_proc_exec_path(path)
}

// Replaces current process image via PATH lookup (`execvp`) using packed NUL-terminated argv strings.
pub fn proc_execvp_buf(cmd_buf: &[u8], cmd_offs: &[usize], cmd_argc: usize) -> i32 {
  rt_proc_execvp_buf(cmd_buf, cmd_offs, cmd_argc)
}

// Replaces current process image via execve(2) using packed NUL-terminated argv and envp strings.
pub fn proc_execve_buf(
  path: &[u8],
  argv_buf: &[u8],
  argv_offs: &[usize],
  argv_argc: usize,
  env_buf: &[u8],
  env_offs: &[usize],
  env_argc: usize
) -> i32 {
  rt_proc_execve_buf(path, argv_buf, argv_offs, argv_argc, env_buf, env_offs, env_argc)
}

pub fn proc_dup2(oldfd: i32, newfd: i32) -> i32 {
  rt_proc_dup2(oldfd, newfd)
}

pub fn proc_last_errno() -> i32 {
  rt_proc_last_errno()
}

// Waits for `pid`, writing raw wait status to `out_status[0]`.
// Returns child PID (> 0), 0 when WNOHANG and still running, or -1 on error.
pub fn proc_wait(pid: i32, flags: i32, out_status: &mut [i32]) -> i32 {
  rt_proc_wait(pid, flags, out_status)
}

// Waits for `pid` and packs (pid as i64) | ((status as u32 as i64) << 32).
// Returns -1i64 on error, 0i64 if WNOHANG and still running.
pub fn proc_wait_packed(pid: i32, flags: i32) -> i64 {
  let mut st = tensor<i32>[1usize](0i32)
  let r: i32 = rt_proc_wait(pid, flags, st.as_flat_mut())
  if r <= 0i32 {
    return r as i64
  }
  ((r as u32) as i64) | (((st[0usize] as u32) as i64) << 32i64)
}

// Extracts exit code (0..255) from a raw POSIX wait status, or -1 if signaled/invalid.
pub fn wait_status_exit_code(status: i32) -> i32 {
  if (status & 127i32) != 0i32 {
    return -1i32
  }
  (status >> 8i32) & 255i32
}

pub fn proc_kill(pid: i32, sig: i32) -> i32 {
  rt_proc_kill(pid, sig)
}

pub fn proc_exit(code: i32) -> () {
  rt_proc_exit(code)
}

// Creates a pipe pair: out_fds[0] = read end, out_fds[1] = write end.
// Returns 0 on success, -1 on error.
pub fn pipe_pair(out_fds: &mut [i32]) -> i32 {
  rt_pipe_pair(out_fds)
}

pub fn signal_ignore(sig: i32) -> i32 {
  rt_signal_ignore(sig)
}

pub fn signal_default(sig: i32) -> i32 {
  rt_signal_default(sig)
}

pub fn fd_is_tty(fd: i32) -> bool {
  rt_fd_is_tty(fd)
}

pub fn user_exists_bytes(name: &[u8]) -> bool {
  rt_user_exists_bytes(name)
}

pub fn group_exists_bytes(name: &[u8]) -> bool {
  rt_group_exists_bytes(name)
}

pub fn proc_list_all_pids(out_pids: &mut [i32]) -> i32 {
  rt_proc_list_all_pids(out_pids)
}

pub fn proc_read_info(pid: i32, flavor: i32, out_buf: &mut [u8]) -> i32 {
  rt_proc_pidinfo(pid, flavor, out_buf)
}

pub fn proc_read_path(pid: i32, out_buf: &mut [u8]) -> i32 {
  rt_proc_pidpath(pid, out_buf)
}

pub fn proc_setpgid(pid: i32, pgid: i32) -> i32 {
  rt_proc_setpgid(pid, pgid)
}

pub fn poll_fds(fds: &mut [u8], nfds: usize, timeout_ms: i32) -> i32 {
  rt_poll_fds(fds, nfds, timeout_ms)
}

pub fn proc_list_pids_bytes(ty: u32, typeinfo: u32, out: &mut [u8]) -> i32 {
  rt_proc_list_pids_bytes(ty, typeinfo, out)
}

pub fn proc_info_size(pid: i32, flavor: i32) -> i32 {
  rt_proc_info_size(pid, flavor)
}

pub fn get_euid() -> u32 {
  rt_get_euid()
}

pub fn tty_winsize(fd: i32, out_ws: &mut [u8]) -> i32 {
  rt_tty_winsize(fd, out_ws)
}

pub fn tty_tcgetattr(fd: i32, out: &mut [u8]) -> i32 {
  rt_tty_tcgetattr(fd, out)
}

pub fn tty_tcsetattr(fd: i32, opt: i32, in_buf: &[u8]) -> i32 {
  rt_tty_tcsetattr(fd, opt, in_buf)
}

pub fn proc_setrlimit(resource: i32, cur: u64, max_val: u64) -> i32 {
  rt_proc_setrlimit(resource, cur, max_val)
}

pub fn macos_sandbox_init(profile: &[u8]) -> i32 {
  rt_macos_sandbox_init(profile)
}

pub fn proc_bsdinfo_flavor() -> i32 { 3i32 }
pub fn proc_taskinfo_flavor() -> i32 { 4i32 }
