// Audited OS-boundary adapters for POSIX process lifecycle, pipes, and signal masks (macOS ARM64).
//
// Replaces unguarded fork/waitpid/execv/posix_spawn/kill/getpid/getppid/_exit/pipe/signal calls
// across apps/phase_lb and apps/phase_hist.
// Every extern "C" call is strictly confined to explicit `unsafe { ... }` blocks.
// Public signatures expose zero raw pointers (only slices, fds, PIDs, and scalars).

extern "C" {
  fn getpid() -> i32;
  fn getppid() -> i32;
  fn fork() -> i32;
  fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
  fn posix_spawn(pid: *mut i32, path: *u8, file_actions: *u8, attrp: *u8, argv: *mut usize, envp: *u8) -> i32;
  fn execv(path: *u8, argv: *mut usize) -> i32;
  fn execvp(file: *u8, argv: *mut usize) -> i32;
  fn execve(path: *u8, argv: *mut usize, envp: *mut usize) -> i32;
  fn dup2(oldfd: i32, newfd: i32) -> i32;
  fn __error() -> *mut i32;
  fn kill(pid: i32, sig: i32) -> i32;
  fn _exit(code: i32) -> ();
  fn pipe(fds: *mut i32) -> i32;
  fn signal(sig: i32, handler: i64) -> i64;
  fn _NSGetEnviron() -> *mut usize;
  fn isatty(fd: i32) -> i32;
  fn getpwnam(name: *u8) -> *u8;
  fn getgrnam(name: *u8) -> *u8;
  fn proc_listallpids(buffer: *mut i32, buffersize: i32) -> i32;
  fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut u8, buffersize: i32) -> i32;
  fn proc_pidpath(pid: i32, buffer: *mut u8, buffersize: u32) -> i32;
  fn setpgid(pid: i32, pgid: i32) -> i32;
  fn poll(fds: *mut u8, nfds: u32, timeout: i32) -> i32;
  fn proc_listpids(ty: u32, typeinfo: u32, buf: *mut u8, buffersize: i32) -> i32;
  fn geteuid() -> u32;
  fn __ioctl(fd: i32, req: u64, arg: *mut u8) -> i32;
  fn tcgetattr(fd: i32, termios_p: *mut u8) -> i32;
  fn tcsetattr(fd: i32, opt_actions: i32, termios_p: *u8) -> i32;
  fn setrlimit(resource: i32, rlp: *u64) -> i32;
  fn sandbox_init(profile: *u8, flags: u64, errorbuf: *mut *mut u8) -> i32;
  fn sandbox_free_error(errorbuf: *mut u8) -> ();
}

const RT_MAX_PATH: usize = 4096usize;
const RT_SIG_DFL: i64 = 0i64;
const RT_SIG_IGN: i64 = 1i64;
const RT_MAX_EXEC_ARGS: usize = 32usize;
const RT_MAX_ARGV_BYTES: usize = 16384usize;

fn copy_proc_path_cstr(path: &[u8], dst: &mut [u8]) -> bool {
  let n: usize = path.len()
  if n == 0usize || n >= RT_MAX_PATH || dst.len() < n + 1usize {
    return false
  }
  for i in 0usize..n {
    if path[i] == 0u8 {
      return false
    }
    dst[i] = path[i]
  }
  dst[n] = 0u8
  true
}

pub fn rt_proc_pid() -> i32 {
  let mut r: i32 = 0i32
  unsafe {
    r = getpid()
  }
  r
}

pub fn rt_proc_ppid() -> i32 {
  let mut r: i32 = 0i32
  unsafe {
    r = getppid()
  }
  r
}

// Low-level POSIX fork wrapper. Callers should prefer rt_proc_spawn_exec where possible
// because forked children inherit shared memory mappings and open descriptors.
pub fn rt_proc_fork() -> i32 {
  let mut r: i32 = -1i32
  unsafe {
    r = fork()
  }
  r
}

pub fn rt_proc_exit(code: i32) -> () {
  unsafe {
    _exit(code)
  }
}

pub fn rt_proc_kill(pid: i32, sig: i32) -> i32 {
  if pid <= 0i32 || sig < 0i32 || sig > 64i32 {
    return -1i32
  }
  let mut r: i32 = -1i32
  unsafe {
    r = kill(pid, sig)
  }
  r
}

// Waits for `pid`. Writes raw POSIX wait status into out_status[0] when out_status.len() > 0.
// Returns child PID (> 0), 0 (with WNOHANG when still running), or -1 on error.
pub fn rt_proc_wait(pid: i32, flags: i32, out_status: &mut [i32]) -> i32 {
  if out_status.len() < 1usize {
    return -1i32
  }
  out_status[0usize] = 0i32
  let mut st: i32 = 0i32
  let mut r: i32 = -1i32
  unsafe {
    r = waitpid(pid, &mut st as *mut i32, flags)
  }
  out_status[0usize] = st
  r
}

// Spawns `path` with argv = [path, args...] inheriting the parent environment.
// Returns child PID (> 0) on success, or -1 (or negative posix_spawn error code) on failure.
pub fn rt_proc_spawn_exec(path: &[u8], args: &[str]) -> i32 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_proc_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let ac: usize = args.len()
  if ac > RT_MAX_EXEC_ARGS {
    return -1i32
  }
  let mut pool = tensor<u8>[16384usize](0u8)
  let mut offs = tensor<usize>[34usize](0usize)
  let mut pos: usize = 0usize
  for i in 0usize..ac {
    let s: str = args[i]
    let sn: usize = s.len()
    if pos + sn + 1usize > RT_MAX_ARGV_BYTES {
      return -1i32
    }
    offs[i] = pos
    for j in 0usize..sn {
      let b: u8 = str_byte(s, j)
      if b == 0u8 {
        return -1i32
      }
      pool[pos + j] = b
    }
    pool[pos + sn] = 0u8
    pos = pos + sn + 1usize
  }
  let mut argv = tensor<usize>[34usize](0usize)
  let mut child_pid: i32 = -1i32
  let mut rc: i32 = -1i32
  unsafe {
    let path_ptr: *u8 = &k[0usize] as *u8
    argv[0usize] = path_ptr as usize
    let pool_base: usize = (&pool[0usize] as *u8) as usize
    for i in 0usize..ac {
      argv[i + 1usize] = pool_base + offs[i]
    }
    argv[ac + 1usize] = 0usize
    let env_slot: *mut usize = _NSGetEnviron()
    let env_ptr: *u8 = if (env_slot as usize) != 0usize { (*env_slot) as *u8 } else { 0usize as *u8 }
    let null_ptr: *u8 = 0usize as *u8
    rc = posix_spawn(&mut child_pid as *mut i32, path_ptr, null_ptr, null_ptr, &mut argv[0usize] as *mut usize, env_ptr)
  }
  if rc != 0i32 {
    return if rc > 0i32 { -rc } else { -1i32 }
  }
  child_pid
}

// Replaces the current process image with `path` (argv = [path, NULL]).
// Returns -1 only on error; does not return on success.
pub fn rt_proc_exec_path(path: &[u8]) -> i32 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_proc_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut argv = tensor<usize>[2usize](0usize)
  let mut rc: i32 = -1i32
  unsafe {
    let path_ptr: *u8 = &k[0usize] as *u8
    argv[0usize] = path_ptr as usize
    argv[1usize] = 0usize
    rc = execv(path_ptr, &mut argv[0usize] as *mut usize)
  }
  rc
}

// Creates a unidirectional pipe pair: out_fds[0] = read end, out_fds[1] = write end.
// Returns 0 on success, -1 on error.
pub fn rt_pipe_pair(out_fds: &mut [i32]) -> i32 {
  if out_fds.len() < 2usize {
    return -1i32
  }
  let mut fds = tensor<i32>[2usize](-1i32)
  let mut rc: i32 = -1i32
  unsafe {
    rc = pipe(&mut fds[0usize] as *mut i32)
  }
  if rc != 0i32 {
    return -1i32
  }
  out_fds[0usize] = fds[0usize]
  out_fds[1usize] = fds[1usize]
  0i32
}

pub fn rt_proc_dup2(oldfd: i32, newfd: i32) -> i32 {
  if oldfd < 0i32 || newfd < 0i32 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = dup2(oldfd, newfd)
  }
  rc
}

pub fn rt_signal_ignore(sig: i32) -> i32 {
  if sig <= 0i32 || sig > 64i32 {
    return -1i32
  }
  let mut prev: i64 = -1i64
  unsafe {
    prev = signal(sig, RT_SIG_IGN)
  }
  if prev == -1i64 { -1i32 } else { 0i32 }
}

pub fn rt_signal_default(sig: i32) -> i32 {
  if sig <= 0i32 || sig > 64i32 {
    return -1i32
  }
  let mut prev: i64 = -1i64
  unsafe {
    prev = signal(sig, RT_SIG_DFL)
  }
  if prev == -1i64 { -1i32 } else { 0i32 }
}

pub fn rt_proc_last_errno() -> i32 {
  let mut e: i32 = 0i32
  unsafe {
    let ep: *mut i32 = __error()
    if (ep as usize) != 0usize {
      e = *ep
    }
  }
  e
}

// Replaces the current process image using PATH lookup (`execvp`).
// `cmd_buf` holds NUL-terminated argv strings; `cmd_offs[0..cmd_argc]` indexes each arg start.
// Returns -1 only on error; does not return on success.
pub fn rt_proc_execvp_buf(cmd_buf: &[u8], cmd_offs: &[usize], cmd_argc: usize) -> i32 {
  let blen: usize = cmd_buf.len()
  if cmd_argc == 0usize || cmd_argc > cmd_offs.len() || blen == 0usize {
    return -1i32
  }
  for i in 0usize..cmd_argc {
    let off: usize = cmd_offs[i]
    if off >= blen { return -1i32 }
    let mut found_nul: bool = false
    let mut j: usize = off
    while j < blen {
      if cmd_buf[j] == 0u8 { found_nul = true; break }
      j = j + 1usize
    }
    if !found_nul { return -1i32 }
  }
  region er {
    let mut argv = alloc<usize>(cmd_argc + 1usize) in er
    let mut rc: i32 = -1i32
    unsafe {
      let base: usize = (&cmd_buf[0usize] as *u8) as usize
      for i in 0usize..cmd_argc {
        argv[i] = base + cmd_offs[i]
      }
      argv[cmd_argc] = 0usize
      rc = execvp(argv[0usize] as *u8, &mut argv[0usize] as *mut usize)
    }
    rc
  }
}

fn copy_name_cstr(name: &[u8], dst: &mut [u8]) -> bool {
  let n: usize = name.len()
  if n == 0usize || n >= 255usize || dst.len() < n + 1usize {
    return false
  }
  for i in 0usize..n {
    if name[i] == 0u8 {
      return false
    }
    dst[i] = name[i]
  }
  dst[n] = 0u8
  true
}

pub fn rt_fd_is_tty(fd: i32) -> bool {
  if fd < 0i32 {
    return false
  }
  let mut r: i32 = 0i32
  unsafe {
    r = isatty(fd)
  }
  r == 1i32
}

pub fn rt_user_exists_bytes(name: &[u8]) -> bool {
  let mut k = tensor<u8>[256usize](0u8)
  if !copy_name_cstr(name, k.as_flat_mut()) {
    return false
  }
  let mut p_addr: usize = 0usize
  unsafe {
    let p: *u8 = getpwnam(&k[0usize] as *u8)
    p_addr = p as usize
  }
  p_addr != 0usize
}

pub fn rt_group_exists_bytes(name: &[u8]) -> bool {
  let mut k = tensor<u8>[256usize](0u8)
  if !copy_name_cstr(name, k.as_flat_mut()) {
    return false
  }
  let mut p_addr: usize = 0usize
  unsafe {
    let p: *u8 = getgrnam(&k[0usize] as *u8)
    p_addr = p as usize
  }
  p_addr != 0usize
}

pub fn rt_proc_list_all_pids(out_pids: &mut [i32]) -> i32 {
  let cap: usize = out_pids.len()
  if cap == 0usize || cap > 65536usize {
    return -1i32
  }
  let byte_cap: i32 = (cap * 4usize) as i32
  let mut r: i32 = -1i32
  unsafe {
    r = proc_listallpids(&mut out_pids[0usize] as *mut i32, byte_cap)
  }
  if r < 0i32 { -1i32 } else { r }
}

pub fn rt_proc_pidinfo(pid: i32, flavor: i32, out_buf: &mut [u8]) -> i32 {
  let cap: usize = out_buf.len()
  if pid <= 0i32 || cap == 0usize || cap > 65536usize {
    return -1i32
  }
  let mut r: i32 = -1i32
  unsafe {
    r = proc_pidinfo(pid, flavor, 0u64, &mut out_buf[0usize] as *mut u8, cap as i32)
  }
  r
}

pub fn rt_proc_pidpath(pid: i32, out_buf: &mut [u8]) -> i32 {
  let cap: usize = out_buf.len()
  if pid <= 0i32 || cap == 0usize || cap > 65536usize {
    return -1i32
  }
  let mut r: i32 = -1i32
  unsafe {
    r = proc_pidpath(pid, &mut out_buf[0usize] as *mut u8, cap as u32)
  }
  r
}

pub fn rt_proc_setpgid(pid: i32, pgid: i32) -> i32 {
  if pid < 0i32 || pgid < 0i32 {
    return -1i32
  }
  let mut r: i32 = -1i32
  unsafe {
    r = setpgid(pid, pgid)
  }
  r
}

// Polls `nfds` POSIX struct pollfd entries (8 bytes each: fd i32, events i16, revents i16)
// packed in `fds`. When `nfds == 0`, acts as a millisecond timeout sleep.
// Returns count of ready descriptors, 0 on timeout, or -1 on invalid args/error.
// Replaces current process image via execve(2) using packed NUL-terminated argv/envp buffers.
// Returns -1 on invalid arguments or execve failure.
pub fn rt_proc_execve_buf(
  path: &[u8],
  argv_buf: &[u8],
  argv_offs: &[usize],
  argv_argc: usize,
  env_buf: &[u8],
  env_offs: &[usize],
  env_argc: usize
) -> i32 {
  if argv_argc == 0usize || argv_argc > argv_offs.len() || argv_buf.len() == 0usize {
    return -1i32
  }
  if env_argc > env_offs.len() || (env_argc > 0usize && env_buf.len() == 0usize) {
    return -1i32
  }
  let mut kpath = tensor<u8>[4096usize](0u8)
  if !copy_proc_path_cstr(path, kpath.as_flat_mut()) {
    return -1i32
  }
  let ablen: usize = argv_buf.len()
  for i in 0usize..argv_argc {
    let off: usize = argv_offs[i]
    if off >= ablen {
      return -1i32
    }
    let mut found_nul: bool = false
    let mut j: usize = off
    while j < ablen {
      if argv_buf[j] == 0u8 {
        found_nul = true
        break
      }
      j = j + 1usize
    }
    if !found_nul {
      return -1i32
    }
  }
  let eblen: usize = env_buf.len()
  for i in 0usize..env_argc {
    let off: usize = env_offs[i]
    if off >= eblen {
      return -1i32
    }
    let mut found_nul: bool = false
    let mut j: usize = off
    while j < eblen {
      if env_buf[j] == 0u8 {
        found_nul = true
        break
      }
      j = j + 1usize
    }
    if !found_nul {
      return -1i32
    }
  }
  region er {
    let mut argv = alloc<usize>(argv_argc + 1usize) in er
    let mut envp = alloc<usize>(env_argc + 1usize) in er
    let mut rc: i32 = -1i32
    unsafe {
      let abase: usize = (&argv_buf[0usize] as *u8) as usize
      for i in 0usize..argv_argc {
        argv[i] = abase + argv_offs[i]
      }
      argv[argv_argc] = 0usize
      if env_argc > 0usize {
        let ebase: usize = (&env_buf[0usize] as *u8) as usize
        for i in 0usize..env_argc {
          envp[i] = ebase + env_offs[i]
        }
      }
      envp[env_argc] = 0usize
      rc = execve(&kpath[0usize] as *u8, &mut argv[0usize] as *mut usize, &mut envp[0usize] as *mut usize)
    }
    rc
  }
}

pub fn rt_poll_fds(fds: &mut [u8], nfds: usize, timeout_ms: i32) -> i32 {
  if nfds > 4096usize {
    return -1i32
  }
  if nfds == 0usize {
    let mut dummy = tensor<u8>[8usize](0u8)
    let mut r0: i32 = -1i32
    unsafe {
      r0 = poll(&mut dummy[0usize] as *mut u8, 0u32, timeout_ms)
    }
    return r0
  }
  if fds.len() < nfds * 8usize {
    return -1i32
  }
  let mut r: i32 = -1i32
  unsafe {
    r = poll(&mut fds[0usize] as *mut u8, nfds as u32, timeout_ms)
  }
  r
}

pub fn rt_proc_list_pids_bytes(ty: u32, typeinfo: u32, out: &mut [u8]) -> i32 {
  if out.len() == 0usize || out.len() > 16777216usize {
    return -1i32
  }
  let mut r: i32 = -1i32
  unsafe {
    r = proc_listpids(ty, typeinfo, &mut out[0usize] as *mut u8, out.len() as i32)
  }
  r
}

pub fn rt_proc_info_size(pid: i32, flavor: i32) -> i32 {
  if pid < 0i32 {
    return -1i32
  }
  let mut r: i32 = -1i32
  unsafe {
    r = proc_pidinfo(pid, flavor, 0u64, 0usize as *mut u8, 0i32)
  }
  r
}

pub fn rt_get_euid() -> u32 {
  let mut u: u32 = 0u32
  unsafe {
    u = geteuid()
  }
  u
}

pub fn rt_tty_winsize(fd: i32, out_ws: &mut [u8]) -> i32 {
  if fd < 0i32 || out_ws.len() < 8usize {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    // macOS ARM64 TIOCGWINSZ = 0x40087468 = 1074295912
    rc = __ioctl(fd, 1074295912u64, &mut out_ws[0usize] as *mut u8)
  }
  rc
}

pub fn rt_tty_tcgetattr(fd: i32, out: &mut [u8]) -> i32 {
  if fd < 0i32 || out.len() < 72usize {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = tcgetattr(fd, &mut out[0usize] as *mut u8)
  }
  rc
}

pub fn rt_tty_tcsetattr(fd: i32, opt: i32, in_buf: &[u8]) -> i32 {
  if fd < 0i32 || in_buf.len() < 72usize {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = tcsetattr(fd, opt, &in_buf[0usize] as *u8)
  }
  rc
}

pub fn rt_proc_setrlimit(resource: i32, cur: u64, max_val: u64) -> i32 {
  let mut rlim = tensor<u64>[2usize](0u64)
  rlim[0usize] = cur
  rlim[1usize] = max_val
  let mut rc: i32 = -1i32
  unsafe {
    rc = setrlimit(resource, &rlim[0usize] as *u64)
  }
  rc
}

// Applies a macOS Seatbelt profile string (bytes, no embedded NULs) to the current process.
// Always frees any kernel-allocated error buffer before returning.
pub fn rt_macos_sandbox_init(profile: &[u8]) -> i32 {
  let n: usize = profile.len()
  if n == 0usize || n > 65536usize {
    return -1i32
  }
  let mut k = tensor<u8>[n + 1usize](0u8)
  for i in 0usize..n {
    if profile[i] == 0u8 {
      return -1i32
    }
    k[i] = profile[i]
  }
  k[n] = 0u8
  let mut err_slot = tensor<usize>[1usize](0usize)
  let mut rc: i32 = -1i32
  unsafe {
    rc = sandbox_init(&k[0usize] as *u8, 0u64, &mut err_slot[0usize] as *mut *mut u8)
    if rc != 0i32 && err_slot[0usize] != 0usize {
      sandbox_free_error(err_slot[0usize] as *mut u8)
    }
  }
  rc
}
