// Audited OS-boundary adapters for environment variables, monotonic time,
// sleep, and OS CSPRNG bytes (macOS / POSIX libSystem).
//
// Replaces unguarded extern "C" calls in std/env.ph and apps/{phase_lb,phase_smoke,phase_hist}.
// Every extern "C" call is strictly confined to explicit `unsafe { ... }` blocks.
// Public signatures expose zero raw pointers (only slices and scalar values).

extern "C" {
  fn getenv(name: *u8) -> *u8;
  fn setenv(name: *u8, value: *u8, overwrite: i32) -> i32;
  fn unsetenv(name: *u8) -> i32;
  fn strlen(s: *u8) -> usize;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
  fn clock_gettime(clk_id: i32, tp: *mut i64) -> i32;
  fn time(tloc: *mut i64) -> i64;
  fn localtime_r(clock: *i64, result: *mut u8) -> *mut u8;
  fn strftime(buf: *mut u8, maxsize: usize, format: *u8, timeptr: *u8) -> usize;
  fn strerror(errnum: i32) -> *u8;
  fn getpwuid(uid: u32) -> *u8;
  fn getgrgid(gid: u32) -> *u8;
  fn usleep(usec: u32) -> i32;
  fn arc4random_buf(buf: *mut u8, nbytes: usize) -> ();
  fn sysctlbyname(name: *u8, oldp: *mut u8, oldlenp: *mut usize, newp: *u8, newlen: usize) -> i32;
  fn mach_host_self() -> u32;
  fn host_statistics64(host: u32, flavor: i32, info_out: *mut u8, count: *mut u32) -> i32;
  fn task_self_trap() -> u32;
  fn host_processor_info(host: u32, flavor: i32, out_proc_count: *mut u32, out_info: *mut usize, out_info_cnt: *mut u32) -> i32;
  fn vm_deallocate(target_task: u32, address: usize, size: usize) -> i32;
  fn sysctl(name: *i32, namelen: u32, oldp: *mut u8, oldlenp: *mut usize, newp: *u8, newlen: usize) -> i32;
  fn getloadavg(loadavg: *mut f64, nelem: i32) -> i32;
  fn mach_timebase_info(info: *mut u32) -> i32;
  fn gethostname(name: *mut u8, namelen: usize) -> i32;
  fn nanosleep(req: *u8, rem: *mut u8) -> i32;
  fn task_set_special_port(task: u32, which_port: i32, special_port: u32) -> i32;
}

const RT_CLOCK_REALTIME: i32 = 0i32;
const RT_CLOCK_MONOTONIC: i32 = 6i32;
const RT_MAX_ENV_KEY: usize = 4096usize;
const RT_MAX_ENV_VAL: usize = 65536usize;

fn copy_cstr_key_ok_str(name: str, dst: &mut [u8]) -> bool {
  let n: usize = name.len()
  if n == 0usize || n > RT_MAX_ENV_KEY || dst.len() < n + 1usize {
    return false
  }
  for i in 0usize..n {
    let b: u8 = str_byte(name, i)
    if b == 0u8 || b == 61u8 {
      return false
    }
    dst[i] = b
  }
  dst[n] = 0u8
  true
}

fn copy_cstr_key_ok_bytes(name: &[u8], dst: &mut [u8]) -> bool {
  let n: usize = name.len()
  if n == 0usize || n > RT_MAX_ENV_KEY || dst.len() < n + 1usize {
    return false
  }
  for i in 0usize..n {
    let b: u8 = name[i]
    if b == 0u8 || b == 61u8 {
      return false
    }
    dst[i] = b
  }
  dst[n] = 0u8
  true
}

fn copy_cstr_val_ok_bytes(val: &[u8], dst: &mut [u8]) -> bool {
  let n: usize = val.len()
  if n > RT_MAX_ENV_VAL || dst.len() < n + 1usize {
    return false
  }
  for i in 0usize..n {
    let b: u8 = val[i]
    if b == 0u8 {
      return false
    }
    dst[i] = b
  }
  dst[n] = 0u8
  true
}

fn copy_cstr_val_ok_str(val: str, dst: &mut [u8]) -> bool {
  let n: usize = val.len()
  if n > RT_MAX_ENV_VAL || dst.len() < n + 1usize {
    return false
  }
  for i in 0usize..n {
    let b: u8 = str_byte(val, i)
    if b == 0u8 {
      return false
    }
    dst[i] = b
  }
  dst[n] = 0u8
  true
}

// Returns true iff `name` exists in the environment with a non-empty value.
pub fn rt_env_is_nonempty(name: str) -> bool {
  let n: usize = name.len()
  if n == 0usize || n > RT_MAX_ENV_KEY {
    return false
  }
  let mut k = tensor<u8>[4097usize](0u8)
  if !copy_cstr_key_ok_str(name, k.as_flat_mut()) {
    return false
  }
  let mut vlen: usize = 0usize
  let mut found: bool = false
  unsafe {
    let v: *u8 = getenv(&k[0usize] as *u8)
    if (v as usize) != 0usize {
      found = true
      vlen = strlen(v)
    }
  }
  found && vlen > 0usize
}

// Returns true iff byte-slice `name` exists in the environment with a non-empty value.
pub fn rt_env_is_nonempty_bytes(name: &[u8]) -> bool {
  let n: usize = name.len()
  if n == 0usize || n > RT_MAX_ENV_KEY {
    return false
  }
  let mut k = tensor<u8>[4097usize](0u8)
  if !copy_cstr_key_ok_bytes(name, k.as_flat_mut()) {
    return false
  }
  let mut vlen: usize = 0usize
  let mut found: bool = false
  unsafe {
    let v: *u8 = getenv(&k[0usize] as *u8)
    if (v as usize) != 0usize {
      found = true
      vlen = strlen(v)
    }
  }
  found && vlen > 0usize
}

// Copies value of `name` into `out` (truncated to `out.len()` if longer).
// Returns -1 if unset or invalid name; otherwise returns copied byte count.
pub fn rt_env_get_bytes(name: str, out: &mut [u8]) -> i64 {
  let n: usize = name.len()
  if n == 0usize || n > RT_MAX_ENV_KEY {
    return -1i64
  }
  let mut k = tensor<u8>[4097usize](0u8)
  if !copy_cstr_key_ok_str(name, k.as_flat_mut()) {
    return -1i64
  }
  let mut vlen: usize = 0usize
  let mut copy_n: usize = 0usize
  let mut found: bool = false
  unsafe {
    let v: *u8 = getenv(&k[0usize] as *u8)
    if (v as usize) != 0usize {
      found = true
      vlen = strlen(v)
      copy_n = vlen
      if copy_n > out.len() {
        copy_n = out.len()
      }
      if copy_n > 0usize {
        let _m: *mut u8 = memcpy(&mut out[0usize] as *mut u8, v, copy_n)
      }
    }
  }
  if !found {
    return -1i64
  }
  copy_n as i64
}

// Copies value of byte-slice `name` into `out` (truncated to `out.len()` if longer).
// Returns -1 if unset or invalid name; otherwise returns copied byte count.
pub fn rt_env_get_bytes_key(name: &[u8], out: &mut [u8]) -> i64 {
  let n: usize = name.len()
  if n == 0usize || n > RT_MAX_ENV_KEY {
    return -1i64
  }
  let mut k = tensor<u8>[4097usize](0u8)
  if !copy_cstr_key_ok_bytes(name, k.as_flat_mut()) {
    return -1i64
  }
  let mut vlen: usize = 0usize
  let mut copy_n: usize = 0usize
  let mut found: bool = false
  unsafe {
    let v: *u8 = getenv(&k[0usize] as *u8)
    if (v as usize) != 0usize {
      found = true
      vlen = strlen(v)
      copy_n = vlen
      if copy_n > out.len() {
        copy_n = out.len()
      }
      if copy_n > 0usize {
        let _m: *mut u8 = memcpy(&mut out[0usize] as *mut u8, v, copy_n)
      }
    }
  }
  if !found {
    return -1i64
  }
  copy_n as i64
}

// Sets environment variable `name` = `val` (overwrite=1). Returns 0 on success, -1 on error.
pub fn rt_env_set(name: str, val: str) -> i32 {
  let mut k = tensor<u8>[4097usize](0u8)
  if !copy_cstr_key_ok_str(name, k.as_flat_mut()) {
    return -1i32
  }
  let vn: usize = val.len()
  if vn > RT_MAX_ENV_VAL {
    return -1i32
  }
  let mut v = tensor<u8>[vn + 1usize](0u8)
  if !copy_cstr_val_ok_str(val, v.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = setenv(&k[0usize] as *u8, &v[0usize] as *u8, 1i32)
  }
  rc
}

// Sets environment variable from byte slices (overwrite=1). Returns 0 on success, -1 on error.
pub fn rt_env_set_bytes(name: &[u8], val: &[u8]) -> i32 {
  let mut k = tensor<u8>[4097usize](0u8)
  if !copy_cstr_key_ok_bytes(name, k.as_flat_mut()) {
    return -1i32
  }
  let vn: usize = val.len()
  if vn > RT_MAX_ENV_VAL {
    return -1i32
  }
  let mut v = tensor<u8>[vn + 1usize](0u8)
  if !copy_cstr_val_ok_bytes(val, v.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = setenv(&k[0usize] as *u8, &v[0usize] as *u8, 1i32)
  }
  rc
}

// Unsets environment variable `name`. Returns 0 on success, -1 on error.
pub fn rt_env_unset(name: str) -> i32 {
  let mut k = tensor<u8>[4097usize](0u8)
  if !copy_cstr_key_ok_str(name, k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = unsetenv(&k[0usize] as *u8)
  }
  rc
}

// Returns CLOCK_MONOTONIC timestamp in nanoseconds, or -1 on error.
pub fn rt_monotonic_ns() -> i64 {
  let mut ts = tensor<i64>[2usize](0i64)
  let mut rc: i32 = -1i32
  unsafe {
    rc = clock_gettime(RT_CLOCK_MONOTONIC, &mut ts[0usize] as *mut i64)
  }
  if rc != 0i32 {
    return -1i64
  }
  ts[0usize] * 1000000000i64 + ts[1usize]
}

// Writes CLOCK_REALTIME (sec, nsec) into out[0..2]. Returns 0 on success, -1 on error.
pub fn rt_realtime_sec_nsec(out: &mut [i64]) -> i32 {
  if out.len() < 2usize {
    return -1i32
  }
  let mut ts = tensor<i64>[2usize](0i64)
  let mut rc: i32 = -1i32
  unsafe {
    rc = clock_gettime(RT_CLOCK_REALTIME, &mut ts[0usize] as *mut i64)
  }
  if rc != 0i32 {
    return -1i32
  }
  out[0usize] = ts[0usize]
  out[1usize] = ts[1usize]
  0i32
}

// Returns current Unix epoch time in seconds via POSIX time(NULL), or -1 on error.
pub fn rt_wall_time_sec() -> i64 {
  let mut t = tensor<i64>[1usize](0i64)
  let mut sec: i64 = -1i64
  unsafe {
    sec = time(&mut t[0usize] as *mut i64)
  }
  sec
}

// Sleeps for `us` microseconds. Returns 0 on success, -1 on error.
pub fn rt_sleep_us(us: u32) -> i32 {
  let mut rc: i32 = -1i32
  unsafe {
    rc = usleep(us)
  }
  rc
}

// Fills the first `len` bytes of `out` with cryptographically secure OS random bytes (arc4random_buf).
// Returns 0 on success, -1 if `len > out.len()`.
pub fn rt_csprng_fill_len(out: &mut [u8], len: usize) -> i32 {
  if len > out.len() {
    return -1i32
  }
  if len == 0usize {
    return 0i32
  }
  unsafe {
    arc4random_buf(&mut out[0usize] as *mut u8, len)
  }
  0i32
}

// Fills `out` with cryptographically secure OS random bytes (arc4random_buf).
// Returns 0 on success.
pub fn rt_csprng_fill(out: &mut [u8]) -> i32 {
  rt_csprng_fill_len(out, out.len())
}

// Queries macOS sysctlbyname(name, out, &len, NULL, 0). Returns copied byte count (>= 0) or -1 on error.
pub fn rt_sysctl_byname_bytes(name: &[u8], out: &mut [u8]) -> i64 {
  let nlen: usize = name.len()
  if nlen == 0usize || nlen > 256usize || out.len() == 0usize {
    return -1i64
  }
  let mut kbuf = tensor<u8>[257usize](0u8)
  for i in 0usize..nlen {
    if name[i] == 0u8 { return -1i64 }
    kbuf[i] = name[i]
  }
  kbuf[nlen] = 0u8
  let mut olen = tensor<usize>[1usize](0usize)
  olen[0usize] = out.len()
  let mut rc: i32 = -1i32
  unsafe {
    rc = sysctlbyname(&kbuf[0usize] as *u8, &mut out[0usize] as *mut u8, &mut olen[0usize] as *mut usize, 0usize as *u8, 0usize)
  }
  if rc != 0i32 { return -1i64 }
  let got: usize = olen[0usize]
  if got > out.len() { return -2i64 }
  got as i64
}

// Calls macOS host_statistics64(mach_host_self(), HOST_VM_INFO64=4, out_buf, &count).
// Requires out_buf.len() >= 160 bytes (returns word count copied or -1 on error).
pub fn rt_mach_vm_stats64(out_buf: &mut [u8]) -> i32 {
  if out_buf.len() < 160usize {
    return -1i32
  }
  let mut cnt = tensor<u32>[1usize](0u32)
  cnt[0usize] = (out_buf.len() / 4usize) as u32
  let mut rc: i32 = -1i32
  unsafe {
    let host: u32 = mach_host_self()
    rc = host_statistics64(host, 4i32, &mut out_buf[0usize] as *mut u8, &mut cnt[0usize] as *mut u32)
  }
  if rc != 0i32 { return -1i32 }
  cnt[0usize] as i32
}

fn rt_read_i32_le_env(buf: &[u8], off: usize) -> i32 {
  let v: u32 = (buf[off] as u32)
    | ((buf[off + 1usize] as u32) << 8u32)
    | ((buf[off + 2usize] as u32) << 16u32)
    | ((buf[off + 3usize] as u32) << 24u32)
  v as i32
}

// Breaks `epoch_sec` into local calendar fields (macOS ARM64 struct tm, 56 bytes):
// [0]=sec, [1]=min, [2]=hour, [3]=mday, [4]=mon (0..11), [5]=year-1900, [6]=wday, [7]=yday, [8]=isdst.
// Returns 0 on success, -1 on error or short `out_fields`.
pub fn rt_localtime_fields(epoch_sec: i64, out_fields: &mut [i32]) -> i32 {
  if out_fields.len() < 9usize {
    return -1i32
  }
  let mut clk = tensor<i64>[1usize](epoch_sec)
  let mut tm = tensor<u8>[56usize](0u8)
  let mut ok: bool = false
  unsafe {
    let p: *mut u8 = localtime_r(&clk[0usize] as *i64, &mut tm[0usize] as *mut u8)
    ok = (p as usize) != 0usize
  }
  if !ok {
    return -1i32
  }
  let s: &[u8] = tm.as_flat()
  for i in 0usize..9usize {
    out_fields[i] = rt_read_i32_le_env(s, i * 4usize)
  }
  0i32
}

// Formats `epoch_sec` in local timezone using strftime(3) and `fmt`.
// Returns bytes written (> 0), or -1 on invalid input/error/overflow.
pub fn rt_strftime_local(epoch_sec: i64, fmt: &[u8], out: &mut [u8]) -> i64 {
  let flen: usize = fmt.len()
  if flen == 0usize || flen >= 4096usize || out.len() == 0usize {
    return -1i64
  }
  let mut kfmt = tensor<u8>[4096usize](0u8)
  for i in 0usize..flen {
    if fmt[i] == 0u8 {
      return -1i64
    }
    kfmt[i] = fmt[i]
  }
  kfmt[flen] = 0u8
  let mut clk = tensor<i64>[1usize](epoch_sec)
  let mut tm = tensor<u8>[56usize](0u8)
  let mut n: usize = 0usize
  let mut ok: bool = false
  unsafe {
    let p: *mut u8 = localtime_r(&clk[0usize] as *i64, &mut tm[0usize] as *mut u8)
    if (p as usize) != 0usize {
      ok = true
      n = strftime(&mut out[0usize] as *mut u8, out.len(), &kfmt[0usize] as *u8, &tm[0usize] as *u8)
    }
  }
  if !ok || n == 0usize || n > out.len() {
    return -1i64
  }
  n as i64
}

// Copies POSIX strerror(errnum) into `out`.
// Returns copied byte count (>= 0), -2 if `out` is too small (no truncation), or -1 on error.
pub fn rt_strerror_bytes(errnum: i32, out: &mut [u8]) -> i64 {
  if out.len() == 0usize {
    return -1i64
  }
  let mut n: usize = 0usize
  let mut found: bool = false
  let mut too_small: bool = false
  unsafe {
    let p: *u8 = strerror(errnum)
    if (p as usize) != 0usize {
      found = true
      n = strlen(p)
      if n > out.len() {
        too_small = true
      } else if n > 0usize {
        let _m: *mut u8 = memcpy(&mut out[0usize] as *mut u8, p, n)
      }
    }
  }
  if !found {
    return -1i64
  }
  if too_small {
    return -2i64
  }
  n as i64
}

// Looks up username for `uid` via getpwuid(3) (macOS ARM64 struct passwd: pw_name at offset 0).
// Returns byte length (> 0), -1 if not found, or -2 if `out` is too small (no truncation).
pub fn rt_user_name_by_uid(uid: u32, out: &mut [u8]) -> i64 {
  if out.len() == 0usize {
    return -1i64
  }
  let mut pbox = tensor<u64>[1usize](0u64)
  let mut n: usize = 0usize
  let mut found: bool = false
  let mut too_small: bool = false
  unsafe {
    let pw: *u8 = getpwuid(uid)
    if (pw as usize) != 0usize {
      let _m1: *mut u8 = memcpy(&mut pbox[0usize] as *mut u8, pw, 8usize)
      let np: u64 = pbox[0usize]
      if np != 0u64 {
        found = true
        let name_ptr: *u8 = np as *u8
        n = strlen(name_ptr)
        if n > out.len() {
          too_small = true
        } else if n > 0usize {
          let _m2: *mut u8 = memcpy(&mut out[0usize] as *mut u8, name_ptr, n)
        }
      }
    }
  }
  if !found || n == 0usize {
    return -1i64
  }
  if too_small {
    return -2i64
  }
  n as i64
}

// Looks up group name for `gid` via getgrgid(3) (macOS ARM64 struct group: gr_name at offset 0).
// Returns byte length (> 0), -1 if not found, or -2 if `out` is too small (no truncation).
pub fn rt_group_name_by_gid(gid: u32, out: &mut [u8]) -> i64 {
  if out.len() == 0usize {
    return -1i64
  }
  let mut pbox = tensor<u64>[1usize](0u64)
  let mut n: usize = 0usize
  let mut found: bool = false
  let mut too_small: bool = false
  unsafe {
    let gr: *u8 = getgrgid(gid)
    if (gr as usize) != 0usize {
      let _m1: *mut u8 = memcpy(&mut pbox[0usize] as *mut u8, gr, 8usize)
      let np: u64 = pbox[0usize]
      if np != 0u64 {
        found = true
        let name_ptr: *u8 = np as *u8
        n = strlen(name_ptr)
        if n > out.len() {
          too_small = true
        } else if n > 0usize {
          let _m2: *mut u8 = memcpy(&mut out[0usize] as *mut u8, name_ptr, n)
        }
      }
    }
  }
  if !found || n == 0usize {
    return -1i64
  }
  if too_small {
    return -2i64
  }
  n as i64
}

// Samples per-CPU Mach CPU load ticks into `out_ticks` (4 u32 words per CPU: user, sys, idle, nice).
// Always calls vm_deallocate on the Mach-allocated info buffer. Returns CPU count (>= 0) or -1.
pub fn rt_cpu_ticks_sample(out_ticks: &mut [u32]) -> i32 {
  if out_ticks.len() < 4usize {
    return -1i32
  }
  let mut ncpu_b = tensor<u32>[1usize](0u32)
  let mut ptr_b = tensor<usize>[1usize](0usize)
  let mut cnt_b = tensor<u32>[1usize](0u32)
  let mut kr: i32 = -1i32
  let mut copied_cpus: i32 = -1i32
  unsafe {
    let host: u32 = mach_host_self()
    kr = host_processor_info(
      host,
      2i32,
      &mut ncpu_b[0usize] as *mut u32,
      &mut ptr_b[0usize] as *mut usize,
      &mut cnt_b[0usize] as *mut u32
    )
    if kr == 0i32 && ptr_b[0usize] != 0usize {
      let c_words: usize = cnt_b[0usize] as usize
      let cbytes: usize = c_words * 4usize
      let max_cpus_out: usize = out_ticks.len() / 4usize
      let max_cpus_in: usize = c_words / 4usize
      let mut nc: usize = ncpu_b[0usize] as usize
      if nc > max_cpus_out { nc = max_cpus_out }
      if nc > max_cpus_in { nc = max_cpus_in }
      if nc > 0usize {
        let _m: *mut u8 = memcpy(&mut out_ticks[0usize] as *mut u8, ptr_b[0usize] as *u8, nc * 16usize)
      }
      let _vd: i32 = vm_deallocate(task_self_trap(), ptr_b[0usize], cbytes)
      copied_cpus = nc as i32
    }
  }
  copied_cpus
}

// Queries sysctl(mib, oldp, &len, NULL, 0). If `out.len() == 0`, returns required byte count.
pub fn rt_sysctl_mib_bytes(mib: &[i32], out: &mut [u8]) -> i64 {
  if mib.len() == 0usize || mib.len() > 8usize {
    return -1i64
  }
  let mut len_box = tensor<usize>[1usize](out.len())
  let mut rc: i32 = -1i32
  unsafe {
    let null_p: *u8 = 0usize as *u8
    if out.len() == 0usize {
      len_box[0usize] = 0usize
      rc = sysctl(&mib[0usize] as *i32, mib.len() as u32, 0usize as *mut u8, &mut len_box[0usize] as *mut usize, null_p, 0usize)
    } else {
      rc = sysctl(&mib[0usize] as *i32, mib.len() as u32, &mut out[0usize] as *mut u8, &mut len_box[0usize] as *mut usize, null_p, 0usize)
    }
  }
  if rc != 0i32 {
    return -1i64
  }
  len_box[0usize] as i64
}

pub fn rt_loadavg_f64(out: &mut [f64]) -> i32 {
  if out.len() == 0usize || out.len() > 3usize {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = getloadavg(&mut out[0usize] as *mut f64, out.len() as i32)
  }
  rc
}

pub fn rt_mach_timebase(out: &mut [u32]) -> i32 {
  if out.len() < 2usize {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = mach_timebase_info(&mut out[0usize] as *mut u32)
  }
  rc
}

pub fn rt_hostname_bytes(out: &mut [u8]) -> i32 {
  if out.len() < 2usize {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = gethostname(&mut out[0usize] as *mut u8, out.len() - 1usize)
  }
  rc
}

pub fn rt_unix_time_secs() -> i64 {
  let mut t: i64 = 0i64
  unsafe {
    t = time(0usize as *mut i64)
  }
  t
}

pub fn rt_sleep_ns(secs: i64, nsecs: i64) -> i32 {
  if secs < 0i64 || nsecs < 0i64 || nsecs >= 1000000000i64 {
    return -1i32
  }
  let mut ts = tensor<i64>[2usize](0i64)
  ts[0usize] = secs
  ts[1usize] = nsecs
  let mut rc: i32 = -1i32
  unsafe {
    rc = nanosleep(&ts[0usize] as *u8, 0usize as *mut u8)
  }
  rc
}

// Drops the calling task's Mach bootstrap port (TASK_BOOTSTRAP_PORT = 4) to isolate from launchd/mDNS.
pub fn rt_macos_drop_bootstrap_port() -> i32 {
  let mut rc: i32 = -1i32
  unsafe {
    rc = task_set_special_port(task_self_trap(), 4i32, 0u32)
  }
  rc
}
