// std/core/rt_abi.ph: Freestanding pure-Phase C-ABI core runtime.
// Links directly in place of runtime/phase_rt.c whenever a compiled program
// only references core runtime symbols (0 unsafe blocks, 0 C stdio,
// 0 C stdlib allocation, 0 runtime/phase_rt.c code).
//
// Minimal OS syscall boundary (13 non-variadic POSIX/libSystem declarations):
//   write, read, _exit, clock_gettime, sysconf, memcpy, _NSGetArgc, _NSGetArgv,
//   open, close, lseek, isatty, atexit
// (_NSGetArgc/_NSGetArgv are Darwin-only; codegen gates phase_cli_arg_* to macOS
// and -ffunction-sections/--gc-sections drops them when unused on Linux.)

extern "C" {
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
  fn read(fd: i32, buf: *mut u8, nbyte: usize) -> i64;
  fn _exit(status: i32);
  fn clock_gettime(clk_id: i32, tp: *mut u8) -> i32;
  fn sysconf(name: i32) -> i64;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
  fn _NSGetArgc() -> *i32;
  fn _NSGetArgv() -> *u8;
  fn open(path: *u8, flags: i32) -> i32;
  fn close(fd: i32) -> i32;
  fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
  fn creat(path: *u8, mode: i32) -> i32;
  fn isatty(fd: i32) -> i32;
  fn atexit(call: *u8) -> i32;
  fn aligned_alloc(align: usize, size: usize) -> *mut u8;
  fn free(ptr: *mut u8);
}

const ABI_I64_MAX_U: usize = 9223372036854775807usize
const ABI_ERR_NULL: i64 = -2i64
const ABI_ERR_LEN: i64 = -3i64
const ABI_ERR_EOF: i64 = -1i64
const ABI_ERR_IO: i64 = -7i64

// The room for typed input: where the next byte is, where the bytes end, whether what wasn't used
// can be given back, 8 spare bytes, then the bytes themselves. The compiler's
// STDIN_ROOM_BYTES is the sum of the two sizes.
const ABI_IN_POS: usize = 0usize
const ABI_IN_END: usize = 8usize
const ABI_IN_MODE: usize = 16usize
const ABI_IN_BYTES: usize = 32usize
const ABI_IN_CAP: usize = 65536usize
// Smaller reads than this go through the room, bigger ones straight to where they're wanted.
const ABI_IN_SMALL: usize = 4096usize
const ABI_IN_CAN_GO_BACK: usize = 1usize
const ABI_IN_ONE_WAY: usize = 2usize
const ABI_SEEK_CUR: i32 = 1i32

const ABI_DARWIN_CLK_MONO: i32 = 6i32
const ABI_LINUX_CLK_MONO: i32 = 1i32
const ABI_DARWIN_SC_PAGESIZE: i32 = 29i32
const ABI_LINUX_SC_PAGESIZE: i32 = 30i32
const ABI_DARWIN_SC_NCPU: i32 = 58i32
const ABI_LINUX_SC_NCPU: i32 = 84i32
const ABI_LINUX_SC_DCACHE_LINESIZE: i32 = 190i32

fn abi_is_linux() -> bool {
  sysconf(ABI_LINUX_SC_NCPU) >= 1i64 && sysconf(ABI_LINUX_SC_PAGESIZE) >= 1i64
}

fn abi_write_all(fd: i32, data: *u8, data_len: usize) -> i64 {
  if data_len > 0usize && (data as usize) == 0usize {
    return ABI_ERR_NULL
  }
  if data_len > ABI_I64_MAX_U {
    return ABI_ERR_LEN
  }
  if data_len == 0usize {
    return 0i64
  }
  let base = data as usize
  let mut written: usize = 0usize
  while written < data_len {
    let rem = data_len - written
    let cur = (base + written) as *u8
    let w = write(fd, cur, rem)
    if w <= 0i64 {
      return ABI_ERR_IO
    }
    let wn = w as usize
    if wn > rem {
      return ABI_ERR_IO
    }
    written += wn
  }
  written as i64
}

fn abi_write_cstr_fd(fd: i32, p: *u8, max_len: usize) {
  let addr = p as usize
  if addr == 0usize {
    return
  }
  let mut chunk: [u8; 64] = [0u8; 64]
  let mut one: [u8; 1] = [0u8; 1]
  let mut cpos: usize = 0usize
  let mut i: usize = 0usize
  while i < max_len {
    let src = (addr + i) as *u8
    let _ = memcpy(&mut one[0] as *mut u8, src, 1usize)
    let b = one[0]
    if b == 0u8 {
      break
    }
    if cpos < 64usize {
      chunk[cpos] = b
      cpos += 1usize
    }
    if cpos == 64usize {
      let _ = abi_write_all(fd, &chunk[0] as *u8, cpos)
      cpos = 0usize
    }
    i += 1usize
  }
  if cpos > 0usize {
    let _ = abi_write_all(fd, &chunk[0] as *u8, cpos)
  }
}

fn abi_fmt_u64_buf(out: &mut [u8], val: u64) -> usize {
  let mut tmp: [u8; 20] = [0u8; 20]
  let mut n: usize = 0usize
  let mut cur = val
  if cur == 0u64 {
    tmp[0] = 48u8
    n = 1usize
  } else {
    while cur > 0u64 && n < 20usize {
      let d = (cur % 10u64) as u8
      tmp[n] = 48u8 + d
      n += 1usize
      cur /= 10u64
    }
  }
  let mut i: usize = 0usize
  while i < n && i < out.len {
    let src_idx = n - 1usize - i
    if src_idx < 20usize {
      out[i] = tmp[src_idx]
    }
    i += 1usize
  }
  i
}

fn abi_write_i64_fd(fd: i32, val: i64, newline: bool) {
  let mut buf: [u8; 24] = [0u8; 24]
  let mut pos: usize = 0usize
  let mag = if val < 0i64 {
    buf[0] = 45u8
    pos = 1usize
    wrapping_sub(0u64, val as u64)
  } else {
    val as u64
  }
  let mut digs: [u8; 20] = [0u8; 20]
  let n = abi_fmt_u64_buf(&mut digs, mag)
  let mut i: usize = 0usize
  while i < n && pos < 23usize {
    if i < 20usize {
      buf[pos] = digs[i]
      pos += 1usize
    }
    i += 1usize
  }
  if newline && pos < 24usize {
    buf[pos] = 10u8
    pos += 1usize
  }
  let _ = abi_write_all(fd, &buf[0] as *u8, pos)
}

fn abi_read_le_i64(buf: &[u8], off: usize) -> i64 {
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < 8usize {
    let idx = off + i
    if idx < buf.len {
      v = v | ((buf[idx] as u64) << ((i * 8usize) as u64))
    }
    i += 1usize
  }
  v as i64
}

fn abi_read_le_i32(buf: &[u8], off: usize) -> i32 {
  let mut v: u32 = 0u32
  let mut i: usize = 0usize
  while i < 4usize {
    let idx = off + i
    if idx < buf.len {
      v = v | ((buf[idx] as u32) << ((i * 8usize) as u32))
    }
    i += 1usize
  }
  v as i32
}

fn abi_splitmix64_mix(z_in: u64) -> u64 {
  let mut z = wrapping_mul(z_in ^ (z_in >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

pub fn phase_rt_init_args(argc: i32, argv: *u8) {
  let _ = argc
  let _ = argv
}

fn abi_open_proc_cmdline() -> i32 {
  let s = "/proc/self/cmdline"
  let mut p: [u8; 20] = [0u8; 20]
  let mut i: usize = 0usize
  while i < s.len() && i < 19usize {
    p[i] = str_byte(s, i)
    i += 1usize
  }
  open(&p[0] as *u8, 0i32)
}

fn abi_cli_arg_count_linux() -> i64 {
  let fd = abi_open_proc_cmdline()
  if fd < 0i32 {
    return 0i64
  }
  let mut buf: [u8; 512] = [0u8; 512]
  let mut count: i64 = 0i64
  let mut total: usize = 0usize
  let mut last_was_nul: bool = true
  let mut rounds: usize = 0usize
  while rounds < 2048usize {
    let n = read(fd, &mut buf[0] as *mut u8, 512usize)
    if n <= 0i64 {
      break
    }
    let got = n as usize
    let mut i: usize = 0usize
    while i < got {
      if buf[i] == 0u8 {
        count += 1i64
        last_was_nul = true
      } else {
        last_was_nul = false
      }
      i += 1usize
    }
    total += got
    rounds += 1usize
  }
  let _ = close(fd)
  if total > 0usize && !last_was_nul {
    count += 1i64
  }
  count
}

fn abi_cli_arg_bytes_linux(idx: usize, out: *mut u8, out_len: usize) -> i64 {
  if out_len > 0usize && (out as usize) == 0usize {
    return ABI_ERR_NULL
  }
  if out_len > ABI_I64_MAX_U {
    return ABI_ERR_LEN
  }
  let fd = abi_open_proc_cmdline()
  if fd < 0i32 {
    return -1i64
  }
  let mut buf: [u8; 512] = [0u8; 512]
  let mut cur_arg: usize = 0usize
  let mut found: bool = false
  let mut done: bool = false
  let mut copied: usize = 0usize
  let dst_base = out as usize
  let mut rounds: usize = 0usize
  while rounds < 2048usize && !done {
    let n = read(fd, &mut buf[0] as *mut u8, 512usize)
    if n <= 0i64 {
      break
    }
    let got = n as usize
    let mut i: usize = 0usize
    while i < got {
      let b = buf[i]
      if cur_arg == idx {
        found = true
        if b == 0u8 {
          done = true
          break
        }
        if copied < out_len {
          let mut one: [u8; 1] = [b]
          let _ = memcpy((dst_base + copied) as *mut u8, &one[0] as *u8, 1usize)
          copied += 1usize
        }
      } else if b == 0u8 {
        cur_arg += 1usize
      }
      i += 1usize
    }
    rounds += 1usize
  }
  let _ = close(fd)
  if !found {
    return -1i64
  }
  copied as i64
}

fn abi_cli_arg_count_darwin() -> i64 {
  let argc_p = _NSGetArgc()
  if (argc_p as usize) == 0usize {
    return 0i64
  }
  let mut raw: [u8; 4] = [0u8; 4]
  let _ = memcpy(&mut raw[0] as *mut u8, argc_p as *u8, 4usize)
  let argc = abi_read_le_i32(&raw, 0usize)
  if argc <= 0i32 {
    return 0i64
  }
  argc as i64
}

fn abi_cli_arg_bytes_darwin(idx: usize, out: *mut u8, out_len: usize) -> i64 {
  let argc_p = _NSGetArgc()
  let argv_pp = _NSGetArgv()
  if (argc_p as usize) == 0usize || (argv_pp as usize) == 0usize {
    return -1i64
  }
  let mut raw_argc: [u8; 4] = [0u8; 4]
  let _ = memcpy(&mut raw_argc[0] as *mut u8, argc_p as *u8, 4usize)
  let argc = abi_read_le_i32(&raw_argc, 0usize)
  if argc <= 0i32 || idx >= (argc as usize) {
    return -1i64
  }
  let mut raw_argv: [u8; 8] = [0u8; 8]
  let _ = memcpy(&mut raw_argv[0] as *mut u8, argv_pp, 8usize)
  let argv_base = abi_read_le_i64(&raw_argv, 0usize) as usize
  if argv_base == 0usize {
    return -1i64
  }
  let mut raw_arg: [u8; 8] = [0u8; 8]
  let _ = memcpy(&mut raw_arg[0] as *mut u8, (argv_base + idx * 8usize) as *u8, 8usize)
  let arg_addr = abi_read_le_i64(&raw_arg, 0usize) as usize
  if arg_addr == 0usize {
    return -1i64
  }
  if out_len > 0usize && (out as usize) == 0usize {
    return ABI_ERR_NULL
  }
  if out_len > ABI_I64_MAX_U {
    return ABI_ERR_LEN
  }
  let mut one: [u8; 1] = [0u8; 1]
  let mut copied: usize = 0usize
  let dst_base = out as usize
  while copied < out_len {
    let _ = memcpy(&mut one[0] as *mut u8, (arg_addr + copied) as *u8, 1usize)
    if one[0] == 0u8 {
      break
    }
    let _ = memcpy((dst_base + copied) as *mut u8, &one[0] as *u8, 1usize)
    copied += 1usize
  }
  copied as i64
}

pub fn phase_cli_arg_count() -> i64 {
  if abi_is_linux() {
    return abi_cli_arg_count_linux()
  }
  abi_cli_arg_count_darwin()
}

pub fn phase_cli_arg_bytes(idx: usize, out: *mut u8, out_len: usize) -> i64 {
  if abi_is_linux() {
    return abi_cli_arg_bytes_linux(idx, out, out_len)
  }
  abi_cli_arg_bytes_darwin(idx, out, out_len)
}

// Per-thread PRNG state slot; codegen replaces this body with a thread_local global initialized
// to 6364136223846793005 (matching g_phase_tls_rng_state in runtime/phase_rt.c).
pub fn phase_prng_tls_slot() -> *mut u64 {
  0usize as *mut u64
}

pub fn phase_splitmix64(state: *mut u64) -> u64 {
  let addr: usize = state as usize
  if addr == 0usize {
    let msg: str = "phase_splitmix64: NULL state pointer\0"
    let file: str = "std/core/rt_abi.ph\0"
    phase_trap(msg.as_bytes().as_ptr(), file.as_bytes().as_ptr(), 1u32)
  }
  let mut cur: [u64; 1] = [0u64]
  let _ = memcpy(&mut cur[0] as *mut u8, addr as *u8, 8usize)
  let z: u64 = wrapping_add(cur[0], 0x9e3779b97f4a7c15u64)
  cur[0] = z
  let _ = memcpy(addr as *mut u8, &cur[0] as *u8, 8usize)
  abi_splitmix64_mix(z)
}

pub fn phase_prng_tls_seed(seed: u64) {
  let slot: usize = phase_prng_tls_slot() as usize
  if slot != 0usize {
    let v: [u64; 1] = [seed]
    let _ = memcpy(slot as *mut u8, &v[0] as *u8, 8usize)
  }
}

pub fn phase_prng_tls_u64() -> u64 {
  let slot: usize = phase_prng_tls_slot() as usize
  if slot == 0usize {
    return abi_splitmix64_mix(wrapping_add(6364136223846793005u64, 0x9e3779b97f4a7c15u64))
  }
  let mut cur: [u64; 1] = [0u64]
  let _ = memcpy(&mut cur[0] as *mut u8, slot as *u8, 8usize)
  let z: u64 = wrapping_add(cur[0], 0x9e3779b97f4a7c15u64)
  cur[0] = z
  let _ = memcpy(slot as *mut u8, &cur[0] as *u8, 8usize)
  abi_splitmix64_mix(z)
}

pub fn phase_prng_f64(seed: u64, iter: u64) -> f64 {
  let g: u64 = 0x9e3779b97f4a7c15u64
  let mut s = wrapping_add(seed ^ g, g)
  let _ = abi_splitmix64_mix(s)
  s = wrapping_add(s, wrapping_mul(iter, 0xbf58476d1ce4e5b9u64))
  s = wrapping_add(s, g)
  let r = abi_splitmix64_mix(s)
  ((r >> 11u64) as f64) * (1.0 / 9007199254740992.0)
}

pub fn phase_write_stdout_bytes(data: *u8, data_len: usize) -> i64 {
  abi_write_all(1i32, data, data_len)
}

pub fn phase_write_stderr_bytes(data: *u8, data_len: usize) -> i64 {
  abi_write_all(2i32, data, data_len)
}

pub fn phase_stdout_write_byte(b: i64) {
  let buf: [u8; 1] = [(b & 255i64) as u8]
  let _ = abi_write_all(1i32, &buf[0] as *u8, 1usize)
}

pub fn phase_stdout_flush() {}

pub fn phase_stderr_flush() {}

fn abi_write_str_fd(fd: i32, s: str) {
  let n = s.len
  let mut chunk: [u8; 4096] = [0u8; 4096]
  let mut off: usize = 0usize
  while off < n {
    let rem = n - off
    let take = if rem < 4096usize { rem } else { 4096usize }
    let mut i: usize = 0usize
    while i < take {
      if i < 4096usize {
        chunk[i] = str_byte(s, off + i)
      }
      i += 1usize
    }
    let _ = abi_write_all(fd, &chunk[0] as *u8, take)
    off += take
  }
}

pub fn phase_trap(msg: *u8, file: *u8, line: u32) {
  abi_write_str_fd(2i32, "phase runtime trap at ")
  if (file as usize) == 0usize {
    abi_write_str_fd(2i32, "(unknown)")
  } else {
    abi_write_cstr_fd(2i32, file, 1024usize)
  }
  abi_write_str_fd(2i32, ":")
  let mut lbuf: [u8; 20] = [0u8; 20]
  let ln = abi_fmt_u64_buf(&mut lbuf, line as u64)
  if ln > 0usize {
    let _ = abi_write_all(2i32, &lbuf[0] as *u8, ln)
  }
  abi_write_str_fd(2i32, ": ")
  if (msg as usize) == 0usize {
    abi_write_str_fd(2i32, "(null trap message)")
  } else {
    abi_write_cstr_fd(2i32, msg, 1024usize)
  }
  abi_write_str_fd(2i32, "\n")
  phase_stdin_give_back()
  _exit(134i32)
}

// Memory that keeps input read ahead, or 0 for a program that must not read ahead. Phase has no
// variables that outlive a call, so when a program may read ahead the compiler puts another body in
// here that gives real memory (`stdin_room_ir` in phase-codegen).
pub fn phase_stdin_room() -> *mut u8 {
  0usize as *mut u8
}

fn abi_room_get(room: usize, field: usize) -> usize {
  let mut v: [usize; 1] = [0usize]
  let _ = memcpy(&mut v[0] as *mut u8, (room + field) as *u8, 8usize)
  v[0]
}

fn abi_room_set(room: usize, field: usize, val: usize) {
  let v: [usize; 1] = [val]
  let _ = memcpy((room + field) as *mut u8, &v[0] as *u8, 8usize)
}

// Every reader of the typed input takes from the same room, so mixing them keeps each byte in order.
// One read brings what is there now, which may be less than fits, so a typed line or a slow pipe
// never waits for more. Gives the number of bytes, 0 at the end, below 0 when reading failed.
fn abi_stdin_fill(room: usize) -> i64 {
  let first = abi_room_get(room, ABI_IN_MODE) == 0usize
  let before = if first && isatty(0i32) == 0i32 { lseek(0i32, 0i64, ABI_SEEK_CUR) } else { -1i64 }
  let n = read(0i32, (room + ABI_IN_BYTES) as *mut u8, ABI_IN_CAP)
  if n < 0i64 || n > (ABI_IN_CAP as i64) {
    return ABI_ERR_IO
  }
  if n == 0i64 {
    return 0i64
  }
  abi_room_set(room, ABI_IN_POS, 0usize)
  abi_room_set(room, ABI_IN_END, n as usize)
  if first {
    // A file moves on by exactly what was read. Whoever reads it next must find it where this
    // program stopped using it, so what is left over is given back at the end.
    let file = before >= 0i64 && lseek(0i32, 0i64, ABI_SEEK_CUR) - n == before
    if file && atexit(phase_stdin_give_back as *u8) == 0i32 {
      abi_room_set(room, ABI_IN_MODE, ABI_IN_CAN_GO_BACK)
    } else {
      abi_room_set(room, ABI_IN_MODE, ABI_IN_ONE_WAY)
    }
  }
  n
}

// Moves a file back to the first byte nobody used.
pub fn phase_stdin_give_back() {
  let room = phase_stdin_room() as usize
  if room == 0usize || abi_room_get(room, ABI_IN_MODE) != ABI_IN_CAN_GO_BACK {
    return
  }
  let pos = abi_room_get(room, ABI_IN_POS)
  let end = abi_room_get(room, ABI_IN_END)
  if pos < end && lseek(0i32, 0i64 - ((end - pos) as i64), ABI_SEEK_CUR) >= 0i64 {
    abi_room_set(room, ABI_IN_POS, end)
  }
}

pub fn phase_stdin_read_byte() -> i64 {
  let mut one: [u8; 1] = [0u8; 1]
  let room = phase_stdin_room() as usize
  if room == 0usize {
    let n = read(0i32, &mut one[0] as *mut u8, 1usize)
    if n < 0i64 {
      return ABI_ERR_IO
    }
    if n == 0i64 {
      return ABI_ERR_EOF
    }
    return one[0] as i64
  }
  let mut pos = abi_room_get(room, ABI_IN_POS)
  if pos >= abi_room_get(room, ABI_IN_END) {
    let n = abi_stdin_fill(room)
    if n < 0i64 {
      return ABI_ERR_IO
    }
    if n == 0i64 {
      return ABI_ERR_EOF
    }
    pos = 0usize
  }
  let _ = memcpy(&mut one[0] as *mut u8, (room + ABI_IN_BYTES + pos) as *u8, 1usize)
  abi_room_set(room, ABI_IN_POS, pos + 1usize)
  one[0] as i64
}

pub fn phase_read_stdin_bytes(out: *mut u8, out_len: usize) -> i64 {
  if out_len > 0usize && (out as usize) == 0usize {
    return ABI_ERR_NULL
  }
  if out_len > ABI_I64_MAX_U {
    return ABI_ERR_LEN
  }
  if out_len == 0usize {
    return 0i64
  }
  let room = phase_stdin_room() as usize
  if room != 0usize {
    let mut pos = abi_room_get(room, ABI_IN_POS)
    let mut end = abi_room_get(room, ABI_IN_END)
    if pos < end && end - pos < out_len {
      // Too little left. A file is read again from here, so the caller gets as much as it always did.
      phase_stdin_give_back()
      pos = abi_room_get(room, ABI_IN_POS)
    }
    if pos >= end && out_len < ABI_IN_SMALL {
      let got = abi_stdin_fill(room)
      if got <= 0i64 {
        return got
      }
      pos = 0usize
      end = got as usize
    }
    if pos < end {
      let left = end - pos
      let take = if left < out_len { left } else { out_len }
      let _ = memcpy(out, (room + ABI_IN_BYTES + pos) as *u8, take)
      abi_room_set(room, ABI_IN_POS, pos + take)
      return take as i64
    }
  }
  let n = read(0i32, out, out_len)
  if n < 0i64 {
    return ABI_ERR_IO
  }
  if (n as usize) > out_len {
    return ABI_ERR_IO
  }
  n
}

pub fn phase_read_stdin_line(out: *mut u8, out_len: usize) -> i64 {
  if out_len > 0usize && (out as usize) == 0usize {
    return ABI_ERR_NULL
  }
  if out_len > ABI_I64_MAX_U {
    return ABI_ERR_LEN
  }
  let mut stored: usize = 0usize
  let mut saw_any: bool = false
  let mut last: u8 = 0u8
  let base = out as usize
  loop {
    let c = phase_stdin_read_byte()
    if c == ABI_ERR_EOF {
      if !saw_any {
        return ABI_ERR_EOF
      }
      break
    }
    if c < 0i64 {
      return ABI_ERR_IO
    }
    saw_any = true
    if c == 10i64 {
      break
    }
    if stored < out_len {
      let one: [u8; 1] = [c as u8]
      let _ = memcpy((base + stored) as *mut u8, &one[0] as *u8, 1usize)
      last = c as u8
      stored += 1usize
    }
  }
  if stored > 0usize && last == 13u8 {
    stored -= 1usize
  }
  stored as i64
}

pub fn phase_print_str(s: *u8, len: usize) {
  if len < 4096usize && (len == 0usize || (s as usize) != 0usize) {
    // One write, so lines from two programs can't end up inside each other.
    let mut line: [u8; 4096] = [0u8; 4096]
    let _ = memcpy(&mut line[0] as *mut u8, s, len)
    line[len] = 10u8
    let _ = abi_write_all(1i32, &line[0] as *u8, len + 1usize)
    return
  }
  let _ = abi_write_all(1i32, s, len)
  abi_write_str_fd(1i32, "\n")
}

pub fn phase_print_i64(val: i64) {
  abi_write_i64_fd(1i32, val, true)
}

pub fn phase_now_ns() -> i64 {
  let clk = if abi_is_linux() { ABI_LINUX_CLK_MONO } else { ABI_DARWIN_CLK_MONO }
  let mut ts: [u8; 16] = [0u8; 16]
  if clock_gettime(clk, &mut ts[0] as *mut u8) != 0i32 {
    return 0i64
  }
  let sec = abi_read_le_i64(&ts, 0usize)
  let nsec = abi_read_le_i64(&ts, 8usize)
  if sec < 0i64 || nsec < 0i64 || nsec >= 1000000000i64 {
    return 0i64
  }
  ((sec as u64) * 1000000000u64 + (nsec as u64)) as i64
}

pub fn phase_hw_num_cpus() -> i64 {
  let key = if abi_is_linux() { ABI_LINUX_SC_NCPU } else { ABI_DARWIN_SC_NCPU }
  let n = sysconf(key)
  if n < 1i64 {
    return 1i64
  }
  if n > 256i64 {
    return 256i64
  }
  n
}

pub fn phase_hw_cacheline_bytes() -> usize {
  if abi_is_linux() {
    let line = sysconf(ABI_LINUX_SC_DCACHE_LINESIZE)
    if line > 0i64 {
      return line as usize
    }
    return 64usize
  }
  let pg = sysconf(ABI_DARWIN_SC_PAGESIZE)
  if pg >= 16384i64 {
    return 128usize
  }
  64usize
}

pub fn phase_hw_page_bytes() -> usize {
  let key = if abi_is_linux() { ABI_LINUX_SC_PAGESIZE } else { ABI_DARWIN_SC_PAGESIZE }
  let raw = sysconf(key)
  if raw <= 0i64 {
    return 16384usize
  }
  raw as usize
}

fn abi_open_self_cmdline() -> i32 {
  // "/proc/self/cmdline\0" (19 bytes), O_RDONLY = 0
  let path: [u8; 19] = [
    47u8, 112u8, 114u8, 111u8, 99u8, 47u8,
    115u8, 101u8, 108u8, 102u8, 47u8,
    99u8, 109u8, 100u8, 108u8, 105u8, 110u8, 101u8, 0u8
  ]
  open(&path[0] as *u8, 0i32)
}

pub fn phase_cli_arg_count_linux() -> i64 {
  let fd = abi_open_self_cmdline()
  if fd < 0i32 {
    return 0i64
  }
  let mut buf: [u8; 512] = [0u8; 512]
  let mut count: i64 = 0i64
  loop {
    let n = read(fd, &mut buf[0] as *mut u8, 512usize)
    if n <= 0i64 {
      break
    }
    let un = n as usize
    let mut i: usize = 0usize
    while i < un && i < 512usize {
      if buf[i] == 0u8 {
        count += 1i64
      }
      i += 1usize
    }
  }
  let _ = close(fd)
  count
}

pub fn phase_cli_arg_bytes_linux(idx: usize, out: *mut u8, out_len: usize) -> i64 {
  if out_len > 0usize && (out as usize) == 0usize {
    return ABI_ERR_NULL
  }
  if out_len > ABI_I64_MAX_U {
    return ABI_ERR_LEN
  }
  let fd = abi_open_self_cmdline()
  if fd < 0i32 {
    return -1i64
  }
  let mut buf: [u8; 512] = [0u8; 512]
  let mut cur_idx: usize = 0usize
  let mut copied: usize = 0usize
  let mut found: bool = false
  let dst_base = out as usize
  loop {
    let n = read(fd, &mut buf[0] as *mut u8, 512usize)
    if n <= 0i64 {
      break
    }
    let un = n as usize
    let mut i: usize = 0usize
    while i < un && i < 512usize {
      let b = buf[i]
      if cur_idx == idx {
        found = true
        if b == 0u8 {
          let _ = close(fd)
          return copied as i64
        }
        if copied < out_len {
          let _ = memcpy((dst_base + copied) as *mut u8, &buf[i] as *u8, 1usize)
          copied += 1usize
        }
      } else if b == 0u8 {
        cur_idx += 1usize
      }
      i += 1usize
    }
  }
  let _ = close(fd)
  if !found {
    return -1i64
  }
  copied as i64
}

pub fn phase_print_f64(val: f64) {
  let v_local: f64 = val
  let mut bits: u64 = 0u64
  let _ = memcpy(&mut bits as *mut u8, &v_local as *u8, 8usize)
  let sign: u64 = (bits >> 63u64) & 1u64
  let exp_bits: u64 = (bits >> 52u64) & 2047u64
  let frac: u64 = bits & 4503599627370495u64
  let mut buf: [u8; 64] = [0u8; 64]
  let mut pos: usize = 0usize

  if exp_bits == 2047u64 {
    if frac != 0u64 {
      buf[0] = 110u8
      buf[1] = 97u8
      buf[2] = 110u8
      buf[3] = 10u8
      let _ = abi_write_all(1i32, &buf[0] as *u8, 4usize)
      return
    }
    if sign != 0u64 {
      buf[pos] = 45u8
      pos += 1usize
    }
    buf[pos] = 105u8
    buf[pos + 1usize] = 110u8
    buf[pos + 2usize] = 102u8
    buf[pos + 3usize] = 10u8
    let _ = abi_write_all(1i32, &buf[0] as *u8, pos + 4usize)
    return
  }

  if exp_bits == 0u64 && frac == 0u64 {
    if sign != 0u64 {
      buf[pos] = 45u8
      pos += 1usize
    }
    buf[pos] = 48u8
    buf[pos + 1usize] = 10u8
    let _ = abi_write_all(1i32, &buf[0] as *u8, pos + 2usize)
    return
  }

  let mut x: f64 = val
  if sign != 0u64 {
    x = -val
  }
  let mut e10: i32 = 0i32
  if x >= 1e256 { x = x / 1e256; e10 += 256i32 }
  if x >= 1e128 { x = x / 1e128; e10 += 128i32 }
  if x >= 1e64 { x = x / 1e64; e10 += 64i32 }
  if x >= 1e32 { x = x / 1e32; e10 += 32i32 }
  if x >= 1e16 { x = x / 1e16; e10 += 16i32 }
  if x >= 1e8 { x = x / 1e8; e10 += 8i32 }
  if x >= 1e4 { x = x / 1e4; e10 += 4i32 }
  if x >= 1e2 { x = x / 1e2; e10 += 2i32 }
  if x >= 10.0 { x = x / 10.0; e10 += 1i32 }
  if x < 1e-255 { x = x * 1e256; e10 -= 256i32 }
  if x < 1e-127 { x = x * 1e128; e10 -= 128i32 }
  if x < 1e-63 { x = x * 1e64; e10 -= 64i32 }
  if x < 1e-31 { x = x * 1e32; e10 -= 32i32 }
  if x < 1e-15 { x = x * 1e16; e10 -= 16i32 }
  if x < 1e-7 { x = x * 1e8; e10 -= 8i32 }
  if x < 1e-3 { x = x * 1e4; e10 -= 4i32 }
  if x < 1e-1 { x = x * 1e2; e10 -= 2i32 }
  if x < 1.0 { x = x * 10.0; e10 -= 1i32 }
  if x >= 10.0 { x = x / 10.0; e10 += 1i32 }

  let scaled: f64 = x * 100000000000000.0
  let floor_u: u64 = scaled as u64
  let rem: f64 = scaled - (floor_u as f64)
  let mut sig: u64 = floor_u
  if rem > 0.5 || (rem == 0.5 && (floor_u & 1u64) != 0u64) {
    sig += 1u64
  }
  if sig >= 1000000000000000u64 {
    sig = sig / 10u64
    e10 += 1i32
  }

  let mut d: [u8; 15] = [48u8; 15]
  let mut k: usize = 15usize
  let mut tmp: u64 = sig
  while k > 0usize {
    k -= 1usize
    d[k] = (48u64 + (tmp % 10u64)) as u8
    tmp = tmp / 10u64
  }
  let mut last_nz: usize = 14usize
  while last_nz > 0usize && d[last_nz] == 48u8 {
    last_nz -= 1usize
  }

  if sign != 0u64 {
    buf[pos] = 45u8
    pos += 1usize
  }

  if e10 < -4i32 || e10 >= 15i32 {
    buf[pos] = d[0]
    pos += 1usize
    if last_nz > 0usize {
      buf[pos] = 46u8
      pos += 1usize
      let mut i: usize = 1usize
      while i <= last_nz {
        buf[pos] = d[i]
        pos += 1usize
        i += 1usize
      }
    }
    buf[pos] = 101u8
    pos += 1usize
    let mut abs_e: i32 = e10
    if e10 < 0i32 {
      buf[pos] = 45u8
      abs_e = -e10
    } else {
      buf[pos] = 43u8
    }
    pos += 1usize
    if abs_e >= 100i32 {
      buf[pos] = (48i32 + (abs_e / 100i32)) as u8
      pos += 1usize
      abs_e = abs_e % 100i32
    }
    buf[pos] = (48i32 + (abs_e / 10i32)) as u8
    buf[pos + 1usize] = (48i32 + (abs_e % 10i32)) as u8
    pos += 2usize
  } else if e10 >= 0i32 {
    let int_end: usize = e10 as usize
    let mut i: usize = 0usize
    while i <= int_end && i < 15usize {
      buf[pos] = d[i]
      pos += 1usize
      i += 1usize
    }
    if last_nz > int_end {
      buf[pos] = 46u8
      pos += 1usize
      let mut j: usize = int_end + 1usize
      while j <= last_nz && j < 15usize {
        buf[pos] = d[j]
        pos += 1usize
        j += 1usize
      }
    }
  } else {
    buf[pos] = 48u8
    buf[pos + 1usize] = 46u8
    pos += 2usize
    let zeros: usize = ((-e10) - 1i32) as usize
    let mut z: usize = 0usize
    while z < zeros && pos < 60usize {
      buf[pos] = 48u8
      pos += 1usize
      z += 1usize
    }
    let mut i: usize = 0usize
    while i <= last_nz && i < 15usize && pos < 62usize {
      buf[pos] = d[i]
      pos += 1usize
      i += 1usize
    }
  }

  buf[pos] = 10u8
  pos += 1usize
  let _ = abi_write_all(1i32, &buf[0] as *u8, pos)
}

pub fn phase_file_size_bytes(path: *u8, path_len: usize) -> i64 {
  if (path as usize) == 0usize || path_len == 0usize || path_len >= 4096usize {
    return -1i64
  }
  let mut cpath: [u8; 4096] = [0u8; 4096]
  let _ = memcpy(&mut cpath[0] as *mut u8, path, path_len)
  let fd = open(&cpath[0] as *u8, 0i32)
  if fd < 0i32 {
    return -1i64
  }
  let sz = lseek(fd, 0i64, 2i32)
  let _ = close(fd)
  if sz < 0i64 {
    return -1i64
  }
  sz
}

pub fn phase_file_read_u8_at(path: *u8, path_len: usize, offset: i64) -> i64 {
  if (path as usize) == 0usize || path_len == 0usize || path_len >= 4096usize || offset < 0i64 {
    return -1i64
  }
  let mut cpath: [u8; 4096] = [0u8; 4096]
  let _ = memcpy(&mut cpath[0] as *mut u8, path, path_len)
  let fd = open(&cpath[0] as *u8, 0i32)
  if fd < 0i32 {
    return -1i64
  }
  let pos = lseek(fd, offset, 0i32)
  if pos < 0i64 {
    let _ = close(fd)
    return -1i64
  }
  let mut b: [u8; 1] = [0u8; 1]
  let n = read(fd, &mut b[0] as *mut u8, 1usize)
  let _ = close(fd)
  if n != 1i64 {
    return -1i64
  }
  b[0] as i64
}

fn abi_copy_cpath(dst: &mut [u8], path: *u8, path_len: usize) -> i64
  requires dst.len() >= 4096usize
{
  if (path as usize) == 0usize || path_len == 0usize || path_len >= 4096usize {
    return -1i64
  }
  let _ = memcpy(&mut dst[0] as *mut u8, path, path_len)
  let mut i: usize = 0usize
  while i < path_len {
    if dst[i] == 0u8 {
      return -5i64
    }
    i += 1usize
  }
  dst[path_len] = 0u8
  0i64
}

pub fn phase_write_bytes(path: *u8, path_len: usize, data: *u8, data_len: usize) -> i64 {
  if (path as usize) == 0usize || path_len == 0usize || path_len >= 4096usize {
    return -1i64
  }
  if data_len > 0usize && (data as usize) == 0usize {
    return ABI_ERR_NULL
  }
  if data_len > ABI_I64_MAX_U {
    return ABI_ERR_LEN
  }
  let mut cpath: [u8; 4096] = [0u8; 4096]
  let prc = abi_copy_cpath(&mut cpath, path, path_len)
  if prc != 0i64 {
    return prc
  }
  let fd = creat(&cpath[0] as *u8, 438i32)
  if fd < 0i32 {
    return -6i64
  }
  let mut total: usize = 0usize
  while total < data_len {
    let ptr = ((data as usize) + total) as *u8
    let w = write(fd, ptr, data_len - total)
    if w <= 0i64 {
      let _ = close(fd)
      return ABI_ERR_IO
    }
    total += w as usize
  }
  if close(fd) != 0i32 {
    return -8i64
  }
  total as i64
}

pub fn phase_read_bytes(path: *u8, path_len: usize, buf: *mut u8, buf_len: usize) -> i64 {
  if (path as usize) == 0usize || path_len == 0usize || path_len >= 4096usize {
    return -1i64
  }
  if buf_len > 0usize && (buf as usize) == 0usize {
    return ABI_ERR_NULL
  }
  if buf_len > ABI_I64_MAX_U {
    return ABI_ERR_LEN
  }
  let mut cpath: [u8; 4096] = [0u8; 4096]
  let prc = abi_copy_cpath(&mut cpath, path, path_len)
  if prc != 0i64 {
    return prc
  }
  let fd = open(&cpath[0] as *u8, 0i32)
  if fd < 0i32 {
    return -6i64
  }
  if buf_len == 0usize {
    let mut probe: [u8; 1] = [0u8; 1]
    let pr = read(fd, &mut probe[0] as *mut u8, 1usize)
    let crc = close(fd)
    if pr < 0i64 {
      return -6i64
    }
    if crc != 0i32 {
      return -8i64
    }
    return 0i64
  }
  let mut total: usize = 0usize
  while total < buf_len {
    let ptr = ((buf as usize) + total) as *mut u8
    let r = read(fd, ptr, buf_len - total)
    if r < 0i64 {
      let _ = close(fd)
      if total == 0usize {
        return -6i64
      }
      return ABI_ERR_IO
    }
    if r == 0i64 {
      break
    }
    total += r as usize
  }
  if close(fd) != 0i32 {
    return -8i64
  }
  total as i64
}

fn abi_push_usize(buf: &mut [u8], pos: usize, val: usize) -> usize
  requires buf.len() >= 64usize
{
  let mut tmp: [u8; 24] = [0u8; 24]
  let mut n: usize = 0usize
  let mut v: usize = val
  if v == 0usize {
    tmp[0] = 48u8
    n = 1usize
  } else {
    while v > 0usize && n < 24usize {
      tmp[n] = (48usize + (v % 10usize)) as u8
      v = v / 10usize
      n += 1usize
    }
  }
  let mut p: usize = pos
  let mut i: usize = n
  while i > 0usize && p < buf.len() {
    i -= 1usize
    buf[p] = tmp[i]
    p += 1usize
  }
  p
}

pub fn phase_append_bytes_len(
  path: *u8,
  path_len: usize,
  data: *u8,
  data_len: usize,
  write_len: usize
) -> i64 {
  if (path as usize) == 0usize || path_len == 0usize || path_len >= 4096usize {
    return -1i64
  }
  if write_len > 0usize && (data as usize) == 0usize {
    return ABI_ERR_NULL
  }
  if write_len > ABI_I64_MAX_U {
    return ABI_ERR_LEN
  }
  if write_len > data_len {
    return -4i64
  }
  let mut cpath: [u8; 4096] = [0u8; 4096]
  let prc = abi_copy_cpath(&mut cpath, path, path_len)
  if prc != 0i64 {
    return prc
  }
  // O_WRONLY | O_APPEND without O_CREAT (2-arg non-variadic open on Mac & Linux)
  let app_flags: i32 = if abi_is_linux() { 1025i32 } else { 9i32 }
  let mut fd: i32 = open(&cpath[0] as *u8, app_flags)
  if fd < 0i32 {
    fd = creat(&cpath[0] as *u8, 438i32)
  }
  if fd < 0i32 {
    return -6i64
  }
  let mut total: usize = 0usize
  while total < write_len {
    let ptr = ((data as usize) + total) as *u8
    let w = write(fd, ptr, write_len - total)
    if w <= 0i64 {
      let _ = close(fd)
      return ABI_ERR_IO
    }
    total += w as usize
  }
  if close(fd) != 0i32 {
    return -8i64
  }
  total as i64
}

pub fn phase_write_ppm(
  path: *u8,
  path_len: usize,
  width: usize,
  height: usize,
  rgb: *u8,
  rgb_len: usize
) -> i32 {
  if (path as usize) == 0usize || path_len == 0usize || path_len >= 4096usize {
    return -1i32
  }
  if width == 0usize || height == 0usize || (rgb as usize) == 0usize {
    return -2i32
  }
  let size_max: usize = 18446744073709551615usize
  if width > size_max / height {
    return -3i32
  }
  let pixels: usize = width * height
  if pixels > size_max / 3usize {
    return -3i32
  }
  let need: usize = pixels * 3usize
  if rgb_len < need {
    return -4i32
  }
  let mut cpath: [u8; 4096] = [0u8; 4096]
  let prc = abi_copy_cpath(&mut cpath, path, path_len)
  if prc != 0i64 {
    return prc as i32
  }
  let fd = creat(&cpath[0] as *u8, 438i32)
  if fd < 0i32 {
    return -6i32
  }
  let mut hdr: [u8; 64] = [0u8; 64]
  hdr[0] = 80u8
  hdr[1] = 54u8
  hdr[2] = 10u8
  let mut hp: usize = abi_push_usize(&mut hdr, 3usize, width)
  if hp < 64usize { hdr[hp] = 32u8; hp += 1usize }
  hp = abi_push_usize(&mut hdr, hp, height)
  if hp + 5usize <= 64usize {
    hdr[hp] = 10u8
    hdr[hp + 1usize] = 50u8
    hdr[hp + 2usize] = 53u8
    hdr[hp + 3usize] = 53u8
    hdr[hp + 4usize] = 10u8
    hp += 5usize
  }
  let mut htot: usize = 0usize
  while htot < hp {
    let w = write(fd, ((&hdr[0] as *u8) as usize + htot) as *u8, hp - htot)
    if w <= 0i64 {
      let _ = close(fd)
      return -7i32
    }
    htot += w as usize
  }
  let mut total: usize = 0usize
  while total < need {
    let ptr = ((rgb as usize) + total) as *u8
    let w = write(fd, ptr, need - total)
    if w <= 0i64 {
      let _ = close(fd)
      return -8i32
    }
    total += w as usize
  }
  if close(fd) != 0i32 {
    return -8i32
  }
  0i32
}

pub fn phase_par_default_chunks(total: usize, min_items_per_chunk: usize) -> usize {
  if total == 0usize {
    return 0usize
  }
  if total < 256usize {
    return 1usize
  }
  let min_items: usize = if min_items_per_chunk == 0usize { 1usize } else { min_items_per_chunk }
  let max_by_work: usize = (total + min_items - 1usize) / min_items
  let ncpu: i64 = phase_hw_num_cpus()
  let mut nthreads: usize = if ncpu <= 1i64 { 1usize } else if ncpu > 64i64 { 64usize } else { ncpu as usize }
  let mut target: usize = nthreads * 4usize
  if target > 64usize {
    target = 64usize
  }
  if total < target {
    target = total
  }
  if max_by_work < target {
    let mut min_core_chunks: usize = if total >= nthreads * 64usize { nthreads } else { max_by_work }
    if min_core_chunks < 1usize {
      min_core_chunks = 1usize
    }
    target = if max_by_work > min_core_chunks { max_by_work } else { min_core_chunks }
  }
  if target < 1usize {
    target = 1usize
  }
  if target > total {
    target = total
  }
  target
}

const ABI_USIZE_MAX: usize = 18446744073709551615usize
const ABI_CACHELINE_ALIGN: usize = 128usize
const ABI_SLAB_HEADER_BYTES: usize = 128usize
const ABI_SLAB_INITIAL_CAP: usize = 65536usize
const ABI_MAX_SLAB_BYTES: usize = 17179869184usize
const ABI_REGION_RETAIN_MAX_CAP: usize = 4194304usize
const ABI_REGION_STRUCT_BYTES: usize = 32usize

const ABI_SLAB_NEXT: usize = 0usize
const ABI_SLAB_CAP: usize = 8usize
const ABI_SLAB_OFFSET: usize = 16usize

const ABI_REG_HEAD: usize = 0usize
const ABI_REG_INITIAL: usize = 8usize
const ABI_REG_RETAINED: usize = 16usize
const ABI_REG_NEXT_CAP: usize = 24usize

pub fn phase_aligned_alloc(align: usize, size: usize) -> *mut u8 {
  let a: usize = if align == 0usize { ABI_CACHELINE_ALIGN } else { align }
  if (a & (a - 1usize)) != 0usize {
    return 0usize as *mut u8
  }
  let eff_align: usize = if a < 8usize { 8usize } else { a }
  let eff_size: usize = if size == 0usize { eff_align } else { size }
  let mask: usize = eff_align - 1usize
  if eff_size > ABI_USIZE_MAX - mask {
    return 0usize as *mut u8
  }
  let rounded: usize = (eff_size + mask) & (ABI_USIZE_MAX ^ mask)
  aligned_alloc(eff_align, rounded)
}

pub fn phase_aligned_free(ptr: *mut u8) {
  free(ptr)
}

fn abi_slab_align_bytes() -> usize {
  if !abi_is_linux() {
    let ps: usize = phase_hw_page_bytes()
    if ps > ABI_CACHELINE_ALIGN && (ps & (ps - 1usize)) == 0usize {
      return ps
    }
  }
  ABI_CACHELINE_ALIGN
}

fn abi_slab_new(min_cap: usize) -> usize {
  let cap_req: usize = if min_cap == 0usize { ABI_CACHELINE_ALIGN } else { min_cap }
  if cap_req > ABI_MAX_SLAB_BYTES {
    return 0usize
  }
  let slab_align: usize = abi_slab_align_bytes()
  let mask: usize = slab_align - 1usize
  if cap_req > ABI_USIZE_MAX - ABI_SLAB_HEADER_BYTES - mask {
    return 0usize
  }
  let raw: usize = ABI_SLAB_HEADER_BYTES + cap_req
  let total: usize = (raw + mask) & (ABI_USIZE_MAX ^ mask)
  let slab: usize = aligned_alloc(slab_align, total) as usize
  if slab == 0usize {
    return 0usize
  }
  abi_room_set(slab, ABI_SLAB_NEXT, 0usize)
  abi_room_set(slab, ABI_SLAB_CAP, total - ABI_SLAB_HEADER_BYTES)
  abi_room_set(slab, ABI_SLAB_OFFSET, 0usize)
  slab
}

pub fn phase_region_enter() -> *mut u8 {
  let r: usize = aligned_alloc(8usize, ABI_REGION_STRUCT_BYTES) as usize
  if r == 0usize {
    return 0usize as *mut u8
  }
  let initial: usize = abi_slab_new(ABI_SLAB_INITIAL_CAP)
  if initial == 0usize {
    free(r as *mut u8)
    return 0usize as *mut u8
  }
  abi_room_set(r, ABI_REG_HEAD, initial)
  abi_room_set(r, ABI_REG_INITIAL, initial)
  abi_room_set(r, ABI_REG_RETAINED, 0usize)
  abi_room_set(r, ABI_REG_NEXT_CAP, ABI_SLAB_INITIAL_CAP * 2usize)
  r as *mut u8
}

pub fn phase_region_alloc(r_ptr: *mut u8, size: usize, align: usize) -> *mut u8 {
  let r: usize = r_ptr as usize
  if r == 0usize {
    return 0usize as *mut u8
  }
  let a: usize = if align == 0usize { ABI_CACHELINE_ALIGN } else { align }
  if (a & (a - 1usize)) != 0usize {
    return 0usize as *mut u8
  }
  let mut eff_align: usize = if a < ABI_CACHELINE_ALIGN { ABI_CACHELINE_ALIGN } else { a }
  let eff_size: usize = if size == 0usize { 1usize } else { size }
  let page_align: usize = abi_slab_align_bytes()
  if eff_size >= page_align && eff_align < page_align {
    eff_align = page_align
  }
  let align_slack: usize = eff_align - ABI_CACHELINE_ALIGN
  if eff_size > ABI_USIZE_MAX - align_slack {
    return 0usize as *mut u8
  }
  let needed_cap: usize = eff_size + align_slack
  if needed_cap > ABI_MAX_SLAB_BYTES {
    return 0usize as *mut u8
  }
  let mask: usize = eff_align - 1usize
  let inv_mask: usize = ABI_USIZE_MAX ^ mask

  // Fast path: bump allocate from current head slab
  let head: usize = abi_room_get(r, ABI_REG_HEAD)
  if head != 0usize {
    let cap: usize = abi_room_get(head, ABI_SLAB_CAP)
    let off: usize = abi_room_get(head, ABI_SLAB_OFFSET)
    if off <= cap {
      let base: usize = head + ABI_SLAB_HEADER_BYTES
      let cur: usize = base + off
      if cur <= ABI_USIZE_MAX - mask {
        let aligned: usize = (cur + mask) & inv_mask
        let padding: usize = aligned - cur
        let avail: usize = cap - off
        if padding <= avail && eff_size <= avail - padding {
          abi_room_set(head, ABI_SLAB_OFFSET, off + padding + eff_size)
          return aligned as *mut u8
        }
      }
    }
  }

  // Warm overflow slab reuse
  let mut reused: usize = 0usize
  let ret_ov: usize = abi_room_get(r, ABI_REG_RETAINED)
  if ret_ov != 0usize && abi_room_get(ret_ov, ABI_SLAB_CAP) >= needed_cap {
    reused = ret_ov
    abi_room_set(r, ABI_REG_RETAINED, 0usize)
    abi_room_set(reused, ABI_SLAB_NEXT, 0usize)
    abi_room_set(reused, ABI_SLAB_OFFSET, 0usize)
  }

  // Slow path: chained slab or oversized slab behind head
  let next_cap: usize = abi_room_get(r, ABI_REG_NEXT_CAP)
  if needed_cap <= next_cap {
    let slab: usize = if reused != 0usize { reused } else { abi_slab_new(next_cap) }
    if slab == 0usize {
      return 0usize as *mut u8
    }
    abi_room_set(slab, ABI_SLAB_NEXT, head)
    abi_room_set(r, ABI_REG_HEAD, slab)
    if next_cap <= ABI_MAX_SLAB_BYTES / 2usize {
      abi_room_set(r, ABI_REG_NEXT_CAP, next_cap * 2usize)
    }
    let base: usize = slab + ABI_SLAB_HEADER_BYTES
    if base > ABI_USIZE_MAX - mask {
      return 0usize as *mut u8
    }
    let aligned: usize = (base + mask) & inv_mask
    let padding: usize = aligned - base
    abi_room_set(slab, ABI_SLAB_OFFSET, padding + eff_size)
    return aligned as *mut u8
  } else {
    let slab: usize = if reused != 0usize { reused } else { abi_slab_new(needed_cap) }
    if slab == 0usize {
      return 0usize as *mut u8
    }
    if head != 0usize {
      abi_room_set(slab, ABI_SLAB_NEXT, abi_room_get(head, ABI_SLAB_NEXT))
      abi_room_set(head, ABI_SLAB_NEXT, slab)
    } else {
      abi_room_set(slab, ABI_SLAB_NEXT, 0usize)
      abi_room_set(r, ABI_REG_HEAD, slab)
    }
    let base: usize = slab + ABI_SLAB_HEADER_BYTES
    if base > ABI_USIZE_MAX - mask {
      return 0usize as *mut u8
    }
    let aligned: usize = (base + mask) & inv_mask
    let padding: usize = aligned - base
    abi_room_set(slab, ABI_SLAB_OFFSET, padding + eff_size)
    return aligned as *mut u8
  }
}

pub fn phase_region_reset(r_ptr: *mut u8) {
  let r: usize = r_ptr as usize
  if r == 0usize {
    return
  }
  let mut keep: usize = abi_room_get(r, ABI_REG_RETAINED)
  if keep != 0usize && abi_room_get(keep, ABI_SLAB_CAP) > ABI_REGION_RETAIN_MAX_CAP {
    free(keep as *mut u8)
    keep = 0usize
  }
  let initial: usize = abi_room_get(r, ABI_REG_INITIAL)
  let mut cur: usize = abi_room_get(r, ABI_REG_HEAD)
  while cur != 0usize {
    let next: usize = abi_room_get(cur, ABI_SLAB_NEXT)
    if cur != initial {
      let cur_cap: usize = abi_room_get(cur, ABI_SLAB_CAP)
      if cur_cap <= ABI_REGION_RETAIN_MAX_CAP && (keep == 0usize || cur_cap > abi_room_get(keep, ABI_SLAB_CAP)) {
        if keep != 0usize {
          free(keep as *mut u8)
        }
        abi_room_set(cur, ABI_SLAB_NEXT, 0usize)
        abi_room_set(cur, ABI_SLAB_OFFSET, 0usize)
        keep = cur
      } else {
        free(cur as *mut u8)
      }
    }
    cur = next
  }
  abi_room_set(r, ABI_REG_RETAINED, keep)
  if initial != 0usize {
    abi_room_set(initial, ABI_SLAB_NEXT, 0usize)
    abi_room_set(initial, ABI_SLAB_OFFSET, 0usize)
  }
  abi_room_set(r, ABI_REG_HEAD, initial)
  abi_room_set(r, ABI_REG_NEXT_CAP, ABI_SLAB_INITIAL_CAP * 2usize)
}

pub fn phase_region_exit(r_ptr: *mut u8) {
  let r: usize = r_ptr as usize
  if r == 0usize {
    return
  }
  let mut cur: usize = abi_room_get(r, ABI_REG_HEAD)
  while cur != 0usize {
    let next: usize = abi_room_get(cur, ABI_SLAB_NEXT)
    free(cur as *mut u8)
    cur = next
  }
  let ret_ov: usize = abi_room_get(r, ABI_REG_RETAINED)
  if ret_ov != 0usize {
    free(ret_ov as *mut u8)
    abi_room_set(r, ABI_REG_RETAINED, 0usize)
  }
  abi_room_set(r, ABI_REG_HEAD, 0usize)
  abi_room_set(r, ABI_REG_INITIAL, 0usize)
  free(r as *mut u8)
}

pub fn phase_region_allocated_bytes(r_ptr: *u8) -> usize {
  let r: usize = r_ptr as usize
  if r == 0usize {
    return 0usize
  }
  let mut total: usize = ABI_REGION_STRUCT_BYTES
  let mut cur: usize = abi_room_get(r, ABI_REG_HEAD)
  while cur != 0usize {
    let slab_bytes: usize = ABI_SLAB_HEADER_BYTES + abi_room_get(cur, ABI_SLAB_CAP)
    if total > ABI_USIZE_MAX - slab_bytes {
      return ABI_USIZE_MAX
    }
    total += slab_bytes
    cur = abi_room_get(cur, ABI_SLAB_NEXT)
  }
  let ret_ov: usize = abi_room_get(r, ABI_REG_RETAINED)
  if ret_ov != 0usize {
    let ov_bytes: usize = ABI_SLAB_HEADER_BYTES + abi_room_get(ret_ov, ABI_SLAB_CAP)
    if total > ABI_USIZE_MAX - ov_bytes {
      return ABI_USIZE_MAX
    }
    total += ov_bytes
  }
  total
}
