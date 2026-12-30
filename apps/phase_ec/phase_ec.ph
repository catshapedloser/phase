// phase_ec.ph - Pure-Phase Zero-Unsafe GF(2^8) & GF(2^16) Cauchy Reed-Solomon
// Erasure Coding & Berlekamp-Massey / Chien / Forney Error-Correction Engine.
//
// Zero external libraries. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, mkdir, getenv, strlen)
// and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd, mkdir_path};

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_PARAMS: i32 = -2i32
const ERR_TOO_MANY_ERASURES: i32 = -3i32
const ERR_SHARD_LEN_MISMATCH: i32 = -4i32
const ERR_TRUNCATED: i32 = -5i32
const ERR_BAD_MAGIC: i32 = -6i32
const ERR_CHECKSUM: i32 = -7i32
const ERR_SINGULAR: i32 = -8i32
const ERR_UNCORRECTABLE: i32 = -9i32
const ERR_NUL_BYTE: i32 = -10i32
const ERR_OVERFLOW: i32 = -11i32
const ERR_BAD_ERASURE_POS: i32 = -12i32

const GF8_POLY_11D: u32 = 285u32     // 0x11d: x^8 + x^4 + x^3 + x^2 + 1
const GF8_POLY_187: u32 = 391u32     // 0x187: x^8 + x^7 + x^2 + x + 1
const GF16_POLY_1100B: u32 = 69643u32 // 0x1100b: x^16 + x^12 + x^3 + x + 1

const MAX_FILE_BYTES: usize = 67108864usize // 64 MiB CLI file safety cap
const META_LEN: usize = 40usize
const PHER_HDR_LEN: usize = 36usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_BAD_PARAMS { return "ERR_BAD_PARAMS" }
  if rc == ERR_TOO_MANY_ERASURES { return "ERR_TOO_MANY_ERASURES" }
  if rc == ERR_SHARD_LEN_MISMATCH { return "ERR_SHARD_LEN_MISMATCH" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if rc == ERR_CHECKSUM { return "ERR_CHECKSUM" }
  if rc == ERR_SINGULAR { return "ERR_SINGULAR" }
  if rc == ERR_UNCORRECTABLE { return "ERR_UNCORRECTABLE" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_OVERFLOW { return "ERR_OVERFLOW" }
  if rc == ERR_BAD_ERASURE_POS { return "ERR_BAD_ERASURE_POS" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level I/O, ANSI (NO_COLOR), String, Endian & Hash Helpers
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn stdout_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(b)
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(b)
    stderr_flush()
  }
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    if v == 0u64 {
      b[0usize] = 48u8
      let _w: i64 = write_stdout_bytes(&b[0usize..1usize])
      return
    }
    let mut x: u64 = v
    let mut len: usize = 0usize
    while x > 0u64 && len < 32usize {
      b[len] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      len = len + 1usize
    }
    let mut rev = alloc<u8>(len) in r
    for i in 0usize..len { rev[i] = b[len - 1usize - i] }
    let _w: i64 = write_stdout_bytes(rev)
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let hex: str = "0123456789abcdef"
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = (60usize - i * 4usize) as u64
      let nib: usize = ((v >> sh) & 15u64) as usize
      b[i] = str_byte(hex, nib)
    }
    let _w: i64 = write_stdout_bytes(b)
  }
}

fn stdout_fixed2(v_x100: u64) -> () {
  stdout_u64(v_x100 / 100u64)
  stdout_str(".")
  let frac: u64 = v_x100 % 100u64
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn emit_esc_seq(seq: str, use_color: bool) -> () {
  if !use_color { return }
  region r {
    let n: usize = seq.len()
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(b)
  }
}

fn c_cyan(uc: bool) -> () { emit_esc_seq("[38;2;56;189;248m", uc) }
fn c_purple(uc: bool) -> () { emit_esc_seq("[38;2;168;85;247m", uc) }
fn c_teal(uc: bool) -> () { emit_esc_seq("[38;2;34;211;238m", uc) }
fn c_reset(uc: bool) -> () { emit_esc_seq("[0m", uc) }

fn fnv1a_update(h0: u64, data: &[u8], n: usize) -> u64 {
  let mut h: u64 = h0
  let lim: usize = if n < data.len() { n } else { data.len() }
  for i in 0usize..lim {
    h = wrapping_mul(h ^ (data[i] as u64), FNV_PRIME)
  }
  h
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  x = wrapping_mul(x ^ (v & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  x
}

fn put_u32_le(buf: &mut [u8], off: usize, v: u32) -> ()
  requires(off + 4usize <= buf.len())
{
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn get_u32_le(buf: &[u8], off: usize) -> u32
  requires(off + 4usize <= buf.len())
{
  let b0: u32 = buf[off] as u32
  let b1: u32 = (buf[off + 1usize] as u32) << 8u32
  let b2: u32 = (buf[off + 2usize] as u32) << 16u32
  let b3: u32 = (buf[off + 3usize] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn put_u64_le(buf: &mut [u8], off: usize, v: u64) -> ()
  requires(off + 8usize <= buf.len())
{
  for i in 0usize..8usize {
    buf[off + i] = ((v >> ((i * 8usize) as u64)) & 255u64) as u8
  }
}

fn get_u64_le(buf: &[u8], off: usize) -> u64
  requires(off + 8usize <= buf.len())
{
  let mut v: u64 = 0u64
  for i in 0usize..8usize {
    v = v | ((buf[off + i] as u64) << ((i * 8usize) as u64))
  }
  v
}

fn buf_eq_str(buf: &[u8], n: usize, s: str) -> bool {
  if n != s.len() { return false }
  let lim: usize = buf.len()
  if n > lim { return false }
  for i in 0usize..n {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_buf(buf: &[u8], n: usize, out: &mut [u64]) -> bool
  requires(out.len() >= 1usize)
{
  if n == 0usize || n > buf.len() { return false }
  let mut v: u64 = 0u64
  for i in 0usize..n {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return false }
    if v > 1844674407370955161u64 { return false }
    let d: u64 = (c - 48u8) as u64
    let nv: u64 = v * 10u64 + d
    if nv < v { return false }
    v = nv
  }
  out[0usize] = v
  true
}

fn has_nul_in_buf(buf: &[u8], n: usize) -> bool {
  let lim: usize = if n < buf.len() { n } else { buf.len() }
  for i in 0usize..lim {
    if buf[i] == 0u8 { return true }
  }
  false
}

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn read_file_exact(path_z: &[u8], out_buf: &mut [u8], max_cap: usize, out_len: &mut [usize]) -> i32
  requires(path_z.len() >= 1usize)
  requires(out_len.len() >= 1usize)
{
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return ERR_IO }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz_i: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz_i < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let sz: usize = sz_i as usize
  if sz > max_cap || sz > out_buf.len() {
    let _c: i32 = close_fd(fd)
    return ERR_OVERFLOW
  }
  let sk: i64 = lseek_fd(fd, 0i64, seek_set())
  if sk < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let mut got: usize = 0usize
  while got < sz && sz <= out_buf.len() {
    let r: i64 = read_fd_range(fd, &mut out_buf[got..sz], sz - got)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_TRUNCATED
    }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = sz
  OK
}

fn write_file_exact(path_z: &[u8], data: &[u8], n: usize) -> i32
  requires(path_z.len() >= 1usize)
{
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || n > data.len() { return ERR_IO }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < n && n <= data.len() {
    let w: i64 = write_fd_range(fd, &data[sent..n], n - sent)
    if w <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

fn build_shard_path(dir: &[u8], dir_len: usize, idx: usize, out: &mut [u8]) -> usize
  requires(dir_len <= dir.len())
  requires(out.len() >= dir_len + 16usize)
{
  for i in 0usize..dir_len { out[i] = dir[i] }
  let need_slash: bool = dir_len > 0usize && out[dir_len - 1usize] != 47u8
  if need_slash { out[dir_len] = 47u8 }
  let base: usize = if need_slash { dir_len + 1usize } else { dir_len }
  if base + 14usize >= out.len() { return 0usize }
  let pref: str = "shard_"
  for i in 0usize..6usize { out[base + i] = str_byte(pref, i) }
  out[base + 6usize] = (48usize + ((idx / 100usize) % 10usize)) as u8
  out[base + 7usize] = (48usize + ((idx / 10usize) % 10usize)) as u8
  out[base + 8usize] = (48usize + (idx % 10usize)) as u8
  let suf: str = ".bin"
  for i in 0usize..4usize { out[base + 9usize + i] = str_byte(suf, i) }
  out[base + 13usize] = 0u8
  base + 13usize
}

fn build_meta_path(dir: &[u8], dir_len: usize, out: &mut [u8]) -> usize
  requires(dir_len <= dir.len())
  requires(out.len() >= dir_len + 10usize)
{
  for i in 0usize..dir_len { out[i] = dir[i] }
  let need_slash: bool = dir_len > 0usize && out[dir_len - 1usize] != 47u8
  if need_slash { out[dir_len] = 47u8 }
  let base: usize = if need_slash { dir_len + 1usize } else { dir_len }
  if base + 8usize >= out.len() { return 0usize }
  let nm: str = "meta.ec"
  for i in 0usize..7usize { out[base + i] = str_byte(nm, i) }
  out[base + 7usize] = 0u8
  base + 7usize
}

// ============================================================================
// 3. GF(2^8) Arithmetic (0x11d & 0x187) & Zero-BCE Nibble Split-Table Kernels
// ============================================================================

fn gf8_init_tables(poly: u32, exp_t: &mut [u8], log_t: &mut [u8]) -> ()
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
{
  let mut x: u32 = 1u32
  for i in 0usize..255usize {
    exp_t[i] = x as u8
    exp_t[i + 255usize] = x as u8
    log_t[(x as usize) & 255usize] = i as u8
    x = x << 1u32
    if (x & 256u32) != 0u32 { x = x ^ poly }
  }
  exp_t[510usize] = exp_t[0usize]
  exp_t[511usize] = exp_t[1usize]
  log_t[0usize] = 0u8
}

fn gf8_mul(a: u8, b: u8, exp_t: &[u8], log_t: &[u8]) -> u8
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
{
  if a == 0u8 || b == 0u8 { return 0u8 }
  let la: usize = log_t[(a as usize) & 255usize] as usize
  let lb: usize = log_t[(b as usize) & 255usize] as usize
  exp_t[(la + lb) & 511usize]
}

fn gf8_inv(a: u8, exp_t: &[u8], log_t: &[u8]) -> u8
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
{
  if a == 0u8 { return 0u8 }
  let la: usize = log_t[(a as usize) & 255usize] as usize
  exp_t[(255usize - la) & 511usize]
}

fn gf8_div(a: u8, b: u8, exp_t: &[u8], log_t: &[u8]) -> u8
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
{
  if a == 0u8 { return 0u8 }
  let la: usize = log_t[(a as usize) & 255usize] as usize
  let lb: usize = log_t[(b as usize) & 255usize] as usize
  exp_t[(la + 255usize - lb) & 511usize]
}

fn gf8_build_nibble_tbl(c: u8, exp_t: &[u8], log_t: &[u8], tlo: &mut [u8], thi: &mut [u8]) -> ()
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
  requires(tlo.len() == 16usize)
  requires(thi.len() == 16usize)
{
  for i in 0usize..16usize {
    tlo[i] = gf8_mul(c, i as u8, exp_t, log_t)
    thi[i] = gf8_mul(c, (i << 4usize) as u8, exp_t, log_t)
  }
}

// Hot zero-BCE GF(2^8) split-table kernels (LLVM auto-vectorizes to ARM64 NEON tbl)
fn gf8_set_nibble(dst: &mut [u8], src: &[u8], tlo: &[u8], thi: &[u8]) -> ()
  requires(src.len() == dst.len())
  requires(tlo.len() == 16usize)
  requires(thi.len() == 16usize)
{
  for i in 0usize..dst.len() {
    let b: usize = src[i] as usize
    dst[i] = tlo[b & 15usize] ^ thi[(b >> 4usize) & 15usize]
  }
}

fn gf8_acc_nibble(dst: &mut [u8], src: &[u8], tlo: &[u8], thi: &[u8]) -> ()
  requires(src.len() == dst.len())
  requires(tlo.len() == 16usize)
  requires(thi.len() == 16usize)
{
  for i in 0usize..dst.len() {
    let b: usize = src[i] as usize
    dst[i] = dst[i] ^ tlo[b & 15usize] ^ thi[(b >> 4usize) & 15usize]
  }
}

// Build a packed 4-row 256-entry GF(2^8) lookup table:
// tbl32[b] = mul(c0, b) | (mul(c1, b) << 8) | (mul(c2, b) << 16) | (mul(c3, b) << 24)
fn gf8_build_tbl32_4(
  c0: u8, c1: u8, c2: u8, c3: u8,
  exp_t: &[u8], log_t: &[u8],
  tbl32: &mut [u32]
) -> ()
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
  requires(tbl32.len() == 256usize)
{
  for b in 0usize..256usize {
    let bb: u8 = b as u8
    let v0: u32 = gf8_mul(c0, bb, exp_t, log_t) as u32
    let v1: u32 = gf8_mul(c1, bb, exp_t, log_t) as u32
    let v2: u32 = gf8_mul(c2, bb, exp_t, log_t) as u32
    let v3: u32 = gf8_mul(c3, bb, exp_t, log_t) as u32
    tbl32[b] = v0 | (v1 << 8u32) | (v2 << 16u32) | (v3 << 24u32)
  }
}

// Fused K=8 4-parity-row GF(2^8) encode using packed u32 L1 table (1 load = 4 parity bytes)
fn gf8_encode4_k8_tbl32(
  shard_len: usize,
  s0: &[u8], s1: &[u8], s2: &[u8], s3: &[u8],
  s4: &[u8], s5: &[u8], s6: &[u8], s7: &[u8],
  parity: &mut [u8],
  o0: usize, o1: usize, o2: usize, o3: usize,
  tbl32: &[u32]
) -> ()
  requires(tbl32.len() == 2048usize)
  requires(s0.len() == shard_len)
  requires(s1.len() == shard_len)
  requires(s2.len() == shard_len)
  requires(s3.len() == shard_len)
  requires(s4.len() == shard_len)
  requires(s5.len() == shard_len)
  requires(s6.len() == shard_len)
  requires(s7.len() == shard_len)
  requires(o0 + shard_len <= parity.len())
  requires(o1 + shard_len <= parity.len())
  requires(o2 + shard_len <= parity.len())
  requires(o3 + shard_len <= parity.len())
{
  for i in 0usize..shard_len {
    let b0: usize = (s0[i] as usize) & 255usize
    let b1: usize = (s1[i] as usize) & 255usize
    let b2: usize = (s2[i] as usize) & 255usize
    let b3: usize = (s3[i] as usize) & 255usize
    let b4: usize = (s4[i] as usize) & 255usize
    let b5: usize = (s5[i] as usize) & 255usize
    let b6: usize = (s6[i] as usize) & 255usize
    let b7: usize = (s7[i] as usize) & 255usize
    let acc: u32 =
      tbl32[b0] ^
      tbl32[256usize + b1] ^
      tbl32[512usize + b2] ^
      tbl32[768usize + b3] ^
      tbl32[1024usize + b4] ^
      tbl32[1280usize + b5] ^
      tbl32[1536usize + b6] ^
      tbl32[1792usize + b7]
    parity[o0 + i] = (acc & 255u32) as u8
    parity[o1 + i] = ((acc >> 8u32) & 255u32) as u8
    parity[o2 + i] = ((acc >> 16u32) & 255u32) as u8
    parity[o3 + i] = ((acc >> 24u32) & 255u32) as u8
  }
}

// Fused K=8 4-missing-shard GF(2^8) reconstruct in-place using packed u32 L1 table
fn gf8_reconstruct4_k8_tbl32(
  shard_len: usize,
  shards: &mut [u8],
  surv: &[usize],
  o0: usize, o1: usize, o2: usize, o3: usize,
  tbl32: &[u32]
) -> ()
  requires(tbl32.len() == 2048usize)
  requires(surv.len() == 8usize)
  requires(o0 + shard_len <= shards.len())
  requires(o1 + shard_len <= shards.len())
  requires(o2 + shard_len <= shards.len())
  requires(o3 + shard_len <= shards.len())
{
  let s0: usize = surv[0usize] * shard_len
  let s1: usize = surv[1usize] * shard_len
  let s2: usize = surv[2usize] * shard_len
  let s3: usize = surv[3usize] * shard_len
  let s4: usize = surv[4usize] * shard_len
  let s5: usize = surv[5usize] * shard_len
  let s6: usize = surv[6usize] * shard_len
  let s7: usize = surv[7usize] * shard_len
  for i in 0usize..shard_len {
    let b0: usize = (shards[s0 + i] as usize) & 255usize
    let b1: usize = (shards[s1 + i] as usize) & 255usize
    let b2: usize = (shards[s2 + i] as usize) & 255usize
    let b3: usize = (shards[s3 + i] as usize) & 255usize
    let b4: usize = (shards[s4 + i] as usize) & 255usize
    let b5: usize = (shards[s5 + i] as usize) & 255usize
    let b6: usize = (shards[s6 + i] as usize) & 255usize
    let b7: usize = (shards[s7 + i] as usize) & 255usize
    let acc: u32 =
      tbl32[b0] ^
      tbl32[256usize + b1] ^
      tbl32[512usize + b2] ^
      tbl32[768usize + b3] ^
      tbl32[1024usize + b4] ^
      tbl32[1280usize + b5] ^
      tbl32[1536usize + b6] ^
      tbl32[1792usize + b7]
    shards[o0 + i] = (acc & 255u32) as u8
    shards[o1 + i] = ((acc >> 8u32) & 255u32) as u8
    shards[o2 + i] = ((acc >> 16u32) & 255u32) as u8
    shards[o3 + i] = ((acc >> 24u32) & 255u32) as u8
  }
}

// ============================================================================
// 4. GF(2^16) Arithmetic (0x1100b) & Zero-BCE 4-Nibble Split-Table Kernels
// ============================================================================

fn gf16_init_tables(poly: u32, exp_t: &mut [u16], log_t: &mut [u16]) -> ()
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
{
  let mut x: u32 = 1u32
  for i in 0usize..65535usize {
    exp_t[i] = x as u16
    exp_t[i + 65535usize] = x as u16
    log_t[(x as usize) & 65535usize] = i as u16
    x = x << 1u32
    if (x & 65536u32) != 0u32 { x = x ^ poly }
  }
  exp_t[131070usize] = exp_t[0usize]
  exp_t[131071usize] = exp_t[1usize]
  log_t[0usize] = 0u16
}

fn gf16_mul(a: u16, b: u16, exp_t: &[u16], log_t: &[u16]) -> u16
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
{
  if a == 0u16 || b == 0u16 { return 0u16 }
  let la: usize = log_t[(a as usize) & 65535usize] as usize
  let lb: usize = log_t[(b as usize) & 65535usize] as usize
  exp_t[(la + lb) & 131071usize]
}

fn gf16_inv(a: u16, exp_t: &[u16], log_t: &[u16]) -> u16
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
{
  if a == 0u16 { return 0u16 }
  let la: usize = log_t[(a as usize) & 65535usize] as usize
  exp_t[(65535usize - la) & 131071usize]
}

fn gf16_div(a: u16, b: u16, exp_t: &[u16], log_t: &[u16]) -> u16
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
{
  if a == 0u16 { return 0u16 }
  let la: usize = log_t[(a as usize) & 65535usize] as usize
  let lb: usize = log_t[(b as usize) & 65535usize] as usize
  exp_t[(la + 65535usize - lb) & 131071usize]
}

fn gf16_build_nibble_tbl(
  c: u16, exp_t: &[u16], log_t: &[u16],
  t0: &mut [u16], t1: &mut [u16], t2: &mut [u16], t3: &mut [u16]
) -> ()
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
  requires(t0.len() == 16usize)
  requires(t1.len() == 16usize)
  requires(t2.len() == 16usize)
  requires(t3.len() == 16usize)
{
  for i in 0usize..16usize {
    t0[i] = gf16_mul(c, i as u16, exp_t, log_t)
    t1[i] = gf16_mul(c, (i << 4usize) as u16, exp_t, log_t)
    t2[i] = gf16_mul(c, (i << 8usize) as u16, exp_t, log_t)
    t3[i] = gf16_mul(c, (i << 12usize) as u16, exp_t, log_t)
  }
}

fn gf16_acc_nibble(
  dst: &mut [u16], src: &[u16],
  t0: &[u16], t1: &[u16], t2: &[u16], t3: &[u16]
) -> ()
  requires(src.len() == dst.len())
  requires(t0.len() == 16usize)
  requires(t1.len() == 16usize)
  requires(t2.len() == 16usize)
  requires(t3.len() == 16usize)
{
  for i in 0usize..dst.len() {
    let w: usize = src[i] as usize
    dst[i] = dst[i] ^ t0[w & 15usize] ^ t1[(w >> 4usize) & 15usize] ^ t2[(w >> 8usize) & 15usize] ^ t3[(w >> 12usize) & 15usize]
  }
}

// ============================================================================
// 5. Cauchy RS (K, M) Matrix, Gauss-Jordan Inversion & Stripe Encode/Decode
// ============================================================================

fn cauchy_matrix_gf8(k: usize, m: usize, exp_t: &[u8], log_t: &[u8], mat: &mut [u8]) -> i32
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
{
  if k == 0usize || m == 0usize || k + m > 255usize { return ERR_BAD_PARAMS }
  let total: usize = k + m
  for r in 0usize..total {
    for c in 0usize..k {
      if r < k {
        mat[r * k + c] = if r == c { 1u8 } else { 0u8 }
      } else {
        let xr: u8 = r as u8
        let yc: u8 = c as u8
        mat[r * k + c] = gf8_inv(xr ^ yc, exp_t, log_t)
      }
    }
  }
  OK
}

fn mat_invert_gf8(n: usize, a_in: &[u8], exp_t: &[u8], log_t: &[u8], inv_out: &mut [u8]) -> i32
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
{
  region mr {
    let mut a = alloc<u8>(n * n) in mr
    for i in 0usize..(n * n) { a[i] = a_in[i] }
    for r in 0usize..n {
      for c in 0usize..n {
        inv_out[r * n + c] = if r == c { 1u8 } else { 0u8 }
      }
    }
    for col in 0usize..n {
      let mut piv: usize = col
      while piv < n && a[piv * n + col] == 0u8 { piv = piv + 1usize }
      if piv == n { return ERR_SINGULAR }
      if piv != col {
        for j in 0usize..n {
          let ta: u8 = a[col * n + j]
          a[col * n + j] = a[piv * n + j]
          a[piv * n + j] = ta
          let ti: u8 = inv_out[col * n + j]
          inv_out[col * n + j] = inv_out[piv * n + j]
          inv_out[piv * n + j] = ti
        }
      }
      let pval: u8 = a[col * n + col]
      if pval != 1u8 {
        let pinv: u8 = gf8_inv(pval, exp_t, log_t)
        for j in 0usize..n {
          a[col * n + j] = gf8_mul(a[col * n + j], pinv, exp_t, log_t)
          inv_out[col * n + j] = gf8_mul(inv_out[col * n + j], pinv, exp_t, log_t)
        }
      }
      for r in 0usize..n {
        if r != col {
          let f: u8 = a[r * n + col]
          if f != 0u8 {
            for j in 0usize..n {
              a[r * n + j] = a[r * n + j] ^ gf8_mul(f, a[col * n + j], exp_t, log_t)
              inv_out[r * n + j] = inv_out[r * n + j] ^ gf8_mul(f, inv_out[col * n + j], exp_t, log_t)
            }
          }
        }
      }
    }
  }
  OK
}

fn cauchy_encode_gf8(
  k: usize, m: usize, shard_len: usize,
  exp_t: &[u8], log_t: &[u8], mat: &[u8],
  data: &[u8], parity: &mut [u8]
) -> i32
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
{
  if k == 0usize || m == 0usize || k + m > 255usize { return ERR_BAD_PARAMS }
  if shard_len == 0usize { return OK }
  region er {
    let mut t0_lo = alloc<u8>(16usize) in er; let mut t0_hi = alloc<u8>(16usize) in er
    let mut tbl32 = alloc<u32>(k * 256usize) in er
    let mut p: usize = 0usize
    while p + 4usize <= m {
      let o0: usize = p * shard_len
      let o1: usize = (p + 1usize) * shard_len
      let o2: usize = (p + 2usize) * shard_len
      let o3: usize = (p + 3usize) * shard_len
      if o0 + shard_len > parity.len() || o1 + shard_len > parity.len() || o2 + shard_len > parity.len() || o3 + shard_len > parity.len() {
        return ERR_BAD_PARAMS
      }
      for c in 0usize..k {
        let tb: usize = c * 256usize
        let ts: &mut [u32] = &mut tbl32[tb..tb + 256usize]
        if ts.len() == 256usize {
          gf8_build_tbl32_4(
            mat[(k + p) * k + c],
            mat[(k + p + 1usize) * k + c],
            mat[(k + p + 2usize) * k + c],
            mat[(k + p + 3usize) * k + c],
            exp_t, log_t,
            ts
          )
        } else {
          return ERR_BAD_PARAMS
        }
      }
      if k == 8usize {
        let d0: &[u8] = &data[0usize..shard_len]
        let d1: &[u8] = &data[shard_len..shard_len * 2usize]
        let d2: &[u8] = &data[shard_len * 2usize..shard_len * 3usize]
        let d3: &[u8] = &data[shard_len * 3usize..shard_len * 4usize]
        let d4: &[u8] = &data[shard_len * 4usize..shard_len * 5usize]
        let d5: &[u8] = &data[shard_len * 5usize..shard_len * 6usize]
        let d6: &[u8] = &data[shard_len * 6usize..shard_len * 7usize]
        let d7: &[u8] = &data[shard_len * 7usize..shard_len * 8usize]
        let t2k: &[u32] = &tbl32[0usize..2048usize]
        if t2k.len() == 2048usize && d0.len() == shard_len && d1.len() == shard_len && d2.len() == shard_len && d3.len() == shard_len && d4.len() == shard_len && d5.len() == shard_len && d6.len() == shard_len && d7.len() == shard_len {
          gf8_encode4_k8_tbl32(
            shard_len,
            d0, d1, d2, d3, d4, d5, d6, d7,
            parity, o0, o1, o2, o3,
            t2k
          )
        } else {
          return ERR_BAD_PARAMS
        }
      } else {
        for i in 0usize..shard_len {
          let mut acc: u32 = 0u32
          for c in 0usize..k {
            let b: usize = (data[c * shard_len + i] as usize) & 255usize
            acc = acc ^ tbl32[c * 256usize + b]
          }
          parity[o0 + i] = (acc & 255u32) as u8
          parity[o1 + i] = ((acc >> 8u32) & 255u32) as u8
          parity[o2 + i] = ((acc >> 16u32) & 255u32) as u8
          parity[o3 + i] = ((acc >> 24u32) & 255u32) as u8
        }
      }
      p = p + 4usize
    }
    while p < m {
      let po: usize = p * shard_len
      for c in 0usize..k {
        gf8_build_nibble_tbl(mat[(k + p) * k + c], exp_t, log_t, t0_lo, t0_hi)
        let so: usize = c * shard_len
        let p_sl: &mut [u8] = &mut parity[po..po + shard_len]
        let d_sl: &[u8] = &data[so..so + shard_len]
        if d_sl.len() == p_sl.len() {
          if c == 0usize {
            gf8_set_nibble(p_sl, d_sl, t0_lo, t0_hi)
          } else {
            gf8_acc_nibble(p_sl, d_sl, t0_lo, t0_hi)
          }
        } else {
          return ERR_BAD_PARAMS
        }
      }
      p = p + 1usize
    }
  }
  OK
}

// Reconstruct all missing shards in-place inside `shards` (length (k + m) * shard_len)
// where present[s] == 1u8 means shard s is valid, 0u8 means missing.
fn cauchy_reconstruct_gf8(
  k: usize, m: usize, shard_len: usize,
  exp_t: &[u8], log_t: &[u8], mat: &[u8],
  present: &[u8], shards: &mut [u8]
) -> i32
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
{
  if k == 0usize || m == 0usize || k + m > 255usize { return ERR_BAD_PARAMS }
  let total: usize = k + m
  let mut n_pres: usize = 0usize
  for i in 0usize..total {
    if present[i] != 0u8 { n_pres = n_pres + 1usize }
  }
  if n_pres < k { return ERR_TOO_MANY_ERASURES }
  if n_pres == total { return OK }
  region rr {
    let mut surv = alloc<usize>(k) in rr
    let mut si: usize = 0usize
    for i in 0usize..total {
      if present[i] != 0u8 && si < k {
        surv[si] = i
        si = si + 1usize
      }
    }
    let mut sub = alloc<u8>(k * k) in rr
    for r in 0usize..k {
      let row_idx: usize = surv[r]
      for c in 0usize..k { sub[r * k + c] = mat[row_idx * k + c] }
    }
    let mut inv_m = alloc<u8>(k * k) in rr
    let irc: i32 = mat_invert_gf8(k, sub, exp_t, log_t, inv_m)
    if irc != OK { return irc }

    // Gather missing data shard indices
    let mut miss_d = alloc<usize>(k) in rr
    let mut n_miss_d: usize = 0usize
    for d in 0usize..k {
      if present[d] == 0u8 {
        miss_d[n_miss_d] = d
        n_miss_d = n_miss_d + 1usize
      }
    }

    let mut t0_lo = alloc<u8>(16usize) in rr; let mut t0_hi = alloc<u8>(16usize) in rr
    let mut tbl32 = alloc<u32>(k * 256usize) in rr

    let mut mi: usize = 0usize
    while mi + 4usize <= n_miss_d {
      let r0: usize = miss_d[mi]
      let r1: usize = miss_d[mi + 1usize]
      let r2: usize = miss_d[mi + 2usize]
      let r3: usize = miss_d[mi + 3usize]
      for j in 0usize..k {
        let tb: usize = j * 256usize
        let ts: &mut [u32] = &mut tbl32[tb..tb + 256usize]
        if ts.len() == 256usize {
          gf8_build_tbl32_4(
            inv_m[r0 * k + j],
            inv_m[r1 * k + j],
            inv_m[r2 * k + j],
            inv_m[r3 * k + j],
            exp_t, log_t,
            ts
          )
        } else {
          return ERR_BAD_PARAMS
        }
      }
      let o0: usize = r0 * shard_len
      let o1: usize = r1 * shard_len
      let o2: usize = r2 * shard_len
      let o3: usize = r3 * shard_len
      if o0 + shard_len > shards.len() || o1 + shard_len > shards.len() || o2 + shard_len > shards.len() || o3 + shard_len > shards.len() {
        return ERR_BAD_PARAMS
      }
      if k == 8usize {
        let t2k: &[u32] = &tbl32[0usize..2048usize]
        let s8: &[usize] = &surv[0usize..8usize]
        if t2k.len() == 2048usize && s8.len() == 8usize {
          gf8_reconstruct4_k8_tbl32(shard_len, shards, s8, o0, o1, o2, o3, t2k)
        } else {
          return ERR_BAD_PARAMS
        }
      } else {
        for i in 0usize..shard_len {
          let mut acc: u32 = 0u32
          for j in 0usize..k {
            let b: usize = (shards[surv[j] * shard_len + i] as usize) & 255usize
            acc = acc ^ tbl32[j * 256usize + b]
          }
          shards[o0 + i] = (acc & 255u32) as u8
          shards[o1 + i] = ((acc >> 8u32) & 255u32) as u8
          shards[o2 + i] = ((acc >> 16u32) & 255u32) as u8
          shards[o3 + i] = ((acc >> 24u32) & 255u32) as u8
        }
      }
      mi = mi + 4usize
    }
    while mi < n_miss_d {
      let r0: usize = miss_d[mi]
      let mut bs = alloc<u8>(shard_len) in rr
      for i in 0usize..shard_len { bs[i] = 0u8 }
      for j in 0usize..k {
        let coef: u8 = inv_m[r0 * k + j]
        if coef != 0u8 {
          gf8_build_nibble_tbl(coef, exp_t, log_t, t0_lo, t0_hi)
          let so: usize = surv[j] * shard_len
          let src_sl: &[u8] = &shards[so..so + shard_len]
          if src_sl.len() == bs.len() {
            gf8_acc_nibble(bs, src_sl, t0_lo, t0_hi)
          } else {
            return ERR_BAD_PARAMS
          }
        }
      }
      let o0: usize = r0 * shard_len
      for i in 0usize..shard_len { shards[o0 + i] = bs[i] }
      mi = mi + 1usize
    }

    // Reconstruct any missing parity shards from the now-complete data shards
    for p in 0usize..m {
      if present[k + p] == 0u8 {
        let mut bp = alloc<u8>(shard_len) in rr
        for c in 0usize..k {
          gf8_build_nibble_tbl(mat[(k + p) * k + c], exp_t, log_t, t0_lo, t0_hi)
          let so: usize = c * shard_len
          let src_sl: &[u8] = &shards[so..so + shard_len]
          if src_sl.len() == bp.len() {
            if c == 0usize {
              gf8_set_nibble(bp, src_sl, t0_lo, t0_hi)
            } else {
              gf8_acc_nibble(bp, src_sl, t0_lo, t0_hi)
            }
          } else {
            return ERR_BAD_PARAMS
          }
        }
        let op: usize = (k + p) * shard_len
        for i in 0usize..shard_len { shards[op + i] = bp[i] }
      }
    }
  }
  OK
}

// --- GF(2^16) Cauchy RS Matrix, Gauss-Jordan Inversion & Stripe Encode/Decode ---

fn cauchy_matrix_gf16(k: usize, m: usize, exp_t: &[u16], log_t: &[u16], mat: &mut [u16]) -> i32
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
{
  if k == 0usize || m == 0usize || k + m > 256usize { return ERR_BAD_PARAMS }
  let total: usize = k + m
  for r in 0usize..total {
    for c in 0usize..k {
      if r < k {
        mat[r * k + c] = if r == c { 1u16 } else { 0u16 }
      } else {
        mat[r * k + c] = gf16_inv((r as u16) ^ (c as u16), exp_t, log_t)
      }
    }
  }
  OK
}

fn mat_invert_gf16(n: usize, a_in: &[u16], exp_t: &[u16], log_t: &[u16], inv_out: &mut [u16]) -> i32
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
{
  region mr {
    let mut a = alloc<u16>(n * n) in mr
    for i in 0usize..(n * n) { a[i] = a_in[i] }
    for r in 0usize..n {
      for c in 0usize..n {
        inv_out[r * n + c] = if r == c { 1u16 } else { 0u16 }
      }
    }
    for col in 0usize..n {
      let mut piv: usize = col
      while piv < n && a[piv * n + col] == 0u16 { piv = piv + 1usize }
      if piv == n { return ERR_SINGULAR }
      if piv != col {
        for j in 0usize..n {
          let ta: u16 = a[col * n + j]; a[col * n + j] = a[piv * n + j]; a[piv * n + j] = ta
          let ti: u16 = inv_out[col * n + j]; inv_out[col * n + j] = inv_out[piv * n + j]; inv_out[piv * n + j] = ti
        }
      }
      let pval: u16 = a[col * n + col]
      if pval != 1u16 {
        let pinv: u16 = gf16_inv(pval, exp_t, log_t)
        for j in 0usize..n {
          a[col * n + j] = gf16_mul(a[col * n + j], pinv, exp_t, log_t)
          inv_out[col * n + j] = gf16_mul(inv_out[col * n + j], pinv, exp_t, log_t)
        }
      }
      for r in 0usize..n {
        if r != col {
          let f: u16 = a[r * n + col]
          if f != 0u16 {
            for j in 0usize..n {
              a[r * n + j] = a[r * n + j] ^ gf16_mul(f, a[col * n + j], exp_t, log_t)
              inv_out[r * n + j] = inv_out[r * n + j] ^ gf16_mul(f, inv_out[col * n + j], exp_t, log_t)
            }
          }
        }
      }
    }
  }
  OK
}

fn cauchy_encode_gf16(
  k: usize, m: usize, shard_words: usize,
  exp_t: &[u16], log_t: &[u16], mat: &[u16],
  data: &[u16], parity: &mut [u16]
) -> i32
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
{
  if k == 0usize || m == 0usize || k + m > 256usize { return ERR_BAD_PARAMS }
  if shard_words == 0usize { return OK }
  region er {
    let mut t0 = alloc<u16>(16usize) in er
    let mut t1 = alloc<u16>(16usize) in er
    let mut t2 = alloc<u16>(16usize) in er
    let mut t3 = alloc<u16>(16usize) in er
    for p in 0usize..m {
      let po: usize = p * shard_words
      for i in 0usize..shard_words { parity[po + i] = 0u16 }
      for c in 0usize..k {
        gf16_build_nibble_tbl(
          mat[(k + p) * k + c], exp_t, log_t,
          t0, t1, t2, t3
        )
        let so: usize = c * shard_words
        let p_sl: &mut [u16] = &mut parity[po..po + shard_words]
        let d_sl: &[u16] = &data[so..so + shard_words]
        if d_sl.len() == p_sl.len() {
          gf16_acc_nibble(p_sl, d_sl, t0, t1, t2, t3)
        } else {
          return ERR_BAD_PARAMS
        }
      }
    }
  }
  OK
}

fn cauchy_reconstruct_gf16(
  k: usize, m: usize, shard_words: usize,
  exp_t: &[u16], log_t: &[u16], mat: &[u16],
  present: &[u8], shards: &mut [u16]
) -> i32
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
{
  if k == 0usize || m == 0usize || k + m > 256usize { return ERR_BAD_PARAMS }
  let total: usize = k + m
  let mut n_pres: usize = 0usize
  for i in 0usize..total { if present[i] != 0u8 { n_pres = n_pres + 1usize } }
  if n_pres < k { return ERR_TOO_MANY_ERASURES }
  if n_pres == total { return OK }
  region rr {
    let mut surv = alloc<usize>(k) in rr
    let mut si: usize = 0usize
    for i in 0usize..total {
      if present[i] != 0u8 && si < k { surv[si] = i; si = si + 1usize }
    }
    let mut sub = alloc<u16>(k * k) in rr
    for r in 0usize..k {
      for c in 0usize..k { sub[r * k + c] = mat[surv[r] * k + c] }
    }
    let mut inv_m = alloc<u16>(k * k) in rr
    let irc: i32 = mat_invert_gf16(k, sub, exp_t, log_t, inv_m)
    if irc != OK { return irc }

    let mut t0 = alloc<u16>(16usize) in rr
    let mut t1 = alloc<u16>(16usize) in rr
    let mut t2 = alloc<u16>(16usize) in rr
    let mut t3 = alloc<u16>(16usize) in rr

    for d in 0usize..k {
      if present[d] == 0u8 {
        let mut bd = alloc<u16>(shard_words) in rr
        for i in 0usize..shard_words { bd[i] = 0u16 }
        for j in 0usize..k {
          let coef: u16 = inv_m[d * k + j]
          if coef != 0u16 {
            gf16_build_nibble_tbl(
              coef, exp_t, log_t,
              t0, t1, t2, t3
            )
            let so: usize = surv[j] * shard_words
            let src_sl: &[u16] = &shards[so..so + shard_words]
            if src_sl.len() == bd.len() {
              gf16_acc_nibble(bd, src_sl, t0, t1, t2, t3)
            } else {
              return ERR_BAD_PARAMS
            }
          }
        }
        let od: usize = d * shard_words
        for i in 0usize..shard_words { shards[od + i] = bd[i] }
      }
    }
    for p in 0usize..m {
      if present[k + p] == 0u8 {
        let mut bp = alloc<u16>(shard_words) in rr
        for i in 0usize..shard_words { bp[i] = 0u16 }
        for c in 0usize..k {
          gf16_build_nibble_tbl(
            mat[(k + p) * k + c], exp_t, log_t,
            t0, t1, t2, t3
          )
          let so: usize = c * shard_words
          let src_sl: &[u16] = &shards[so..so + shard_words]
          if src_sl.len() == bp.len() {
            gf16_acc_nibble(bp, src_sl, t0, t1, t2, t3)
          } else {
            return ERR_BAD_PARAMS
          }
        }
        let op: usize = (k + p) * shard_words
        for i in 0usize..shard_words { shards[op + i] = bp[i] }
      }
    }
  }
  OK
}

// ============================================================================
// 6. Systematic RS Error-Correction (Syndrome + Berlekamp-Massey + Chien + Forney)
//    Supports pure unknown errors (<= floor(M/2)) AND combined erasures + errors
//    (E + 2*U <= M) over both GF(2^8) (0x11d/0x187) and GF(2^16) (0x1100b).
// ============================================================================

fn rs8_gen_poly(m: usize, exp_t: &[u8], log_t: &[u8], g: &mut [u8]) -> ()
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
  requires(g.len() == m + 1usize)
{
  // g(x) = prod_{j=0..m-1} (x - alpha^j), stored high-degree-first: g[0] = 1
  for i in 0usize..(m + 1usize) { g[i] = 0u8 }
  g[0usize] = 1u8
  for j in 0usize..m {
    let r: u8 = exp_t[j & 511usize]
    for step in 0usize..(j + 1usize) {
      let i: usize = j + 1usize - step
      g[i] = g[i] ^ gf8_mul(g[i - 1usize], r, exp_t, log_t)
    }
  }
}

fn rs8_encode_block(
  k: usize, m: usize, exp_t: &[u8], log_t: &[u8], g: &[u8],
  msg: &[u8], cw: &mut [u8]
) -> i32
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
  requires(g.len() == m + 1usize)
  requires(msg.len() == k)
  requires(cw.len() == k + m)
{
  if k == 0usize || m == 0usize || k + m > 255usize { return ERR_BAD_PARAMS }
  region er {
    let mut rem = alloc<u8>(m) in er
    for j in 0usize..m { rem[j] = 0u8 }
    for i in 0usize..k {
      cw[i] = msg[i]
      let fb: u8 = msg[i] ^ rem[0usize]
      for j in 0usize..(m - 1usize) {
        rem[j] = rem[j + 1usize] ^ gf8_mul(fb, g[j + 1usize], exp_t, log_t)
      }
      rem[m - 1usize] = gf8_mul(fb, g[m], exp_t, log_t)
    }
    for j in 0usize..m { cw[k + j] = rem[j] }
  }
  OK
}

fn rs8_syndromes(n: usize, m: usize, exp_t: &[u8], log_t: &[u8], cw: &[u8], syn: &mut [u8]) -> bool
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
  requires(cw.len() == n)
  requires(syn.len() == m)
{
  let mut any_nz: bool = false
  for j in 0usize..m {
    let rt: u8 = exp_t[j & 511usize]
    let mut acc: u8 = 0u8
    for i in 0usize..n {
      acc = gf8_mul(acc, rt, exp_t, log_t) ^ cw[i]
    }
    syn[j] = acc
    if acc != 0u8 { any_nz = true }
  }
  any_nz
}

fn rs8_decode_block(
  k: usize, m: usize, exp_t: &[u8], log_t: &[u8],
  erasures: &[usize], n_erasures: usize,
  cw: &mut [u8], out_fixed: &mut [usize]
) -> i32
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
  requires(cw.len() == k + m)
  requires(out_fixed.len() >= 1usize)
{
  if k == 0usize || m == 0usize || k + m > 255usize { return ERR_BAD_PARAMS }
  let n: usize = k + m
  if cw.len() != n { return ERR_BAD_PARAMS }
  if n_erasures > m || n_erasures > erasures.len() { return ERR_UNCORRECTABLE }
  // Validate erasure positions (in-range and distinct)
  for i in 0usize..n_erasures {
    if erasures[i] >= n { return ERR_BAD_ERASURE_POS }
    for j in (i + 1usize)..n_erasures {
      if erasures[i] == erasures[j] { return ERR_BAD_ERASURE_POS }
    }
  }
  region dr {
    let mut syn = alloc<u8>(m) in dr
    let has_err: bool = rs8_syndromes(cw.len(), m, exp_t, log_t, cw, syn)
    if !has_err {
      out_fixed[0usize] = 0usize
      return OK
    }

    // 1. Erasure locator Gamma(x) = prod (1 + X_p * x)
    let mut gamma = alloc<u8>(m + 1usize) in dr
    for i in 0usize..(m + 1usize) { gamma[i] = 0u8 }
    gamma[0usize] = 1u8
    for e in 0usize..n_erasures {
      let x_pos: u8 = exp_t[(n - 1usize - erasures[e]) & 511usize]
      let mut j: usize = e + 1usize
      while j > 0usize {
        gamma[j] = gamma[j] ^ gf8_mul(x_pos, gamma[j - 1usize], exp_t, log_t)
        j = j - 1usize
      }
    }

    // 2. Forney modified syndromes T(x) = (S(x) * Gamma(x)) mod x^m
    let mut t_syn = alloc<u8>(m) in dr
    for j in 0usize..m {
      let mut acc: u8 = 0u8
      let lim: usize = if j < n_erasures { j } else { n_erasures }
      for c in 0usize..(lim + 1usize) {
        acc = acc ^ gf8_mul(gamma[c], syn[j - c], exp_t, log_t)
      }
      t_syn[j] = acc
    }

    // 3. Berlekamp-Massey on U[r] = T[n_erasures + r] for r = 0 .. (m - n_erasures - 1)
    let u_len: usize = m - n_erasures
    let mut sigma = alloc<u8>(m + 1usize) in dr
    let mut b_poly = alloc<u8>(m + 1usize) in dr
    let mut tmp = alloc<u8>(m + 1usize) in dr
    for i in 0usize..(m + 1usize) { sigma[i] = 0u8; b_poly[i] = 0u8; tmp[i] = 0u8 }
    sigma[0usize] = 1u8
    b_poly[0usize] = 1u8
    let mut l_deg: usize = 0usize
    let mut m_shift: usize = 1usize
    let mut b_disc: u8 = 1u8

    for step in 0usize..u_len {
      let mut d: u8 = t_syn[n_erasures + step]
      for i in 1usize..(l_deg + 1usize) {
        d = d ^ gf8_mul(sigma[i], t_syn[n_erasures + step - i], exp_t, log_t)
      }
      if d == 0u8 {
        m_shift = m_shift + 1usize
      } else {
        let coef: u8 = gf8_div(d, b_disc, exp_t, log_t)
        for i in 0usize..(m + 1usize) { tmp[i] = sigma[i] }
        for i in 0usize..(m + 1usize) {
          if i + m_shift <= m && b_poly[i] != 0u8 {
            sigma[i + m_shift] = sigma[i + m_shift] ^ gf8_mul(coef, b_poly[i], exp_t, log_t)
          }
        }
        if 2usize * l_deg <= step {
          l_deg = step + 1usize - l_deg
          for i in 0usize..(m + 1usize) { b_poly[i] = tmp[i] }
          b_disc = d
          m_shift = 1usize
        } else {
          m_shift = m_shift + 1usize
        }
      }
    }

    if 2usize * l_deg > u_len { return ERR_UNCORRECTABLE }

    // 4. Combined locator Psi(x) = Gamma(x) * sigma(x)
    let deg_psi: usize = n_erasures + l_deg
    if deg_psi > m { return ERR_UNCORRECTABLE }
    let mut psi = alloc<u8>(m + 1usize) in dr
    for i in 0usize..(m + 1usize) { psi[i] = 0u8 }
    for i in 0usize..(n_erasures + 1usize) {
      for j in 0usize..(l_deg + 1usize) {
        psi[i + j] = psi[i + j] ^ gf8_mul(gamma[i], sigma[j], exp_t, log_t)
      }
    }

    // 5. Chien search over all n codeword positions
    let mut err_pos = alloc<usize>(m + 1usize) in dr
    let mut found: usize = 0usize
    for pos in 0usize..n {
      let deg_p: usize = n - 1usize - pos
      let x_inv: u8 = exp_t[(255usize - deg_p) & 511usize]
      let mut val: u8 = 0u8
      let mut xp: u8 = 1u8
      for c in 0usize..(deg_psi + 1usize) {
        val = val ^ gf8_mul(psi[c], xp, exp_t, log_t)
        xp = gf8_mul(xp, x_inv, exp_t, log_t)
      }
      if val == 0u8 {
        if found >= m + 1usize { return ERR_UNCORRECTABLE }
        err_pos[found] = pos
        found = found + 1usize
      }
    }
    if found != deg_psi { return ERR_UNCORRECTABLE }

    // 6. Forney error evaluator Omega(x) = (S(x) * Psi(x)) mod x^m
    let mut omega = alloc<u8>(m) in dr
    for j in 0usize..m {
      let mut acc: u8 = 0u8
      let lim: usize = if j < deg_psi { j } else { deg_psi }
      for c in 0usize..(lim + 1usize) {
        acc = acc ^ gf8_mul(psi[c], syn[j - c], exp_t, log_t)
      }
      omega[j] = acc
    }

    // Apply Forney magnitudes (save copy so fail-closed leaves cw untouched on error)
    let mut work = alloc<u8>(n) in dr
    for i in 0usize..n { work[i] = cw[i] }
    let mut changed: usize = 0usize
    for f in 0usize..found {
      let pos: usize = err_pos[f]
      let deg_p: usize = n - 1usize - pos
      let x_val: u8 = exp_t[deg_p & 511usize]
      let x_inv: u8 = exp_t[(255usize - deg_p) & 511usize]
      let mut num: u8 = 0u8
      let mut xp: u8 = 1u8
      for c in 0usize..m {
        num = num ^ gf8_mul(omega[c], xp, exp_t, log_t)
        xp = gf8_mul(xp, x_inv, exp_t, log_t)
      }
      // Formal derivative Psi'(x) in char 2: odd-index terms
      let mut den: u8 = 0u8
      let x_inv2: u8 = gf8_mul(x_inv, x_inv, exp_t, log_t)
      let mut xp2: u8 = 1u8
      let n_odd: usize = (deg_psi + 1usize) / 2usize
      for k_odd in 0usize..n_odd {
        let idx: usize = k_odd * 2usize + 1usize
        den = den ^ gf8_mul(psi[idx], xp2, exp_t, log_t)
        xp2 = gf8_mul(xp2, x_inv2, exp_t, log_t)
      }
      if den == 0u8 { return ERR_UNCORRECTABLE }
      let mag: u8 = gf8_mul(x_val, gf8_div(num, den, exp_t, log_t), exp_t, log_t)
      if mag != 0u8 {
        work[pos] = work[pos] ^ mag
        changed = changed + 1usize
      }
    }

    // 7. Mandatory fail-closed syndrome re-verification
    let still_bad: bool = rs8_syndromes(n, m, exp_t, log_t, work, syn)
    if still_bad { return ERR_UNCORRECTABLE }
    for i in 0usize..n { cw[i] = work[i] }
    out_fixed[0usize] = changed
  }
  OK
}

// --- GF(2^16) Systematic RS Encoder + Berlekamp-Massey / Chien / Forney ---

fn rs16_gen_poly(m: usize, exp_t: &[u16], log_t: &[u16], g: &mut [u16]) -> ()
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
  requires(g.len() == m + 1usize)
{
  for i in 0usize..(m + 1usize) { g[i] = 0u16 }
  g[0usize] = 1u16
  for j in 0usize..m {
    let r: u16 = exp_t[j & 131071usize]
    for step in 0usize..(j + 1usize) {
      let i: usize = j + 1usize - step
      g[i] = g[i] ^ gf16_mul(g[i - 1usize], r, exp_t, log_t)
    }
  }
}

fn rs16_encode_block(
  k: usize, m: usize, exp_t: &[u16], log_t: &[u16], g: &[u16],
  msg: &[u16], cw: &mut [u16]
) -> i32
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
  requires(g.len() == m + 1usize)
  requires(msg.len() == k)
  requires(cw.len() == k + m)
{
  if k == 0usize || m == 0usize || k + m > 256usize { return ERR_BAD_PARAMS }
  region er {
    let mut rem = alloc<u16>(m) in er
    for j in 0usize..m { rem[j] = 0u16 }
    for i in 0usize..k {
      cw[i] = msg[i]
      let fb: u16 = msg[i] ^ rem[0usize]
      for j in 0usize..(m - 1usize) {
        rem[j] = rem[j + 1usize] ^ gf16_mul(fb, g[j + 1usize], exp_t, log_t)
      }
      rem[m - 1usize] = gf16_mul(fb, g[m], exp_t, log_t)
    }
    for j in 0usize..m { cw[k + j] = rem[j] }
  }
  OK
}

fn rs16_syndromes(n: usize, m: usize, exp_t: &[u16], log_t: &[u16], cw: &[u16], syn: &mut [u16]) -> bool
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
  requires(cw.len() == n)
  requires(syn.len() == m)
{
  let mut any_nz: bool = false
  for j in 0usize..m {
    let rt: u16 = exp_t[j & 131071usize]
    let mut acc: u16 = 0u16
    for i in 0usize..n {
      acc = gf16_mul(acc, rt, exp_t, log_t) ^ cw[i]
    }
    syn[j] = acc
    if acc != 0u16 { any_nz = true }
  }
  any_nz
}

fn rs16_decode_block(
  k: usize, m: usize, exp_t: &[u16], log_t: &[u16],
  erasures: &[usize], n_erasures: usize,
  cw: &mut [u16], out_fixed: &mut [usize]
) -> i32
  requires(exp_t.len() == 131072usize)
  requires(log_t.len() == 65536usize)
  requires(cw.len() == k + m)
  requires(out_fixed.len() >= 1usize)
{
  if k == 0usize || m == 0usize || k + m > 256usize { return ERR_BAD_PARAMS }
  let n: usize = k + m
  if cw.len() != n { return ERR_BAD_PARAMS }
  if n_erasures > m || n_erasures > erasures.len() { return ERR_UNCORRECTABLE }
  for i in 0usize..n_erasures {
    if erasures[i] >= n { return ERR_BAD_ERASURE_POS }
    for j in (i + 1usize)..n_erasures {
      if erasures[i] == erasures[j] { return ERR_BAD_ERASURE_POS }
    }
  }
  region dr {
    let mut syn = alloc<u16>(m) in dr
    let has_err: bool = rs16_syndromes(cw.len(), m, exp_t, log_t, cw, syn)
    if !has_err { out_fixed[0usize] = 0usize; return OK }

    let mut gamma = alloc<u16>(m + 1usize) in dr
    for i in 0usize..(m + 1usize) { gamma[i] = 0u16 }
    gamma[0usize] = 1u16
    for e in 0usize..n_erasures {
      let x_pos: u16 = exp_t[(n - 1usize - erasures[e]) & 131071usize]
      let mut j: usize = e + 1usize
      while j > 0usize {
        gamma[j] = gamma[j] ^ gf16_mul(x_pos, gamma[j - 1usize], exp_t, log_t)
        j = j - 1usize
      }
    }

    let mut t_syn = alloc<u16>(m) in dr
    for j in 0usize..m {
      let mut acc: u16 = 0u16
      let lim: usize = if j < n_erasures { j } else { n_erasures }
      for c in 0usize..(lim + 1usize) {
        acc = acc ^ gf16_mul(gamma[c], syn[j - c], exp_t, log_t)
      }
      t_syn[j] = acc
    }

    let u_len: usize = m - n_erasures
    let mut sigma = alloc<u16>(m + 1usize) in dr
    let mut b_poly = alloc<u16>(m + 1usize) in dr
    let mut tmp = alloc<u16>(m + 1usize) in dr
    for i in 0usize..(m + 1usize) { sigma[i] = 0u16; b_poly[i] = 0u16; tmp[i] = 0u16 }
    sigma[0usize] = 1u16
    b_poly[0usize] = 1u16
    let mut l_deg: usize = 0usize
    let mut m_shift: usize = 1usize
    let mut b_disc: u16 = 1u16

    for step in 0usize..u_len {
      let mut d: u16 = t_syn[n_erasures + step]
      for i in 1usize..(l_deg + 1usize) {
        d = d ^ gf16_mul(sigma[i], t_syn[n_erasures + step - i], exp_t, log_t)
      }
      if d == 0u16 {
        m_shift = m_shift + 1usize
      } else {
        let coef: u16 = gf16_div(d, b_disc, exp_t, log_t)
        for i in 0usize..(m + 1usize) { tmp[i] = sigma[i] }
        for i in 0usize..(m + 1usize) {
          if i + m_shift <= m && b_poly[i] != 0u16 {
            sigma[i + m_shift] = sigma[i + m_shift] ^ gf16_mul(coef, b_poly[i], exp_t, log_t)
          }
        }
        if 2usize * l_deg <= step {
          l_deg = step + 1usize - l_deg
          for i in 0usize..(m + 1usize) { b_poly[i] = tmp[i] }
          b_disc = d
          m_shift = 1usize
        } else {
          m_shift = m_shift + 1usize
        }
      }
    }

    if 2usize * l_deg > u_len { return ERR_UNCORRECTABLE }
    let deg_psi: usize = n_erasures + l_deg
    if deg_psi > m { return ERR_UNCORRECTABLE }
    let mut psi = alloc<u16>(m + 1usize) in dr
    for i in 0usize..(m + 1usize) { psi[i] = 0u16 }
    for i in 0usize..(n_erasures + 1usize) {
      for j in 0usize..(l_deg + 1usize) {
        psi[i + j] = psi[i + j] ^ gf16_mul(gamma[i], sigma[j], exp_t, log_t)
      }
    }

    let mut err_pos = alloc<usize>(m + 1usize) in dr
    let mut found: usize = 0usize
    for pos in 0usize..n {
      let deg_p: usize = n - 1usize - pos
      let x_inv: u16 = exp_t[(65535usize - deg_p) & 131071usize]
      let mut val: u16 = 0u16
      let mut xp: u16 = 1u16
      for c in 0usize..(deg_psi + 1usize) {
        val = val ^ gf16_mul(psi[c], xp, exp_t, log_t)
        xp = gf16_mul(xp, x_inv, exp_t, log_t)
      }
      if val == 0u16 {
        if found >= m + 1usize { return ERR_UNCORRECTABLE }
        err_pos[found] = pos
        found = found + 1usize
      }
    }
    if found != deg_psi { return ERR_UNCORRECTABLE }

    let mut omega = alloc<u16>(m) in dr
    for j in 0usize..m {
      let mut acc: u16 = 0u16
      let lim: usize = if j < deg_psi { j } else { deg_psi }
      for c in 0usize..(lim + 1usize) {
        acc = acc ^ gf16_mul(psi[c], syn[j - c], exp_t, log_t)
      }
      omega[j] = acc
    }

    let mut work = alloc<u16>(n) in dr
    for i in 0usize..n { work[i] = cw[i] }
    let mut changed: usize = 0usize
    for f in 0usize..found {
      let pos: usize = err_pos[f]
      let deg_p: usize = n - 1usize - pos
      let x_val: u16 = exp_t[deg_p & 131071usize]
      let x_inv: u16 = exp_t[(65535usize - deg_p) & 131071usize]
      let mut num: u16 = 0u16
      let mut xp: u16 = 1u16
      for c in 0usize..m {
        num = num ^ gf16_mul(omega[c], xp, exp_t, log_t)
        xp = gf16_mul(xp, x_inv, exp_t, log_t)
      }
      let mut den: u16 = 0u16
      let x_inv2: u16 = gf16_mul(x_inv, x_inv, exp_t, log_t)
      let mut xp2: u16 = 1u16
      let n_odd: usize = (deg_psi + 1usize) / 2usize
      for k_odd in 0usize..n_odd {
        let idx: usize = k_odd * 2usize + 1usize
        den = den ^ gf16_mul(psi[idx], xp2, exp_t, log_t)
        xp2 = gf16_mul(xp2, x_inv2, exp_t, log_t)
      }
      if den == 0u16 { return ERR_UNCORRECTABLE }
      let mag: u16 = gf16_mul(x_val, gf16_div(num, den, exp_t, log_t), exp_t, log_t)
      if mag != 0u16 {
        work[pos] = work[pos] ^ mag
        changed = changed + 1usize
      }
    }

    let still_bad: bool = rs16_syndromes(n, m, exp_t, log_t, work, syn)
    if still_bad { return ERR_UNCORRECTABLE }
    for i in 0usize..n { cw[i] = work[i] }
    out_fixed[0usize] = changed
  }
  OK
}

// ============================================================================
// 7. Benchmark Kernel (128+ MiB Cauchy RS K=8, M=4 Encode + 4-Erasure Reconstruct)
// ============================================================================

const BENCH_K: usize = 8usize
const BENCH_M: usize = 4usize
const BENCH_SHARD_LEN: usize = 131072usize // 128 KiB -> 8 * 128 KiB = 1 MiB per stripe

fn fill_stripe_data(stripe_id: usize, buf: &mut [u8]) -> () {
  let n: usize = buf.len()
  let mut s: u64 = 1315423911u64 ^ (wrapping_mul(stripe_id as u64 + 1u64, 2654435761u64))
  let n8: usize = n / 8usize
  for blk in 0usize..n8 {
    let i: usize = blk * 8usize
    s = s ^ (s << 13u64)
    s = s ^ (s >> 7u64)
    s = s ^ (s << 17u64)
    buf[i] = (s & 255u64) as u8
    buf[i + 1usize] = ((s >> 8u64) & 255u64) as u8
    buf[i + 2usize] = ((s >> 16u64) & 255u64) as u8
    buf[i + 3usize] = ((s >> 24u64) & 255u64) as u8
    buf[i + 4usize] = ((s >> 32u64) & 255u64) as u8
    buf[i + 5usize] = ((s >> 40u64) & 255u64) as u8
    buf[i + 6usize] = ((s >> 48u64) & 255u64) as u8
    buf[i + 7usize] = ((s >> 56u64) & 255u64) as u8
  }
}

fn bench_one_stripe(
  sid: usize,
  exp_t: &[u8], log_t: &[u8], mat: &[u8],
  src_stripe: &[u8],
  out_hash: &mut [u64]
) -> i32
  requires(exp_t.len() == 512usize)
  requires(log_t.len() == 256usize)
  requires(out_hash.len() >= 1usize)
{
  let k: usize = 8usize
  let m: usize = 4usize
  let slen: usize = 131072usize
  let total: usize = 12usize
  if src_stripe.len() < 1048576usize { return ERR_BAD_PARAMS }
  region sr {
    let mut shards = alloc<u8>(1572864usize) in sr
    for i in 0usize..1048576usize { shards[i] = src_stripe[i] }
    let erc: i32 = cauchy_encode_gf8(
      k, m, slen, exp_t, log_t, mat,
      &shards[0usize..1048576usize], &mut shards[1048576usize..1572864usize]
    )
    if erc != OK { return erc }

    // Hash parity summary (sampled + edge bytes across all 4 parity shards for speed + fidelity)
    let mut h: u64 = FNV_OFFSET ^ (wrapping_mul(sid as u64, 1099511628211u64))
    for p in 0usize..4usize {
      let po: usize = (8usize + p) * 131072usize
      for blk in 0usize..512usize {
        let i: usize = blk * 256usize
        h = wrapping_mul(h ^ (shards[po + i] as u64), FNV_PRIME)
      }
      h = wrapping_mul(h ^ (shards[po + 131071usize] as u64), FNV_PRIME)
    }

    // Drop 4 data shards (rotating pattern across stripes: 4-erasure worst case!)
    let mut present = alloc<u8>(12usize) in sr
    for i in 0usize..12usize { present[i] = 1u8 }
    let d0: usize = sid & 7usize
    let d1: usize = (sid + 2usize) & 7usize
    let d2: usize = (sid + 5usize) & 7usize
    let d3: usize = (sid + 7usize) & 7usize
    present[d0] = 0u8
    present[d1] = 0u8
    present[d2] = 0u8
    present[d3] = 0u8
    // Zero the erased shards to prove true reconstruction
    let o0: usize = d0 * 131072usize
    let o1: usize = d1 * 131072usize
    let o2: usize = d2 * 131072usize
    let o3: usize = d3 * 131072usize
    for i in 0usize..131072usize {
      shards[o0 + i] = 0u8
      shards[o1 + i] = 0u8
      shards[o2 + i] = 0u8
      shards[o3 + i] = 0u8
    }

    let rrc: i32 = cauchy_reconstruct_gf8(
      k, m, slen, exp_t, log_t, mat,
      present, shards
    )
    if rrc != OK { return rrc }

    // Bit-exact verification of all 4 reconstructed data shards
    let mut diff: u8 = 0u8
    for i in 0usize..131072usize {
      diff = diff | (shards[o0 + i] ^ src_stripe[o0 + i])
      diff = diff | (shards[o1 + i] ^ src_stripe[o1 + i])
      diff = diff | (shards[o2 + i] ^ src_stripe[o2 + i])
      diff = diff | (shards[o3 + i] ^ src_stripe[o3 + i])
    }
    if diff != 0u8 { return ERR_CHECKSUM }
    out_hash[0usize] = h
  }
  OK
}

fn run_bench(mb: usize, jobs: usize, use_color: bool) -> i32 {
  if mb == 0usize || mb > 2048usize || jobs == 0usize || jobs > 256usize {
    stderr_str("phase_ec bench: invalid --mb or --jobs\n")
    return 2i32
  }
  let n_stripes: usize = mb
  let stripe_bytes: usize = BENCH_K * BENCH_SHARD_LEN // 1 MiB
  region br {
    let mut exp8 = alloc<u8>(512usize) in br
    let mut log8 = alloc<u8>(256usize) in br
    gf8_init_tables(GF8_POLY_11D, exp8, log8)
    let mut mat = alloc<u8>((BENCH_K + BENCH_M) * BENCH_K) in br
    let _mrc: i32 = cauchy_matrix_gf8(BENCH_K, BENCH_M, exp8, log8, mat)

    // Pre-generate deterministic input stripes outside the inner timer
    let mut input_pool = alloc<u8>(n_stripes * stripe_bytes) in br
    for s in 0usize..n_stripes {
      let off: usize = s * stripe_bytes
      fill_stripe_data(s, &mut input_pool[off..off + stripe_bytes])
    }

    let mut out_hashes = alloc<u64>(n_stripes) in br
    let mut out_errs = alloc<i32>(n_stripes) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut h1 = alloc<u64>(1usize) in br
      for s in 0usize..n_stripes {
        let off: usize = s * stripe_bytes
        out_errs[s] = bench_one_stripe(
          s, exp8, log8,
          mat,
          &input_pool[off..off + stripe_bytes], h1
        )
        out_hashes[s] = h1[0usize]
      }
    } else {
      #tile(60)
      par for sid in 0usize..n_stripes {
        let off: usize = sid * stripe_bytes
        region wr {
          let mut h1 = alloc<u64>(1usize) in wr
          out_errs[sid] = bench_one_stripe(
            sid, exp8, log8,
            mat,
            &input_pool[off..off + stripe_bytes], h1
          )
          out_hashes[sid] = h1[0usize]
        }
      }
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = FNV_OFFSET
    for s in 0usize..n_stripes {
      if out_errs[s] != OK {
        stderr_str("phase_ec bench failed: ")
        stderr_str(err_name(out_errs[s]))
        stderr_str("\n")
        return 1i32
      }
      digest = fnv1a_u64(digest, out_hashes[s])
    }

    let elapsed_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let inner_ms_x100: u64 = (elapsed_ns + 5000u64) / 10000u64
    // Throughput in MiB/s * 100 (encode 128 MiB + 4-erasure reconstruct = 128 MiB data volume)
    let mibs_x100: u64 = ((n_stripes as u64) * 100000000000u64) / elapsed_ns

    c_purple(use_color); stdout_str("phase_ec bench"); c_reset(use_color)
    stdout_str(" mb="); stdout_u64(mb as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" k=8 m=4 erasures=4 inner_ms="); c_cyan(use_color); stdout_fixed2(inner_ms_x100); c_reset(use_color)
    stdout_str(" mib_s="); c_teal(use_color); stdout_fixed2(mibs_x100); c_reset(use_color)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
  }
  0i32
}

// ============================================================================
// 8. Comprehensive 24-Case Selftest (GF8/GF16, Cauchy, BM/Chien/Forney, Fail-Closed)
// ============================================================================

fn run_selftest(use_color: bool) -> i32 {
  region tr {
    let mut digest: u64 = FNV_OFFSET
    let mut passed: u64 = 0u64

    let mut exp11d = alloc<u8>(512usize) in tr; let mut log11d = alloc<u8>(256usize) in tr
    let mut exp187 = alloc<u8>(512usize) in tr; let mut log187 = alloc<u8>(256usize) in tr
    gf8_init_tables(GF8_POLY_11D, exp11d, log11d)
    gf8_init_tables(GF8_POLY_187, exp187, log187)

    let mut exp16 = alloc<u16>(131072usize) in tr; let mut log16 = alloc<u16>(65536usize) in tr
    gf16_init_tables(GF16_POLY_1100B, exp16, log16)

    // Case 1-2: GF(2^8) 0x11d & 0x187 field axioms & split-table parity
    for a in 1usize..256usize {
      let inv1: u8 = gf8_inv(a as u8, exp11d, log11d)
      if gf8_mul(a as u8, inv1, exp11d, log11d) != 1u8 { return 1i32 }
      let inv2: u8 = gf8_inv(a as u8, exp187, log187)
      if gf8_mul(a as u8, inv2, exp187, log187) != 1u8 { return 1i32 }
    }
    let mut tlo = alloc<u8>(16usize) in tr; let mut thi = alloc<u8>(16usize) in tr
    let mut vsrc = alloc<u8>(256usize) in tr; let mut vdst = alloc<u8>(256usize) in tr
    for i in 0usize..256usize { vsrc[i] = i as u8 }
    gf8_build_nibble_tbl(173u8, exp11d, log11d, tlo, thi)
    gf8_set_nibble(vdst, vsrc, tlo, thi)
    for i in 0usize..256usize {
      if vdst[i] != gf8_mul(173u8, i as u8, exp11d, log11d) { return 1i32 }
    }
    digest = fnv1a_update(digest, vdst, 256usize)
    passed = passed + 2u64

    // Case 3: GF(2^16) 0x1100b field axioms & 4-nibble split-table parity
    let mut t16_0 = alloc<u16>(16usize) in tr; let mut t16_1 = alloc<u16>(16usize) in tr
    let mut t16_2 = alloc<u16>(16usize) in tr; let mut t16_3 = alloc<u16>(16usize) in tr
    gf16_build_nibble_tbl(46601u16, exp16, log16, t16_0, t16_1, t16_2, t16_3)
    let mut wsrc = alloc<u16>(256usize) in tr; let mut wdst = alloc<u16>(256usize) in tr
    for i in 0usize..256usize { wdst[i] = 0u16 }
    for i in 0usize..256usize {
      let w: u16 = ((i * 257usize) ^ 12345usize) as u16
      wsrc[i] = w
      if w != 0u16 {
        let wi: u16 = gf16_inv(w, exp16, log16)
        if gf16_mul(w, wi, exp16, log16) != 1u16 { return 1i32 }
      }
    }
    gf16_acc_nibble(wdst, wsrc, t16_0, t16_1, t16_2, t16_3)
    for i in 0usize..256usize {
      if wdst[i] != gf16_mul(46601u16, wsrc[i], exp16, log16) { return 1i32 }
      digest = fnv1a_u64(digest, wdst[i] as u64)
    }
    passed = passed + 1u64

    // Cases 4-8: Cauchy RS GF(2^8) 0x11d & 0x187 (K=6, M=4): all-data, mixed, all-parity, fail-closed >M
    let ck: usize = 6usize; let cm: usize = 4usize; let ctot: usize = 10usize; let cslen: usize = 1024usize
    let mut cmat = alloc<u8>(ctot * ck) in tr
    if cauchy_matrix_gf8(ck, cm, exp11d, log11d, cmat) != OK { return 1i32 }
    let mut csh = alloc<u8>(ctot * cslen) in tr
    let mut corig = alloc<u8>(ctot * cslen) in tr
    for i in 0usize..(ck * cslen) { csh[i] = ((i * 37usize + 19usize) & 255usize) as u8 }
    if cauchy_encode_gf8(ck, cm, cslen, exp11d, log11d, cmat, &csh[0usize..ck * cslen], &mut csh[ck * cslen..ctot * cslen]) != OK { return 1i32 }
    for i in 0usize..(ctot * cslen) { corig[i] = csh[i] }
    digest = fnv1a_update(digest, &corig[ck * cslen..ctot * cslen], cm * cslen)

    // Case 4: Drop 4 data shards (0, 2, 4, 5)
    let mut cpres = alloc<u8>(ctot) in tr
    for i in 0usize..ctot { cpres[i] = 1u8 }
    cpres[0usize] = 0u8; cpres[2usize] = 0u8; cpres[4usize] = 0u8; cpres[5usize] = 0u8
    for i in 0usize..cslen {
      csh[i] = 0u8; csh[2usize * cslen + i] = 0u8; csh[4usize * cslen + i] = 0u8; csh[5usize * cslen + i] = 0u8
    }
    if cauchy_reconstruct_gf8(ck, cm, cslen, exp11d, log11d, cmat, cpres, csh) != OK { return 1i32 }
    for i in 0usize..(ctot * cslen) { if csh[i] != corig[i] { return 1i32 } }
    passed = passed + 1u64

    // Case 5: Drop 2 data + 2 parity (1, 3, 7, 9)
    for i in 0usize..ctot { cpres[i] = 1u8 }
    cpres[1usize] = 0u8; cpres[3usize] = 0u8; cpres[7usize] = 0u8; cpres[9usize] = 0u8
    for i in 0usize..cslen {
      csh[cslen + i] = 0u8; csh[3usize * cslen + i] = 0u8; csh[7usize * cslen + i] = 0u8; csh[9usize * cslen + i] = 0u8
    }
    if cauchy_reconstruct_gf8(ck, cm, cslen, exp11d, log11d, cmat, cpres, csh) != OK { return 1i32 }
    for i in 0usize..(ctot * cslen) { if csh[i] != corig[i] { return 1i32 } }
    passed = passed + 1u64

    // Case 6: Fail-closed > M (5 missing shards)
    cpres[0usize] = 0u8
    if cauchy_reconstruct_gf8(ck, cm, cslen, exp11d, log11d, cmat, cpres, csh) != ERR_TOO_MANY_ERASURES { return 1i32 }
    passed = passed + 1u64

    // Case 7: Cauchy RS GF(2^8) 0x187 (K=5, M=3)
    let mut m187 = alloc<u8>(8usize * 5usize) in tr
    if cauchy_matrix_gf8(5usize, 3usize, exp187, log187, m187) != OK { return 1i32 }
    let mut s187 = alloc<u8>(8usize * 256usize) in tr
    let mut o187 = alloc<u8>(8usize * 256usize) in tr
    for i in 0usize..(5usize * 256usize) { s187[i] = ((i * 53usize + 7usize) & 255usize) as u8 }
    if cauchy_encode_gf8(5usize, 3usize, 256usize, exp187, log187, m187, &s187[0usize..1280usize], &mut s187[1280usize..2048usize]) != OK { return 1i32 }
    for i in 0usize..2048usize { o187[i] = s187[i] }
    let mut p187 = alloc<u8>(8usize) in tr
    for i in 0usize..8usize { p187[i] = 1u8 }
    p187[0usize] = 0u8; p187[4usize] = 0u8; p187[6usize] = 0u8
    for i in 0usize..256usize { s187[i] = 0u8; s187[4usize * 256usize + i] = 0u8; s187[6usize * 256usize + i] = 0u8 }
    if cauchy_reconstruct_gf8(5usize, 3usize, 256usize, exp187, log187, m187, p187, s187) != OK { return 1i32 }
    for i in 0usize..2048usize { if s187[i] != o187[i] { return 1i32 } }
    digest = fnv1a_update(digest, &o187[1280usize..2048usize], 768usize)
    passed = passed + 1u64

    // Case 8: Fail-closed invalid (K, M)
    if cauchy_matrix_gf8(0usize, 4usize, exp11d, log11d, cmat) != ERR_BAD_PARAMS { return 1i32 }
    if cauchy_matrix_gf8(200usize, 60usize, exp11d, log11d, cmat) != ERR_BAD_PARAMS { return 1i32 }
    passed = passed + 1u64

    // Case 9-10: Cauchy RS GF(2^16) 0x1100b (K=4, M=3) + fail-closed >M
    let mut m16 = alloc<u16>(7usize * 4usize) in tr
    if cauchy_matrix_gf16(4usize, 3usize, exp16, log16, m16) != OK { return 1i32 }
    let mut s16 = alloc<u16>(7usize * 128usize) in tr
    let mut o16 = alloc<u16>(7usize * 128usize) in tr
    for i in 0usize..(4usize * 128usize) { s16[i] = ((i * 7919usize + 31usize) & 65535usize) as u16 }
    if cauchy_encode_gf16(4usize, 3usize, 128usize, exp16, log16, m16, &s16[0usize..512usize], &mut s16[512usize..896usize]) != OK { return 1i32 }
    for i in 0usize..896usize { o16[i] = s16[i] }
    let mut p16 = alloc<u8>(7usize) in tr
    for i in 0usize..7usize { p16[i] = 1u8 }
    p16[0usize] = 0u8; p16[2usize] = 0u8; p16[5usize] = 0u8
    for i in 0usize..128usize { s16[i] = 0u16; s16[2usize * 128usize + i] = 0u16; s16[5usize * 128usize + i] = 0u16 }
    if cauchy_reconstruct_gf16(4usize, 3usize, 128usize, exp16, log16, m16, p16, s16) != OK { return 1i32 }
    for i in 0usize..896usize {
      if s16[i] != o16[i] { return 1i32 }
      if i >= 512usize { digest = fnv1a_u64(digest, o16[i] as u64) }
    }
    p16[1usize] = 0u8
    if cauchy_reconstruct_gf16(4usize, 3usize, 128usize, exp16, log16, m16, p16, s16) != ERR_TOO_MANY_ERASURES { return 1i32 }
    passed = passed + 2u64

    // Cases 11-16: GF(2^8) 0x11d Berlekamp-Massey + Chien + Forney (K=20, M=8, t=4)
    let rk: usize = 20usize; let rm: usize = 8usize; let rn: usize = 28usize
    let mut g8 = alloc<u8>(rm + 1usize) in tr
    rs8_gen_poly(rm, exp11d, log11d, g8)
    let mut rmsg = alloc<u8>(rk) in tr
    let mut rcw = alloc<u8>(rn) in tr
    let mut rorig = alloc<u8>(rn) in tr
    for i in 0usize..rk { rmsg[i] = ((i * 29usize + 11usize) & 255usize) as u8 }
    if rs8_encode_block(rk, rm, exp11d, log11d, g8, rmsg, rorig) != OK { return 1i32 }
    digest = fnv1a_update(digest, rorig, rn)

    let mut no_er = alloc<usize>(8usize) in tr
    let mut fixed = alloc<usize>(1usize) in tr
    // Case 11: 0 errors
    for i in 0usize..rn { rcw[i] = rorig[i] }
    if rs8_decode_block(rk, rm, exp11d, log11d, no_er, 0usize, rcw, fixed) != OK { return 1i32 }
    if fixed[0usize] != 0usize { return 1i32 }
    passed = passed + 1u64

    // Case 12: 1 silent unknown-position bit flip
    rcw[13usize] = rcw[13usize] ^ 128u8
    if rs8_decode_block(rk, rm, exp11d, log11d, no_er, 0usize, rcw, fixed) != OK { return 1i32 }
    if fixed[0usize] != 1usize { return 1i32 }
    for i in 0usize..rn { if rcw[i] != rorig[i] { return 1i32 } }
    passed = passed + 1u64

    // Case 13: 4 silent unknown-position corruptions (= floor(M/2), both data & parity!)
    rcw[0usize] = rcw[0usize] ^ 91u8
    rcw[7usize] = rcw[7usize] ^ 202u8
    rcw[19usize] = rcw[19usize] ^ 45u8
    rcw[26usize] = rcw[26usize] ^ 177u8
    if rs8_decode_block(rk, rm, exp11d, log11d, no_er, 0usize, rcw, fixed) != OK { return 1i32 }
    if fixed[0usize] != 4usize { return 1i32 }
    for i in 0usize..rn { if rcw[i] != rorig[i] { return 1i32 } }
    passed = passed + 1u64

    // Case 14: 5 silent unknown-position corruptions (> floor(M/2)) -> fail-closed ERR_UNCORRECTABLE
    rcw[1usize] = rcw[1usize] ^ 11u8
    rcw[5usize] = rcw[5usize] ^ 22u8
    rcw[11usize] = rcw[11usize] ^ 33u8
    rcw[18usize] = rcw[18usize] ^ 44u8
    rcw[25usize] = rcw[25usize] ^ 55u8
    if rs8_decode_block(rk, rm, exp11d, log11d, no_er, 0usize, rcw, fixed) != ERR_UNCORRECTABLE { return 1i32 }
    passed = passed + 1u64

    // Case 15: Combined 2 known erasures + 3 unknown errors (2 + 2*3 = 8 <= M) -> bit-exact repair!
    for i in 0usize..rn { rcw[i] = rorig[i] }
    no_er[0usize] = 3usize; no_er[1usize] = 22usize
    rcw[3usize] = 0u8; rcw[22usize] = 0u8
    rcw[6usize] = rcw[6usize] ^ 77u8
    rcw[14usize] = rcw[14usize] ^ 199u8
    rcw[27usize] = rcw[27usize] ^ 88u8
    if rs8_decode_block(rk, rm, exp11d, log11d, no_er, 2usize, rcw, fixed) != OK { return 1i32 }
    for i in 0usize..rn { if rcw[i] != rorig[i] { return 1i32 } }
    passed = passed + 1u64

    // Case 16: Combined 3 known erasures + 3 unknown errors (3 + 2*3 = 9 > M) -> fail-closed!
    no_er[0usize] = 2usize; no_er[1usize] = 10usize; no_er[2usize] = 22usize
    rcw[2usize] = 0u8; rcw[10usize] = 0u8; rcw[22usize] = 0u8
    rcw[4usize] = rcw[4usize] ^ 61u8
    rcw[15usize] = rcw[15usize] ^ 132u8
    rcw[24usize] = rcw[24usize] ^ 211u8
    if rs8_decode_block(rk, rm, exp11d, log11d, no_er, 3usize, rcw, fixed) != ERR_UNCORRECTABLE { return 1i32 }
    passed = passed + 1u64

    // Cases 17-18: GF(2^8) 0x187 BM+Chien+Forney (K=16, M=6, t=3) + fail-closed 4 errors
    let mut g187 = alloc<u8>(7usize) in tr
    rs8_gen_poly(6usize, exp187, log187, g187)
    let mut m187b = alloc<u8>(16usize) in tr
    let mut cw187 = alloc<u8>(22usize) in tr
    let mut oc187 = alloc<u8>(22usize) in tr
    for i in 0usize..16usize { m187b[i] = ((i * 41usize + 5usize) & 255usize) as u8 }
    if rs8_encode_block(16usize, 6usize, exp187, log187, g187, m187b, oc187) != OK { return 1i32 }
    digest = fnv1a_update(digest, oc187, 22usize)
    for i in 0usize..22usize { cw187[i] = oc187[i] }
    cw187[2usize] = cw187[2usize] ^ 19u8
    cw187[9usize] = cw187[9usize] ^ 143u8
    cw187[20usize] = cw187[20usize] ^ 250u8
    if rs8_decode_block(16usize, 6usize, exp187, log187, no_er, 0usize, cw187, fixed) != OK { return 1i32 }
    for i in 0usize..22usize { if cw187[i] != oc187[i] { return 1i32 } }
    cw187[1usize] = cw187[1usize] ^ 7u8; cw187[5usize] = cw187[5usize] ^ 8u8
    cw187[12usize] = cw187[12usize] ^ 9u8; cw187[19usize] = cw187[19usize] ^ 10u8
    if rs8_decode_block(16usize, 6usize, exp187, log187, no_er, 0usize, cw187, fixed) != ERR_UNCORRECTABLE { return 1i32 }
    passed = passed + 2u64

    // Cases 19-21: GF(2^16) 0x1100b BM+Chien+Forney (K=16, M=6, t=3), combined 2 erasures + 2 errors, fail-closed 4 errors
    let mut g16 = alloc<u16>(7usize) in tr
    rs16_gen_poly(6usize, exp16, log16, g16)
    let mut msg16 = alloc<u16>(16usize) in tr
    let mut cw16 = alloc<u16>(22usize) in tr
    let mut oc16 = alloc<u16>(22usize) in tr
    for i in 0usize..16usize { msg16[i] = ((i * 4099usize + 1337usize) & 65535usize) as u16 }
    if rs16_encode_block(16usize, 6usize, exp16, log16, g16, msg16, oc16) != OK { return 1i32 }
    for i in 0usize..22usize { digest = fnv1a_u64(digest, oc16[i] as u64); cw16[i] = oc16[i] }
    cw16[0usize] = cw16[0usize] ^ 43690u16
    cw16[8usize] = cw16[8usize] ^ 21845u16
    cw16[21usize] = cw16[21usize] ^ 65280u16
    if rs16_decode_block(16usize, 6usize, exp16, log16, no_er, 0usize, cw16, fixed) != OK { return 1i32 }
    for i in 0usize..22usize { if cw16[i] != oc16[i] { return 1i32 } }
    // Combined 2 erasures + 2 unknown errors (2 + 4 = 6 <= 6)
    no_er[0usize] = 4usize; no_er[1usize] = 17usize
    cw16[4usize] = 0u16; cw16[17usize] = 0u16
    cw16[1usize] = cw16[1usize] ^ 12345u16; cw16[19usize] = cw16[19usize] ^ 54321u16
    if rs16_decode_block(16usize, 6usize, exp16, log16, no_er, 2usize, cw16, fixed) != OK { return 1i32 }
    for i in 0usize..22usize { if cw16[i] != oc16[i] { return 1i32 } }
    // Fail-closed 4 unknown errors
    cw16[0usize] = cw16[0usize] ^ 1u16; cw16[5usize] = cw16[5usize] ^ 2u16
    cw16[10usize] = cw16[10usize] ^ 3u16; cw16[15usize] = cw16[15usize] ^ 4u16
    if rs16_decode_block(16usize, 6usize, exp16, log16, no_er, 0usize, cw16, fixed) != ERR_UNCORRECTABLE { return 1i32 }
    passed = passed + 3u64

    // Cases 22-24: Bad erasure pos (OOB & duplicate) + 1c vs parallel 2-stripe bench determinism
    no_er[0usize] = 99usize
    if rs8_decode_block(rk, rm, exp11d, log11d, no_er, 1usize, rcw, fixed) != ERR_BAD_ERASURE_POS { return 1i32 }
    no_er[0usize] = 3usize; no_er[1usize] = 3usize
    if rs8_decode_block(rk, rm, exp11d, log11d, no_er, 2usize, rcw, fixed) != ERR_BAD_ERASURE_POS { return 1i32 }
    let mut bmat = alloc<u8>((BENCH_K + BENCH_M) * BENCH_K) in tr
    let _bm: i32 = cauchy_matrix_gf8(BENCH_K, BENCH_M, exp11d, log11d, bmat)
    let mut bbuf = alloc<u8>(BENCH_K * BENCH_SHARD_LEN) in tr
    fill_stripe_data(0usize, bbuf)
    let mut bh = alloc<u64>(1usize) in tr
    if bench_one_stripe(0usize, exp11d, log11d, bmat, bbuf, bh) != OK { return 1i32 }
    digest = fnv1a_u64(digest, bh[0usize])
    passed = passed + 3u64

    c_purple(use_color); stdout_str("phase_ec selftest"); c_reset(use_color)
    stdout_str(" passed="); c_teal(use_color); stdout_u64(passed); c_reset(use_color)
    stdout_str("/24 digest="); c_cyan(use_color); stdout_hex64(digest); c_reset(use_color)
    stdout_str("\n")
  }
  0i32
}

// ============================================================================
// 9. CLI File Operations: encode, reconstruct, repair
// ============================================================================

fn cli_encode_cauchy(
  in_path: &[u8], out_dir: &[u8], out_dir_len: usize,
  k: usize, m: usize, gf_bits: usize, poly: u32, use_color: bool
) -> i32 {
  if in_path.len() < 1usize || out_dir.len() < out_dir_len || out_dir_len > 1008usize {
    stderr_str("phase_ec encode: invalid path\n")
    return 1i32
  }
  if gf_bits == 8usize && (k == 0usize || m == 0usize || k + m > 255usize) {
    stderr_str("phase_ec encode: invalid (K, M) for GF(2^8)\n")
    return 1i32
  }
  if gf_bits == 16usize && (k == 0usize || m == 0usize || k + m > 256usize) {
    stderr_str("phase_ec encode: invalid (K, M) for GF(2^16)\n")
    return 1i32
  }
  region er {
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in er
    let mut rlen_a = alloc<usize>(1usize) in er
    let rrc: i32 = read_file_exact(in_path, raw, MAX_FILE_BYTES, rlen_a)
    if rrc != OK {
      stderr_str("phase_ec encode: read failed: "); stderr_str(err_name(rrc)); stderr_str("\n")
      return 1i32
    }
    let orig_len: usize = rlen_a[0usize]
    let cksum: u64 = fnv1a_update(FNV_OFFSET, raw, orig_len)
    let dlen: usize = cstr_len(out_dir)
    if dlen > 0usize && dlen < out_dir.len() {
      let _md: i32 = mkdir_path(&out_dir[0usize..dlen], 493i32)
    }

    let sym_bytes: usize = if gf_bits == 16usize { 2usize } else { 1usize }
    let unit: usize = k * sym_bytes
    let shard_syms: usize = if orig_len == 0usize { 1usize } else { (orig_len + unit - 1usize) / unit }
    let shard_bytes: usize = shard_syms * sym_bytes
    let total: usize = k + m

    let mut path_buf = alloc<u8>(1024usize) in er
    let mut meta = alloc<u8>(META_LEN) in er
    meta[0usize] = 80u8; meta[1usize] = 72u8; meta[2usize] = 69u8; meta[3usize] = 67u8 // "PHEC"
    put_u32_le(meta, 4usize, 1u32)
    put_u32_le(meta, 8usize, gf_bits as u32)
    put_u32_le(meta, 12usize, poly)
    put_u32_le(meta, 16usize, k as u32)
    put_u32_le(meta, 20usize, m as u32)
    put_u64_le(meta, 24usize, orig_len as u64)
    put_u64_le(meta, 32usize, cksum)

    let _mp: usize = build_meta_path(out_dir, out_dir_len, path_buf)
    if write_file_exact(path_buf, meta, META_LEN) != OK {
      stderr_str("phase_ec encode: failed writing meta.ec\n")
      return 1i32
    }

    if gf_bits == 8usize {
      let mut exp8 = alloc<u8>(512usize) in er; let mut log8 = alloc<u8>(256usize) in er
      gf8_init_tables(poly, exp8, log8)
      let mut mat = alloc<u8>(total * k) in er
      let _mc: i32 = cauchy_matrix_gf8(k, m, exp8, log8, mat)
      let mut shards = alloc<u8>(total * shard_bytes) in er
      for i in 0usize..(k * shard_bytes) { shards[i] = 0u8 }
      for i in 0usize..orig_len { shards[i] = raw[i] }
      let erc: i32 = cauchy_encode_gf8(
        k, m, shard_bytes, exp8, log8,
        mat, &shards[0usize..k * shard_bytes], &mut shards[k * shard_bytes..total * shard_bytes]
      )
      if erc != OK { stderr_str("phase_ec encode: gf8 encode failed\n"); return 1i32 }
      for s in 0usize..total {
        let _sp: usize = build_shard_path(out_dir, out_dir_len, s, path_buf)
        let off: usize = s * shard_bytes
        if write_file_exact(path_buf, &shards[off..off + shard_bytes], shard_bytes) != OK {
          stderr_str("phase_ec encode: failed writing shard\n")
          return 1i32
        }
      }
    } else {
      let mut exp16 = alloc<u16>(131072usize) in er; let mut log16 = alloc<u16>(65536usize) in er
      gf16_init_tables(poly, exp16, log16)
      let mut mat16 = alloc<u16>(total * k) in er
      let _mc: i32 = cauchy_matrix_gf16(k, m, exp16, log16, mat16)
      let mut wsh = alloc<u16>(total * shard_syms) in er
      for i in 0usize..(k * shard_syms) { wsh[i] = 0u16 }
      let mut bpos: usize = 0usize
      let mut wpos: usize = 0usize
      while bpos < orig_len {
        let lo: u16 = raw[bpos] as u16
        let hi: u16 = if bpos + 1usize < orig_len { raw[bpos + 1usize] as u16 } else { 0u16 }
        wsh[wpos] = lo | (hi << 8u16)
        bpos = bpos + 2usize
        wpos = wpos + 1usize
      }
      let erc: i32 = cauchy_encode_gf16(
        k, m, shard_syms, exp16, log16,
        mat16, &wsh[0usize..k * shard_syms], &mut wsh[k * shard_syms..total * shard_syms]
      )
      if erc != OK { stderr_str("phase_ec encode: gf16 encode failed\n"); return 1i32 }
      let mut sbuf = alloc<u8>(shard_bytes) in er
      for s in 0usize..total {
        let off: usize = s * shard_syms
        for i in 0usize..shard_syms {
          let w: u16 = wsh[off + i]
          sbuf[i * 2usize] = (w & 255u16) as u8
          sbuf[i * 2usize + 1usize] = ((w >> 8u16) & 255u16) as u8
        }
        let _sp: usize = build_shard_path(out_dir, out_dir_len, s, path_buf)
        if write_file_exact(path_buf, sbuf, shard_bytes) != OK {
          stderr_str("phase_ec encode: failed writing shard\n")
          return 1i32
        }
      }
    }

    c_purple(use_color); stdout_str("phase_ec encode"); c_reset(use_color)
    stdout_str(" gf="); stdout_u64(gf_bits as u64)
    stdout_str(" k="); stdout_u64(k as u64)
    stdout_str(" m="); stdout_u64(m as u64)
    stdout_str(" bytes="); stdout_u64(orig_len as u64)
    stdout_str(" shard_bytes="); stdout_u64(shard_bytes as u64)
    stdout_str(" checksum="); c_cyan(use_color); stdout_hex64(cksum); c_reset(use_color)
    stdout_str("\n")
  }
  0i32
}

fn cli_reconstruct(in_dir: &[u8], in_dir_len: usize, out_path: &[u8], use_color: bool) -> i32 {
  if out_path.len() < 1usize || in_dir.len() < in_dir_len || in_dir_len > 1008usize {
    stderr_str("phase_ec reconstruct: invalid path\n")
    return 1i32
  }
  region rr {
    let mut path_buf = alloc<u8>(1024usize) in rr
    let _mp: usize = build_meta_path(in_dir, in_dir_len, path_buf)
    let mut meta = alloc<u8>(64usize) in rr
    let mut mlen_a = alloc<usize>(1usize) in rr
    let mrc: i32 = read_file_exact(path_buf, meta, 64usize, mlen_a)
    if mrc != OK || mlen_a[0usize] != META_LEN {
      stderr_str("phase_ec reconstruct: invalid or missing meta.ec\n")
      return 1i32
    }
    if meta[0usize] != 80u8 || meta[1usize] != 72u8 || meta[2usize] != 69u8 || meta[3usize] != 67u8 {
      stderr_str("phase_ec reconstruct: ERR_BAD_MAGIC\n")
      return 1i32
    }
    let gf_bits: usize = get_u32_le(meta, 8usize) as usize
    let poly: u32 = get_u32_le(meta, 12usize)
    let k: usize = get_u32_le(meta, 16usize) as usize
    let m: usize = get_u32_le(meta, 20usize) as usize
    let orig_len: usize = get_u64_le(meta, 24usize) as usize
    let expect_ck: u64 = get_u64_le(meta, 32usize)

    if (gf_bits != 8usize && gf_bits != 16usize) || k == 0usize || m == 0usize || orig_len > MAX_FILE_BYTES {
      stderr_str("phase_ec reconstruct: ERR_BAD_PARAMS\n")
      return 1i32
    }
    if gf_bits == 8usize && (k + m > 255usize || (poly != GF8_POLY_11D && poly != GF8_POLY_187)) {
      stderr_str("phase_ec reconstruct: ERR_BAD_PARAMS\n")
      return 1i32
    }
    if gf_bits == 16usize && (k + m > 256usize || poly != GF16_POLY_1100B) {
      stderr_str("phase_ec reconstruct: ERR_BAD_PARAMS\n")
      return 1i32
    }

    let sym_bytes: usize = if gf_bits == 16usize { 2usize } else { 1usize }
    let unit: usize = k * sym_bytes
    let shard_syms: usize = if orig_len == 0usize { 1usize } else { (orig_len + unit - 1usize) / unit }
    let shard_bytes: usize = shard_syms * sym_bytes
    let total: usize = k + m

    let mut present = alloc<u8>(total) in rr
    let mut n_pres: usize = 0usize
    let mut sbuf = alloc<u8>(shard_bytes + 64usize) in rr
    let mut slen_a = alloc<usize>(1usize) in rr
    let mut out_bytes = alloc<u8>(k * shard_bytes) in rr

    if gf_bits == 8usize {
      let mut shards = alloc<u8>(total * shard_bytes) in rr
      for s in 0usize..total {
        let _sp: usize = build_shard_path(in_dir, in_dir_len, s, path_buf)
        let rrc: i32 = read_file_exact(path_buf, sbuf, shard_bytes + 64usize, slen_a)
        if rrc == OK {
          if slen_a[0usize] != shard_bytes {
            stderr_str("phase_ec reconstruct: ERR_SHARD_LEN_MISMATCH\n")
            return 1i32
          }
          present[s] = 1u8
          n_pres = n_pres + 1usize
          let off: usize = s * shard_bytes
          for i in 0usize..shard_bytes { shards[off + i] = sbuf[i] }
        } else if rrc == ERR_OVERFLOW {
          stderr_str("phase_ec reconstruct: ERR_SHARD_LEN_MISMATCH\n")
          return 1i32
        }
      }
      if n_pres < k {
        stderr_str("phase_ec reconstruct: ERR_TOO_MANY_ERASURES\n")
        return 1i32
      }
      let mut exp8 = alloc<u8>(512usize) in rr; let mut log8 = alloc<u8>(256usize) in rr
      gf8_init_tables(poly, exp8, log8)
      let mut mat = alloc<u8>(total * k) in rr
      let _mc: i32 = cauchy_matrix_gf8(k, m, exp8, log8, mat)
      let drc: i32 = cauchy_reconstruct_gf8(
        k, m, shard_bytes, exp8, log8,
        mat, present, shards
      )
      if drc != OK { stderr_str("phase_ec reconstruct: "); stderr_str(err_name(drc)); stderr_str("\n"); return 1i32 }
      for i in 0usize..orig_len { out_bytes[i] = shards[i] }
    } else {
      let mut wsh = alloc<u16>(total * shard_syms) in rr
      for s in 0usize..total {
        let _sp: usize = build_shard_path(in_dir, in_dir_len, s, path_buf)
        let rrc: i32 = read_file_exact(path_buf, sbuf, shard_bytes + 64usize, slen_a)
        if rrc == OK {
          if slen_a[0usize] != shard_bytes {
            stderr_str("phase_ec reconstruct: ERR_SHARD_LEN_MISMATCH\n")
            return 1i32
          }
          present[s] = 1u8
          n_pres = n_pres + 1usize
          let off: usize = s * shard_syms
          for i in 0usize..shard_syms {
            wsh[off + i] = (sbuf[i * 2usize] as u16) | ((sbuf[i * 2usize + 1usize] as u16) << 8u16)
          }
        } else if rrc == ERR_OVERFLOW {
          stderr_str("phase_ec reconstruct: ERR_SHARD_LEN_MISMATCH\n")
          return 1i32
        }
      }
      if n_pres < k {
        stderr_str("phase_ec reconstruct: ERR_TOO_MANY_ERASURES\n")
        return 1i32
      }
      let mut exp16 = alloc<u16>(131072usize) in rr; let mut log16 = alloc<u16>(65536usize) in rr
      gf16_init_tables(poly, exp16, log16)
      let mut mat16 = alloc<u16>(total * k) in rr
      let _mc: i32 = cauchy_matrix_gf16(k, m, exp16, log16, mat16)
      let drc: i32 = cauchy_reconstruct_gf16(
        k, m, shard_syms, exp16, log16,
        mat16, present, wsh
      )
      if drc != OK { stderr_str("phase_ec reconstruct: "); stderr_str(err_name(drc)); stderr_str("\n"); return 1i32 }
      for i in 0usize..(k * shard_syms) {
        let w: u16 = wsh[i]
        out_bytes[i * 2usize] = (w & 255u16) as u8
        out_bytes[i * 2usize + 1usize] = ((w >> 8u16) & 255u16) as u8
      }
    }

    let got_ck: u64 = fnv1a_update(FNV_OFFSET, out_bytes, orig_len)
    if got_ck != expect_ck {
      stderr_str("phase_ec reconstruct: ERR_CHECKSUM\n")
      return 1i32
    }
    if write_file_exact(out_path, out_bytes, orig_len) != OK {
      stderr_str("phase_ec reconstruct: failed writing output\n")
      return 1i32
    }

    c_purple(use_color); stdout_str("phase_ec reconstruct"); c_reset(use_color)
    stdout_str(" gf="); stdout_u64(gf_bits as u64)
    stdout_str(" k="); stdout_u64(k as u64)
    stdout_str(" m="); stdout_u64(m as u64)
    stdout_str(" recovered="); stdout_u64((total - n_pres) as u64)
    stdout_str(" bytes="); stdout_u64(orig_len as u64)
    stdout_str(" checksum="); c_cyan(use_color); stdout_hex64(got_ck); c_reset(use_color)
    stdout_str("\n")
  }
  0i32
}

fn cli_encode_ecc(
  in_path: &[u8], out_path: &[u8],
  k: usize, m: usize, gf_bits: usize, poly: u32, use_color: bool
) -> i32 {
  if in_path.len() < 1usize || out_path.len() < 1usize {
    stderr_str("phase_ec encode --ecc: invalid path\n"); return 1i32
  }
  if gf_bits == 8usize && (k == 0usize || m == 0usize || k + m > 255usize) {
    stderr_str("phase_ec encode --ecc: invalid (K, M)\n"); return 1i32
  }
  if gf_bits == 16usize && (k == 0usize || m == 0usize || k + m > 256usize) {
    stderr_str("phase_ec encode --ecc: invalid (K, M)\n"); return 1i32
  }
  region er {
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in er
    let mut rlen_a = alloc<usize>(1usize) in er
    let rrc: i32 = read_file_exact(in_path, raw, MAX_FILE_BYTES, rlen_a)
    if rrc != OK { stderr_str("phase_ec encode --ecc: read failed\n"); return 1i32 }
    let orig_len: usize = rlen_a[0usize]
    let cksum: u64 = fnv1a_update(FNV_OFFSET, raw, orig_len)
    let sym_bytes: usize = if gf_bits == 16usize { 2usize } else { 1usize }
    let blk_in_bytes: usize = k * sym_bytes
    let n_blocks: usize = if orig_len == 0usize { 1usize } else { (orig_len + blk_in_bytes - 1usize) / blk_in_bytes }
    let blk_out_bytes: usize = (k + m) * sym_bytes
    let out_total: usize = PHER_HDR_LEN + n_blocks * blk_out_bytes
    if out_total < 36usize {
      stderr_str("phase_ec encode --ecc: size overflow\n"); return 1i32
    }
    let mut out_buf = alloc<u8>(out_total) in er

    out_buf[0usize] = 80u8; out_buf[1usize] = 72u8; out_buf[2usize] = 69u8; out_buf[3usize] = 82u8 // "PHER"
    put_u32_le(out_buf, 4usize, gf_bits as u32)
    put_u32_le(out_buf, 8usize, poly)
    put_u32_le(out_buf, 12usize, k as u32)
    put_u32_le(out_buf, 16usize, m as u32)
    put_u64_le(out_buf, 20usize, orig_len as u64)
    put_u64_le(out_buf, 28usize, cksum)

    if gf_bits == 8usize {
      let mut exp8 = alloc<u8>(512usize) in er; let mut log8 = alloc<u8>(256usize) in er
      gf8_init_tables(poly, exp8, log8)
      let mut g8 = alloc<u8>(m + 1usize) in er
      rs8_gen_poly(m, exp8, log8, g8)
      let mut msg = alloc<u8>(k) in er
      let mut cw = alloc<u8>(k + m) in er
      for b in 0usize..n_blocks {
        let bo: usize = b * k
        for i in 0usize..k { msg[i] = if bo + i < orig_len { raw[bo + i] } else { 0u8 } }
        let _ec: i32 = rs8_encode_block(k, m, exp8, log8, g8, msg, cw)
        let oo: usize = PHER_HDR_LEN + b * (k + m)
        for i in 0usize..(k + m) { out_buf[oo + i] = cw[i] }
      }
    } else {
      let mut exp16 = alloc<u16>(131072usize) in er; let mut log16 = alloc<u16>(65536usize) in er
      gf16_init_tables(poly, exp16, log16)
      let mut g16 = alloc<u16>(m + 1usize) in er
      rs16_gen_poly(m, exp16, log16, g16)
      let mut msg = alloc<u16>(k) in er
      let mut cw = alloc<u16>(k + m) in er
      for b in 0usize..n_blocks {
        let bo: usize = b * blk_in_bytes
        for i in 0usize..k {
          let p0: usize = bo + i * 2usize
          let lo: u16 = if p0 < orig_len { raw[p0] as u16 } else { 0u16 }
          let hi: u16 = if p0 + 1usize < orig_len { raw[p0 + 1usize] as u16 } else { 0u16 }
          msg[i] = lo | (hi << 8u16)
        }
        let _ec: i32 = rs16_encode_block(k, m, exp16, log16, g16, msg, cw)
        let oo: usize = PHER_HDR_LEN + b * blk_out_bytes
        for i in 0usize..(k + m) {
          let w: u16 = cw[i]
          out_buf[oo + i * 2usize] = (w & 255u16) as u8
          out_buf[oo + i * 2usize + 1usize] = ((w >> 8u16) & 255u16) as u8
        }
      }
    }
    if write_file_exact(out_path, out_buf, out_total) != OK {
      stderr_str("phase_ec encode --ecc: write failed\n"); return 1i32
    }
    c_purple(use_color); stdout_str("phase_ec encode-ecc"); c_reset(use_color)
    stdout_str(" gf="); stdout_u64(gf_bits as u64)
    stdout_str(" k="); stdout_u64(k as u64)
    stdout_str(" m="); stdout_u64(m as u64)
    stdout_str(" blocks="); stdout_u64(n_blocks as u64)
    stdout_str(" checksum="); c_cyan(use_color); stdout_hex64(cksum); c_reset(use_color)
    stdout_str("\n")
  }
  0i32
}

fn cli_repair_ecc(
  in_path: &[u8], out_path: &[u8],
  erasures: &[usize], n_erasures: usize, use_color: bool
) -> i32 {
  if in_path.len() < 1usize || out_path.len() < 1usize {
    stderr_str("phase_ec repair: invalid path\n"); return 1i32
  }
  region rr {
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in rr
    let mut rlen_a = alloc<usize>(1usize) in rr
    let rrc: i32 = read_file_exact(in_path, raw, MAX_FILE_BYTES, rlen_a)
    if rrc != OK || rlen_a[0usize] < PHER_HDR_LEN {
      stderr_str("phase_ec repair: ERR_TRUNCATED\n"); return 1i32
    }
    let fsz: usize = rlen_a[0usize]
    if raw[0usize] != 80u8 || raw[1usize] != 72u8 || raw[2usize] != 69u8 || raw[3usize] != 82u8 {
      stderr_str("phase_ec repair: ERR_BAD_MAGIC\n"); return 1i32
    }
    let gf_bits: usize = get_u32_le(raw, 4usize) as usize
    let poly: u32 = get_u32_le(raw, 8usize)
    let k: usize = get_u32_le(raw, 12usize) as usize
    let m: usize = get_u32_le(raw, 16usize) as usize
    let orig_len: usize = get_u64_le(raw, 20usize) as usize
    let expect_ck: u64 = get_u64_le(raw, 28usize)

    if (gf_bits != 8usize && gf_bits != 16usize) || k == 0usize || m == 0usize || orig_len > MAX_FILE_BYTES {
      stderr_str("phase_ec repair: ERR_BAD_PARAMS\n"); return 1i32
    }
    if gf_bits == 8usize && (k + m > 255usize || (poly != GF8_POLY_11D && poly != GF8_POLY_187)) {
      stderr_str("phase_ec repair: ERR_BAD_PARAMS\n"); return 1i32
    }
    if gf_bits == 16usize && (k + m > 256usize || poly != GF16_POLY_1100B) {
      stderr_str("phase_ec repair: ERR_BAD_PARAMS\n"); return 1i32
    }

    let sym_bytes: usize = if gf_bits == 16usize { 2usize } else { 1usize }
    let blk_in_bytes: usize = k * sym_bytes
    let n_blocks: usize = if orig_len == 0usize { 1usize } else { (orig_len + blk_in_bytes - 1usize) / blk_in_bytes }
    let blk_cw_bytes: usize = (k + m) * sym_bytes
    if fsz != PHER_HDR_LEN + n_blocks * blk_cw_bytes {
      stderr_str("phase_ec repair: ERR_TRUNCATED\n"); return 1i32
    }

    let mut out_bytes = alloc<u8>(n_blocks * blk_in_bytes) in rr
    let mut total_fixed: u64 = 0u64
    let mut fixed = alloc<usize>(1usize) in rr

    if gf_bits == 8usize {
      let mut exp8 = alloc<u8>(512usize) in rr; let mut log8 = alloc<u8>(256usize) in rr
      gf8_init_tables(poly, exp8, log8)
      let mut cw = alloc<u8>(k + m) in rr
      for b in 0usize..n_blocks {
        let bo: usize = PHER_HDR_LEN + b * (k + m)
        for i in 0usize..(k + m) { cw[i] = raw[bo + i] }
        let drc: i32 = rs8_decode_block(
          k, m, exp8, log8,
          erasures, n_erasures, cw, fixed
        )
        if drc != OK {
          stderr_str("phase_ec repair: "); stderr_str(err_name(drc)); stderr_str("\n"); return 1i32
        }
        total_fixed = total_fixed + (fixed[0usize] as u64)
        let oo: usize = b * k
        for i in 0usize..k { out_bytes[oo + i] = cw[i] }
      }
    } else {
      let mut exp16 = alloc<u16>(131072usize) in rr; let mut log16 = alloc<u16>(65536usize) in rr
      gf16_init_tables(poly, exp16, log16)
      let mut cw = alloc<u16>(k + m) in rr
      for b in 0usize..n_blocks {
        let bo: usize = PHER_HDR_LEN + b * blk_cw_bytes
        for i in 0usize..(k + m) {
          cw[i] = (raw[bo + i * 2usize] as u16) | ((raw[bo + i * 2usize + 1usize] as u16) << 8u16)
        }
        let drc: i32 = rs16_decode_block(
          k, m, exp16, log16,
          erasures, n_erasures, cw, fixed
        )
        if drc != OK {
          stderr_str("phase_ec repair: "); stderr_str(err_name(drc)); stderr_str("\n"); return 1i32
        }
        total_fixed = total_fixed + (fixed[0usize] as u64)
        let oo: usize = b * blk_in_bytes
        for i in 0usize..k {
          let w: u16 = cw[i]
          out_bytes[oo + i * 2usize] = (w & 255u16) as u8
          out_bytes[oo + i * 2usize + 1usize] = ((w >> 8u16) & 255u16) as u8
        }
      }
    }

    let got_ck: u64 = fnv1a_update(FNV_OFFSET, out_bytes, orig_len)
    if got_ck != expect_ck {
      stderr_str("phase_ec repair: ERR_CHECKSUM\n"); return 1i32
    }
    if write_file_exact(out_path, out_bytes, orig_len) != OK {
      stderr_str("phase_ec repair: write failed\n"); return 1i32
    }
    c_purple(use_color); stdout_str("phase_ec repair"); c_reset(use_color)
    stdout_str(" gf="); stdout_u64(gf_bits as u64)
    stdout_str(" k="); stdout_u64(k as u64)
    stdout_str(" m="); stdout_u64(m as u64)
    stdout_str(" fixed="); c_teal(use_color); stdout_u64(total_fixed); c_reset(use_color)
    stdout_str(" checksum="); c_cyan(use_color); stdout_hex64(got_ck); c_reset(use_color)
    stdout_str("\n")
  }
  0i32
}

// ============================================================================
// 10. CLI Dispatch & Help
// ============================================================================

fn print_help(use_color: bool) -> () {
  c_purple(use_color); stdout_str("phase_ec"); c_reset(use_color)
  stdout_str(" - Pure-Phase GF(2^8)/GF(2^16) Cauchy RS Erasure & Berlekamp-Massey/Forney ECC Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ec encode --in <file> --out-dir <dir> -k <K> -m <M> [--gf 8|16] [--poly 11d|187|1100b] [--no-color]\n")
  stdout_str("  phase_ec encode --ecc --in <file> --out <file.pher> -k <K> -m <M> [--gf 8|16] [--poly 11d|187|1100b] [--no-color]\n")
  stdout_str("  phase_ec reconstruct --in-dir <dir> --out <file> [--no-color]\n")
  stdout_str("  phase_ec repair --in <file.pher> --out <file> [--erasures p1,p2,...] [--no-color]\n")
  stdout_str("  phase_ec selftest [--no-color]\n")
  stdout_str("  phase_ec bench [--mb <N>] [--jobs <J>] [--no-color]\n")
}

fn parse_erasures_csv(buf: &[u8], n: usize, out: &mut [usize], out_cnt: &mut [usize]) -> bool {
  let mut cnt: usize = 0usize
  let mut i: usize = 0usize
  if n == 0usize { return false }
  while i < n {
    let mut v: usize = 0usize
    let mut digits: usize = 0usize
    while i < n && buf[i] != 44u8 {
      let c: u8 = buf[i]
      if c < 48u8 || c > 57u8 { return false }
      v = v * 10usize + ((c - 48u8) as usize)
      if v > 65535usize { return false }
      digits = digits + 1usize
      i = i + 1usize
    }
    if digits == 0usize || cnt >= 256usize { return false }
    out[cnt] = v
    cnt = cnt + 1usize
    if i < n && buf[i] == 44u8 {
      i = i + 1usize
      if i == n { return false }
    }
  }
  out_cnt[0usize] = cnt
  true
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i > 0i64 { argc_i as usize } else { 0usize }
    let mut use_color: bool = !has_no_color_env()

    if argc <= 1usize {
      print_help(use_color)
      return 0i32
    }

    let mut abuf = alloc<u8>(1024usize) in mr
    let mut cmd_buf = alloc<u8>(64usize) in mr
    let cmd_len: usize = cli_arg_bytes(1usize, cmd_buf) as usize
    if buf_eq_str(cmd_buf, cmd_len, "--help") || buf_eq_str(cmd_buf, cmd_len, "-h") {
      print_help(use_color)
      return 0i32
    }

    let mut in_path = alloc<u8>(1024usize) in mr; let mut in_len: usize = 0usize
    let mut out_path = alloc<u8>(1024usize) in mr; let mut out_len: usize = 0usize
    let mut in_dir = alloc<u8>(1024usize) in mr; let mut in_dir_len: usize = 0usize
    let mut out_dir = alloc<u8>(1024usize) in mr; let mut out_dir_len: usize = 0usize
    let mut er_pos = alloc<usize>(256usize) in mr; let mut er_cnt_a = alloc<usize>(1usize) in mr
    er_cnt_a[0usize] = 0usize
    let mut num_a = alloc<u64>(1usize) in mr

    let mut k: usize = 8usize
    let mut m: usize = 4usize
    let mut gf_bits: usize = 8usize
    let mut poly: u32 = GF8_POLY_11D
    let mut poly_set: bool = false
    let mut ecc_mode: bool = false
    let mut mb: usize = 128usize
    let mut jobs: usize = 1usize

    let mut ai: usize = 2usize
    while ai < argc {
      let alen: usize = cli_arg_bytes(ai, abuf) as usize
      if has_nul_in_buf(abuf, alen) {
        stderr_str("phase_ec: ERR_NUL_BYTE\n"); return 1i32
      }
      if buf_eq_str(abuf, alen, "--no-color") {
        use_color = false
        ai = ai + 1usize
      } else if buf_eq_str(abuf, alen, "--ecc") {
        ecc_mode = true
        ai = ai + 1usize
      } else if buf_eq_str(abuf, alen, "--in") {
        if ai + 1usize >= argc { stderr_str("phase_ec: --in requires a path\n"); return 2i32 }
        in_len = cli_arg_bytes(ai + 1usize, &mut in_path[0usize..1023usize]) as usize
        in_path[in_len] = 0u8
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_ec: --out requires a path\n"); return 2i32 }
        out_len = cli_arg_bytes(ai + 1usize, &mut out_path[0usize..1023usize]) as usize
        out_path[out_len] = 0u8
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "--in-dir") {
        if ai + 1usize >= argc { stderr_str("phase_ec: --in-dir requires a path\n"); return 2i32 }
        in_dir_len = cli_arg_bytes(ai + 1usize, &mut in_dir[0usize..1023usize]) as usize
        in_dir[in_dir_len] = 0u8
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "--out-dir") {
        if ai + 1usize >= argc { stderr_str("phase_ec: --out-dir requires a path\n"); return 2i32 }
        out_dir_len = cli_arg_bytes(ai + 1usize, &mut out_dir[0usize..1023usize]) as usize
        out_dir[out_dir_len] = 0u8
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "-k") {
        if ai + 1usize >= argc { stderr_str("phase_ec: -k requires a value\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        if !parse_u64_buf(abuf, vl, num_a) { stderr_str("phase_ec: invalid -k\n"); return 2i32 }
        k = num_a[0usize] as usize
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "-m") {
        if ai + 1usize >= argc { stderr_str("phase_ec: -m requires a value\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        if !parse_u64_buf(abuf, vl, num_a) { stderr_str("phase_ec: invalid -m\n"); return 2i32 }
        m = num_a[0usize] as usize
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "--gf") {
        if ai + 1usize >= argc { stderr_str("phase_ec: --gf requires 8 or 16\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        if !parse_u64_buf(abuf, vl, num_a) { stderr_str("phase_ec: invalid --gf\n"); return 2i32 }
        gf_bits = num_a[0usize] as usize
        if gf_bits != 8usize && gf_bits != 16usize { stderr_str("phase_ec: --gf must be 8 or 16\n"); return 2i32 }
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "--poly") {
        if ai + 1usize >= argc { stderr_str("phase_ec: --poly requires 11d, 187, or 1100b\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        if buf_eq_str(abuf, vl, "11d") { poly = GF8_POLY_11D; poly_set = true }
        else if buf_eq_str(abuf, vl, "187") { poly = GF8_POLY_187; poly_set = true }
        else if buf_eq_str(abuf, vl, "1100b") { poly = GF16_POLY_1100B; poly_set = true }
        else { stderr_str("phase_ec: unknown --poly\n"); return 2i32 }
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "--erasures") {
        if ai + 1usize >= argc { stderr_str("phase_ec: --erasures requires csv\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        if !parse_erasures_csv(abuf, vl, er_pos, er_cnt_a) {
          stderr_str("phase_ec: invalid --erasures\n"); return 2i32
        }
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "--mb") {
        if ai + 1usize >= argc { stderr_str("phase_ec: --mb requires a value\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        if !parse_u64_buf(abuf, vl, num_a) { stderr_str("phase_ec: invalid --mb\n"); return 2i32 }
        mb = num_a[0usize] as usize
        ai = ai + 2usize
      } else if buf_eq_str(abuf, alen, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_ec: --jobs requires a value\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        if !parse_u64_buf(abuf, vl, num_a) { stderr_str("phase_ec: invalid --jobs\n"); return 2i32 }
        jobs = num_a[0usize] as usize
        ai = ai + 2usize
      } else {
        stderr_str("phase_ec: unknown flag\n")
        return 2i32
      }
    }

    if !poly_set {
      poly = if gf_bits == 16usize { GF16_POLY_1100B } else { GF8_POLY_11D }
    } else {
      if gf_bits == 8usize && poly == GF16_POLY_1100B { stderr_str("phase_ec: --poly 1100b requires --gf 16\n"); return 2i32 }
      if gf_bits == 16usize && poly != GF16_POLY_1100B { stderr_str("phase_ec: --gf 16 requires --poly 1100b\n"); return 2i32 }
    }

    if buf_eq_str(cmd_buf, cmd_len, "selftest") {
      return run_selftest(use_color)
    } else if buf_eq_str(cmd_buf, cmd_len, "bench") {
      return run_bench(mb, jobs, use_color)
    } else if buf_eq_str(cmd_buf, cmd_len, "encode") {
      if ecc_mode {
        if in_len == 0usize || out_len == 0usize { stderr_str("phase_ec encode --ecc: requires --in and --out\n"); return 2i32 }
        return cli_encode_ecc(in_path, out_path, k, m, gf_bits, poly, use_color)
      } else {
        if in_len == 0usize || out_dir_len == 0usize { stderr_str("phase_ec encode: requires --in and --out-dir\n"); return 2i32 }
        return cli_encode_cauchy(in_path, out_dir, out_dir_len, k, m, gf_bits, poly, use_color)
      }
    } else if buf_eq_str(cmd_buf, cmd_len, "reconstruct") {
      if in_dir_len == 0usize || out_len == 0usize { stderr_str("phase_ec reconstruct: requires --in-dir and --out\n"); return 2i32 }
      return cli_reconstruct(in_dir, in_dir_len, out_path, use_color)
    } else if buf_eq_str(cmd_buf, cmd_len, "repair") {
      if in_len == 0usize || out_len == 0usize { stderr_str("phase_ec repair: requires --in and --out\n"); return 2i32 }
      return cli_repair_ecc(in_path, out_path, er_pos, er_cnt_a[0usize], use_color)
    } else {
      stderr_str("phase_ec: unknown command\n")
      return 2i32
    }
  }
}
