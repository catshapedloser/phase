// phase_mls.ph - Pure-Phase Zero-Unsafe RFC 9420 Messaging Layer Security (MLS)
// Group Key-Agreement, Left-Balanced Binary TreeKEM Ratchet Tree, Epoch Key
// Schedule, Per-Member Secret-Tree Ratchet & Reuse Guard, RFC 8439
// ChaCha20-Poly1305 AEAD, SHA-256 / HMAC-SHA256 / HKDF-SHA256, Strict MLS1
// Wire Framing, Parallel Batch Verification & 1600x900 Phase Quantum PNG.
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) via extern "C".

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const MLS_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_FRAME: i32 = -2i32
const ERR_TRUNCATED: i32 = -3i32
const ERR_INVALID_NODE: i32 = -4i32
const ERR_BAD_PARENT_HASH: i32 = -5i32
const ERR_BAD_TREE_HASH: i32 = -6i32
const ERR_BAD_CONFIRM_TAG: i32 = -7i32
const ERR_STALE_EPOCH: i32 = -8i32
const ERR_BAD_AEAD_TAG: i32 = -9i32
const ERR_REUSED_GEN: i32 = -10i32
const ERR_CAPACITY: i32 = -11i32

const REC_CREATE: u8 = 1u8
const REC_ADD: u8 = 2u8
const REC_UPDATE: u8 = 3u8
const REC_REMOVE: u8 = 4u8
const REC_APP_MSG: u8 = 5u8

const MAX_LEAVES: usize = 16usize
const MAX_NODES: usize = 31usize
const MAX_ENC_NODES: usize = 16usize
const MAX_MSG_PT: usize = 256usize
const MAX_WIRE: usize = 32768usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_FRAME", "ERR_TRUNCATED", "ERR_INVALID_NODE",
    "ERR_BAD_PARENT_HASH", "ERR_BAD_TREE_HASH", "ERR_BAD_CONFIRM_TAG",
    "ERR_STALE_EPOCH", "ERR_BAD_AEAD_TAG", "ERR_REUSED_GEN", "ERR_CAPACITY"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 11i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, Formatting, FNV-1a & File I/O Helpers
// ============================================================================

fn fnv1a_slice(h0: u64, buf: &[u8], len: usize) -> u64
  requires buf.len() >= len
{
  let mut h: u64 = h0
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
  }
  h
}

fn fnv1a_bytes(h0: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  if len == 0usize || off > buf.len || len > buf.len - off { return h0 }
  let s: &[u8] = &buf[off..(off + len)]
  if s.len() < len { return h0 }
  fnv1a_slice(h0, s, len)
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn ct_bytes_eq_slice(a: &[u8], b: &[u8], len: usize) -> bool
  requires a.len() >= len && b.len() >= len
{
  let mut diff: u8 = 0u8
  for i in 0usize..len {
    diff = diff | (a[i] ^ b[i])
  }
  diff == 0u8
}

fn ct_bytes_eq(a: &[u8], ao: usize, b: &[u8], bo: usize, len: usize) -> bool {
  if len == 0usize { return true }
  if ao > a.len || len > a.len - ao || bo > b.len || len > b.len - bo { return false }
  let sa: &[u8] = &a[ao..(ao + len)]
  let sb: &[u8] = &b[bo..(bo + len)]
  if sa.len() < len || sb.len() < len { return false }
  ct_bytes_eq_slice(sa, sb, len)
}

fn copy_slice(dst: &mut [u8], src: &[u8], len: usize) -> ()
  requires dst.len() >= len && src.len() >= len
{
  for i in 0usize..len {
    dst[i] = src[i]
  }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if len == 0usize { return }
  if doff > dst.len || len > dst.len - doff || soff > src.len || len > src.len - soff { return }
  let d_s: &mut [u8] = &mut dst[doff..(doff + len)]
  let s_s: &[u8] = &src[soff..(soff + len)]
  if d_s.len() < len || s_s.len() < len { return }
  copy_slice(d_s, s_s, len)
}

fn zero_slice(dst: &mut [u8], len: usize) -> ()
  requires dst.len() >= len
{
  for i in 0usize..len {
    dst[i] = 0u8
  }
}

fn zero_bytes(dst: &mut [u8], doff: usize, len: usize) -> () {
  if len == 0usize { return }
  if doff > dst.len || len > dst.len - doff { return }
  let d_s: &mut [u8] = &mut dst[doff..(doff + len)]
  if d_s.len() < len { return }
  zero_slice(d_s, len)
}

fn read_u16_be_2(b: &[u8]) -> u16
  requires b.len() >= 2usize
{
  (((b[0usize] as u16) << 8u16) | (b[1usize] as u16))
}

fn read_u16_be(b: &[u8], o: usize) -> u16 {
  if o > b.len || 2usize > b.len - o { return 0u16 }
  let s: &[u8] = &b[o..(o + 2usize)]
  if s.len() < 2usize { return 0u16 }
  read_u16_be_2(s)
}

fn write_u16_be_2(b: &mut [u8], v: u16) -> ()
  requires b.len() >= 2usize
{
  b[0usize] = ((v >> 8u16) & 255u16) as u8
  b[1usize] = (v & 255u16) as u8
}

fn write_u16_be(b: &mut [u8], o: usize, v: u16) -> () {
  if o > b.len || 2usize > b.len - o { return }
  let s: &mut [u8] = &mut b[o..(o + 2usize)]
  if s.len() < 2usize { return }
  write_u16_be_2(s, v)
}

fn read_u32_be_4(b: &[u8]) -> u32
  requires b.len() >= 4usize
{
  (((b[0usize] as u32) << 24u32) | ((b[1usize] as u32) << 16u32) |
   ((b[2usize] as u32) << 8u32) | (b[3usize] as u32))
}

fn read_u32_be(b: &[u8], o: usize) -> u32 {
  if o > b.len || 4usize > b.len - o { return 0u32 }
  let s: &[u8] = &b[o..(o + 4usize)]
  if s.len() < 4usize { return 0u32 }
  read_u32_be_4(s)
}

fn write_u32_be_4(b: &mut [u8], v: u32) -> ()
  requires b.len() >= 4usize
{
  b[0usize] = ((v >> 24u32) & 255u32) as u8
  b[1usize] = ((v >> 16u32) & 255u32) as u8
  b[2usize] = ((v >> 8u32) & 255u32) as u8
  b[3usize] = (v & 255u32) as u8
}

fn write_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o { return }
  let s: &mut [u8] = &mut b[o..(o + 4usize)]
  if s.len() < 4usize { return }
  write_u32_be_4(s, v)
}

fn read_u32_le_4(b: &[u8]) -> u32
  requires b.len() >= 4usize
{
  ((b[0usize] as u32) | ((b[1usize] as u32) << 8u32) |
   ((b[2usize] as u32) << 16u32) | ((b[3usize] as u32) << 24u32))
}

fn read_u32_le(b: &[u8], o: usize) -> u32 {
  if o > b.len || 4usize > b.len - o { return 0u32 }
  let s: &[u8] = &b[o..(o + 4usize)]
  if s.len() < 4usize { return 0u32 }
  read_u32_le_4(s)
}

fn write_u32_le_4(b: &mut [u8], v: u32) -> ()
  requires b.len() >= 4usize
{
  b[0usize] = (v & 255u32) as u8
  b[1usize] = ((v >> 8u32) & 255u32) as u8
  b[2usize] = ((v >> 16u32) & 255u32) as u8
  b[3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u32_le(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o { return }
  let s: &mut [u8] = &mut b[o..(o + 4usize)]
  if s.len() < 4usize { return }
  write_u32_le_4(s, v)
}

fn read_u64_be(b: &[u8], o: usize) -> u64 {
  ((read_u32_be(b, o) as u64) << 32u64) | (read_u32_be(b, o + 4usize) as u64)
}

fn write_u64_be(b: &mut [u8], o: usize, v: u64) -> () {
  write_u32_be(b, o, ((v >> 32u64) & 4294967295u64) as u32)
  write_u32_be(b, o + 4usize, (v & 4294967295u64) as u32)
}

fn write_u64_le(b: &mut [u8], o: usize, v: u64) -> () {
  write_u32_le(b, o, (v & 4294967295u32 as u64) as u32)
  write_u32_le(b, o + 4usize, ((v >> 32u64) & 4294967295u64) as u32)
}

fn append_str(buf: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n {
    if p < buf.len() { buf[p] = str_byte(s, i) } else { break }
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn fill_str_buf(buf: &mut [u8], s: str) -> usize {
  append_str(buf, 0usize, s)
}

fn append_u64_dec(buf: &mut [u8], pos: usize, v: u64) -> usize {
  if pos >= buf.len { return pos }
  if v == 0u64 {
    buf[pos] = 48u8
    return pos + 1usize
  }
  region _r {
    let mut tmp = alloc<u8>(24usize) in _r
    let mut x: u64 = v
    let mut n: usize = 0usize
    while x > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      n = n + 1usize
    }
    let mut p: usize = pos
    while n > 0usize {
      n = n - 1usize
      if p < buf.len() && n < tmp.len() { buf[p] = tmp[n] } else { break }
      p = p + 1usize
    }
    p
  }
}

fn hex_nibble(v: u8) -> u8 {
  let x: u8 = v & 15u8
  if x < 10u8 { 48u8 + x } else { 87u8 + x }
}

fn parse_hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  -1i32
}

fn hex_to_bytes(hx: str, dst: &mut [u8]) -> usize {
  let n: usize = hx.len() / 2usize
  let mut i: usize = 0usize
  while i < n {
    if i >= dst.len() { break }
    let hi: i32 = parse_hex_val(str_byte(hx, i * 2usize))
    let lo: i32 = parse_hex_val(str_byte(hx, i * 2usize + 1usize))
    if hi < 0i32 || lo < 0i32 { return 0usize }
    if i < dst.len() { dst[i] = ((hi << 4i32) | lo) as u8 }
    i = i + 1usize
  }
  i
}

fn append_hex_u64(buf: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 16usize {
    let sh: u64 = (60usize - i * 4usize) as u64
    if p < buf.len() { buf[p] = hex_nibble(((v >> sh) & 15u64) as u8) } else { break }
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn append_hex_bytes(buf: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < len {
    let p1: usize = p + 1usize
    let si: usize = off + i
    if p < buf.len() && p1 < buf.len() && si < src.len() {
      let b: u8 = src[si]
      buf[p] = hex_nibble(b >> 4u8)
      buf[p1] = hex_nibble(b & 15u8)
    } else {
      break
    }
    p = p + 2usize
    i = i + 1usize
  }
  p
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || off + len > buf.len || out.len < 1usize { return false }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > 1844674407370955161u64 { return false }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  out[0usize] = acc
  true
}

fn arg_is(idx: usize, s: str) -> bool {
  region _r {
    let mut b = alloc<u8>(256usize) in _r
    let n: i64 = cli_arg_bytes(idx as u64, b)
    if n < 0i64 || (n as usize) != s.len() { return false }
    let mut i: usize = 0usize
    while i < s.len() {
      if i >= b.len() { return false }
      if b[i] != str_byte(s, i) { return false }
      i = i + 1usize
    }
    true
  }
}

fn arg_get(idx: usize, dst: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as u64, dst)
  if n <= 0i64 { return 0usize }
  n as usize
}

fn env_no_color_set() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn emit_ansi_line(no_color: bool, esc_body: str, line: &[u8], len: usize) -> () {
  region _r {
    let mut ob = alloc<u8>(len + 64usize) in _r
    let mut p: usize = 0usize
    if !no_color {
      if p >= ob.len() { return }
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, esc_body)
    }
    copy_bytes(ob, p, line, 0usize, len)
    p = p + len
    if !no_color {
      if p >= ob.len() { return }
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, "[0m")
    }
    if p >= ob.len() { return }
    ob[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stdout_bytes(&ob[0usize..p])
  }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region _r {
    let mut eb = alloc<u8>(256usize) in _r
    let mut p: usize = append_str(eb, 0usize, "phase_mls error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    if p < eb.len() { eb[p] = 10u8; p = p + 1usize }
    let _w: i64 = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > path.len() { return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > dst.len() {
    let _ = close_fd(fd)
    return -1i64
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _ = close_fd(fd)
    emit_err_msg(ERR_IO, "seek failed")
    return -1i64
  }
  let mut got: usize = 0usize
  let need: usize = sz as usize
  while got < need && need <= dst.len() {
    let r: i64 = read_fd_range(fd, &mut dst[got..need], need - got)
    if r <= 0i64 { let _ = close_fd(fd); return -1i64 }
    got = got + (r as usize)
  }
  let _ = close_fd(fd)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> bool {
  if plen == 0usize || plen > path.len() || len > src.len() { return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut sent: usize = 0usize
  while sent < len && len <= src.len() {
    let w: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if w <= 0i64 { let _ = close_fd(fd); return false }
    sent = sent + (w as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. FIPS 180-4 / RFC 6234 SHA-256
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn rotl32(x: u32, n: u32) -> u32 {
  (x << n) | (x >> (32u32 - n))
}

fn sha256_sig0(x: u32) -> u32 {
  rotr32(x, 7u32) ^ rotr32(x, 18u32) ^ (x >> 3u32)
}

fn sha256_sig1(x: u32) -> u32 {
  rotr32(x, 17u32) ^ rotr32(x, 19u32) ^ (x >> 10u32)
}

fn sha256_t1(h: u32, e: u32, f: u32, g: u32, kw: u32) -> u32 {
  let s1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
  let ch: u32 = (e & f) ^ ((e ^ 0xffffffffu32) & g)
  wrapping_add(wrapping_add(wrapping_add(h, s1), ch), kw)
}

fn sha256_t2(a: u32, b: u32, c: u32) -> u32 {
  let s0: u32 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
  let maj: u32 = (a & b) ^ (a & c) ^ (b & c)
  wrapping_add(s0, maj)
}

fn sha256_compress64(b: &[u8], st: &mut [u32]) -> ()
  requires b.len() >= 64usize && st.len() >= 8usize
{
  let mut w0: u32 = ((b[0usize] as u32) << 24u32) | ((b[1usize] as u32) << 16u32) | ((b[2usize] as u32) << 8u32) | (b[3usize] as u32)
  let mut w1: u32 = ((b[4usize] as u32) << 24u32) | ((b[5usize] as u32) << 16u32) | ((b[6usize] as u32) << 8u32) | (b[7usize] as u32)
  let mut w2: u32 = ((b[8usize] as u32) << 24u32) | ((b[9usize] as u32) << 16u32) | ((b[10usize] as u32) << 8u32) | (b[11usize] as u32)
  let mut w3: u32 = ((b[12usize] as u32) << 24u32) | ((b[13usize] as u32) << 16u32) | ((b[14usize] as u32) << 8u32) | (b[15usize] as u32)
  let mut w4: u32 = ((b[16usize] as u32) << 24u32) | ((b[17usize] as u32) << 16u32) | ((b[18usize] as u32) << 8u32) | (b[19usize] as u32)
  let mut w5: u32 = ((b[20usize] as u32) << 24u32) | ((b[21usize] as u32) << 16u32) | ((b[22usize] as u32) << 8u32) | (b[23usize] as u32)
  let mut w6: u32 = ((b[24usize] as u32) << 24u32) | ((b[25usize] as u32) << 16u32) | ((b[26usize] as u32) << 8u32) | (b[27usize] as u32)
  let mut w7: u32 = ((b[28usize] as u32) << 24u32) | ((b[29usize] as u32) << 16u32) | ((b[30usize] as u32) << 8u32) | (b[31usize] as u32)
  let mut w8: u32 = ((b[32usize] as u32) << 24u32) | ((b[33usize] as u32) << 16u32) | ((b[34usize] as u32) << 8u32) | (b[35usize] as u32)
  let mut w9: u32 = ((b[36usize] as u32) << 24u32) | ((b[37usize] as u32) << 16u32) | ((b[38usize] as u32) << 8u32) | (b[39usize] as u32)
  let mut w10: u32 = ((b[40usize] as u32) << 24u32) | ((b[41usize] as u32) << 16u32) | ((b[42usize] as u32) << 8u32) | (b[43usize] as u32)
  let mut w11: u32 = ((b[44usize] as u32) << 24u32) | ((b[45usize] as u32) << 16u32) | ((b[46usize] as u32) << 8u32) | (b[47usize] as u32)
  let mut w12: u32 = ((b[48usize] as u32) << 24u32) | ((b[49usize] as u32) << 16u32) | ((b[50usize] as u32) << 8u32) | (b[51usize] as u32)
  let mut w13: u32 = ((b[52usize] as u32) << 24u32) | ((b[53usize] as u32) << 16u32) | ((b[54usize] as u32) << 8u32) | (b[55usize] as u32)
  let mut w14: u32 = ((b[56usize] as u32) << 24u32) | ((b[57usize] as u32) << 16u32) | ((b[58usize] as u32) << 8u32) | (b[59usize] as u32)
  let mut w15: u32 = ((b[60usize] as u32) << 24u32) | ((b[61usize] as u32) << 16u32) | ((b[62usize] as u32) << 8u32) | (b[63usize] as u32)

  let mut a: u32 = st[0usize]; let mut b0: u32 = st[1usize]; let mut c: u32 = st[2usize]; let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]; let mut f: u32 = st[5usize]; let mut g: u32 = st[6usize]; let mut h: u32 = st[7usize]
  let mut t: u32 = 0u32

  // Rounds 0..15
  t = sha256_t1(h, e, f, g, wrapping_add(0x428a2f98u32, w0));  d = wrapping_add(d, t); h = wrapping_add(t, sha256_t2(a, b0, c))
  t = sha256_t1(g, d, e, f, wrapping_add(0x71374491u32, w1));  c = wrapping_add(c, t); g = wrapping_add(t, sha256_t2(h, a, b0))
  t = sha256_t1(f, c, d, e, wrapping_add(0xb5c0fbcfu32, w2));  b0 = wrapping_add(b0, t); f = wrapping_add(t, sha256_t2(g, h, a))
  t = sha256_t1(e, b0, c, d, wrapping_add(0xe9b5dba5u32, w3)); a = wrapping_add(a, t); e = wrapping_add(t, sha256_t2(f, g, h))
  t = sha256_t1(d, a, b0, c, wrapping_add(0x3956c25bu32, w4)); h = wrapping_add(h, t); d = wrapping_add(t, sha256_t2(e, f, g))
  t = sha256_t1(c, h, a, b0, wrapping_add(0x59f111f1u32, w5)); g = wrapping_add(g, t); c = wrapping_add(t, sha256_t2(d, e, f))
  t = sha256_t1(b0, g, h, a, wrapping_add(0x923f82a4u32, w6)); f = wrapping_add(f, t); b0 = wrapping_add(t, sha256_t2(c, d, e))
  t = sha256_t1(a, f, g, h, wrapping_add(0xab1c5ed5u32, w7));  e = wrapping_add(e, t); a = wrapping_add(t, sha256_t2(b0, c, d))
  t = sha256_t1(h, e, f, g, wrapping_add(0xd807aa98u32, w8));  d = wrapping_add(d, t); h = wrapping_add(t, sha256_t2(a, b0, c))
  t = sha256_t1(g, d, e, f, wrapping_add(0x12835b01u32, w9));  c = wrapping_add(c, t); g = wrapping_add(t, sha256_t2(h, a, b0))
  t = sha256_t1(f, c, d, e, wrapping_add(0x243185beu32, w10)); b0 = wrapping_add(b0, t); f = wrapping_add(t, sha256_t2(g, h, a))
  t = sha256_t1(e, b0, c, d, wrapping_add(0x550c7dc3u32, w11)); a = wrapping_add(a, t); e = wrapping_add(t, sha256_t2(f, g, h))
  t = sha256_t1(d, a, b0, c, wrapping_add(0x72be5d74u32, w12)); h = wrapping_add(h, t); d = wrapping_add(t, sha256_t2(e, f, g))
  t = sha256_t1(c, h, a, b0, wrapping_add(0x80deb1feu32, w13)); g = wrapping_add(g, t); c = wrapping_add(t, sha256_t2(d, e, f))
  t = sha256_t1(b0, g, h, a, wrapping_add(0x9bdc06a7u32, w14)); f = wrapping_add(f, t); b0 = wrapping_add(t, sha256_t2(c, d, e))
  t = sha256_t1(a, f, g, h, wrapping_add(0xc19bf174u32, w15)); e = wrapping_add(e, t); a = wrapping_add(t, sha256_t2(b0, c, d))

  // Rounds 16..31
  w0 = wrapping_add(wrapping_add(wrapping_add(w0, sha256_sig0(w1)), w9), sha256_sig1(w14));   t = sha256_t1(h, e, f, g, wrapping_add(0xe49b69c1u32, w0));  d = wrapping_add(d, t); h = wrapping_add(t, sha256_t2(a, b0, c))
  w1 = wrapping_add(wrapping_add(wrapping_add(w1, sha256_sig0(w2)), w10), sha256_sig1(w15));  t = sha256_t1(g, d, e, f, wrapping_add(0xefbe4786u32, w1));  c = wrapping_add(c, t); g = wrapping_add(t, sha256_t2(h, a, b0))
  w2 = wrapping_add(wrapping_add(wrapping_add(w2, sha256_sig0(w3)), w11), sha256_sig1(w0));   t = sha256_t1(f, c, d, e, wrapping_add(0x0fc19dc6u32, w2));  b0 = wrapping_add(b0, t); f = wrapping_add(t, sha256_t2(g, h, a))
  w3 = wrapping_add(wrapping_add(wrapping_add(w3, sha256_sig0(w4)), w12), sha256_sig1(w1));   t = sha256_t1(e, b0, c, d, wrapping_add(0x240ca1ccu32, w3)); a = wrapping_add(a, t); e = wrapping_add(t, sha256_t2(f, g, h))
  w4 = wrapping_add(wrapping_add(wrapping_add(w4, sha256_sig0(w5)), w13), sha256_sig1(w2));   t = sha256_t1(d, a, b0, c, wrapping_add(0x2de92c6fu32, w4)); h = wrapping_add(h, t); d = wrapping_add(t, sha256_t2(e, f, g))
  w5 = wrapping_add(wrapping_add(wrapping_add(w5, sha256_sig0(w6)), w14), sha256_sig1(w3));   t = sha256_t1(c, h, a, b0, wrapping_add(0x4a7484aau32, w5)); g = wrapping_add(g, t); c = wrapping_add(t, sha256_t2(d, e, f))
  w6 = wrapping_add(wrapping_add(wrapping_add(w6, sha256_sig0(w7)), w15), sha256_sig1(w4));   t = sha256_t1(b0, g, h, a, wrapping_add(0x5cb0a9dcu32, w6)); f = wrapping_add(f, t); b0 = wrapping_add(t, sha256_t2(c, d, e))
  w7 = wrapping_add(wrapping_add(wrapping_add(w7, sha256_sig0(w8)), w0), sha256_sig1(w5));    t = sha256_t1(a, f, g, h, wrapping_add(0x76f988dau32, w7));  e = wrapping_add(e, t); a = wrapping_add(t, sha256_t2(b0, c, d))
  w8 = wrapping_add(wrapping_add(wrapping_add(w8, sha256_sig0(w9)), w1), sha256_sig1(w6));    t = sha256_t1(h, e, f, g, wrapping_add(0x983e5152u32, w8));  d = wrapping_add(d, t); h = wrapping_add(t, sha256_t2(a, b0, c))
  w9 = wrapping_add(wrapping_add(wrapping_add(w9, sha256_sig0(w10)), w2), sha256_sig1(w7));   t = sha256_t1(g, d, e, f, wrapping_add(0xa831c66du32, w9));  c = wrapping_add(c, t); g = wrapping_add(t, sha256_t2(h, a, b0))
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, sha256_sig0(w11)), w3), sha256_sig1(w8)); t = sha256_t1(f, c, d, e, wrapping_add(0xb00327c8u32, w10)); b0 = wrapping_add(b0, t); f = wrapping_add(t, sha256_t2(g, h, a))
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, sha256_sig0(w12)), w4), sha256_sig1(w9)); t = sha256_t1(e, b0, c, d, wrapping_add(0xbf597fc7u32, w11)); a = wrapping_add(a, t); e = wrapping_add(t, sha256_t2(f, g, h))
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, sha256_sig0(w13)), w5), sha256_sig1(w10)); t = sha256_t1(d, a, b0, c, wrapping_add(0xc6e00bf3u32, w12)); h = wrapping_add(h, t); d = wrapping_add(t, sha256_t2(e, f, g))
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, sha256_sig0(w14)), w6), sha256_sig1(w11)); t = sha256_t1(c, h, a, b0, wrapping_add(0xd5a79147u32, w13)); g = wrapping_add(g, t); c = wrapping_add(t, sha256_t2(d, e, f))
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, sha256_sig0(w15)), w7), sha256_sig1(w12)); t = sha256_t1(b0, g, h, a, wrapping_add(0x06ca6351u32, w14)); f = wrapping_add(f, t); b0 = wrapping_add(t, sha256_t2(c, d, e))
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, sha256_sig0(w0)), w8), sha256_sig1(w13)); t = sha256_t1(a, f, g, h, wrapping_add(0x14292967u32, w15)); e = wrapping_add(e, t); a = wrapping_add(t, sha256_t2(b0, c, d))

  // Rounds 32..47
  w0 = wrapping_add(wrapping_add(wrapping_add(w0, sha256_sig0(w1)), w9), sha256_sig1(w14));   t = sha256_t1(h, e, f, g, wrapping_add(0x27b70a85u32, w0));  d = wrapping_add(d, t); h = wrapping_add(t, sha256_t2(a, b0, c))
  w1 = wrapping_add(wrapping_add(wrapping_add(w1, sha256_sig0(w2)), w10), sha256_sig1(w15));  t = sha256_t1(g, d, e, f, wrapping_add(0x2e1b2138u32, w1));  c = wrapping_add(c, t); g = wrapping_add(t, sha256_t2(h, a, b0))
  w2 = wrapping_add(wrapping_add(wrapping_add(w2, sha256_sig0(w3)), w11), sha256_sig1(w0));   t = sha256_t1(f, c, d, e, wrapping_add(0x4d2c6dfcu32, w2));  b0 = wrapping_add(b0, t); f = wrapping_add(t, sha256_t2(g, h, a))
  w3 = wrapping_add(wrapping_add(wrapping_add(w3, sha256_sig0(w4)), w12), sha256_sig1(w1));   t = sha256_t1(e, b0, c, d, wrapping_add(0x53380d13u32, w3)); a = wrapping_add(a, t); e = wrapping_add(t, sha256_t2(f, g, h))
  w4 = wrapping_add(wrapping_add(wrapping_add(w4, sha256_sig0(w5)), w13), sha256_sig1(w2));   t = sha256_t1(d, a, b0, c, wrapping_add(0x650a7354u32, w4)); h = wrapping_add(h, t); d = wrapping_add(t, sha256_t2(e, f, g))
  w5 = wrapping_add(wrapping_add(wrapping_add(w5, sha256_sig0(w6)), w14), sha256_sig1(w3));   t = sha256_t1(c, h, a, b0, wrapping_add(0x766a0abbu32, w5)); g = wrapping_add(g, t); c = wrapping_add(t, sha256_t2(d, e, f))
  w6 = wrapping_add(wrapping_add(wrapping_add(w6, sha256_sig0(w7)), w15), sha256_sig1(w4));   t = sha256_t1(b0, g, h, a, wrapping_add(0x81c2c92eu32, w6)); f = wrapping_add(f, t); b0 = wrapping_add(t, sha256_t2(c, d, e))
  w7 = wrapping_add(wrapping_add(wrapping_add(w7, sha256_sig0(w8)), w0), sha256_sig1(w5));    t = sha256_t1(a, f, g, h, wrapping_add(0x92722c85u32, w7));  e = wrapping_add(e, t); a = wrapping_add(t, sha256_t2(b0, c, d))
  w8 = wrapping_add(wrapping_add(wrapping_add(w8, sha256_sig0(w9)), w1), sha256_sig1(w6));    t = sha256_t1(h, e, f, g, wrapping_add(0xa2bfe8a1u32, w8));  d = wrapping_add(d, t); h = wrapping_add(t, sha256_t2(a, b0, c))
  w9 = wrapping_add(wrapping_add(wrapping_add(w9, sha256_sig0(w10)), w2), sha256_sig1(w7));   t = sha256_t1(g, d, e, f, wrapping_add(0xa81a664bu32, w9));  c = wrapping_add(c, t); g = wrapping_add(t, sha256_t2(h, a, b0))
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, sha256_sig0(w11)), w3), sha256_sig1(w8)); t = sha256_t1(f, c, d, e, wrapping_add(0xc24b8b70u32, w10)); b0 = wrapping_add(b0, t); f = wrapping_add(t, sha256_t2(g, h, a))
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, sha256_sig0(w12)), w4), sha256_sig1(w9)); t = sha256_t1(e, b0, c, d, wrapping_add(0xc76c51a3u32, w11)); a = wrapping_add(a, t); e = wrapping_add(t, sha256_t2(f, g, h))
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, sha256_sig0(w13)), w5), sha256_sig1(w10)); t = sha256_t1(d, a, b0, c, wrapping_add(0xd192e819u32, w12)); h = wrapping_add(h, t); d = wrapping_add(t, sha256_t2(e, f, g))
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, sha256_sig0(w14)), w6), sha256_sig1(w11)); t = sha256_t1(c, h, a, b0, wrapping_add(0xd6990624u32, w13)); g = wrapping_add(g, t); c = wrapping_add(t, sha256_t2(d, e, f))
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, sha256_sig0(w15)), w7), sha256_sig1(w12)); t = sha256_t1(b0, g, h, a, wrapping_add(0xf40e3585u32, w14)); f = wrapping_add(f, t); b0 = wrapping_add(t, sha256_t2(c, d, e))
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, sha256_sig0(w0)), w8), sha256_sig1(w13)); t = sha256_t1(a, f, g, h, wrapping_add(0x106aa070u32, w15)); e = wrapping_add(e, t); a = wrapping_add(t, sha256_t2(b0, c, d))

  // Rounds 48..63
  w0 = wrapping_add(wrapping_add(wrapping_add(w0, sha256_sig0(w1)), w9), sha256_sig1(w14));   t = sha256_t1(h, e, f, g, wrapping_add(0x19a4c116u32, w0));  d = wrapping_add(d, t); h = wrapping_add(t, sha256_t2(a, b0, c))
  w1 = wrapping_add(wrapping_add(wrapping_add(w1, sha256_sig0(w2)), w10), sha256_sig1(w15));  t = sha256_t1(g, d, e, f, wrapping_add(0x1e376c08u32, w1));  c = wrapping_add(c, t); g = wrapping_add(t, sha256_t2(h, a, b0))
  w2 = wrapping_add(wrapping_add(wrapping_add(w2, sha256_sig0(w3)), w11), sha256_sig1(w0));   t = sha256_t1(f, c, d, e, wrapping_add(0x2748774cu32, w2));  b0 = wrapping_add(b0, t); f = wrapping_add(t, sha256_t2(g, h, a))
  w3 = wrapping_add(wrapping_add(wrapping_add(w3, sha256_sig0(w4)), w12), sha256_sig1(w1));   t = sha256_t1(e, b0, c, d, wrapping_add(0x34b0bcb5u32, w3)); a = wrapping_add(a, t); e = wrapping_add(t, sha256_t2(f, g, h))
  w4 = wrapping_add(wrapping_add(wrapping_add(w4, sha256_sig0(w5)), w13), sha256_sig1(w2));   t = sha256_t1(d, a, b0, c, wrapping_add(0x391c0cb3u32, w4)); h = wrapping_add(h, t); d = wrapping_add(t, sha256_t2(e, f, g))
  w5 = wrapping_add(wrapping_add(wrapping_add(w5, sha256_sig0(w6)), w14), sha256_sig1(w3));   t = sha256_t1(c, h, a, b0, wrapping_add(0x4ed8aa4au32, w5)); g = wrapping_add(g, t); c = wrapping_add(t, sha256_t2(d, e, f))
  w6 = wrapping_add(wrapping_add(wrapping_add(w6, sha256_sig0(w7)), w15), sha256_sig1(w4));   t = sha256_t1(b0, g, h, a, wrapping_add(0x5b9cca4fu32, w6)); f = wrapping_add(f, t); b0 = wrapping_add(t, sha256_t2(c, d, e))
  w7 = wrapping_add(wrapping_add(wrapping_add(w7, sha256_sig0(w8)), w0), sha256_sig1(w5));    t = sha256_t1(a, f, g, h, wrapping_add(0x682e6ff3u32, w7));  e = wrapping_add(e, t); a = wrapping_add(t, sha256_t2(b0, c, d))
  w8 = wrapping_add(wrapping_add(wrapping_add(w8, sha256_sig0(w9)), w1), sha256_sig1(w6));    t = sha256_t1(h, e, f, g, wrapping_add(0x748f82eeu32, w8));  d = wrapping_add(d, t); h = wrapping_add(t, sha256_t2(a, b0, c))
  w9 = wrapping_add(wrapping_add(wrapping_add(w9, sha256_sig0(w10)), w2), sha256_sig1(w7));   t = sha256_t1(g, d, e, f, wrapping_add(0x78a5636fu32, w9));  c = wrapping_add(c, t); g = wrapping_add(t, sha256_t2(h, a, b0))
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, sha256_sig0(w11)), w3), sha256_sig1(w8)); t = sha256_t1(f, c, d, e, wrapping_add(0x84c87814u32, w10)); b0 = wrapping_add(b0, t); f = wrapping_add(t, sha256_t2(g, h, a))
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, sha256_sig0(w12)), w4), sha256_sig1(w9)); t = sha256_t1(e, b0, c, d, wrapping_add(0x8cc70208u32, w11)); a = wrapping_add(a, t); e = wrapping_add(t, sha256_t2(f, g, h))
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, sha256_sig0(w13)), w5), sha256_sig1(w10)); t = sha256_t1(d, a, b0, c, wrapping_add(0x90befffau32, w12)); h = wrapping_add(h, t); d = wrapping_add(t, sha256_t2(e, f, g))
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, sha256_sig0(w14)), w6), sha256_sig1(w11)); t = sha256_t1(c, h, a, b0, wrapping_add(0xa4506cebu32, w13)); g = wrapping_add(g, t); c = wrapping_add(t, sha256_t2(d, e, f))
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, sha256_sig0(w15)), w7), sha256_sig1(w12)); t = sha256_t1(b0, g, h, a, wrapping_add(0xbef9a3f7u32, w14)); f = wrapping_add(f, t); b0 = wrapping_add(t, sha256_t2(c, d, e))
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, sha256_sig0(w0)), w8), sha256_sig1(w13)); t = sha256_t1(a, f, g, h, wrapping_add(0xc67178f2u32, w15)); e = wrapping_add(e, t); a = wrapping_add(t, sha256_t2(b0, c, d))

  st[0usize] = wrapping_add(st[0usize], a)
  st[1usize] = wrapping_add(st[1usize], b0)
  st[2usize] = wrapping_add(st[2usize], c)
  st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e)
  st[5usize] = wrapping_add(st[5usize], f)
  st[6usize] = wrapping_add(st[6usize], g)
  st[7usize] = wrapping_add(st[7usize], h)
}

fn sha256_slice(data: &[u8], len: usize, out32: &mut [u8]) -> ()
  requires data.len() >= len && out32.len() >= 32usize
{
  let mut st = [
    0x6a09e667u32, 0xbb67ae85u32, 0x3c6ef372u32, 0xa54ff53au32,
    0x510e527fu32, 0x9b05688cu32, 0x1f83d9abu32, 0x5be0cd19u32
  ]
  let mut blk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let total_blocks: usize = ((len + 9usize) + 63usize) / 64usize
  let bit_len: u64 = (len as u64) * 8u64
  if blk.len() < 64usize || st.len() < 8usize || out32.len() < 32usize { return }
  for bi in 0usize..total_blocks {
    let start: usize = bi * 64usize
    if start + 64usize <= len {
      let ds: &[u8] = &data[start..(start + 64usize)]
      let sts: &mut [u32] = &mut st[0usize..8usize]
      if ds.len() >= 64usize && sts.len() >= 8usize {
        sha256_compress64(ds, sts)
      }
    } else {
      let rem: usize = if start < len { len - start } else { 0usize }
      if true {
        let z_s: &mut [u8] = &mut blk[0usize..64usize]
        if z_s.len() >= 64usize { zero_slice(z_s, 64usize) }
      }
      if rem > 0usize && rem <= 64usize && start <= data.len() && rem <= data.len() - start {
        let bd: &mut [u8] = &mut blk[0usize..rem]
        let dd: &[u8] = &data[start..(start + rem)]
        if bd.len() >= rem && dd.len() >= rem { copy_slice(bd, dd, rem) }
      }
      if start <= len {
        let pad_i: usize = len - start
        if pad_i < blk.len() { blk[pad_i] = 128u8 }
      }
      if bi + 1usize == total_blocks {
        write_u64_be(&mut blk[0usize..64usize], 56usize, bit_len)
      }
      if true {
        let bs: &[u8] = &blk[0usize..64usize]
        let sts: &mut [u32] = &mut st[0usize..8usize]
        if bs.len() >= 64usize && sts.len() >= 8usize {
          sha256_compress64(bs, sts)
        }
      }
    }
  }
  if true { let o0: &mut [u8] = &mut out32[0usize..4usize]; if o0.len() >= 4usize { write_u32_be_4(o0, st[0usize]) } }
  if true { let o1: &mut [u8] = &mut out32[4usize..8usize]; if o1.len() >= 4usize { write_u32_be_4(o1, st[1usize]) } }
  if true { let o2: &mut [u8] = &mut out32[8usize..12usize]; if o2.len() >= 4usize { write_u32_be_4(o2, st[2usize]) } }
  if true { let o3: &mut [u8] = &mut out32[12usize..16usize]; if o3.len() >= 4usize { write_u32_be_4(o3, st[3usize]) } }
  if true { let o4: &mut [u8] = &mut out32[16usize..20usize]; if o4.len() >= 4usize { write_u32_be_4(o4, st[4usize]) } }
  if true { let o5: &mut [u8] = &mut out32[20usize..24usize]; if o5.len() >= 4usize { write_u32_be_4(o5, st[5usize]) } }
  if true { let o6: &mut [u8] = &mut out32[24usize..28usize]; if o6.len() >= 4usize { write_u32_be_4(o6, st[6usize]) } }
  if true { let o7: &mut [u8] = &mut out32[28usize..32usize]; if o7.len() >= 4usize { write_u32_be_4(o7, st[7usize]) } }
}

fn sha256(data: &[u8], off: usize, len: usize, out32: &mut [u8], ooff: usize) -> () {
  if off > data.len || len > data.len - off || ooff > out32.len || 32usize > out32.len - ooff { return }
  let ds: &[u8] = &data[off..(off + len)]
  let os: &mut [u8] = &mut out32[ooff..(ooff + 32usize)]
  if ds.len() < len || os.len() < 32usize { return }
  sha256_slice(ds, len, os)
}

// ============================================================================
// 4. RFC 2104 HMAC-SHA256 & RFC 5869 HKDF + RFC 9420 ExpandWithLabel
// ============================================================================

fn hmac_sha256(
  key: &[u8], koff: usize, klen: usize,
  msg: &[u8], moff: usize, mlen: usize,
  out32: &mut [u8], ooff: usize
) -> () {
  let mut kblk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut ihash = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  if kblk.len() < 64usize || ihash.len() < 32usize { return }
  if klen > 64usize {
    sha256(key, koff, klen, &mut kblk[0usize..64usize], 0usize)
  } else {
    copy_bytes(&mut kblk[0usize..64usize], 0usize, key, koff, klen)
  }
  if mlen <= 192usize {
    let mut inner = [
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
    ]
    if inner.len() < 256usize { return }
    for i in 0usize..64usize { inner[i] = kblk[i] ^ 0x36u8 }
    copy_bytes(&mut inner[0usize..256usize], 64usize, msg, moff, mlen)
    sha256(&inner[0usize..256usize], 0usize, 64usize + mlen, &mut ihash[0usize..32usize], 0usize)
  } else {
    region _r {
      let mut inner = alloc<u8>(64usize + mlen) in _r
      if inner.len() < 64usize { return }
      for i in 0usize..64usize { inner[i] = kblk[i] ^ 0x36u8 }
      copy_bytes(inner, 64usize, msg, moff, mlen)
      sha256(inner, 0usize, 64usize + mlen, &mut ihash[0usize..32usize], 0usize)
    }
  }
  let mut outer = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  if outer.len() < 96usize { return }
  for i in 0usize..64usize { outer[i] = kblk[i] ^ 0x5cu8 }
  copy_bytes(&mut outer[0usize..96usize], 64usize, &ihash[0usize..32usize], 0usize, 32usize)
  sha256(&outer[0usize..96usize], 0usize, 96usize, out32, ooff)
}

fn hkdf_extract(
  salt: &[u8], soff: usize, slen: usize,
  ikm: &[u8], ioff: usize, ilen: usize,
  prk32: &mut [u8], poff: usize
) -> () {
  if slen == 0usize {
    let z = [
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
    ]
    hmac_sha256(&z[0usize..32usize], 0usize, 32usize, ikm, ioff, ilen, prk32, poff)
  } else {
    hmac_sha256(salt, soff, slen, ikm, ioff, ilen, prk32, poff)
  }
}

fn hkdf_expand(
  prk: &[u8], poff: usize,
  info: &[u8], ioff: usize, ilen: usize,
  out: &mut [u8], ooff: usize, olen: usize
) -> () {
  if olen == 0usize || ooff + olen > out.len { return }
  let mut t = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut buf = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  if ilen > 158usize { return }
  let mut done: usize = 0usize
  let mut ctr: u8 = 1u8
  while done < olen {
    let mut blen: usize = 0usize
    if ctr > 1u8 {
      copy_bytes(&mut buf[0usize..192usize], 0usize, &t[0usize..32usize], 0usize, 32usize)
      blen = 32usize
    }
    copy_bytes(&mut buf[0usize..192usize], blen, info, ioff, ilen)
    blen = blen + ilen
    if blen < buf.len() { buf[blen] = ctr }
    blen = blen + 1usize
    hmac_sha256(prk, poff, 32usize, &buf[0usize..192usize], 0usize, blen, &mut t[0usize..32usize], 0usize)
    let take: usize = if olen - done < 32usize { olen - done } else { 32usize }
    copy_bytes(out, ooff + done, &t[0usize..32usize], 0usize, take)
    done = done + take
    ctr = ctr + 1u8
  }
}

const LBL_JOINER: u8 = 1u8
const LBL_EPOCH: u8 = 2u8
const LBL_SENDER_DATA: u8 = 3u8
const LBL_ENCRYPTION: u8 = 4u8
const LBL_EXPORTER: u8 = 5u8
const LBL_CONFIRM: u8 = 6u8
const LBL_MEMBERSHIP: u8 = 7u8
const LBL_INIT: u8 = 8u8
const LBL_PATH: u8 = 9u8
const LBL_NODE: u8 = 10u8
const LBL_PUB: u8 = 11u8
const LBL_TREE: u8 = 12u8
const LBL_APPLICATION: u8 = 13u8
const LBL_SECRET: u8 = 14u8
const LBL_KEY: u8 = 15u8
const LBL_NONCE: u8 = 16u8
const LBL_PATH_KEY: u8 = 17u8
const LBL_PATH_NONCE: u8 = 18u8

fn write_mls_label_bytes(buf: &mut [u8], pos: usize, lbl_id: u8) -> usize
  requires buf.len() >= 32usize
{
  let pfx = [77u8, 76u8, 83u8, 32u8, 49u8, 46u8, 48u8, 32u8] // "MLS 1.0 "
  if pfx.len() < 8usize { return 0usize }
  let base: usize = pos & 7usize
  let p0: usize = base + 1usize
  for i in 0usize..8usize {
    let dst: usize = p0 + i
    if dst >= buf.len() { return 0usize }
    buf[dst] = pfx[i]
  }
  let p: usize = base + 9usize
  if lbl_id == LBL_JOINER {
    let b = [106u8, 111u8, 105u8, 110u8, 101u8, 114u8]
    if b.len() < 6usize { return 0usize }
    for i in 0usize..6usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 14u8; return p + 6usize
  }
  if lbl_id == LBL_EPOCH {
    let b = [101u8, 112u8, 111u8, 99u8, 104u8]
    if b.len() < 5usize { return 0usize }
    for i in 0usize..5usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 13u8; return p + 5usize
  }
  if lbl_id == LBL_SENDER_DATA {
    let b = [115u8, 101u8, 110u8, 100u8, 101u8, 114u8, 32u8, 100u8, 97u8, 116u8, 97u8]
    if b.len() < 11usize { return 0usize }
    for i in 0usize..11usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 19u8; return p + 11usize
  }
  if lbl_id == LBL_ENCRYPTION {
    let b = [101u8, 110u8, 99u8, 114u8, 121u8, 112u8, 116u8, 105u8, 111u8, 110u8]
    if b.len() < 10usize { return 0usize }
    for i in 0usize..10usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 18u8; return p + 10usize
  }
  if lbl_id == LBL_EXPORTER {
    let b = [101u8, 120u8, 112u8, 111u8, 114u8, 116u8, 101u8, 114u8]
    if b.len() < 8usize { return 0usize }
    for i in 0usize..8usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 16u8; return p + 8usize
  }
  if lbl_id == LBL_CONFIRM {
    let b = [99u8, 111u8, 110u8, 102u8, 105u8, 114u8, 109u8]
    if b.len() < 7usize { return 0usize }
    for i in 0usize..7usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 15u8; return p + 7usize
  }
  if lbl_id == LBL_MEMBERSHIP {
    let b = [109u8, 101u8, 109u8, 98u8, 101u8, 114u8, 115u8, 104u8, 105u8, 112u8]
    if b.len() < 10usize { return 0usize }
    for i in 0usize..10usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 18u8; return p + 10usize
  }
  if lbl_id == LBL_INIT {
    let b = [105u8, 110u8, 105u8, 116u8]
    if b.len() < 4usize { return 0usize }
    for i in 0usize..4usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 12u8; return p + 4usize
  }
  if lbl_id == LBL_PATH {
    let b = [112u8, 97u8, 116u8, 104u8]
    if b.len() < 4usize { return 0usize }
    for i in 0usize..4usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 12u8; return p + 4usize
  }
  if lbl_id == LBL_NODE {
    let b = [110u8, 111u8, 100u8, 101u8]
    if b.len() < 4usize { return 0usize }
    for i in 0usize..4usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 12u8; return p + 4usize
  }
  if lbl_id == LBL_PUB {
    let b = [112u8, 117u8, 98u8]
    if b.len() < 3usize { return 0usize }
    for i in 0usize..3usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 11u8; return p + 3usize
  }
  if lbl_id == LBL_TREE {
    let b = [116u8, 114u8, 101u8, 101u8]
    if b.len() < 4usize { return 0usize }
    for i in 0usize..4usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 12u8; return p + 4usize
  }
  if lbl_id == LBL_APPLICATION {
    let b = [97u8, 112u8, 112u8, 108u8, 105u8, 99u8, 97u8, 116u8, 105u8, 111u8, 110u8]
    if b.len() < 11usize { return 0usize }
    for i in 0usize..11usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 19u8; return p + 11usize
  }
  if lbl_id == LBL_SECRET {
    let b = [115u8, 101u8, 99u8, 114u8, 101u8, 116u8]
    if b.len() < 6usize { return 0usize }
    for i in 0usize..6usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 14u8; return p + 6usize
  }
  if lbl_id == LBL_KEY {
    let b = [107u8, 101u8, 121u8]
    if b.len() < 3usize { return 0usize }
    for i in 0usize..3usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 11u8; return p + 3usize
  }
  if lbl_id == LBL_NONCE {
    let b = [110u8, 111u8, 110u8, 99u8, 101u8]
    if b.len() < 5usize { return 0usize }
    for i in 0usize..5usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 13u8; return p + 5usize
  }
  if lbl_id == LBL_PATH_KEY {
    let b = [112u8, 97u8, 116u8, 104u8, 95u8, 107u8, 101u8, 121u8]
    if b.len() < 8usize { return 0usize }
    for i in 0usize..8usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
    buf[base] = 16u8; return p + 8usize
  }
  let b = [112u8, 97u8, 116u8, 104u8, 95u8, 110u8, 111u8, 110u8, 99u8, 101u8]
  if b.len() < 10usize { return 0usize }
  for i in 0usize..10usize { let dst: usize = p + i; if dst >= buf.len() { return 0usize }; buf[dst] = b[i] }
  buf[base] = 18u8
  p + 10usize
}

// RFC 9420 Section 8: ExpandWithLabel(Secret, Label, Context, Length)
// KDFLabel = uint16 length || opaque label<V> ("MLS 1.0 " || Label) || opaque context<V>
fn mls_expand_with_label(
  secret: &[u8], soff: usize,
  lbl_id: u8,
  ctx: &[u8], coff: usize, clen: usize,
  out: &mut [u8], ooff: usize, olen: usize
) -> () {
  if clen > 128usize { return }
  let mut info = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  write_u16_be(&mut info[0usize..160usize], 0usize, olen as u16)
  let mut p: usize = 0usize
  if true {
    let info_lbl: &mut [u8] = &mut info[0usize..160usize]
    if info_lbl.len() < 32usize { return }
    p = write_mls_label_bytes(info_lbl, 2usize, lbl_id)
  }
  if clen < 64usize {
    if p < info.len() { info[p] = clen as u8; p = p + 1usize }
  } else {
    let p1: usize = p + 1usize
    if p1 < info.len() && p < info.len() {
      info[p] = (0x40usize | ((clen >> 8usize) & 0x3fusize)) as u8
      info[p1] = (clen & 255usize) as u8
      p = p + 2usize
    }
  }
  if clen > 0usize {
    copy_bytes(&mut info[0usize..160usize], p, ctx, coff, clen)
    p = p + clen
  }
  hkdf_expand(secret, soff, &info[0usize..160usize], 0usize, p, out, ooff, olen)
}

fn mls_derive_secret(secret: &[u8], soff: usize, lbl_id: u8, out32: &mut [u8], ooff: usize) -> () {
  let empty = [0u8]
  mls_expand_with_label(secret, soff, lbl_id, &empty[0usize..1usize], 0usize, 0usize, out32, ooff, 32usize)
}

// ============================================================================
// 5. RFC 8439 ChaCha20-Poly1305 AEAD (5x26-bit Poly1305, zero u128)
// ============================================================================

fn chacha20_block(key: &[u8], koff: usize, counter: u32, nonce: &[u8], noff: usize, out64: &mut [u8]) -> () {
  let s0: u32 = 0x61707865u32
  let s1: u32 = 0x3320646eu32
  let s2: u32 = 0x79622d32u32
  let s3: u32 = 0x6b206574u32
  let s4: u32 = read_u32_le(key, koff)
  let s5: u32 = read_u32_le(key, koff + 4usize)
  let s6: u32 = read_u32_le(key, koff + 8usize)
  let s7: u32 = read_u32_le(key, koff + 12usize)
  let s8: u32 = read_u32_le(key, koff + 16usize)
  let s9: u32 = read_u32_le(key, koff + 20usize)
  let s10: u32 = read_u32_le(key, koff + 24usize)
  let s11: u32 = read_u32_le(key, koff + 28usize)
  let s12: u32 = counter
  let s13: u32 = read_u32_le(nonce, noff)
  let s14: u32 = read_u32_le(nonce, noff + 4usize)
  let s15: u32 = read_u32_le(nonce, noff + 8usize)

  let mut x0: u32 = s0; let mut x1: u32 = s1; let mut x2: u32 = s2; let mut x3: u32 = s3
  let mut x4: u32 = s4; let mut x5: u32 = s5; let mut x6: u32 = s6; let mut x7: u32 = s7
  let mut x8: u32 = s8; let mut x9: u32 = s9; let mut x10: u32 = s10; let mut x11: u32 = s11
  let mut x12: u32 = s12; let mut x13: u32 = s13; let mut x14: u32 = s14; let mut x15: u32 = s15

  for _r in 0usize..10usize {
    // Column rounds
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 16u32); x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 12u32)
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 8u32);  x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 7u32)

    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 16u32); x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 12u32)
    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 8u32);  x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 7u32)

    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 16u32); x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 12u32)
    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 8u32);  x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 7u32)

    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 16u32); x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 12u32)
    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 8u32);  x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 7u32)

    // Diagonal rounds
    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 16u32); x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 12u32)
    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 8u32);  x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 7u32)

    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 16u32); x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 12u32)
    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 8u32);  x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 7u32)

    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 16u32); x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 12u32)
    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 8u32);  x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 7u32)

    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 16u32); x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 12u32)
    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 8u32);  x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 7u32)
  }

  write_u32_le(out64, 0usize, wrapping_add(x0, s0))
  write_u32_le(out64, 4usize, wrapping_add(x1, s1))
  write_u32_le(out64, 8usize, wrapping_add(x2, s2))
  write_u32_le(out64, 12usize, wrapping_add(x3, s3))
  write_u32_le(out64, 16usize, wrapping_add(x4, s4))
  write_u32_le(out64, 20usize, wrapping_add(x5, s5))
  write_u32_le(out64, 24usize, wrapping_add(x6, s6))
  write_u32_le(out64, 28usize, wrapping_add(x7, s7))
  write_u32_le(out64, 32usize, wrapping_add(x8, s8))
  write_u32_le(out64, 36usize, wrapping_add(x9, s9))
  write_u32_le(out64, 40usize, wrapping_add(x10, s10))
  write_u32_le(out64, 44usize, wrapping_add(x11, s11))
  write_u32_le(out64, 48usize, x12 + s12)
  write_u32_le(out64, 52usize, wrapping_add(x13, s13))
  write_u32_le(out64, 56usize, wrapping_add(x14, s14))
  write_u32_le(out64, 60usize, wrapping_add(x15, s15))
}

fn chacha20_xor_slice(
  key: &[u8], koff: usize, counter0: u32, nonce: &[u8], noff: usize,
  inp: &[u8], len: usize, out: &mut [u8]
) -> ()
  requires inp.len() >= len && out.len() >= len
{
  let mut ks = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  if ks.len() < 64usize { return }
  let mut pos: usize = 0usize
  let mut ctr: u32 = counter0
  while pos < len {
    chacha20_block(key, koff, ctr, nonce, noff, &mut ks[0usize..64usize])
    let take: usize = if len - pos < 64usize { len - pos } else { 64usize }
    let in_s = &inp[pos..(pos + take)]
    let out_s = &mut out[pos..(pos + take)]
    for i in 0usize..take {
      if i < out_s.len() && i < in_s.len() && i < ks.len() {
        out_s[i] = in_s[i] ^ ks[i]
      } else { break }
    }
    pos = pos + take
    ctr = ctr + 1u32
  }
}

fn chacha20_xor(
  key: &[u8], koff: usize, counter0: u32, nonce: &[u8], noff: usize,
  inp: &[u8], ioff: usize, len: usize,
  out: &mut [u8], ooff: usize
) -> () {
  if len == 0usize || ioff > inp.len || len > inp.len - ioff || ooff > out.len || len > out.len - ooff { return }
  let in_s: &[u8] = &inp[ioff..(ioff + len)]
  let out_s: &mut [u8] = &mut out[ooff..(ooff + len)]
  if in_s.len() < len || out_s.len() < len { return }
  chacha20_xor_slice(key, koff, counter0, nonce, noff, in_s, len, out_s)
}

fn poly1305_mac(otk: &[u8], msg: &[u8], mlen: usize, tag16: &mut [u8], toff: usize) -> ()
  requires otk.len() >= 32usize && msg.len() >= mlen
{
  // Clamp r per RFC 8439 Section 2.5
  let otk0: &[u8] = &otk[0usize..4usize]
  let otk1: &[u8] = &otk[4usize..8usize]
  let otk2: &[u8] = &otk[8usize..12usize]
  let otk3: &[u8] = &otk[12usize..16usize]
  if otk0.len() < 4usize || otk1.len() < 4usize || otk2.len() < 4usize || otk3.len() < 4usize { return }
  let t0: u64 = read_u32_le_4(otk0) as u64
  let t1: u64 = read_u32_le_4(otk1) as u64
  let t2: u64 = read_u32_le_4(otk2) as u64
  let t3: u64 = read_u32_le_4(otk3) as u64

  let r0: u64 = t0 & 0x3ffffffu64
  let r1: u64 = ((t0 >> 26u64) | (t1 << 6u64)) & 0x3ffff03u64
  let r2: u64 = ((t1 >> 20u64) | (t2 << 12u64)) & 0x3ffc0ffu64
  let r3: u64 = ((t2 >> 14u64) | (t3 << 18u64)) & 0x3f03fffu64
  let r4: u64 = (t3 >> 8u64) & 0x00fffffu64

  let s1: u64 = r1 * 5u64
  let s2: u64 = r2 * 5u64
  let s3: u64 = r3 * 5u64
  let s4: u64 = r4 * 5u64

  let mut h0: u64 = 0u64
  let mut h1: u64 = 0u64
  let mut h2: u64 = 0u64
  let mut h3: u64 = 0u64
  let mut h4: u64 = 0u64

  let mut blk = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  if blk.len() < 17usize { return }
  let mut pos: usize = 0usize
  while pos < mlen {
    let rem: usize = mlen - pos
    let mut b0: u64 = 0u64
    let mut b1: u64 = 0u64
    let mut b2: u64 = 0u64
    let mut b3: u64 = 0u64
    let mut hibit: u64 = 0u64
    if rem >= 16usize {
      let m16 = &msg[pos..(pos + 16usize)]
      let ms0: &[u8] = &m16[0usize..4usize]
      let ms1: &[u8] = &m16[4usize..8usize]
      let ms2: &[u8] = &m16[8usize..12usize]
      let ms3: &[u8] = &m16[12usize..16usize]
      if ms0.len() >= 4usize && ms1.len() >= 4usize && ms2.len() >= 4usize && ms3.len() >= 4usize {
        b0 = read_u32_le_4(ms0) as u64
        b1 = read_u32_le_4(ms1) as u64
        b2 = read_u32_le_4(ms2) as u64
        b3 = read_u32_le_4(ms3) as u64
      }
      hibit = 1u64 << 24u64
      pos = pos + 16usize
    } else {
      if true {
        let z_s: &mut [u8] = &mut blk[0usize..17usize]
        if z_s.len() >= 17usize { zero_slice(z_s, 17usize) }
      }
      if true {
        let bd: &mut [u8] = &mut blk[0usize..rem]
        let md: &[u8] = &msg[pos..(pos + rem)]
        if bd.len() >= rem && md.len() >= rem { copy_slice(bd, md, rem) }
      }
      if rem < blk.len() { blk[rem] = 1u8 }
      pos = pos + rem
      let bs0: &[u8] = &blk[0usize..4usize]
      let bs1: &[u8] = &blk[4usize..8usize]
      let bs2: &[u8] = &blk[8usize..12usize]
      let bs3: &[u8] = &blk[12usize..16usize]
      if bs0.len() >= 4usize && bs1.len() >= 4usize && bs2.len() >= 4usize && bs3.len() >= 4usize {
        b0 = read_u32_le_4(bs0) as u64
        b1 = read_u32_le_4(bs1) as u64
        b2 = read_u32_le_4(bs2) as u64
        b3 = read_u32_le_4(bs3) as u64
      }
      hibit = (blk[16usize] as u64) << 24u64
    }

    h0 = h0 + (b0 & 0x3ffffffu64)
    h1 = h1 + (((b0 >> 26u64) | (b1 << 6u64)) & 0x3ffffffu64)
    h2 = h2 + (((b1 >> 20u64) | (b2 << 12u64)) & 0x3ffffffu64)
    h3 = h3 + (((b2 >> 14u64) | (b3 << 18u64)) & 0x3ffffffu64)
    h4 = h4 + ((b3 >> 8u64) | hibit)

    let d0: u64 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
    let mut d1: u64 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
    let mut d2: u64 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
    let mut d3: u64 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
    let mut d4: u64 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

    let mut c: u64 = d0 >> 26u64; h0 = d0 & 0x3ffffffu64
    d1 = d1 + c; c = d1 >> 26u64; h1 = d1 & 0x3ffffffu64
    d2 = d2 + c; c = d2 >> 26u64; h2 = d2 & 0x3ffffffu64
    d3 = d3 + c; c = d3 >> 26u64; h3 = d3 & 0x3ffffffu64
    d4 = d4 + c; c = d4 >> 26u64; h4 = d4 & 0x3ffffffu64
    h0 = h0 + c * 5u64; c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64
    h1 = h1 + c
  }

  // Final carry & conditional subtract of p = 2^130 - 5
  let mut c: u64 = h1 >> 26u64; h1 = h1 & 0x3ffffffu64
  h2 = h2 + c; c = h2 >> 26u64; h2 = h2 & 0x3ffffffu64
  h3 = h3 + c; c = h3 >> 26u64; h3 = h3 & 0x3ffffffu64
  h4 = h4 + c; c = h4 >> 26u64; h4 = h4 & 0x3ffffffu64
  h0 = h0 + c * 5u64; c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64
  h1 = h1 + c

  let mut g0: u64 = h0 + 5u64; c = g0 >> 26u64; g0 = g0 & 0x3ffffffu64
  let mut g1: u64 = h1 + c;    c = g1 >> 26u64; g1 = g1 & 0x3ffffffu64
  let mut g2: u64 = h2 + c;    c = g2 >> 26u64; g2 = g2 & 0x3ffffffu64
  let mut g3: u64 = h3 + c;    c = g3 >> 26u64; g3 = g3 & 0x3ffffffu64
  let g4: u64 = wrapping_sub(h4 + c, 1u64 << 26u64)

  let mask: u64 = if (g4 >> 63u64) == 0u64 { 0xffffffffffffffffu64 } else { 0u64 }
  let nmask: u64 = mask ^ 0xffffffffffffffffu64
  h0 = (h0 & nmask) | (g0 & mask)
  h1 = (h1 & nmask) | (g1 & mask)
  h2 = (h2 & nmask) | (g2 & mask)
  h3 = (h3 & nmask) | (g3 & mask)
  h4 = (h4 & nmask) | (g4 & mask)

  let otk4: &[u8] = &otk[16usize..20usize]
  let otk5: &[u8] = &otk[20usize..24usize]
  let otk6: &[u8] = &otk[24usize..28usize]
  let otk7: &[u8] = &otk[28usize..32usize]
  if otk4.len() < 4usize || otk5.len() < 4usize || otk6.len() < 4usize || otk7.len() < 4usize { return }
  let f0: u64 = ((h0 | (h1 << 26u64)) & 0xffffffffu64) + (read_u32_le_4(otk4) as u64)
  let f1: u64 = (((h1 >> 6u64) | (h2 << 20u64)) & 0xffffffffu64) + (read_u32_le_4(otk5) as u64) + (f0 >> 32u64)
  let f2: u64 = (((h2 >> 12u64) | (h3 << 14u64)) & 0xffffffffu64) + (read_u32_le_4(otk6) as u64) + (f1 >> 32u64)
  let f3: u64 = (((h3 >> 18u64) | (h4 << 8u64)) & 0xffffffffu64) + (read_u32_le_4(otk7) as u64) + (f2 >> 32u64)

  write_u32_le(tag16, toff, (f0 & 0xffffffffu64) as u32)
  write_u32_le(tag16, toff + 4usize, (f1 & 0xffffffffu64) as u32)
  write_u32_le(tag16, toff + 8usize, (f2 & 0xffffffffu64) as u32)
  write_u32_le(tag16, toff + 12usize, (f3 & 0xffffffffu64) as u32)
}

fn aead_poly_tag(
  otk: &[u8],
  aad: &[u8], aoff: usize, alen: usize,
  ct: &[u8], coff: usize, clen: usize,
  tag16: &mut [u8], toff: usize
) -> () {
  if otk.len() < 32usize { return }
  let apad: usize = (16usize - (alen & 15usize)) & 15usize
  let cpad: usize = (16usize - (clen & 15usize)) & 15usize
  let total: usize = alen + apad + clen + cpad + 16usize
  if total <= 256usize {
    let mut mac_in = [
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
      0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
    ]
    if alen > 0usize { copy_bytes(&mut mac_in[0usize..256usize], 0usize, aad, aoff, alen) }
    let ct_pos: usize = alen + apad
    if clen > 0usize { copy_bytes(&mut mac_in[0usize..256usize], ct_pos, ct, coff, clen) }
    let len_pos: usize = ct_pos + clen + cpad
    write_u64_le(&mut mac_in[0usize..256usize], len_pos, alen as u64)
    write_u64_le(&mut mac_in[0usize..256usize], len_pos + 8usize, clen as u64)
    let mac_s: &[u8] = &mac_in[0usize..256usize]
    if mac_s.len() < total { return }
    poly1305_mac(otk, mac_s, total, tag16, toff)
  } else {
    region _r {
      let mut mac_in = alloc<u8>(total) in _r
      zero_bytes(mac_in, 0usize, total)
      if alen > 0usize { copy_bytes(mac_in, 0usize, aad, aoff, alen) }
      let ct_pos: usize = alen + apad
      if clen > 0usize { copy_bytes(mac_in, ct_pos, ct, coff, clen) }
      let len_pos: usize = ct_pos + clen + cpad
      write_u64_le(mac_in, len_pos, alen as u64)
      write_u64_le(mac_in, len_pos + 8usize, clen as u64)
      poly1305_mac(otk, mac_in, total, tag16, toff)
    }
  }
}

fn aead_seal(
  key: &[u8], koff: usize, nonce: &[u8], noff: usize,
  aad: &[u8], aoff: usize, alen: usize,
  pt: &[u8], poff: usize, plen: usize,
  out_ct: &mut [u8], ooff: usize
) -> () {
  let mut otk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut tag16 = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  chacha20_block(key, koff, 0u32, nonce, noff, &mut otk[0usize..64usize])
  chacha20_xor(key, koff, 1u32, nonce, noff, pt, poff, plen, out_ct, ooff)
  aead_poly_tag(&otk[0usize..64usize], aad, aoff, alen, out_ct, ooff, plen, &mut tag16[0usize..16usize], 0usize)
  copy_bytes(out_ct, ooff + plen, &tag16[0usize..16usize], 0usize, 16usize)
}

fn aead_open(
  key: &[u8], koff: usize, nonce: &[u8], noff: usize,
  aad: &[u8], aoff: usize, alen: usize,
  ct_tag: &[u8], coff: usize, ct_tag_len: usize,
  out_pt: &mut [u8], ooff: usize
) -> i32 {
  if ct_tag_len < 16usize { return ERR_BAD_AEAD_TAG }
  let plen: usize = ct_tag_len - 16usize
  let mut otk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut exp_tag = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  chacha20_block(key, koff, 0u32, nonce, noff, &mut otk[0usize..64usize])
  aead_poly_tag(&otk[0usize..64usize], aad, aoff, alen, ct_tag, coff, plen, &mut exp_tag[0usize..16usize], 0usize)
  if !ct_bytes_eq(&exp_tag[0usize..16usize], 0usize, ct_tag, coff + plen, 16usize) {
    zero_bytes(out_pt, ooff, plen)
    return ERR_BAD_AEAD_TAG
  }
  chacha20_xor(key, koff, 1u32, nonce, noff, ct_tag, coff, plen, out_pt, ooff)
  MLS_OK
}

// ============================================================================
// 6. RFC 9420 Appendix C Left-Balanced Binary Tree Math
// ============================================================================

fn tree_node_width(n_leaves: usize) -> usize {
  if n_leaves == 0usize { 0usize } else { 2usize * n_leaves - 1usize }
}

fn tree_level(x: usize) -> usize {
  let mut k: usize = 0usize
  let mut v: usize = x
  while (v & 1usize) == 1usize {
    v = v >> 1usize
    k = k + 1usize
  }
  k
}

fn tree_log2(x: usize) -> usize {
  let mut k: usize = 0usize
  let mut v: usize = x
  while v > 1usize {
    v = v >> 1usize
    k = k + 1usize
  }
  k
}

fn tree_root(n_leaves: usize) -> usize {
  let w: usize = tree_node_width(n_leaves)
  if w == 0usize { return 0usize }
  (1usize << tree_log2(w)) - 1usize
}

fn tree_left(x: usize) -> usize {
  let k: usize = tree_level(x)
  if k == 0usize { return x }
  x ^ (1usize << (k - 1usize))
}

fn tree_right_raw(x: usize) -> usize {
  let k: usize = tree_level(x)
  if k == 0usize { return x }
  x ^ (3usize << (k - 1usize))
}

fn tree_right(x: usize, n_leaves: usize) -> usize {
  let w: usize = tree_node_width(n_leaves)
  let mut r: usize = tree_right_raw(x)
  while r >= w && tree_level(r) > 0usize {
    r = tree_left(r)
  }
  r
}

fn tree_parent_step(x: usize) -> usize {
  let k: usize = tree_level(x)
  let b: usize = (x >> (k + 1usize)) & 1usize
  (x | (1usize << k)) ^ (b << (k + 1usize))
}

fn tree_parent(x: usize, n_leaves: usize) -> usize {
  let w: usize = tree_node_width(n_leaves)
  let r: usize = tree_root(n_leaves)
  if x == r { return r }
  let mut p: usize = tree_parent_step(x)
  while p >= w {
    p = tree_parent_step(p)
  }
  p
}

fn tree_sibling(x: usize, n_leaves: usize) -> usize {
  let p: usize = tree_parent(x, n_leaves)
  if x < p { tree_right(p, n_leaves) } else { tree_left(p) }
}

fn tree_direct_path(x: usize, n_leaves: usize, out_dp: &mut [usize]) -> usize {
  let r: usize = tree_root(n_leaves)
  if x == r { return 0usize }
  let mut cur: usize = x
  let mut cnt: usize = 0usize
  while cur != r && cnt < out_dp.len {
    cur = tree_parent(cur, n_leaves)
    out_dp[cnt] = cur
    cnt = cnt + 1usize
  }
  cnt
}

fn tree_copath(x: usize, n_leaves: usize, out_cp: &mut [usize]) -> usize {
  let r: usize = tree_root(n_leaves)
  if x == r { return 0usize }
  let mut cur: usize = x
  let mut cnt: usize = 0usize
  while cur != r && cnt < out_cp.len {
    out_cp[cnt] = tree_sibling(cur, n_leaves)
    cur = tree_parent(cur, n_leaves)
    cnt = cnt + 1usize
  }
  cnt
}

fn tree_resolution_rec(
  node: usize, n_leaves: usize,
  blank: &[u8], unmerged_mask: &[u32],
  out_res: &mut [usize], pos: usize
) -> usize {
  let w: usize = tree_node_width(n_leaves)
  if node >= w || node >= blank.len() || node >= unmerged_mask.len() || pos >= out_res.len() { return pos }
  let mut p: usize = pos
  if blank[node] == 0u8 {
    if p >= out_res.len() { return p }
    out_res[p] = node
    p = p + 1usize
    // Include unmerged leaves on non-blank parent nodes (RFC 9420 Section 4.1.2)
    let um: u32 = unmerged_mask[node]
    if um != 0u32 {
      for lf in 0usize..n_leaves {
        if ((um >> (lf as u32)) & 1u32) != 0u32 && p < out_res.len {
          out_res[p] = lf * 2usize
          p = p + 1usize
        }
      }
    }
    return p
  }
  if tree_level(node) == 0usize { return p }
  p = tree_resolution_rec(tree_left(node), n_leaves, blank, unmerged_mask, out_res, p)
  p = tree_resolution_rec(tree_right(node, n_leaves), n_leaves, blank, unmerged_mask, out_res, p)
  p
}

// ============================================================================
// 7. RFC 9420 Tree Hash, Parent Hash, Epoch Key Schedule & Secret Tree
// ============================================================================

fn compute_tree_hash_node(
  node: usize, n_leaves: usize,
  blank: &[u8], pub_keys: &[u8], phashes: &[u8],
  creds: &[u32], unmerged: &[u32],
  out32: &mut [u8], ooff: usize
) -> () {
  if node >= blank.len() || node >= creds.len() || node >= unmerged.len() { return }
  if tree_level(node) == 0usize {
    let leaf_idx: u32 = (node / 2usize) as u32
    if blank[node] != 0u8 {
      let mut inp = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
      if inp.len() < 6usize { return }
      inp[0usize] = 1u8
      write_u32_be(&mut inp[0usize..6usize], 1usize, leaf_idx)
      inp[5usize] = 0u8
      sha256(&inp[0usize..6usize], 0usize, 6usize, out32, ooff)
    } else {
      let mut inp = [
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
      ]
      if inp.len() < 74usize { return }
      inp[0usize] = 1u8
      write_u32_be(&mut inp[0usize..74usize], 1usize, leaf_idx)
      inp[5usize] = 1u8
      copy_bytes(&mut inp[0usize..74usize], 6usize, pub_keys, node * 32usize, 32usize)
      write_u32_be(&mut inp[0usize..74usize], 38usize, creds[node])
      copy_bytes(&mut inp[0usize..74usize], 42usize, phashes, node * 32usize, 32usize)
      sha256(&inp[0usize..74usize], 0usize, 74usize, out32, ooff)
    }
  } else {
    let mut lh = [
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
    ]
    let mut rh = [
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
    ]
    compute_tree_hash_node(tree_left(node), n_leaves, blank, pub_keys, phashes, creds, unmerged, &mut lh[0usize..32usize], 0usize)
    compute_tree_hash_node(tree_right(node, n_leaves), n_leaves, blank, pub_keys, phashes, creds, unmerged, &mut rh[0usize..32usize], 0usize)
    if blank[node] != 0u8 {
      let mut inp = [
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8
      ]
      if inp.len() < 66usize { return }
      inp[0usize] = 2u8
      inp[1usize] = 0u8
      copy_bytes(&mut inp[0usize..66usize], 2usize, &lh[0usize..32usize], 0usize, 32usize)
      copy_bytes(&mut inp[0usize..66usize], 34usize, &rh[0usize..32usize], 0usize, 32usize)
      sha256(&inp[0usize..66usize], 0usize, 66usize, out32, ooff)
    } else {
      let mut inp = [
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
        0u8,0u8,0u8,0u8,0u8,0u8
      ]
      if inp.len() < 134usize { return }
      inp[0usize] = 2u8
      inp[1usize] = 1u8
      copy_bytes(&mut inp[0usize..134usize], 2usize, pub_keys, node * 32usize, 32usize)
      copy_bytes(&mut inp[0usize..134usize], 34usize, phashes, node * 32usize, 32usize)
      write_u32_be(&mut inp[0usize..134usize], 66usize, unmerged[node])
      copy_bytes(&mut inp[0usize..134usize], 70usize, &lh[0usize..32usize], 0usize, 32usize)
      copy_bytes(&mut inp[0usize..134usize], 102usize, &rh[0usize..32usize], 0usize, 32usize)
      sha256(&inp[0usize..134usize], 0usize, 134usize, out32, ooff)
    }
  }
}

fn compute_parent_hash(
  p_pub: &[u8], pub_off: usize,
  p_phash: &[u8], ph_off: usize,
  sib_thash: &[u8],
  out32: &mut [u8], ooff: usize
) -> () {
  let mut inp = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  copy_bytes(&mut inp[0usize..96usize], 0usize, p_pub, pub_off, 32usize)
  copy_bytes(&mut inp[0usize..96usize], 32usize, p_phash, ph_off, 32usize)
  copy_bytes(&mut inp[0usize..96usize], 64usize, sib_thash, 0usize, 32usize)
  sha256(&inp[0usize..96usize], 0usize, 96usize, out32, ooff)
}

fn encode_group_context(
  group_id: &[u8], epoch: u64,
  tree_hash: &[u8], conf_thash: &[u8],
  out92: &mut [u8]
) -> () {
  write_u16_be(out92, 0usize, 1u16)  // MLS 1.0
  write_u16_be(out92, 2usize, 3u16)  // MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
  copy_bytes(out92, 4usize, group_id, 0usize, 16usize)
  write_u64_be(out92, 20usize, epoch)
  copy_bytes(out92, 28usize, tree_hash, 0usize, 32usize)
  copy_bytes(out92, 60usize, conf_thash, 0usize, 32usize)
}

// Epoch secrets packed into a flat 256-byte buffer (8 x 32B):
// [0..32]   init_secret
// [32..64]  joiner_secret
// [64..96]  epoch_secret
// [96..128] sender_data_secret
// [128..160] encryption_secret
// [160..192] exporter_secret
// [192..224] confirmation_key
// [224..256] membership_key
fn run_epoch_key_schedule(
  prev_init: &[u8], commit_secret: &[u8],
  group_id: &[u8], epoch: u64,
  tree_hash: &[u8],
  commit_tbs: &[u8], tbs_len: usize,
  out_secrets: &mut [u8],
  out_conf_th: &mut [u8],
  out_confirm_tag: &mut [u8],
  interim_th: &mut [u8]
) -> () {
  // 1. confirmed_transcript_hash = SHA-256(prev_interim_th || commit_tbs)
  if tbs_len <= 64usize {
    let mut th_in = [
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
      0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
    ]
    copy_bytes(&mut th_in[0usize..96usize], 0usize, interim_th, 0usize, 32usize)
    copy_bytes(&mut th_in[0usize..96usize], 32usize, commit_tbs, 0usize, tbs_len)
    sha256(&th_in[0usize..96usize], 0usize, 32usize + tbs_len, out_conf_th, 0usize)
  } else {
    region _r {
      let mut th_in = alloc<u8>(32usize + tbs_len) in _r
      copy_bytes(th_in, 0usize, interim_th, 0usize, 32usize)
      copy_bytes(th_in, 32usize, commit_tbs, 0usize, tbs_len)
      sha256(th_in, 0usize, 32usize + tbs_len, out_conf_th, 0usize)
    }
  }

  // 2. GroupContext (92 bytes)
  let mut gctx = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  encode_group_context(group_id, epoch, tree_hash, out_conf_th, &mut gctx[0usize..92usize])

  // 3. early -> joiner -> member -> epoch
  let mut early = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  let mut jsec = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  let mut esec = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  hkdf_extract(prev_init, 0usize, 32usize, commit_secret, 0usize, 32usize, &mut early[0usize..32usize], 0usize)
  mls_expand_with_label(&early[0usize..32usize], 0usize, LBL_JOINER, &gctx[0usize..92usize], 0usize, 92usize, &mut jsec[0usize..32usize], 0usize, 32usize)
  copy_bytes(out_secrets, 32usize, &jsec[0usize..32usize], 0usize, 32usize)

  let psk_zero = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  let mut member = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  hkdf_extract(&jsec[0usize..32usize], 0usize, 32usize, &psk_zero[0usize..32usize], 0usize, 32usize, &mut member[0usize..32usize], 0usize)
  mls_expand_with_label(&member[0usize..32usize], 0usize, LBL_EPOCH, &gctx[0usize..92usize], 0usize, 92usize, &mut esec[0usize..32usize], 0usize, 32usize)
  copy_bytes(out_secrets, 64usize, &esec[0usize..32usize], 0usize, 32usize)

  // 4. Epoch secret fan-out
  mls_derive_secret(&esec[0usize..32usize], 0usize, LBL_SENDER_DATA, out_secrets, 96usize)
  mls_derive_secret(&esec[0usize..32usize], 0usize, LBL_ENCRYPTION, out_secrets, 128usize)
  mls_derive_secret(&esec[0usize..32usize], 0usize, LBL_EXPORTER, out_secrets, 160usize)
  mls_derive_secret(&esec[0usize..32usize], 0usize, LBL_CONFIRM, out_secrets, 192usize)
  mls_derive_secret(&esec[0usize..32usize], 0usize, LBL_MEMBERSHIP, out_secrets, 224usize)
  mls_derive_secret(&esec[0usize..32usize], 0usize, LBL_INIT, out_secrets, 0usize)

  // 5. confirmation_tag = HMAC-SHA256(confirmation_key, confirmed_transcript_hash)
  hmac_sha256(out_secrets, 192usize, 32usize, out_conf_th, 0usize, 32usize, out_confirm_tag, 0usize)

  // 6. interim_transcript_hash = SHA-256(confirmed_transcript_hash || confirmation_tag)
  let mut ith_in = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  copy_bytes(&mut ith_in[0usize..64usize], 0usize, out_conf_th, 0usize, 32usize)
  copy_bytes(&mut ith_in[0usize..64usize], 32usize, out_confirm_tag, 0usize, 32usize)
  sha256(&ith_in[0usize..64usize], 0usize, 64usize, interim_th, 0usize)
}

// Secret tree walk: root(encryption_secret) -> leaf_idx -> application ratchet gen
fn secret_tree_app_key_nonce(
  enc_secret: &[u8], enc_off: usize,
  n_leaves: usize, leaf_idx: usize, gen: u32,
  reuse_guard: &[u8], rg_off: usize,
  out_key32: &mut [u8], out_nonce12: &mut [u8]
) -> ()
  requires out_nonce12.len() >= 12usize
{
  let mut cur = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  let mut nxt = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  copy_bytes(&mut cur[0usize..32usize], 0usize, enc_secret, enc_off, 32usize)
  let target: usize = leaf_idx * 2usize
  let mut node: usize = tree_root(n_leaves)
  let lstr = [108u8, 101u8, 102u8, 116u8]
  let rstr = [114u8, 105u8, 103u8, 104u8, 116u8]
  while node != target {
    if target < node {
      mls_expand_with_label(&cur[0usize..32usize], 0usize, LBL_TREE, &lstr[0usize..4usize], 0usize, 4usize, &mut nxt[0usize..32usize], 0usize, 32usize)
      node = tree_left(node)
    } else {
      mls_expand_with_label(&cur[0usize..32usize], 0usize, LBL_TREE, &rstr[0usize..5usize], 0usize, 5usize, &mut nxt[0usize..32usize], 0usize, 32usize)
      node = tree_right(node, n_leaves)
    }
    copy_bytes(&mut cur[0usize..32usize], 0usize, &nxt[0usize..32usize], 0usize, 32usize)
  }
  let empty = [0u8]
  mls_expand_with_label(&cur[0usize..32usize], 0usize, LBL_APPLICATION, &empty[0usize..1usize], 0usize, 0usize, &mut nxt[0usize..32usize], 0usize, 32usize)
  copy_bytes(&mut cur[0usize..32usize], 0usize, &nxt[0usize..32usize], 0usize, 32usize)

  let mut gbuf = [0u8, 0u8, 0u8, 0u8]
  let mut g: u32 = 0u32
  while g < gen {
    write_u32_be(&mut gbuf[0usize..4usize], 0usize, g)
    mls_expand_with_label(&cur[0usize..32usize], 0usize, LBL_SECRET, &gbuf[0usize..4usize], 0usize, 4usize, &mut nxt[0usize..32usize], 0usize, 32usize)
    copy_bytes(&mut cur[0usize..32usize], 0usize, &nxt[0usize..32usize], 0usize, 32usize)
    g = g + 1u32
  }
  write_u32_be(&mut gbuf[0usize..4usize], 0usize, gen)
  mls_expand_with_label(&cur[0usize..32usize], 0usize, LBL_KEY, &gbuf[0usize..4usize], 0usize, 4usize, out_key32, 0usize, 32usize)
  mls_expand_with_label(&cur[0usize..32usize], 0usize, LBL_NONCE, &gbuf[0usize..4usize], 0usize, 4usize, out_nonce12, 0usize, 12usize)
  // Apply 4-byte reuse_guard XOR to first 4 bytes of nonce (RFC 9420 Section 9.1)
  for i in 0usize..4usize {
    let rgi: usize = rg_off + i
    if rgi >= reuse_guard.len() { return }
    out_nonce12[i] = out_nonce12[i] ^ reuse_guard[rgi]
  }
}

// Derive deterministic UpdatePathNode AEAD key & nonce for target resolution node
fn path_node_wrap_keys(
  node_priv: &[u8], priv_off: usize,
  group_id: &[u8], epoch: u64, target_node: usize,
  out_key32: &mut [u8], out_nonce12: &mut [u8]
) -> () {
  let mut ctx = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  copy_bytes(&mut ctx[0usize..28usize], 0usize, group_id, 0usize, 16usize)
  write_u64_be(&mut ctx[0usize..28usize], 16usize, epoch)
  write_u32_be(&mut ctx[0usize..28usize], 24usize, target_node as u32)
  mls_expand_with_label(node_priv, priv_off, LBL_PATH_KEY, &ctx[0usize..28usize], 0usize, 28usize, out_key32, 0usize, 32usize)
  mls_expand_with_label(node_priv, priv_off, LBL_PATH_NONCE, &ctx[0usize..28usize], 0usize, 28usize, out_nonce12, 0usize, 12usize)
}

fn make_det_seed32(tag: u64, seq: u64, out32: &mut [u8], ooff: usize) -> () {
  let mut inp = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
  write_u64_be(&mut inp[0usize..16usize], 0usize, tag)
  write_u64_be(&mut inp[0usize..16usize], 8usize, seq)
  sha256(&inp[0usize..16usize], 0usize, 16usize, out32, ooff)
}

// ============================================================================
// 8. MLS Group Engine: Generate & Strictly Verify MLS1 Wire Transcripts
// ============================================================================

fn apply_direct_path_update(
  sender_leaf: usize, n_leaves: usize,
  leaf_secret: &[u8], ls_off: usize,
  group_id: &[u8], new_epoch: u64,
  blank: &mut [u8], privs: &mut [u8], pubs: &mut [u8],
  phashes: &mut [u8], creds: &[u32], unmerged: &mut [u32],
  out_commit_secret: &mut [u8],
  out_enc_nodes: &mut [u8], out_enc_node_ids: &mut [u8], out_enc_cnt: &mut [usize]
) -> () {
  region _r {
    let leaf_node: usize = sender_leaf * 2usize
    blank[leaf_node] = 0u8
    mls_derive_secret(leaf_secret, ls_off, LBL_NODE, privs, leaf_node * 32usize)
    mls_derive_secret(privs, leaf_node * 32usize, LBL_PUB, pubs, leaf_node * 32usize)

    let mut dp = alloc<usize>(8usize) in _r
    let mut cp = alloc<usize>(8usize) in _r
    let dlen: usize = tree_direct_path(leaf_node, n_leaves, dp)
    let _clen: usize = tree_copath(leaf_node, n_leaves, cp)
    if leaf_node >= blank.len() { return }

    // Snapshot original sibling tree hashes before mutating direct path (RFC 9420 Sec 7.9)
    let mut sib_th = alloc<u8>(8usize * 32usize) in _r
    for i in 0usize..dlen {
      if i < cp.len() {
        compute_tree_hash_node(cp[i], n_leaves, blank, pubs, phashes, creds, unmerged, sib_th, i * 32usize)
      }
    }

    // Derive path secrets bottom-up and encrypt to each copath resolution node
    let mut psec = alloc<u8>(32usize) in _r
    let mut next_psec = alloc<u8>(32usize) in _r
    copy_bytes(psec, 0usize, leaf_secret, ls_off, 32usize)

    let mut enc_cnt: usize = 0usize
    let mut res = alloc<usize>(MAX_LEAVES) in _r
    let mut wkey = alloc<u8>(32usize) in _r
    let mut wnonce = alloc<u8>(12usize) in _r
    let mut waad = alloc<u8>(28usize) in _r
    copy_bytes(waad, 0usize, group_id, 0usize, 16usize)
    write_u64_be(waad, 16usize, new_epoch)

    for i in 0usize..dlen {
      if i >= dp.len() || i >= cp.len() { break }
      let dn: usize = dp[i]
      if dn >= blank.len() || dn >= unmerged.len() { break }
      mls_derive_secret(psec, 0usize, LBL_PATH, next_psec, 0usize)
      copy_bytes(psec, 0usize, next_psec, 0usize, 32usize)
      blank[dn] = 0u8
      unmerged[dn] = 0u32
      mls_derive_secret(psec, 0usize, LBL_NODE, privs, dn * 32usize)
      mls_derive_secret(privs, dn * 32usize, LBL_PUB, pubs, dn * 32usize)

      let rcnt: usize = tree_resolution_rec(cp[i], n_leaves, blank, unmerged, res, 0usize)
      for ri in 0usize..rcnt {
        if enc_cnt < MAX_ENC_NODES && ri < res.len() && enc_cnt < out_enc_node_ids.len() {
          let tn: usize = res[ri]
          write_u32_be(waad, 24usize, tn as u32)
          path_node_wrap_keys(privs, tn * 32usize, group_id, new_epoch, tn, wkey, wnonce)
          aead_seal(wkey, 0usize, wnonce, 0usize, waad, 0usize, 28usize, psec, 0usize, 32usize, out_enc_nodes, enc_cnt * 48usize)
          out_enc_node_ids[enc_cnt] = tn as u8
          enc_cnt = enc_cnt + 1usize
        }
      }
    }
    if out_enc_cnt.len() < 1usize { return }
    out_enc_cnt[0usize] = enc_cnt

    // commit_secret = DeriveSecret(root_path_secret, "path")
    mls_derive_secret(psec, 0usize, LBL_PATH, out_commit_secret, 0usize)

    // Compute parent hashes top-down from root to sender's leaf
    let mut ph_tmp = alloc<u8>(32usize) in _r
    if dlen > 0usize && dlen <= dp.len() {
      let last_di: usize = dlen - 1usize
      let root_n: usize = dp[last_di]
      zero_bytes(phashes, root_n * 32usize, 32usize)
      let mut idx: usize = last_di
      while idx > 0usize {
        let pidx: usize = idx - 1usize
        if idx >= dp.len() || pidx >= dp.len() { break }
        let pnode: usize = dp[idx]
        let cnode: usize = dp[pidx]
        let mut st_tmp = alloc<u8>(32usize) in _r
        copy_bytes(st_tmp, 0usize, sib_th, idx * 32usize, 32usize)
        compute_parent_hash(pubs, pnode * 32usize, phashes, pnode * 32usize, st_tmp, ph_tmp, 0usize)
        copy_bytes(phashes, cnode * 32usize, ph_tmp, 0usize, 32usize)
        idx = pidx
      }
      let mut st0 = alloc<u8>(32usize) in _r
      copy_bytes(st0, 0usize, sib_th, 0usize, 32usize)
      compute_parent_hash(pubs, dp[0usize] * 32usize, phashes, dp[0usize] * 32usize, st0, ph_tmp, 0usize)
      copy_bytes(phashes, leaf_node * 32usize, ph_tmp, 0usize, 32usize)
    } else {
      zero_bytes(phashes, leaf_node * 32usize, 32usize)
    }
  }
}

// Verify parent hash chain from root down to sender_leaf and decrypt all copath AEAD nodes
fn verify_direct_path_and_copath(
  sender_leaf: usize, n_leaves: usize,
  group_id: &[u8], new_epoch: u64,
  blank: &[u8], privs: &[u8], pubs: &[u8], phashes: &[u8],
  sib_th_snap: &[u8],
  enc_nodes: &[u8], enc_ids: &[u8], enc_cnt: usize,
  expected_commit_secret: &[u8]
) -> i32 {
  region _r {
    let leaf_node: usize = sender_leaf * 2usize
    let mut dp = alloc<usize>(8usize) in _r
    let dlen: usize = tree_direct_path(leaf_node, n_leaves, dp)

    // 1. Verify parent hash chain top-down
    let mut exp_ph = alloc<u8>(32usize) in _r
    if dlen > 0usize && dlen <= dp.len() {
      let mut idx: usize = dlen - 1usize
      while idx > 0usize {
        let pidx: usize = idx - 1usize
        if idx >= dp.len() || pidx >= dp.len() { break }
        let pnode: usize = dp[idx]
        let cnode: usize = dp[pidx]
        let mut st_tmp = alloc<u8>(32usize) in _r
        copy_bytes(st_tmp, 0usize, sib_th_snap, idx * 32usize, 32usize)
        compute_parent_hash(pubs, pnode * 32usize, phashes, pnode * 32usize, st_tmp, exp_ph, 0usize)
        if !ct_bytes_eq(exp_ph, 0usize, phashes, cnode * 32usize, 32usize) {
          return ERR_BAD_PARENT_HASH
        }
        idx = pidx
      }
      let mut st0 = alloc<u8>(32usize) in _r
      copy_bytes(st0, 0usize, sib_th_snap, 0usize, 32usize)
      compute_parent_hash(pubs, dp[0usize] * 32usize, phashes, dp[0usize] * 32usize, st0, exp_ph, 0usize)
      if !ct_bytes_eq(exp_ph, 0usize, phashes, leaf_node * 32usize, 32usize) {
        return ERR_BAD_PARENT_HASH
      }
    }

    // 2. Decrypt every UpdatePathNode AEAD ciphertext and verify it ratchets to expected_commit_secret
    let mut wkey = alloc<u8>(32usize) in _r
    let mut wnonce = alloc<u8>(12usize) in _r
    let mut waad = alloc<u8>(28usize) in _r
    let mut pt = alloc<u8>(32usize) in _r
    let mut cur = alloc<u8>(32usize) in _r
    let mut nxt = alloc<u8>(32usize) in _r
    copy_bytes(waad, 0usize, group_id, 0usize, 16usize)
    write_u64_be(waad, 16usize, new_epoch)

    for ei in 0usize..enc_cnt {
      if ei >= enc_ids.len() { return ERR_INVALID_NODE }
      let tn: usize = enc_ids[ei] as usize
      if tn >= tree_node_width(n_leaves) || tn >= blank.len() || blank[tn] != 0u8 {
        return ERR_INVALID_NODE
      }
      write_u32_be(waad, 24usize, tn as u32)
      path_node_wrap_keys(privs, tn * 32usize, group_id, new_epoch, tn, wkey, wnonce)
      let rc: i32 = aead_open(wkey, 0usize, wnonce, 0usize, waad, 0usize, 28usize, enc_nodes, ei * 48usize, 48usize, pt, 0usize)
      if rc != MLS_OK { return rc }

      // Ratchet decrypted path_secret up to root and confirm it yields expected_commit_secret
      // Find which direct_path level tn is a descendant of (the lowest common ancestor on dp)
      let mut lca_idx: usize = dlen
      let mut p: usize = tn
      let r: usize = tree_root(n_leaves)
      while lca_idx == dlen {
        let mut di: usize = 0usize
        while di < dlen {
          if di >= dp.len() { break }
          if dp[di] == p { lca_idx = di; break }
          di = di + 1usize
        }
        if lca_idx < dlen || p == r { break }
        p = tree_parent(p, n_leaves)
      }
      if lca_idx >= dlen { return ERR_INVALID_NODE }
      copy_bytes(cur, 0usize, pt, 0usize, 32usize)
      let mut step: usize = lca_idx + 1usize
      while step <= dlen {
        mls_derive_secret(cur, 0usize, LBL_PATH, nxt, 0usize)
        copy_bytes(cur, 0usize, nxt, 0usize, 32usize)
        step = step + 1usize
      }
      if !ct_bytes_eq(cur, 0usize, expected_commit_secret, 0usize, 32usize) {
        return ERR_BAD_AEAD_TAG
      }
    }
    MLS_OK
  }
}

// Build a deterministic 8-member MLS1 wire transcript (Create -> Add x7 -> Update -> 4 AppMsgs -> Remove -> Update -> 4 AppMsgs)
fn build_demo_transcript(session_id: u64, out_wire: &mut [u8], out_digest: &mut [u64]) -> usize {
  if out_wire.len() < 40usize || out_digest.len() < 1usize { return 0usize }
  region _r {
    let mut blank = alloc<u8>(MAX_NODES) in _r
    let mut privs = alloc<u8>(MAX_NODES * 32usize) in _r
    let mut pubs = alloc<u8>(MAX_NODES * 32usize) in _r
    let mut phashes = alloc<u8>(MAX_NODES * 32usize) in _r
    let mut creds = alloc<u32>(MAX_NODES) in _r
    let mut unmerged = alloc<u32>(MAX_NODES) in _r
    for i in 0usize..MAX_NODES { blank[i] = 1u8; creds[i] = 0u32; unmerged[i] = 0u32 }
    zero_bytes(privs, 0usize, MAX_NODES * 32usize)
    zero_bytes(pubs, 0usize, MAX_NODES * 32usize)
    zero_bytes(phashes, 0usize, MAX_NODES * 32usize)

    let mut group_id = alloc<u8>(16usize) in _r
    let mut gid_seed = alloc<u8>(32usize) in _r
    make_det_seed32(0x4d4c5331u64, session_id, gid_seed, 0usize)
    copy_bytes(group_id, 0usize, gid_seed, 0usize, 16usize)

    let mut secrets = alloc<u8>(256usize) in _r
    let mut prev_init = alloc<u8>(32usize) in _r
    let mut commit_sec = alloc<u8>(32usize) in _r
    let mut tree_hash = alloc<u8>(32usize) in _r
    let mut conf_th = alloc<u8>(32usize) in _r
    let mut interim_th = alloc<u8>(32usize) in _r
    let mut confirm_tag = alloc<u8>(32usize) in _r
    let mut tbs = alloc<u8>(64usize) in _r
    let mut lsec = alloc<u8>(32usize) in _r
    let mut enc_nodes = alloc<u8>(MAX_ENC_NODES * 48usize) in _r
    let mut enc_ids = alloc<u8>(MAX_ENC_NODES) in _r
    let mut enc_cnt = alloc<usize>(1usize) in _r

    zero_bytes(prev_init, 0usize, 32usize)
    zero_bytes(interim_th, 0usize, 32usize)

    // Header (36 bytes): "MLS1" + ver(1) + flags(0) + group_id(16) + session_id(8) + num_records(4)
    out_wire[0usize] = 77u8; out_wire[1usize] = 76u8; out_wire[2usize] = 83u8; out_wire[3usize] = 49u8
    write_u16_be(out_wire, 4usize, 1u16)
    write_u16_be(out_wire, 6usize, 0u16)
    copy_bytes(out_wire, 8usize, group_id, 0usize, 16usize)
    write_u64_be(out_wire, 24usize, session_id)
    let mut wp: usize = 36usize
    let mut nrec: u32 = 0u32
    let mut h: u64 = FNV_OFFSET

    // Record 1: CREATE (epoch 0, leaf 0)
    let mut n_leaves: usize = 1usize
    let mut epoch: u64 = 0u64
    blank[0usize] = 0u8
    creds[0usize] = 1000u32
    make_det_seed32(0x43524541u64, session_id * 32u64, privs, 0usize)
    mls_derive_secret(privs, 0usize, LBL_PUB, pubs, 0usize)
    compute_tree_hash_node(tree_root(n_leaves), n_leaves, blank, pubs, phashes, creds, unmerged, tree_hash, 0usize)
    zero_bytes(commit_sec, 0usize, 32usize)
    tbs[0usize] = REC_CREATE; write_u32_be(tbs, 1usize, 1000u32); write_u64_be(tbs, 5usize, epoch)
    run_epoch_key_schedule(prev_init, commit_sec, group_id, epoch, tree_hash, tbs, 13usize, secrets, conf_th, confirm_tag, interim_th)
    copy_bytes(prev_init, 0usize, secrets, 0usize, 32usize)
    h = fnv1a_bytes(h, confirm_tag, 0usize, 32usize)

    if wp >= out_wire.len() { return 0usize }
    out_wire[wp] = REC_CREATE; write_u16_be(out_wire, wp + 1usize, 76u16); wp = wp + 3usize
    write_u32_be(out_wire, wp, 1000u32); wp = wp + 4usize
    write_u64_be(out_wire, wp, epoch); wp = wp + 8usize
    copy_bytes(out_wire, wp, tree_hash, 0usize, 32usize); wp = wp + 32usize
    copy_bytes(out_wire, wp, confirm_tag, 0usize, 32usize); wp = wp + 32usize
    nrec = nrec + 1u32

    // Records 2..8: ADD 7 more members (total 8 leaves)
    for m in 1usize..8usize {
      epoch = epoch + 1u64
      n_leaves = m + 1usize
      let ln: usize = m * 2usize
      blank[ln] = 0u8
      creds[ln] = 1000u32 + (m as u32)
      make_det_seed32(0x41444430u64 + (m as u64), session_id * 32u64 + (m as u64), privs, ln * 32usize)
      mls_derive_secret(privs, ln * 32usize, LBL_PUB, pubs, ln * 32usize)
      // Mark new leaf as unmerged on populated direct-path ancestors
      let mut dp = alloc<usize>(8usize) in _r
      let dlen: usize = tree_direct_path(ln, n_leaves, dp)
      for di in 0usize..dlen {
        if di >= dp.len() { break }
        let an: usize = dp[di]
        if an >= blank.len() || an >= unmerged.len() { break }
        if blank[an] == 0u8 {
          unmerged[an] = unmerged[an] | (1u32 << (m as u32))
        }
      }
      compute_tree_hash_node(tree_root(n_leaves), n_leaves, blank, pubs, phashes, creds, unmerged, tree_hash, 0usize)
      zero_bytes(commit_sec, 0usize, 32usize)
      tbs[0usize] = REC_ADD; write_u32_be(tbs, 1usize, 0u32); write_u32_be(tbs, 5usize, creds[ln]); write_u64_be(tbs, 9usize, epoch)
      run_epoch_key_schedule(prev_init, commit_sec, group_id, epoch, tree_hash, tbs, 17usize, secrets, conf_th, confirm_tag, interim_th)
      copy_bytes(prev_init, 0usize, secrets, 0usize, 32usize)
      h = fnv1a_bytes(h, confirm_tag, 0usize, 32usize)

      if wp >= out_wire.len() { return 0usize }
      out_wire[wp] = REC_ADD; write_u16_be(out_wire, wp + 1usize, 80u16); wp = wp + 3usize
      write_u32_be(out_wire, wp, 0u32); wp = wp + 4usize
      write_u32_be(out_wire, wp, creds[ln]); wp = wp + 4usize
      write_u64_be(out_wire, wp, epoch); wp = wp + 8usize
      copy_bytes(out_wire, wp, tree_hash, 0usize, 32usize); wp = wp + 32usize
      copy_bytes(out_wire, wp, confirm_tag, 0usize, 32usize); wp = wp + 32usize
      nrec = nrec + 1u32
    }

    // Record 9: UPDATE by leaf 2 (populates full direct path + encrypts to copath)
    epoch = epoch + 1u64
    make_det_seed32(0x55504431u64, session_id * 16u64 + 1u64, lsec, 0usize)
    apply_direct_path_update(2usize, n_leaves, lsec, 0usize, group_id, epoch, blank, privs, pubs, phashes, creds, unmerged, commit_sec, enc_nodes, enc_ids, enc_cnt)
    compute_tree_hash_node(tree_root(n_leaves), n_leaves, blank, pubs, phashes, creds, unmerged, tree_hash, 0usize)
    tbs[0usize] = REC_UPDATE; write_u32_be(tbs, 1usize, 2u32); write_u64_be(tbs, 5usize, epoch); copy_bytes(tbs, 13usize, tree_hash, 0usize, 32usize)
    run_epoch_key_schedule(prev_init, commit_sec, group_id, epoch, tree_hash, tbs, 45usize, secrets, conf_th, confirm_tag, interim_th)
    copy_bytes(prev_init, 0usize, secrets, 0usize, 32usize)
    h = fnv1a_bytes(h, confirm_tag, 0usize, 32usize)

    let ec1: usize = enc_cnt[0usize]
    let u1_len: usize = 109usize + ec1 * 49usize
    if wp >= out_wire.len() { return 0usize }
    out_wire[wp] = REC_UPDATE; write_u16_be(out_wire, wp + 1usize, u1_len as u16); wp = wp + 3usize
    write_u32_be(out_wire, wp, 2u32); wp = wp + 4usize
    write_u64_be(out_wire, wp, epoch); wp = wp + 8usize
    copy_bytes(out_wire, wp, lsec, 0usize, 32usize); wp = wp + 32usize
    copy_bytes(out_wire, wp, tree_hash, 0usize, 32usize); wp = wp + 32usize
    copy_bytes(out_wire, wp, confirm_tag, 0usize, 32usize); wp = wp + 32usize
    if wp >= out_wire.len() { return 0usize }
    out_wire[wp] = ec1 as u8; wp = wp + 1usize
    for ei in 0usize..ec1 {
      if wp >= out_wire.len() || ei >= enc_ids.len() { return 0usize }
      out_wire[wp] = enc_ids[ei]; wp = wp + 1usize
      copy_bytes(out_wire, wp, enc_nodes, ei * 48usize, 48usize); wp = wp + 48usize
    }
    nrec = nrec + 1u32

    // Records 10..13: 4 Ratcheted Application Messages in this epoch (senders 0, 2, 5, 7)
    let senders1 = [0usize, 2usize, 5usize, 7usize]
    if senders1.len() < 4usize { return 0usize }
    let mut akey = alloc<u8>(32usize) in _r
    let mut anonce = alloc<u8>(12usize) in _r
    let mut rg = alloc<u8>(4usize) in _r
    let mut aad = alloc<u8>(28usize) in _r
    let mut pt = alloc<u8>(48usize) in _r
    let mut ct = alloc<u8>(64usize) in _r
    let ep_pfx = [112u8, 104u8, 97u8, 115u8, 101u8, 45u8, 109u8, 108u8, 115u8, 45u8, 101u8, 112u8, 111u8, 99u8, 104u8, 45u8, 109u8, 115u8, 103u8, 45u8]
    if ep_pfx.len() < 20usize { return 0usize }

    for mi in 0usize..4usize {
      let sl: usize = senders1[mi]
      let gen: u32 = if mi == 1usize { 1u32 } else { 0u32 }
      rg[0usize] = (0xa1usize + mi) as u8; rg[1usize] = 0x5cu8
      rg[2usize] = (session_id & 255u64) as u8; rg[3usize] = (sl as u8) ^ 0x33u8
      secret_tree_app_key_nonce(secrets, 128usize, n_leaves, sl, gen, rg, 0usize, akey, anonce)
      copy_bytes(aad, 0usize, group_id, 0usize, 16usize)
      write_u64_be(aad, 16usize, epoch)
      write_u32_be(aad, 24usize, sl as u32)
      for bi in 0usize..20usize { pt[bi] = ep_pfx[bi] }
      let plen2: usize = append_u64_dec(pt, 20usize, (session_id * 10u64) + (mi as u64))
      aead_seal(akey, 0usize, anonce, 0usize, aad, 0usize, 28usize, pt, 0usize, plen2, ct, 0usize)
      let clen: usize = plen2 + 16usize
      h = fnv1a_bytes(h, ct, 0usize, clen)

      let rlen: usize = 24usize + 28usize + clen
      if wp >= out_wire.len() { return 0usize }
      out_wire[wp] = REC_APP_MSG; write_u16_be(out_wire, wp + 1usize, rlen as u16); wp = wp + 3usize
      write_u32_be(out_wire, wp, sl as u32); wp = wp + 4usize
      write_u64_be(out_wire, wp, epoch); wp = wp + 8usize
      write_u32_be(out_wire, wp, gen); wp = wp + 4usize
      copy_bytes(out_wire, wp, rg, 0usize, 4usize); wp = wp + 4usize
      write_u16_be(out_wire, wp, 28u16); wp = wp + 2usize
      write_u16_be(out_wire, wp, clen as u16); wp = wp + 2usize
      copy_bytes(out_wire, wp, aad, 0usize, 28usize); wp = wp + 28usize
      copy_bytes(out_wire, wp, ct, 0usize, clen); wp = wp + clen
      nrec = nrec + 1u32
    }

    // Record 14: REMOVE leaf 5 by sender leaf 1 (blanks leaf 5 + its direct path, PCS update by leaf 1)
    epoch = epoch + 1u64
    let rem_leaf: usize = 5usize
    let rem_node: usize = rem_leaf * 2usize
    blank[rem_node] = 1u8; creds[rem_node] = 0u32
    zero_bytes(privs, rem_node * 32usize, 32usize)
    zero_bytes(pubs, rem_node * 32usize, 32usize)
    zero_bytes(phashes, rem_node * 32usize, 32usize)
    let mut rdp = alloc<usize>(8usize) in _r
    let rdlen: usize = tree_direct_path(rem_node, n_leaves, rdp)
    for di in 0usize..rdlen {
      if di >= rdp.len() { break }
      let an: usize = rdp[di]
      if an >= blank.len() || an >= unmerged.len() { break }
      blank[an] = 1u8; unmerged[an] = 0u32
      zero_bytes(privs, an * 32usize, 32usize)
      zero_bytes(pubs, an * 32usize, 32usize)
      zero_bytes(phashes, an * 32usize, 32usize)
    }
    make_det_seed32(0x52454d35u64, session_id * 16u64 + 2u64, lsec, 0usize)
    apply_direct_path_update(1usize, n_leaves, lsec, 0usize, group_id, epoch, blank, privs, pubs, phashes, creds, unmerged, commit_sec, enc_nodes, enc_ids, enc_cnt)
    compute_tree_hash_node(tree_root(n_leaves), n_leaves, blank, pubs, phashes, creds, unmerged, tree_hash, 0usize)
    tbs[0usize] = REC_REMOVE; write_u32_be(tbs, 1usize, 1u32); write_u32_be(tbs, 5usize, rem_leaf as u32); write_u64_be(tbs, 9usize, epoch); copy_bytes(tbs, 17usize, tree_hash, 0usize, 32usize)
    run_epoch_key_schedule(prev_init, commit_sec, group_id, epoch, tree_hash, tbs, 49usize, secrets, conf_th, confirm_tag, interim_th)
    copy_bytes(prev_init, 0usize, secrets, 0usize, 32usize)
    h = fnv1a_bytes(h, confirm_tag, 0usize, 32usize)

    let ec2: usize = enc_cnt[0usize]
    let r2_len: usize = 113usize + ec2 * 49usize
    if wp >= out_wire.len() { return 0usize }
    out_wire[wp] = REC_REMOVE; write_u16_be(out_wire, wp + 1usize, r2_len as u16); wp = wp + 3usize
    write_u32_be(out_wire, wp, 1u32); wp = wp + 4usize
    write_u32_be(out_wire, wp, rem_leaf as u32); wp = wp + 4usize
    write_u64_be(out_wire, wp, epoch); wp = wp + 8usize
    copy_bytes(out_wire, wp, lsec, 0usize, 32usize); wp = wp + 32usize
    copy_bytes(out_wire, wp, tree_hash, 0usize, 32usize); wp = wp + 32usize
    copy_bytes(out_wire, wp, confirm_tag, 0usize, 32usize); wp = wp + 32usize
    if wp >= out_wire.len() { return 0usize }
    out_wire[wp] = ec2 as u8; wp = wp + 1usize
    for ei in 0usize..ec2 {
      if wp >= out_wire.len() || ei >= enc_ids.len() { return 0usize }
      out_wire[wp] = enc_ids[ei]; wp = wp + 1usize
      copy_bytes(out_wire, wp, enc_nodes, ei * 48usize, 48usize); wp = wp + 48usize
    }
    nrec = nrec + 1u32

    // Records 15..18: 4 Post-Remove PCS Application Messages (senders 0, 1, 3, 6)
    let senders2 = [0usize, 1usize, 3usize, 6usize]
    if senders2.len() < 4usize { return 0usize }
    let pcs_pfx = [112u8, 104u8, 97u8, 115u8, 101u8, 45u8, 109u8, 108u8, 115u8, 45u8, 112u8, 99u8, 115u8, 45u8, 109u8, 115u8, 103u8, 45u8]
    if pcs_pfx.len() < 18usize { return 0usize }
    for mi in 0usize..4usize {
      let sl: usize = senders2[mi]
      let gen: u32 = mi as u32
      rg[0usize] = (0xb2usize + mi) as u8; rg[1usize] = 0x7eu8
      rg[2usize] = (session_id & 255u64) as u8; rg[3usize] = (sl as u8) ^ 0x66u8
      secret_tree_app_key_nonce(secrets, 128usize, n_leaves, sl, gen, rg, 0usize, akey, anonce)
      copy_bytes(aad, 0usize, group_id, 0usize, 16usize)
      write_u64_be(aad, 16usize, epoch)
      write_u32_be(aad, 24usize, sl as u32)
      for bi in 0usize..18usize { pt[bi] = pcs_pfx[bi] }
      let plen2: usize = append_u64_dec(pt, 18usize, (session_id * 10u64) + (mi as u64))
      aead_seal(akey, 0usize, anonce, 0usize, aad, 0usize, 28usize, pt, 0usize, plen2, ct, 0usize)
      let clen: usize = plen2 + 16usize
      h = fnv1a_bytes(h, ct, 0usize, clen)

      let rlen: usize = 24usize + 28usize + clen
      if wp >= out_wire.len() { return 0usize }
      out_wire[wp] = REC_APP_MSG; write_u16_be(out_wire, wp + 1usize, rlen as u16); wp = wp + 3usize
      write_u32_be(out_wire, wp, sl as u32); wp = wp + 4usize
      write_u64_be(out_wire, wp, epoch); wp = wp + 8usize
      write_u32_be(out_wire, wp, gen); wp = wp + 4usize
      copy_bytes(out_wire, wp, rg, 0usize, 4usize); wp = wp + 4usize
      write_u16_be(out_wire, wp, 28u16); wp = wp + 2usize
      write_u16_be(out_wire, wp, clen as u16); wp = wp + 2usize
      copy_bytes(out_wire, wp, aad, 0usize, 28usize); wp = wp + 28usize
      copy_bytes(out_wire, wp, ct, 0usize, clen); wp = wp + clen
      nrec = nrec + 1u32
    }

    write_u32_be(out_wire, 32usize, nrec)
    out_digest[0usize] = h
    wp
  }
}

// Strict fail-closed verifier for MLS1 wire transcripts
fn verify_transcript_bytes(wire: &[u8], wlen: usize, out_stats: &mut [u64]) -> i32 {
  if wlen < 36usize || wlen > wire.len { return ERR_TRUNCATED }
  if wire[0usize] != 77u8 || wire[1usize] != 76u8 || wire[2usize] != 83u8 || wire[3usize] != 49u8 {
    return ERR_BAD_FRAME
  }
  if read_u16_be(wire, 4usize) != 1u16 { return ERR_BAD_FRAME }
  let session_id: u64 = read_u64_be(wire, 24usize)
  let nrec: u32 = read_u32_be(wire, 32usize)
  if nrec == 0u32 || nrec > 128u32 { return ERR_BAD_FRAME }

  region _r {
    let mut group_id = alloc<u8>(16usize) in _r
    copy_bytes(group_id, 0usize, wire, 8usize, 16usize)

    let mut blank = alloc<u8>(MAX_NODES) in _r
    let mut privs = alloc<u8>(MAX_NODES * 32usize) in _r
    let mut pubs = alloc<u8>(MAX_NODES * 32usize) in _r
    let mut phashes = alloc<u8>(MAX_NODES * 32usize) in _r
    let mut creds = alloc<u32>(MAX_NODES) in _r
    let mut unmerged = alloc<u32>(MAX_NODES) in _r
    let mut seen_gen = alloc<u64>(MAX_LEAVES) in _r
    for i in 0usize..MAX_NODES { blank[i] = 1u8; creds[i] = 0u32; unmerged[i] = 0u32 }
    for i in 0usize..MAX_LEAVES { seen_gen[i] = 0u64 }
    zero_bytes(privs, 0usize, MAX_NODES * 32usize)
    zero_bytes(pubs, 0usize, MAX_NODES * 32usize)
    zero_bytes(phashes, 0usize, MAX_NODES * 32usize)

    let mut secrets = alloc<u8>(256usize) in _r
    let mut prev_init = alloc<u8>(32usize) in _r
    let mut commit_sec = alloc<u8>(32usize) in _r
    let mut tree_hash = alloc<u8>(32usize) in _r
    let mut conf_th = alloc<u8>(32usize) in _r
    let mut interim_th = alloc<u8>(32usize) in _r
    let mut confirm_tag = alloc<u8>(32usize) in _r
    let mut tbs = alloc<u8>(64usize) in _r
    let mut sib_th_snap = alloc<u8>(8usize * 32usize) in _r
    let mut dummy_enc = alloc<u8>(MAX_ENC_NODES * 48usize) in _r
    let mut dummy_ids = alloc<u8>(MAX_ENC_NODES) in _r
    let mut dummy_cnt = alloc<usize>(1usize) in _r
    let mut wire_enc = alloc<u8>(MAX_ENC_NODES * 48usize) in _r
    let mut wire_ids = alloc<u8>(MAX_ENC_NODES) in _r
    let mut akey = alloc<u8>(32usize) in _r
    let mut anonce = alloc<u8>(12usize) in _r
    let mut pt = alloc<u8>(MAX_MSG_PT) in _r

    zero_bytes(prev_init, 0usize, 32usize)
    zero_bytes(interim_th, 0usize, 32usize)

    let mut n_leaves: usize = 0usize
    let mut cur_epoch: u64 = 0u64
    let mut has_group: bool = false
    let mut msg_ok: u64 = 0u64
    let mut commit_ok: u64 = 0u64
    let mut h: u64 = FNV_OFFSET
    let mut p: usize = 36usize

    let mut ri: u32 = 0u32
    while ri < nrec {
      if p + 3usize > wlen || p >= wire.len() { return ERR_TRUNCATED }
      let rtype: u8 = wire[p]
      let rlen: usize = read_u16_be(wire, p + 1usize) as usize
      p = p + 3usize
      if p + rlen > wlen { return ERR_TRUNCATED }
      let rend: usize = p + rlen

      if rtype == REC_CREATE {
        if has_group || rlen != 76usize { return ERR_BAD_FRAME }
        let cred: u32 = read_u32_be(wire, p)
        let ep: u64 = read_u64_be(wire, p + 4usize)
        if ep != 0u64 { return ERR_STALE_EPOCH }
        n_leaves = 1usize
        blank[0usize] = 0u8; creds[0usize] = cred
        make_det_seed32(0x43524541u64, session_id * 32u64, privs, 0usize)
        mls_derive_secret(privs, 0usize, LBL_PUB, pubs, 0usize)
        compute_tree_hash_node(tree_root(n_leaves), n_leaves, blank, pubs, phashes, creds, unmerged, tree_hash, 0usize)
        if !ct_bytes_eq(tree_hash, 0usize, wire, p + 12usize, 32usize) { return ERR_BAD_TREE_HASH }
        zero_bytes(commit_sec, 0usize, 32usize)
        tbs[0usize] = REC_CREATE; write_u32_be(tbs, 1usize, cred); write_u64_be(tbs, 5usize, ep)
        run_epoch_key_schedule(prev_init, commit_sec, group_id, ep, tree_hash, tbs, 13usize, secrets, conf_th, confirm_tag, interim_th)
        if !ct_bytes_eq(confirm_tag, 0usize, wire, p + 44usize, 32usize) { return ERR_BAD_CONFIRM_TAG }
        copy_bytes(prev_init, 0usize, secrets, 0usize, 32usize)
        has_group = true; cur_epoch = 0u64
        for lf in 0usize..MAX_LEAVES { seen_gen[lf] = 0u64 }
        h = fnv1a_bytes(h, confirm_tag, 0usize, 32usize)
        commit_ok = commit_ok + 1u64
      } else if rtype == REC_ADD {
        if !has_group || rlen != 80usize { return ERR_BAD_FRAME }
        let sender: usize = read_u32_be(wire, p) as usize
        let new_cred: u32 = read_u32_be(wire, p + 4usize)
        let ep: u64 = read_u64_be(wire, p + 8usize)
        if ep != cur_epoch + 1u64 { return ERR_STALE_EPOCH }
        let snode: usize = sender * 2usize
        if sender >= n_leaves || snode >= blank.len() || blank[snode] != 0u8 { return ERR_INVALID_NODE }
        if n_leaves >= MAX_LEAVES { return ERR_CAPACITY }
        let m: usize = n_leaves
        n_leaves = n_leaves + 1usize
        let ln: usize = m * 2usize
        if ln >= blank.len() || ln >= creds.len() { return ERR_CAPACITY }
        blank[ln] = 0u8; creds[ln] = new_cred
        make_det_seed32(0x41444430u64 + (m as u64), session_id * 32u64 + (m as u64), privs, ln * 32usize)
        mls_derive_secret(privs, ln * 32usize, LBL_PUB, pubs, ln * 32usize)
        let mut dp = alloc<usize>(8usize) in _r
        let dlen: usize = tree_direct_path(ln, n_leaves, dp)
        for di in 0usize..dlen {
          if di >= dp.len() { break }
          let an: usize = dp[di]
          if an >= blank.len() || an >= unmerged.len() { break }
          if blank[an] == 0u8 { unmerged[an] = unmerged[an] | (1u32 << (m as u32)) }
        }
        compute_tree_hash_node(tree_root(n_leaves), n_leaves, blank, pubs, phashes, creds, unmerged, tree_hash, 0usize)
        if !ct_bytes_eq(tree_hash, 0usize, wire, p + 16usize, 32usize) { return ERR_BAD_TREE_HASH }
        zero_bytes(commit_sec, 0usize, 32usize)
        tbs[0usize] = REC_ADD; write_u32_be(tbs, 1usize, sender as u32); write_u32_be(tbs, 5usize, new_cred); write_u64_be(tbs, 9usize, ep)
        run_epoch_key_schedule(prev_init, commit_sec, group_id, ep, tree_hash, tbs, 17usize, secrets, conf_th, confirm_tag, interim_th)
        if !ct_bytes_eq(confirm_tag, 0usize, wire, p + 48usize, 32usize) { return ERR_BAD_CONFIRM_TAG }
        copy_bytes(prev_init, 0usize, secrets, 0usize, 32usize)
        cur_epoch = ep
        for lf in 0usize..MAX_LEAVES { seen_gen[lf] = 0u64 }
        h = fnv1a_bytes(h, confirm_tag, 0usize, 32usize)
        commit_ok = commit_ok + 1u64
      } else if rtype == REC_UPDATE {
        if !has_group || rlen < 109usize { return ERR_BAD_FRAME }
        let sender: usize = read_u32_be(wire, p) as usize
        let ep: u64 = read_u64_be(wire, p + 4usize)
        if ep != cur_epoch + 1u64 { return ERR_STALE_EPOCH }
        let snode: usize = sender * 2usize
        if sender >= n_leaves || snode >= blank.len() || blank[snode] != 0u8 { return ERR_INVALID_NODE }
        let ec_pos: usize = p + 108usize
        if ec_pos >= wire.len() { return ERR_TRUNCATED }
        let ec: usize = wire[ec_pos] as usize
        if ec > MAX_ENC_NODES || rlen != 109usize + ec * 49usize { return ERR_TRUNCATED }
        for ei in 0usize..ec {
          let wid_pos: usize = (p + 109usize) + (ei * 49usize)
          if ei >= wire_ids.len() || wid_pos >= wire.len() { return ERR_TRUNCATED }
          wire_ids[ei] = wire[wid_pos]
          copy_bytes(wire_enc, ei * 48usize, wire, p + 110usize + ei * 49usize, 48usize)
        }
        // Snapshot sibling tree hashes before mutating direct path
        let mut cp = alloc<usize>(8usize) in _r
        let clen: usize = tree_copath(snode, n_leaves, cp)
        for ci in 0usize..clen {
          if ci >= cp.len() { break }
          compute_tree_hash_node(cp[ci], n_leaves, blank, pubs, phashes, creds, unmerged, sib_th_snap, ci * 32usize)
        }
        apply_direct_path_update(sender, n_leaves, wire, p + 12usize, group_id, ep, blank, privs, pubs, phashes, creds, unmerged, commit_sec, dummy_enc, dummy_ids, dummy_cnt)
        let vrc: i32 = verify_direct_path_and_copath(sender, n_leaves, group_id, ep, blank, privs, pubs, phashes, sib_th_snap, wire_enc, wire_ids, ec, commit_sec)
        if vrc != MLS_OK { return vrc }
        compute_tree_hash_node(tree_root(n_leaves), n_leaves, blank, pubs, phashes, creds, unmerged, tree_hash, 0usize)
        if !ct_bytes_eq(tree_hash, 0usize, wire, p + 44usize, 32usize) { return ERR_BAD_TREE_HASH }
        tbs[0usize] = REC_UPDATE; write_u32_be(tbs, 1usize, sender as u32); write_u64_be(tbs, 5usize, ep); copy_bytes(tbs, 13usize, tree_hash, 0usize, 32usize)
        run_epoch_key_schedule(prev_init, commit_sec, group_id, ep, tree_hash, tbs, 45usize, secrets, conf_th, confirm_tag, interim_th)
        if !ct_bytes_eq(confirm_tag, 0usize, wire, p + 76usize, 32usize) { return ERR_BAD_CONFIRM_TAG }
        copy_bytes(prev_init, 0usize, secrets, 0usize, 32usize)
        cur_epoch = ep
        for lf in 0usize..MAX_LEAVES { seen_gen[lf] = 0u64 }
        h = fnv1a_bytes(h, confirm_tag, 0usize, 32usize)
        commit_ok = commit_ok + 1u64
      } else if rtype == REC_REMOVE {
        if !has_group || rlen < 113usize { return ERR_BAD_FRAME }
        let sender: usize = read_u32_be(wire, p) as usize
        let target: usize = read_u32_be(wire, p + 4usize) as usize
        let ep: u64 = read_u64_be(wire, p + 8usize)
        if ep != cur_epoch + 1u64 { return ERR_STALE_EPOCH }
        let snode: usize = sender * 2usize
        let rnode: usize = target * 2usize
        if sender >= n_leaves || target >= n_leaves || sender == target || snode >= blank.len() || rnode >= blank.len() || blank[snode] != 0u8 || blank[rnode] != 0u8 {
          return ERR_INVALID_NODE
        }
        let ec_pos: usize = p + 112usize
        if ec_pos >= wire.len() { return ERR_TRUNCATED }
        let ec: usize = wire[ec_pos] as usize
        if ec > MAX_ENC_NODES || rlen != 113usize + ec * 49usize { return ERR_TRUNCATED }
        for ei in 0usize..ec {
          let wid_pos: usize = (p + 113usize) + (ei * 49usize)
          if ei >= wire_ids.len() || wid_pos >= wire.len() { return ERR_TRUNCATED }
          wire_ids[ei] = wire[wid_pos]
          copy_bytes(wire_enc, ei * 48usize, wire, p + 114usize + ei * 49usize, 48usize)
        }
        // Blank removed leaf and its direct path
        if rnode >= creds.len() { return ERR_INVALID_NODE }
        blank[rnode] = 1u8; creds[rnode] = 0u32
        zero_bytes(privs, rnode * 32usize, 32usize); zero_bytes(pubs, rnode * 32usize, 32usize); zero_bytes(phashes, rnode * 32usize, 32usize)
        let mut rdp = alloc<usize>(8usize) in _r
        let rdlen: usize = tree_direct_path(rnode, n_leaves, rdp)
        for di in 0usize..rdlen {
          if di >= rdp.len() { break }
          let an: usize = rdp[di]
          if an >= blank.len() || an >= unmerged.len() { break }
          blank[an] = 1u8; unmerged[an] = 0u32
          zero_bytes(privs, an * 32usize, 32usize); zero_bytes(pubs, an * 32usize, 32usize); zero_bytes(phashes, an * 32usize, 32usize)
        }
        let mut cp = alloc<usize>(8usize) in _r
        let clen: usize = tree_copath(snode, n_leaves, cp)
        for ci in 0usize..clen {
          if ci >= cp.len() { break }
          compute_tree_hash_node(cp[ci], n_leaves, blank, pubs, phashes, creds, unmerged, sib_th_snap, ci * 32usize)
        }
        apply_direct_path_update(sender, n_leaves, wire, p + 16usize, group_id, ep, blank, privs, pubs, phashes, creds, unmerged, commit_sec, dummy_enc, dummy_ids, dummy_cnt)
        let vrc: i32 = verify_direct_path_and_copath(sender, n_leaves, group_id, ep, blank, privs, pubs, phashes, sib_th_snap, wire_enc, wire_ids, ec, commit_sec)
        if vrc != MLS_OK { return vrc }
        compute_tree_hash_node(tree_root(n_leaves), n_leaves, blank, pubs, phashes, creds, unmerged, tree_hash, 0usize)
        if !ct_bytes_eq(tree_hash, 0usize, wire, p + 48usize, 32usize) { return ERR_BAD_TREE_HASH }
        tbs[0usize] = REC_REMOVE; write_u32_be(tbs, 1usize, sender as u32); write_u32_be(tbs, 5usize, target as u32); write_u64_be(tbs, 9usize, ep); copy_bytes(tbs, 17usize, tree_hash, 0usize, 32usize)
        run_epoch_key_schedule(prev_init, commit_sec, group_id, ep, tree_hash, tbs, 49usize, secrets, conf_th, confirm_tag, interim_th)
        if !ct_bytes_eq(confirm_tag, 0usize, wire, p + 80usize, 32usize) { return ERR_BAD_CONFIRM_TAG }
        copy_bytes(prev_init, 0usize, secrets, 0usize, 32usize)
        cur_epoch = ep
        for lf in 0usize..MAX_LEAVES { seen_gen[lf] = 0u64 }
        h = fnv1a_bytes(h, confirm_tag, 0usize, 32usize)
        commit_ok = commit_ok + 1u64
      } else if rtype == REC_APP_MSG {
        if !has_group || rlen < 24usize { return ERR_BAD_FRAME }
        let sender: usize = read_u32_be(wire, p) as usize
        let ep: u64 = read_u64_be(wire, p + 4usize)
        let gen: u32 = read_u32_be(wire, p + 12usize)
        let alen: usize = read_u16_be(wire, p + 20usize) as usize
        let clen: usize = read_u16_be(wire, p + 22usize) as usize
        if ep != cur_epoch { return ERR_STALE_EPOCH }
        let snode: usize = sender * 2usize
        if sender >= n_leaves || snode >= blank.len() || blank[snode] != 0u8 { return ERR_INVALID_NODE }
        if gen >= 64u32 { return ERR_REUSED_GEN }
        let gbit: u64 = 1u64 << (gen as u64)
        if sender >= seen_gen.len() { return ERR_INVALID_NODE }
        if (seen_gen[sender] & gbit) != 0u64 { return ERR_REUSED_GEN }
        if 24usize + alen + clen != rlen || clen < 16usize || (clen - 16usize) > MAX_MSG_PT { return ERR_TRUNCATED }
        secret_tree_app_key_nonce(secrets, 128usize, n_leaves, sender, gen, wire, p + 16usize, akey, anonce)
        let arc: i32 = aead_open(akey, 0usize, anonce, 0usize, wire, p + 24usize, alen, wire, p + 24usize + alen, clen, pt, 0usize)
        if arc != MLS_OK { return arc }
        seen_gen[sender] = seen_gen[sender] | gbit
        h = fnv1a_bytes(h, wire, p + 24usize + alen, clen)
        h = fnv1a_bytes(h, pt, 0usize, clen - 16usize)
        msg_ok = msg_ok + 1u64
      } else {
        return ERR_BAD_FRAME
      }

      p = rend
      ri = ri + 1u32
    }

    if p != wlen { return ERR_BAD_FRAME }
    if out_stats.len >= 4usize {
      out_stats[0usize] = h
      out_stats[1usize] = cur_epoch
      out_stats[2usize] = commit_ok
      out_stats[3usize] = msg_ok
    }
    MLS_OK
  }
}

// ============================================================================
// 9. 20-Case Comprehensive RFC 9420 + RFC 8439 + Selftest
// ============================================================================

fn run_selftest(out_digest: &mut [u64]) -> i32 {
  region _r {
    let mut h: u64 = FNV_OFFSET
    let mut passed: i32 = 0i32

    // 1. NIST SHA-256("abc")
    let mut abc = alloc<u8>(3usize) in _r; let _ = fill_str_buf(abc, "abc")
    let mut d32 = alloc<u8>(32usize) in _r
    let mut exp32 = alloc<u8>(32usize) in _r
    sha256(abc, 0usize, 3usize, d32, 0usize)
    let _ = hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp32)
    if ct_bytes_eq(d32, 0usize, exp32, 0usize, 32usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, d32, 0usize, 32usize)

    // 2. RFC 4231 HMAC-SHA256 Test Case 2 ("Jefe", "what do ya want for nothing?")
    let mut jefe = alloc<u8>(4usize) in _r; let _ = fill_str_buf(jefe, "Jefe")
    let mut wmsg = alloc<u8>(28usize) in _r; let _ = fill_str_buf(wmsg, "what do ya want for nothing?")
    hmac_sha256(jefe, 0usize, 4usize, wmsg, 0usize, 28usize, d32, 0usize)
    let _ = hex_to_bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", exp32)
    if ct_bytes_eq(d32, 0usize, exp32, 0usize, 32usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, d32, 0usize, 32usize)

    // 3. RFC 5869 HKDF-SHA256 Test Case 1 (42-byte OKM)
    let mut ikm = alloc<u8>(22usize) in _r
    for i in 0usize..22usize { ikm[i] = 0x0bu8 }
    let mut salt = alloc<u8>(13usize) in _r
    for i in 0usize..13usize { salt[i] = i as u8 }
    let mut info = alloc<u8>(10usize) in _r
    for i in 0usize..10usize { info[i] = (0xf0usize + i) as u8 }
    let mut prk = alloc<u8>(32usize) in _r
    let mut okm = alloc<u8>(42usize) in _r
    let mut exp42 = alloc<u8>(42usize) in _r
    hkdf_extract(salt, 0usize, 13usize, ikm, 0usize, 22usize, prk, 0usize)
    hkdf_expand(prk, 0usize, info, 0usize, 10usize, okm, 0usize, 42usize)
    let _ = hex_to_bytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", exp42)
    if ct_bytes_eq(okm, 0usize, exp42, 0usize, 42usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, okm, 0usize, 42usize)

    // 4. RFC 8439 Section 2.8.2 ChaCha20-Poly1305 Sunscreen Test Vector
    let mut ckey = alloc<u8>(32usize) in _r
    let _ = hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", ckey)
    let mut cnonce = alloc<u8>(12usize) in _r
    let _ = hex_to_bytes("070000004041424344454647", cnonce)
    let mut caad = alloc<u8>(12usize) in _r
    let _ = hex_to_bytes("50515253c0c1c2c3c4c5c6c7", caad)
    let sun_s: str = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    let slen: usize = sun_s.len()
    let mut spt = alloc<u8>(128usize) in _r; let _ = fill_str_buf(spt, sun_s)
    let mut sct = alloc<u8>(144usize) in _r
    let mut sdec = alloc<u8>(128usize) in _r
    let mut exptag = alloc<u8>(16usize) in _r
    let _ = hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691", exptag)
    aead_seal(ckey, 0usize, cnonce, 0usize, caad, 0usize, 12usize, spt, 0usize, slen, sct, 0usize)
    let orc: i32 = aead_open(ckey, 0usize, cnonce, 0usize, caad, 0usize, 12usize, sct, 0usize, slen + 16usize, sdec, 0usize)
    if orc == MLS_OK && sct[0usize] == 0xd3u8 && sct[1usize] == 0x1au8 && ct_bytes_eq(sct, slen, exptag, 0usize, 16usize) && ct_bytes_eq(sdec, 0usize, spt, 0usize, slen) {
      passed = passed + 1i32
    }
    h = fnv1a_bytes(h, sct, 0usize, slen + 16usize)

    // 5. ChaCha20-Poly1305 1-bit tag tamper & 1-bit AAD tamper reject
    let t_idx: usize = slen + 7usize
    if t_idx >= sct.len() { return 0i32 }
    sct[t_idx] = sct[t_idx] ^ 1u8
    let trc1: i32 = aead_open(ckey, 0usize, cnonce, 0usize, caad, 0usize, 12usize, sct, 0usize, slen + 16usize, sdec, 0usize)
    sct[t_idx] = sct[t_idx] ^ 1u8
    caad[3usize] = caad[3usize] ^ 1u8
    let trc2: i32 = aead_open(ckey, 0usize, cnonce, 0usize, caad, 0usize, 12usize, sct, 0usize, slen + 16usize, sdec, 0usize)
    if trc1 == ERR_BAD_AEAD_TAG && trc2 == ERR_BAD_AEAD_TAG { passed = passed + 1i32 }
    h = fnv1a_u64(h, 5u64)

    // 6. RFC 9420 Appendix C Left-Balanced Binary Tree Math (n=8: root=7, dp(4)=[5,3,7], cp(4)=[6,1,11])
    let mut dp = alloc<usize>(8usize) in _r
    let mut cp = alloc<usize>(8usize) in _r
    let dlen: usize = tree_direct_path(4usize, 8usize, dp)
    let clen: usize = tree_copath(4usize, 8usize, cp)
    if tree_root(8usize) == 7usize && dlen == 3usize && clen == 3usize &&
       dp[0usize] == 5usize && dp[1usize] == 3usize && dp[2usize] == 7usize &&
       cp[0usize] == 6usize && cp[1usize] == 1usize && cp[2usize] == 11usize {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, (dp[0usize] as u64) * 256u64 + (cp[2usize] as u64))

    // 7. Non-power-of-two left-balanced tree (n=5: width=9, root=7, right(7)=8, dp(8)=[7])
    let d5: usize = tree_direct_path(8usize, 5usize, dp)
    if tree_node_width(5usize) == 9usize && tree_root(5usize) == 7usize && tree_right(7usize, 5usize) == 8usize && d5 == 1usize && dp[0usize] == 7usize {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 7u64)

    // 8. Blank-node resolution skips blank parent and collects populated descendants
    let mut blk = alloc<u8>(15usize) in _r
    let mut um = alloc<u32>(15usize) in _r
    for i in 0usize..15usize { blk[i] = 1u8; um[i] = 0u32 }
    blk[8usize] = 0u8; blk[12usize] = 0u8; blk[14usize] = 0u8
    let mut res = alloc<usize>(16usize) in _r
    let rcnt: usize = tree_resolution_rec(11usize, 8usize, blk, um, res, 0usize)
    if rcnt == 3usize && res[0usize] == 8usize && res[1usize] == 12usize && res[2usize] == 14usize {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, rcnt as u64)

    // 9. RFC 9420 ExpandWithLabel domain separation ("MLS 1.0 " prefix & label distinction)
    let mut s1 = alloc<u8>(32usize) in _r; let mut s2 = alloc<u8>(32usize) in _r
    mls_derive_secret(prk, 0usize, LBL_ENCRYPTION, s1, 0usize)
    mls_derive_secret(prk, 0usize, LBL_CONFIRM, s2, 0usize)
    if !ct_bytes_eq(s1, 0usize, s2, 0usize, 32usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, s1, 0usize, 32usize)

    // 10. Full 8-member MLS1 lifecycle build + strict verification (Create, 7xAdd, Update, 4xApp, Remove, 4xApp)
    let mut wire = alloc<u8>(MAX_WIRE) in _r
    let mut bdig = alloc<u64>(1usize) in _r
    let mut stats = alloc<u64>(4usize) in _r
    let wlen: usize = build_demo_transcript(42u64, wire, bdig)
    let vrc: i32 = verify_transcript_bytes(wire, wlen, stats)
    if vrc == MLS_OK && stats[1usize] == 9u64 && stats[2usize] == 10u64 && stats[3usize] == 8u64 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, stats[0usize])

    // 11. Tampered confirmation tag -> ERR_BAD_CONFIRM_TAG
    let mut mutw = alloc<u8>(MAX_WIRE) in _r
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    mutw[36usize + 3usize + 44usize] = mutw[36usize + 3usize + 44usize] ^ 1u8
    if verify_transcript_bytes(mutw, wlen, stats) == ERR_BAD_CONFIRM_TAG { passed = passed + 1i32 }
    h = fnv1a_u64(h, 11u64)

    // 12. Tampered tree hash -> ERR_BAD_TREE_HASH
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    mutw[36usize + 3usize + 12usize] = mutw[36usize + 3usize + 12usize] ^ 1u8
    if verify_transcript_bytes(mutw, wlen, stats) == ERR_BAD_TREE_HASH { passed = passed + 1i32 }
    h = fnv1a_u64(h, 12u64)

    // 13. Stale / replayed epoch on Add commit -> ERR_STALE_EPOCH
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    let add1_off: usize = 36usize + 3usize + 76usize + 3usize
    write_u64_be(mutw, add1_off + 8usize, 0u64)
    if verify_transcript_bytes(mutw, wlen, stats) == ERR_STALE_EPOCH { passed = passed + 1i32 }
    h = fnv1a_u64(h, 13u64)

    // 14. Tampered UpdatePathNode AEAD Poly1305 tag -> ERR_BAD_AEAD_TAG
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    let mut off: usize = 36usize
    for _k in 0usize..8usize { off = off + 3usize + (read_u16_be(mutw, off + 1usize) as usize) }
    // Now at Record 9 (UPDATE): payload starts at off + 3, first enc node ct at +110, tag at +142
    let u_tag_off: usize = ((off + 3usize) + 110usize) + 40usize
    if u_tag_off >= mutw.len() { return 0i32 }
    mutw[u_tag_off] = mutw[u_tag_off] ^ 1u8
    if verify_transcript_bytes(mutw, wlen, stats) == ERR_BAD_AEAD_TAG { passed = passed + 1i32 }
    h = fnv1a_u64(h, 14u64)

    // 15. Tampered AppMsg AEAD Poly1305 tag -> ERR_BAD_AEAD_TAG
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    let upd_len: usize = read_u16_be(mutw, off + 1usize) as usize
    let msg1_off: usize = off + 3usize + upd_len
    let msg1_len: usize = read_u16_be(mutw, msg1_off + 1usize) as usize
    let m_tag_off: usize = ((msg1_off + 3usize) + msg1_len) - 1usize
    if m_tag_off >= mutw.len() { return 0i32 }
    mutw[m_tag_off] = mutw[m_tag_off] ^ 1u8
    if verify_transcript_bytes(mutw, wlen, stats) == ERR_BAD_AEAD_TAG { passed = passed + 1i32 }
    h = fnv1a_u64(h, 15u64)

    // 16. Reused message generation (duplicate gen=0 for sender 0) -> ERR_REUSED_GEN
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    let msg2_off: usize = msg1_off + 3usize + msg1_len
    write_u32_be(mutw, msg2_off + 3usize, 0u32)      // change sender to 0
    write_u32_be(mutw, msg2_off + 3usize + 12usize, 0u32) // change gen to 0 (already used by msg1!)
    if verify_transcript_bytes(mutw, wlen, stats) == ERR_REUSED_GEN { passed = passed + 1i32 }
    h = fnv1a_u64(h, 16u64)

    // 17. Removed member (leaf 5) cannot send in post-remove epoch -> ERR_INVALID_NODE
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    let mut off2: usize = 36usize
    for _k in 0usize..14usize { off2 = off2 + 3usize + (read_u16_be(mutw, off2 + 1usize) as usize) }
    write_u32_be(mutw, off2 + 3usize, 5u32) // removed leaf 5 tries to send!
    if verify_transcript_bytes(mutw, wlen, stats) == ERR_INVALID_NODE { passed = passed + 1i32 }
    h = fnv1a_u64(h, 17u64)

    // 18. Invalid out-of-range leaf index (leaf 99) -> ERR_INVALID_NODE
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    write_u32_be(mutw, msg1_off + 3usize, 99u32)
    if verify_transcript_bytes(mutw, wlen, stats) == ERR_INVALID_NODE { passed = passed + 1i32 }
    h = fnv1a_u64(h, 18u64)

    // 19. Truncated wire framing -> ERR_TRUNCATED
    if verify_transcript_bytes(wire, wlen - 7usize, stats) == ERR_TRUNCATED &&
       verify_transcript_bytes(wire, 16usize, stats) == ERR_TRUNCATED {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 19u64)

    // 20. Bad magic / corrupt frame -> ERR_BAD_FRAME
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    mutw[0usize] = 88u8
    if verify_transcript_bytes(mutw, wlen, stats) == ERR_BAD_FRAME { passed = passed + 1i32 }
    h = fnv1a_u64(h, 20u64)

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 10. Parallel Batch Commit / AEAD Verification Benchmark (par for 15c)
// ============================================================================

fn run_bench_shard(shard_idx: usize, s0: usize, s1: usize) -> u64 {
  region sr {
    let mut wire = alloc<u8>(MAX_WIRE) in sr
    let mut bdig = alloc<u64>(1usize) in sr
    let mut stats = alloc<u64>(4usize) in sr
    let mut h: u64 = FNV_OFFSET
    h = fnv1a_u64(h, shard_idx as u64)
    let mut s: usize = s0
    while s < s1 {
      let wlen: usize = build_demo_transcript(s as u64, wire, bdig)
      let rc: i32 = verify_transcript_bytes(wire, wlen, stats)
      h = fnv1a_u64(h, s as u64)
      h = fnv1a_u64(h, rc as u64)
      h = fnv1a_u64(h, stats[0usize])
      s = s + 1usize
    }
    if h == 0u64 { 1u64 } else { h }
  }
}

#tile(60)
fn run_bench_par(n_sessions: usize, n_shards: usize, s_dig: &mut [u64]) -> ()
  requires s_dig.len() >= n_shards
{
  let total_slots: usize = if n_shards >= 64usize { n_shards } else { 64usize }
  par for s in 0usize..total_slots {
    if s < n_shards {
      let s0: usize = (s * n_sessions) / n_shards
      let s1: usize = ((s + 1usize) * n_sessions) / n_shards
      s_dig[s] = run_bench_shard(s, s0, s1)
    }
  }
}

// ============================================================================
// 11. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum TreeKEM & Key Schedule PNG
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    a = (a + (buf[i] as u32)) % 65521u32
    b = (b + a) % 65521u32
    i = i + 1usize
  }
  (b << 16u32) | a
}

fn crc32_range(buf: &[u8], start: usize, end: usize) -> u32 {
  let mut crc: u32 = 0xffffffffu32
  let mut i: usize = start
  while i < end {
    crc = crc ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      if (crc & 1u32) != 0u32 { crc = (crc >> 1u32) ^ 0xedb88320u32 } else { crc = crc >> 1u32 }
    }
    i = i + 1usize
  }
  crc ^ 0xffffffffu32
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  if pos.len() < 1usize || acc.len() < 1usize || nbits.len() < 1usize { return }
  let mut a: u64 = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  let mut nb: u32 = nbits[0usize] + count
  let mut p: usize = pos[0usize]
  while nb >= 8u32 {
    if p < out.len() {
      out[p] = (a & 255u64) as u8
      p = p + 1usize
    }
    a = a >> 8u64
    nb = nb - 8u32
  }
  acc[0usize] = a
  nbits[0usize] = nb
  pos[0usize] = p
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  let mut rev: u32 = 0u32
  let mut k: u32 = 0u32
  while k < count {
    rev = (rev << 1u32) | ((val >> k) & 1u32)
    k = k + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, count)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 {
    bw_put_msb(out, pos, acc, nbits, 0x30u32 + sym, 8u32)
  } else if sym <= 255u32 {
    bw_put_msb(out, pos, acc, nbits, 0x190u32 + (sym - 144u32), 9u32)
  } else if sym <= 279u32 {
    bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32)
  } else {
    bw_put_msb(out, pos, acc, nbits, 0xc0u32 + (sym - 280u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let lb = [
    3usize, 4usize, 5usize, 6usize, 7usize, 8usize, 9usize, 10usize,
    11usize, 13usize, 15usize, 17usize, 19usize, 23usize, 27usize, 31usize,
    35usize, 43usize, 51usize, 59usize, 67usize, 83usize, 99usize, 115usize,
    131usize, 163usize, 195usize, 227usize, 258usize
  ]
  let le = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    1u32, 1u32, 1u32, 1u32, 2u32, 2u32, 2u32, 2u32,
    3u32, 3u32, 3u32, 3u32, 4u32, 4u32, 4u32, 4u32,
    5u32, 5u32, 5u32, 5u32, 0u32
  ]
  if lb.len() < 29usize || le.len() < 29usize { return }
  let mut li: usize = 28usize
  if mlen < 258usize {
    li = 0usize
    while li < 28usize {
      let next_li: usize = li + 1usize
      if lb[next_li] > mlen { break }
      li = next_li
    }
  }
  if li >= lb.len() || li >= le.len() { return }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if le[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb[li]) as u32, le[li]) }

  let db = [
    1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 9usize, 13usize,
    17usize, 25usize, 33usize, 49usize, 65usize, 97usize, 129usize, 193usize,
    257usize, 385usize, 513usize, 769usize, 1025usize, 1537usize, 2049usize, 3073usize,
    4097usize, 6145usize, 8193usize, 12289usize, 16385usize, 24577usize
  ]
  let de = [
    0u32, 0u32, 0u32, 0u32, 1u32, 1u32, 2u32, 2u32,
    3u32, 3u32, 4u32, 4u32, 5u32, 5u32, 6u32, 6u32,
    7u32, 7u32, 8u32, 8u32, 9u32, 9u32, 10u32, 10u32,
    11u32, 11u32, 12u32, 12u32, 13u32, 13u32
  ]
  if db.len() < 30usize || de.len() < 30usize { return }
  let mut di: usize = 0usize
  while di < 29usize {
    let next_di: usize = di + 1usize
    if db[next_di] > dist { break }
    di = next_di
  }
  if di >= db.len() || di >= de.len() { return }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if de[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db[di]) as u32, de[di]) }
}

fn encode_png_rgba_deflate(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = row_bytes + 1usize
  let raw_len: usize = h * row_raw
  if out.len() < 48usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let srow: usize = y * row_bytes
      let drow: usize = y * row_raw
      if drow >= fbuf.len() { return -1i64 }
      fbuf[drow] = 0u8
      copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize
    if p3 >= out.len() || p2 >= out.len() || p1 >= out.len() || p >= out.len() { return -1i64 }
    out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize; let q2: usize = p + 2usize; let q3: usize = p + 3usize; let q4: usize = p + 4usize
    if q4 >= out.len() || q3 >= out.len() || q2 >= out.len() || q1 >= out.len() || p >= out.len() { return -1i64 }
    out[p] = 8u8; out[q1] = 6u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8; p = p + 5usize
    write_u32_be(out, p, crc32_range(out, ihdr_s, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    let r1: usize = p + 1usize; let r2: usize = p + 2usize; let r3: usize = p + 3usize
    if r3 >= out.len() || r2 >= out.len() || r1 >= out.len() || p >= out.len() { return -1i64 }
    out[p] = 73u8; out[r1] = 68u8; out[r2] = 65u8; out[r3] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    let z1: usize = p + 1usize
    if z1 >= out.len() || p >= out.len() { return -1i64 }
    out[p] = 120u8; out[z1] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr; pos[0usize] = p
    let mut acc = alloc<u64>(1usize) in pr; acc[0usize] = 0u64
    let mut nbits = alloc<u32>(1usize) in pr; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let dists = [1usize, 4usize, row_raw]
    if dists.len() < 3usize { return -1i64 }
    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        for di in 0usize..3usize {
          let d: usize = dists[di]
          if i >= d && d <= 32768usize {
            let mut m: usize = 0usize
            while m < max_m {
              let idx_a: usize = i + m
              let idx_b: usize = (i - d) + m
              if idx_a >= fbuf.len() || idx_b >= fbuf.len() { break }
              if fbuf[idx_a] != fbuf[idx_b] { break }
              m = m + 1usize
            }
            if m >= 3usize && m > best_len { best_len = m; best_dist = d }
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_range(out, idat_crc_s, p)); p = p + 4usize

    let _ = hex_to_bytes("0000000049454e44ae426082", fbuf)
    copy_bytes(out, p, fbuf, 0usize, 12usize); p = p + 12usize
    p as i64
  }
}

fn fill_rect(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, rgb: u32) -> () {
  let r: u8 = ((rgb >> 16u32) & 255u32) as u8
  let g: u8 = ((rgb >> 8u32) & 255u32) as u8
  let b: u8 = (rgb & 255u32) as u8
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    let row_off: usize = y * w
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      let off: usize = (row_off + x) * 4usize
      let o1: usize = off + 1usize; let o2: usize = off + 2usize; let o3: usize = off + 3usize
      if off < buf.len() && o1 < buf.len() && o2 < buf.len() && o3 < buf.len() {
        buf[off] = r; buf[o1] = g; buf[o2] = b; buf[o3] = 255u8
      } else { break }
    }
  }
}

fn draw_box(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, t: usize, fill: u32, brd: u32) -> () {
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    let on_y: bool = dy < t || dy + t >= rh
    let row_off: usize = y * w
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      let rgb: u32 = if on_y || dx < t || dx + t >= rw { brd } else { fill }
      let off: usize = (row_off + x) * 4usize
      let o1: usize = off + 1usize; let o2: usize = off + 2usize; let o3: usize = off + 3usize
      if off < buf.len() && o1 < buf.len() && o2 < buf.len() && o3 < buf.len() {
        buf[off] = ((rgb >> 16u32) & 255u32) as u8
        buf[o1] = ((rgb >> 8u32) & 255u32) as u8
        buf[o2] = (rgb & 255u32) as u8
        buf[o3] = 255u8
      } else { break }
    }
  }
}

fn draw_line(buf: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, thick: i32, rgb: u32) -> () {
  let dx: i32 = if x1 >= x0 { x1 - x0 } else { x0 - x1 }
  let dy: i32 = if y1 >= y0 { y1 - y0 } else { y0 - y1 }
  let steps: i32 = if dx > dy { dx } else { dy }
  if steps == 0i32 { return }
  let mut s: i32 = 0i32
  while s <= steps {
    let cx: i32 = x0 + ((x1 - x0) * s) / steps
    let cy: i32 = y0 + ((y1 - y0) * s) / steps
    let rx: i32 = cx - thick / 2i32
    let ry: i32 = cy - thick / 2i32
    if rx >= 0i32 && ry >= 0i32 {
      fill_rect(buf, w, h, rx as usize, ry as usize, thick as usize, thick as usize, rgb)
    }
    s = s + 1i32
  }
}

fn draw_arrow_right(buf: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, cy: usize, rgb: u32) -> () {
  if x1 <= x0 + 10usize { return }
  fill_rect(buf, w, h, x0, cy - 2usize, x1 - x0 - 8usize, 4usize, rgb)
  for k in 0usize..8usize {
    let hh: usize = (8usize - k) * 2usize
    fill_rect(buf, w, h, x1 - 8usize + k, cy - (8usize - k), 1usize, hh, rgb)
  }
}

fn draw_arrow_down(buf: &mut [u8], w: usize, h: usize, cx: usize, y0: usize, y1: usize, rgb: u32) -> () {
  if y1 <= y0 + 10usize { return }
  fill_rect(buf, w, h, cx - 2usize, y0, 4usize, y1 - y0 - 8usize, rgb)
  for k in 0usize..8usize {
    let ww: usize = (8usize - k) * 2usize
    fill_rect(buf, w, h, cx - (8usize - k), y1 - 8usize + k, ww, 1usize, rgb)
  }
}

fn font_row(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  let keys: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.:/*=+>_ |()%,"
  let mut idx: usize = 45usize
  let mut i: usize = 0usize
  while i < 51usize {
    if str_byte(keys, i) == c { idx = i; break }
    i = i + 1usize
  }
  let tbl: str = "NQQ_QQQ^QQ^QQ^NQPPPQN^QQQQQ^_PP^PP__PP^PPPNQPWQQOQQQ_QQQNDDDDDNGBBBRRLQRTXTRQPPPPPP_Q[UUQQQQYUSQQQNQQQQQN^QQ^PPPNQQQURM^QQ^TRQOPPNAA^_DDDDDDQQQQQQNQQQQQJDQQQUU[QQQJDJQQQQJDDDD_ABDHP_NQSUYQNDLDDDDNNQAFHP_^AANAA^BFJR_BB_P^AAQNNP^QQQN_ABDHHHNQQNQQNNQQOAAN@@@_@@@@@@@@LL@LL@LL@ABBDHHP@UN_NU@@@_@_@@@DD_DD@PHDBDHP@@@@@@_@@@@@@@DDDDDDDBDHHHDBHDBBBDHYYBDHSS@@@@@DH"
  str_byte(tbl, idx * 7usize + row) - 64u8
}

fn draw_text(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, rgb: u32) -> () {
  let slen: usize = s.len()
  let mut i: usize = 0usize
  while i < slen {
    let gx: usize = x0 + i * 6usize * scale
    let ch: u8 = str_byte(s, i)
    let mut row: usize = 0usize
    while row < 7usize {
      let mask: u8 = font_row(ch, row)
      if mask != 0u8 {
        let mut col: usize = 0usize
        while col < 5usize {
          if ((mask >> (4u8 - (col as u8))) & 1u8) != 0u8 {
            fill_rect(buf, w, h, gx + col * scale, y0 + row * scale, scale, scale, rgb)
          }
          col = col + 1usize
        }
      }
      row = row + 1usize
    }
    i = i + 1usize
  }
}

fn draw_text_buf(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, txt: &[u8], tlen: usize, rgb: u32) -> () {
  let mut i: usize = 0usize
  while i < tlen {
    let gx: usize = x0 + i * 6usize * scale
    let ch: u8 = txt[i]
    let mut row: usize = 0usize
    while row < 7usize {
      let mask: u8 = font_row(ch, row)
      if mask != 0u8 {
        let mut col: usize = 0usize
        while col < 5usize {
          if ((mask >> (4u8 - (col as u8))) & 1u8) != 0u8 {
            fill_rect(buf, w, h, gx + col * scale, y0 + row * scale, scale, scale, rgb)
          }
          col = col + 1usize
        }
      }
      row = row + 1usize
    }
    i = i + 1usize
  }
}

fn render_mls_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Phase Quantum Deep Space Background (#070913)
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)

    // Subtle cosmic grid lines
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Top Quantum Header Banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 78usize, 2usize, 0x0e1428u32, 0x2563ebu32)
    fill_rect(rgba, w, h, 26usize, 20usize, 8usize, 74usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 32usize, 3usize, "PHASE MLS // RFC 9420 TREEKEM + EPOCH SCHEDULE", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 66usize, 2usize, "PURE SAFE PHASE | ZERO UNSAFE | SHA-256 + HKDF + CHACHA20-POLY1305 | 15C PAR FOR", 0xa855f7u32)

    // Run live selftest + demo to display real verified digest
    let mut st_dig = alloc<u64>(1usize) in pr
    let st_pass: i32 = run_selftest(st_dig)
    let mut dline = alloc<u8>(64usize) in pr
    let mut dp: usize = append_str(dline, 0usize, "SELFTEST ")
    dp = append_u64_dec(dline, dp, st_pass as u64)
    dp = append_str(dline, dp, "/20 DIGEST:")
    dp = append_hex_u64(dline, dp, st_dig[0usize])
    draw_box(rgba, w, h, 1072usize, 32usize, 488usize, 50usize, 2usize, 0x0a1c2au32, 0x22d3eeu32)
    draw_text_buf(rgba, w, h, 1088usize, 50usize, 2usize, dline, dp, 0x22d3eeu32)

    // =========================================================================
    // Panel 1 (Left, 24..934, 112..588): 8-Leaf Left-Balanced Binary TreeKEM
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 112usize, 910usize, 476usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 44usize, 128usize, 2usize, "LEFT-BALANCED BINARY TREEKEM RATCHET TREE (N=8, EPOCH 9, PCS REMOVE L5)", 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 152usize, 2usize, "SENDER: L1 | DIRECT: P1, P3, R7 | COPATH: L0, P5, L4, P13 | BLANK: X5", 0x94a3b8u32)

    // Node positions (center x, y) for 15 nodes (0..14)
    let nx = [
      92usize, 146usize, 200usize, 254usize, 308usize, 362usize, 416usize, 470usize,
      524usize, 578usize, 632usize, 686usize, 740usize, 794usize, 848usize
    ]
    let ny = [
      490usize, 405usize, 490usize, 315usize, 490usize, 405usize, 490usize, 225usize,
      490usize, 405usize, 490usize, 315usize, 490usize, 405usize, 490usize
    ]
    if nx.len() < 15usize || ny.len() < 15usize { return false }

    // Draw tree edges first
    // Root 7 -> 3, 11
    draw_line(rgba, w, h, nx[7usize] as i32, ny[7usize] as i32, nx[3usize] as i32, ny[3usize] as i32, 4i32, 0x22d3eeu32)
    draw_line(rgba, w, h, nx[7usize] as i32, ny[7usize] as i32, nx[11usize] as i32, ny[11usize] as i32, 3i32, 0xa855f7u32)
    // Level 2 -> Level 1
    draw_line(rgba, w, h, nx[3usize] as i32, ny[3usize] as i32, nx[1usize] as i32, ny[1usize] as i32, 4i32, 0x22d3eeu32)
    draw_line(rgba, w, h, nx[3usize] as i32, ny[3usize] as i32, nx[5usize] as i32, ny[5usize] as i32, 3i32, 0x7c3aedu32)
    draw_line(rgba, w, h, nx[11usize] as i32, ny[11usize] as i32, nx[9usize] as i32, ny[9usize] as i32, 2i32, 0x334155u32)
    draw_line(rgba, w, h, nx[11usize] as i32, ny[11usize] as i32, nx[13usize] as i32, ny[13usize] as i32, 3i32, 0x2563ebu32)
    // Level 1 -> Leaves
    draw_line(rgba, w, h, nx[1usize] as i32, ny[1usize] as i32, nx[0usize] as i32, ny[0usize] as i32, 3i32, 0xa855f7u32)
    draw_line(rgba, w, h, nx[1usize] as i32, ny[1usize] as i32, nx[2usize] as i32, ny[2usize] as i32, 4i32, 0x22d3eeu32)
    draw_line(rgba, w, h, nx[5usize] as i32, ny[5usize] as i32, nx[4usize] as i32, ny[4usize] as i32, 3i32, 0x2563ebu32)
    draw_line(rgba, w, h, nx[5usize] as i32, ny[5usize] as i32, nx[6usize] as i32, ny[6usize] as i32, 3i32, 0x2563ebu32)
    draw_line(rgba, w, h, nx[9usize] as i32, ny[9usize] as i32, nx[8usize] as i32, ny[8usize] as i32, 3i32, 0x2563ebu32)
    draw_line(rgba, w, h, nx[9usize] as i32, ny[9usize] as i32, nx[10usize] as i32, ny[10usize] as i32, 2i32, 0x334155u32)
    draw_line(rgba, w, h, nx[13usize] as i32, ny[13usize] as i32, nx[12usize] as i32, ny[12usize] as i32, 3i32, 0x2563ebu32)
    draw_line(rgba, w, h, nx[13usize] as i32, ny[13usize] as i32, nx[14usize] as i32, ny[14usize] as i32, 3i32, 0x2563ebu32)

    // Draw all 15 tree nodes
    let nlabels = [
      "L0", "P1", "L1", "P3", "L2", "P5", "L3", "R7",
      "L4", "P9", "X5", "P11", "L6", "P13", "L7"
    ]
    // Roles: 1=direct path (#22d3ee), 2=copath resolution (#a855f7), 3=blank (#334155), 0=active (#2563eb)
    let nroles = [
      2u8, 1u8, 1u8, 1u8, 0u8, 2u8, 0u8, 1u8,
      2u8, 3u8, 3u8, 3u8, 0u8, 2u8, 0u8
    ]
    if nlabels.len() < 15usize || nroles.len() < 15usize { return false }
    for i in 0usize..15usize {
      let cx: usize = nx[i]
      let cy: usize = ny[i]
      let role: u8 = nroles[i]
      let fill: u32 = if role == 1u8 { 0x0e2a3eu32 } else if role == 2u8 { 0x24133du32 } else if role == 3u8 { 0x111827u32 } else { 0x101e3au32 }
      let brd: u32 = if role == 1u8 { 0x22d3eeu32 } else if role == 2u8 { 0xa855f7u32 } else if role == 3u8 { 0x475569u32 } else { 0x38bdf8u32 }
      let tcol: u32 = if role == 3u8 { 0x64748bu32 } else { 0xe2e8f0u32 }
      let bw: usize = if i == 7usize { 76usize } else { 58usize }
      let bh: usize = 42usize
      draw_box(rgba, w, h, cx - bw / 2usize, cy - bh / 2usize, bw, bh, 3usize, fill, brd)
      draw_text(rgba, w, h, cx - 16usize, cy - 7usize, 2usize, nlabels[i], tcol)
    }

    // Legend bar at bottom of TreeKEM panel
    draw_box(rgba, w, h, 44usize, 534usize, 870usize, 38usize, 1usize, 0x0a1020u32, 0x1e293bu32)
    fill_rect(rgba, w, h, 58usize, 546usize, 14usize, 14usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 80usize, 546usize, 2usize, "DIRECT PATH", 0x22d3eeu32)
    fill_rect(rgba, w, h, 244usize, 546usize, 14usize, 14usize, 0xa855f7u32)
    draw_text(rgba, w, h, 266usize, 546usize, 2usize, "COPATH AEAD", 0xa855f7u32)
    fill_rect(rgba, w, h, 434usize, 546usize, 14usize, 14usize, 0x38bdf8u32)
    draw_text(rgba, w, h, 456usize, 546usize, 2usize, "ACTIVE MEMBER", 0x38bdf8u32)
    fill_rect(rgba, w, h, 646usize, 546usize, 14usize, 14usize, 0x475569u32)
    draw_text(rgba, w, h, 668usize, 546usize, 2usize, "BLANK / REMOVED", 0x94a3b8u32)

    // =========================================================================
    // Panel 2 (Right, 954..1576, 112..588): RFC 9420 Epoch Key Schedule
    // =========================================================================
    draw_box(rgba, w, h, 954usize, 112usize, 622usize, 476usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 974usize, 128usize, 2usize, "RFC 9420 EPOCH KEY SCHEDULE (SHA-256 / HKDF)", 0x38bdf8u32)

    // Inputs row
    draw_box(rgba, w, h, 974usize, 162usize, 275usize, 46usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 992usize, 178usize, 2usize, "INIT_SECRET (N-1)", 0xe2e8f0u32)
    draw_box(rgba, w, h, 1280usize, 162usize, 275usize, 46usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 1298usize, 178usize, 2usize, "COMMIT_SECRET (ROOT)", 0xe2e8f0u32)

    draw_arrow_down(rgba, w, h, 1110usize, 208usize, 240usize, 0x38bdf8u32)
    draw_arrow_down(rgba, w, h, 1418usize, 208usize, 240usize, 0xa855f7u32)

    // HKDF-Extract -> joiner_secret
    draw_box(rgba, w, h, 974usize, 242usize, 581usize, 48usize, 2usize, 0x131b36u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 994usize, 259usize, 2usize, "HKDF-EXTRACT -> EXPAND(JOINER, GROUPCONTEXT)", 0x38bdf8u32)
    draw_arrow_down(rgba, w, h, 1264usize, 290usize, 322usize, 0x7c3aedu32)

    // epoch_secret
    draw_box(rgba, w, h, 974usize, 324usize, 581usize, 50usize, 3usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1020usize, 342usize, 2usize, "EPOCH_SECRET = EXPAND(EPOCH, GROUPCONTEXT)", 0x22d3eeu32)
    draw_arrow_down(rgba, w, h, 1264usize, 374usize, 404usize, 0x22d3eeu32)

    // 6-way fan-out grid (2x3)
    let klabels = [
      "SENDER_DATA", "ENCRYPTION", "CONFIRM_KEY",
      "EXPORTER", "MEMBERSHIP", "INIT_SECRET_N"
    ]
    let kbrds = [0x38bdf8u32, 0x22d3eeu32, 0xa855f7u32, 0x7c3aedu32, 0x2563ebu32, 0x38bdf8u32]
    if klabels.len() < 6usize || kbrds.len() < 6usize { return false }
    for ki in 0usize..6usize {
      let col: usize = ki % 3usize
      let row: usize = ki / 3usize
      let bx: usize = 974usize + col * 198usize
      let by: usize = 406usize + row * 56usize
      draw_box(rgba, w, h, bx, by, 184usize, 44usize, 2usize, 0x101830u32, kbrds[ki])
      draw_text(rgba, w, h, bx + 12usize, by + 15usize, 2usize, klabels[ki], 0xe2e8f0u32)
    }

    // Confirmation Tag & Interim Transcript box
    draw_box(rgba, w, h, 974usize, 524usize, 581usize, 48usize, 2usize, 0x1a1033u32, 0xa855f7u32)
    draw_text(rgba, w, h, 994usize, 541usize, 2usize, "CONFIRM_TAG = HMAC-SHA256(CONFIRM_KEY, THASH)", 0xa855f7u32)

    // =========================================================================
    // Panel 3 (Bottom-Left, 24..934, 608..880): Secret-Tree Ratchet & AEAD
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 608usize, 910usize, 272usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 624usize, 2usize, "PER-MEMBER SECRET-TREE RATCHET + RFC 8439 CHACHA20-POLY1305 AEAD", 0x22d3eeu32)

    draw_box(rgba, w, h, 44usize, 662usize, 200usize, 68usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 58usize, 678usize, 2usize, "ENCRYPTION", 0x38bdf8u32)
    draw_text(rgba, w, h, 58usize, 700usize, 2usize, "SECRET ROOT", 0xe2e8f0u32)
    draw_arrow_right(rgba, w, h, 244usize, 286usize, 696usize, 0x38bdf8u32)

    draw_box(rgba, w, h, 288usize, 662usize, 200usize, 68usize, 2usize, 0x181538u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 302usize, 678usize, 2usize, "LEAF SECRET", 0xa855f7u32)
    draw_text(rgba, w, h, 302usize, 700usize, 2usize, "TREE L/R WALK", 0xe2e8f0u32)
    draw_arrow_right(rgba, w, h, 488usize, 530usize, 696usize, 0xa855f7u32)

    draw_box(rgba, w, h, 532usize, 662usize, 180usize, 68usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 546usize, 678usize, 2usize, "APP RATCHET", 0x22d3eeu32)
    draw_text(rgba, w, h, 546usize, 700usize, 2usize, "GEN 0..N", 0xe2e8f0u32)
    draw_arrow_right(rgba, w, h, 712usize, 750usize, 696usize, 0x22d3eeu32)

    draw_box(rgba, w, h, 752usize, 662usize, 162usize, 68usize, 2usize, 0x0a2924u32, 0x10b981u32)
    draw_text(rgba, w, h, 766usize, 678usize, 2usize, "AEAD SEAL", 0x10b981u32)
    draw_text(rgba, w, h, 766usize, 700usize, 2usize, "POLY1305 16B", 0xe2e8f0u32)

    // Reuse guard & forward secrecy detail strip
    draw_box(rgba, w, h, 44usize, 752usize, 870usize, 108usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 768usize, 2usize, "NONCE = EXPAND(SEC_G, NONCE, GEN) XOR REUSE_GUARD (4B)", 0x38bdf8u32)
    draw_text(rgba, w, h, 60usize, 796usize, 2usize, "KEY   = EXPAND(SEC_G, KEY, GEN) | NEXT = EXPAND(SECRET)", 0xa855f7u32)
    draw_text(rgba, w, h, 60usize, 824usize, 2usize, "REPLAY GUARD: 64-BIT LEAF GEN MASK -> ERR_REUSED_GEN", 0x22d3eeu32)

    // =========================================================================
    // Panel 4 (Bottom-Right, 954..1576, 608..880): Fail-Closed Matrix
    // =========================================================================
    draw_box(rgba, w, h, 954usize, 608usize, 622usize, 272usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 974usize, 624usize, 2usize, "FAIL-CLOSED MATRIX (RC=1, STDOUT=0 B)", 0xa855f7u32)

    let gates = [
      "1. BAD CONFIRM TAG  -> ERR_BAD_CONFIRM_TAG",
      "2. STALE EPOCH      -> ERR_STALE_EPOCH",
      "3. BAD POLY1305 TAG -> ERR_BAD_AEAD_TAG",
      "4. REUSED GEN       -> ERR_REUSED_GEN",
      "5. BAD LEAF / NODE  -> ERR_INVALID_NODE",
      "6. TRUNCATED FRAME  -> ERR_TRUNCATED",
      "7. CORRUPT / IO     -> ERR_BAD_FRAME / IO"
    ]
    if gates.len() < 7usize { return false }
    for gi in 0usize..7usize {
      let gy: usize = 658usize + gi * 30usize
      fill_rect(rgba, w, h, 974usize, gy + 2usize, 10usize, 12usize, 0x22d3eeu32)
      draw_text(rgba, w, h, 994usize, gy, 2usize, gates[gi], 0xe2e8f0u32)
    }

    // Encode RGBA8 DEFLATE PNG and write to path
    let mut png = alloc<u8>(2097152usize) in pr
    let psz: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if psz <= 0i64 { return false }
    write_file_all(path, plen, png, psz as usize)
  }
}

// ============================================================================
// 12. CLI Entrypoint (Zero Unsafe, Fail-Closed rc=1 / rc=2, NO_COLOR)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(1024usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_mls - Pure-Phase RFC 9420 MLS Group Key-Agreement & Encrypted Messaging Engine")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_mls selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_mls demo [--dump <path>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_mls verify-transcript <path> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_mls bench [--sessions <N>] [--jobs <1|15>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_mls render-png <out.png> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
  }
}

fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count() as usize
    let mut no_color: bool = env_no_color_set()
    for i in 1usize..n_args {
      if arg_is(i, "--no-color") { no_color = true }
    }
    if n_args < 2usize || arg_is(1usize, "--help") || arg_is(1usize, "-h") {
      print_help(no_color)
      return 0i32
    }

    let mut ob = alloc<u8>(512usize) in mr
    let mut pbuf = alloc<u8>(1024usize) in mr
    let mut v = alloc<u64>(1usize) in mr

    if arg_is(1usize, "selftest") {
      for i in 2usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_FRAME, "unknown flag"); return 2i32 }
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 20i32 {
        emit_err_msg(ERR_BAD_FRAME, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 20/20 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "demo") {
      let mut dump_i: usize = 0usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump") && i + 1usize < n_args { dump_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_FRAME, "unknown flag"); return 2i32 }
      }
      let mut wire = alloc<u8>(MAX_WIRE) in mr
      let mut bdig = alloc<u64>(1usize) in mr
      let mut stats = alloc<u64>(4usize) in mr
      let wlen: usize = build_demo_transcript(42u64, wire, bdig)
      let rc: i32 = verify_transcript_bytes(wire, wlen, stats)
      if rc != MLS_OK { emit_err_msg(rc, "demo verification failed"); return 1i32 }
      if dump_i > 0usize {
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, wire, wlen) { emit_err_msg(ERR_IO, "cannot write transcript"); return 1i32 }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS epochs=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " commits=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " msgs=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " wire_bytes=")
      p = append_u64_dec(ob, p, wlen as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "verify-transcript") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_FRAME, "missing transcript path"); return 2i32 }
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_FRAME, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      let mut wire = alloc<u8>(MAX_WIRE) in mr
      let fsz: i64 = read_file_all(pbuf, pl, wire, MAX_WIRE)
      if fsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read transcript"); return 1i32 }
      let mut stats = alloc<u64>(4usize) in mr
      let rc: i32 = verify_transcript_bytes(wire, fsz as usize, stats)
      if rc != MLS_OK { emit_err_msg(rc, "transcript rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-transcript OK epochs=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " commits=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " msgs=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "render-png") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_FRAME, "missing PNG path"); return 2i32 }
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_FRAME, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      if !render_mls_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "bench") {
      let mut n_sessions: usize = 480usize
      let mut jobs: usize = 1usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--sessions") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_FRAME, "bad --sessions"); return 2i32 }
          n_sessions = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_FRAME, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { emit_err_msg(ERR_BAD_FRAME, "unknown flag"); return 2i32 }
      }
      let n_shards: usize = 60usize
      let mut s_dig = alloc<u64>(n_shards) in mr
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        for s in 0usize..n_shards {
          let s0: usize = (s * n_sessions) / n_shards
          let s1: usize = ((s + 1usize) * n_sessions) / n_shards
          s_dig[s] = run_bench_shard(s, s0, s1)
        }
      } else {
        run_bench_par(n_sessions, n_shards, s_dig)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      for s in 0usize..n_shards { d = fnv1a_u64(d, s_dig[s]) }
      let el_ns: u64 = t1 - t0
      let mut p: usize = append_str(ob, 0usize, "bench sessions=")
      p = append_u64_dec(ob, p, n_sessions as u64)
      p = append_str(ob, p, " jobs=")
      p = append_u64_dec(ob, p, jobs as u64)
      p = append_str(ob, p, " inner_ms=")
      p = append_u64_dec(ob, p, el_ns / 1000000u64)
      p = append_str(ob, p, ".")
      let frac: u64 = (el_ns % 1000000u64) / 10000u64
      if frac < 10u64 { p = append_str(ob, p, "0") }
      p = append_u64_dec(ob, p, frac)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    emit_err_msg(ERR_BAD_FRAME, "unknown command")
    2i32
  }
}
