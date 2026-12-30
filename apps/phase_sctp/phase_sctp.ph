// phase_sctp.ph - Pure-Phase Zero-Unsafe RFC 9260 SCTP Multi-Stream Engine
// 12-byte common header + CRC-32C (Castagnoli 0x82F63B78) slicing-by-4
// checksum verification & 4-byte padded chunk TLV framing,
// Full 4-way association handshake (INIT -> INIT-ACK with HMAC-SHA256 state
// cookie -> COOKIE-ECHO -> COOKIE-ACK) defending against blind SYN floods,
// Multi-stream ordered & unordered DATA delivery (TSN + SID + SSN, head-of-line
// isolation across independent streams), SACK with cumulative TSN ack +
// gap-ack blocks + duplicate TSNs, HEARTBEAT/HEARTBEAT-ACK, SHUTDOWN state
// machine, RFC 9260 cwnd/ssthresh congestion control, 15-core par for
// multi-association batching, and 1600x900 RGBA8 DEFLATE Phase Quantum PNG.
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

const SCTP_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_BUNDLE: i32 = -2i32
const ERR_TRUNCATED: i32 = -3i32
const ERR_BAD_CRC32C: i32 = -4i32
const ERR_BAD_COOKIE: i32 = -5i32
const ERR_ZERO_VTAG: i32 = -6i32
const ERR_BAD_CHUNK_LEN: i32 = -7i32
const ERR_SACK_OVERFLOW: i32 = -8i32
const ERR_BAD_STATE: i32 = -9i32

// RFC 9260 Chunk Types
const CHUNK_DATA: u8 = 0u8
const CHUNK_INIT: u8 = 1u8
const CHUNK_INIT_ACK: u8 = 2u8
const CHUNK_SACK: u8 = 3u8
const CHUNK_HEARTBEAT: u8 = 4u8
const CHUNK_HEARTBEAT_ACK: u8 = 5u8
const CHUNK_SHUTDOWN: u8 = 7u8
const CHUNK_SHUTDOWN_ACK: u8 = 8u8
const CHUNK_COOKIE_ECHO: u8 = 10u8
const CHUNK_COOKIE_ACK: u8 = 11u8
const CHUNK_SHUTDOWN_COMPLETE: u8 = 14u8

// DATA Chunk Flags
const DATA_FLAG_E: u8 = 1u8
const DATA_FLAG_B: u8 = 2u8
const DATA_FLAG_U: u8 = 4u8

// TLV Parameter Types
const PARAM_HEARTBEAT_INFO: u16 = 0x0001u16
const PARAM_STATE_COOKIE: u16 = 0x0007u16

// Association States (RFC 9260 Section 4)
const ST_CLOSED: u8 = 0u8
const ST_COOKIE_WAIT: u8 = 1u8
const ST_COOKIE_ECHOED: u8 = 2u8
const ST_ESTABLISHED: u8 = 3u8
const ST_SHUTDOWN_SENT: u8 = 4u8
const ST_SHUTDOWN_RECEIVED: u8 = 5u8
const ST_SHUTDOWN_ACK_SENT: u8 = 6u8

const MAX_STREAMS: usize = 8usize
const MAX_SACK_GAPS: usize = 32usize
const MAX_SACK_DUPS: usize = 32usize
const REORDER_WIN: usize = 64usize
const SCTP_MTU: u32 = 1200u32
const COOKIE_LEN: usize = 64usize
const MAX_WIRE: usize = 32768usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_BUNDLE", "ERR_TRUNCATED", "ERR_BAD_CRC32C",
    "ERR_BAD_COOKIE", "ERR_ZERO_VTAG", "ERR_BAD_CHUNK_LEN",
    "ERR_SACK_OVERFLOW", "ERR_BAD_STATE"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 9i32 { return names[idx as usize] }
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
  h = wrapping_mul(h ^ (v & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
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
  let ds: &mut [u8] = &mut dst[doff..(doff + len)]
  let ss: &[u8] = &src[soff..(soff + len)]
  if ds.len() < len || ss.len() < len { return }
  copy_slice(ds, ss, len)
}

fn zero_slice(dst: &mut [u8], len: usize) -> ()
  requires dst.len() >= len
{
  for i in 0usize..len {
    dst[i] = 0u8
  }
}

fn r16be(b: &[u8], o: usize) -> u16
  requires b.len() >= o + 2usize
{
  (((b[o] as u16) << 8u16) | (b[o + 1usize] as u16))
}

fn read_u16_be(b: &[u8], o: usize) -> u16 {
  if o > b.len || 2usize > b.len - o || b.len() < o + 2usize { return 0u16 }
  r16be(b, o)
}

fn w16be(b: &mut [u8], o: usize, v: u16) -> ()
  requires b.len() >= o + 2usize
{
  b[o] = ((v >> 8u16) & 255u16) as u8
  b[o + 1usize] = (v & 255u16) as u8
}

fn write_u16_be(b: &mut [u8], o: usize, v: u16) -> () {
  if o > b.len || 2usize > b.len - o || b.len() < o + 2usize { return }
  w16be(b, o, v)
}

fn r32be(b: &[u8], o: usize) -> u32
  requires b.len() >= o + 4usize
{
  (((b[o] as u32) << 24u32) | ((b[o + 1usize] as u32) << 16u32) |
   ((b[o + 2usize] as u32) << 8u32) | (b[o + 3usize] as u32))
}

fn read_u32_be(b: &[u8], o: usize) -> u32 {
  if o > b.len || 4usize > b.len - o || b.len() < o + 4usize { return 0u32 }
  r32be(b, o)
}

fn w32be(b: &mut [u8], o: usize, v: u32) -> ()
  requires b.len() >= o + 4usize
{
  b[o] = ((v >> 24u32) & 255u32) as u8
  b[o + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 3usize] = (v & 255u32) as u8
}

fn write_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o || b.len() < o + 4usize { return }
  w32be(b, o, v)
}

fn r32le(b: &[u8], o: usize) -> u32
  requires b.len() >= o + 4usize
{
  ((b[o] as u32) | ((b[o + 1usize] as u32) << 8u32) |
   ((b[o + 2usize] as u32) << 16u32) | ((b[o + 3usize] as u32) << 24u32))
}

fn read_u32_le(b: &[u8], o: usize) -> u32 {
  if o > b.len || 4usize > b.len - o || b.len() < o + 4usize { return 0u32 }
  r32le(b, o)
}

fn w32le(b: &mut [u8], o: usize, v: u32) -> ()
  requires b.len() >= o + 4usize
{
  b[o] = (v & 255u32) as u8
  b[o + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u32_le(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o || b.len() < o + 4usize { return }
  w32le(b, o, v)
}

fn append_str(buf: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n && p < buf.len {
    buf[p] = str_byte(s, i)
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
    while n > 0usize && p < buf.len {
      n = n - 1usize
      buf[p] = tmp[n]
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
  while i < n && i < dst.len {
    let hi: i32 = parse_hex_val(str_byte(hx, i * 2usize))
    let lo: i32 = parse_hex_val(str_byte(hx, i * 2usize + 1usize))
    if hi < 0i32 || lo < 0i32 { return 0usize }
    dst[i] = ((hi << 4i32) | lo) as u8
    i = i + 1usize
  }
  i
}

fn append_hex_u64(buf: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 16usize && p < buf.len {
    let sh: u64 = (60usize - i * 4usize) as u64
    buf[p] = hex_nibble(((v >> sh) & 15u64) as u8)
    p = p + 1usize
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
    let n: i64 = cli_arg_bytes(idx as i64, b)
    if n < 0i64 || (n as usize) != s.len() { return false }
    let mut i: usize = 0usize
    while i < s.len() {
      if b[i] != str_byte(s, i) { return false }
      i = i + 1usize
    }
    true
  }
}

fn arg_get(idx: usize, dst: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as i64, dst)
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
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, esc_body)
    }
    copy_bytes(ob, p, line, 0usize, len)
    p = p + len
    if !no_color {
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, "[0m")
    }
    ob[p] = 10u8; p = p + 1usize
    let _ = write_stdout_bytes(&ob[0usize..p])
  }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region _r {
    let mut eb = alloc<u8>(256usize) in _r
    let mut p: usize = append_str(eb, 0usize, "error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _ = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, out: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > 1000usize || plen > path.len() { return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let fsz: i64 = lseek_fd(fd, 0i64, seek_end())
  if fsz <= 0i64 || (fsz as usize) > max_len || (fsz as usize) > out.len() {
    let _ = close_fd(fd)
    return -1i64
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _ = close_fd(fd)
    return -1i64
  }
  let mut total: usize = 0usize
  let need: usize = fsz as usize
  while total < need && need <= out.len() {
    let n: i64 = read_fd_range(fd, &mut out[total..need], need - total)
    if n <= 0i64 {
      let _ = close_fd(fd)
      return -1i64
    }
    total = total + (n as usize)
  }
  let _ = close_fd(fd)
  total as i64
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> bool {
  if plen == 0usize || plen > 1000usize || plen > path.len() || dlen > data.len() { return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut total: usize = 0usize
  while total < dlen && dlen <= data.len() {
    let n: i64 = write_fd_range(fd, &data[total..dlen], dlen - total)
    if n <= 0i64 {
      let _ = close_fd(fd)
      return false
    }
    total = total + (n as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. CRC-32C (Castagnoli 0x82F63B78) Slicing-by-8 & IEEE CRC-32 (PNG)
// ============================================================================

fn crc32c_init_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 2048usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 0x82F63B78u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
  for i in 0usize..256usize {
    let mut c: u32 = tbl[i]
    c = (c >> 8u32) ^ tbl[(c & 255u32) as usize]; tbl[256usize + i] = c
    c = (c >> 8u32) ^ tbl[(c & 255u32) as usize]; tbl[512usize + i] = c
    c = (c >> 8u32) ^ tbl[(c & 255u32) as usize]; tbl[768usize + i] = c
    c = (c >> 8u32) ^ tbl[(c & 255u32) as usize]; tbl[1024usize + i] = c
    c = (c >> 8u32) ^ tbl[(c & 255u32) as usize]; tbl[1280usize + i] = c
    c = (c >> 8u32) ^ tbl[(c & 255u32) as usize]; tbl[1536usize + i] = c
    c = (c >> 8u32) ^ tbl[(c & 255u32) as usize]; tbl[1792usize + i] = c
  }
}

fn crc32c_update_s8(crc_in: u32, tbl: &[u32], buf: &[u8], len: usize) -> u32
  requires tbl.len() >= 2048usize && buf.len() >= len
{
  let mut crc: u32 = crc_in
  let mut i: usize = 0usize
  while i + 8usize <= len {
    let w0: u32 = (buf[i] as u32) | ((buf[i + 1usize] as u32) << 8u32) |
                  ((buf[i + 2usize] as u32) << 16u32) | ((buf[i + 3usize] as u32) << 24u32)
    let w1: u32 = (buf[i + 4usize] as u32) | ((buf[i + 5usize] as u32) << 8u32) |
                  ((buf[i + 6usize] as u32) << 16u32) | ((buf[i + 7usize] as u32) << 24u32)
    let d: u32 = crc ^ w0
    crc = tbl[1792usize + ((d & 255u32) as usize)] ^
          tbl[1536usize + (((d >> 8u32) & 255u32) as usize)] ^
          tbl[1280usize + (((d >> 16u32) & 255u32) as usize)] ^
          tbl[1024usize + (((d >> 24u32) & 255u32) as usize)] ^
          tbl[768usize + ((w1 & 255u32) as usize)] ^
          tbl[512usize + (((w1 >> 8u32) & 255u32) as usize)] ^
          tbl[256usize + (((w1 >> 16u32) & 255u32) as usize)] ^
          tbl[((w1 >> 24u32) & 255u32) as usize]
    i = i + 8usize
  }
  if i + 4usize <= len {
    let w: u32 = (buf[i] as u32) | ((buf[i + 1usize] as u32) << 8u32) |
                 ((buf[i + 2usize] as u32) << 16u32) | ((buf[i + 3usize] as u32) << 24u32)
    let d: u32 = crc ^ w
    crc = tbl[768usize + ((d & 255u32) as usize)] ^
          tbl[512usize + (((d >> 8u32) & 255u32) as usize)] ^
          tbl[256usize + (((d >> 16u32) & 255u32) as usize)] ^
          tbl[((d >> 24u32) & 255u32) as usize]
    i = i + 4usize
  }
  while i < len {
    crc = tbl[((crc ^ (buf[i] as u32)) & 255u32) as usize] ^ (crc >> 8u32)
    i = i + 1usize
  }
  crc
}

fn crc32c_buf(tbl: &[u32], buf: &[u8], len: usize) -> u32
  requires tbl.len() >= 2048usize && buf.len() >= len
{
  crc32c_update_s8(0xFFFFFFFFu32, tbl, buf, len) ^ 0xFFFFFFFFu32
}

// Compute RFC 9260 SCTP packet CRC-32C with bytes [8..12] treated as 0x00000000
fn sctp_packet_crc32c(tbl: &[u32], pkt: &[u8], len: usize) -> u32
  requires tbl.len() >= 2048usize && pkt.len() >= len && len >= 12usize
{
  let w0: u32 = (pkt[0usize] as u32) | ((pkt[1usize] as u32) << 8u32) |
                ((pkt[2usize] as u32) << 16u32) | ((pkt[3usize] as u32) << 24u32)
  let w1: u32 = (pkt[4usize] as u32) | ((pkt[5usize] as u32) << 8u32) |
                ((pkt[6usize] as u32) << 16u32) | ((pkt[7usize] as u32) << 24u32)
  let d0: u32 = 0xFFFFFFFFu32 ^ w0
  let mut crc: u32 =
        tbl[1792usize + ((d0 & 255u32) as usize)] ^
        tbl[1536usize + (((d0 >> 8u32) & 255u32) as usize)] ^
        tbl[1280usize + (((d0 >> 16u32) & 255u32) as usize)] ^
        tbl[1024usize + (((d0 >> 24u32) & 255u32) as usize)] ^
        tbl[768usize + ((w1 & 255u32) as usize)] ^
        tbl[512usize + (((w1 >> 8u32) & 255u32) as usize)] ^
        tbl[256usize + (((w1 >> 16u32) & 255u32) as usize)] ^
        tbl[((w1 >> 24u32) & 255u32) as usize]
  // Feed 4 zero bytes via slicing-by-4 (d = crc ^ 0 = crc)
  crc = tbl[768usize + ((crc & 255u32) as usize)] ^
        tbl[512usize + (((crc >> 8u32) & 255u32) as usize)] ^
        tbl[256usize + (((crc >> 16u32) & 255u32) as usize)] ^
        tbl[((crc >> 24u32) & 255u32) as usize]
  if len > 12usize {
    let ps: &[u8] = &pkt[12usize..len]
    if ps.len() >= len - 12usize {
      crc = crc32c_update_s8(crc, tbl, ps, len - 12usize)
    }
  }
  crc ^ 0xFFFFFFFFu32
}

// IEEE CRC-32 for PNG chunk integrity
fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  region cr {
    let mut tbl = alloc<u32>(256usize) in cr
    for i in 0usize..256usize {
      let mut c: u32 = i as u32
      for _b in 0usize..8usize {
        if (c & 1u32) != 0u32 { c = 0xEDB88320u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
      }
      tbl[i] = c
    }
    let mut crc: u32 = 0xFFFFFFFFu32
    for i in 0usize..len {
      crc = tbl[((crc ^ (buf[i] as u32)) & 255u32) as usize] ^ (crc >> 8u32)
    }
    crc ^ 0xFFFFFFFFu32
  }
}

// ============================================================================
// 4. FIPS 180-4 SHA-256 & RFC 2104 / 4231 HMAC-SHA256 (Stateless Cookie MAC)
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn sha256_init_k(k: &mut [u32]) -> ()
  requires k.len() >= 64usize
{
  let ks = [
    0x428a2f98u32, 0x71374491u32, 0xb5c0fbcfu32, 0xe9b5dba5u32,
    0x3956c25bu32, 0x59f111f1u32, 0x923f82a4u32, 0xab1c5ed5u32,
    0xd807aa98u32, 0x12835b01u32, 0x243185beu32, 0x550c7dc3u32,
    0x72be5d74u32, 0x80deb1feu32, 0x9bdc06a7u32, 0xc19bf174u32,
    0xe49b69c1u32, 0xefbe4786u32, 0x0fc19dc6u32, 0x240ca1ccu32,
    0x2de92c6fu32, 0x4a7484aau32, 0x5cb0a9dcu32, 0x76f988dau32,
    0x983e5152u32, 0xa831c66du32, 0xb00327c8u32, 0xbf597fc7u32,
    0xc6e00bf3u32, 0xd5a79147u32, 0x06ca6351u32, 0x14292967u32,
    0x27b70a85u32, 0x2e1b2138u32, 0x4d2c6dfcu32, 0x53380d13u32,
    0x650a7354u32, 0x766a0abbu32, 0x81c2c92eu32, 0x92722c85u32,
    0xa2bfe8a1u32, 0xa81a664bu32, 0xc24b8b70u32, 0xc76c51a3u32,
    0xd192e819u32, 0xd6990624u32, 0xf40e3585u32, 0x106aa070u32,
    0x19a4c116u32, 0x1e376c08u32, 0x2748774cu32, 0x34b0bcb5u32,
    0x391c0cb3u32, 0x4ed8aa4au32, 0x5b9cca4fu32, 0x682e6ff3u32,
    0x748f82eeu32, 0x78a5636fu32, 0x84c87814u32, 0x8cc70208u32,
    0x90befffau32, 0xa4506cebu32, 0xbef9a3f7u32, 0xc67178f2u32
  ]
  for i in 0usize..64usize { k[i] = ks[i] }
}

fn sha256_compress_w(st: &mut [u32], k: &[u32], w: &mut [u32]) -> ()
  requires st.len() >= 8usize && k.len() >= 64usize && w.len() >= 64usize
{
  let mut w0: u32 = w[0usize]
  let mut w1: u32 = w[1usize]
  let mut w2: u32 = w[2usize]
  let mut w3: u32 = w[3usize]
  let mut w4: u32 = w[4usize]
  let mut w5: u32 = w[5usize]
  let mut w6: u32 = w[6usize]
  let mut w7: u32 = w[7usize]
  let mut w8: u32 = w[8usize]
  let mut w9: u32 = w[9usize]
  let mut w10: u32 = w[10usize]
  let mut w11: u32 = w[11usize]
  let mut w12: u32 = w[12usize]
  let mut w13: u32 = w[13usize]
  let mut w14: u32 = w[14usize]
  let mut w15: u32 = w[15usize]

  let mut a: u32 = st[0usize]
  let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]
  let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]
  let mut f: u32 = st[5usize]
  let mut g: u32 = st[6usize]
  let mut h: u32 = st[7usize]

  // Rounds 0..15 (no message schedule expansion)
  let mut t1: u32 = 0u32
  let mut t2: u32 = 0u32
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x428a2f98u32), w0); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x71374491u32), w1); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xb5c0fbcfu32), w2); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xe9b5dba5u32), w3); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x3956c25bu32), w4); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x59f111f1u32), w5); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x923f82a4u32), w6); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xab1c5ed5u32), w7); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xd807aa98u32), w8); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x12835b01u32), w9); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x243185beu32), w10); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x550c7dc3u32), w11); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x72be5d74u32), w12); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x80deb1feu32), w13); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x9bdc06a7u32), w14); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xc19bf174u32), w15); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)

  // Rounds 16..31 (rolling 16-word schedule in locals, inline K constants)
  w0  = wrapping_add(wrapping_add(wrapping_add(w0, rotr32(w1,  7u32) ^ rotr32(w1,  18u32) ^ (w1  >> 3u32)), w9), rotr32(w14, 17u32) ^ rotr32(w14, 19u32) ^ (w14 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xe49b69c1u32), w0);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w1  = wrapping_add(wrapping_add(wrapping_add(w1, rotr32(w2,  7u32) ^ rotr32(w2,  18u32) ^ (w2  >> 3u32)), w10), rotr32(w15, 17u32) ^ rotr32(w15, 19u32) ^ (w15 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xefbe4786u32), w1);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w2  = wrapping_add(wrapping_add(wrapping_add(w2, rotr32(w3,  7u32) ^ rotr32(w3,  18u32) ^ (w3  >> 3u32)), w11), rotr32(w0,  17u32) ^ rotr32(w0,  19u32) ^ (w0  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x0fc19dc6u32), w2);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w3  = wrapping_add(wrapping_add(wrapping_add(w3, rotr32(w4,  7u32) ^ rotr32(w4,  18u32) ^ (w4  >> 3u32)), w12), rotr32(w1,  17u32) ^ rotr32(w1,  19u32) ^ (w1  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x240ca1ccu32), w3);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w4  = wrapping_add(wrapping_add(wrapping_add(w4, rotr32(w5,  7u32) ^ rotr32(w5,  18u32) ^ (w5  >> 3u32)), w13), rotr32(w2,  17u32) ^ rotr32(w2,  19u32) ^ (w2  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x2de92c6fu32), w4);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w5  = wrapping_add(wrapping_add(wrapping_add(w5, rotr32(w6,  7u32) ^ rotr32(w6,  18u32) ^ (w6  >> 3u32)), w14), rotr32(w3,  17u32) ^ rotr32(w3,  19u32) ^ (w3  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x4a7484aau32), w5);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w6  = wrapping_add(wrapping_add(wrapping_add(w6, rotr32(w7,  7u32) ^ rotr32(w7,  18u32) ^ (w7  >> 3u32)), w15), rotr32(w4,  17u32) ^ rotr32(w4,  19u32) ^ (w4  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x5cb0a9dcu32), w6);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w7  = wrapping_add(wrapping_add(wrapping_add(w7, rotr32(w8,  7u32) ^ rotr32(w8,  18u32) ^ (w8  >> 3u32)), w0), rotr32(w5,  17u32) ^ rotr32(w5,  19u32) ^ (w5  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x76f988dau32), w7);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w8  = wrapping_add(wrapping_add(wrapping_add(w8, rotr32(w9,  7u32) ^ rotr32(w9,  18u32) ^ (w9  >> 3u32)), w1), rotr32(w6,  17u32) ^ rotr32(w6,  19u32) ^ (w6  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x983e5152u32), w8);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w9  = wrapping_add(wrapping_add(wrapping_add(w9, rotr32(w10, 7u32) ^ rotr32(w10, 18u32) ^ (w10 >> 3u32)), w2), rotr32(w7,  17u32) ^ rotr32(w7,  19u32) ^ (w7  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xa831c66du32), w9);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, rotr32(w11, 7u32) ^ rotr32(w11, 18u32) ^ (w11 >> 3u32)), w3), rotr32(w8,  17u32) ^ rotr32(w8,  19u32) ^ (w8  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xb00327c8u32), w10); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, rotr32(w12, 7u32) ^ rotr32(w12, 18u32) ^ (w12 >> 3u32)), w4), rotr32(w9,  17u32) ^ rotr32(w9,  19u32) ^ (w9  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xbf597fc7u32), w11); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, rotr32(w13, 7u32) ^ rotr32(w13, 18u32) ^ (w13 >> 3u32)), w5), rotr32(w10, 17u32) ^ rotr32(w10, 19u32) ^ (w10 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xc6e00bf3u32), w12); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, rotr32(w14, 7u32) ^ rotr32(w14, 18u32) ^ (w14 >> 3u32)), w6), rotr32(w11, 17u32) ^ rotr32(w11, 19u32) ^ (w11 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xd5a79147u32), w13); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32)), w7), rotr32(w12, 17u32) ^ rotr32(w12, 19u32) ^ (w12 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x06ca6351u32), w14); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, rotr32(w0,  7u32) ^ rotr32(w0,  18u32) ^ (w0  >> 3u32)), w8), rotr32(w13, 17u32) ^ rotr32(w13, 19u32) ^ (w13 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x14292967u32), w15); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)

  // Rounds 32..47
  w0  = wrapping_add(wrapping_add(wrapping_add(w0, rotr32(w1,  7u32) ^ rotr32(w1,  18u32) ^ (w1  >> 3u32)), w9), rotr32(w14, 17u32) ^ rotr32(w14, 19u32) ^ (w14 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x27b70a85u32), w0);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w1  = wrapping_add(wrapping_add(wrapping_add(w1, rotr32(w2,  7u32) ^ rotr32(w2,  18u32) ^ (w2  >> 3u32)), w10), rotr32(w15, 17u32) ^ rotr32(w15, 19u32) ^ (w15 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x2e1b2138u32), w1);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w2  = wrapping_add(wrapping_add(wrapping_add(w2, rotr32(w3,  7u32) ^ rotr32(w3,  18u32) ^ (w3  >> 3u32)), w11), rotr32(w0,  17u32) ^ rotr32(w0,  19u32) ^ (w0  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x4d2c6dfcu32), w2);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w3  = wrapping_add(wrapping_add(wrapping_add(w3, rotr32(w4,  7u32) ^ rotr32(w4,  18u32) ^ (w4  >> 3u32)), w12), rotr32(w1,  17u32) ^ rotr32(w1,  19u32) ^ (w1  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x53380d13u32), w3);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w4  = wrapping_add(wrapping_add(wrapping_add(w4, rotr32(w5,  7u32) ^ rotr32(w5,  18u32) ^ (w5  >> 3u32)), w13), rotr32(w2,  17u32) ^ rotr32(w2,  19u32) ^ (w2  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x650a7354u32), w4);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w5  = wrapping_add(wrapping_add(wrapping_add(w5, rotr32(w6,  7u32) ^ rotr32(w6,  18u32) ^ (w6  >> 3u32)), w14), rotr32(w3,  17u32) ^ rotr32(w3,  19u32) ^ (w3  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x766a0abbu32), w5);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w6  = wrapping_add(wrapping_add(wrapping_add(w6, rotr32(w7,  7u32) ^ rotr32(w7,  18u32) ^ (w7  >> 3u32)), w15), rotr32(w4,  17u32) ^ rotr32(w4,  19u32) ^ (w4  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x81c2c92eu32), w6);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w7  = wrapping_add(wrapping_add(wrapping_add(w7, rotr32(w8,  7u32) ^ rotr32(w8,  18u32) ^ (w8  >> 3u32)), w0), rotr32(w5,  17u32) ^ rotr32(w5,  19u32) ^ (w5  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x92722c85u32), w7);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w8  = wrapping_add(wrapping_add(wrapping_add(w8, rotr32(w9,  7u32) ^ rotr32(w9,  18u32) ^ (w9  >> 3u32)), w1), rotr32(w6,  17u32) ^ rotr32(w6,  19u32) ^ (w6  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xa2bfe8a1u32), w8);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w9  = wrapping_add(wrapping_add(wrapping_add(w9, rotr32(w10, 7u32) ^ rotr32(w10, 18u32) ^ (w10 >> 3u32)), w2), rotr32(w7,  17u32) ^ rotr32(w7,  19u32) ^ (w7  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xa81a664bu32), w9);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, rotr32(w11, 7u32) ^ rotr32(w11, 18u32) ^ (w11 >> 3u32)), w3), rotr32(w8,  17u32) ^ rotr32(w8,  19u32) ^ (w8  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xc24b8b70u32), w10); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, rotr32(w12, 7u32) ^ rotr32(w12, 18u32) ^ (w12 >> 3u32)), w4), rotr32(w9,  17u32) ^ rotr32(w9,  19u32) ^ (w9  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xc76c51a3u32), w11); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, rotr32(w13, 7u32) ^ rotr32(w13, 18u32) ^ (w13 >> 3u32)), w5), rotr32(w10, 17u32) ^ rotr32(w10, 19u32) ^ (w10 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xd192e819u32), w12); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, rotr32(w14, 7u32) ^ rotr32(w14, 18u32) ^ (w14 >> 3u32)), w6), rotr32(w11, 17u32) ^ rotr32(w11, 19u32) ^ (w11 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xd6990624u32), w13); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32)), w7), rotr32(w12, 17u32) ^ rotr32(w12, 19u32) ^ (w12 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xf40e3585u32), w14); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, rotr32(w0,  7u32) ^ rotr32(w0,  18u32) ^ (w0  >> 3u32)), w8), rotr32(w13, 17u32) ^ rotr32(w13, 19u32) ^ (w13 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x106aa070u32), w15); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)

  // Rounds 48..63
  w0  = wrapping_add(wrapping_add(wrapping_add(w0, rotr32(w1,  7u32) ^ rotr32(w1,  18u32) ^ (w1  >> 3u32)), w9), rotr32(w14, 17u32) ^ rotr32(w14, 19u32) ^ (w14 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x19a4c116u32), w0);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w1  = wrapping_add(wrapping_add(wrapping_add(w1, rotr32(w2,  7u32) ^ rotr32(w2,  18u32) ^ (w2  >> 3u32)), w10), rotr32(w15, 17u32) ^ rotr32(w15, 19u32) ^ (w15 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x1e376c08u32), w1);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w2  = wrapping_add(wrapping_add(wrapping_add(w2, rotr32(w3,  7u32) ^ rotr32(w3,  18u32) ^ (w3  >> 3u32)), w11), rotr32(w0,  17u32) ^ rotr32(w0,  19u32) ^ (w0  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x2748774cu32), w2);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w3  = wrapping_add(wrapping_add(wrapping_add(w3, rotr32(w4,  7u32) ^ rotr32(w4,  18u32) ^ (w4  >> 3u32)), w12), rotr32(w1,  17u32) ^ rotr32(w1,  19u32) ^ (w1  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x34b0bcb5u32), w3);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w4  = wrapping_add(wrapping_add(wrapping_add(w4, rotr32(w5,  7u32) ^ rotr32(w5,  18u32) ^ (w5  >> 3u32)), w13), rotr32(w2,  17u32) ^ rotr32(w2,  19u32) ^ (w2  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x391c0cb3u32), w4);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w5  = wrapping_add(wrapping_add(wrapping_add(w5, rotr32(w6,  7u32) ^ rotr32(w6,  18u32) ^ (w6  >> 3u32)), w14), rotr32(w3,  17u32) ^ rotr32(w3,  19u32) ^ (w3  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x4ed8aa4au32), w5);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w6  = wrapping_add(wrapping_add(wrapping_add(w6, rotr32(w7,  7u32) ^ rotr32(w7,  18u32) ^ (w7  >> 3u32)), w15), rotr32(w4,  17u32) ^ rotr32(w4,  19u32) ^ (w4  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x5b9cca4fu32), w6);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w7  = wrapping_add(wrapping_add(wrapping_add(w7, rotr32(w8,  7u32) ^ rotr32(w8,  18u32) ^ (w8  >> 3u32)), w0), rotr32(w5,  17u32) ^ rotr32(w5,  19u32) ^ (w5  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x682e6ff3u32), w7);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w8  = wrapping_add(wrapping_add(wrapping_add(w8, rotr32(w9,  7u32) ^ rotr32(w9,  18u32) ^ (w9  >> 3u32)), w1), rotr32(w6,  17u32) ^ rotr32(w6,  19u32) ^ (w6  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x748f82eeu32), w8);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w9  = wrapping_add(wrapping_add(wrapping_add(w9, rotr32(w10, 7u32) ^ rotr32(w10, 18u32) ^ (w10 >> 3u32)), w2), rotr32(w7,  17u32) ^ rotr32(w7,  19u32) ^ (w7  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x78a5636fu32), w9);  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, rotr32(w11, 7u32) ^ rotr32(w11, 18u32) ^ (w11 >> 3u32)), w3), rotr32(w8,  17u32) ^ rotr32(w8,  19u32) ^ (w8  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x84c87814u32), w10); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, rotr32(w12, 7u32) ^ rotr32(w12, 18u32) ^ (w12 >> 3u32)), w4), rotr32(w9,  17u32) ^ rotr32(w9,  19u32) ^ (w9  >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x8cc70208u32), w11); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, rotr32(w13, 7u32) ^ rotr32(w13, 18u32) ^ (w13 >> 3u32)), w5), rotr32(w10, 17u32) ^ rotr32(w10, 19u32) ^ (w10 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x90befffau32), w12); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, rotr32(w14, 7u32) ^ rotr32(w14, 18u32) ^ (w14 >> 3u32)), w6), rotr32(w11, 17u32) ^ rotr32(w11, 19u32) ^ (w11 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xa4506cebu32), w13); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32)), w7), rotr32(w12, 17u32) ^ rotr32(w12, 19u32) ^ (w12 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xbef9a3f7u32), w14); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, rotr32(w0,  7u32) ^ rotr32(w0,  18u32) ^ (w0  >> 3u32)), w8), rotr32(w13, 17u32) ^ rotr32(w13, 19u32) ^ (w13 >> 10u32)); t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xc67178f2u32), w15); t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b))); h = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  st[0usize] = wrapping_add(st[0usize], a)
  st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c)
  st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e)
  st[5usize] = wrapping_add(st[5usize], f)
  st[6usize] = wrapping_add(st[6usize], g)
  st[7usize] = wrapping_add(st[7usize], h)
}

fn sha256_compress(st: &mut [u32], blk: &[u8], k: &[u32], w: &mut [u32]) -> ()
  requires st.len() >= 8usize && blk.len() >= 64usize && k.len() >= 64usize && w.len() >= 64usize
{
  for i in 0usize..16usize {
    let o: usize = i * 4usize
    w[i] = ((blk[o] as u32) << 24u32) | ((blk[o + 1usize] as u32) << 16u32) |
           ((blk[o + 2usize] as u32) << 8u32) | (blk[o + 3usize] as u32)
  }
  sha256_compress_w(st, k, w)
}

fn sha256_init_iv(st: &mut [u32]) -> ()
  requires st.len() >= 8usize
{
  st[0usize] = 0x6a09e667u32; st[1usize] = 0xbb67ae85u32
  st[2usize] = 0x3c6ef372u32; st[3usize] = 0xa54ff53au32
  st[4usize] = 0x510e527fu32; st[5usize] = 0x9b05688cu32
  st[6usize] = 0x1f83d9abu32; st[7usize] = 0x5be0cd19u32
}

// Precompute HMAC-SHA256 ipad/opad midstates for a 16-byte secret (zero byte copies, zero helper calls)
fn hmac_sha256_init_16(secret: &[u8], k: &[u32], ipad_st: &mut [u32], opad_st: &mut [u32], w: &mut [u32]) -> ()
  requires secret.len() >= 16usize && k.len() >= 64usize && ipad_st.len() >= 8usize && opad_st.len() >= 8usize && w.len() >= 64usize
{
  let s0: u32 = ((secret[0usize] as u32) << 24u32) | ((secret[1usize] as u32) << 16u32) | ((secret[2usize] as u32) << 8u32) | (secret[3usize] as u32)
  let s1: u32 = ((secret[4usize] as u32) << 24u32) | ((secret[5usize] as u32) << 16u32) | ((secret[6usize] as u32) << 8u32) | (secret[7usize] as u32)
  let s2: u32 = ((secret[8usize] as u32) << 24u32) | ((secret[9usize] as u32) << 16u32) | ((secret[10usize] as u32) << 8u32) | (secret[11usize] as u32)
  let s3: u32 = ((secret[12usize] as u32) << 24u32) | ((secret[13usize] as u32) << 16u32) | ((secret[14usize] as u32) << 8u32) | (secret[15usize] as u32)

  ipad_st[0usize] = 0x6a09e667u32; ipad_st[1usize] = 0xbb67ae85u32
  ipad_st[2usize] = 0x3c6ef372u32; ipad_st[3usize] = 0xa54ff53au32
  ipad_st[4usize] = 0x510e527fu32; ipad_st[5usize] = 0x9b05688cu32
  ipad_st[6usize] = 0x1f83d9abu32; ipad_st[7usize] = 0x5be0cd19u32
  w[0usize] = s0 ^ 0x36363636u32; w[1usize] = s1 ^ 0x36363636u32
  w[2usize] = s2 ^ 0x36363636u32; w[3usize] = s3 ^ 0x36363636u32
  for i in 4usize..16usize { w[i] = 0x36363636u32 }
  sha256_compress_w(ipad_st, k, w)

  opad_st[0usize] = 0x6a09e667u32; opad_st[1usize] = 0xbb67ae85u32
  opad_st[2usize] = 0x3c6ef372u32; opad_st[3usize] = 0xa54ff53au32
  opad_st[4usize] = 0x510e527fu32; opad_st[5usize] = 0x9b05688cu32
  opad_st[6usize] = 0x1f83d9abu32; opad_st[7usize] = 0x5be0cd19u32
  w[0usize] = s0 ^ 0x5c5c5c5cu32; w[1usize] = s1 ^ 0x5c5c5c5cu32
  w[2usize] = s2 ^ 0x5c5c5c5cu32; w[3usize] = s3 ^ 0x5c5c5c5cu32
  for i in 4usize..16usize { w[i] = 0x5c5c5c5cu32 }
  sha256_compress_w(opad_st, k, w)
}

// Compute HMAC-SHA256 of a 32-byte message from precomputed ipad/opad midstates (2 compressions, 0 helper calls)
fn hmac_sha256_32_mid(ipad_st: &[u32], opad_st: &[u32], msg32: &[u8], out32: &mut [u8], k: &[u32], st: &mut [u32], w: &mut [u32]) -> ()
  requires ipad_st.len() >= 8usize && opad_st.len() >= 8usize && msg32.len() >= 32usize &&
           out32.len() >= 32usize && k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize
{
  for i in 0usize..8usize { st[i] = ipad_st[i] }
  for i in 0usize..8usize {
    let o: usize = i * 4usize
    w[i] = ((msg32[o] as u32) << 24u32) | ((msg32[o + 1usize] as u32) << 16u32) |
           ((msg32[o + 2usize] as u32) << 8u32) | (msg32[o + 3usize] as u32)
  }
  w[8usize] = 0x80000000u32
  for i in 9usize..15usize { w[i] = 0u32 }
  w[15usize] = 768u32
  sha256_compress_w(st, k, w)

  for i in 0usize..8usize { w[i] = st[i] }
  for i in 0usize..8usize { st[i] = opad_st[i] }
  w[8usize] = 0x80000000u32
  for i in 9usize..15usize { w[i] = 0u32 }
  w[15usize] = 768u32
  sha256_compress_w(st, k, w)

  for i in 0usize..8usize {
    let o: usize = i * 4usize
    let sv: u32 = st[i]
    out32[o] = ((sv >> 24u32) & 255u32) as u8
    out32[o + 1usize] = ((sv >> 16u32) & 255u32) as u8
    out32[o + 2usize] = ((sv >> 8u32) & 255u32) as u8
    out32[o + 3usize] = (sv & 255u32) as u8
  }
}

// Constant-time verify HMAC-SHA256 of 32-byte cookie prefix against 32-byte MAC suffix using midstates (0 helper calls)
fn hmac_sha256_32_verify_mid(ipad_st: &[u32], opad_st: &[u32], cookie64: &[u8], k: &[u32], st: &mut [u32], w: &mut [u32]) -> bool
  requires ipad_st.len() >= 8usize && opad_st.len() >= 8usize && cookie64.len() >= 64usize &&
           k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize
{
  for i in 0usize..8usize { st[i] = ipad_st[i] }
  for i in 0usize..8usize {
    let o: usize = i * 4usize
    w[i] = ((cookie64[o] as u32) << 24u32) | ((cookie64[o + 1usize] as u32) << 16u32) |
           ((cookie64[o + 2usize] as u32) << 8u32) | (cookie64[o + 3usize] as u32)
  }
  w[8usize] = 0x80000000u32
  for i in 9usize..15usize { w[i] = 0u32 }
  w[15usize] = 768u32
  sha256_compress_w(st, k, w)

  for i in 0usize..8usize { w[i] = st[i] }
  for i in 0usize..8usize { st[i] = opad_st[i] }
  w[8usize] = 0x80000000u32
  for i in 9usize..15usize { w[i] = 0u32 }
  w[15usize] = 768u32
  sha256_compress_w(st, k, w)

  let mut diff: u32 = 0u32
  for i in 0usize..8usize {
    let o: usize = 32usize + i * 4usize
    let cv: u32 = ((cookie64[o] as u32) << 24u32) | ((cookie64[o + 1usize] as u32) << 16u32) |
                  ((cookie64[o + 2usize] as u32) << 8u32) | (cookie64[o + 3usize] as u32)
    diff = diff | (st[i] ^ cv)
  }
  diff == 0u32
}

fn sha256_ws(msg: &[u8], mlen: usize, out32: &mut [u8], k: &[u32], st: &mut [u32], w: &mut [u32], blk: &mut [u8]) -> ()
  requires msg.len() >= mlen && out32.len() >= 32usize && k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize && blk.len() >= 64usize
{
  st[0usize] = 0x6a09e667u32; st[1usize] = 0xbb67ae85u32
  st[2usize] = 0x3c6ef372u32; st[3usize] = 0xa54ff53au32
  st[4usize] = 0x510e527fu32; st[5usize] = 0x9b05688cu32
  st[6usize] = 0x1f83d9abu32; st[7usize] = 0x5be0cd19u32

  let mut pos: usize = 0usize
  while pos + 64usize <= mlen {
    let ms: &[u8] = &msg[pos..(pos + 64usize)]
    if ms.len() >= 64usize {
      sha256_compress(st, ms, k, w)
    }
    pos = pos + 64usize
  }
  let rem: usize = mlen - pos
  zero_slice(blk, 64usize)
  for i in 0usize..rem { blk[i] = msg[pos + i] }
  blk[rem] = 0x80u8
  if rem >= 56usize {
    sha256_compress(st, blk, k, w)
    zero_slice(blk, 64usize)
  }
  let bits: u64 = (mlen as u64) * 8u64
  write_u32_be(blk, 56usize, ((bits >> 32u64) & 4294967295u64) as u32)
  write_u32_be(blk, 60usize, (bits & 4294967295u64) as u32)
  sha256_compress(st, blk, k, w)

  for i in 0usize..8usize {
    write_u32_be(out32, i * 4usize, st[i])
  }
}

fn hmac_sha256_ws(
  key: &[u8], klen: usize, msg: &[u8], mlen: usize, out32: &mut [u8],
  k: &[u32], st: &mut [u32], w: &mut [u32], blk: &mut [u8], kpad: &mut [u8], inner: &mut [u8]
) -> ()
  requires key.len() >= klen && msg.len() >= mlen && out32.len() >= 32usize &&
           k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize &&
           blk.len() >= 64usize && kpad.len() >= 64usize && inner.len() >= 192usize
{
  zero_slice(kpad, 64usize)
  if klen > 64usize {
    sha256_ws(key, klen, out32, k, st, w, blk)
    for i in 0usize..32usize { kpad[i] = out32[i] }
  } else {
    for i in 0usize..klen { kpad[i] = key[i] }
  }
  // Inner hash: SHA256((kpad ^ 0x36) || msg)
  for i in 0usize..64usize { inner[i] = kpad[i] ^ 0x36u8 }
  let capped: usize = if mlen <= 128usize { mlen } else { 128usize }
  for i in 0usize..capped { inner[64usize + i] = msg[i] }
  if inner.len() >= 64usize + capped {
    sha256_ws(inner, 64usize + capped, out32, k, st, w, blk)
  }

  // Outer hash: SHA256((kpad ^ 0x5c) || inner_digest)
  for i in 0usize..64usize { inner[i] = kpad[i] ^ 0x5cu8 }
  for i in 0usize..32usize { inner[64usize + i] = out32[i] }
  sha256_ws(inner, 96usize, out32, k, st, w, blk)
}

// ============================================================================
// 5. RFC 9260 SCTP Packet Framing, 4-Way Handshake, Multi-Stream & SACK
// ============================================================================

fn pad4(len: usize) -> usize {
  (len + 3usize) & wrapping_sub(0usize, 4usize)
}

// RFC 1982 serial number arithmetic: true if a < b in 32-bit TSN space
fn tsn_lt(a: u32, b: u32) -> bool {
  a != b && ((wrapping_sub(b, a)) < 0x80000000u32)
}

fn tsn_le(a: u32, b: u32) -> bool {
  a == b || ((wrapping_sub(b, a)) < 0x80000000u32)
}

// Build 12-byte SCTP common header and finalize CRC-32C checksum
fn sctp_finalize_pkt(tbl: &[u32], pkt: &mut [u8], pkt_len: usize, src_port: u16, dst_port: u16, vtag: u32) -> usize
  requires tbl.len() >= 2048usize && pkt.len() >= pkt_len && pkt_len >= 12usize
{
  w16be(pkt, 0usize, src_port)
  w16be(pkt, 2usize, dst_port)
  w32be(pkt, 4usize, vtag)
  w32le(pkt, 8usize, 0u32)
  let crc: u32 = sctp_packet_crc32c(tbl, pkt, pkt_len)
  w32le(pkt, 8usize, crc)
  pkt_len
}

// Strict RFC 9260 common header + CRC-32C + 4-byte padded TLV chunk pre-validation
fn sctp_validate_packet_framing(tbl: &[u32], pkt: &[u8], pkt_len: usize, out_hdr: &mut [u32]) -> i32
  requires tbl.len() >= 2048usize && pkt.len() >= pkt_len && out_hdr.len() >= 5usize
{
  if pkt_len < 16usize { return ERR_TRUNCATED }
  let src_port: u16 = r16be(pkt, 0usize)
  let dst_port: u16 = r16be(pkt, 2usize)
  let vtag: u32 = r32be(pkt, 4usize)
  let wire_crc: u32 = r32le(pkt, 8usize)
  let calc_crc: u32 = sctp_packet_crc32c(tbl, pkt, pkt_len)
  if wire_crc != calc_crc { return ERR_BAD_CRC32C }

  let mut off: usize = 12usize
  let mut n_chunks: u32 = 0u32
  let mut first_type: u8 = 255u8
  while off < pkt_len {
    if pkt_len - off < 4usize || pkt.len() < (off + 2usize) + 2usize { return ERR_TRUNCATED }
    let ctype: u8 = pkt[off]
    let clen: usize = r16be(pkt, off + 2usize) as usize
    if clen < 4usize { return ERR_BAD_CHUNK_LEN }
    if clen > pkt_len - off { return ERR_TRUNCATED }
    if n_chunks == 0u32 { first_type = ctype }
    // RFC 9260 Section 8.5: INIT MUST have vtag == 0; all non-INIT MUST have vtag != 0
    if ctype == CHUNK_INIT {
      if vtag != 0u32 { return ERR_ZERO_VTAG }
    } else {
      if vtag == 0u32 { return ERR_ZERO_VTAG }
    }
    let padded: usize = pad4(clen)
    if off + padded > pkt_len { return ERR_BAD_CHUNK_LEN }
    // Verify zero padding bytes
    let mut pi: usize = clen
    while pi < padded {
      if pkt[off + pi] != 0u8 { return ERR_BAD_CHUNK_LEN }
      pi = pi + 1usize
    }
    off = off + padded
    n_chunks = n_chunks + 1u32
  }
  if n_chunks == 0u32 { return ERR_TRUNCATED }
  out_hdr[0usize] = src_port as u32
  out_hdr[1usize] = dst_port as u32
  out_hdr[2usize] = vtag
  out_hdr[3usize] = n_chunks
  out_hdr[4usize] = first_type as u32
  SCTP_OK
}

// Build INIT chunk packet (total 32 bytes: 12B hdr + 20B INIT chunk)
fn sctp_build_init(
  tbl: &[u32], pkt: &mut [u8], src_port: u16, dst_port: u16,
  init_tag: u32, a_rwnd: u32, os: u16, mis: u16, init_tsn: u32
) -> usize
  requires tbl.len() >= 2048usize && pkt.len() >= 32usize
{
  pkt[12usize] = CHUNK_INIT
  pkt[13usize] = 0u8
  w16be(pkt, 14usize, 20u16)
  w32be(pkt, 16usize, init_tag)
  w32be(pkt, 20usize, a_rwnd)
  w16be(pkt, 24usize, os)
  w16be(pkt, 26usize, mis)
  w32be(pkt, 28usize, init_tsn)
  sctp_finalize_pkt(tbl, pkt, 32usize, src_port, dst_port, 0u32)
}

// Generate 64-byte stateless HMAC-SHA256 State Cookie (using precomputed midstate, 0 helper calls)
fn sctp_make_cookie_mid(
  ipad_st: &[u32], opad_st: &[u32],
  cli_vtag: u32, srv_vtag: u32, cli_tsn: u32, srv_tsn: u32,
  src_port: u16, dst_port: u16, os: u16, mis: u16, cookie_seq: u32,
  cookie: &mut [u8], sha_k: &[u32], st: &mut [u32], w: &mut [u32]
) -> ()
  requires ipad_st.len() >= 8usize && opad_st.len() >= 8usize && cookie.len() >= 64usize &&
           sha_k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize
{
  let w5: u32 = ((src_port as u32) << 16u32) | (dst_port as u32)
  let w6: u32 = ((os as u32) << 16u32) | (mis as u32)
  cookie[0usize] = 83u8; cookie[1usize] = 67u8; cookie[2usize] = 57u8; cookie[3usize] = 50u8
  w32be(cookie, 4usize, cli_vtag)
  w32be(cookie, 8usize, srv_vtag)
  w32be(cookie, 12usize, cli_tsn)
  w32be(cookie, 16usize, srv_tsn)
  w32be(cookie, 20usize, w5)
  w32be(cookie, 24usize, w6)
  w32be(cookie, 28usize, cookie_seq)
  for i in 0usize..8usize { st[i] = ipad_st[i] }
  w[0usize] = 0x53433932u32
  w[1usize] = cli_vtag
  w[2usize] = srv_vtag
  w[3usize] = cli_tsn
  w[4usize] = srv_tsn
  w[5usize] = w5
  w[6usize] = w6
  w[7usize] = cookie_seq
  w[8usize] = 0x80000000u32
  for i in 9usize..15usize { w[i] = 0u32 }
  w[15usize] = 768u32
  sha256_compress_w(st, sha_k, w)

  for i in 0usize..8usize { w[i] = st[i] }
  for i in 0usize..8usize { st[i] = opad_st[i] }
  w[8usize] = 0x80000000u32
  for i in 9usize..15usize { w[i] = 0u32 }
  w[15usize] = 768u32
  sha256_compress_w(st, sha_k, w)

  for i in 0usize..8usize {
    let o: usize = 32usize + i * 4usize
    let sv: u32 = st[i]
    cookie[o] = ((sv >> 24u32) & 255u32) as u8
    cookie[o + 1usize] = ((sv >> 16u32) & 255u32) as u8
    cookie[o + 2usize] = ((sv >> 8u32) & 255u32) as u8
    cookie[o + 3usize] = (sv & 255u32) as u8
  }
}

// Generate 64-byte stateless HMAC-SHA256 State Cookie
fn sctp_make_cookie(
  secret: &[u8], cli_vtag: u32, srv_vtag: u32, cli_tsn: u32, srv_tsn: u32,
  src_port: u16, dst_port: u16, os: u16, mis: u16, cookie_seq: u32,
  cookie: &mut [u8], mac32: &mut [u8],
  sha_k: &[u32], st: &mut [u32], w: &mut [u32], blk: &mut [u8], kpad: &mut [u8], inner: &mut [u8]
) -> ()
  requires secret.len() >= 16usize && cookie.len() >= 64usize && mac32.len() >= 32usize &&
           sha_k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize &&
           blk.len() >= 64usize && kpad.len() >= 64usize && inner.len() >= 192usize
{
  cookie[0usize] = 83u8; cookie[1usize] = 67u8; cookie[2usize] = 57u8; cookie[3usize] = 50u8
  w32be(cookie, 4usize, cli_vtag)
  w32be(cookie, 8usize, srv_vtag)
  w32be(cookie, 12usize, cli_tsn)
  w32be(cookie, 16usize, srv_tsn)
  w16be(cookie, 20usize, src_port)
  w16be(cookie, 22usize, dst_port)
  w16be(cookie, 24usize, os)
  w16be(cookie, 26usize, mis)
  w32be(cookie, 28usize, cookie_seq)
  hmac_sha256_ws(secret, 16usize, cookie, 32usize, mac32, sha_k, st, w, blk, kpad, inner)
  for i in 0usize..32usize { cookie[32usize + i] = mac32[i] }
}

// Verify 64-byte stateless HMAC-SHA256 State Cookie in constant time (midstate fast path)
fn sctp_verify_cookie_mid(
  ipad_st: &[u32], opad_st: &[u32], cookie: &[u8], clen: usize,
  sha_k: &[u32], st: &mut [u32], w: &mut [u32]
) -> i32
  requires ipad_st.len() >= 8usize && opad_st.len() >= 8usize && cookie.len() >= clen &&
           sha_k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize
{
  if clen != COOKIE_LEN || cookie.len() < 64usize { return ERR_BAD_COOKIE }
  if cookie[0usize] != 83u8 || cookie[1usize] != 67u8 || cookie[2usize] != 57u8 || cookie[3usize] != 50u8 {
    return ERR_BAD_COOKIE
  }
  if !hmac_sha256_32_verify_mid(ipad_st, opad_st, cookie, sha_k, st, w) {
    return ERR_BAD_COOKIE
  }
  SCTP_OK
}

// Verify 64-byte stateless HMAC-SHA256 State Cookie in constant time
fn sctp_verify_cookie(
  secret: &[u8], cookie: &[u8], clen: usize, mac32: &mut [u8],
  sha_k: &[u32], st: &mut [u32], w: &mut [u32], blk: &mut [u8], kpad: &mut [u8], inner: &mut [u8]
) -> i32
  requires secret.len() >= 16usize && cookie.len() >= clen && mac32.len() >= 32usize &&
           sha_k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize &&
           blk.len() >= 64usize && kpad.len() >= 64usize && inner.len() >= 192usize
{
  if clen != COOKIE_LEN || cookie.len() < 32usize { return ERR_BAD_COOKIE }
  if cookie[0usize] != 83u8 || cookie[1usize] != 67u8 || cookie[2usize] != 57u8 || cookie[3usize] != 50u8 {
    return ERR_BAD_COOKIE
  }
  hmac_sha256_ws(secret, 16usize, cookie, 32usize, mac32, sha_k, st, w, blk, kpad, inner)
  let cs: &[u8] = &cookie[32usize..64usize]
  if cs.len() < 32usize { return ERR_BAD_COOKIE }
  if !ct_bytes_eq_slice(cs, mac32, 32usize) {
    return ERR_BAD_COOKIE
  }
  SCTP_OK
}

// Build INIT-ACK packet (12B hdr + 20B INIT-ACK fixed + 4B param hdr + 64B cookie = 100B)
fn sctp_build_init_ack(
  tbl: &[u32], pkt: &mut [u8], src_port: u16, dst_port: u16,
  peer_vtag: u32, srv_tag: u32, a_rwnd: u32, os: u16, mis: u16, srv_tsn: u32,
  cookie: &[u8]
) -> usize
  requires tbl.len() >= 2048usize && pkt.len() >= 100usize && cookie.len() >= COOKIE_LEN
{
  pkt[12usize] = CHUNK_INIT_ACK
  pkt[13usize] = 0u8
  w16be(pkt, 14usize, 88u16)
  w32be(pkt, 16usize, srv_tag)
  w32be(pkt, 20usize, a_rwnd)
  w16be(pkt, 24usize, os)
  w16be(pkt, 26usize, mis)
  w32be(pkt, 28usize, srv_tsn)
  w16be(pkt, 32usize, PARAM_STATE_COOKIE)
  w16be(pkt, 34usize, 68u16)
  if true {
    let cs: &mut [u8] = &mut pkt[36usize..100usize]
    if cs.len() >= COOKIE_LEN { copy_slice(cs, cookie, COOKIE_LEN) }
  }
  sctp_finalize_pkt(tbl, pkt, 100usize, src_port, dst_port, peer_vtag)
}

// Build COOKIE-ECHO packet (12B hdr + 4B chunk hdr + 64B cookie = 80B)
fn sctp_build_cookie_echo(
  tbl: &[u32], pkt: &mut [u8], src_port: u16, dst_port: u16, vtag: u32, cookie: &[u8]
) -> usize
  requires tbl.len() >= 2048usize && pkt.len() >= 80usize && cookie.len() >= COOKIE_LEN
{
  pkt[12usize] = CHUNK_COOKIE_ECHO
  pkt[13usize] = 0u8
  w16be(pkt, 14usize, 68u16)
  if true {
    let cs: &mut [u8] = &mut pkt[16usize..80usize]
    if cs.len() >= COOKIE_LEN { copy_slice(cs, cookie, COOKIE_LEN) }
  }
  sctp_finalize_pkt(tbl, pkt, 80usize, src_port, dst_port, vtag)
}

// Build COOKIE-ACK / SHUTDOWN-ACK / SHUTDOWN-COMPLETE (16B total)
fn sctp_build_simple_chunk(
  tbl: &[u32], pkt: &mut [u8], src_port: u16, dst_port: u16, vtag: u32, ctype: u8, flags: u8
) -> usize
  requires tbl.len() >= 2048usize && pkt.len() >= 16usize
{
  pkt[12usize] = ctype
  pkt[13usize] = flags
  w16be(pkt, 14usize, 4u16)
  sctp_finalize_pkt(tbl, pkt, 16usize, src_port, dst_port, vtag)
}

// Build SHUTDOWN packet (12B hdr + 8B SHUTDOWN chunk = 20B)
fn sctp_build_shutdown(
  tbl: &[u32], pkt: &mut [u8], src_port: u16, dst_port: u16, vtag: u32, cum_tsn_ack: u32
) -> usize
  requires tbl.len() >= 2048usize && pkt.len() >= 20usize
{
  pkt[12usize] = CHUNK_SHUTDOWN
  pkt[13usize] = 0u8
  w16be(pkt, 14usize, 8u16)
  w32be(pkt, 16usize, cum_tsn_ack)
  sctp_finalize_pkt(tbl, pkt, 20usize, src_port, dst_port, vtag)
}

// Build DATA packet (12B hdr + 16B DATA hdr + payload + 0..3B zero pad)
fn sctp_build_data(
  tbl: &[u32], pkt: &mut [u8], src_port: u16, dst_port: u16, vtag: u32,
  flags: u8, tsn: u32, sid: u16, ssn: u16, ppid: u32, payload: &[u8], plen: usize
) -> usize
  requires tbl.len() >= 2048usize && payload.len() >= plen && pkt.len() >= 32usize + plen
{
  let clen: usize = 16usize + plen
  let padded: usize = pad4(clen)
  if pkt.len() < 28usize || pkt.len() < 12usize + padded || 12usize + padded < 12usize { return 0usize }
  pkt[12usize] = CHUNK_DATA
  pkt[13usize] = flags
  w16be(pkt, 14usize, clen as u16)
  w32be(pkt, 16usize, tsn)
  w16be(pkt, 20usize, sid)
  w16be(pkt, 22usize, ssn)
  w32be(pkt, 24usize, ppid)
  if plen > 0usize {
    let ps: &mut [u8] = &mut pkt[28usize..(28usize + plen)]
    if ps.len() >= plen { copy_slice(ps, payload, plen) }
  }
  let mut p: usize = clen
  while p < padded {
    pkt[12usize + p] = 0u8
    p = p + 1usize
  }
  sctp_finalize_pkt(tbl, pkt, 12usize + padded, src_port, dst_port, vtag)
}

// Build DATA packet generating deterministic payload directly into pkt (zero copy)
fn sctp_build_data_gen(
  tbl: &[u32], pkt: &mut [u8], src_port: u16, dst_port: u16, vtag: u32,
  flags: u8, tsn: u32, sid: u16, ssn: u16, ppid: u32, pbase: usize, plen: usize
) -> usize
  requires tbl.len() >= 2048usize && pkt.len() >= 32usize + plen
{
  let clen: usize = 16usize + plen
  let padded: usize = pad4(clen)
  if pkt.len() < 28usize || pkt.len() < 12usize + padded || 12usize + padded < 12usize { return 0usize }
  pkt[12usize] = CHUNK_DATA
  pkt[13usize] = flags
  w16be(pkt, 14usize, clen as u16)
  w32be(pkt, 16usize, tsn)
  w16be(pkt, 20usize, sid)
  w16be(pkt, 22usize, ssn)
  w32be(pkt, 24usize, ppid)
  for bi in 0usize..plen {
    pkt[28usize + bi] = ((pbase + bi * 5usize) & 255usize) as u8
  }
  let mut p: usize = clen
  while p < padded {
    pkt[12usize + p] = 0u8
    p = p + 1usize
  }
  sctp_finalize_pkt(tbl, pkt, 12usize + padded, src_port, dst_port, vtag)
}

// Build SACK packet (12B hdr + 16B SACK fixed + 4*n_gaps + 4*n_dups)
fn sctp_build_sack(
  tbl: &[u32], pkt: &mut [u8], src_port: u16, dst_port: u16, vtag: u32,
  cum_tsn: u32, a_rwnd: u32,
  gap_s: &[u16], gap_e: &[u16], n_gaps: usize,
  dups: &[u32], n_dups: usize
) -> usize
  requires tbl.len() >= 2048usize && gap_s.len() >= n_gaps && gap_e.len() >= n_gaps &&
           dups.len() >= n_dups && pkt.len() >= 28usize + n_gaps * 4usize + n_dups * 4usize
{
  let clen: usize = 16usize + n_gaps * 4usize + n_dups * 4usize
  if pkt.len() < 28usize || pkt.len() < 12usize + clen || 12usize + clen < 12usize { return 0usize }
  pkt[12usize] = CHUNK_SACK
  pkt[13usize] = 0u8
  w16be(pkt, 14usize, clen as u16)
  w32be(pkt, 16usize, cum_tsn)
  w32be(pkt, 20usize, a_rwnd)
  w16be(pkt, 24usize, n_gaps as u16)
  w16be(pkt, 26usize, n_dups as u16)
  let mut off: usize = 28usize
  for i in 0usize..n_gaps {
    if pkt.len() >= off + 2usize && pkt.len() >= (off + 2usize) + 2usize {
      w16be(pkt, off, gap_s[i])
      w16be(pkt, off + 2usize, gap_e[i])
    }
    off = off + 4usize
  }
  for i in 0usize..n_dups {
    if pkt.len() >= off + 4usize {
      w32be(pkt, off, dups[i])
    }
    off = off + 4usize
  }
  sctp_finalize_pkt(tbl, pkt, 12usize + clen, src_port, dst_port, vtag)
}

// Build HEARTBEAT / HEARTBEAT-ACK packet (12B hdr + 4B chunk hdr + 4B param hdr + 16B info = 36B)
fn sctp_build_heartbeat(
  tbl: &[u32], pkt: &mut [u8], src_port: u16, dst_port: u16, vtag: u32,
  ctype: u8, info16: &[u8]
) -> usize
  requires tbl.len() >= 2048usize && pkt.len() >= 36usize && info16.len() >= 16usize
{
  pkt[12usize] = ctype
  pkt[13usize] = 0u8
  w16be(pkt, 14usize, 24u16)
  w16be(pkt, 16usize, PARAM_HEARTBEAT_INFO)
  w16be(pkt, 18usize, 20u16)
  if true {
    let hs: &mut [u8] = &mut pkt[20usize..36usize]
    if hs.len() >= 16usize { copy_slice(hs, info16, 16usize) }
  }
  sctp_finalize_pkt(tbl, pkt, 36usize, src_port, dst_port, vtag)
}

// Strict SACK chunk validation (RFC 9260 Section 3.3.4)
fn sctp_validate_sack_chunk(pkt: &[u8], off: usize, clen: usize) -> i32 {
  if clen < 16usize || off + clen > pkt.len { return ERR_BAD_CHUNK_LEN }
  let n_gaps: usize = read_u16_be(pkt, off + 12usize) as usize
  let n_dups: usize = read_u16_be(pkt, off + 14usize) as usize
  if n_gaps > MAX_SACK_GAPS || n_dups > MAX_SACK_DUPS { return ERR_SACK_OVERFLOW }
  let need: usize = 16usize + n_gaps * 4usize + n_dups * 4usize
  if clen != need { return ERR_BAD_CHUNK_LEN }
  let mut prev_end: u16 = 0u16
  let mut p: usize = off + 16usize
  for i in 0usize..n_gaps {
    let gs: u16 = read_u16_be(pkt, p)
    let ge: u16 = read_u16_be(pkt, p + 2usize)
    if gs < 2u16 || ge < gs { return ERR_SACK_OVERFLOW }
    if i > 0usize && gs <= prev_end + 1u16 { return ERR_SACK_OVERFLOW }
    prev_end = ge
    p = p + 4usize
  }
  SCTP_OK
}

// ============================================================================
// 6. Multi-Stream Receiver (HoL Isolation) + SACK Builder + Congestion Control
// ============================================================================

// Receiver state layout (passed as flat slices in workspace):
// rx_meta[0] = cum_tsn_ack (u32 as u64)
// rx_meta[1] = tsn_bitmap (64-bit mask: bit k => cum_tsn_ack + 1 + k received)
// rx_meta[2] = delivered_ordered_count
// rx_meta[3] = delivered_unordered_count
// rx_meta[4] = hol_isolated_deliveries (deliveries while cum_tsn_ack has a gap!)
// rx_meta[5] = dup_count
// rx_meta[6] = delivery_digest (FNV-1a over delivered messages)
// rx_next_ssn[0..8]: next expected SSN per stream
// rx_pend_cnt[0..8]: pending out-of-order SSN count per stream
// rx_pend_ssn[0..64]: pending SSNs (8 slots per stream)
// rx_pend_hash[0..64]: pending payload hashes (8 slots per stream)
// rx_dups[0..32]: recorded duplicate TSNs

fn rx_init(
  init_tsn: u32, rx_meta: &mut [u64], rx_next_ssn: &mut [u16],
  rx_pend_cnt: &mut [usize]
) -> ()
  requires rx_meta.len() >= 7usize && rx_next_ssn.len() >= MAX_STREAMS && rx_pend_cnt.len() >= MAX_STREAMS
{
  rx_meta[0usize] = (init_tsn - 1u32) as u64
  rx_meta[1usize] = 0u64
  rx_meta[2usize] = 0u64
  rx_meta[3usize] = 0u64
  rx_meta[4usize] = 0u64
  rx_meta[5usize] = 0u64
  rx_meta[6usize] = FNV_OFFSET
  for i in 0usize..MAX_STREAMS {
    rx_next_ssn[i] = 0u16
    rx_pend_cnt[i] = 0usize
  }
}

fn rx_ingest_data(
  tsn: u32, flags: u8, sid: u16, ssn: u16, payload: &[u8], plen: usize,
  rx_meta: &mut [u64], rx_next_ssn: &mut [u16], rx_pend_cnt: &mut [usize],
  rx_pend_ssn: &mut [u16], rx_pend_hash: &mut [u64], rx_dups: &mut [u32]
) -> i32
  requires payload.len() >= plen && rx_meta.len() >= 7usize && rx_next_ssn.len() >= MAX_STREAMS &&
           rx_pend_cnt.len() >= MAX_STREAMS && rx_pend_ssn.len() >= 64usize &&
           rx_pend_hash.len() >= 64usize && rx_dups.len() >= MAX_SACK_DUPS
{
  let sid_u: usize = sid as usize
  if sid_u >= MAX_STREAMS { return ERR_BAD_STATE }
  let cum: u32 = rx_meta[0usize] as u32
  let mut bm: u64 = rx_meta[1usize]

  // Check duplicate TSN (<= cum_tsn_ack or already set in bitmap)
  if tsn_le(tsn, cum) {
    let dc: usize = rx_meta[5usize] as usize
    if dc >= MAX_SACK_DUPS { return ERR_SACK_OVERFLOW }
    rx_dups[dc] = tsn
    rx_meta[5usize] = (dc + 1usize) as u64
    return SCTP_OK
  }
  let delta: u32 = tsn - cum
  if delta > 64u32 { return ERR_SACK_OVERFLOW }
  let bit: u64 = 1u64 << ((delta - 1u32) as u64)
  if (bm & bit) != 0u64 {
    let dc: usize = rx_meta[5usize] as usize
    if dc >= MAX_SACK_DUPS { return ERR_SACK_OVERFLOW }
    rx_dups[dc] = tsn
    rx_meta[5usize] = (dc + 1usize) as u64
    return SCTP_OK
  }

  // Record TSN in bitmap and advance cumulative TSN ack
  bm = bm | bit
  let mut new_cum: u32 = cum
  while (bm & 1u64) != 0u64 {
    new_cum = new_cum + 1u32
    bm = bm >> 1u64
  }
  rx_meta[0usize] = new_cum as u64
  rx_meta[1usize] = bm
  let has_tsn_gap: bool = bm != 0u64

  let ph: u64 = fnv1a_slice(FNV_OFFSET, payload, plen)

  // Unordered DATA (U flag = 0x04): bypasses SSN ordering and delivers immediately
  if (flags & DATA_FLAG_U) != 0u8 {
    rx_meta[3usize] = rx_meta[3usize] + 1u64
    if has_tsn_gap { rx_meta[4usize] = rx_meta[4usize] + 1u64 }
    let mut dh: u64 = rx_meta[6usize]
    dh = fnv1a_u64(dh, ((sid as u64) << 32u64) | 0xFFFFu64)
    dh = fnv1a_u64(dh, ph)
    rx_meta[6usize] = dh
    return SCTP_OK
  }

  // Ordered DATA: per-stream independent SSN delivery (Head-of-Line Isolation!)
  if ssn == rx_next_ssn[sid_u] {
    rx_next_ssn[sid_u] = rx_next_ssn[sid_u] + 1u16
    rx_meta[2usize] = rx_meta[2usize] + 1u64
    if has_tsn_gap { rx_meta[4usize] = rx_meta[4usize] + 1u64 }
    let mut dh: u64 = rx_meta[6usize]
    dh = fnv1a_u64(dh, ((sid as u64) << 16u64) | (ssn as u64))
    dh = fnv1a_u64(dh, ph)

    // Drain any buffered higher SSNs on this stream now unblocked
    let base: usize = sid_u * 8usize
    let mut progressed: bool = true
    while progressed {
      progressed = false
      let cnt: usize = rx_pend_cnt[sid_u]
      let mut idx: usize = 0usize
      while idx < cnt {
        if rx_pend_ssn[base + idx] == rx_next_ssn[sid_u] {
          let cur_ssn: u16 = rx_pend_ssn[base + idx]
          let cur_ph: u64 = rx_pend_hash[base + idx]
          rx_next_ssn[sid_u] = rx_next_ssn[sid_u] + 1u16
          rx_meta[2usize] = rx_meta[2usize] + 1u64
          dh = fnv1a_u64(dh, ((sid as u64) << 16u64) | (cur_ssn as u64))
          dh = fnv1a_u64(dh, cur_ph)
          let last: usize = cnt - 1usize
          rx_pend_ssn[base + idx] = rx_pend_ssn[base + last]
          rx_pend_hash[base + idx] = rx_pend_hash[base + last]
          rx_pend_cnt[sid_u] = last
          progressed = true
          break
        }
        idx = idx + 1usize
      }
    }
    rx_meta[6usize] = dh
  } else {
    // Buffer out-of-order SSN only for THIS stream (other streams remain unblocked)
    let cnt: usize = rx_pend_cnt[sid_u]
    if cnt >= 8usize { return ERR_SACK_OVERFLOW }
    let base: usize = sid_u * 8usize
    rx_pend_ssn[base + cnt] = ssn
    rx_pend_hash[base + cnt] = ph
    rx_pend_cnt[sid_u] = cnt + 1usize
  }
  SCTP_OK
}

// Extract RFC 9260 Gap-Ack Blocks from 64-bit TSN bitmap
fn rx_extract_gaps(bm: u64, gap_s: &mut [u16], gap_e: &mut [u16]) -> usize
  requires gap_s.len() >= MAX_SACK_GAPS && gap_e.len() >= MAX_SACK_GAPS
{
  let mut ng: usize = 0usize
  let mut bit_i: usize = 0usize
  while bit_i < 64usize && ng < MAX_SACK_GAPS {
    if ((bm >> (bit_i as u64)) & 1u64) != 0u64 {
      let s_off: u16 = (bit_i + 1usize) as u16
      let mut e_i: usize = bit_i
      while e_i + 1usize < 64usize && ((bm >> ((e_i + 1usize) as u64)) & 1u64) != 0u64 {
        e_i = e_i + 1usize
      }
      gap_s[ng] = s_off
      gap_e[ng] = (e_i + 1usize) as u16
      ng = ng + 1usize
      bit_i = e_i + 1usize
    } else {
      bit_i = bit_i + 1usize
    }
  }
  ng
}

// RFC 9260 Section 7.2 Congestion Control (cwnd / ssthresh / partial_bytes_acked)
// cc[0] = cwnd, cc[1] = ssthresh, cc[2] = partial_bytes_acked, cc[3] = flight_size, cc[4] = fast_retransmits
fn cc_init(cc: &mut [u32], init_arwnd: u32) -> ()
  requires cc.len() >= 5usize
{
  // RFC 9260 Section 7.2.1: initial cwnd = min(4*MTU, max(2*MTU, 4380))
  let mut init_cwnd: u32 = 2u32 * SCTP_MTU
  if init_cwnd < 4380u32 { init_cwnd = 4380u32 }
  if init_cwnd > 4u32 * SCTP_MTU { init_cwnd = 4u32 * SCTP_MTU }
  cc[0usize] = init_cwnd
  cc[1usize] = init_arwnd
  cc[2usize] = 0u32
  cc[3usize] = 0u32
  cc[4usize] = 0u32
}

fn cc_on_sack(cc: &mut [u32], newly_acked: u32, n_gaps: usize, trigger_fast_rtx: bool) -> ()
  requires cc.len() >= 5usize
{
  if trigger_fast_rtx && n_gaps > 0usize {
    // RFC 9260 Section 7.2.3: ssthresh = max(cwnd/2, 4*MTU), cwnd = ssthresh
    let half: u32 = cc[0usize] / 2u32
    let min_ss: u32 = 4u32 * SCTP_MTU
    let ns: u32 = if half > min_ss { half } else { min_ss }
    cc[1usize] = ns
    cc[0usize] = ns
    cc[2usize] = 0u32
    cc[4usize] = cc[4usize] + 1u32
    return
  }
  if newly_acked == 0u32 { return }
  if cc[0usize] <= cc[1usize] {
    // Slow Start: cwnd += min(newly_acked, MTU)
    let inc: u32 = if newly_acked < SCTP_MTU { newly_acked } else { SCTP_MTU }
    cc[0usize] = cc[0usize] + inc
  } else {
    // Congestion Avoidance
    cc[2usize] = cc[2usize] + newly_acked
    if cc[2usize] >= cc[0usize] {
      cc[2usize] = cc[2usize] - cc[0usize]
      cc[0usize] = cc[0usize] + SCTP_MTU
    }
  }
}

// ============================================================================
// 7. Full SCTP v1 Session Bundle Builder & Strict State-Machine Verifier
// ============================================================================
// Bundle format ("SCTP" v1):
//   [0..4]   magic "SCTP"
//   [4]      version = 1
//   [5]      flags = 0
//   [6..8]   packet_count (u16 BE)
//   [8..24]  16-byte server cookie secret
//   Repeated packet_count times:
//     [len: u16 BE][sctp_packet_bytes]
//
// Each association exercises 20 real SCTP packets:
//   0: INIT (vtag=0)
//   1: INIT-ACK (with HMAC-SHA256 State Cookie)
//   2: COOKIE-ECHO
//   3: COOKIE-ACK
//   4: DATA TSN+0  SID=0 SSN=0 (ordered)
//   5: DATA TSN+2  SID=0 SSN=2 (out-of-order on SID 0! TSN+1 is delayed)
//   6: DATA TSN+3  SID=1 SSN=0 (HoL-isolated: delivers immediately!)
//   7: DATA TSN+4  SID=2 SSN=0 (HoL-isolated: delivers immediately!)
//   8: DATA TSN+5  SID=3 SSN=0 (HoL-isolated: delivers immediately!)
//   9: DATA TSN+6  SID=0 SSN=0 U=1 (unordered: delivers immediately!)
//  10: DATA TSN+7  SID=1 SSN=1 (HoL-isolated: delivers immediately!)
//  11: DATA TSN+3  SID=1 SSN=0 (duplicate TSN for SACK dup reporting!)
//  12: SACK (cum=TSN+0, gap_block=[2..7], dup=[TSN+3] -> triggers fast rtx cwnd cut!)
//  13: DATA TSN+1  SID=0 SSN=1 (retransmitted missing TSN -> unblocks SID 0 SSN 2!)
//  14: SACK (cum=TSN+7, 0 gaps -> slow-start/CA cwnd growth!)
//  15: HEARTBEAT (16B probe info)
//  16: HEARTBEAT-ACK (exact 16B echo)
//  17: SHUTDOWN (cum_tsn_ack)
//  18: SHUTDOWN-ACK
//  19: SHUTDOWN-COMPLETE

fn append_bundle_pkt(wire: &mut [u8], pos: usize, pkt: &[u8], plen: usize) -> usize {
  if pos + 2usize + plen > wire.len { return pos }
  write_u16_be(wire, pos, plen as u16)
  copy_bytes(wire, pos + 2usize, pkt, 0usize, plen)
  pos + 2usize + plen
}

fn derive_seed_bytes(seed: u64, dst: &mut [u8], len: usize) -> ()
  requires dst.len() >= len
{
  let mut x: u64 = seed ^ 0x9e3779b97f4a7c15u64
  for i in 0usize..len {
    x = x ^ (x << 13u64)
    x = x ^ (x >> 7u64)
    x = x ^ (x << 17u64)
    dst[i] = ((x >> 24u64) & 255u64) as u8
  }
}

fn build_demo_session_ws(
  seed: u64, wire: &mut [u8],
  crc_tbl: &[u32], sha_k: &[u32],
  st: &mut [u32], w: &mut [u32], ipad_st: &mut [u32], opad_st: &mut [u32],
  cookie: &mut [u8], secret: &mut [u8], pay: &mut [u8], hb: &mut [u8],
  gap_s: &mut [u16], gap_e: &mut [u16], dups: &mut [u32]
) -> usize
  requires wire.len() >= 4096usize && crc_tbl.len() >= 2048usize && sha_k.len() >= 64usize &&
           st.len() >= 8usize && w.len() >= 64usize && ipad_st.len() >= 8usize && opad_st.len() >= 8usize &&
           cookie.len() >= 64usize && secret.len() >= 16usize && pay.len() >= 64usize &&
           hb.len() >= 16usize && gap_s.len() >= MAX_SACK_GAPS && gap_e.len() >= MAX_SACK_GAPS &&
           dups.len() >= MAX_SACK_DUPS
{
  derive_seed_bytes(seed + 11u64, secret, 16usize)
  derive_seed_bytes(seed + 77u64, hb, 16usize)
  let cli_port: u16 = (40000u64 + (seed % 10000u64)) as u16
  let srv_port: u16 = 9899u16
  let cli_vtag: u32 = (wrapping_mul(seed as u32, 2654435761u32)) | 0x10000001u32
  let srv_vtag: u32 = (wrapping_mul((seed as u32) + 997u32, 2246822519u32)) | 0x20000002u32
  let cli_tsn: u32 = 1000u32 + ((seed as u32) * 17u32)
  let srv_tsn: u32 = 5000u32 + ((seed as u32) * 31u32)
  let a_rwnd: u32 = 65536u32

  // Bundle header
  wire[0usize] = 83u8; wire[1usize] = 67u8; wire[2usize] = 84u8; wire[3usize] = 80u8
  wire[4usize] = 1u8; wire[5usize] = 0u8
  w16be(wire, 6usize, 20u16)
  if true {
    let ws: &mut [u8] = &mut wire[8usize..24usize]
    if ws.len() >= 16usize { copy_slice(ws, secret, 16usize) }
  }
  let mut pos: usize = 24usize

  // 0: INIT (32B) - direct into wire
  let mut l0: usize = 0usize
  if true {
    let s0: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 34usize)]
    if s0.len() >= 32usize {
      l0 = sctp_build_init(crc_tbl, s0, cli_port, srv_port, cli_vtag, a_rwnd, 8u16, 8u16, cli_tsn)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l0 as u16) }
  pos = pos + 2usize + l0

  // 1: INIT-ACK with HMAC-SHA256 State Cookie (100B)
  hmac_sha256_init_16(secret, sha_k, ipad_st, opad_st, w)
  sctp_make_cookie_mid(ipad_st, opad_st, cli_vtag, srv_vtag, cli_tsn, srv_tsn, cli_port, srv_port, 8u16, 8u16, (seed as u32) + 1u32, cookie, sha_k, st, w)
  let mut l1: usize = 0usize
  if true {
    let s1: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 102usize)]
    if s1.len() >= 100usize {
      l1 = sctp_build_init_ack(crc_tbl, s1, srv_port, cli_port, cli_vtag, srv_vtag, a_rwnd, 8u16, 8u16, srv_tsn, cookie)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l1 as u16) }
  pos = pos + 2usize + l1

  // 2: COOKIE-ECHO (80B)
  let mut l2: usize = 0usize
  if true {
    let s2: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 82usize)]
    if s2.len() >= 80usize {
      l2 = sctp_build_cookie_echo(crc_tbl, s2, cli_port, srv_port, srv_vtag, cookie)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l2 as u16) }
  pos = pos + 2usize + l2

  // 3: COOKIE-ACK (16B)
  let mut l3: usize = 0usize
  if true {
    let s3: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 18usize)]
    if s3.len() >= 16usize {
      l3 = sctp_build_simple_chunk(crc_tbl, s3, srv_port, cli_port, cli_vtag, CHUNK_COOKIE_ACK, 0u8)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l3 as u16) }
  pos = pos + 2usize + l3

  // 4..11: Multi-stream DATA (with TSN+1 delayed -> HoL isolation on SID 1,2,3 and U=1 + dup TSN+3)
  let d_tsn_off = [0u32, 2u32, 3u32, 4u32, 5u32, 6u32, 7u32, 3u32]
  let d_sid     = [0u16, 0u16, 1u16, 2u16, 3u16, 0u16, 1u16, 1u16]
  let d_ssn     = [0u16, 2u16, 0u16, 0u16, 0u16, 0u16, 1u16, 0u16]
  let d_flg     = [3u8,  3u8,  3u8,  3u8,  3u8,  7u8,  3u8,  3u8]
  let d_len     = [35usize, 37usize, 40usize, 33usize, 38usize, 29usize, 42usize, 40usize]
  for di in 0usize..8usize {
    let pl: usize = d_len[di]
    let pbase: usize = (seed as usize) * 13usize + (d_tsn_off[di] as usize) * 7usize
    let mut dl: usize = 0usize
    if true {
      let sd: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 128usize)]
      if sd.len() >= 32usize + pl {
        dl = sctp_build_data_gen(
          crc_tbl, sd, cli_port, srv_port, srv_vtag,
          d_flg[di], cli_tsn + d_tsn_off[di], d_sid[di], d_ssn[di], 51u32 + (d_sid[di] as u32), pbase, pl
        )
      }
    }
    if wire.len() >= pos + 2usize { w16be(wire, pos, dl as u16) }
    pos = pos + 2usize + dl
  }

  // 12: SACK with Gap-Ack Block [2..7] and Duplicate TSN [cli_tsn + 3]
  gap_s[0usize] = 2u16; gap_e[0usize] = 7u16
  dups[0usize] = cli_tsn + 3u32
  let mut l12: usize = 0usize
  if true {
    let s12: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 64usize)]
    if gap_s.len() >= 1usize && gap_e.len() >= 1usize && dups.len() >= 1usize && s12.len() >= (28usize + (1usize * 4usize)) + (1usize * 4usize) {
      l12 = sctp_build_sack(crc_tbl, s12, srv_port, cli_port, cli_vtag, cli_tsn, a_rwnd - 254u32, gap_s, gap_e, 1usize, dups, 1usize)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l12 as u16) }
  pos = pos + 2usize + l12

  // 13: Retransmitted DATA TSN+1 SID=0 SSN=1 (unblocks SID 0 SSN=2!)
  let pbase13: usize = (seed as usize) * 13usize + 7usize
  let mut l13: usize = 0usize
  if true {
    let s13: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 128usize)]
    if s13.len() >= 32usize + 36usize {
      l13 = sctp_build_data_gen(
        crc_tbl, s13, cli_port, srv_port, srv_vtag,
        3u8, cli_tsn + 1u32, 0u16, 1u16, 51u32, pbase13, 36usize
      )
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l13 as u16) }
  pos = pos + 2usize + l13

  // 14: SACK with full cumulative TSN ack (cum=cli_tsn+7, 0 gaps, 0 dups)
  let mut l14: usize = 0usize
  if true {
    let s14: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 40usize)]
    if s14.len() >= (28usize + (0usize * 4usize)) + (0usize * 4usize) {
      l14 = sctp_build_sack(crc_tbl, s14, srv_port, cli_port, cli_vtag, cli_tsn + 7u32, a_rwnd, gap_s, gap_e, 0usize, dups, 0usize)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l14 as u16) }
  pos = pos + 2usize + l14

  // 15: HEARTBEAT
  let mut l15: usize = 0usize
  if true {
    let s15: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 40usize)]
    if s15.len() >= 36usize {
      l15 = sctp_build_heartbeat(crc_tbl, s15, cli_port, srv_port, srv_vtag, CHUNK_HEARTBEAT, hb)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l15 as u16) }
  pos = pos + 2usize + l15

  // 16: HEARTBEAT-ACK
  let mut l16: usize = 0usize
  if true {
    let s16: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 40usize)]
    if s16.len() >= 36usize {
      l16 = sctp_build_heartbeat(crc_tbl, s16, srv_port, cli_port, cli_vtag, CHUNK_HEARTBEAT_ACK, hb)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l16 as u16) }
  pos = pos + 2usize + l16

  // 17: SHUTDOWN
  let mut l17: usize = 0usize
  if true {
    let s17: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 24usize)]
    if s17.len() >= 20usize {
      l17 = sctp_build_shutdown(crc_tbl, s17, cli_port, srv_port, srv_vtag, srv_tsn - 1u32)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l17 as u16) }
  pos = pos + 2usize + l17

  // 18: SHUTDOWN-ACK
  let mut l18: usize = 0usize
  if true {
    let s18: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 20usize)]
    if s18.len() >= 16usize {
      l18 = sctp_build_simple_chunk(crc_tbl, s18, srv_port, cli_port, cli_vtag, CHUNK_SHUTDOWN_ACK, 0u8)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l18 as u16) }
  pos = pos + 2usize + l18

  // 19: SHUTDOWN-COMPLETE
  let mut l19: usize = 0usize
  if true {
    let s19: &mut [u8] = &mut wire[(pos + 2usize)..(pos + 20usize)]
    if s19.len() >= 16usize {
      l19 = sctp_build_simple_chunk(crc_tbl, s19, cli_port, srv_port, srv_vtag, CHUNK_SHUTDOWN_COMPLETE, 0u8)
    }
  }
  if wire.len() >= pos + 2usize { w16be(wire, pos, l19 as u16) }
  pos = pos + 2usize + l19

  pos
}

// Strict RFC 9260 session replay & verification
// stats[0]=digest, stats[1]=pkts, stats[2]=ordered_deliv, stats[3]=unordered_deliv,
// stats[4]=hol_isolated, stats[5]=final_cwnd, stats[6]=final_ssthresh
fn verify_session_ws(
  wire: &[u8], wlen: usize, stats: &mut [u64],
  crc_tbl: &[u32], sha_k: &[u32],
  st: &mut [u32], w: &mut [u32], ipad_st: &mut [u32], opad_st: &mut [u32],
  hdr: &mut [u32], rx_meta: &mut [u64], rx_next_ssn: &mut [u16], rx_pend_cnt: &mut [usize],
  rx_pend_ssn: &mut [u16], rx_pend_hash: &mut [u64], rx_dups: &mut [u32],
  gap_s: &mut [u16], gap_e: &mut [u16], cc: &mut [u32], last_hb: &mut [u8]
) -> i32
  requires wire.len() >= wlen && stats.len() >= 7usize && crc_tbl.len() >= 2048usize &&
           sha_k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize &&
           ipad_st.len() >= 8usize && opad_st.len() >= 8usize &&
           hdr.len() >= 5usize && rx_meta.len() >= 7usize && rx_next_ssn.len() >= MAX_STREAMS &&
           rx_pend_cnt.len() >= MAX_STREAMS && rx_pend_ssn.len() >= 64usize &&
           rx_pend_hash.len() >= 64usize && rx_dups.len() >= MAX_SACK_DUPS &&
           gap_s.len() >= MAX_SACK_GAPS && gap_e.len() >= MAX_SACK_GAPS &&
           cc.len() >= 5usize && last_hb.len() >= 16usize
{
  if wlen < 24usize { return ERR_TRUNCATED }
  if wire[0usize] != 83u8 || wire[1usize] != 67u8 || wire[2usize] != 84u8 || wire[3usize] != 80u8 {
    return ERR_BAD_BUNDLE
  }
  if wire[4usize] != 1u8 { return ERR_BAD_BUNDLE }
  let exp_pkts: usize = r16be(wire, 6usize) as usize
  if exp_pkts == 0usize || exp_pkts > 256usize { return ERR_BAD_BUNDLE }

  let hm_s: &[u8] = &wire[8usize..24usize]
  if hm_s.len() < 16usize { return ERR_TRUNCATED }
  hmac_sha256_init_16(hm_s, sha_k, ipad_st, opad_st, w)
  let mut cli_state: u8 = ST_CLOSED
  let mut srv_state: u8 = ST_CLOSED
  let mut cli_vtag: u32 = 0u32
  let mut srv_vtag: u32 = 0u32
  let mut last_acked_tsn: u32 = 0u32
  let mut has_hb: bool = false
  let mut h: u64 = FNV_OFFSET
  let mut pos: usize = 24usize
  let mut pi: usize = 0usize

  cc_init(cc, 65536u32)

  while pi < exp_pkts {
    if pos + 2usize > wlen { return ERR_TRUNCATED }
    let plen: usize = r16be(wire, pos) as usize
    pos = pos + 2usize
    if plen < 16usize || pos + plen > wlen { return ERR_TRUNCATED }
    let pkt = &wire[pos..(pos + plen)]
    if pkt.len() < plen || pkt.len() < 16usize { return ERR_TRUNCATED }
    let vtag: u32 = r32be(pkt, 4usize)
    let wire_crc: u32 = r32le(pkt, 8usize)
    if wire_crc != sctp_packet_crc32c(crc_tbl, pkt, plen) { return ERR_BAD_CRC32C }

    let c0_len: usize = r16be(pkt, 14usize) as usize
    let c0_pad: usize = pad4(c0_len)
    if c0_len < 4usize { return ERR_BAD_CHUNK_LEN }
    if c0_len > plen - 12usize { return ERR_TRUNCATED }
    if 12usize + c0_pad > plen { return ERR_BAD_CHUNK_LEN }
    if 12usize + c0_pad < plen {
      let frc: i32 = sctp_validate_packet_framing(crc_tbl, pkt, plen, hdr)
      if frc != SCTP_OK { return frc }
    } else {
      let c0_type: u8 = pkt[12usize]
      if c0_type == CHUNK_INIT {
        if vtag != 0u32 { return ERR_ZERO_VTAG }
      } else {
        if vtag == 0u32 { return ERR_ZERO_VTAG }
      }
      let mut pad_i: usize = c0_len
      while pad_i < c0_pad {
        if pkt[12usize + pad_i] != 0u8 { return ERR_BAD_CHUNK_LEN }
        pad_i = pad_i + 1usize
      }
    }

    let mut coff: usize = 12usize
    while coff < plen {
      let ctype: u8 = pkt[coff]
      let cflags: u8 = pkt[coff + 1usize]
      if pkt.len() < (coff + 2usize) + 2usize { return ERR_TRUNCATED }
      let clen: usize = r16be(pkt, coff + 2usize) as usize

      if ctype == CHUNK_INIT {
        if cli_state != ST_CLOSED || clen < 20usize || pkt.len() < (coff + 4usize) + 4usize || pkt.len() < (coff + 8usize) + 4usize || pkt.len() < (coff + 12usize) + 2usize || pkt.len() < (coff + 14usize) + 2usize || pkt.len() < (coff + 16usize) + 4usize { return ERR_BAD_STATE }
        cli_vtag = r32be(pkt, coff + 4usize)
        let a_rwnd: u32 = r32be(pkt, coff + 8usize)
        let os: u16 = r16be(pkt, coff + 12usize)
        let mis: u16 = r16be(pkt, coff + 14usize)
        let init_tsn: u32 = r32be(pkt, coff + 16usize)
        if cli_vtag == 0u32 || a_rwnd < 1500u32 || os == 0u16 || mis == 0u16 { return ERR_BAD_STATE }
        cli_state = ST_COOKIE_WAIT
        rx_init(init_tsn, rx_meta, rx_next_ssn, rx_pend_cnt)
        last_acked_tsn = init_tsn - 1u32
        cc_init(cc, a_rwnd)
      } else if ctype == CHUNK_INIT_ACK {
        if cli_state != ST_COOKIE_WAIT || vtag != cli_vtag || clen < 24usize || pkt.len() < (coff + 4usize) + 4usize || pkt.len() < (coff + 20usize) + 2usize || pkt.len() < (coff + 22usize) + 2usize { return ERR_BAD_STATE }
        srv_vtag = r32be(pkt, coff + 4usize)
        if srv_vtag == 0u32 { return ERR_ZERO_VTAG }
        let ptype: u16 = r16be(pkt, coff + 20usize)
        let plen_p: usize = r16be(pkt, coff + 22usize) as usize
        if ptype != PARAM_STATE_COOKIE || plen_p != 4usize + COOKIE_LEN || 24usize + COOKIE_LEN > clen {
          return ERR_BAD_COOKIE
        }
        let ck_s: &[u8] = &pkt[(coff + 24usize)..(coff + 24usize + COOKIE_LEN)]
        if ck_s.len() < COOKIE_LEN { return ERR_BAD_COOKIE }
        let crc_ok: i32 = sctp_verify_cookie_mid(ipad_st, opad_st, ck_s, COOKIE_LEN, sha_k, st, w)
        if crc_ok != SCTP_OK { return crc_ok }
        cli_state = ST_COOKIE_ECHOED
      } else if ctype == CHUNK_COOKIE_ECHO {
        if cli_state != ST_COOKIE_ECHOED || vtag != srv_vtag || clen != 4usize + COOKIE_LEN || pkt.len() < (coff + 8usize) + 4usize || pkt.len() < (coff + 12usize) + 4usize { return ERR_BAD_COOKIE }
        let ck_s: &[u8] = &pkt[(coff + 4usize)..(coff + 4usize + COOKIE_LEN)]
        if ck_s.len() < COOKIE_LEN { return ERR_BAD_COOKIE }
        let ck_rc: i32 = sctp_verify_cookie_mid(ipad_st, opad_st, ck_s, COOKIE_LEN, sha_k, st, w)
        if ck_rc != SCTP_OK { return ck_rc }
        // Verify cookie binds exact vtags
        let ck_cli: u32 = r32be(pkt, coff + 8usize)
        let ck_srv: u32 = r32be(pkt, coff + 12usize)
        if ck_cli != cli_vtag || ck_srv != srv_vtag { return ERR_BAD_COOKIE }
        srv_state = ST_ESTABLISHED
      } else if ctype == CHUNK_COOKIE_ACK {
        if cli_state != ST_COOKIE_ECHOED || srv_state != ST_ESTABLISHED || vtag != cli_vtag || clen != 4usize {
          return ERR_BAD_STATE
        }
        cli_state = ST_ESTABLISHED
      } else if ctype == CHUNK_DATA {
        if cli_state != ST_ESTABLISHED || srv_state != ST_ESTABLISHED || vtag != srv_vtag || clen < 16usize || pkt.len() < (coff + 4usize) + 4usize || pkt.len() < (coff + 8usize) + 2usize || pkt.len() < (coff + 10usize) + 2usize {
          return ERR_BAD_STATE
        }
        let tsn: u32 = r32be(pkt, coff + 4usize)
        let sid: u16 = r16be(pkt, coff + 8usize)
        let ssn: u16 = r16be(pkt, coff + 10usize)
        let dlen: usize = clen - 16usize
        let ds: &[u8] = &pkt[(coff + 16usize)..(coff + clen)]
        if ds.len() < dlen { return ERR_TRUNCATED }
        let drc: i32 = rx_ingest_data(
          tsn, cflags, sid, ssn, ds, dlen,
          rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash, rx_dups
        )
        if drc != SCTP_OK { return drc }
      } else if ctype == CHUNK_SACK {
        if cli_state != ST_ESTABLISHED || vtag != cli_vtag { return ERR_BAD_STATE }
        let src: i32 = sctp_validate_sack_chunk(pkt, coff, clen)
        if src != SCTP_OK { return src }
        if pkt.len() < (coff + 4usize) + 4usize || pkt.len() < (coff + 12usize) + 2usize || pkt.len() < (coff + 14usize) + 2usize { return ERR_TRUNCATED }
        let s_cum: u32 = r32be(pkt, coff + 4usize)
        let n_gaps: usize = r16be(pkt, coff + 12usize) as usize
        let n_dups: usize = r16be(pkt, coff + 14usize) as usize
        // Cross-check SACK cumulative TSN & gap blocks against receiver state
        let exp_cum: u32 = rx_meta[0usize] as u32
        if s_cum != exp_cum { return ERR_BAD_STATE }
        let exp_ng: usize = rx_extract_gaps(rx_meta[1usize], gap_s, gap_e)
        if n_gaps != exp_ng { return ERR_SACK_OVERFLOW }
        for gi in 0usize..n_gaps {
          if pkt.len() < ((coff + 16usize) + (gi * 4usize)) + 2usize || pkt.len() < ((coff + 18usize) + (gi * 4usize)) + 2usize { return ERR_TRUNCATED }
          let gs: u16 = r16be(pkt, coff + 16usize + gi * 4usize)
          let ge: u16 = r16be(pkt, coff + 18usize + gi * 4usize)
          if gs != gap_s[gi] || ge != gap_e[gi] { return ERR_SACK_OVERFLOW }
        }
        let newly_pkts: u32 = if tsn_lt(last_acked_tsn, s_cum) { s_cum - last_acked_tsn } else { 0u32 }
        last_acked_tsn = s_cum
        cc_on_sack(cc, newly_pkts * 400u32, n_gaps, n_gaps > 0usize && n_dups > 0usize)
        rx_meta[5usize] = 0u64
      } else if ctype == CHUNK_HEARTBEAT {
        if cli_state != ST_ESTABLISHED || vtag != srv_vtag || clen != 24usize || pkt.len() < (coff + 4usize) + 2usize || pkt.len() < (coff + 6usize) + 2usize { return ERR_BAD_STATE }
        if r16be(pkt, coff + 4usize) != PARAM_HEARTBEAT_INFO || r16be(pkt, coff + 6usize) != 20u16 {
          return ERR_BAD_STATE
        }
        let hbs: &[u8] = &pkt[(coff + 8usize)..(coff + 24usize)]
        if hbs.len() < 16usize { return ERR_TRUNCATED }
        copy_slice(last_hb, hbs, 16usize)
        has_hb = true
      } else if ctype == CHUNK_HEARTBEAT_ACK {
        if !has_hb || vtag != cli_vtag || clen != 24usize { return ERR_BAD_STATE }
        let hbs: &[u8] = &pkt[(coff + 8usize)..(coff + 24usize)]
        if hbs.len() < 16usize { return ERR_BAD_STATE }
        if !ct_bytes_eq_slice(last_hb, hbs, 16usize) {
          return ERR_BAD_STATE
        }
        has_hb = false
      } else if ctype == CHUNK_SHUTDOWN {
        if cli_state != ST_ESTABLISHED || vtag != srv_vtag || clen != 8usize { return ERR_BAD_STATE }
        cli_state = ST_SHUTDOWN_SENT
        srv_state = ST_SHUTDOWN_RECEIVED
      } else if ctype == CHUNK_SHUTDOWN_ACK {
        if cli_state != ST_SHUTDOWN_SENT || srv_state != ST_SHUTDOWN_RECEIVED || vtag != cli_vtag || clen != 4usize {
          return ERR_BAD_STATE
        }
        srv_state = ST_SHUTDOWN_ACK_SENT
      } else if ctype == CHUNK_SHUTDOWN_COMPLETE {
        if srv_state != ST_SHUTDOWN_ACK_SENT || vtag != srv_vtag || clen != 4usize { return ERR_BAD_STATE }
        cli_state = ST_CLOSED
        srv_state = ST_CLOSED
      } else {
        return ERR_BAD_STATE
      }

      coff = coff + pad4(clen)
    }

    h = fnv1a_slice(h, pkt, plen)
    pos = pos + plen
    pi = pi + 1usize
  }

  if pos != wlen { return ERR_BAD_BUNDLE }
  if cli_state != ST_CLOSED || srv_state != ST_CLOSED { return ERR_BAD_STATE }

  h = fnv1a_u64(h, rx_meta[6usize])
  h = fnv1a_u64(h, cc[0usize] as u64)
  h = fnv1a_u64(h, cc[1usize] as u64)
  stats[0usize] = h
  stats[1usize] = exp_pkts as u64
  stats[2usize] = rx_meta[2usize]
  stats[3usize] = rx_meta[3usize]
  stats[4usize] = rx_meta[4usize]
  stats[5usize] = cc[0usize] as u64
  stats[6usize] = cc[1usize] as u64
  SCTP_OK
}

// ============================================================================
// 8. 20-Case Selftest (Official Vectors + RFC 9260 + Rejections)
// ============================================================================

fn run_selftest(out_digest: &mut [u64]) -> i32 {
  region sr {
    let mut crc_tbl = alloc<u32>(2048usize) in sr
    let mut sha_k = alloc<u32>(64usize) in sr
    crc32c_init_table(crc_tbl)
    sha256_init_k(sha_k)

    let mut st = alloc<u32>(8usize) in sr
    let mut ipad_st = alloc<u32>(8usize) in sr
    let mut opad_st = alloc<u32>(8usize) in sr
    let mut w = alloc<u32>(64usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    let mut kpad = alloc<u8>(64usize) in sr
    let mut inner = alloc<u8>(192usize) in sr
    let mut d32 = alloc<u8>(32usize) in sr
    let mut exp32 = alloc<u8>(32usize) in sr
    let mut msg = alloc<u8>(64usize) in sr
    let mut key = alloc<u8>(64usize) in sr

    let mut passed: i32 = 0i32
    let mut h: u64 = FNV_OFFSET

    // 1. RFC 9260 Appendix B CRC-32C("123456789") == 0xE3069283 (slicing-by-4)
    let ml1: usize = fill_str_buf(msg, "123456789")
    let c32c: u32 = if msg.len() >= ml1 { crc32c_buf(crc_tbl, msg, ml1) } else { 0u32 }
    if c32c == 0xE3069283u32 { passed = passed + 1i32 }
    h = fnv1a_u64(h, c32c as u64)

    // 2. FIPS 180-4 SHA-256("abc")
    let ml2: usize = fill_str_buf(msg, "abc")
    if msg.len() >= ml2 { sha256_ws(msg, ml2, d32, sha_k, st, w, blk) }
    let _ = hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp32)
    if ct_bytes_eq_slice(d32, exp32, 32usize) { passed = passed + 1i32 }
    h = fnv1a_slice(h, d32, 32usize)

    // 3. RFC 4231 TC2 HMAC-SHA256("Jefe", "what do ya want for nothing?")
    let kl3: usize = fill_str_buf(key, "Jefe")
    let ml3: usize = fill_str_buf(msg, "what do ya want for nothing?")
    if key.len() >= kl3 && msg.len() >= ml3 {
      hmac_sha256_ws(key, kl3, msg, ml3, d32, sha_k, st, w, blk, kpad, inner)
    }
    let _ = hex_to_bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", exp32)
    if ct_bytes_eq_slice(d32, exp32, 32usize) { passed = passed + 1i32 }
    h = fnv1a_slice(h, d32, 32usize)

    // 4. IEEE CRC-32("123456789") == 0xCBF43926 (PNG integrity)
    let ml4: usize = fill_str_buf(msg, "123456789")
    let m4s: &[u8] = &msg[0usize..ml4]
    let cieee: u32 = if m4s.len() >= ml4 { crc32_ieee_slice(m4s, ml4) } else { 0u32 }
    if cieee == 0xCBF43926u32 { passed = passed + 1i32 }
    h = fnv1a_u64(h, cieee as u64)

    // 5. Full 20-packet RFC 9260 session build + strict verification (4-way, HoL, SACK, HB, SHUTDOWN)
    let mut wire = alloc<u8>(4096usize) in sr
    let mut pkt = alloc<u8>(256usize) in sr
    let mut cookie = alloc<u8>(64usize) in sr
    let mut secret = alloc<u8>(16usize) in sr
    let mut pay = alloc<u8>(64usize) in sr
    let mut hb = alloc<u8>(16usize) in sr
    let mut gap_s = alloc<u16>(MAX_SACK_GAPS) in sr
    let mut gap_e = alloc<u16>(MAX_SACK_GAPS) in sr
    let mut dups = alloc<u32>(MAX_SACK_DUPS) in sr
    let mut hdr = alloc<u32>(5usize) in sr
    let mut rx_meta = alloc<u64>(7usize) in sr
    let mut rx_next_ssn = alloc<u16>(MAX_STREAMS) in sr
    let mut rx_pend_cnt = alloc<usize>(MAX_STREAMS) in sr
    let mut rx_pend_ssn = alloc<u16>(64usize) in sr
    let mut rx_pend_hash = alloc<u64>(64usize) in sr
    let mut rx_dups = alloc<u32>(MAX_SACK_DUPS) in sr
    let mut cc = alloc<u32>(5usize) in sr
    let mut last_hb = alloc<u8>(16usize) in sr
    let mut stats = alloc<u64>(7usize) in sr

    let wlen: usize = build_demo_session_ws(
      42u64, wire, crc_tbl, sha_k, st, w, ipad_st, opad_st,
      cookie, secret, pay, hb, gap_s, gap_e, dups
    )
    let rc5: i32 = if wire.len() >= wlen {
      verify_session_ws(
        wire, wlen, stats, crc_tbl, sha_k, st, w, ipad_st, opad_st,
        hdr, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash,
        rx_dups, gap_s, gap_e, cc, last_hb
      )
    } else { ERR_TRUNCATED }
    // Expect: 20 pkts, 7 ordered deliveries, 1 unordered delivery, 5 HoL-isolated deliveries
    if rc5 == SCTP_OK && stats[1usize] == 20u64 && stats[2usize] == 7u64 &&
       stats[3usize] == 1u64 && stats[4usize] == 5u64 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, stats[0usize])

    // 6. RFC 1982 TSN 32-bit wrap-around arithmetic
    if tsn_lt(0xFFFFFFFEu32, 0x00000002u32) && !tsn_lt(0x00000002u32, 0xFFFFFFFEu32) &&
       tsn_le(0xFFFFFFFFu32, 0x00000000u32) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 6u64)

    // 7. Stateless SYN-flood cookie binding (verify rejects wrong secret & accepts exact)
    sctp_make_cookie(secret, 0x11112222u32, 0x33334444u32, 100u32, 200u32, 5000u16, 9899u16, 4u16, 4u16, 1u32, cookie, d32, sha_k, st, w, blk, kpad, inner)
    let ok7: i32 = sctp_verify_cookie(secret, cookie, COOKIE_LEN, d32, sha_k, st, w, blk, kpad, inner)
    secret[0usize] = secret[0usize] ^ 1u8
    let bad7: i32 = sctp_verify_cookie(secret, cookie, COOKIE_LEN, d32, sha_k, st, w, blk, kpad, inner)
    secret[0usize] = secret[0usize] ^ 1u8
    if ok7 == SCTP_OK && bad7 == ERR_BAD_COOKIE { passed = passed + 1i32 }
    h = fnv1a_u64(h, 7u64)

    // 8. Multi-stream HoL isolation direct check (SID 0 blocked, SID 1 & U=1 deliver immediately)
    rx_init(1000u32, rx_meta, rx_next_ssn, rx_pend_cnt)
    let _ = rx_ingest_data(1000u32, 3u8, 0u16, 0u16, msg, 4usize, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash, rx_dups)
    let _ = rx_ingest_data(1002u32, 3u8, 0u16, 2u16, msg, 4usize, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash, rx_dups)
    let _ = rx_ingest_data(1003u32, 3u8, 1u16, 0u16, msg, 4usize, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash, rx_dups)
    let _ = rx_ingest_data(1004u32, 7u8, 0u16, 0u16, msg, 4usize, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash, rx_dups)
    let ng8: usize = rx_extract_gaps(rx_meta[1usize], gap_s, gap_e)
    if rx_meta[0usize] == 1000u64 && rx_meta[2usize] == 2u64 && rx_meta[3usize] == 1u64 &&
       rx_meta[4usize] == 2u64 && ng8 == 1usize && gap_s[0usize] == 2u16 && gap_e[0usize] == 4u16 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, rx_meta[6usize])

    // 9. Unblocking SID 0 on missing TSN 1001 drains buffered SSN 2 and clears gap
    let _ = rx_ingest_data(1001u32, 3u8, 0u16, 1u16, msg, 4usize, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash, rx_dups)
    if rx_meta[0usize] == 1004u64 && rx_meta[1usize] == 0u64 && rx_meta[2usize] == 4u64 && rx_pend_cnt[0usize] == 0usize {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, rx_meta[6usize])

    // 10. RFC 9260 cwnd / ssthresh slow-start, fast-retransmit halving, and congestion avoidance
    cc_init(cc, 65536u32)
    let c0: u32 = cc[0usize]
    cc_on_sack(cc, 1200u32, 0usize, false)
    let c1: u32 = cc[0usize]
    cc_on_sack(cc, 0u32, 1usize, true)
    let c2: u32 = cc[0usize]
    let ss2: u32 = cc[1usize]
    cc_on_sack(cc, 6000u32, 0usize, false)
    let c3: u32 = cc[0usize]
    cc_on_sack(cc, 6000u32, 0usize, false)
    if c0 == 4380u32 && c1 == 5580u32 && c2 == 4800u32 && ss2 == 4800u32 && c3 == 6000u32 && cc[0usize] == 7200u32 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, (cc[0usize] as u64) ^ ((cc[1usize] as u64) << 16u64))

    // 11. Bad CRC-32C (1-bit flip) -> ERR_BAD_CRC32C
    let mut mutw = alloc<u8>(4096usize) in sr
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    mutw[30usize] = mutw[30usize] ^ 1u8
    if mutw.len() >= wlen {
      if verify_session_ws(mutw, wlen, stats, crc_tbl, sha_k, st, w, ipad_st, opad_st, hdr, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash, rx_dups, gap_s, gap_e, cc, last_hb) == ERR_BAD_CRC32C {
        passed = passed + 1i32
      }
    }
    h = fnv1a_u64(h, 11u64)

    // 12. Tampered HMAC-SHA256 State Cookie (with valid recomputed CRC-32C!) -> ERR_BAD_COOKIE
    let l_ce: usize = sctp_build_cookie_echo(crc_tbl, pkt, 40000u16, 9899u16, 0x33334444u32, cookie)
    pkt[20usize] = pkt[20usize] ^ 1u8
    if pkt.len() >= l_ce && l_ce >= 12usize {
      let _ = sctp_finalize_pkt(crc_tbl, pkt, l_ce, 40000u16, 9899u16, 0x33334444u32)
      let cks: &[u8] = &pkt[16usize..80usize]
      if cks.len() >= COOKIE_LEN {
        if sctp_validate_packet_framing(crc_tbl, pkt, l_ce, hdr) == SCTP_OK &&
           sctp_verify_cookie(secret, cks, COOKIE_LEN, d32, sha_k, st, w, blk, kpad, inner) == ERR_BAD_COOKIE {
          passed = passed + 1i32
        }
      }
    }
    h = fnv1a_u64(h, 12u64)

    // 13. Zero verification tag on non-INIT packet -> ERR_ZERO_VTAG
    let l_ck: usize = sctp_build_simple_chunk(crc_tbl, pkt, 9899u16, 40000u16, 0u32, CHUNK_COOKIE_ACK, 0u8)
    if pkt.len() >= l_ck {
      if sctp_validate_packet_framing(crc_tbl, pkt, l_ck, hdr) == ERR_ZERO_VTAG {
        passed = passed + 1i32
      }
    }
    h = fnv1a_u64(h, 13u64)

    // 14. Non-zero verification tag on INIT packet -> ERR_ZERO_VTAG
    let l_in: usize = sctp_build_init(crc_tbl, pkt, 40000u16, 9899u16, 0x1111u32, 65536u32, 4u16, 4u16, 100u32)
    if pkt.len() >= l_in && l_in >= 12usize {
      let _ = sctp_finalize_pkt(crc_tbl, pkt, l_in, 40000u16, 9899u16, 0x9999u32)
      if sctp_validate_packet_framing(crc_tbl, pkt, l_in, hdr) == ERR_ZERO_VTAG {
        passed = passed + 1i32
      }
    }
    h = fnv1a_u64(h, 14u64)

    // 15. Truncated chunk / packet -> ERR_TRUNCATED
    let l_da: usize = sctp_build_data(crc_tbl, pkt, 40000u16, 9899u16, 0x2222u32, 3u8, 1000u32, 0u16, 0u16, 51u32, msg, 8usize)
    if l_da >= 16usize && pkt.len() >= l_da - 4usize {
      let _ = sctp_finalize_pkt(crc_tbl, pkt, l_da - 4usize, 40000u16, 9899u16, 0x2222u32)
      if sctp_validate_packet_framing(crc_tbl, pkt, l_da - 4usize, hdr) == ERR_TRUNCATED {
        passed = passed + 1i32
      }
    }
    h = fnv1a_u64(h, 15u64)

    // 16. Invalid chunk length (< 4) -> ERR_BAD_CHUNK_LEN
    let _ = sctp_build_simple_chunk(crc_tbl, pkt, 40000u16, 9899u16, 0x2222u32, CHUNK_COOKIE_ACK, 0u8)
    write_u16_be(pkt, 14usize, 2u16)
    let _ = sctp_finalize_pkt(crc_tbl, pkt, 16usize, 40000u16, 9899u16, 0x2222u32)
    if sctp_validate_packet_framing(crc_tbl, pkt, 16usize, hdr) == ERR_BAD_CHUNK_LEN {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 16u64)

    // 17. Out-of-order / overlapping SACK Gap-Ack Blocks -> ERR_SACK_OVERFLOW
    gap_s[0usize] = 4u16; gap_e[0usize] = 6u16
    gap_s[1usize] = 5u16; gap_e[1usize] = 8u16
    let l_sk1: usize = sctp_build_sack(crc_tbl, pkt, 9899u16, 40000u16, 0x1111u32, 1000u32, 65536u32, gap_s, gap_e, 2usize, dups, 0usize)
    if sctp_validate_sack_chunk(pkt, 12usize, l_sk1 - 12usize) == ERR_SACK_OVERFLOW {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 17u64)

    // 18. SACK Gap/Dup count overflow (> 32) -> ERR_SACK_OVERFLOW
    let _ = sctp_build_sack(crc_tbl, pkt, 9899u16, 40000u16, 0x1111u32, 1000u32, 65536u32, gap_s, gap_e, 0usize, dups, 0usize)
    write_u16_be(pkt, 24usize, 33u16)
    if sctp_validate_sack_chunk(pkt, 12usize, 16usize) == ERR_SACK_OVERFLOW {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 18u64)

    // 19. Non-zero chunk padding byte -> ERR_BAD_CHUNK_LEN
    let l_dp: usize = sctp_build_data(crc_tbl, pkt, 40000u16, 9899u16, 0x2222u32, 3u8, 1000u32, 0u16, 0u16, 51u32, msg, 5usize)
    pkt[l_dp - 1usize] = 0xAAu8
    if pkt.len() >= l_dp && l_dp >= 12usize {
      let _ = sctp_finalize_pkt(crc_tbl, pkt, l_dp, 40000u16, 9899u16, 0x2222u32)
      if sctp_validate_packet_framing(crc_tbl, pkt, l_dp, hdr) == ERR_BAD_CHUNK_LEN {
        passed = passed + 1i32
      }
    }
    h = fnv1a_u64(h, 19u64)

    // 20. Truncated bundle & bad bundle magic -> ERR_TRUNCATED / ERR_BAD_BUNDLE
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    mutw[0usize] = 88u8
    let r20a: i32 = if wire.len() >= wlen - 7usize {
      verify_session_ws(wire, wlen - 7usize, stats, crc_tbl, sha_k, st, w, ipad_st, opad_st, hdr, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash, rx_dups, gap_s, gap_e, cc, last_hb)
    } else { ERR_TRUNCATED }
    let r20b: i32 = if mutw.len() >= wlen {
      verify_session_ws(mutw, wlen, stats, crc_tbl, sha_k, st, w, ipad_st, opad_st, hdr, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash, rx_dups, gap_s, gap_e, cc, last_hb)
    } else { ERR_TRUNCATED }
    if r20a == ERR_TRUNCATED && r20b == ERR_BAD_BUNDLE {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 20u64)

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 9. Parallel Multi-Association SCTP Batching (par for 15c, reused workspace)
// ============================================================================

fn run_bench_shard_ws(
  shard_idx: usize, s0: usize, s1: usize, crc_tbl: &[u32], sha_k: &[u32],
  st: &mut [u32], ipad_st: &mut [u32], opad_st: &mut [u32], w: &mut [u32],
  wire: &mut [u8], cookie: &mut [u8], secret: &mut [u8], pay: &mut [u8], hb: &mut [u8],
  gap_s: &mut [u16], gap_e: &mut [u16], dups: &mut [u32], hdr: &mut [u32],
  rx_meta: &mut [u64], rx_next_ssn: &mut [u16], rx_pend_cnt: &mut [usize],
  rx_pend_ssn: &mut [u16], rx_pend_hash: &mut [u64], rx_dups: &mut [u32],
  cc: &mut [u32], last_hb: &mut [u8], stats: &mut [u64]
) -> u64
  requires crc_tbl.len() >= 2048usize && sha_k.len() >= 64usize &&
           st.len() >= 8usize && ipad_st.len() >= 8usize && opad_st.len() >= 8usize && w.len() >= 64usize &&
           wire.len() >= 4096usize && cookie.len() >= 64usize && secret.len() >= 16usize &&
           pay.len() >= 64usize && hb.len() >= 16usize &&
           gap_s.len() >= MAX_SACK_GAPS && gap_e.len() >= MAX_SACK_GAPS && dups.len() >= MAX_SACK_DUPS &&
           hdr.len() >= 5usize && rx_meta.len() >= 7usize && rx_next_ssn.len() >= MAX_STREAMS &&
           rx_pend_cnt.len() >= MAX_STREAMS && rx_pend_ssn.len() >= 64usize &&
           rx_pend_hash.len() >= 64usize && rx_dups.len() >= MAX_SACK_DUPS &&
           cc.len() >= 5usize && last_hb.len() >= 16usize && stats.len() >= 7usize
{
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, shard_idx as u64)
  let mut s: usize = s0
  while s < s1 {
    let wlen: usize = build_demo_session_ws(
      s as u64, wire, crc_tbl, sha_k, st, w, ipad_st, opad_st,
      cookie, secret, pay, hb, gap_s, gap_e, dups
    )
    let rc: i32 = if wire.len() >= wlen {
      verify_session_ws(
        wire, wlen, stats, crc_tbl, sha_k, st, w, ipad_st, opad_st,
        hdr, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash,
        rx_dups, gap_s, gap_e, cc, last_hb
      )
    } else { ERR_TRUNCATED }
    h = fnv1a_u64(h, s as u64)
    h = fnv1a_u64(h, rc as u64)
    h = fnv1a_u64(h, stats[0usize])
    s = s + 1usize
  }
  if h == 0u64 { 1u64 } else { h }
}

fn run_bench_shard(shard_idx: usize, s0: usize, s1: usize, crc_tbl: &[u32], sha_k: &[u32]) -> u64
  requires crc_tbl.len() >= 2048usize && sha_k.len() >= 64usize
{
  region sr {
    let mut st = alloc<u32>(8usize) in sr
    let mut ipad_st = alloc<u32>(8usize) in sr
    let mut opad_st = alloc<u32>(8usize) in sr
    let mut w = alloc<u32>(64usize) in sr
    let mut wire = alloc<u8>(4096usize) in sr
    let mut cookie = alloc<u8>(64usize) in sr
    let mut secret = alloc<u8>(16usize) in sr
    let mut pay = alloc<u8>(64usize) in sr
    let mut hb = alloc<u8>(16usize) in sr
    let mut gap_s = alloc<u16>(MAX_SACK_GAPS) in sr
    let mut gap_e = alloc<u16>(MAX_SACK_GAPS) in sr
    let mut dups = alloc<u32>(MAX_SACK_DUPS) in sr
    let mut hdr = alloc<u32>(5usize) in sr
    let mut rx_meta = alloc<u64>(7usize) in sr
    let mut rx_next_ssn = alloc<u16>(MAX_STREAMS) in sr
    let mut rx_pend_cnt = alloc<usize>(MAX_STREAMS) in sr
    let mut rx_pend_ssn = alloc<u16>(64usize) in sr
    let mut rx_pend_hash = alloc<u64>(64usize) in sr
    let mut rx_dups = alloc<u32>(MAX_SACK_DUPS) in sr
    let mut cc = alloc<u32>(5usize) in sr
    let mut last_hb = alloc<u8>(16usize) in sr
    let mut stats = alloc<u64>(7usize) in sr
    run_bench_shard_ws(
      shard_idx, s0, s1, crc_tbl, sha_k,
      st, ipad_st, opad_st, w, wire, cookie, secret, pay, hb,
      gap_s, gap_e, dups, hdr, rx_meta, rx_next_ssn, rx_pend_cnt,
      rx_pend_ssn, rx_pend_hash, rx_dups, cc, last_hb, stats
    )
  }
}

#tile(60)
fn run_bench_par(n_assoc: usize, n_shards: usize, crc_tbl: &[u32], sha_k: &[u32], s_dig: &mut [u64]) -> ()
  requires s_dig.len() >= n_shards && crc_tbl.len() >= 2048usize && sha_k.len() >= 64usize
{
  let total_slots: usize = if n_shards >= 64usize { n_shards } else { 64usize }
  par for s in 0usize..total_slots {
    if s < n_shards {
      let s0: usize = (s * n_assoc) / n_shards
      let s1: usize = ((s + 1usize) * n_assoc) / n_shards
      s_dig[s] = run_bench_shard(s, s0, s1, crc_tbl, sha_k)
    }
  }
}

// ============================================================================
// 10. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum SCTP Dashboard PNG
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

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + count
  while nbits[0usize] >= 8u32 {
    if pos[0usize] < out.len {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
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
  let mut li: usize = 28usize
  if mlen < 258usize {
    li = 0usize
    while li < 28usize && lb[li + 1usize] <= mlen { li = li + 1usize }
  }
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
  let mut di: usize = 0usize
  while di < 29usize && db[di + 1usize] <= dist { di = di + 1usize }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if de[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db[di]) as u32, de[di]) }
}

fn encode_png_rgba_deflate(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = row_bytes + 1usize
  let raw_len: usize = h * row_raw
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let srow: usize = y * row_bytes
      let drow: usize = y * row_raw
      fbuf[drow] = 0u8
      copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let mut ihdr_crc: u32 = 0u32
    if true {
      let s_ih: &[u8] = &out[ihdr_s..p]
      if s_ih.len() >= p - ihdr_s { ihdr_crc = crc32_ieee_slice(s_ih, p - ihdr_s) }
    }
    write_u32_be(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr; pos[0usize] = p
    let mut acc = alloc<u64>(1usize) in pr; acc[0usize] = 0u64
    let mut nbits = alloc<u32>(1usize) in pr; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let dists = [1usize, 4usize, row_raw]
        for di in 0usize..3usize {
          let d: usize = dists[di]
          if i >= d && d <= 32768usize {
            let mut m: usize = 0usize
            while m < max_m && fbuf[i + m] == fbuf[i - d + m] { m = m + 1usize }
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
    let mut idat_crc: u32 = 0u32
    if true {
      let s_id: &[u8] = &out[idat_crc_s..p]
      if s_id.len() >= p - idat_crc_s { idat_crc = crc32_ieee_slice(s_id, p - idat_crc_s) }
    }
    write_u32_be(out, p, idat_crc); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let mut iend_crc: u32 = 0u32
    if true {
      let s_ie: &[u8] = &out[iend_s..p]
      if s_ie.len() >= 4usize { iend_crc = crc32_ieee_slice(s_ie, 4usize) }
    }
    write_u32_be(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, col: u32) -> () {
  let r: u8 = ((col >> 16u32) & 255u32) as u8
  let g: u8 = ((col >> 8u32) & 255u32) as u8
  let b: u8 = (col & 255u32) as u8
  let mut y: usize = y0
  let y1: usize = if y0 + rh < h { y0 + rh } else { h }
  let x1: usize = if x0 + rw < w { x0 + rw } else { w }
  while y < y1 {
    let mut x: usize = x0
    while x < x1 {
      let o: usize = (y * w + x) * 4usize
      rgba[o] = r; rgba[o + 1usize] = g; rgba[o + 2usize] = b; rgba[o + 3usize] = 255u8
      x = x + 1usize
    }
    y = y + 1usize
  }
}

fn draw_box(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, bw: usize, fill: u32, brd: u32) -> () {
  fill_rect(rgba, w, h, x0, y0, rw, rh, fill)
  fill_rect(rgba, w, h, x0, y0, rw, bw, brd)
  fill_rect(rgba, w, h, x0, y0 + rh - bw, rw, bw, brd)
  fill_rect(rgba, w, h, x0, y0, bw, rh, brd)
  fill_rect(rgba, w, h, x0 + rw - bw, y0, bw, rh, brd)
}

fn draw_arrow_right(rgba: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, y: usize, col: u32) -> () {
  if x1 <= x0 + 6usize { return }
  fill_rect(rgba, w, h, x0, y - 1usize, x1 - x0 - 4usize, 3usize, col)
  for k in 0usize..6usize {
    fill_rect(rgba, w, h, x1 - 6usize + k, y - (5usize - k), 1usize, (5usize - k) * 2usize + 1usize, col)
  }
}

fn draw_arrow_left(rgba: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, y: usize, col: u32) -> () {
  if x1 <= x0 + 6usize { return }
  fill_rect(rgba, w, h, x0 + 4usize, y - 1usize, x1 - x0 - 4usize, 3usize, col)
  for k in 0usize..6usize {
    fill_rect(rgba, w, h, x0 + k, y - k, 1usize, k * 2usize + 1usize, col)
  }
}

fn glyph_row(c: u8, row: usize) -> u8 {
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch == 65u8 { let g = [14u8,17u8,17u8,31u8,17u8,17u8,17u8]; return g[row] }
  if ch == 66u8 { let g = [30u8,17u8,17u8,30u8,17u8,17u8,30u8]; return g[row] }
  if ch == 67u8 { let g = [14u8,17u8,16u8,16u8,16u8,17u8,14u8]; return g[row] }
  if ch == 68u8 { let g = [28u8,18u8,17u8,17u8,17u8,18u8,28u8]; return g[row] }
  if ch == 69u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,31u8]; return g[row] }
  if ch == 70u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,16u8]; return g[row] }
  if ch == 71u8 { let g = [14u8,17u8,16u8,23u8,17u8,17u8,14u8]; return g[row] }
  if ch == 72u8 { let g = [17u8,17u8,17u8,31u8,17u8,17u8,17u8]; return g[row] }
  if ch == 73u8 { let g = [14u8,4u8,4u8,4u8,4u8,4u8,14u8]; return g[row] }
  if ch == 74u8 { let g = [7u8,2u8,2u8,2u8,18u8,18u8,12u8]; return g[row] }
  if ch == 75u8 { let g = [17u8,18u8,20u8,24u8,20u8,18u8,17u8]; return g[row] }
  if ch == 76u8 { let g = [16u8,16u8,16u8,16u8,16u8,16u8,31u8]; return g[row] }
  if ch == 77u8 { let g = [17u8,27u8,21u8,21u8,17u8,17u8,17u8]; return g[row] }
  if ch == 78u8 { let g = [17u8,25u8,21u8,19u8,17u8,17u8,17u8]; return g[row] }
  if ch == 79u8 { let g = [14u8,17u8,17u8,17u8,17u8,17u8,14u8]; return g[row] }
  if ch == 80u8 { let g = [30u8,17u8,17u8,30u8,16u8,16u8,16u8]; return g[row] }
  if ch == 81u8 { let g = [14u8,17u8,17u8,17u8,21u8,18u8,13u8]; return g[row] }
  if ch == 82u8 { let g = [30u8,17u8,17u8,30u8,20u8,18u8,17u8]; return g[row] }
  if ch == 83u8 { let g = [15u8,16u8,16u8,14u8,1u8,1u8,30u8]; return g[row] }
  if ch == 84u8 { let g = [31u8,4u8,4u8,4u8,4u8,4u8,4u8]; return g[row] }
  if ch == 85u8 { let g = [17u8,17u8,17u8,17u8,17u8,17u8,14u8]; return g[row] }
  if ch == 86u8 { let g = [17u8,17u8,17u8,17u8,17u8,10u8,4u8]; return g[row] }
  if ch == 87u8 { let g = [17u8,17u8,17u8,21u8,21u8,27u8,17u8]; return g[row] }
  if ch == 88u8 { let g = [17u8,17u8,10u8,4u8,10u8,17u8,17u8]; return g[row] }
  if ch == 89u8 { let g = [17u8,17u8,10u8,4u8,4u8,4u8,4u8]; return g[row] }
  if ch == 90u8 { let g = [31u8,1u8,2u8,4u8,8u8,16u8,31u8]; return g[row] }
  if ch == 48u8 { let g = [14u8,17u8,19u8,21u8,25u8,17u8,14u8]; return g[row] }
  if ch == 49u8 { let g = [4u8,12u8,4u8,4u8,4u8,4u8,14u8]; return g[row] }
  if ch == 50u8 { let g = [14u8,17u8,1u8,6u8,8u8,16u8,31u8]; return g[row] }
  if ch == 51u8 { let g = [30u8,1u8,1u8,14u8,1u8,1u8,30u8]; return g[row] }
  if ch == 52u8 { let g = [2u8,6u8,10u8,18u8,31u8,2u8,2u8]; return g[row] }
  if ch == 53u8 { let g = [31u8,16u8,30u8,1u8,1u8,17u8,14u8]; return g[row] }
  if ch == 54u8 { let g = [14u8,16u8,30u8,17u8,17u8,17u8,14u8]; return g[row] }
  if ch == 55u8 { let g = [31u8,1u8,2u8,4u8,8u8,8u8,8u8]; return g[row] }
  if ch == 56u8 { let g = [14u8,17u8,17u8,14u8,17u8,17u8,14u8]; return g[row] }
  if ch == 57u8 { let g = [14u8,17u8,17u8,15u8,1u8,1u8,14u8]; return g[row] }
  if ch == 45u8 { let g = [0u8,0u8,0u8,31u8,0u8,0u8,0u8]; return g[row] }
  if ch == 95u8 { let g = [0u8,0u8,0u8,0u8,0u8,0u8,31u8]; return g[row] }
  if ch == 58u8 { let g = [0u8,4u8,4u8,0u8,4u8,4u8,0u8]; return g[row] }
  if ch == 46u8 { let g = [0u8,0u8,0u8,0u8,0u8,12u8,12u8]; return g[row] }
  if ch == 47u8 { let g = [1u8,2u8,2u8,4u8,8u8,8u8,16u8]; return g[row] }
  if ch == 40u8 { let g = [2u8,4u8,8u8,8u8,8u8,4u8,2u8]; return g[row] }
  if ch == 41u8 { let g = [8u8,4u8,2u8,2u8,2u8,4u8,8u8]; return g[row] }
  if ch == 61u8 { let g = [0u8,0u8,31u8,0u8,31u8,0u8,0u8]; return g[row] }
  if ch == 62u8 { let g = [16u8,8u8,4u8,2u8,4u8,8u8,16u8]; return g[row] }
  if ch == 60u8 { let g = [2u8,4u8,8u8,16u8,8u8,4u8,2u8]; return g[row] }
  if ch == 44u8 { let g = [0u8,0u8,0u8,0u8,4u8,4u8,8u8]; return g[row] }
  if ch == 43u8 { let g = [0u8,4u8,4u8,31u8,4u8,4u8,0u8]; return g[row] }
  if ch == 124u8 { let g = [4u8,4u8,4u8,4u8,4u8,4u8,4u8]; return g[row] }
  if ch == 91u8 { let g = [14u8,8u8,8u8,8u8,8u8,8u8,14u8]; return g[row] }
  if ch == 93u8 { let g = [14u8,2u8,2u8,2u8,2u8,2u8,14u8]; return g[row] }
  if ch == 38u8 { let g = [12u8,18u8,20u8,8u8,21u8,18u8,13u8]; return g[row] }
  if ch == 35u8 { let g = [10u8,10u8,31u8,10u8,31u8,10u8,10u8]; return g[row] }
  0u8
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, col: u32) -> () {
  let n: usize = s.len()
  let mut x: usize = x0
  for i in 0usize..n {
    let c: u8 = str_byte(s, i)
    for r in 0usize..7usize {
      let bits: u8 = glyph_row(c, r)
      for b in 0usize..5usize {
        if ((bits >> (4usize - b) as u8) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, x + b * scale, y0 + r * scale, scale, scale, col)
        }
      }
    }
    x = x + 6usize * scale
  }
}

fn render_sctp_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Deep Phase Quantum background (#070913)
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Top Banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 76usize, 2usize, 0x0d1328u32, 0x38bdf8u32)
    fill_rect(rgba, w, h, 24usize, 18usize, 8usize, 76usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 32usize, 3usize, "PHASE_SCTP - RFC 9260 MULTI-STREAM ENGINE", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 66usize, 2usize, "4-WAY COOKIE HANDSHAKE  |  HOL STREAM ISOLATION  |  SACK GAP-ACK  |  CRC-32C S4", 0xa855f7u32)
    draw_box(rgba, w, h, 1296usize, 34usize, 260usize, 44usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1316usize, 49usize, 2usize, "PURE PHASE ARM64", 0x22d3eeu32)

    // =========================================================================
    // Panel 1 (Top-Left, 24..776, 112..540): 4-Way Handshake & SYN-Flood Defense
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 112usize, 752usize, 428usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 128usize, 2usize, "RFC 9260 4-WAY HANDSHAKE & STATELESS COOKIE DEFENSE", 0x38bdf8u32)

    draw_box(rgba, w, h, 52usize, 162usize, 180usize, 40usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 78usize, 175usize, 2usize, "CLIENT A", 0x22d3eeu32)
    draw_box(rgba, w, h, 564usize, 162usize, 180usize, 40usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 590usize, 175usize, 2usize, "SERVER B", 0xa855f7u32)

    fill_rect(rgba, w, h, 141usize, 202usize, 3usize, 224usize, 0x2563ebu32)
    fill_rect(rgba, w, h, 653usize, 202usize, 3usize, 224usize, 0x7c3aedu32)

    // 1. INIT
    draw_text(rgba, w, h, 172usize, 212usize, 2usize, "1. INIT (VTAG=0, TAG_A, TSN_A)", 0x38bdf8u32)
    draw_arrow_right(rgba, w, h, 148usize, 648usize, 238usize, 0x22d3eeu32)
    // 2. INIT-ACK
    draw_text(rgba, w, h, 172usize, 256usize, 2usize, "2. INIT-ACK + HMAC-SHA256 COOKIE", 0xa855f7u32)
    draw_arrow_left(rgba, w, h, 148usize, 648usize, 282usize, 0xa855f7u32)
    // 3. COOKIE-ECHO
    draw_text(rgba, w, h, 172usize, 300usize, 2usize, "3. COOKIE-ECHO (VTAG=TAG_B)", 0x38bdf8u32)
    draw_arrow_right(rgba, w, h, 148usize, 648usize, 326usize, 0x22d3eeu32)
    // 4. COOKIE-ACK
    draw_text(rgba, w, h, 172usize, 344usize, 2usize, "4. COOKIE-ACK -> ESTABLISHED", 0x22d3eeu32)
    draw_arrow_left(rgba, w, h, 148usize, 648usize, 370usize, 0x7c3aedu32)

    draw_text(rgba, w, h, 172usize, 392usize, 2usize, "ZERO SERVER TCB ALLOCATED ON INIT", 0x94a3b8u32)

    // Common Header + CRC-32C Wire Box
    draw_box(rgba, w, h, 44usize, 434usize, 712usize, 88usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 446usize, 2usize, "SCTP WIRE: 12B COMMON HDR + 4B PADDED TLV CHUNKS", 0x38bdf8u32)
    draw_box(rgba, w, h, 60usize, 474usize, 150usize, 34usize, 1usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 72usize, 484usize, 2usize, "PORTS 4B", 0xe2e8f0u32)
    draw_box(rgba, w, h, 218usize, 474usize, 140usize, 34usize, 1usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 232usize, 484usize, 2usize, "VTAG 4B", 0xe2e8f0u32)
    draw_box(rgba, w, h, 366usize, 474usize, 176usize, 34usize, 1usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 380usize, 484usize, 2usize, "CRC-32C 4B", 0xe2e8f0u32)
    draw_box(rgba, w, h, 550usize, 474usize, 190usize, 34usize, 1usize, 0x181538u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 562usize, 484usize, 2usize, "CHUNKS + PAD", 0xe2e8f0u32)

    // =========================================================================
    // Panel 2 (Top-Right, 796..1576, 112..540): Multi-Stream HoL Isolation
    // =========================================================================
    draw_box(rgba, w, h, 796usize, 112usize, 780usize, 428usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 816usize, 128usize, 2usize, "MULTI-STREAM HEAD-OF-LINE (HOL) ISOLATION", 0xa855f7u32)
    draw_text(rgba, w, h, 816usize, 154usize, 2usize, "LOSS ON STREAM 0 (TSN 1001) NEVER STALLS STREAMS 1..3 OR U=1", 0x94a3b8u32)

    let slabels = [
      "SID 0 (ORD):",
      "SID 1 (ORD):",
      "SID 2 (ORD):",
      "SID 3 (ORD):",
      "SID 0 (U=1):"
    ]
    for si in 0usize..5usize {
      let sy: usize = 194usize + si * 58usize
      draw_text(rgba, w, h, 816usize, sy + 12usize, 2usize, slabels[si], 0x38bdf8u32)
      fill_rect(rgba, w, h, 980usize, sy + 20usize, 560usize, 2usize, 0x1e293bu32)
    }

    // Stream 0: TSN 1000 OK, TSN 1001 LOST (violet), TSN 1002 BUFFERED, TSN 1001 RTX -> DELIVER
    draw_box(rgba, w, h, 980usize, 194usize, 116usize, 40usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 992usize, 207usize, 2usize, "TSN 1000", 0x22d3eeu32)
    draw_box(rgba, w, h, 1108usize, 194usize, 128usize, 40usize, 2usize, 0x2e1042u32, 0xa855f7u32)
    draw_text(rgba, w, h, 1118usize, 207usize, 2usize, "1001 LOST", 0xa855f7u32)
    draw_box(rgba, w, h, 1248usize, 194usize, 134usize, 40usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1258usize, 207usize, 2usize, "1002 HOLD", 0xe2e8f0u32)
    draw_box(rgba, w, h, 1394usize, 194usize, 152usize, 40usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1404usize, 207usize, 2usize, "RTX -> OK", 0x22d3eeu32)

    // Stream 1: TSN 1003 DELIVER, TSN 1007 DELIVER
    draw_box(rgba, w, h, 1108usize, 252usize, 180usize, 40usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1120usize, 265usize, 2usize, "1003 DELIVER", 0x22d3eeu32)
    draw_box(rgba, w, h, 1310usize, 252usize, 180usize, 40usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1322usize, 265usize, 2usize, "1007 DELIVER", 0x22d3eeu32)

    // Stream 2: TSN 1004 DELIVER
    draw_box(rgba, w, h, 1164usize, 310usize, 180usize, 40usize, 2usize, 0x0f2540u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 1176usize, 323usize, 2usize, "1004 DELIVER", 0x38bdf8u32)

    // Stream 3: TSN 1005 DELIVER
    draw_box(rgba, w, h, 1220usize, 368usize, 180usize, 40usize, 2usize, 0x0f2540u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 1232usize, 381usize, 2usize, "1005 DELIVER", 0x38bdf8u32)

    // Unordered U=1: TSN 1006 DELIVER IMMEDIATELY
    draw_box(rgba, w, h, 1276usize, 426usize, 236usize, 40usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 1288usize, 439usize, 2usize, "1006 U=1 INSTANT", 0xa855f7u32)

    draw_text(rgba, w, h, 816usize, 492usize, 2usize, "RESULT: 5 HOL-ISOLATED DELIVERIES WHILE TSN 1001 MISSING", 0x22d3eeu32)

    // =========================================================================
    // Panel 3 (Bottom-Left, 24..880, 560..880): SACK Gap-Ack & cwnd Control
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 560usize, 856usize, 320usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 576usize, 2usize, "SACK GAP-ACK BLOCKS, DUP TSN & RFC 9260 CWND CONTROL", 0x22d3eeu32)

    // TSN Bitmap Bar (TSN 1000..1007)
    draw_box(rgba, w, h, 44usize, 608usize, 816usize, 114usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 620usize, 2usize, "SACK #1: CUM_TSN=1000  |  GAP_BLOCK=[2..7]  |  DUP=[1003]", 0x38bdf8u32)
    let tsn_lbl = ["1000", "1001", "1002", "1003", "1004", "1005", "1006", "1007"]
    for ti in 0usize..8usize {
      let tx: usize = 60usize + ti * 98usize
      let tfill: u32 = if ti == 0usize { 0x0e2a3eu32 } else if ti == 1usize { 0x2e1042u32 } else if ti == 3usize { 0x1b153du32 } else { 0x0f2540u32 }
      let tbrd: u32  = if ti == 0usize { 0x22d3eeu32 } else if ti == 1usize { 0xa855f7u32 } else if ti == 3usize { 0x7c3aedu32 } else { 0x38bdf8u32 }
      draw_box(rgba, w, h, tx, 650usize, 88usize, 54usize, 2usize, tfill, tbrd)
      draw_text(rgba, w, h, tx + 16usize, 658usize, 2usize, tsn_lbl[ti], 0xe2e8f0u32)
      let stxt: str = if ti == 0usize { "CUM" } else if ti == 1usize { "MISS" } else if ti == 3usize { "DUP" } else { "GAP" }
      draw_text(rgba, w, h, tx + 18usize, 682usize, 2usize, stxt, tbrd)
    }

    // cwnd / ssthresh bar chart
    draw_box(rgba, w, h, 44usize, 738usize, 816usize, 124usize, 2usize, 0x091020u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 60usize, 750usize, 2usize, "CONGESTION WINDOW (MTU=1200B): SLOW START -> FAST RTX -> CA", 0xa855f7u32)
    let cw_lbl = ["INIT 4380", "SS 5580", "RTX 4800", "CA 7200", "SSTH 4800"]
    let cw_w   = [184usize, 224usize, 196usize, 260usize, 196usize]
    let cw_col = [0x38bdf8u32, 0x22d3eeu32, 0xa855f7u32, 0x22d3eeu32, 0x7c3aedu32]
    for ci in 0usize..5usize {
      let cx: usize = 60usize + ci * 158usize
      draw_box(rgba, w, h, cx, 784usize, 144usize, 62usize, 2usize, 0x10182fu32, cw_col[ci])
      let bh: usize = (cw_w[ci] - 120usize) / 6usize
      fill_rect(rgba, w, h, cx + 10usize, 838usize - bh, 124usize, bh, cw_col[ci])
      draw_text(rgba, w, h, cx + 12usize, 792usize, 2usize, cw_lbl[ci], 0xe2e8f0u32)
    }

    // =========================================================================
    // Panel 4 (Bottom-Right, 900..1576, 560..880): Fail-Closed Matrix
    // =========================================================================
    draw_box(rgba, w, h, 900usize, 560usize, 676usize, 320usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 920usize, 576usize, 2usize, "FAIL-CLOSED MATRIX (RC=1, STDOUT=0 B)", 0xa855f7u32)

    let gates = [
      "1. BAD CRC-32C      -> ERR_BAD_CRC32C",
      "2. TAMPERED COOKIE  -> ERR_BAD_COOKIE",
      "3. ZERO VTAG NON-IN -> ERR_ZERO_VTAG",
      "4. TRUNCATED CHUNK  -> ERR_TRUNCATED",
      "5. BAD CHUNK LEN/PD -> ERR_BAD_CHUNK_LEN",
      "6. SACK GAP/DUP OVF -> ERR_SACK_OVERFLOW",
      "7. BAD STATE / IO   -> ERR_BAD_STATE / IO"
    ]
    for gi in 0usize..7usize {
      let gy: usize = 616usize + gi * 36usize
      fill_rect(rgba, w, h, 924usize, gy + 2usize, 10usize, 12usize, 0x22d3eeu32)
      draw_text(rgba, w, h, 944usize, gy, 2usize, gates[gi], 0xe2e8f0u32)
    }

    let mut png = alloc<u8>(2097152usize) in pr
    let psz: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if psz <= 0i64 { return false }
    write_file_all(path, plen, png, psz as usize)
  }
}

// ============================================================================
// 11. CLI Entrypoint (Zero Unsafe, Fail-Closed rc=1 / rc=2, NO_COLOR)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(1024usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_sctp - Pure-Phase RFC 9260 SCTP Multi-Stream Engine")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_sctp selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_sctp demo [--dump <path>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_sctp verify-session <path> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_sctp bench [--associations <N>] [--jobs <1|15>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_sctp render-png <out.png> [--no-color]")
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
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 20i32 {
        emit_err_msg(ERR_BAD_BUNDLE, "selftest failed")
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
        else { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
      }
      let mut crc_tbl = alloc<u32>(2048usize) in mr
      let mut sha_k = alloc<u32>(64usize) in mr
      crc32c_init_table(crc_tbl)
      sha256_init_k(sha_k)
      let mut st = alloc<u32>(8usize) in mr
      let mut ipad_st = alloc<u32>(8usize) in mr
      let mut opad_st = alloc<u32>(8usize) in mr
      let mut w = alloc<u32>(64usize) in mr
      let mut wire = alloc<u8>(4096usize) in mr
      let mut cookie = alloc<u8>(64usize) in mr
      let mut secret = alloc<u8>(16usize) in mr
      let mut pay = alloc<u8>(64usize) in mr
      let mut hb = alloc<u8>(16usize) in mr
      let mut gap_s = alloc<u16>(MAX_SACK_GAPS) in mr
      let mut gap_e = alloc<u16>(MAX_SACK_GAPS) in mr
      let mut dups = alloc<u32>(MAX_SACK_DUPS) in mr
      let mut hdr = alloc<u32>(5usize) in mr
      let mut rx_meta = alloc<u64>(7usize) in mr
      let mut rx_next_ssn = alloc<u16>(MAX_STREAMS) in mr
      let mut rx_pend_cnt = alloc<usize>(MAX_STREAMS) in mr
      let mut rx_pend_ssn = alloc<u16>(64usize) in mr
      let mut rx_pend_hash = alloc<u64>(64usize) in mr
      let mut rx_dups = alloc<u32>(MAX_SACK_DUPS) in mr
      let mut cc = alloc<u32>(5usize) in mr
      let mut last_hb = alloc<u8>(16usize) in mr
      let mut stats = alloc<u64>(7usize) in mr

      let wlen: usize = build_demo_session_ws(
        42u64, wire, crc_tbl, sha_k, st, w, ipad_st, opad_st,
        cookie, secret, pay, hb, gap_s, gap_e, dups
      )
      let rc: i32 = if wire.len() >= wlen {
        verify_session_ws(
          wire, wlen, stats, crc_tbl, sha_k, st, w, ipad_st, opad_st,
          hdr, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash,
          rx_dups, gap_s, gap_e, cc, last_hb
        )
      } else { ERR_TRUNCATED }
      if rc != SCTP_OK { emit_err_msg(rc, "demo verification failed"); return 1i32 }
      if dump_i > 0usize {
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, wire, wlen) { emit_err_msg(ERR_IO, "cannot write session"); return 1i32 }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS pkts=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " ord=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " unord=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " hol_iso=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " cwnd=")
      p = append_u64_dec(ob, p, stats[5usize])
      p = append_str(ob, p, " wire_bytes=")
      p = append_u64_dec(ob, p, wlen as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "verify-session") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_BUNDLE, "missing session path"); return 2i32 }
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      let mut wire = alloc<u8>(MAX_WIRE) in mr
      let fsz: i64 = read_file_all(pbuf, pl, wire, MAX_WIRE)
      if fsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read session"); return 1i32 }
      let mut crc_tbl = alloc<u32>(2048usize) in mr
      let mut sha_k = alloc<u32>(64usize) in mr
      crc32c_init_table(crc_tbl)
      sha256_init_k(sha_k)
      let mut st = alloc<u32>(8usize) in mr
      let mut ipad_st = alloc<u32>(8usize) in mr
      let mut opad_st = alloc<u32>(8usize) in mr
      let mut w = alloc<u32>(64usize) in mr
      let mut hdr = alloc<u32>(5usize) in mr
      let mut rx_meta = alloc<u64>(7usize) in mr
      let mut rx_next_ssn = alloc<u16>(MAX_STREAMS) in mr
      let mut rx_pend_cnt = alloc<usize>(MAX_STREAMS) in mr
      let mut rx_pend_ssn = alloc<u16>(64usize) in mr
      let mut rx_pend_hash = alloc<u64>(64usize) in mr
      let mut rx_dups = alloc<u32>(MAX_SACK_DUPS) in mr
      let mut gap_s = alloc<u16>(MAX_SACK_GAPS) in mr
      let mut gap_e = alloc<u16>(MAX_SACK_GAPS) in mr
      let mut cc = alloc<u32>(5usize) in mr
      let mut last_hb = alloc<u8>(16usize) in mr
      let mut stats = alloc<u64>(7usize) in mr

      let rc: i32 = if wire.len() >= (fsz as usize) {
        verify_session_ws(
          wire, fsz as usize, stats, crc_tbl, sha_k, st, w, ipad_st, opad_st,
          hdr, rx_meta, rx_next_ssn, rx_pend_cnt, rx_pend_ssn, rx_pend_hash,
          rx_dups, gap_s, gap_e, cc, last_hb
        )
      } else { ERR_TRUNCATED }
      if rc != SCTP_OK { emit_err_msg(rc, "session rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-session OK pkts=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " ord=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " unord=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " hol_iso=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "render-png") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_BUNDLE, "missing PNG path"); return 2i32 }
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      if !render_sctp_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "bench") {
      let mut n_assoc: usize = 24000usize
      let mut jobs: usize = 1usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--associations") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_BUNDLE, "bad --associations"); return 2i32 }
          n_assoc = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_BUNDLE, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
      }
      let n_shards: usize = 60usize
      let mut s_dig = alloc<u64>(n_shards) in mr
      let mut crc_tbl = alloc<u32>(2048usize) in mr
      let mut sha_k = alloc<u32>(64usize) in mr
      crc32c_init_table(crc_tbl)
      sha256_init_k(sha_k)
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        region sr1 {
          let mut st = alloc<u32>(8usize) in sr1
          let mut ipad_st = alloc<u32>(8usize) in sr1
          let mut opad_st = alloc<u32>(8usize) in sr1
          let mut w = alloc<u32>(64usize) in sr1
          let mut wire = alloc<u8>(4096usize) in sr1
          let mut cookie = alloc<u8>(64usize) in sr1
          let mut secret = alloc<u8>(16usize) in sr1
          let mut pay = alloc<u8>(64usize) in sr1
          let mut hb = alloc<u8>(16usize) in sr1
          let mut gap_s = alloc<u16>(MAX_SACK_GAPS) in sr1
          let mut gap_e = alloc<u16>(MAX_SACK_GAPS) in sr1
          let mut dups = alloc<u32>(MAX_SACK_DUPS) in sr1
          let mut hdr = alloc<u32>(5usize) in sr1
          let mut rx_meta = alloc<u64>(7usize) in sr1
          let mut rx_next_ssn = alloc<u16>(MAX_STREAMS) in sr1
          let mut rx_pend_cnt = alloc<usize>(MAX_STREAMS) in sr1
          let mut rx_pend_ssn = alloc<u16>(64usize) in sr1
          let mut rx_pend_hash = alloc<u64>(64usize) in sr1
          let mut rx_dups = alloc<u32>(MAX_SACK_DUPS) in sr1
          let mut cc = alloc<u32>(5usize) in sr1
          let mut last_hb = alloc<u8>(16usize) in sr1
          let mut stats = alloc<u64>(7usize) in sr1
          for s in 0usize..n_shards {
            let s0: usize = (s * n_assoc) / n_shards
            let s1: usize = ((s + 1usize) * n_assoc) / n_shards
            s_dig[s] = run_bench_shard_ws(
              s, s0, s1, crc_tbl, sha_k,
              st, ipad_st, opad_st, w, wire, cookie, secret, pay, hb,
              gap_s, gap_e, dups, hdr, rx_meta, rx_next_ssn, rx_pend_cnt,
              rx_pend_ssn, rx_pend_hash, rx_dups, cc, last_hb, stats
            )
          }
        }
      } else {
        run_bench_par(n_assoc, n_shards, crc_tbl, sha_k, s_dig)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      for s in 0usize..n_shards { d = fnv1a_u64(d, s_dig[s]) }
      let el_ns: u64 = t1 - t0
      let mut p: usize = append_str(ob, 0usize, "bench associations=")
      p = append_u64_dec(ob, p, n_assoc as u64)
      p = append_str(ob, p, " packets=")
      p = append_u64_dec(ob, p, (n_assoc as u64) * 20u64)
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

    emit_err_msg(ERR_BAD_BUNDLE, "unknown command")
    2i32
  }
}
