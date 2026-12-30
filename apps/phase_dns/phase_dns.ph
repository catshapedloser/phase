// phase_dns.ph - Pure-Phase Zero-Unsafe RFC 1035/3596/6891 DNS Wire Engine,
// Label-Compression Codec with CVE Defense, BIND Zonefile Compiler, and
// Multi-Core Packet-Stream Benchmark.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
//
// Supported Wire Record Types (11):
//   A (1), NS (2), CNAME (5), SOA (6), PTR (12), MX (15), TXT (16, multi-string),
//   AAAA (28), SRV (33), OPT/EDNS0 (41), CAA (257).
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, getenv)

use std::env::{env_get_bytes};
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd};
use std::net::{sock_close, sock_connect_ipv4_raw, sock_connect_ipv6_raw, tcp_send_off, tcp_recv_off};

// DNS Record Types
const TYPE_A: u16 = 1u16
const TYPE_NS: u16 = 2u16
const TYPE_CNAME: u16 = 5u16
const TYPE_SOA: u16 = 6u16
const TYPE_PTR: u16 = 12u16
const TYPE_MX: u16 = 15u16
const TYPE_TXT: u16 = 16u16
const TYPE_AAAA: u16 = 28u16
const TYPE_SRV: u16 = 33u16
const TYPE_OPT: u16 = 41u16
const TYPE_CAA: u16 = 257u16

const CLASS_IN: u16 = 1u16

// Strict Fail-Closed Error Codes
const DNS_OK: i32 = 0i32
const ERR_TRUNC_HDR: i32 = -1i32
const ERR_TRUNC_NAME: i32 = -2i32
const ERR_BAD_LABEL: i32 = -3i32
const ERR_PTR_LOOP: i32 = -4i32
const ERR_NAME_LONG: i32 = -5i32
const ERR_TRUNC_Q: i32 = -6i32
const ERR_TRUNC_RR: i32 = -7i32
const ERR_TRUNC_RDATA: i32 = -8i32
const ERR_RDATA_BOUNDS: i32 = -9i32
const ERR_BAD_RDATA: i32 = -10i32
const ERR_TRAILING: i32 = -11i32
const ERR_CAPACITY: i32 = -12i32

// Per-packet scratch capacities
const MAX_Q: usize = 64usize
const MAX_RR: usize = 256usize
const NAME_POOL_CAP: usize = 16384usize
const RDATA_POOL_CAP: usize = 32768usize
const COMP_CAP: usize = 256usize
const COMP_HT_CAP: usize = 64usize
const COMP_HT_MASK: usize = 63usize

// ============================================================================
// 1. Low-Level I/O, ANSI Color (--no-color / NO_COLOR), and Hash Utilities
// ============================================================================

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp_v: u64 = val
  let mut n: usize = 0usize
  while tmp_v > 0u64 {
    n = n + 1usize
    tmp_v = tmp_v / 10u64
  }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    let d: u8 = (48u64 + (v % 10u64)) as u8
    if off + i < buf.len() { buf[off + i] = d }
    v = v / 10u64
  }
  n
}

fn stdout_slice(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  let _w: i64 = write_stdout_bytes(&src[off..(off + len)])
}

fn stdout_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn stderr_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  region r {
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  stdout_u64(hundredths / 100u64)
  let frac: u64 = hundredths % 100u64
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn has_no_color_env() -> bool {
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
  }
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, 2i32)
  if sz < 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
  let _s0: i64 = lseek_fd(fd, 0i64, 0i32)
  let need: usize = sz as usize
  if need > cap || need > out.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -4i64 }
  return got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i64 {
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize || len > data.len() { return -1i64 }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return -1i64 }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &data[sent..len], len - sent)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  return sent as i64
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_ascii(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 1844674407370955161u64 { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn ascii_lower(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { return c + 32u8 }
  c
}

fn is_alnum_ascii(c: u8) -> bool {
  if c >= 48u8 && c <= 57u8 { return true }
  if c >= 65u8 && c <= 90u8 { return true }
  if c >= 97u8 && c <= 122u8 { return true }
  false
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn decode_hex_bytes(src: &[u8], slen: usize, out: &mut [u8], cap: usize) -> i64 {
  let mut o: usize = 0usize
  let mut hi: i32 = -1i32
  for i in 0usize..slen {
    let c: u8 = src[i]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 || c == 58u8 { continue }
    let hv: i32 = hex_val(c)
    if hv < 0i32 { return -1i64 }
    if hi < 0i32 {
      hi = hv
    } else {
      if o >= cap { return -2i64 }
      out[o] = ((hi << 4i32) | hv) as u8
      o = o + 1usize
      hi = -1i32
    }
  }
  if hi >= 0i32 { return -1i64 }
  o as i64
}

fn rd_u16_be(b: &[u8], off: usize) -> u16
  requires off + 2usize <= b.len()
{
  (((b[off] as u16) << 8u16) | (b[off + 1usize] as u16))
}

fn rd_u32_be(b: &[u8], off: usize) -> u32
  requires off + 4usize <= b.len()
{
  load_be32(b, off)
}

fn wr_u16_be(b: &mut [u8], off: usize, v: u16) -> ()
  requires off + 2usize <= b.len()
{
  b[off] = ((v >> 8u16) & 255u16) as u8
  b[off + 1usize] = (v & 255u16) as u8
}

fn wr_u32_be(b: &mut [u8], off: usize, v: u32) -> ()
  requires off + 4usize <= b.len()
{
  store_be32(b, off, v)
}

fn copy_bytes_fast(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize) -> ()
  requires dst_off + len <= dst.len() && src_off + len <= src.len()
{
  for k in 0usize..len {
    dst[dst_off + k] = src[src_off + k]
  }
}

fn fnv1a_init() -> u64 { 14695981039346656037u64 }

fn fnv1a_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

fn fnv1a_u16(h: u64, v: u16) -> u64 {
  let h1: u64 = fnv1a_byte(h, ((v >> 8u16) & 255u16) as u8)
  fnv1a_byte(h1, (v & 255u16) as u8)
}

fn fnv1a_u32(h: u64, v: u32) -> u64 {
  let h1: u64 = fnv1a_byte(h, ((v >> 24u32) & 255u32) as u8)
  let h2: u64 = fnv1a_byte(h1, ((v >> 16u32) & 255u32) as u8)
  let h3: u64 = fnv1a_byte(h2, ((v >> 8u32) & 255u32) as u8)
  fnv1a_byte(h3, (v & 255u32) as u8)
}

fn fnv1a_slice(h: u64, src: &[u8], off: usize, len: usize) -> u64 {
  if off + len > src.len() { return h }
  let mut acc: u64 = h
  let end: usize = off + len
  let mut p: usize = off
  while p < end {
    acc = wrapping_mul(acc ^ (src[p] as u64), 1099511628211u64)
    p = p + 1usize
  }
  acc
}

fn fnv1a_slice_ci(h: u64, src: &[u8], off: usize, len: usize) -> u64 {
  if off + len > src.len() { return h }
  let mut acc: u64 = h
  let end: usize = off + len
  let mut p: usize = off
  while p < end {
    let c: u8 = src[p]
    let lc: u8 = if c >= 65u8 && c <= 90u8 { c + 32u8 } else { c }
    acc = wrapping_mul(acc ^ (lc as u64), 1099511628211u64)
    p = p + 1usize
  }
  acc
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = x + 11400714819323198485u64
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn err_name(code: i32) -> str {
  if code == ERR_TRUNC_HDR { return "ERR_TRUNC_HDR" }
  if code == ERR_TRUNC_NAME { return "ERR_TRUNC_NAME" }
  if code == ERR_BAD_LABEL { return "ERR_BAD_LABEL" }
  if code == ERR_PTR_LOOP { return "ERR_PTR_LOOP" }
  if code == ERR_NAME_LONG { return "ERR_NAME_LONG" }
  if code == ERR_TRUNC_Q { return "ERR_TRUNC_Q" }
  if code == ERR_TRUNC_RR { return "ERR_TRUNC_RR" }
  if code == ERR_TRUNC_RDATA { return "ERR_TRUNC_RDATA" }
  if code == ERR_RDATA_BOUNDS { return "ERR_RDATA_BOUNDS" }
  if code == ERR_BAD_RDATA { return "ERR_BAD_RDATA" }
  if code == ERR_TRAILING { return "ERR_TRAILING" }
  if code == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

fn err_desc(code: i32) -> str {
  if code == ERR_TRUNC_HDR { return "truncated DNS header (< 12 bytes)" }
  if code == ERR_TRUNC_NAME { return "truncated domain name or label" }
  if code == ERR_BAD_LABEL { return "invalid label length or reserved type bits (0x40/0x80, >63B)" }
  if code == ERR_PTR_LOOP { return "compression pointer loop, forward/self pointer, or header pointer" }
  if code == ERR_NAME_LONG { return "decoded wire domain name exceeds 255 bytes" }
  if code == ERR_TRUNC_Q { return "truncated question section (missing QTYPE/QCLASS)" }
  if code == ERR_TRUNC_RR { return "truncated resource record header (< 10 bytes)" }
  if code == ERR_TRUNC_RDATA { return "RDATA length extends past end of packet" }
  if code == ERR_RDATA_BOUNDS { return "RDATA overrun or underrun inside record payload" }
  if code == ERR_BAD_RDATA { return "malformed RDATA or unsupported RR type" }
  if code == ERR_TRAILING { return "unexpected trailing bytes after ARCOUNT" }
  if code == ERR_CAPACITY { return "packet exceeds parser capacity (fail-closed, zero silent drops)" }
  "unknown error"
}

fn rr_type_name(t: u16) -> str {
  if t == TYPE_A { return "A" }
  if t == TYPE_NS { return "NS" }
  if t == TYPE_CNAME { return "CNAME" }
  if t == TYPE_SOA { return "SOA" }
  if t == TYPE_PTR { return "PTR" }
  if t == TYPE_MX { return "MX" }
  if t == TYPE_TXT { return "TXT" }
  if t == TYPE_AAAA { return "AAAA" }
  if t == TYPE_SRV { return "SRV" }
  if t == TYPE_OPT { return "OPT" }
  if t == TYPE_CAA { return "CAA" }
  "UNKNOWN"
}

// ============================================================================
// 2. RFC 1035 Section 4.1.4 Wire Name Decoder (CVE-Hardened) & Encoder
// ============================================================================

// Decodes a wire domain name starting at pkt[start..limit].
// Compression pointers may jump backward into pkt[12..pkt_len] with strict
// monotonic backward-only enforcement (ptr < cur_pos AND ptr < min_ptr),
// completely eliminating self-pointers, multi-hop pointer loops, forward
// pointers, and header pointers.
// Writes canonical uncompressed wire labels into out[out_off..out_cap].
// Returns:
//   >= 0: new stream position in pkt immediately after the name field
//   < 0 : strict DNS error code
// Also writes decoded wire name length to out_len[0] and pointer count to ptr_cnt[0].
fn dns_decode_name(
  pkt: &[u8],
  pkt_len: usize,
  start: usize,
  stream_limit: usize,
  out: &mut [u8],
  out_off: usize,
  out_cap: usize,
  out_len: &mut [usize],
  ptr_cnt: &mut [usize]
) -> i64
  requires out_len.len() >= 1usize && ptr_cnt.len() >= 1usize
{
  let mut pos: usize = start
  let pkt_buf_len: usize = pkt.len()
  let mut cur_lim: usize = if stream_limit < pkt_len { stream_limit } else { pkt_len }
  if cur_lim > pkt_buf_len { cur_lim = pkt_buf_len }
  let safe_out_cap: usize = if out_cap < out.len() { out_cap } else { out.len() }
  let pkt_lim_full: usize = if pkt_len < pkt_buf_len { pkt_len } else { pkt_buf_len }
  let mut end_pos: usize = 0usize
  let mut jumped: bool = false
  let mut min_ptr: usize = pkt_len
  let mut jumps: usize = 0usize
  let mut wlen: usize = 0usize

  while true {
    if pos >= cur_lim {
      return ERR_TRUNC_NAME as i64
    }
    let b: u8 = pkt[pos]
    let hi2: u8 = b & 192u8
    if hi2 == 192u8 {
      // 2-byte RFC 1035 compression pointer
      if pos + 1usize >= cur_lim {
        return ERR_TRUNC_NAME as i64
      }
      let ptr: usize = ((((b & 63u8) as usize) << 8usize) | (pkt[pos + 1usize] as usize))
      if ptr < 12usize || ptr >= pos || ptr >= min_ptr {
        return ERR_PTR_LOOP as i64
      }
      jumps = jumps + 1usize
      if jumps > 128usize {
        return ERR_PTR_LOOP as i64
      }
      if !jumped {
        end_pos = pos + 2usize
        jumped = true
      }
      min_ptr = ptr
      pos = ptr
      cur_lim = pkt_lim_full
    } else if hi2 != 0u8 {
      return ERR_BAD_LABEL as i64
    } else if b == 0u8 {
      if wlen + 1usize > 255usize {
        return ERR_NAME_LONG as i64
      }
      if out_off + wlen + 1usize > safe_out_cap {
        return ERR_CAPACITY as i64
      }
      out[out_off + wlen] = 0u8
      wlen = wlen + 1usize
      if !jumped {
        end_pos = pos + 1usize
      }
      out_len[0usize] = wlen
      ptr_cnt[0usize] = jumps
      return end_pos as i64
    } else {
      let llen: usize = b as usize
      if pos + 1usize + llen > cur_lim {
        return ERR_TRUNC_NAME as i64
      }
      if wlen + 1usize + llen + 1usize > 255usize {
        return ERR_NAME_LONG as i64
      }
      if out_off + wlen + 1usize + llen > safe_out_cap {
        return ERR_CAPACITY as i64
      }
      let dst_base: usize = out_off + wlen
      out[dst_base] = b
      if dst_base + 1usize + llen <= out.len() && pos + 1usize + llen <= pkt.len() {
        copy_bytes_fast(out, dst_base + 1usize, pkt, pos + 1usize, llen)
      } else {
        return ERR_CAPACITY as i64
      }
      wlen = wlen + 1usize + llen
      pos = pos + 1usize + llen
    }
  }
  ERR_TRUNC_NAME as i64
}

// Compare two uncompressed wire suffixes case-insensitively (RFC 1035 / RFC 4343).
// pkt[pkt_off..] is already in the output packet (may itself end in a compression pointer!).
// name[name_off..name_off+name_len] is an uncompressed wire name ending in 0x00.
fn wire_suffix_eq_ci(
  pkt: &[u8],
  pkt_off: usize,
  pkt_len: usize,
  name: &[u8],
  name_off: usize,
  name_end: usize
) -> bool {
  let pkt_cap: usize = if pkt_len < pkt.len() { pkt_len } else { pkt.len() }
  let name_cap: usize = if name_end < name.len() { name_end } else { name.len() }
  let mut pp: usize = pkt_off
  let mut np: usize = name_off
  let mut jumps: usize = 0usize
  while true {
    if np >= name_cap || pp >= pkt_cap { return false }
    let pb: u8 = pkt[pp]
    if (pb & 192u8) == 192u8 {
      if pp + 1usize >= pkt_cap { return false }
      let ptr: usize = ((((pb & 63u8) as usize) << 8usize) | (pkt[pp + 1usize] as usize))
      jumps = jumps + 1usize
      if ptr >= pp || jumps > 64usize { return false }
      pp = ptr
      continue
    }
    let nb: u8 = name[np]
    if pb != nb { return false }
    if nb == 0u8 { return true }
    let llen: usize = nb as usize
    let pp1: usize = pp + 1usize
    let np1: usize = np + 1usize
    if pp1 + llen > pkt_cap || np1 + llen > name_cap { return false }
    for k in 0usize..llen {
      let pa: u8 = pkt[pp1 + k]
      let na: u8 = name[np1 + k]
      if pa != na {
        let lpa: u8 = if pa >= 65u8 && pa <= 90u8 { pa + 32u8 } else { pa }
        let lna: u8 = if na >= 65u8 && na <= 90u8 { na + 32u8 } else { na }
        if lpa != lna { return false }
      }
    }
    pp = pp1 + llen
    np = np1 + llen
  }
  false
}

fn wire_label_hash_ci(name: &[u8], off: usize, llen: usize) -> u64 {
  let mut h: u64 = 5381u64
  if off + 1usize + llen > name.len() { return h }
  let b: u8 = name[off]
  h = ((h << 5usize) + h) ^ (b as u64)
  let base: usize = off + 1usize
  for k in 0usize..llen {
    let c: u8 = name[base + k]
    let lc: u8 = if c >= 65u8 && c <= 90u8 { c + 32u8 } else { c }
    h = ((h << 5usize) + h) ^ (lc as u64)
  }
  h
}

fn comp_ht_find(
  out: &[u8],
  op: usize,
  name: &[u8],
  np: usize,
  name_end: usize,
  sh: u64,
  comp_ht_off: &[u16],
  comp_ht_hash: &[u64],
  comp_ht_gen: &[u64],
  gen: u64
) -> usize
  requires comp_ht_off.len() >= 64usize && comp_ht_hash.len() >= 64usize && comp_ht_gen.len() >= 64usize
{
  let mut slot: usize = (sh as usize) & 63usize
  let mut probes: usize = 0usize
  while probes < 64usize {
    if comp_ht_gen[slot] != gen { return 65535usize }
    if comp_ht_hash[slot] == sh {
      let cand: usize = comp_ht_off[slot] as usize
      if wire_suffix_eq_ci(out, cand, op, name, np, name_end) {
        return cand
      }
    }
    slot = (slot + 1usize) & 63usize
    probes = probes + 1usize
  }
  65535usize
}

fn comp_ht_insert(
  off: usize,
  sh: u64,
  comp_ht_off: &mut [u16],
  comp_ht_hash: &mut [u64],
  comp_ht_gen: &mut [u64],
  gen: u64
) -> ()
  requires comp_ht_off.len() >= 64usize && comp_ht_hash.len() >= 64usize && comp_ht_gen.len() >= 64usize
{
  if off >= 16384usize { return }
  let mut slot: usize = (sh as usize) & 63usize
  let mut probes: usize = 0usize
  while probes < 64usize {
    if comp_ht_gen[slot] != gen {
      comp_ht_off[slot] = off as u16
      comp_ht_hash[slot] = sh
      comp_ht_gen[slot] = gen
      return
    }
    if comp_ht_hash[slot] == sh {
      return
    }
    slot = (slot + 1usize) & 63usize
    probes = probes + 1usize
  }
}

// Encodes an uncompressed wire name `name[name_off..name_off+name_len]` into
// `out[out_pos..out_cap]`, applying RFC 1035 Section 4.1.4 suffix compression
// when `allow_compress` is true. Uses O(L) bottom-up suffix hashing and O(1)
// generation-tagged open-addressed table lookup with fused find-or-insert.
fn dns_encode_name(
  name: &[u8],
  name_off: usize,
  name_len: usize,
  allow_compress: bool,
  out: &mut [u8],
  out_pos: usize,
  out_cap: usize,
  comp_ht_off: &mut [u16],
  comp_ht_hash: &mut [u64],
  comp_ht_gen: &mut [u64],
  lbl_off: &mut [usize],
  lbl_hash: &mut [u64],
  gen: u64
) -> i64
  requires comp_ht_off.len() >= 64usize && comp_ht_hash.len() >= 64usize && comp_ht_gen.len() >= 64usize && lbl_off.len() >= 128usize && lbl_hash.len() >= 128usize
{
  if name_len == 0usize || name_len > 255usize { return ERR_NAME_LONG as i64 }
  let name_end: usize = name_off + name_len
  if name_end > name.len() { return ERR_TRUNC_NAME as i64 }
  let safe_out_cap: usize = if out_cap < out.len() { out_cap } else { out.len() }
  let mut np: usize = name_off
  let mut op: usize = out_pos

  // Root label "." -> single 0x00 byte, never compressed
  if name[np] == 0u8 {
    if op + 1usize > safe_out_cap { return ERR_CAPACITY as i64 }
    out[op] = 0u8
    return (op + 1usize) as i64
  }

  if !allow_compress {
    while np < name_end {
      let b: u8 = name[np]
      if b == 0u8 {
        if op + 1usize > safe_out_cap { return ERR_CAPACITY as i64 }
        out[op] = 0u8
        return (op + 1usize) as i64
      }
      if b > 63u8 { return ERR_BAD_LABEL as i64 }
      let llen: usize = b as usize
      if np + 1usize + llen > name_end { return ERR_TRUNC_NAME as i64 }
      if op + 1usize + llen > safe_out_cap { return ERR_CAPACITY as i64 }
      out[op] = b
      if op + 1usize + llen <= out.len() {
        copy_bytes_fast(out, op + 1usize, name, np + 1usize, llen)
      } else {
        return ERR_CAPACITY as i64
      }
      op = op + 1usize + llen
      np = np + 1usize + llen
    }
    return ERR_TRUNC_NAME as i64
  }

  // Forward label scan: collect label offsets and individual label hashes in O(L)
  let mut nl: usize = 0usize
  let mut found_zero: bool = false
  while np < name_end {
    let b: u8 = name[np]
    if b == 0u8 {
      found_zero = true
      break
    }
    if b > 63u8 { return ERR_BAD_LABEL as i64 }
    let llen: usize = b as usize
    if np + 1usize + llen > name_end { return ERR_TRUNC_NAME as i64 }
    if nl >= 128usize { return ERR_NAME_LONG as i64 }
    let mut lh: u64 = 5381u64
    lh = ((lh << 5usize) + lh) ^ (b as u64)
    let base: usize = np + 1usize
    for k in 0usize..llen {
      let c: u8 = name[base + k]
      let lc: u8 = if c >= 65u8 && c <= 90u8 { c + 32u8 } else { c }
      lh = ((lh << 5usize) + lh) ^ (lc as u64)
    }
    lbl_off[nl] = np
    lbl_hash[nl] = lh
    nl = nl + 1usize
    np = base + llen
  }
  if !found_zero { return ERR_TRUNC_NAME as i64 }

  // Combine label hashes bottom-up into suffix hashes in O(L)
  let mut suf_h: u64 = 14695981039346656037u64
  let mut bi: usize = nl
  while bi > 0usize {
    bi = bi - 1usize
    suf_h = (wrapping_add(suf_h << 5usize, suf_h)) ^ lbl_hash[bi]
    lbl_hash[bi] = suf_h
  }

  // Emit labels; fused single-probe find-or-insert in hash table with early return on hit
  for li in 0usize..nl {
    let loff: usize = lbl_off[li & 127usize]
    let sh: u64 = lbl_hash[li & 127usize]
    let mut slot: usize = (sh as usize) & 63usize
    let mut probes: usize = 0usize
    while probes < 64usize {
      let s: usize = slot & 63usize
      if comp_ht_gen[s] != gen {
        if op < 16384usize {
          comp_ht_off[s] = op as u16
          comp_ht_hash[s] = sh
          comp_ht_gen[s] = gen
        }
        break
      }
      if comp_ht_hash[s] == sh {
        let cand: usize = comp_ht_off[s] as usize
        if wire_suffix_eq_ci(out, cand, op, name, loff, name_end) {
          if op + 2usize > safe_out_cap { return ERR_CAPACITY as i64 }
          if op + 2usize <= out.len() {
            wr_u16_be(out, op, (49152u16 | (cand as u16)))
          } else {
            return ERR_CAPACITY as i64
          }
          return (op + 2usize) as i64
        }
      }
      slot = slot + 1usize
      probes = probes + 1usize
    }
    let b: u8 = name[loff]
    let llen: usize = b as usize
    if op + 1usize + llen > safe_out_cap { return ERR_CAPACITY as i64 }
    out[op] = b
    if op + 1usize + llen <= out.len() && loff + 1usize + llen <= name.len() {
      copy_bytes_fast(out, op + 1usize, name, loff + 1usize, llen)
    } else {
      return ERR_CAPACITY as i64
    }
    op = op + 1usize + llen
  }
  if op + 1usize > safe_out_cap { return ERR_CAPACITY as i64 }
  out[op] = 0u8
  (op + 1usize) as i64
}

// ============================================================================
// 3. Full Wire Packet Parser (RFC 1035 / 3596 / 6891 / 2782 / 8659)
// ============================================================================

// Flat packet arrays layout:
//   hdr[0..6]: [id, flags, qdcount, ancount, nscount, arcount] (u16)
//   q_meta[i*4 + 0..4]: [name_off, name_len, qtype, qclass] (usize)
//   rr_meta[i*8 + 0..8]: [sec, name_off, name_len, type, class, ttl, rdata_off, rdata_len] (usize)
//   stats[0..2]: [total_rrs, total_ptrs] (usize)
fn dns_parse_packet_scratch(
  pkt: &[u8],
  pkt_len: usize,
  hdr: &mut [u16],
  q_meta: &mut [usize],
  rr_meta: &mut [usize],
  name_pool: &mut [u8],
  rdata_pool: &mut [u8],
  stats: &mut [usize],
  out_len: &mut [usize],
  ptr_cnt: &mut [usize]
) -> i32
  requires hdr.len() >= 6usize && q_meta.len() >= 256usize && rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize && stats.len() >= 2usize && out_len.len() >= 1usize && ptr_cnt.len() >= 1usize
{
  if pkt_len < 12usize || pkt_len > pkt.len() { return ERR_TRUNC_HDR }
  let id: u16 = rd_u16_be(pkt, 0usize)
  let flags: u16 = rd_u16_be(pkt, 2usize)
  let qd: u16 = rd_u16_be(pkt, 4usize)
  let an: u16 = rd_u16_be(pkt, 6usize)
  let ns: u16 = rd_u16_be(pkt, 8usize)
  let ar: u16 = rd_u16_be(pkt, 10usize)

  hdr[0usize] = id
  hdr[1usize] = flags
  hdr[2usize] = qd
  hdr[3usize] = an
  hdr[4usize] = ns
  hdr[5usize] = ar

  let qd_u: usize = qd as usize
  let an_u: usize = an as usize
  let ns_u: usize = ns as usize
  let ar_u: usize = ar as usize
  let total_rr: usize = an_u + ns_u + ar_u
  if qd_u > 64usize || total_rr > 256usize { return ERR_CAPACITY }

  let mut pos: usize = 12usize
  let mut name_pos: usize = 0usize
  let mut rdata_pos: usize = 0usize
  let mut total_ptrs: usize = 0usize

  // 1. Parse Question Section
    for qi in 0usize..qd_u {
      let next_p: i64 = dns_decode_name(
        pkt, pkt_len, pos, pkt_len,
        name_pool, name_pos, 16384usize, out_len, ptr_cnt
      )
      if next_p < 0i64 { return next_p as i32 }
      pos = next_p as usize
      total_ptrs = total_ptrs + ptr_cnt[0usize]
      if pos + 4usize > pkt_len { return ERR_TRUNC_Q }
      let qtype: u16 = if pos + 2usize <= pkt.len() { rd_u16_be(pkt, pos) } else { return ERR_TRUNC_Q }
      let qclass: u16 = if pos + 2usize + 2usize <= pkt.len() { rd_u16_be(pkt, pos + 2usize) } else { return ERR_TRUNC_Q }
      pos = pos + 4usize
      let qb: usize = qi * 4usize
      q_meta[qb] = name_pos
      q_meta[qb + 1usize] = out_len[0usize]
      q_meta[qb + 2usize] = qtype as usize
      q_meta[qb + 3usize] = qclass as usize
      name_pos = name_pos + out_len[0usize]
    }

    // 2. Parse Answer, Authority, Additional Sections
    for ri in 0usize..total_rr {
      let sec: usize = if ri < an_u { 0usize } else if ri < (an_u + ns_u) { 1usize } else { 2usize }
      let next_p: i64 = dns_decode_name(
        pkt, pkt_len, pos, pkt_len,
        name_pool, name_pos, 16384usize, out_len, ptr_cnt
      )
      if next_p < 0i64 { return next_p as i32 }
      pos = next_p as usize
      total_ptrs = total_ptrs + ptr_cnt[0usize]
      let r_name_off: usize = name_pos
      let r_name_len: usize = out_len[0usize]
      name_pos = name_pos + r_name_len

      if pos + 10usize > pkt_len { return ERR_TRUNC_RR }
      let rtype: u16 = if pos + 2usize <= pkt.len() { rd_u16_be(pkt, pos) } else { return ERR_TRUNC_RR }
      let rclass: u16 = if pos + 2usize + 2usize <= pkt.len() { rd_u16_be(pkt, pos + 2usize) } else { return ERR_TRUNC_RR }
      let rttl: u32 = if pos + 4usize + 4usize <= pkt.len() { rd_u32_be(pkt, pos + 4usize) } else { return ERR_TRUNC_RR }
      let rdlen: usize = if pos + 8usize + 2usize <= pkt.len() { rd_u16_be(pkt, pos + 8usize) as usize } else { return ERR_TRUNC_RR }
      pos = pos + 10usize

      if pos + rdlen > pkt_len { return ERR_TRUNC_RDATA }
      let rdata_start: usize = pos
      let rdata_end: usize = pos + rdlen
      let canon_off: usize = rdata_pos
      let mut canon_len: usize = 0usize

      if rtype == TYPE_A {
        if rdlen != 4usize { return ERR_BAD_RDATA }
        if rdata_pos + 4usize > 32768usize { return ERR_CAPACITY }
        store_le32(rdata_pool, rdata_pos, load_le32(pkt, rdata_start))
        canon_len = 4usize
      } else if rtype == TYPE_AAAA {
        if rdlen != 16usize { return ERR_BAD_RDATA }
        if rdata_pos + 16usize > 32768usize { return ERR_CAPACITY }
        store_le32(rdata_pool, rdata_pos, load_le32(pkt, rdata_start))
        store_le32(rdata_pool, rdata_pos + 4usize, load_le32(pkt, rdata_start + 4usize))
        store_le32(rdata_pool, rdata_pos + 8usize, load_le32(pkt, rdata_start + 8usize))
        store_le32(rdata_pool, rdata_pos + 12usize, load_le32(pkt, rdata_start + 12usize))
        canon_len = 16usize
      } else if rtype == TYPE_NS || rtype == TYPE_CNAME || rtype == TYPE_PTR {
        let np: i64 = dns_decode_name(
          pkt, pkt_len, rdata_start, rdata_end,
          rdata_pool, rdata_pos, 32768usize, out_len, ptr_cnt
        )
        if np < 0i64 { return np as i32 }
        if (np as usize) != rdata_end { return ERR_RDATA_BOUNDS }
        total_ptrs = total_ptrs + ptr_cnt[0usize]
        canon_len = out_len[0usize]
      } else if rtype == TYPE_MX {
        if rdlen < 3usize { return ERR_RDATA_BOUNDS }
        if rdata_pos + 2usize > 32768usize { return ERR_CAPACITY }
        rdata_pool[rdata_pos] = pkt[rdata_start]
        rdata_pool[rdata_pos + 1usize] = pkt[rdata_start + 1usize]
        let np: i64 = dns_decode_name(
          pkt, pkt_len, rdata_start + 2usize, rdata_end,
          rdata_pool, rdata_pos + 2usize, 32768usize, out_len, ptr_cnt
        )
        if np < 0i64 { return np as i32 }
        if (np as usize) != rdata_end { return ERR_RDATA_BOUNDS }
        total_ptrs = total_ptrs + ptr_cnt[0usize]
        canon_len = 2usize + out_len[0usize]
      } else if rtype == TYPE_TXT {
        if rdlen == 0usize { return ERR_BAD_RDATA }
        if rdata_pos + rdlen > 32768usize { return ERR_CAPACITY }
        let mut tp: usize = rdata_start
        while tp < rdata_end && tp < pkt.len() {
          let slen: usize = pkt[tp] as usize
          if tp + 1usize + slen > rdata_end { return ERR_RDATA_BOUNDS }
          tp = tp + 1usize + slen
        }
        if tp != rdata_end { return ERR_RDATA_BOUNDS }
        if rdata_start + rdlen <= pkt.len() {
          copy_bytes_fast(rdata_pool, rdata_pos, pkt, rdata_start, rdlen)
        } else {
          return ERR_RDATA_BOUNDS
        }
        canon_len = rdlen
      } else if rtype == TYPE_SOA {
        // MNAME + RNAME + 20 bytes (5 x u32)
        let np1: i64 = dns_decode_name(
          pkt, pkt_len, rdata_start, rdata_end,
          rdata_pool, rdata_pos, 32768usize, out_len, ptr_cnt
        )
        if np1 < 0i64 { return np1 as i32 }
        let l1: usize = out_len[0usize]
        total_ptrs = total_ptrs + ptr_cnt[0usize]
        let np2: i64 = dns_decode_name(
          pkt, pkt_len, np1 as usize, rdata_end,
          rdata_pool, rdata_pos + l1, 32768usize, out_len, ptr_cnt
        )
        if np2 < 0i64 { return np2 as i32 }
        let l2: usize = out_len[0usize]
        total_ptrs = total_ptrs + ptr_cnt[0usize]
        let t_off: usize = np2 as usize
        if t_off + 20usize != rdata_end { return ERR_RDATA_BOUNDS }
        if rdata_pos + l1 + l2 + 20usize > 32768usize { return ERR_CAPACITY }
        if t_off + 20usize <= pkt.len() {
          copy_bytes_fast(rdata_pool, rdata_pos + l1 + l2, pkt, t_off, 20usize)
        } else {
          return ERR_RDATA_BOUNDS
        }
        canon_len = l1 + l2 + 20usize
      } else if rtype == TYPE_SRV {
        if rdlen < 7usize { return ERR_RDATA_BOUNDS }
        if rdata_pos + 6usize > 32768usize { return ERR_CAPACITY }
        store_le32(rdata_pool, rdata_pos, load_le32(pkt, rdata_start))
        let rp4: usize = rdata_pos + 4usize
        let rp5: usize = rdata_pos + 5usize
        let rs4: usize = rdata_start + 4usize
        let rs5: usize = rdata_start + 5usize
        if rp4 < 32768usize && rp5 < 32768usize && rs4 < pkt.len() && rs5 < pkt.len() {
          rdata_pool[rp4] = pkt[rs4]
          rdata_pool[rp5] = pkt[rs5]
        } else { return ERR_RDATA_BOUNDS }
        let np: i64 = dns_decode_name(
          pkt, pkt_len, rdata_start + 6usize, rdata_end,
          rdata_pool, rdata_pos + 6usize, 32768usize, out_len, ptr_cnt
        )
        if np < 0i64 { return np as i32 }
        if (np as usize) != rdata_end { return ERR_RDATA_BOUNDS }
        total_ptrs = total_ptrs + ptr_cnt[0usize]
        canon_len = 6usize + out_len[0usize]
      } else if rtype == TYPE_CAA {
        if rdlen < 2usize { return ERR_RDATA_BOUNDS }
        let rs1: usize = rdata_start + 1usize
        if rs1 >= pkt.len() { return ERR_RDATA_BOUNDS }
        let tag_len: usize = pkt[rs1] as usize
        if tag_len == 0usize || tag_len > 15usize || 2usize + tag_len > rdlen {
          return ERR_BAD_RDATA
        }
        for k in 0usize..tag_len {
          let sk: usize = rdata_start + 2usize + k
          if sk >= pkt.len() || !is_alnum_ascii(pkt[sk]) { return ERR_BAD_RDATA }
        }
        if rdata_pos + rdlen > 32768usize { return ERR_CAPACITY }
        if rdata_start + rdlen <= pkt.len() {
          copy_bytes_fast(rdata_pool, rdata_pos, pkt, rdata_start, rdlen)
        } else {
          return ERR_RDATA_BOUNDS
        }
        canon_len = rdlen
      } else if rtype == TYPE_OPT {
        // RFC 6891: OWNER NAME MUST be root (0x00)
        if r_name_len != 1usize || r_name_off >= 16384usize || name_pool[r_name_off] != 0u8 {
          return ERR_BAD_RDATA
        }
        // Validate EDNS0 option TLVs: {code:u16, len:u16, data[len]}
        let mut op: usize = rdata_start
        while op < rdata_end {
          if op + 4usize > rdata_end { return ERR_RDATA_BOUNDS }
          let olen: usize = if op + 2usize + 2usize <= pkt.len() { rd_u16_be(pkt, op + 2usize) as usize } else { return ERR_RDATA_BOUNDS }
          if op + 4usize + olen > rdata_end { return ERR_RDATA_BOUNDS }
          op = op + 4usize + olen
        }
        if op != rdata_end { return ERR_RDATA_BOUNDS }
        if rdata_pos + rdlen > 32768usize { return ERR_CAPACITY }
        if rdlen > 0usize {
          if rdata_start + rdlen <= pkt.len() {
            copy_bytes_fast(rdata_pool, rdata_pos, pkt, rdata_start, rdlen)
          } else {
            return ERR_RDATA_BOUNDS
          }
        }
        canon_len = rdlen
      } else {
        return ERR_BAD_RDATA
      }

      pos = rdata_end
      let rb: usize = ri * 8usize
      rr_meta[rb] = sec
      rr_meta[rb + 1usize] = r_name_off
      rr_meta[rb + 2usize] = r_name_len
      rr_meta[rb + 3usize] = rtype as usize
      rr_meta[rb + 4usize] = rclass as usize
      rr_meta[rb + 5usize] = rttl as usize
      rr_meta[rb + 6usize] = canon_off
      rr_meta[rb + 7usize] = canon_len
      rdata_pos = rdata_pos + canon_len
    }

  if pos != pkt_len { return ERR_TRAILING }
  stats[0usize] = total_rr
  stats[1usize] = total_ptrs
  DNS_OK
}

fn dns_parse_packet(
  pkt: &[u8],
  pkt_len: usize,
  hdr: &mut [u16],
  q_meta: &mut [usize],
  rr_meta: &mut [usize],
  name_pool: &mut [u8],
  rdata_pool: &mut [u8],
  stats: &mut [usize]
) -> i32
  requires hdr.len() >= 6usize && q_meta.len() >= 256usize && rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize && stats.len() >= 2usize
{
  region sr {
    let mut out_len = alloc<usize>(1usize) in sr
    let mut ptr_cnt = alloc<usize>(1usize) in sr
    return dns_parse_packet_scratch(pkt, pkt_len, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats, out_len, ptr_cnt)
  }
}

// ============================================================================
// 4. Wire Packet Encoder with RFC 1035 Label Compression & Canonical Digest
// ============================================================================

fn wire_name_len_in_buf(buf: &[u8], off: usize, limit: usize) -> i64 {
  let mut p: usize = off
  while p < limit {
    let b: u8 = buf[p]
    if b == 0u8 { return ((p - off) + 1usize) as i64 }
    if b > 63u8 { return ERR_BAD_LABEL as i64 }
    p = p + 1usize + (b as usize)
  }
  ERR_TRUNC_NAME as i64
}

fn dns_encode_packet_scratch(
  hdr: &[u16],
  q_meta: &[usize],
  rr_meta: &[usize],
  name_pool: &[u8],
  rdata_pool: &[u8],
  compress: bool,
  out: &mut [u8],
  out_cap: usize,
  comp_ht_off: &mut [u16],
  comp_ht_hash: &mut [u64],
  comp_ht_gen: &mut [u64],
  lbl_off: &mut [usize],
  lbl_hash: &mut [u64],
  gen: u64
) -> i64
  requires hdr.len() >= 6usize && q_meta.len() >= 256usize && rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize && comp_ht_off.len() >= 64usize && comp_ht_hash.len() >= 64usize && comp_ht_gen.len() >= 64usize && lbl_off.len() >= 128usize && lbl_hash.len() >= 128usize
{
  let safe_out_cap: usize = if out_cap < out.len() { out_cap } else { out.len() }
  if safe_out_cap < 12usize { return ERR_CAPACITY as i64 }
  if 0usize + 2usize <= out.len() && 2usize + 2usize <= out.len() && 4usize + 2usize <= out.len() && 6usize + 2usize <= out.len() && 8usize + 2usize <= out.len() && 10usize + 2usize <= out.len() {
    wr_u16_be(out, 0usize, hdr[0usize])
    wr_u16_be(out, 2usize, hdr[1usize])
    wr_u16_be(out, 4usize, hdr[2usize])
    wr_u16_be(out, 6usize, hdr[3usize])
    wr_u16_be(out, 8usize, hdr[4usize])
    wr_u16_be(out, 10usize, hdr[5usize])
  } else {
    return ERR_CAPACITY as i64
  }

  let qd_u: usize = hdr[2usize] as usize
  let total_rr: usize = (hdr[3usize] as usize) + (hdr[4usize] as usize) + (hdr[5usize] as usize)
  if qd_u > 64usize || total_rr > 256usize { return ERR_CAPACITY as i64 }
  let mut pos: usize = 12usize

    for qi in 0usize..qd_u {
      let qb: usize = qi * 4usize
      let np: i64 = dns_encode_name(
        name_pool, q_meta[qb], q_meta[qb + 1usize], compress,
        out, pos, safe_out_cap, comp_ht_off, comp_ht_hash, comp_ht_gen, lbl_off, lbl_hash, gen
      )
      if np < 0i64 { return np }
      pos = np as usize
      if pos + 4usize > safe_out_cap { return ERR_CAPACITY as i64 }
      if pos + 2usize <= out.len() && pos + 2usize + 2usize <= out.len() {
        wr_u16_be(out, pos, q_meta[qb + 2usize] as u16)
        wr_u16_be(out, pos + 2usize, q_meta[qb + 3usize] as u16)
      } else {
        return ERR_CAPACITY as i64
      }
      pos = pos + 4usize
    }

    for ri in 0usize..total_rr {
      let rb: usize = ri * 8usize
      let rtype: u16 = rr_meta[rb + 3usize] as u16
      let owner_off: usize = rr_meta[rb + 1usize]
      let owner_len: usize = rr_meta[rb + 2usize]
      if rtype == TYPE_OPT && owner_len == 1usize {
        if pos + 1usize > safe_out_cap { return ERR_CAPACITY as i64 }
        out[pos] = 0u8
        pos = pos + 1usize
      } else {
        let np: i64 = dns_encode_name(
          name_pool, owner_off, owner_len, compress && (rtype != TYPE_OPT),
          out, pos, safe_out_cap, comp_ht_off, comp_ht_hash, comp_ht_gen, lbl_off, lbl_hash, gen
        )
        if np < 0i64 { return np }
        pos = np as usize
      }
      if pos + 10usize > safe_out_cap { return ERR_CAPACITY as i64 }
      if pos + 2usize <= out.len() && pos + 2usize + 2usize <= out.len() && pos + 4usize + 4usize <= out.len() {
        wr_u16_be(out, pos, rtype)
        wr_u16_be(out, pos + 2usize, rr_meta[rb + 4usize] as u16)
        wr_u32_be(out, pos + 4usize, rr_meta[rb + 5usize] as u32)
      } else {
        return ERR_CAPACITY as i64
      }
      let rdlen_pos: usize = pos + 8usize
      pos = pos + 10usize
      let rdata_out_start: usize = pos

      let roff: usize = rr_meta[rb + 6usize]
      let rlen: usize = rr_meta[rb + 7usize]

      if rtype == TYPE_NS || rtype == TYPE_CNAME || rtype == TYPE_PTR {
        let ep: i64 = dns_encode_name(
          rdata_pool, roff, rlen, compress,
          out, pos, safe_out_cap, comp_ht_off, comp_ht_hash, comp_ht_gen, lbl_off, lbl_hash, gen
        )
        if ep < 0i64 { return ep }
        pos = ep as usize
      } else if rtype == TYPE_MX {
        if rlen < 3usize || pos + 2usize > safe_out_cap || roff + 2usize > 32768usize { return ERR_CAPACITY as i64 }
        let p1: usize = pos + 1usize
        let r1: usize = roff + 1usize
        if pos < out.len() && p1 < out.len() && roff < 32768usize && r1 < 32768usize {
          out[pos] = rdata_pool[roff]
          out[p1] = rdata_pool[r1]
        } else { return ERR_CAPACITY as i64 }
        pos = pos + 2usize
        let ep: i64 = dns_encode_name(
          rdata_pool, roff + 2usize, rlen - 2usize, compress,
          out, pos, safe_out_cap, comp_ht_off, comp_ht_hash, comp_ht_gen, lbl_off, lbl_hash, gen
        )
        if ep < 0i64 { return ep }
        pos = ep as usize
      } else if rtype == TYPE_SOA {
        let l1: i64 = wire_name_len_in_buf(rdata_pool, roff, roff + rlen)
        if l1 < 0i64 { return l1 }
        let l1u: usize = l1 as usize
        let l2: i64 = wire_name_len_in_buf(rdata_pool, roff + l1u, roff + rlen)
        if l2 < 0i64 { return l2 }
        let l2u: usize = l2 as usize
        let ep1: i64 = dns_encode_name(
          rdata_pool, roff, l1u, compress,
          out, pos, safe_out_cap, comp_ht_off, comp_ht_hash, comp_ht_gen, lbl_off, lbl_hash, gen
        )
        if ep1 < 0i64 { return ep1 }
        pos = ep1 as usize
        let ep2: i64 = dns_encode_name(
          rdata_pool, roff + l1u, l2u, compress,
          out, pos, safe_out_cap, comp_ht_off, comp_ht_hash, comp_ht_gen, lbl_off, lbl_hash, gen
        )
        if ep2 < 0i64 { return ep2 }
        pos = ep2 as usize
        if pos + 20usize > safe_out_cap || l1u + l2u + 20usize != rlen || roff + rlen > 32768usize { return ERR_CAPACITY as i64 }
        if pos + 20usize <= out.len() && roff + l1u + l2u + 20usize <= rdata_pool.len() {
          copy_bytes_fast(out, pos, rdata_pool, roff + l1u + l2u, 20usize)
        } else {
          return ERR_CAPACITY as i64
        }
        pos = pos + 20usize
      } else if rtype == TYPE_SRV {
        // RFC 2782: SRV target MUST NOT be compressed on wire
        if rlen < 7usize || pos + 6usize > safe_out_cap || roff + 6usize > 32768usize { return ERR_CAPACITY as i64 }
        store_le32(out, pos, load_le32(rdata_pool, roff))
        let p4: usize = pos + 4usize
        let p5: usize = pos + 5usize
        let r4: usize = roff + 4usize
        let r5: usize = roff + 5usize
        if p4 < out.len() && p5 < out.len() && r4 < 32768usize && r5 < 32768usize {
          out[p4] = rdata_pool[r4]
          out[p5] = rdata_pool[r5]
        } else { return ERR_CAPACITY as i64 }
        pos = pos + 6usize
        let ep: i64 = dns_encode_name(
          rdata_pool, roff + 6usize, rlen - 6usize, false,
          out, pos, safe_out_cap, comp_ht_off, comp_ht_hash, comp_ht_gen, lbl_off, lbl_hash, gen
        )
        if ep < 0i64 { return ep }
        pos = ep as usize
      } else {
        // A, AAAA, TXT, CAA, OPT: copy canonical bytes verbatim
        if pos + rlen > safe_out_cap || roff + rlen > 32768usize { return ERR_CAPACITY as i64 }
        if rlen > 0usize {
          if pos + rlen <= out.len() {
            copy_bytes_fast(out, pos, rdata_pool, roff, rlen)
          } else {
            return ERR_CAPACITY as i64
          }
        }
        pos = pos + rlen
      }

      let enc_rdlen: usize = pos - rdata_out_start
      if enc_rdlen > 65535usize { return ERR_CAPACITY as i64 }
      if rdlen_pos + 2usize <= out.len() {
        wr_u16_be(out, rdlen_pos, enc_rdlen as u16)
      } else {
        return ERR_CAPACITY as i64
      }
    }

  pos as i64
}

fn dns_encode_packet(
  hdr: &[u16],
  q_meta: &[usize],
  rr_meta: &[usize],
  name_pool: &[u8],
  rdata_pool: &[u8],
  compress: bool,
  out: &mut [u8],
  out_cap: usize
) -> i64
  requires hdr.len() >= 6usize && q_meta.len() >= 256usize && rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize
{
  region cr {
    let mut comp_ht_off = alloc<u16>(64usize) in cr
    let mut comp_ht_hash = alloc<u64>(64usize) in cr
    let mut comp_ht_gen = alloc<u64>(64usize) in cr
    for i in 0usize..64usize { comp_ht_gen[i] = 0u64 }
    let mut lbl_off = alloc<usize>(128usize) in cr
    let mut lbl_hash = alloc<u64>(128usize) in cr
    return dns_encode_packet_scratch(hdr, q_meta, rr_meta, name_pool, rdata_pool, compress, out, out_cap, comp_ht_off, comp_ht_hash, comp_ht_gen, lbl_off, lbl_hash, 1u64)
  }
}

// RFC 4034 s6.2 / RFC 4343 canonical digest: lowercase ASCII domain names in
// QNAME, RR owner, and domain-bearing RDATA (NS, CNAME, PTR, MX, SOA, SRV).
fn dns_canonical_digest(
  hdr: &[u16],
  q_meta: &[usize],
  rr_meta: &[usize],
  name_pool: &[u8],
  rdata_pool: &[u8]
) -> u64
  requires hdr.len() >= 6usize && q_meta.len() >= 256usize && rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize
{
  let mut h: u64 = fnv1a_init()
  for i in 0usize..6usize { h = fnv1a_u16(h, hdr[i]) }
  let qd: usize = hdr[2usize] as usize
  let total_rr: usize = (hdr[3usize] as usize) + (hdr[4usize] as usize) + (hdr[5usize] as usize)
  if qd > 64usize || total_rr > 256usize { return h }
  for qi in 0usize..qd {
    let qb: usize = qi * 4usize
    h = fnv1a_slice_ci(h, name_pool, q_meta[qb], q_meta[qb + 1usize])
    h = fnv1a_u16(h, q_meta[qb + 2usize] as u16)
    h = fnv1a_u16(h, q_meta[qb + 3usize] as u16)
  }
  for ri in 0usize..total_rr {
    let rb: usize = ri * 8usize
    let rtype: u16 = rr_meta[rb + 3usize] as u16
    let roff: usize = rr_meta[rb + 6usize]
    let rlen: usize = rr_meta[rb + 7usize]
    h = wrapping_mul(h ^ ((rr_meta[rb] as u8) as u64), 1099511628211u64)
    let on_len: usize = rr_meta[rb + 2usize]
    if rtype == TYPE_OPT && on_len == 1usize {
      h = wrapping_mul(h, 1099511628211u64)
    } else {
      h = fnv1a_slice_ci(h, name_pool, rr_meta[rb + 1usize], on_len)
    }
    h = fnv1a_u16(h, rtype)
    h = fnv1a_u16(h, rr_meta[rb + 4usize] as u16)
    h = fnv1a_u32(h, rr_meta[rb + 5usize] as u32)
    h = fnv1a_u16(h, rlen as u16)
    if rlen == 0usize {
      // empty RDATA (common for EDNS0 OPT)
    } else if rtype == TYPE_NS || rtype == TYPE_CNAME || rtype == TYPE_PTR {
      h = fnv1a_slice_ci(h, rdata_pool, roff, rlen)
    } else if rtype == TYPE_MX && rlen >= 3usize {
      h = fnv1a_slice(h, rdata_pool, roff, 2usize)
      h = fnv1a_slice_ci(h, rdata_pool, roff + 2usize, rlen - 2usize)
    } else if rtype == TYPE_SOA && rlen >= 22usize {
      h = fnv1a_slice_ci(h, rdata_pool, roff, rlen - 20usize)
      h = fnv1a_slice(h, rdata_pool, roff + rlen - 20usize, 20usize)
    } else if rtype == TYPE_SRV && rlen >= 7usize {
      h = fnv1a_slice(h, rdata_pool, roff, 6usize)
      h = fnv1a_slice_ci(h, rdata_pool, roff + 6usize, rlen - 6usize)
    } else {
      h = fnv1a_slice(h, rdata_pool, roff, rlen)
    }
  }
  h
}

// ============================================================================
// 5. Text Formatting & Parsing (Names, IPv4, IPv6, RDATA)
// ============================================================================

fn stdout_wire_name(buf: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || buf[off] == 0u8 {
    stdout_str(".")
    return
  }
  let mut p: usize = off
  let end: usize = off + len
  while p < end {
    let b: u8 = buf[p]
    if b == 0u8 { break }
    let llen: usize = b as usize
    stdout_slice(buf, p + 1usize, llen)
    stdout_str(".")
    p = p + 1usize + llen
  }
}

fn stdout_ipv4(buf: &[u8], off: usize) -> () {
  stdout_u64(buf[off] as u64); stdout_str(".")
  stdout_u64(buf[off + 1usize] as u64); stdout_str(".")
  stdout_u64(buf[off + 2usize] as u64); stdout_str(".")
  stdout_u64(buf[off + 3usize] as u64)
}

fn stdout_hex_u16_min(v: u16) -> () {
  if v == 0u16 { stdout_str("0"); return }
  region r {
    let mut b = alloc<u8>(4usize) in r
    let mut n: usize = 0usize
    let mut started: bool = false
    for i in 0usize..4usize {
      let shift: u16 = ((3usize - i) * 4usize) as u16
      let nib: u32 = ((v >> shift) & 15u16) as u32
      if nib != 0u32 || started {
        started = true
        b[n] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
        n = n + 1usize
      }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

// RFC 5952 canonical IPv6 display (longest run of >= 2 zero 16-bit groups -> "::")
fn stdout_ipv6(buf: &[u8], off: usize) -> () {
  region r {
    let mut g = alloc<u16>(8usize) in r
    for i in 0usize..8usize {
      if off + i * 2usize + 2usize <= buf.len() {
        g[i] = rd_u16_be(buf, off + i * 2usize)
      }
    }
    let mut best_s: usize = 8usize
    let mut best_l: usize = 0usize
    let mut cur_s: usize = 0usize
    let mut cur_l: usize = 0usize
    for i in 0usize..8usize {
      if g[i] == 0u16 {
        if cur_l == 0usize { cur_s = i }
        cur_l = cur_l + 1usize
        if cur_l > best_l {
          best_s = cur_s
          best_l = cur_l
        }
      } else {
        cur_l = 0usize
      }
    }
    if best_l < 2usize { best_s = 8usize; best_l = 0usize }
    let mut i: usize = 0usize
    while i < 8usize {
      if i == best_s {
        stdout_str("::")
        i = i + best_l
      } else {
        if i > 0usize && i != best_s + best_l { stdout_str(":") }
        stdout_hex_u16_min(g[i])
        i = i + 1usize
      }
    }
  }
}

fn stdout_rdata(rtype: u16, rclass: u16, rttl: u32, buf: &[u8], off: usize, len: usize) -> () {
  if rtype == TYPE_A {
    stdout_ipv4(buf, off)
  } else if rtype == TYPE_AAAA {
    stdout_ipv6(buf, off)
  } else if rtype == TYPE_NS || rtype == TYPE_CNAME || rtype == TYPE_PTR {
    stdout_wire_name(buf, off, len)
  } else if rtype == TYPE_MX {
    if off + 2usize <= buf.len() { stdout_u64(rd_u16_be(buf, off) as u64) }
    stdout_str(" ")
    stdout_wire_name(buf, off + 2usize, len - 2usize)
  } else if rtype == TYPE_TXT {
    let mut p: usize = off
    let end: usize = off + len
    let mut first: bool = true
    while p < end {
      if !first { stdout_str(" ") }
      first = false
      let slen: usize = buf[p] as usize
      stdout_str("\"")
      stdout_slice(buf, p + 1usize, slen)
      stdout_str("\"")
      p = p + 1usize + slen
    }
  } else if rtype == TYPE_SOA {
    let l1: usize = wire_name_len_in_buf(buf, off, off + len) as usize
    let l2: usize = wire_name_len_in_buf(buf, off + l1, off + len) as usize
    stdout_wire_name(buf, off, l1); stdout_str(" ")
    stdout_wire_name(buf, off + l1, l2); stdout_str(" ")
    let t: usize = off + l1 + l2
    if t + 4usize <= buf.len() { stdout_u64(rd_u32_be(buf, t) as u64) }; stdout_str(" ")
    if t + 4usize + 4usize <= buf.len() { stdout_u64(rd_u32_be(buf, t + 4usize) as u64) }; stdout_str(" ")
    if t + 8usize + 4usize <= buf.len() { stdout_u64(rd_u32_be(buf, t + 8usize) as u64) }; stdout_str(" ")
    if t + 12usize + 4usize <= buf.len() { stdout_u64(rd_u32_be(buf, t + 12usize) as u64) }; stdout_str(" ")
    if t + 16usize + 4usize <= buf.len() { stdout_u64(rd_u32_be(buf, t + 16usize) as u64) }
  } else if rtype == TYPE_SRV {
    if off + 2usize <= buf.len() { stdout_u64(rd_u16_be(buf, off) as u64) }; stdout_str(" ")
    if off + 2usize + 2usize <= buf.len() { stdout_u64(rd_u16_be(buf, off + 2usize) as u64) }; stdout_str(" ")
    if off + 4usize + 2usize <= buf.len() { stdout_u64(rd_u16_be(buf, off + 4usize) as u64) }; stdout_str(" ")
    stdout_wire_name(buf, off + 6usize, len - 6usize)
  } else if rtype == TYPE_CAA {
    let fl: u8 = buf[off]
    let tl: usize = buf[off + 1usize] as usize
    stdout_u64(fl as u64); stdout_str(" ")
    stdout_slice(buf, off + 2usize, tl); stdout_str(" \"")
    stdout_slice(buf, off + 2usize + tl, len - 2usize - tl); stdout_str("\"")
  } else if rtype == TYPE_OPT {
    let ext_rcode: u32 = (rttl >> 24u32) & 255u32
    let ver: u32 = (rttl >> 16u32) & 255u32
    let do_bit: u32 = (rttl >> 15u32) & 1u32
    stdout_str("udp="); stdout_u64(rclass as u64)
    stdout_str(" ext_rcode="); stdout_u64(ext_rcode as u64)
    stdout_str(" ver="); stdout_u64(ver as u64)
    stdout_str(" do="); stdout_u64(do_bit as u64)
    stdout_str(" opts_bytes="); stdout_u64(len as u64)
  }
}

// Parse text domain name (e.g., "www.example.com." or relative "www" with origin wire name)
// into uncompressed wire format at out[out_off..out_cap].
// Returns wire length (>= 1) or negative error code.
fn parse_domain_to_wire(
  src: &[u8],
  off: usize,
  len: usize,
  origin_wire: &[u8],
  origin_len: usize,
  out: &mut [u8],
  out_off: usize,
  out_cap: usize
) -> i64 {
  if len == 0usize { return ERR_TRUNC_NAME as i64 }
  if off >= src.len() || off + len > src.len() || out_cap > out.len() || origin_len > origin_wire.len() {
    return ERR_CAPACITY as i64
  }
  // "@" -> origin
  if len == 1usize && src[off] == 64u8 {
    if origin_len == 0usize || out_off + origin_len > out_cap { return ERR_CAPACITY as i64 }
    for i in 0usize..origin_len {
      let oi: usize = out_off + i
      if oi < out.len() && i < origin_wire.len() { out[oi] = origin_wire[i] }
    }
    return origin_len as i64
  }
  // "." -> root
  if len == 1usize && src[off] == 46u8 {
    if out_off + 1usize > out_cap || out_off >= out.len() { return ERR_CAPACITY as i64 }
    out[out_off] = 0u8
    return 1i64
  }
  let last_i: usize = off + len - 1usize
  if last_i >= src.len() { return ERR_CAPACITY as i64 }
  let is_abs: bool = src[last_i] == 46u8
  let scan_len: usize = if is_abs { len - 1usize } else { len }
  let mut wlen: usize = 0usize
  let mut i: usize = 0usize
  while i < scan_len {
    let lstart: usize = i
    while i < scan_len && off + i < src.len() {
      if src[off + i] == 46u8 { break }
      i = i + 1usize
    }
    let llen: usize = i - lstart
    if llen == 0usize || llen > 63usize { return ERR_BAD_LABEL as i64 }
    if wlen + 1usize + llen + 1usize > 255usize { return ERR_NAME_LONG as i64 }
    if out_off + wlen + 1usize + llen > out_cap { return ERR_CAPACITY as i64 }
    let lpos: usize = out_off + wlen
    if lpos >= out.len() { return ERR_CAPACITY as i64 }
    out[lpos] = llen as u8
    for k in 0usize..llen {
      let di: usize = out_off + wlen + 1usize + k
      let si: usize = off + lstart + k
      if di < out.len() && si < src.len() { out[di] = src[si] }
    }
    wlen = wlen + 1usize + llen
    if i < scan_len && off + i < src.len() && src[off + i] == 46u8 {
      i = i + 1usize
      if i == scan_len { return ERR_BAD_LABEL as i64 }
    }
  }
  if is_abs {
    if wlen + 1usize > 255usize { return ERR_NAME_LONG as i64 }
    if out_off + wlen + 1usize > out_cap { return ERR_CAPACITY as i64 }
    let zpos: usize = out_off + wlen
    if zpos >= out.len() { return ERR_CAPACITY as i64 }
    out[zpos] = 0u8
    return (wlen + 1usize) as i64
  }
  if origin_len == 0usize { return ERR_BAD_LABEL as i64 }
  if wlen + origin_len > 255usize { return ERR_NAME_LONG as i64 }
  if out_off + wlen + origin_len > out_cap { return ERR_CAPACITY as i64 }
  for k in 0usize..origin_len {
    let di: usize = out_off + wlen + k
    if di < out.len() && k < origin_wire.len() { out[di] = origin_wire[k] }
  }
  (wlen + origin_len) as i64
}

fn parse_str_to_wire(s: str, out: &mut [u8], out_off: usize, out_cap: usize) -> i64 {
  let n: usize = s.len()
  region tr {
    let mut b = alloc<u8>(if n == 0usize { 1usize } else { n }) in tr
    let mut root = alloc<u8>(1usize) in tr
    root[0usize] = 0u8
    for i in 0usize..n { b[i] = str_byte(s, i) }
    return parse_domain_to_wire(b, 0usize, n, root, 1usize, out, out_off, out_cap)
  }
}

fn parse_ipv4(src: &[u8], off: usize, len: usize, out: &mut [u8], out_off: usize) -> bool {
  let mut p: usize = off
  let end: usize = off + len
  for oct in 0usize..4usize {
    if p >= end { return false }
    let mut v: u32 = 0u32
    let mut digs: usize = 0usize
    while p < end && src[p] != 46u8 {
      let c: u8 = src[p]
      if c < 48u8 || c > 57u8 { return false }
      if digs > 0usize && v == 0u32 { return false }
      v = v * 10u32 + ((c - 48u8) as u32)
      if v > 255u32 { return false }
      digs = digs + 1usize
      p = p + 1usize
    }
    if digs == 0usize { return false }
    out[out_off + oct] = v as u8
    if oct < 3usize {
      if p >= end || src[p] != 46u8 { return false }
      p = p + 1usize
    }
  }
  p == end
}

fn parse_ipv6(src: &[u8], off: usize, len: usize, out: &mut [u8], out_off: usize) -> bool {
  if len < 2usize || off >= src.len() || off + len > src.len() { return false }
  region r {
    let mut left = alloc<u16>(8usize) in r
    let mut right = alloc<u16>(8usize) in r
    let mut nleft: usize = 0usize
    let mut nright: usize = 0usize
    let mut has_dcolon: bool = false
    let mut p: usize = off
    let end: usize = off + len

    if p < src.len() && src[p] == 58u8 {
      let p1: usize = p + 1usize
      if p1 >= end || p1 >= src.len() || src[p1] != 58u8 { return false }
      has_dcolon = true
      p = p + 2usize
    }

    while p < end && p < src.len() {
      let mut v: u32 = 0u32
      let mut digs: usize = 0usize
      while p < end && p < src.len() {
        let ch: u8 = src[p]
        if ch == 58u8 { break }
        let hv: i32 = hex_val(ch)
        if hv < 0i32 || digs >= 4usize { return false }
        v = (v << 4u32) | (hv as u32)
        digs = digs + 1usize
        p = p + 1usize
      }
      if digs == 0usize { return false }
      if !has_dcolon {
        if nleft >= 8usize { return false }
        left[nleft] = v as u16
        nleft = nleft + 1usize
      } else {
        if nright >= 8usize { return false }
        right[nright] = v as u16
        nright = nright + 1usize
      }
      if p < end && p < src.len() {
        if src[p] != 58u8 { return false }
        p = p + 1usize
        if p < end && p < src.len() && src[p] == 58u8 {
          if has_dcolon { return false }
          has_dcolon = true
          p = p + 1usize
        } else if p == end {
          return false
        }
      }
    }

    if has_dcolon {
      if nleft + nright >= 8usize { return false }
      let zcnt: usize = 8usize - nleft - nright
      for i in 0usize..nleft { if out_off + i * 2usize + 2usize <= out.len() { wr_u16_be(out, out_off + i * 2usize, left[i]) } }
      for i in 0usize..zcnt { if out_off + (nleft + i) * 2usize + 2usize <= out.len() { wr_u16_be(out, out_off + (nleft + i) * 2usize, 0u16) } }
      for i in 0usize..nright { if out_off + (nleft + zcnt + i) * 2usize + 2usize <= out.len() { wr_u16_be(out, out_off + (nleft + zcnt + i) * 2usize, right[i]) } }
      return true
    }
    if nleft != 8usize { return false }
    for i in 0usize..8usize { if out_off + i * 2usize + 2usize <= out.len() { wr_u16_be(out, out_off + i * 2usize, left[i]) } }
    return true
  }
}

// ============================================================================
// 6. BIND Zonefile Parser -> Binary Wire Zone Export (RFC 1035 Section 4.2.2)
// ============================================================================

fn parse_ttl_duration(src: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut total: u64 = 0u64
  let mut p: usize = off
  let end: usize = off + len
  while p < end {
    let mut v: u64 = 0u64
    let mut digs: usize = 0usize
    while p < end && src[p] >= 48u8 && src[p] <= 57u8 {
      v = v * 10u64 + ((src[p] - 48u8) as u64)
      if v > 2147483647u64 { return -1i64 }
      digs = digs + 1usize
      p = p + 1usize
    }
    if digs == 0usize { return -1i64 }
    let mut mult: u64 = 1u64
    if p < end {
      let u: u8 = ascii_lower(src[p])
      if u == 115u8 { mult = 1u64; p = p + 1usize }
      else if u == 109u8 { mult = 60u64; p = p + 1usize }
      else if u == 104u8 { mult = 3600u64; p = p + 1usize }
      else if u == 100u8 { mult = 86400u64; p = p + 1usize }
      else if u == 119u8 { mult = 604800u64; p = p + 1usize }
      else { return -1i64 }
    }
    total = total + v * mult
    if total > 2147483647u64 { return -1i64 }
  }
  total as i64
}

fn tok_eq_ci(src: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if ascii_lower(src[off + i]) != ascii_lower(str_byte(lit, i)) { return false }
  }
  true
}

fn parse_rr_type_tok(src: &[u8], off: usize, len: usize) -> u16 {
  if tok_eq_ci(src, off, len, "A") { return TYPE_A }
  if tok_eq_ci(src, off, len, "NS") { return TYPE_NS }
  if tok_eq_ci(src, off, len, "CNAME") { return TYPE_CNAME }
  if tok_eq_ci(src, off, len, "SOA") { return TYPE_SOA }
  if tok_eq_ci(src, off, len, "PTR") { return TYPE_PTR }
  if tok_eq_ci(src, off, len, "MX") { return TYPE_MX }
  if tok_eq_ci(src, off, len, "TXT") { return TYPE_TXT }
  if tok_eq_ci(src, off, len, "AAAA") { return TYPE_AAAA }
  if tok_eq_ci(src, off, len, "SRV") { return TYPE_SRV }
  if tok_eq_ci(src, off, len, "CAA") { return TYPE_CAA }
  if tok_eq_ci(src, off, len, "OPT") { return TYPE_OPT }
  0u16
}

// Unescape a BIND quoted/unquoted token into out[out_off..out_cap]
// Supports \", \\, and \DDD decimal escapes.
fn unescape_bind_str(src: &[u8], off: usize, len: usize, out: &mut [u8], out_off: usize, out_cap: usize) -> i64 {
  let mut p: usize = off
  let end: usize = off + len
  let mut n: usize = 0usize
  while p < end {
    let mut b: u8 = src[p]
    if b == 92u8 {
      if p + 1usize >= end { return -1i64 }
      let nx: u8 = src[p + 1usize]
      if nx >= 48u8 && nx <= 57u8 {
        if p + 3usize >= end { return -1i64 }
        let d0: u8 = src[p + 1usize]
        let d1: u8 = src[p + 2usize]
        let d2: u8 = src[p + 3usize]
        if d1 < 48u8 || d1 > 57u8 || d2 < 48u8 || d2 > 57u8 { return -1i64 }
        let val: u32 = ((d0 - 48u8) as u32) * 100u32 + ((d1 - 48u8) as u32) * 10u32 + ((d2 - 48u8) as u32)
        if val > 255u32 { return -1i64 }
        b = val as u8
        p = p + 4usize
      } else {
        b = nx
        p = p + 2usize
      }
    } else {
      p = p + 1usize
    }
    if out_off + n >= out_cap { return -2i64 }
    out[out_off + n] = b
    n = n + 1usize
  }
  n as i64
}

// Compile a BIND zonefile into TCP-framed RFC 1035 binary wire packets:
//   [u16_be(pkt_len)][RFC 1035 compressed DNS wire packet]...
// Returns total output bytes written (>= 0), or -line_number (< 0) on error.
fn zone_compile_bytes(
  zsrc: &[u8],
  zlen: usize,
  out_wire: &mut [u8],
  out_cap: usize,
  rec_count_out: &mut [usize],
  pkt_count_out: &mut [usize]
) -> i64 {
  region zr {
    let mut origin_w = alloc<u8>(256usize) in zr
    let mut origin_l: usize = 1usize
    origin_w[0usize] = 0u8
    let mut default_ttl: u32 = 3600u32

    let mut prev_owner = alloc<u8>(256usize) in zr
    let mut prev_owner_l: usize = 0usize

    // Current packet batch buffers
    let mut hdr = alloc<u16>(6usize) in zr
    let mut q_meta = alloc<usize>(MAX_Q * 4usize) in zr
    let mut rr_meta = alloc<usize>(MAX_RR * 8usize) in zr
    let mut name_pool = alloc<u8>(NAME_POOL_CAP) in zr
    let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in zr
    let mut pkt_tmp = alloc<u8>(16384usize) in zr

    let mut batch_an: usize = 0usize
    let mut batch_ar: usize = 0usize
    let mut name_pos: usize = 0usize
    let mut rdata_pos: usize = 0usize
    let mut wire_pos: usize = 0usize
    let mut total_recs: usize = 0usize
    let mut total_pkts: usize = 0usize

    // Token buffers for one logical BIND record
    let mut tok_off = alloc<usize>(64usize) in zr
    let mut tok_len = alloc<usize>(64usize) in zr
    let mut tok_q = alloc<u8>(64usize) in zr

    let mut p: usize = 0usize
    let mut line_no: usize = 1usize

    while p < zlen && p < zsrc.len() {
      let rec_line: usize = line_no
      // Check leading whitespace (owner inheritance)
      let mut leading_ws: bool = false
      if zsrc[p] == 32u8 || zsrc[p] == 9u8 { leading_ws = true }

      // Tokenize one logical line (handling comments and (...) multi-line grouping)
      let mut ntok: usize = 0usize
      let mut paren_depth: usize = 0usize
      let mut done_line: bool = false

      while p < zlen && p < zsrc.len() && !done_line {
        let c: u8 = zsrc[p]
        if c == 32u8 || c == 9u8 || c == 13u8 {
          p = p + 1usize
        } else if c == 10u8 {
          p = p + 1usize
          line_no = line_no + 1usize
          if paren_depth == 0usize { done_line = true }
        } else if c == 59u8 {
          // Comment until newline
          while p < zlen && p < zsrc.len() && zsrc[p] != 10u8 { p = p + 1usize }
        } else if c == 40u8 {
          paren_depth = paren_depth + 1usize
          p = p + 1usize
        } else if c == 41u8 {
          if paren_depth == 0usize {
            stderr_str("phase_dns zone-compile: unmatched ')' at line ")
            stderr_u64(line_no as u64); stderr_str("\n")
            return 0i64 - (line_no as i64)
          }
          paren_depth = paren_depth - 1usize
          p = p + 1usize
        } else if c == 34u8 {
          // Quoted string
          p = p + 1usize
          let ts: usize = p
          let mut closed: bool = false
          while p < zlen && p < zsrc.len() {
            if zsrc[p] == 92u8 && p + 1usize < zlen {
              p = p + 2usize
            } else if zsrc[p] == 34u8 {
              closed = true
              break
            } else {
              if zsrc[p] == 10u8 { line_no = line_no + 1usize }
              p = p + 1usize
            }
          }
          if !closed {
            stderr_str("phase_dns zone-compile: unclosed quote at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          if ntok >= 64usize {
            stderr_str("phase_dns zone-compile: too many tokens at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          tok_off[ntok] = ts
          tok_len[ntok] = p - ts
          tok_q[ntok] = 1u8
          ntok = ntok + 1usize
          p = p + 1usize
        } else {
          // Unquoted token
          let ts: usize = p
          while p < zlen && p < zsrc.len() {
            let ch: u8 = zsrc[p]
            if ch == 32u8 || ch == 9u8 || ch == 10u8 || ch == 13u8 || ch == 59u8 || ch == 40u8 || ch == 41u8 || ch == 34u8 {
              break
            }
            p = p + 1usize
          }
          if ntok >= 64usize {
            stderr_str("phase_dns zone-compile: too many tokens at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          tok_off[ntok] = ts
          tok_len[ntok] = p - ts
          tok_q[ntok] = 0u8
          ntok = ntok + 1usize
        }
      }

      if paren_depth != 0usize {
        stderr_str("phase_dns zone-compile: unclosed '(' at line ")
        stderr_u64(rec_line as u64); stderr_str("\n")
        return 0i64 - (rec_line as i64)
      }
      if ntok == 0usize { continue }

      // Directives: $ORIGIN, $TTL
      if tok_q[0usize] == 0u8 && tok_len[0usize] > 0usize && zsrc[tok_off[0usize]] == 36u8 {
        if tok_eq_ci(zsrc, tok_off[0usize], tok_len[0usize], "$ORIGIN") {
          if ntok != 2usize {
            stderr_str("phase_dns zone-compile: $ORIGIN expects 1 arg at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          let mut origin_tmp = alloc<u8>(256usize) in zr
          let ol: i64 = parse_domain_to_wire(
            zsrc, tok_off[1usize], tok_len[1usize],
            origin_w, origin_l, origin_tmp, 0usize, 256usize
          )
          if ol < 0i64 {
            stderr_str("phase_dns zone-compile: invalid $ORIGIN domain at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          origin_l = ol as usize
          for k in 0usize..origin_l { origin_w[k] = origin_tmp[k] }
          continue
        }
        if tok_eq_ci(zsrc, tok_off[0usize], tok_len[0usize], "$TTL") {
          if ntok != 2usize {
            stderr_str("phase_dns zone-compile: $TTL expects 1 arg at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          let tv: i64 = parse_ttl_duration(zsrc, tok_off[1usize], tok_len[1usize])
          if tv < 0i64 {
            stderr_str("phase_dns zone-compile: invalid $TTL value at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          default_ttl = tv as u32
          continue
        }
        stderr_str("phase_dns zone-compile: unsupported directive at line ")
        stderr_u64(rec_line as u64); stderr_str("\n")
        return 0i64 - (rec_line as i64)
      }

      // Flush current batch if near capacity (keep OPT in AR section cleanly)
      let cur_batch_rr: usize = batch_an + batch_ar
      if cur_batch_rr >= 48usize || name_pos + 512usize > NAME_POOL_CAP || rdata_pos + 2048usize > RDATA_POOL_CAP {
        hdr[0usize] = (total_pkts + 1usize) as u16
        hdr[1usize] = 33792u16 // QR=1, AA=1
        hdr[2usize] = 0u16
        hdr[3usize] = batch_an as u16
        hdr[4usize] = 0u16
        hdr[5usize] = batch_ar as u16
        let elen: i64 = dns_encode_packet(hdr, q_meta, rr_meta, name_pool, rdata_pool, true, pkt_tmp, 16384usize)
        if elen < 0i64 || wire_pos + 2usize + (elen as usize) > out_cap {
          stderr_str("phase_dns zone-compile: wire output buffer exceeded\n")
          return -1i64
        }
        if wire_pos + 2usize <= out_wire.len() { wr_u16_be(out_wire, wire_pos, elen as u16) } else { return -1i64 }
        for k in 0usize..(elen as usize) {
          let ow: usize = wire_pos + 2usize + k
          if ow < out_wire.len() && k < 16384usize { out_wire[ow] = pkt_tmp[k] }
        }
        wire_pos = wire_pos + 2usize + (elen as usize)
        total_pkts = total_pkts + 1usize
        batch_an = 0usize
        batch_ar = 0usize
        name_pos = 0usize
        rdata_pos = 0usize
      }

      // Parse RR: [owner] [ttl|class] [class|ttl] TYPE RDATA...
      let mut ti: usize = 0usize
      let owner_off: usize = name_pos
      let mut owner_len: usize = 0usize
      if leading_ws {
        if prev_owner_l == 0usize {
          stderr_str("phase_dns zone-compile: inherited owner with no previous owner at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        for k in 0usize..prev_owner_l {
          let di: usize = name_pos + k
          if di < NAME_POOL_CAP && k < 256usize { name_pool[di] = prev_owner[k] }
        }
        owner_len = prev_owner_l
        name_pos = name_pos + owner_len
      } else {
        let ol: i64 = parse_domain_to_wire(
          zsrc, tok_off[0usize], tok_len[0usize],
          origin_w, origin_l, name_pool, name_pos, NAME_POOL_CAP
        )
        if ol < 0i64 {
          stderr_str("phase_dns zone-compile: invalid owner name at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        owner_len = ol as usize
        for k in 0usize..owner_len {
          let si: usize = name_pos + k
          if k < 256usize && si < NAME_POOL_CAP { prev_owner[k] = name_pool[si] }
        }
        prev_owner_l = owner_len
        name_pos = name_pos + owner_len
        ti = 1usize
      }

      let mut rttl: u32 = default_ttl
      let mut rclass: u16 = CLASS_IN
      let mut has_ttl: bool = false
      let mut has_cls: bool = false
      while ti < ntok && ti < 64usize {
        if tok_q[ti] == 0u8 && !has_cls && tok_eq_ci(zsrc, tok_off[ti], tok_len[ti], "IN") {
          rclass = CLASS_IN
          has_cls = true
          ti = ti + 1usize
        } else if tok_q[ti] == 0u8 && !has_ttl {
          let tv: i64 = parse_ttl_duration(zsrc, tok_off[ti], tok_len[ti])
          if tv >= 0i64 {
            rttl = tv as u32
            has_ttl = true
            ti = ti + 1usize
          } else {
            break
          }
        } else {
          break
        }
      }

      if ti >= ntok || ti >= 64usize || tok_q[ti] != 0u8 {
        stderr_str("phase_dns zone-compile: missing RR type at line ")
        stderr_u64(rec_line as u64); stderr_str("\n")
        return 0i64 - (rec_line as i64)
      }
      let rtype: u16 = parse_rr_type_tok(zsrc, tok_off[ti], tok_len[ti])
      if rtype == 0u16 {
        stderr_str("phase_dns zone-compile: unknown RR type at line ")
        stderr_u64(rec_line as u64); stderr_str("\n")
        return 0i64 - (rec_line as i64)
      }
      ti = ti + 1usize
      if ti >= 64usize { return -1i64 }

      let roff: usize = rdata_pos
      let mut rlen: usize = 0usize

      if rtype == TYPE_A {
        if ti + 1usize != ntok || !parse_ipv4(zsrc, tok_off[ti], tok_len[ti], rdata_pool, rdata_pos) {
          stderr_str("phase_dns zone-compile: invalid A record IPv4 at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        rlen = 4usize
      } else if rtype == TYPE_AAAA {
        if ti + 1usize != ntok || !parse_ipv6(zsrc, tok_off[ti], tok_len[ti], rdata_pool, rdata_pos) {
          stderr_str("phase_dns zone-compile: invalid AAAA record IPv6 at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        rlen = 16usize
      } else if rtype == TYPE_NS || rtype == TYPE_CNAME || rtype == TYPE_PTR {
        if ti + 1usize != ntok {
          stderr_str("phase_dns zone-compile: expected 1 domain target at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        let nl: i64 = parse_domain_to_wire(
          zsrc, tok_off[ti], tok_len[ti],
          origin_w, origin_l, rdata_pool, rdata_pos, RDATA_POOL_CAP
        )
        if nl < 0i64 {
          stderr_str("phase_dns zone-compile: invalid target domain at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        rlen = nl as usize
      } else if rtype == TYPE_MX {
        if ti + 2usize != ntok || ti + 1usize >= 64usize {
          stderr_str("phase_dns zone-compile: MX expects preference + exchange at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        let pref: i64 = parse_u64_ascii(zsrc, tok_off[ti], tok_len[ti])
        if pref < 0i64 || pref > 65535i64 {
          stderr_str("phase_dns zone-compile: invalid MX preference at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        if rdata_pos + 2usize <= rdata_pool.len() { wr_u16_be(rdata_pool, rdata_pos, pref as u16) } else { return -1i64 }
        let nl: i64 = parse_domain_to_wire(
          zsrc, tok_off[ti + 1usize], tok_len[ti + 1usize],
          origin_w, origin_l, rdata_pool, rdata_pos + 2usize, RDATA_POOL_CAP
        )
        if nl < 0i64 {
          stderr_str("phase_dns zone-compile: invalid MX exchange at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        rlen = 2usize + (nl as usize)
      } else if rtype == TYPE_TXT {
        if ti >= ntok {
          stderr_str("phase_dns zone-compile: TXT requires >=1 string at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        let mut rp: usize = rdata_pos
        while ti < ntok && ti < 64usize {
          let ul: i64 = unescape_bind_str(
            zsrc, tok_off[ti], tok_len[ti],
            rdata_pool, rp + 1usize, RDATA_POOL_CAP
          )
          if ul < 0i64 || ul > 255i64 {
            stderr_str("phase_dns zone-compile: invalid or >255B TXT chunk at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          if rp >= RDATA_POOL_CAP { return -1i64 }
          rdata_pool[rp] = ul as u8
          rp = rp + 1usize + (ul as usize)
          ti = ti + 1usize
        }
        rlen = rp - rdata_pos
      } else if rtype == TYPE_SOA {
        if ti + 7usize != ntok || ti + 6usize >= 64usize {
          stderr_str("phase_dns zone-compile: SOA expects 7 fields at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        let l1: i64 = parse_domain_to_wire(
          zsrc, tok_off[ti], tok_len[ti],
          origin_w, origin_l, rdata_pool, rdata_pos, RDATA_POOL_CAP
        )
        if l1 < 0i64 {
          stderr_str("phase_dns zone-compile: invalid SOA mname at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        let l1u: usize = l1 as usize
        let l2: i64 = parse_domain_to_wire(
          zsrc, tok_off[ti + 1usize], tok_len[ti + 1usize],
          origin_w, origin_l, rdata_pool, rdata_pos + l1u, RDATA_POOL_CAP
        )
        if l2 < 0i64 {
          stderr_str("phase_dns zone-compile: invalid SOA rname at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        let l2u: usize = l2 as usize
        // RFC 1035 / RFC 1982: SOA SERIAL is unsigned 32-bit (0..4294967295)
        let ser: i64 = parse_u64_ascii(zsrc, tok_off[ti + 2usize], tok_len[ti + 2usize])
        if ser < 0i64 || ser > 4294967295i64 {
          stderr_str("phase_dns zone-compile: invalid SOA serial at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        if rdata_pos + l1u + l2u + 4usize <= rdata_pool.len() { wr_u32_be(rdata_pool, rdata_pos + l1u + l2u, ser as u32) } else { return -1i64 }
        for k in 1usize..5usize {
          let sk: usize = ti + 2usize + k
          if sk >= 64usize { return -1i64 }
          let v: i64 = parse_ttl_duration(zsrc, tok_off[sk], tok_len[sk])
          if v < 0i64 {
            stderr_str("phase_dns zone-compile: invalid SOA timer at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          if rdata_pos + l1u + l2u + k * 4usize + 4usize <= rdata_pool.len() { wr_u32_be(rdata_pool, rdata_pos + l1u + l2u + k * 4usize, v as u32) } else { return -1i64 }
        }
        rlen = l1u + l2u + 20usize
      } else if rtype == TYPE_SRV {
        if ti + 4usize != ntok || ti + 3usize >= 64usize {
          stderr_str("phase_dns zone-compile: SRV expects 4 fields at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        for k in 0usize..3usize {
          let sk: usize = ti + k
          if sk >= 64usize { return -1i64 }
          let v: i64 = parse_u64_ascii(zsrc, tok_off[sk], tok_len[sk])
          if v < 0i64 || v > 65535i64 {
            stderr_str("phase_dns zone-compile: invalid SRV numeric field at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          if rdata_pos + k * 2usize + 2usize <= rdata_pool.len() { wr_u16_be(rdata_pool, rdata_pos + k * 2usize, v as u16) } else { return -1i64 }
        }
        let nl: i64 = parse_domain_to_wire(
          zsrc, tok_off[ti + 3usize], tok_len[ti + 3usize],
          origin_w, origin_l, rdata_pool, rdata_pos + 6usize, RDATA_POOL_CAP
        )
        if nl < 0i64 {
          stderr_str("phase_dns zone-compile: invalid SRV target at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        rlen = 6usize + (nl as usize)
      } else if rtype == TYPE_CAA {
        if ti + 3usize != ntok || ti + 1usize >= 64usize || ti + 2usize >= 64usize {
          stderr_str("phase_dns zone-compile: CAA expects flags tag value at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        let fl: i64 = parse_u64_ascii(zsrc, tok_off[ti], tok_len[ti])
        let tl: usize = tok_len[ti + 1usize]
        if fl < 0i64 || fl > 255i64 || tl == 0usize || tl > 15usize {
          stderr_str("phase_dns zone-compile: invalid CAA flags/tag at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        if rdata_pos + 2usize + tl > RDATA_POOL_CAP { return -1i64 }
        let rp1: usize = rdata_pos + 1usize
        if rdata_pos < RDATA_POOL_CAP && rp1 < RDATA_POOL_CAP {
          rdata_pool[rdata_pos] = fl as u8
          rdata_pool[rp1] = tl as u8
        } else { return -1i64 }
        let toff1: usize = tok_off[ti + 1usize]
        for k in 0usize..tl {
          let si: usize = toff1 + k
          if si >= zsrc.len() { return -1i64 }
          let tc: u8 = zsrc[si]
          if !is_alnum_ascii(tc) {
            stderr_str("phase_dns zone-compile: non-alphanumeric CAA tag at line ")
            stderr_u64(rec_line as u64); stderr_str("\n")
            return 0i64 - (rec_line as i64)
          }
          let rpk: usize = rdata_pos + 2usize + k
          if rpk < RDATA_POOL_CAP { rdata_pool[rpk] = tc }
        }
        let vl: i64 = unescape_bind_str(
          zsrc, tok_off[ti + 2usize], tok_len[ti + 2usize],
          rdata_pool, rdata_pos + 2usize + tl, RDATA_POOL_CAP
        )
        if vl < 0i64 {
          stderr_str("phase_dns zone-compile: invalid CAA value escape at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        rlen = 2usize + tl + (vl as usize)
      } else if rtype == TYPE_OPT {
        if ti + 4usize != ntok || ti + 3usize >= 64usize || owner_len != 1usize || owner_off >= NAME_POOL_CAP || name_pool[owner_off] != 0u8 {
          stderr_str("phase_dns zone-compile: OPT requires root '.' owner and udp ext ver do at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        let udp_sz: i64 = parse_u64_ascii(zsrc, tok_off[ti], tok_len[ti])
        let ext_rc: i64 = parse_u64_ascii(zsrc, tok_off[ti + 1usize], tok_len[ti + 1usize])
        let ver: i64 = parse_u64_ascii(zsrc, tok_off[ti + 2usize], tok_len[ti + 2usize])
        let do_b: i64 = parse_u64_ascii(zsrc, tok_off[ti + 3usize], tok_len[ti + 3usize])
        if udp_sz < 512i64 || udp_sz > 65535i64 || ext_rc < 0i64 || ext_rc > 255i64 || ver < 0i64 || ver > 255i64 || (do_b != 0i64 && do_b != 1i64) {
          stderr_str("phase_dns zone-compile: invalid OPT parameter range (udp 512..65535, ext/ver 0..255, do 0|1) at line ")
          stderr_u64(rec_line as u64); stderr_str("\n")
          return 0i64 - (rec_line as i64)
        }
        rclass = udp_sz as u16
        rttl = (((ext_rc as u32) << 24u32) | ((ver as u32) << 16u32) | (if do_b == 1i64 { 32768u32 } else { 0u32 }))
        rlen = 0usize
      }

      rdata_pos = rdata_pos + rlen
      // If OPT is seen and batch already has non-OPT, place in AR; if non-OPT after OPT, flush first
      if rtype != TYPE_OPT && batch_ar > 0usize {
        hdr[0usize] = (total_pkts + 1usize) as u16
        hdr[1usize] = 33792u16
        hdr[2usize] = 0u16
        hdr[3usize] = batch_an as u16
        hdr[4usize] = 0u16
        hdr[5usize] = batch_ar as u16
        let elen: i64 = dns_encode_packet(hdr, q_meta, rr_meta, name_pool, rdata_pool, true, pkt_tmp, 16384usize)
        if elen < 0i64 || wire_pos + 2usize + (elen as usize) > out_cap {
          stderr_str("phase_dns zone-compile: wire output buffer exceeded\n")
          return -1i64
        }
        if wire_pos + 2usize <= out_wire.len() { wr_u16_be(out_wire, wire_pos, elen as u16) } else { return -1i64 }
        for k in 0usize..(elen as usize) {
          let ow: usize = wire_pos + 2usize + k
          if ow < out_wire.len() && k < 16384usize { out_wire[ow] = pkt_tmp[k] }
        }
        wire_pos = wire_pos + 2usize + (elen as usize)
        total_pkts = total_pkts + 1usize
        // Copy current record to index 0 of new batch
        let new_o: usize = 0usize
        for k in 0usize..owner_len {
          let si: usize = owner_off + k
          if k < NAME_POOL_CAP && si < NAME_POOL_CAP { name_pool[k] = name_pool[si] }
        }
        for k in 0usize..rlen {
          let si: usize = roff + k
          if k < RDATA_POOL_CAP && si < RDATA_POOL_CAP { rdata_pool[k] = rdata_pool[si] }
        }
        name_pos = owner_len
        rdata_pos = rlen
        rr_meta[0usize] = 0usize
        rr_meta[1usize] = new_o
        rr_meta[2usize] = owner_len
        rr_meta[3usize] = rtype as usize
        rr_meta[4usize] = rclass as usize
        rr_meta[5usize] = rttl as usize
        rr_meta[6usize] = 0usize
        rr_meta[7usize] = rlen
        batch_an = 1usize
        batch_ar = 0usize
        total_recs = total_recs + 1usize
      } else {
        let idx: usize = batch_an + batch_ar
        let rb: usize = idx * 8usize
        let rb1: usize = rb + 1usize
        let rb2: usize = rb + 2usize
        let rb3: usize = rb + 3usize
        let rb4: usize = rb + 4usize
        let rb5: usize = rb + 5usize
        let rb6: usize = rb + 6usize
        let rb7: usize = rb + 7usize
        let sec: usize = if rtype == TYPE_OPT { 2usize } else { 0usize }
        if rb < 2048usize && rb1 < 2048usize && rb2 < 2048usize && rb3 < 2048usize
          && rb4 < 2048usize && rb5 < 2048usize && rb6 < 2048usize && rb7 < 2048usize {
          rr_meta[rb] = sec
          rr_meta[rb1] = owner_off
          rr_meta[rb2] = owner_len
          rr_meta[rb3] = rtype as usize
          rr_meta[rb4] = rclass as usize
          rr_meta[rb5] = rttl as usize
          rr_meta[rb6] = roff
          rr_meta[rb7] = rlen
        }
        if rtype == TYPE_OPT { batch_ar = batch_ar + 1usize } else { batch_an = batch_an + 1usize }
        total_recs = total_recs + 1usize
      }
    }

    // Flush final batch
    if batch_an + batch_ar > 0usize {
      hdr[0usize] = (total_pkts + 1usize) as u16
      hdr[1usize] = 33792u16
      hdr[2usize] = 0u16
      hdr[3usize] = batch_an as u16
      hdr[4usize] = 0u16
      hdr[5usize] = batch_ar as u16
      let elen: i64 = dns_encode_packet(hdr, q_meta, rr_meta, name_pool, rdata_pool, true, pkt_tmp, 16384usize)
      if elen < 0i64 || wire_pos + 2usize + (elen as usize) > out_cap {
        stderr_str("phase_dns zone-compile: wire output buffer exceeded\n")
        return -1i64
      }
      if wire_pos + 2usize <= out_wire.len() { wr_u16_be(out_wire, wire_pos, elen as u16) } else { return -1i64 }
      for k in 0usize..(elen as usize) {
        let ow: usize = wire_pos + 2usize + k
        if ow < out_wire.len() && k < 16384usize { out_wire[ow] = pkt_tmp[k] }
      }
      wire_pos = wire_pos + 2usize + (elen as usize)
      total_pkts = total_pkts + 1usize
    }

    if rec_count_out.len() >= 1usize { rec_count_out[0usize] = total_recs }
    if pkt_count_out.len() >= 1usize { pkt_count_out[0usize] = total_pkts }
    return wire_pos as i64
  }
}

// ============================================================================
// 7. Deterministic 12-Template Realistic DNS Corpus & 1M-Packet Benchmark
// ============================================================================

// Helper to append a Question to flat packet buffers
fn add_q(
  hdr: &mut [u16],
  q_meta: &mut [usize],
  name_pool: &mut [u8],
  np: &mut [usize],
  qname: str,
  qtype: u16
) -> ()
  requires hdr.len() >= 6usize && np.len() >= 1usize
{
  let qi: usize = hdr[2usize] as usize
  let off: usize = np[0usize]
  let wl: usize = parse_str_to_wire(qname, name_pool, off, NAME_POOL_CAP) as usize
  let qb: usize = qi * 4usize
  if qb < q_meta.len() && qb + 1usize < q_meta.len() && qb + 2usize < q_meta.len() && qb + 3usize < q_meta.len() {
    q_meta[qb] = off
    q_meta[qb + 1usize] = wl
    q_meta[qb + 2usize] = qtype as usize
    q_meta[qb + 3usize] = CLASS_IN as usize
  }
  np[0usize] = off + wl
  hdr[2usize] = (qi + 1usize) as u16
}

fn add_rr_hdr(
  hdr: &mut [u16],
  rr_meta: &mut [usize],
  name_pool: &mut [u8],
  np: &mut [usize],
  sec: usize,
  owner: str,
  rtype: u16,
  rclass: u16,
  rttl: u32,
  roff: usize,
  rlen: usize
) -> ()
  requires hdr.len() >= 6usize && np.len() >= 1usize
{
  let h3: usize = hdr[3usize] as usize
  let h4: usize = hdr[4usize] as usize
  let h5: usize = hdr[5usize] as usize
  let idx: usize = h3 + h4 + h5
  let off: usize = np[0usize]
  let wl: usize = parse_str_to_wire(owner, name_pool, off, NAME_POOL_CAP) as usize
  np[0usize] = off + wl
  let rb: usize = idx * 8usize
  let rb1: usize = rb + 1usize
  let rb2: usize = rb + 2usize
  let rb3: usize = rb + 3usize
  let rb4: usize = rb + 4usize
  let rb5: usize = rb + 5usize
  let rb6: usize = rb + 6usize
  let rb7: usize = rb + 7usize
  if rb < rr_meta.len() && rb1 < rr_meta.len() && rb2 < rr_meta.len() && rb3 < rr_meta.len()
    && rb4 < rr_meta.len() && rb5 < rr_meta.len() && rb6 < rr_meta.len() && rb7 < rr_meta.len() {
    rr_meta[rb] = sec
    rr_meta[rb1] = off
    rr_meta[rb2] = wl
    rr_meta[rb3] = rtype as usize
    rr_meta[rb4] = rclass as usize
    rr_meta[rb5] = rttl as usize
    rr_meta[rb6] = roff
    rr_meta[rb7] = rlen
  }
  if sec == 0usize { hdr[3usize] = (h3 + 1usize) as u16 }
  else if sec == 1usize { hdr[4usize] = (h4 + 1usize) as u16 }
  else { hdr[5usize] = (h5 + 1usize) as u16 }
}

fn put_txt_str(buf: &mut [u8], off: usize, s: str) -> usize {
  let n: usize = s.len()
  buf[off] = n as u8
  for i in 0usize..n { buf[off + 1usize + i] = str_byte(s, i) }
  1usize + n
}

fn put_caa(buf: &mut [u8], off: usize, flags: u8, tag: str, val: str) -> usize {
  let tl: usize = tag.len()
  let vl: usize = val.len()
  buf[off] = flags
  buf[off + 1usize] = tl as u8
  for i in 0usize..tl { buf[off + 2usize + i] = str_byte(tag, i) }
  for i in 0usize..vl { buf[off + 2usize + tl + i] = str_byte(val, i) }
  2usize + tl + vl
}

// Builds the 12 canonical compressed RFC 1035/3596/6891 benchmark templates.
// Identical byte-for-byte in phase_dns.ph, dns_ref.cpp, and dns_ref.py.
fn build_bench_corpus(
  corpus_buf: &mut [u8],
  tpl_off: &mut [usize],
  tpl_len: &mut [usize]
) -> () {
  region br {
    let mut hdr = alloc<u16>(6usize) in br
    let mut q_meta = alloc<usize>(MAX_Q * 4usize) in br
    let mut rr_meta = alloc<usize>(MAX_RR * 8usize) in br
    let mut name_pool = alloc<u8>(NAME_POOL_CAP) in br
    let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in br
    let mut np = alloc<usize>(1usize) in br
    let mut out_pos: usize = 0usize

    for t in 0usize..12usize {
      hdr[0usize] = (4096usize + t) as u16
      hdr[1usize] = 33152u16 // QR=1, RD=1, RA=1, NOERROR
      hdr[2usize] = 0u16; hdr[3usize] = 0u16; hdr[4usize] = 0u16; hdr[5usize] = 0u16
      np[0usize] = 0usize
      let mut rp: usize = 0usize

      if t == 0usize {
        // Dual A + OPT/EDNS0 DO=1
        add_q(hdr, q_meta, name_pool, np, "www.example.com.", TYPE_A)
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 3usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 93u8; rdata_pool[rp + 1usize] = 184u8; rdata_pool[rp + 2usize] = 216u8; rdata_pool[rp + 3usize] = 34u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "www.example.com.", TYPE_A, CLASS_IN, 300u32, rp, 4usize)
        rp = rp + 4usize
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 3usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 93u8; rdata_pool[rp + 1usize] = 184u8; rdata_pool[rp + 2usize] = 216u8; rdata_pool[rp + 3usize] = 35u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "www.example.com.", TYPE_A, CLASS_IN, 300u32, rp, 4usize)
        rp = rp + 4usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 32768u32, rp, 0usize)
      } else if t == 1usize {
        // Dual AAAA + OPT/EDNS0
        add_q(hdr, q_meta, name_pool, np, "v6.example.com.", TYPE_AAAA)
        for k in 0usize..16usize { if rp + k < RDATA_POOL_CAP { rdata_pool[rp + k] = 0u8 } }
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 15usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 38u8; rdata_pool[rp + 1usize] = 6u8; rdata_pool[rp + 2usize] = 40u8; rdata_pool[rp + 15usize] = 1u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "v6.example.com.", TYPE_AAAA, CLASS_IN, 600u32, rp, 16usize)
        rp = rp + 16usize
        for k in 0usize..16usize { if rp + k < RDATA_POOL_CAP { rdata_pool[rp + k] = 0u8 } }
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 15usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 38u8; rdata_pool[rp + 1usize] = 6u8; rdata_pool[rp + 2usize] = 40u8; rdata_pool[rp + 15usize] = 2u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "v6.example.com.", TYPE_AAAA, CLASS_IN, 600u32, rp, 16usize)
        rp = rp + 16usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 4096u16, 32768u32, rp, 0usize)
      } else if t == 2usize {
        // CNAME chain -> A + AAAA + OPT
        add_q(hdr, q_meta, name_pool, np, "app.prod.example.com.", TYPE_A)
        let l1: usize = parse_str_to_wire("edge.cdn.example.com.", rdata_pool, rp, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "app.prod.example.com.", TYPE_CNAME, CLASS_IN, 120u32, rp, l1)
        rp = rp + l1
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 3usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 198u8; rdata_pool[rp + 1usize] = 51u8; rdata_pool[rp + 2usize] = 100u8; rdata_pool[rp + 3usize] = 10u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "edge.cdn.example.com.", TYPE_A, CLASS_IN, 60u32, rp, 4usize)
        rp = rp + 4usize
        for k in 0usize..16usize { if rp + k < RDATA_POOL_CAP { rdata_pool[rp + k] = 0u8 } }
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 3usize < RDATA_POOL_CAP && rp + 15usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 32u8; rdata_pool[rp + 1usize] = 1u8; rdata_pool[rp + 2usize] = 13u8; rdata_pool[rp + 3usize] = 184u8; rdata_pool[rp + 15usize] = 10u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, "edge.cdn.example.com.", TYPE_AAAA, CLASS_IN, 60u32, rp, 16usize)
        rp = rp + 16usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 32768u32, rp, 0usize)
      } else if t == 3usize {
        // 3 MX records sharing suffix + OPT
        add_q(hdr, q_meta, name_pool, np, "example.com.", TYPE_MX)
        if rp + 2usize <= rdata_pool.len() { wr_u16_be(rdata_pool, rp, 10u16) }
        let l1: usize = parse_str_to_wire("mx1.mail.example.com.", rdata_pool, rp + 2usize, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "example.com.", TYPE_MX, CLASS_IN, 3600u32, rp, 2usize + l1)
        rp = rp + 2usize + l1
        if rp + 2usize <= rdata_pool.len() { wr_u16_be(rdata_pool, rp, 20u16) }
        let l2: usize = parse_str_to_wire("mx2.mail.example.com.", rdata_pool, rp + 2usize, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "example.com.", TYPE_MX, CLASS_IN, 3600u32, rp, 2usize + l2)
        rp = rp + 2usize + l2
        if rp + 2usize <= rdata_pool.len() { wr_u16_be(rdata_pool, rp, 30u16) }
        let l3: usize = parse_str_to_wire("mx3.mail.example.com.", rdata_pool, rp + 2usize, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "example.com.", TYPE_MX, CLASS_IN, 3600u32, rp, 2usize + l3)
        rp = rp + 2usize + l3
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 0u32, rp, 0usize)
      } else if t == 4usize {
        // Multi-string TXT (3 chunks) + OPT
        add_q(hdr, q_meta, name_pool, np, "example.com.", TYPE_TXT)
        let t0: usize = rp
        rp = rp + put_txt_str(rdata_pool, rp, "v=spf1 ip4:198.51.100.0/24 ")
        rp = rp + put_txt_str(rdata_pool, rp, "include:_spf.example.com ")
        rp = rp + put_txt_str(rdata_pool, rp, "~all")
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "example.com.", TYPE_TXT, CLASS_IN, 300u32, t0, rp - t0)
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 32768u32, rp, 0usize)
      } else if t == 5usize {
        // SRV + Additional A glue + OPT
        add_q(hdr, q_meta, name_pool, np, "_https._tcp.svc.example.com.", TYPE_SRV)
        if rp + 2usize <= rdata_pool.len() && rp + 2usize + 2usize <= rdata_pool.len() && rp + 4usize + 2usize <= rdata_pool.len() { wr_u16_be(rdata_pool, rp, 10u16); wr_u16_be(rdata_pool, rp + 2usize, 60u16); wr_u16_be(rdata_pool, rp + 4usize, 443u16) }
        let l1: usize = parse_str_to_wire("node1.svc.example.com.", rdata_pool, rp + 6usize, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "_https._tcp.svc.example.com.", TYPE_SRV, CLASS_IN, 60u32, rp, 6usize + l1)
        rp = rp + 6usize + l1
        if rp + 2usize <= rdata_pool.len() && rp + 2usize + 2usize <= rdata_pool.len() && rp + 4usize + 2usize <= rdata_pool.len() { wr_u16_be(rdata_pool, rp, 10u16); wr_u16_be(rdata_pool, rp + 2usize, 40u16); wr_u16_be(rdata_pool, rp + 4usize, 443u16) }
        let l2: usize = parse_str_to_wire("node2.svc.example.com.", rdata_pool, rp + 6usize, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "_https._tcp.svc.example.com.", TYPE_SRV, CLASS_IN, 60u32, rp, 6usize + l2)
        rp = rp + 6usize + l2
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 3usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 203u8; rdata_pool[rp + 1usize] = 0u8; rdata_pool[rp + 2usize] = 113u8; rdata_pool[rp + 3usize] = 11u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, "node1.svc.example.com.", TYPE_A, CLASS_IN, 60u32, rp, 4usize)
        rp = rp + 4usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 32768u32, rp, 0usize)
      } else if t == 6usize {
        // NS delegation + glue + OPT
        add_q(hdr, q_meta, name_pool, np, "sub.example.com.", TYPE_NS)
        let l1: usize = parse_str_to_wire("ns1.dns.example.com.", rdata_pool, rp, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 1usize, "sub.example.com.", TYPE_NS, CLASS_IN, 86400u32, rp, l1)
        rp = rp + l1
        let l2: usize = parse_str_to_wire("ns2.dns.example.com.", rdata_pool, rp, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 1usize, "sub.example.com.", TYPE_NS, CLASS_IN, 86400u32, rp, l2)
        rp = rp + l2
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 3usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 192u8; rdata_pool[rp + 1usize] = 0u8; rdata_pool[rp + 2usize] = 2u8; rdata_pool[rp + 3usize] = 53u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, "ns1.dns.example.com.", TYPE_A, CLASS_IN, 86400u32, rp, 4usize)
        rp = rp + 4usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 32768u32, rp, 0usize)
      } else if t == 7usize {
        // PTR reverse lookup + OPT
        add_q(hdr, q_meta, name_pool, np, "34.216.184.93.in-addr.arpa.", TYPE_PTR)
        let l1: usize = parse_str_to_wire("host34.example.com.", rdata_pool, rp, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "34.216.184.93.in-addr.arpa.", TYPE_PTR, CLASS_IN, 3600u32, rp, l1)
        rp = rp + l1
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 0u32, rp, 0usize)
      } else if t == 8usize {
        // SOA + NS + OPT
        add_q(hdr, q_meta, name_pool, np, "example.com.", TYPE_SOA)
        let s0: usize = rp
        let l1: usize = parse_str_to_wire("ns1.example.com.", rdata_pool, rp, RDATA_POOL_CAP) as usize
        rp = rp + l1
        let l2: usize = parse_str_to_wire("hostmaster.example.com.", rdata_pool, rp, RDATA_POOL_CAP) as usize
        rp = rp + l2
        if rp + 4usize <= rdata_pool.len() && rp + 4usize + 4usize <= rdata_pool.len() && rp + 8usize + 4usize <= rdata_pool.len() && rp + 12usize + 4usize <= rdata_pool.len() && rp + 16usize + 4usize <= rdata_pool.len() {
          wr_u32_be(rdata_pool, rp, 2026122501u32)
          wr_u32_be(rdata_pool, rp + 4usize, 7200u32)
          wr_u32_be(rdata_pool, rp + 8usize, 900u32)
          wr_u32_be(rdata_pool, rp + 12usize, 1209600u32)
          wr_u32_be(rdata_pool, rp + 16usize, 300u32)
        }
        rp = rp + 20usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "example.com.", TYPE_SOA, CLASS_IN, 3600u32, s0, rp - s0)
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 32768u32, rp, 0usize)
      } else if t == 9usize {
        // CAA (issue + issuewild + iodef) + OPT
        add_q(hdr, q_meta, name_pool, np, "example.com.", TYPE_CAA)
        let c1: usize = put_caa(rdata_pool, rp, 0u8, "issue", "letsencrypt.org")
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "example.com.", TYPE_CAA, CLASS_IN, 3600u32, rp, c1)
        rp = rp + c1
        let c2: usize = put_caa(rdata_pool, rp, 0u8, "issuewild", ";")
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "example.com.", TYPE_CAA, CLASS_IN, 3600u32, rp, c2)
        rp = rp + c2
        let c3: usize = put_caa(rdata_pool, rp, 128u8, "iodef", "mailto:sec@example.com")
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "example.com.", TYPE_CAA, CLASS_IN, 3600u32, rp, c3)
        rp = rp + c3
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 32768u32, rp, 0usize)
      } else if t == 10usize {
        // Mixed full web response + EDNS0 OPT with RFC 7873 COOKIE option (code 10, len 8)
        add_q(hdr, q_meta, name_pool, np, "api.v2.example.com.", TYPE_A)
        let l1: usize = parse_str_to_wire("lb.v2.example.com.", rdata_pool, rp, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "api.v2.example.com.", TYPE_CNAME, CLASS_IN, 120u32, rp, l1)
        rp = rp + l1
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 3usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 192u8; rdata_pool[rp + 1usize] = 0u8; rdata_pool[rp + 2usize] = 2u8; rdata_pool[rp + 3usize] = 80u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "lb.v2.example.com.", TYPE_A, CLASS_IN, 60u32, rp, 4usize)
        rp = rp + 4usize
        // EDNS0 OPT with ext_rcode=1, ver=0, DO=1, plus 1 option TLV (code=10, len=8)
        if rp + 2usize <= rdata_pool.len() && rp + 2usize + 2usize <= rdata_pool.len() {
          wr_u16_be(rdata_pool, rp, 10u16)
          wr_u16_be(rdata_pool, rp + 2usize, 8u16)
        }
        for k in 0usize..8usize {
          let ri: usize = rp + 4usize + k
          if ri < RDATA_POOL_CAP { rdata_pool[ri] = (17u8 + (k as u8)) }
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 2usize, ".", TYPE_OPT, 1232u16, 16809984u32, rp, 12usize)
        rp = rp + 12usize
      } else {
        // Template 11: Official RFC 1035 Section 4.1.4 compression names (F.ISI.ARPA, FOO.F.ISI.ARPA, ARPA)
        add_q(hdr, q_meta, name_pool, np, "F.ISI.ARPA.", TYPE_A)
        if rp < RDATA_POOL_CAP && rp + 1usize < RDATA_POOL_CAP && rp + 2usize < RDATA_POOL_CAP && rp + 3usize < RDATA_POOL_CAP {
          rdata_pool[rp] = 10u8; rdata_pool[rp + 1usize] = 0u8; rdata_pool[rp + 2usize] = 0u8; rdata_pool[rp + 3usize] = 52u8
        }
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "F.ISI.ARPA.", TYPE_A, CLASS_IN, 3600u32, rp, 4usize)
        rp = rp + 4usize
        let l1: usize = parse_str_to_wire("F.ISI.ARPA.", rdata_pool, rp, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 0usize, "FOO.F.ISI.ARPA.", TYPE_CNAME, CLASS_IN, 3600u32, rp, l1)
        rp = rp + l1
        let l2: usize = parse_str_to_wire("F.ISI.ARPA.", rdata_pool, rp, RDATA_POOL_CAP) as usize
        add_rr_hdr(hdr, rr_meta, name_pool, np, 1usize, "ARPA.", TYPE_NS, CLASS_IN, 86400u32, rp, l2)
        rp = rp + l2
      }

      let mut tmp_p = alloc<u8>(1024usize) in br
      let elen2: i64 = dns_encode_packet(hdr, q_meta, rr_meta, name_pool, rdata_pool, true, tmp_p, 1024usize)
      let elu: usize = elen2 as usize
      if t < tpl_off.len() && t < tpl_len.len() {
        tpl_off[t] = out_pos
        tpl_len[t] = elu
      }
      for k in 0usize..elu {
        let ci: usize = out_pos + k
        if ci < corpus_buf.len() && k < 1024usize { corpus_buf[ci] = tmp_p[k] }
      }
      out_pos = out_pos + elu
    }
  }
}

fn bench_worker_range(
  start_i: usize,
  end_i: usize,
  corpus_buf: &[u8],
  tpl_off: &[usize],
  tpl_len: &[usize],
  res: &mut [u64]
) -> i32
  requires corpus_buf.len() >= 16384usize && tpl_off.len() >= 12usize && tpl_len.len() >= 12usize && res.len() >= 4usize
{
  region wr {
    let mut pkt = alloc<u8>(1024usize) in wr
    let mut enc = alloc<u8>(1024usize) in wr
    let mut hdr = alloc<u16>(6usize) in wr
    let mut q_meta = alloc<usize>(256usize) in wr
    let mut rr_meta = alloc<usize>(2048usize) in wr
    let mut name_pool = alloc<u8>(16384usize) in wr
    let mut rdata_pool = alloc<u8>(32768usize) in wr
    let mut stats = alloc<usize>(2usize) in wr
    let mut out_len = alloc<usize>(1usize) in wr
    let mut ptr_cnt = alloc<usize>(1usize) in wr
    let mut comp_ht_off = alloc<u16>(64usize) in wr
    let mut comp_ht_hash = alloc<u64>(64usize) in wr
    let mut comp_ht_gen = alloc<u64>(64usize) in wr
    for g in 0usize..64usize { comp_ht_gen[g] = 0u64 }
    let mut lbl_off = alloc<usize>(128usize) in wr
    let mut lbl_hash = alloc<u64>(128usize) in wr

    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    let mut acc_rrs: u64 = 0u64
    let mut acc_bytes: u64 = 0u64
    let mut err: i32 = 0i32
    let mut gen: u64 = 0u64

    let mut t: usize = start_i % 12usize
    for i in start_i..end_i {
      let toff: usize = tpl_off[t]
      let tlen: usize = tpl_len[t]
      t = t + 1usize
      if t == 12usize { t = 0usize }
      if tlen > 1024usize || toff + tlen > 16384usize { err = ERR_CAPACITY; break }
      if 0usize + tlen <= pkt.len() && toff + tlen <= corpus_buf.len() {
        copy_bytes_fast(pkt, 0usize, corpus_buf, toff, tlen)
      } else {
        err = ERR_CAPACITY; break
      }
      // Patch transaction ID uniquely per packet index
      wr_u16_be(pkt, 0usize, (i & 65535usize) as u16)

      let rc: i32 = dns_parse_packet_scratch(pkt, tlen, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats, out_len, ptr_cnt)
      if rc != DNS_OK { err = rc; break }

      gen = gen + 1u64
      let elen: i64 = dns_encode_packet_scratch(hdr, q_meta, rr_meta, name_pool, rdata_pool, true, enc, 1024usize, comp_ht_off, comp_ht_hash, comp_ht_gen, lbl_off, lbl_hash, gen)
      if elen < 0i64 { err = elen as i32; break }
      let elu: usize = elen as usize

      let cd: u64 = dns_canonical_digest(hdr, q_meta, rr_meta, name_pool, rdata_pool)
      let wh: u64 = fnv1a_slice(fnv1a_init(), enc, 0usize, elu)
      let ph: u64 = cd ^ wh
      let iu: u64 = i as u64
      acc_sum = acc_sum + splitmix64(ph ^ iu)
      acc_xor = acc_xor ^ splitmix64(ph + wrapping_mul(iu, 11400714819323198485u64))
      acc_rrs = acc_rrs + (stats[0usize] as u64)
      acc_bytes = acc_bytes + (elu as u64)
    }

    res[0usize] = acc_sum
    res[1usize] = acc_xor
    res[2usize] = acc_rrs
    res[3usize] = acc_bytes
    return err
  }
}

fn run_bench(count: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut corpus_buf = alloc<u8>(16384usize) in br
    let mut tpl_off = alloc<usize>(12usize) in br
    let mut tpl_len = alloc<usize>(12usize) in br
    build_bench_corpus(corpus_buf, tpl_off, tpl_len)

    let n_chunks: usize = if jobs <= 1usize { 1usize } else { 240usize }
    let mut c_sum = alloc<u64>(n_chunks) in br
    let mut c_xor = alloc<u64>(n_chunks) in br
    let mut c_rrs = alloc<u64>(n_chunks) in br
    let mut c_bytes = alloc<u64>(n_chunks) in br
    let mut c_err = alloc<i32>(n_chunks) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut res = alloc<u64>(4usize) in br
      let er: i32 = bench_worker_range(0usize, count, corpus_buf, tpl_off, tpl_len, res)
      c_sum[0usize] = res[0usize]
      c_xor[0usize] = res[1usize]
      c_rrs[0usize] = res[2usize]
      c_bytes[0usize] = res[3usize]
      c_err[0usize] = er
    } else {
      #tile(240)
      par for c in 0usize..n_chunks {
        let s: usize = (c * count) / n_chunks
        let e: usize = ((c + 1usize) * count) / n_chunks
        region cr {
          let mut res = alloc<u64>(4usize) in cr
          let er: i32 = bench_worker_range(s, e, corpus_buf, tpl_off, tpl_len, res)
          c_sum[c] = res[0usize]
          c_xor[c] = res[1usize]
          c_rrs[c] = res[2usize]
          c_bytes[c] = res[3usize]
          c_err[c] = er
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    let mut tot_rrs: u64 = 0u64
    let mut tot_bytes: u64 = 0u64
    for c in 0usize..n_chunks {
      if c_err[c] != 0i32 {
        stderr_str("phase_dns bench: internal packet error\n")
        return 1i32
      }
      tot_sum = tot_sum + c_sum[c]
      tot_xor = tot_xor ^ c_xor[c]
      tot_rrs = tot_rrs + c_rrs[c]
      tot_bytes = tot_bytes + c_bytes[c]
    }

    let final_digest: u64 = splitmix64(tot_sum ^ (wrapping_mul(tot_xor, 13787848793156543929u64)))
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let pps: u64 = ((count as u64) * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_DNS BENCH"); stdout_esc(color, "[0m")
    stdout_str(" packets="); stdout_u64(count as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" pkt_per_sec="); stdout_u64(pps)
    stdout_str(" rrs="); stdout_u64(tot_rrs)
    stdout_str(" wire_bytes="); stdout_u64(tot_bytes)
    stdout_str(" digest="); stdout_hex_u64(final_digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 8. Inspect, Roundtrip, and Built-in RFC + Adversarial CVE Selftest
// ============================================================================

fn buf_flush(obuf: &mut [u8], opos: &mut [usize]) -> () {
  let n: usize = opos[0usize]
  if n > 0usize && n <= obuf.len() {
    let _w: i64 = write_stdout_bytes(&obuf[0usize..n])
  }
  opos[0usize] = 0usize
}

fn buf_ensure(obuf: &mut [u8], opos: &mut [usize], need: usize) -> () {
  if opos[0usize] + need > obuf.len() {
    buf_flush(obuf, opos)
  }
}

fn buf_byte(obuf: &mut [u8], opos: &mut [usize], b: u8) -> () {
  buf_ensure(obuf, opos, 1usize)
  let p: usize = opos[0usize]
  if p < obuf.len() {
    obuf[p] = b
    opos[0usize] = p + 1usize
  }
}

fn buf_str(obuf: &mut [u8], opos: &mut [usize], s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  if n >= obuf.len() {
    buf_flush(obuf, opos)
    stdout_str(s)
    return
  }
  buf_ensure(obuf, opos, n)
  let p: usize = opos[0usize]
  if p + n <= obuf.len() {
    for i in 0usize..n { obuf[p + i] = str_byte(s, i) }
    opos[0usize] = p + n
  }
}

fn buf_slice(obuf: &mut [u8], opos: &mut [usize], src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off >= src.len() || off + len > src.len() { return }
  if len >= obuf.len() {
    buf_flush(obuf, opos)
    let _w: i64 = write_stdout_bytes(&src[off..(off + len)])
    return
  }
  buf_ensure(obuf, opos, len)
  let p: usize = opos[0usize]
  if p + len <= obuf.len() {
    for i in 0usize..len { obuf[p + i] = src[off + i] }
    opos[0usize] = p + len
  }
}

fn buf_esc(obuf: &mut [u8], opos: &mut [usize], color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  if n + 1usize >= obuf.len() {
    buf_flush(obuf, opos)
    stdout_esc(color, seq)
    return
  }
  buf_ensure(obuf, opos, n + 1usize)
  let p: usize = opos[0usize]
  if p + n + 1usize <= obuf.len() {
    obuf[p] = 27u8
    for i in 0usize..n { obuf[p + 1usize + i] = str_byte(seq, i) }
    opos[0usize] = p + 1usize + n
  }
}

fn buf_u64(obuf: &mut [u8], opos: &mut [usize], val: u64) -> () {
  buf_ensure(obuf, opos, 24usize)
  let p: usize = opos[0usize]
  if p + 24usize <= obuf.len() {
    opos[0usize] = p + write_u64_dec(obuf, p, val)
  }
}

fn buf_hex_u64(obuf: &mut [u8], opos: &mut [usize], v: u64) -> () {
  buf_ensure(obuf, opos, 16usize)
  let p: usize = opos[0usize]
  if p + 16usize <= obuf.len() {
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      obuf[p + i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    opos[0usize] = p + 16usize
  }
}

fn buf_hex_u16_min(obuf: &mut [u8], opos: &mut [usize], v: u16) -> () {
  if v == 0u16 { buf_byte(obuf, opos, 48u8); return }
  buf_ensure(obuf, opos, 4usize)
  let mut p: usize = opos[0usize]
  if p + 4usize <= obuf.len() {
    let mut started: bool = false
    for i in 0usize..4usize {
      let shift: u16 = ((3usize - i) * 4usize) as u16
      let nib: u32 = ((v >> shift) & 15u16) as u32
      if nib != 0u32 || started {
        started = true
        obuf[p] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
        p = p + 1usize
      }
    }
    opos[0usize] = p
  }
}

fn buf_wire_name(obuf: &mut [u8], opos: &mut [usize], buf: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off >= buf.len() || buf[off] == 0u8 {
    buf_byte(obuf, opos, 46u8)
    return
  }
  let mut p: usize = off
  let end: usize = off + len
  while p < end && p < buf.len() {
    let b: u8 = buf[p]
    if b == 0u8 { break }
    let llen: usize = b as usize
    buf_slice(obuf, opos, buf, p + 1usize, llen)
    buf_byte(obuf, opos, 46u8)
    p = p + 1usize + llen
  }
}

fn buf_ipv4(obuf: &mut [u8], opos: &mut [usize], buf: &[u8], off: usize) -> () {
  if off + 4usize > buf.len() { return }
  buf_u64(obuf, opos, buf[off] as u64); buf_byte(obuf, opos, 46u8)
  buf_u64(obuf, opos, buf[off + 1usize] as u64); buf_byte(obuf, opos, 46u8)
  buf_u64(obuf, opos, buf[off + 2usize] as u64); buf_byte(obuf, opos, 46u8)
  buf_u64(obuf, opos, buf[off + 3usize] as u64)
}

fn buf_ipv6(obuf: &mut [u8], opos: &mut [usize], buf: &[u8], off: usize) -> () {
  let mut g: [u16; 8] = [0u16; 8]
  for i in 0usize..8usize {
    if off + i * 2usize + 2usize <= buf.len() {
      g[i] = rd_u16_be(buf, off + i * 2usize)
    }
  }
  let mut best_s: usize = 8usize
  let mut best_l: usize = 0usize
  let mut cur_s: usize = 0usize
  let mut cur_l: usize = 0usize
  for i in 0usize..8usize {
    if g[i] == 0u16 {
      if cur_l == 0usize { cur_s = i }
      cur_l = cur_l + 1usize
      if cur_l > best_l {
        best_s = cur_s
        best_l = cur_l
      }
    } else {
      cur_l = 0usize
    }
  }
  if best_l < 2usize { best_s = 8usize; best_l = 0usize }
  let mut i: usize = 0usize
  while i < 8usize {
    if i == best_s {
      buf_str(obuf, opos, "::")
      i = i + best_l
    } else {
      if i > 0usize && i != best_s + best_l { buf_byte(obuf, opos, 58u8) }
      buf_hex_u16_min(obuf, opos, g[i])
      i = i + 1usize
    }
  }
}

fn buf_rdata(obuf: &mut [u8], opos: &mut [usize], rtype: u16, rclass: u16, rttl: u32, buf: &[u8], off: usize, len: usize) -> () {
  if rtype == TYPE_A {
    buf_ipv4(obuf, opos, buf, off)
  } else if rtype == TYPE_AAAA {
    buf_ipv6(obuf, opos, buf, off)
  } else if rtype == TYPE_NS || rtype == TYPE_CNAME || rtype == TYPE_PTR {
    buf_wire_name(obuf, opos, buf, off, len)
  } else if rtype == TYPE_MX {
    if off + 2usize <= buf.len() { buf_u64(obuf, opos, rd_u16_be(buf, off) as u64) }
    buf_byte(obuf, opos, 32u8)
    if len >= 2usize { buf_wire_name(obuf, opos, buf, off + 2usize, len - 2usize) }
  } else if rtype == TYPE_TXT {
    let mut p: usize = off
    let end: usize = off + len
    let mut first: bool = true
    while p < end && p < buf.len() {
      if !first { buf_byte(obuf, opos, 32u8) }
      first = false
      let slen: usize = buf[p] as usize
      buf_byte(obuf, opos, 34u8)
      buf_slice(obuf, opos, buf, p + 1usize, slen)
      buf_byte(obuf, opos, 34u8)
      p = p + 1usize + slen
    }
  } else if rtype == TYPE_SOA {
    let l1: usize = wire_name_len_in_buf(buf, off, off + len) as usize
    let l2: usize = wire_name_len_in_buf(buf, off + l1, off + len) as usize
    buf_wire_name(obuf, opos, buf, off, l1); buf_byte(obuf, opos, 32u8)
    buf_wire_name(obuf, opos, buf, off + l1, l2); buf_byte(obuf, opos, 32u8)
    let t: usize = off + l1 + l2
    if t + 4usize <= buf.len() { buf_u64(obuf, opos, rd_u32_be(buf, t) as u64) }; buf_byte(obuf, opos, 32u8)
    if t + 4usize + 4usize <= buf.len() { buf_u64(obuf, opos, rd_u32_be(buf, t + 4usize) as u64) }; buf_byte(obuf, opos, 32u8)
    if t + 8usize + 4usize <= buf.len() { buf_u64(obuf, opos, rd_u32_be(buf, t + 8usize) as u64) }; buf_byte(obuf, opos, 32u8)
    if t + 12usize + 4usize <= buf.len() { buf_u64(obuf, opos, rd_u32_be(buf, t + 12usize) as u64) }; buf_byte(obuf, opos, 32u8)
    if t + 16usize + 4usize <= buf.len() { buf_u64(obuf, opos, rd_u32_be(buf, t + 16usize) as u64) }
  } else if rtype == TYPE_SRV {
    if off + 2usize <= buf.len() { buf_u64(obuf, opos, rd_u16_be(buf, off) as u64) }; buf_byte(obuf, opos, 32u8)
    if off + 2usize + 2usize <= buf.len() { buf_u64(obuf, opos, rd_u16_be(buf, off + 2usize) as u64) }; buf_byte(obuf, opos, 32u8)
    if off + 4usize + 2usize <= buf.len() { buf_u64(obuf, opos, rd_u16_be(buf, off + 4usize) as u64) }; buf_byte(obuf, opos, 32u8)
    if len >= 6usize { buf_wire_name(obuf, opos, buf, off + 6usize, len - 6usize) }
  } else if rtype == TYPE_CAA {
    if off + 2usize <= buf.len() {
      let fl: u8 = buf[off]
      let tl: usize = buf[off + 1usize] as usize
      buf_u64(obuf, opos, fl as u64); buf_byte(obuf, opos, 32u8)
      buf_slice(obuf, opos, buf, off + 2usize, tl); buf_str(obuf, opos, " \"")
      if len >= 2usize + tl { buf_slice(obuf, opos, buf, off + 2usize + tl, len - 2usize - tl) }
      buf_byte(obuf, opos, 34u8)
    }
  } else if rtype == TYPE_OPT {
    let ext_rcode: u32 = (rttl >> 24u32) & 255u32
    let ver: u32 = (rttl >> 16u32) & 255u32
    let do_bit: u32 = (rttl >> 15u32) & 1u32
    buf_str(obuf, opos, "udp="); buf_u64(obuf, opos, rclass as u64)
    buf_str(obuf, opos, " ext_rcode="); buf_u64(obuf, opos, ext_rcode as u64)
    buf_str(obuf, opos, " ver="); buf_u64(obuf, opos, ver as u64)
    buf_str(obuf, opos, " do="); buf_u64(obuf, opos, do_bit as u64)
    buf_str(obuf, opos, " opts_bytes="); buf_u64(obuf, opos, len as u64)
  }
}

fn print_packet_summary_buf(
  obuf: &mut [u8],
  opos: &mut [usize],
  hdr: &[u16],
  q_meta: &[usize],
  rr_meta: &[usize],
  name_pool: &[u8],
  rdata_pool: &[u8],
  pkt_len: usize,
  total_ptrs: usize,
  color: bool
) -> ()
  requires hdr.len() >= 6usize && q_meta.len() >= 256usize && rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize && opos.len() >= 1usize
{
  let id: u16 = hdr[0usize]
  let fl: u16 = hdr[1usize]
  let qr: u16 = (fl >> 15u16) & 1u16
  let opcode: u16 = (fl >> 11u16) & 15u16
  let aa: u16 = (fl >> 10u16) & 1u16
  let tc: u16 = (fl >> 9u16) & 1u16
  let rd: u16 = (fl >> 8u16) & 1u16
  let ra: u16 = (fl >> 7u16) & 1u16
  let rcode: u16 = fl & 15u16
  let digest: u64 = dns_canonical_digest(hdr, q_meta, rr_meta, name_pool, rdata_pool)

  buf_esc(obuf, opos, color, "[1m"); buf_esc(obuf, opos, color, "[38;2;168;85;247m")
  buf_str(obuf, opos, "DNS PACKET"); buf_esc(obuf, opos, color, "[0m")
  buf_str(obuf, opos, " bytes="); buf_u64(obuf, opos, pkt_len as u64)
  buf_str(obuf, opos, " id="); buf_u64(obuf, opos, id as u64)
  buf_str(obuf, opos, " qr="); buf_u64(obuf, opos, qr as u64)
  buf_str(obuf, opos, " opcode="); buf_u64(obuf, opos, opcode as u64)
  buf_str(obuf, opos, " aa="); buf_u64(obuf, opos, aa as u64)
  buf_str(obuf, opos, " tc="); buf_u64(obuf, opos, tc as u64)
  buf_str(obuf, opos, " rd="); buf_u64(obuf, opos, rd as u64)
  buf_str(obuf, opos, " ra="); buf_u64(obuf, opos, ra as u64)
  buf_str(obuf, opos, " rcode="); buf_u64(obuf, opos, rcode as u64)
  buf_str(obuf, opos, " ptrs="); buf_u64(obuf, opos, total_ptrs as u64)
  buf_str(obuf, opos, " digest="); buf_hex_u64(obuf, opos, digest)
  buf_byte(obuf, opos, 10u8)

  let qd: usize = hdr[2usize] as usize
  for qi in 0usize..qd {
    let qb: usize = qi * 4usize
    if qb < 256usize && qb + 1usize < 256usize && qb + 2usize < 256usize {
      buf_esc(obuf, opos, color, "[38;2;56;189;248m"); buf_str(obuf, opos, "  Q  "); buf_esc(obuf, opos, color, "[0m")
      buf_wire_name(obuf, opos, name_pool, q_meta[qb], q_meta[qb + 1usize])
      buf_byte(obuf, opos, 32u8); buf_str(obuf, opos, rr_type_name(q_meta[qb + 2usize] as u16))
      buf_str(obuf, opos, " IN\n")
    }
  }

  let total_rr: usize = (hdr[3usize] as usize) + (hdr[4usize] as usize) + (hdr[5usize] as usize)
  for ri in 0usize..total_rr {
    let rb: usize = ri * 8usize
    if rb < 2048usize && rb + 1usize < 2048usize && rb + 2usize < 2048usize && rb + 3usize < 2048usize
      && rb + 4usize < 2048usize && rb + 5usize < 2048usize && rb + 6usize < 2048usize && rb + 7usize < 2048usize {
      let sec: usize = rr_meta[rb]
      let rtype: u16 = rr_meta[rb + 3usize] as u16
      let rclass: u16 = rr_meta[rb + 4usize] as u16
      let rttl: u32 = rr_meta[rb + 5usize] as u32
      buf_esc(obuf, opos, color, "[38;2;34;211;238m")
      if sec == 0usize { buf_str(obuf, opos, "  AN ") }
      else if sec == 1usize { buf_str(obuf, opos, "  NS ") }
      else { buf_str(obuf, opos, "  AR ") }
      buf_esc(obuf, opos, color, "[0m")
      buf_wire_name(obuf, opos, name_pool, rr_meta[rb + 1usize], rr_meta[rb + 2usize])
      buf_byte(obuf, opos, 32u8)
      if rtype != TYPE_OPT { buf_u64(obuf, opos, rttl as u64); buf_str(obuf, opos, " IN ") }
      buf_str(obuf, opos, rr_type_name(rtype))
      buf_byte(obuf, opos, 32u8)
      buf_rdata(obuf, opos, rtype, rclass, rttl, rdata_pool, rr_meta[rb + 6usize], rr_meta[rb + 7usize])
      buf_byte(obuf, opos, 10u8)
    }
  }
}

fn print_packet_summary(
  hdr: &[u16],
  q_meta: &[usize],
  rr_meta: &[usize],
  name_pool: &[u8],
  rdata_pool: &[u8],
  pkt_len: usize,
  total_ptrs: usize,
  color: bool
) -> ()
  requires hdr.len() >= 6usize && q_meta.len() >= 256usize && rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize
{
  let id: u16 = hdr[0usize]
  let fl: u16 = hdr[1usize]
  let qr: u16 = (fl >> 15u16) & 1u16
  let opcode: u16 = (fl >> 11u16) & 15u16
  let aa: u16 = (fl >> 10u16) & 1u16
  let tc: u16 = (fl >> 9u16) & 1u16
  let rd: u16 = (fl >> 8u16) & 1u16
  let ra: u16 = (fl >> 7u16) & 1u16
  let rcode: u16 = fl & 15u16
  let digest: u64 = dns_canonical_digest(hdr, q_meta, rr_meta, name_pool, rdata_pool)

  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("DNS PACKET"); stdout_esc(color, "[0m")
  stdout_str(" bytes="); stdout_u64(pkt_len as u64)
  stdout_str(" id="); stdout_u64(id as u64)
  stdout_str(" qr="); stdout_u64(qr as u64)
  stdout_str(" opcode="); stdout_u64(opcode as u64)
  stdout_str(" aa="); stdout_u64(aa as u64)
  stdout_str(" tc="); stdout_u64(tc as u64)
  stdout_str(" rd="); stdout_u64(rd as u64)
  stdout_str(" ra="); stdout_u64(ra as u64)
  stdout_str(" rcode="); stdout_u64(rcode as u64)
  stdout_str(" ptrs="); stdout_u64(total_ptrs as u64)
  stdout_str(" digest="); stdout_hex_u64(digest)
  stdout_str("\n")

  let qd: usize = hdr[2usize] as usize
  for qi in 0usize..qd {
    let qb: usize = qi * 4usize
    if qb < 256usize && qb + 1usize < 256usize && qb + 2usize < 256usize {
      stdout_esc(color, "[38;2;56;189;248m"); stdout_str("  Q  "); stdout_esc(color, "[0m")
      stdout_wire_name(name_pool, q_meta[qb], q_meta[qb + 1usize])
      stdout_str(" "); stdout_str(rr_type_name(q_meta[qb + 2usize] as u16))
      stdout_str(" IN\n")
    }
  }

  let total_rr: usize = (hdr[3usize] as usize) + (hdr[4usize] as usize) + (hdr[5usize] as usize)
  for ri in 0usize..total_rr {
    let rb: usize = ri * 8usize
    if rb < 2048usize && rb + 1usize < 2048usize && rb + 2usize < 2048usize && rb + 3usize < 2048usize
      && rb + 4usize < 2048usize && rb + 5usize < 2048usize && rb + 6usize < 2048usize && rb + 7usize < 2048usize {
      let sec: usize = rr_meta[rb]
      let rtype: u16 = rr_meta[rb + 3usize] as u16
      let rclass: u16 = rr_meta[rb + 4usize] as u16
      let rttl: u32 = rr_meta[rb + 5usize] as u32
      stdout_esc(color, "[38;2;34;211;238m")
      if sec == 0usize { stdout_str("  AN ") }
      else if sec == 1usize { stdout_str("  NS ") }
      else { stdout_str("  AR ") }
      stdout_esc(color, "[0m")
      stdout_wire_name(name_pool, rr_meta[rb + 1usize], rr_meta[rb + 2usize])
      stdout_str(" ")
      if rtype != TYPE_OPT { stdout_u64(rttl as u64); stdout_str(" IN ") }
      stdout_str(rr_type_name(rtype))
      stdout_str(" ")
      stdout_rdata(rtype, rclass, rttl, rdata_pool, rr_meta[rb + 6usize], rr_meta[rb + 7usize])
      stdout_str("\n")
    }
  }
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut pass: usize = 0usize
    let mut fail: usize = 0usize

    let mut hdr = alloc<u16>(6usize) in tr
    let mut q_meta = alloc<usize>(MAX_Q * 4usize) in tr
    let mut rr_meta = alloc<usize>(MAX_RR * 8usize) in tr
    let mut name_pool = alloc<u8>(NAME_POOL_CAP) in tr
    let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in tr
    let mut stats = alloc<usize>(2usize) in tr

    let mut hdr2 = alloc<u16>(6usize) in tr
    let mut q_meta2 = alloc<usize>(MAX_Q * 4usize) in tr
    let mut rr_meta2 = alloc<usize>(MAX_RR * 8usize) in tr
    let mut name_pool2 = alloc<u8>(NAME_POOL_CAP) in tr
    let mut rdata_pool2 = alloc<u8>(RDATA_POOL_CAP) in tr
    let mut stats2 = alloc<usize>(2usize) in tr

    // 1. All 12 corpus templates parse + compress-encode + re-parse exact canonical roundtrip
    let mut corpus_buf = alloc<u8>(16384usize) in tr
    let mut tpl_off = alloc<usize>(12usize) in tr
    let mut tpl_len = alloc<usize>(12usize) in tr
    let mut pkt = alloc<u8>(2048usize) in tr
    let mut enc = alloc<u8>(2048usize) in tr
    let mut enc_nc = alloc<u8>(2048usize) in tr
    build_bench_corpus(corpus_buf, tpl_off, tpl_len)

    for t in 0usize..12usize {
      let off: usize = tpl_off[t]
      let len: usize = tpl_len[t]
      for k in 0usize..len { pkt[k] = corpus_buf[off + k] }
      let rc1: i32 = dns_parse_packet(pkt, len, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
      let d1: u64 = dns_canonical_digest(hdr, q_meta, rr_meta, name_pool, rdata_pool)
      let e_c: i64 = dns_encode_packet(hdr, q_meta, rr_meta, name_pool, rdata_pool, true, enc, 2048usize)
      let e_nc: i64 = dns_encode_packet(hdr, q_meta, rr_meta, name_pool, rdata_pool, false, enc_nc, 2048usize)
      let rc2: i32 = if e_c > 0i64 { dns_parse_packet(enc, e_c as usize, hdr2, q_meta2, rr_meta2, name_pool2, rdata_pool2, stats2) } else { -99i32 }
      let d2: u64 = dns_canonical_digest(hdr2, q_meta2, rr_meta2, name_pool2, rdata_pool2)
      if rc1 == 0i32 && rc2 == 0i32 && d1 == d2 && e_c > 0i64 && e_c <= e_nc {
        pass = pass + 1usize
      } else {
        fail = fail + 1usize
      }
    }

    // 2. Verify RFC 1035 Section 4.1.4 template 11 actually shrank via compression pointers
    let t11_len: usize = tpl_len[11usize]
    for k in 0usize..t11_len { pkt[k] = corpus_buf[tpl_off[11usize] + k] }
    let _r11: i32 = dns_parse_packet(pkt, t11_len, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
    let t11_nc: i64 = dns_encode_packet(hdr, q_meta, rr_meta, name_pool, rdata_pool, false, enc_nc, 2048usize)
    if stats[1usize] >= 4usize && (t11_len as i64) < t11_nc { pass = pass + 1usize } else { fail = fail + 1usize }

    // 3. Adversarial CVE test: Truncated header (11 bytes)
    let mut bad = alloc<u8>(512usize) in tr
    for k in 0usize..11usize { bad[k] = 0u8 }
    if dns_parse_packet(bad, 11usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_TRUNC_HDR { pass = pass + 1usize } else { fail = fail + 1usize }

    // 4. Adversarial CVE test: Self-pointer loop at offset 12 (0xC0 0x0C)
    for k in 0usize..20usize { bad[k] = 0u8 }
    wr_u16_be(bad, 4usize, 1u16)
    bad[12usize] = 192u8; bad[13usize] = 12u8
    wr_u16_be(bad, 14usize, 1u16); wr_u16_be(bad, 16usize, 1u16)
    if dns_parse_packet(bad, 18usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_PTR_LOOP { pass = pass + 1usize } else { fail = fail + 1usize }

    // 5. Adversarial CVE test: 2-hop pointer loop (offset 12 -> 14 -> 12)
    for k in 0usize..24usize { bad[k] = 0u8 }
    wr_u16_be(bad, 4usize, 1u16)
    bad[12usize] = 192u8; bad[13usize] = 14u8
    bad[14usize] = 192u8; bad[15usize] = 12u8
    if dns_parse_packet(bad, 20usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_PTR_LOOP { pass = pass + 1usize } else { fail = fail + 1usize }

    // 6. Adversarial CVE test: Forward pointer (offset 12 -> 18)
    for k in 0usize..28usize { bad[k] = 0u8 }
    wr_u16_be(bad, 4usize, 1u16)
    bad[12usize] = 192u8; bad[13usize] = 18u8
    wr_u16_be(bad, 14usize, 1u16); wr_u16_be(bad, 16usize, 1u16)
    bad[18usize] = 1u8; bad[19usize] = 97u8; bad[20usize] = 0u8
    if dns_parse_packet(bad, 21usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_PTR_LOOP { pass = pass + 1usize } else { fail = fail + 1usize }

    // 7. Adversarial CVE test: Pointer into 12-byte header (offset 12 -> 4)
    for k in 0usize..20usize { bad[k] = 0u8 }
    wr_u16_be(bad, 4usize, 1u16)
    bad[12usize] = 192u8; bad[13usize] = 4u8
    if dns_parse_packet(bad, 18usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_PTR_LOOP { pass = pass + 1usize } else { fail = fail + 1usize }

    // 8. Adversarial CVE test: Label > 63B (0x40 reserved label bit = 64)
    for k in 0usize..90usize { bad[k] = 97u8 }
    for k in 0usize..12usize { bad[k] = 0u8 }
    wr_u16_be(bad, 4usize, 1u16)
    bad[12usize] = 64u8
    bad[77usize] = 0u8
    if dns_parse_packet(bad, 82usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_BAD_LABEL { pass = pass + 1usize } else { fail = fail + 1usize }

    // 9. Adversarial CVE test: Decoded wire name > 255B (five 60-byte labels = 306B)
    for k in 0usize..350usize { bad[k] = 97u8 }
    for k in 0usize..12usize { bad[k] = 0u8 }
    wr_u16_be(bad, 4usize, 1u16)
    let mut p9: usize = 12usize
    for _li in 0usize..5usize {
      bad[p9] = 60u8
      p9 = p9 + 61usize
    }
    bad[p9] = 0u8; p9 = p9 + 1usize
    if p9 + 2usize <= bad.len() && p9 + 2usize + 2usize <= bad.len() {
      wr_u16_be(bad, p9, 1u16); wr_u16_be(bad, p9 + 2usize, 1u16); p9 = p9 + 4usize
    }
    if dns_parse_packet(bad, p9, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_NAME_LONG { pass = pass + 1usize } else { fail = fail + 1usize }

    // 10. Adversarial CVE test: RDATA overrun (TXT string claims 10 bytes inside 4-byte RDATA)
    for k in 0usize..40usize { bad[k] = 0u8 }
    wr_u16_be(bad, 6usize, 1u16) // ANCOUNT=1
    bad[12usize] = 1u8; bad[13usize] = 97u8; bad[14usize] = 0u8
    wr_u16_be(bad, 15usize, TYPE_TXT); wr_u16_be(bad, 17usize, CLASS_IN)
    wr_u32_be(bad, 19usize, 60u32); wr_u16_be(bad, 23usize, 4u16)
    bad[25usize] = 10u8; bad[26usize] = 65u8; bad[27usize] = 66u8; bad[28usize] = 67u8
    if dns_parse_packet(bad, 29usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_RDATA_BOUNDS { pass = pass + 1usize } else { fail = fail + 1usize }

    // 11. Adversarial CVE test: A record with RDLENGTH=3 (bad RDATA)
    for k in 0usize..32usize { bad[k] = 0u8 }
    wr_u16_be(bad, 6usize, 1u16)
    bad[12usize] = 0u8
    wr_u16_be(bad, 13usize, TYPE_A); wr_u16_be(bad, 15usize, CLASS_IN)
    wr_u32_be(bad, 17usize, 60u32); wr_u16_be(bad, 21usize, 3u16)
    if dns_parse_packet(bad, 26usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_BAD_RDATA { pass = pass + 1usize } else { fail = fail + 1usize }

    // 12. Adversarial CVE test: OPT record with non-root owner name
    for k in 0usize..32usize { bad[k] = 0u8 }
    wr_u16_be(bad, 10usize, 1u16) // ARCOUNT=1
    bad[12usize] = 1u8; bad[13usize] = 97u8; bad[14usize] = 0u8
    wr_u16_be(bad, 15usize, TYPE_OPT); wr_u16_be(bad, 17usize, 1232u16)
    wr_u32_be(bad, 19usize, 0u32); wr_u16_be(bad, 23usize, 0u16)
    if dns_parse_packet(bad, 25usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_BAD_RDATA { pass = pass + 1usize } else { fail = fail + 1usize }

    // 13. Adversarial CVE test: Trailing garbage bytes after valid packet
    let t0_len: usize = tpl_len[0usize]
    for k in 0usize..t0_len { pkt[k] = corpus_buf[tpl_off[0usize] + k] }
    pkt[t0_len] = 255u8
    if dns_parse_packet(pkt, t0_len + 1usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) == ERR_TRAILING { pass = pass + 1usize } else { fail = fail + 1usize }

    // 14. BIND Zonefile compile + wire decode roundtrip test
    let ztext: str = "$ORIGIN example.com.\n$TTL 1h\n@ IN SOA ns1 hostmaster ( 2026122501 2h 15m 2w 5m )\n  IN NS ns1\nns1 A 192.0.2.53\nwww 300 IN A 93.184.216.34\n    IN AAAA 2606:2800:220:1::1\nmail MX 10 mx1\n@ TXT \"v=spf1 \" \"~all\"\n_https._tcp SRV 10 60 443 www\n@ CAA 0 issue \"letsencrypt.org\"\n. OPT 1232 0 0 1\n"
    let zlen: usize = ztext.len()
    let mut zbuf = alloc<u8>(zlen) in tr
    for k in 0usize..zlen { zbuf[k] = str_byte(ztext, k) }
    let mut zwire = alloc<u8>(8192usize) in tr
    let mut rc_out = alloc<usize>(1usize) in tr
    let mut pc_out = alloc<usize>(1usize) in tr
    let zwlen: i64 = zone_compile_bytes(zbuf, zlen, zwire, 8192usize, rc_out, pc_out)
    if zwlen > 2i64 && rc_out[0usize] == 10usize && pc_out[0usize] == 1usize {
      let plen: usize = rd_u16_be(zwire, 0usize) as usize
      for k in 0usize..plen { pkt[k] = zwire[2usize + k] }
      let zrc: i32 = dns_parse_packet(pkt, plen, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
      if zrc == 0i32 && stats[0usize] == 10usize { pass = pass + 1usize } else { fail = fail + 1usize }
    } else {
      fail = fail + 1usize
    }

    // 15. RFC 4343 mixed-case compression roundtrip (QNAME ExAmPlE.OrG + AN a.example.org)
    let mc_hex: str = "000181800001000100000000074578416d506c45034f724700000100010161076578616d706c65036f726700000100010000003c000401020304"
    let mc_hlen: usize = mc_hex.len()
    let mut mc_hb = alloc<u8>(mc_hlen) in tr
    for k in 0usize..mc_hlen { mc_hb[k] = str_byte(mc_hex, k) }
    let mc_len: i64 = decode_hex_bytes(mc_hb, mc_hlen, pkt, 2048usize)
    let mc_rc1: i32 = if mc_len > 0i64 { dns_parse_packet(pkt, mc_len as usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats) } else { -1i32 }
    let mc_d1: u64 = dns_canonical_digest(hdr, q_meta, rr_meta, name_pool, rdata_pool)
    let mc_el: i64 = dns_encode_packet(hdr, q_meta, rr_meta, name_pool, rdata_pool, true, enc, 2048usize)
    let mc_rc2: i32 = if mc_el > 0i64 { dns_parse_packet(enc, mc_el as usize, hdr2, q_meta2, rr_meta2, name_pool2, rdata_pool2, stats2) } else { -1i32 }
    let mc_d2: u64 = dns_canonical_digest(hdr2, q_meta2, rr_meta2, name_pool2, rdata_pool2)
    if mc_rc1 == 0i32 && mc_rc2 == 0i32 && mc_d1 == mc_d2 && mc_el < mc_len { pass = pass + 1usize } else { fail = fail + 1usize }

    stdout_esc(color, "[1m")
    if fail == 0usize { stdout_esc(color, "[38;2;34;211;238m"); stdout_str("SELFTEST PASS") }
    else { stdout_esc(color, "[38;2;245;158;11m"); stdout_str("SELFTEST FAIL") }
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass as u64)
    stdout_str("/"); stdout_u64((pass + fail) as u64)
    stdout_str("\n")
    return if fail == 0usize { 0i32 } else { 1i32 }
  }
}


// ============================================================================
// 8b. BIND dig-compatible formatter, query builder & CLI options (zero unsafe)
// ============================================================================

fn dig_rcode_name(rc: u16) -> str {
  if rc == 0u16 { "NOERROR" }
  else if rc == 1u16 { "FORMERR" }
  else if rc == 2u16 { "SERVFAIL" }
  else if rc == 3u16 { "NXDOMAIN" }
  else if rc == 4u16 { "NOTIMP" }
  else if rc == 5u16 { "REFUSED" }
  else { "OTHER" }
}

fn dig_class_name(cls: u16) -> str {
  if cls == 1u16 { "IN" }
  else if cls == 3u16 { "CH" }
  else if cls == 4u16 { "HS" }
  else { "ANY" }
}

fn dig_rr_type_name(t: u16) -> str {
  if t == TYPE_A { "A" }
  else if t == TYPE_NS { "NS" }
  else if t == TYPE_CNAME { "CNAME" }
  else if t == TYPE_SOA { "SOA" }
  else if t == TYPE_PTR { "PTR" }
  else if t == TYPE_MX { "MX" }
  else if t == TYPE_TXT { "TXT" }
  else if t == TYPE_AAAA { "AAAA" }
  else if t == TYPE_SRV { "SRV" }
  else if t == TYPE_OPT { "OPT" }
  else if t == TYPE_CAA { "CAA" }
  else if t == 255u16 { "ANY" }
  else { "UNKNOWN" }
}

fn dig_build_ipv4_ptr_name(ip_b: &[u8], out: &mut [u8], out_cap: usize) -> usize {
  let mut p: usize = 0usize
  let mut oct_i: i32 = 3i32
  while oct_i >= 0i32 {
    let v: u8 = ip_b[oct_i as usize]
    let mut d = [0u8; 4]
    let mut dn: usize = 0usize
    let mut n: u32 = v as u32
    if n == 0u32 { d[0usize] = 48u8; dn = 1usize }
    else {
      while n > 0u32 {
        d[dn] = (48u32 + (n % 10u32)) as u8
        n = n / 10u32
        dn = dn + 1usize
      }
    }
    if p + dn + 1usize >= out_cap { return 0usize }
    out[p] = dn as u8
    p = p + 1usize
    let mut k: i32 = (dn as i32) - 1i32
    while k >= 0i32 {
      out[p] = d[k as usize]
      p = p + 1usize
      k = k - 1i32
    }
    oct_i = oct_i - 1i32
  }
  let s1: str = "in-addr"
  let s2: str = "arpa"
  if p + 1usize + s1.len() + 1usize + s2.len() + 1usize >= out_cap { return 0usize }
  out[p] = s1.len() as u8; p = p + 1usize
  for i in 0usize..s1.len() { out[p] = str_byte(s1, i); p = p + 1usize }
  out[p] = s2.len() as u8; p = p + 1usize
  for i in 0usize..s2.len() { out[p] = str_byte(s2, i); p = p + 1usize }
  out[p] = 0u8; p = p + 1usize
  p
}

fn dig_hex_nibble(n: u8) -> u8 {
  let v: u8 = n & 15u8
  if v < 10u8 { return 48u8 + v }
  return 87u8 + v
}

fn dig_build_ipv6_ptr_name(ip6: &[u8], out: &mut [u8], out_cap: usize) -> usize {
  if ip6.len() < 16usize || out_cap < 76usize { return 0usize }
  let mut p: usize = 0usize
  let mut i: usize = 16usize
  while i > 0usize {
    i = i - 1usize
    let b: u8 = ip6[i]
    out[p] = 1u8; out[p + 1usize] = dig_hex_nibble(b & 15u8); p = p + 2usize
    out[p] = 1u8; out[p + 1usize] = dig_hex_nibble((b >> 4u8) & 15u8); p = p + 2usize
  }
  let s1: str = "ip6"
  let s2: str = "arpa"
  out[p] = s1.len() as u8; p = p + 1usize
  for k in 0usize..s1.len() { out[p] = str_byte(s1, k); p = p + 1usize }
  out[p] = s2.len() as u8; p = p + 1usize
  for k in 0usize..s2.len() { out[p] = str_byte(s2, k); p = p + 1usize }
  out[p] = 0u8; p = p + 1usize
  return p
}

fn dig_bytes_eq_prefix(buf: &[u8], n: usize, pref: str) -> bool {
  let pl: usize = pref.len()
  if n <= pl { return false }
  for k in 0usize..pl {
    if buf[k] != str_byte(pref, k) { return false }
  }
  return true
}

fn dig_print_hex_bytes(buf: &[u8], len: usize) -> () {
  for i in 0usize..len {
    let b: u8 = buf[i]
    let hi: u8 = (b >> 4u8) & 15u8
    let lo: u8 = b & 15u8
    stdout_write_byte(if hi < 10u8 { 48u8 + hi } else { 87u8 + hi })
    stdout_write_byte(if lo < 10u8 { 48u8 + lo } else { 87u8 + lo })
  }
  stdout_str("\n")
}

fn dig_print_response(
  hdr: &[u16],
  q_meta: &[usize],
  rr_meta: &[usize],
  name_pool: &[u8],
  rdata_pool: &[u8],
  pkt_len: usize,
  opt_short: bool,
  opt_comments: bool,
  opt_question: bool,
  opt_answer: bool,
  opt_authority: bool,
  opt_additional: bool,
  opt_stats: bool,
  query_ms: u64,
  has_srv: bool,
  srv_ip: &[u8],
  srv_port: u64,
  opt_identify: bool,
  opt_usec: bool,
  opt_cl: bool,
  opt_ttlid: bool
) -> ()
  requires hdr.len() >= 6usize && q_meta.len() >= 256usize && rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize
{
  let id: u16 = hdr[0usize]
  let flags: u16 = hdr[1usize]
  let qd: usize = hdr[2usize] as usize
  let an: usize = hdr[3usize] as usize
  let ns: usize = hdr[4usize] as usize
  let ar: usize = hdr[5usize] as usize
  let rcode: u16 = flags & 15u16
  let opcode: u16 = (flags >> 11u16) & 15u16

  if opt_short {
    let mut i: usize = 0usize
    while i < an {
      let base: usize = i * 8usize
      if base + 7usize < 2048usize {
        let rtype: u16 = rr_meta[base + 3usize] as u16
        let rclass: u16 = rr_meta[base + 4usize] as u16
        let rttl: u32 = rr_meta[base + 5usize] as u32
        let roff: usize = rr_meta[base + 6usize]
        let rlen: usize = rr_meta[base + 7usize]
        stdout_rdata(rtype, rclass, rttl, rdata_pool, roff, rlen)
        if opt_identify && has_srv && srv_ip.len() >= 4usize {
          stdout_str(" from server ")
          dig_stdout_ipv4(srv_ip)
          stdout_str(" in ")
          stdout_u64(query_ms)
          stdout_str(" ms.")
        }
        stdout_str("\n")
      }
      i = i + 1usize
    }
    return
  }

  if opt_comments {
    stdout_str(";; Got answer:\n")
    stdout_str(";; ->>HEADER<<- opcode: ")
    if opcode == 0u16 { stdout_str("QUERY") } else { stdout_u64(opcode as u64) }
    stdout_str(", status: "); stdout_str(dig_rcode_name(rcode))
    stdout_str(", id: "); stdout_u64(id as u64)
    stdout_str("\n;; flags:")
    if (flags & 32768u16) != 0u16 { stdout_str(" qr") }
    if (flags & 1024u16) != 0u16 { stdout_str(" aa") }
    if (flags & 512u16) != 0u16 { stdout_str(" tc") }
    if (flags & 256u16) != 0u16 { stdout_str(" rd") }
    if (flags & 128u16) != 0u16 { stdout_str(" ra") }
    if (flags & 32u16) != 0u16 { stdout_str(" ad") }
    if (flags & 16u16) != 0u16 { stdout_str(" cd") }
    stdout_str("; QUERY: "); stdout_u64(qd as u64)
    stdout_str(", ANSWER: "); stdout_u64(an as u64)
    stdout_str(", AUTHORITY: "); stdout_u64(ns as u64)
    stdout_str(", ADDITIONAL: "); stdout_u64(ar as u64)
    stdout_str("\n\n")
  }

  if opt_question && qd > 0usize {
    if opt_comments { stdout_str(";; QUESTION SECTION:\n") }
    let mut qi: usize = 0usize
    while qi < qd {
      let qb: usize = qi * 4usize
      if qb + 3usize >= 256usize { break }
      let noff: usize = q_meta[qb]
      let nlen: usize = q_meta[qb + 1usize]
      let qtype: u16 = q_meta[qb + 2usize] as u16
      let qclass: u16 = q_meta[qb + 3usize] as u16
      stdout_str(";")
      stdout_wire_name(name_pool, noff, nlen)
      stdout_str("\t\t"); stdout_str(dig_class_name(qclass))
      stdout_str("\t"); stdout_str(dig_rr_type_name(qtype))
      stdout_str("\n")
      qi = qi + 1usize
    }
    stdout_str("\n")
  }

  if opt_answer && an > 0usize {
    if opt_comments { stdout_str(";; ANSWER SECTION:\n") }
    let mut i: usize = 0usize
    while i < an {
      let base: usize = i * 8usize
      if base + 7usize >= 2048usize { break }
      let noff: usize = rr_meta[base + 1usize]
      let nlen: usize = rr_meta[base + 2usize]
      let rtype: u16 = rr_meta[base + 3usize] as u16
      let rclass: u16 = rr_meta[base + 4usize] as u16
      let rttl: u32 = rr_meta[base + 5usize] as u32
      let roff: usize = rr_meta[base + 6usize]
      let rlen: usize = rr_meta[base + 7usize]
      stdout_wire_name(name_pool, noff, nlen)
      if opt_ttlid { stdout_str("\t"); stdout_u64(rttl as u64) }
      if opt_cl { stdout_str("\t"); stdout_str(dig_class_name(rclass)) }
      stdout_str("\t"); stdout_str(dig_rr_type_name(rtype))
      stdout_str("\t")
      stdout_rdata(rtype, rclass, rttl, rdata_pool, roff, rlen)
      stdout_str("\n")
      i = i + 1usize
    }
    if opt_comments || opt_stats || (opt_authority && ns > 0usize) || (opt_additional && ar > 0usize) { stdout_str("\n") }
  }

  if opt_authority && ns > 0usize {
    if opt_comments { stdout_str(";; AUTHORITY SECTION:\n") }
    let mut i: usize = an
    let end: usize = an + ns
    while i < end {
      let base: usize = i * 8usize
      if base + 7usize >= 2048usize { break }
      let noff: usize = rr_meta[base + 1usize]
      let nlen: usize = rr_meta[base + 2usize]
      let rtype: u16 = rr_meta[base + 3usize] as u16
      let rclass: u16 = rr_meta[base + 4usize] as u16
      let rttl: u32 = rr_meta[base + 5usize] as u32
      let roff: usize = rr_meta[base + 6usize]
      let rlen: usize = rr_meta[base + 7usize]
      stdout_wire_name(name_pool, noff, nlen)
      if opt_ttlid { stdout_str("\t"); stdout_u64(rttl as u64) }
      if opt_cl { stdout_str("\t"); stdout_str(dig_class_name(rclass)) }
      stdout_str("\t"); stdout_str(dig_rr_type_name(rtype))
      stdout_str("\t")
      stdout_rdata(rtype, rclass, rttl, rdata_pool, roff, rlen)
      stdout_str("\n")
      i = i + 1usize
    }
    stdout_str("\n")
  }

  if opt_additional && ar > 0usize {
    if opt_comments { stdout_str(";; ADDITIONAL SECTION:\n") }
    let mut i: usize = an + ns
    let end: usize = an + ns + ar
    while i < end {
      let base: usize = i * 8usize
      if base + 7usize >= 2048usize { break }
      let rtype: u16 = rr_meta[base + 3usize] as u16
      if rtype != TYPE_OPT {
        let noff: usize = rr_meta[base + 1usize]
        let nlen: usize = rr_meta[base + 2usize]
        let rclass: u16 = rr_meta[base + 4usize] as u16
        let rttl: u32 = rr_meta[base + 5usize] as u32
        let roff: usize = rr_meta[base + 6usize]
        let rlen2: usize = rr_meta[base + 7usize]
        stdout_wire_name(name_pool, noff, nlen)
        if opt_ttlid { stdout_str("\t"); stdout_u64(rttl as u64) }
        if opt_cl { stdout_str("\t"); stdout_str(dig_class_name(rclass)) }
        stdout_str("\t"); stdout_str(dig_rr_type_name(rtype))
        stdout_str("\t")
        stdout_rdata(rtype, rclass, rttl, rdata_pool, roff, rlen2)
        stdout_str("\n")
      }
      i = i + 1usize
    }
    stdout_str("\n")
  }

  if opt_stats {
    if has_srv && srv_ip.len() >= 4usize {
      stdout_str(";; Query time: "); stdout_u64(query_ms); stdout_str(if opt_usec { " usec\n" } else { " msec\n" })
      stdout_str(";; SERVER: ")
      stdout_u64(srv_ip[0usize] as u64); stdout_str(".")
      stdout_u64(srv_ip[1usize] as u64); stdout_str(".")
      stdout_u64(srv_ip[2usize] as u64); stdout_str(".")
      stdout_u64(srv_ip[3usize] as u64)
      stdout_str("#"); stdout_u64(srv_port)
      stdout_str("(")
      stdout_u64(srv_ip[0usize] as u64); stdout_str(".")
      stdout_u64(srv_ip[1usize] as u64); stdout_str(".")
      stdout_u64(srv_ip[2usize] as u64); stdout_str(".")
      stdout_u64(srv_ip[3usize] as u64)
      stdout_str(")\n")
    }
    stdout_str(";; MSG SIZE  rcvd: ")
    stdout_u64(pkt_len as u64)
    stdout_str("\n")
  }
}


fn dig_read_resolv_nameserver(out_ip: &mut [u8]) -> bool {
  region rr {
    let h: i32 = open_ro("/etc/resolv.conf".as_bytes())
    if h < 0i32 { return false }
    let mut buf = alloc<u8>(16384usize) in rr
    let n: i64 = read_fd_range(h, &mut buf[0usize..16384usize], 16384usize)
    let _mc: i32 = close_fd(h)
    if n <= 0i64 { return false }
    let nu: usize = n as usize
    let mut pos: usize = 0usize
    while pos < nu {
      let ls: usize = pos
      while pos < nu && buf[pos] != 10u8 { pos = pos + 1usize }
      let le: usize = pos
      if pos < nu { pos = pos + 1usize }
      let mut s: usize = ls
      while s < le && (buf[s] == 32u8 || buf[s] == 9u8) { s = s + 1usize }
      let kw: str = "nameserver"
      if le - s > kw.len() {
        let mut eq: bool = true
        for k in 0usize..kw.len() {
          if buf[s + k] != str_byte(kw, k) { eq = false; break }
        }
        if eq && (buf[s + kw.len()] == 32u8 || buf[s + kw.len()] == 9u8) {
          let mut a: usize = s + kw.len()
          while a < le && (buf[a] == 32u8 || buf[a] == 9u8) { a = a + 1usize }
          let mut b: usize = a
          while b < le && buf[b] != 32u8 && buf[b] != 9u8 && buf[b] != 13u8 && buf[b] != 35u8 { b = b + 1usize }
          if b > a && parse_ipv4(buf, a, b - a, out_ip, 0usize) {
            return true
          }
        }
      }
    }
    return false
  }
}

fn dig_wr_i64_le(buf: &mut [u8], off: usize, v: i64) -> () {
  let u: u64 = v as u64
  for i in 0usize..8usize {
    buf[off + i] = ((u >> ((i * 8usize) as u64)) & 255u64) as u8
  }
}

fn dig_query_live(
  srv_ip: &[u8],
  port: u16,
  use_tcp: bool,
  timeout_sec: i64,
  qpkt: &[u8],
  qlen: usize,
  resp: &mut [u8],
  resp_cap: usize
) -> i64 {
  let tsec: i64 = if timeout_sec > 0i64 { timeout_sec } else { 3i64 }
  let fd: i32 = sock_connect_ipv4_raw(srv_ip, port as i32, use_tcp, tsec * 1000i64)
  if fd < 0i32 { return -1i64 }
  let rcap: usize = if resp_cap <= resp.len() { resp_cap } else { resp.len() }

  if !use_tcp {
    let sn: i64 = tcp_send_off(fd, qpkt, 0usize, qlen, 0i32)
    if sn != (qlen as i64) {
      let _c: i32 = sock_close(fd)
      return -1i64
    }
    let rn: i64 = tcp_recv_off(fd, resp, 0usize, rcap, 0i32)
    let _c: i32 = sock_close(fd)
    return rn
  }

  // TCP framing: 2-byte big-endian length prefix
  let mut tq = [0u8; 4096]
  if qlen > 4094usize {
    let _c: i32 = sock_close(fd)
    return -1i64
  }
  tq[0usize] = ((qlen >> 8usize) & 255usize) as u8
  tq[1usize] = (qlen & 255usize) as u8
  for k in 0usize..qlen { tq[2usize + k] = qpkt[k] }
  let sn: i64 = tcp_send_off(fd, &tq, 0usize, qlen + 2usize, 0i32)
  if sn != ((qlen + 2usize) as i64) {
    let _c: i32 = sock_close(fd)
    return -1i64
  }
  let mut lenb = [0u8; 2]
  let mut lgot: usize = 0usize
  while lgot < 2usize {
    let r: i64 = tcp_recv_off(fd, &mut lenb, lgot, 2usize - lgot, 0i32)
    if r <= 0i64 { let _c: i32 = sock_close(fd); return -1i64 }
    lgot = lgot + (r as usize)
  }
  let msg_len: usize = ((lenb[0usize] as usize) << 8usize) | (lenb[1usize] as usize)
  if msg_len == 0usize || msg_len > rcap {
    let _c: i32 = sock_close(fd)
    return -1i64
  }
  let mut got: usize = 0usize
  while got < msg_len {
    let r: i64 = tcp_recv_off(fd, resp, got, msg_len - got, 0i32)
    if r <= 0i64 { let _c: i32 = sock_close(fd); return -1i64 }
    got = got + (r as usize)
  }
  let _c: i32 = sock_close(fd)
  got as i64
}

fn dig_query_live_v6(
  srv_ip6: &[u8],
  port: u16,
  use_tcp: bool,
  timeout_sec: i64,
  qpkt: &[u8],
  qlen: usize,
  resp: &mut [u8],
  resp_cap: usize
) -> i64 {
  if srv_ip6.len() < 16usize { return -1i64 }
  let tsec: i64 = if timeout_sec > 0i64 { timeout_sec } else { 3i64 }
  let fd: i32 = sock_connect_ipv6_raw(srv_ip6, port as i32, use_tcp, tsec * 1000i64)
  if fd < 0i32 { return -1i64 }
  let rcap: usize = if resp_cap <= resp.len() { resp_cap } else { resp.len() }

  if !use_tcp {
    let sn: i64 = tcp_send_off(fd, qpkt, 0usize, qlen, 0i32)
    if sn != (qlen as i64) {
      let _c: i32 = sock_close(fd)
      return -1i64
    }
    let rn: i64 = tcp_recv_off(fd, resp, 0usize, rcap, 0i32)
    let _c: i32 = sock_close(fd)
    return rn
  }

  let mut tq = [0u8; 4096]
  if qlen > 4094usize {
    let _c: i32 = sock_close(fd)
    return -1i64
  }
  tq[0usize] = ((qlen >> 8usize) & 255usize) as u8
  tq[1usize] = (qlen & 255usize) as u8
  for k in 0usize..qlen { tq[2usize + k] = qpkt[k] }
  let sn: i64 = tcp_send_off(fd, &tq, 0usize, qlen + 2usize, 0i32)
  if sn != ((qlen + 2usize) as i64) {
    let _c: i32 = sock_close(fd)
    return -1i64
  }
  let mut lenb = [0u8; 2]
  let mut lgot: usize = 0usize
  while lgot < 2usize {
    let r: i64 = tcp_recv_off(fd, &mut lenb, lgot, 2usize - lgot, 0i32)
    if r <= 0i64 { let _c: i32 = sock_close(fd); return -1i64 }
    lgot = lgot + (r as usize)
  }
  let msg_len: usize = ((lenb[0usize] as usize) << 8usize) | (lenb[1usize] as usize)
  if msg_len == 0usize || msg_len > rcap {
    let _c: i32 = sock_close(fd)
    return -1i64
  }
  let mut got: usize = 0usize
  while got < msg_len {
    let r: i64 = tcp_recv_off(fd, resp, got, msg_len - got, 0i32)
    if r <= 0i64 { let _c: i32 = sock_close(fd); return -1i64 }
    got = got + (r as usize)
  }
  let _c: i32 = sock_close(fd)
  return got as i64
}

fn dig_stdout_ipv4(ip: &[u8]) -> () {
  stdout_u64(ip[0usize] as u64); stdout_str(".")
  stdout_u64(ip[1usize] as u64); stdout_str(".")
  stdout_u64(ip[2usize] as u64); stdout_str(".")
  stdout_u64(ip[3usize] as u64)
}

fn dig_wire_eq_ci(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen { return false }
  for k in 0usize..alen {
    let mut ca: u8 = a[aoff + k]
    let mut cb: u8 = b[boff + k]
    if ca >= 65u8 && ca <= 90u8 { ca = ca + 32u8 }
    if cb >= 65u8 && cb <= 90u8 { cb = cb + 32u8 }
    if ca != cb { return false }
  }
  return true
}

fn dig_resolve_hostname_v4(host: &[u8], host_len: usize, timeout_sec: i64, out_ip: &mut [u8]) -> bool {
  if host_len == 0usize || host_len > 253usize || out_ip.len() < 4usize { return false }
  let mut ns_ip = [0u8; 4]
  if !dig_read_resolv_nameserver(&mut ns_ip) { return false }
  region hr {
    let mut origin_root = [0u8; 1]
    let mut wname = alloc<u8>(512usize) in hr
    let wlen: i64 = parse_domain_to_wire(host, 0usize, host_len, &origin_root, 1usize, wname, 0usize, 512usize)
    if wlen <= 0i64 { return false }
    let wl: usize = wlen as usize
    let mut qpkt = alloc<u8>(1024usize) in hr
    if 12usize + wl + 4usize > 1024usize { return false }
    wr_u16_be(qpkt, 0usize, 0x51a7u16)
    wr_u16_be(qpkt, 2usize, 256u16)
    wr_u16_be(qpkt, 4usize, 1u16)
    wr_u16_be(qpkt, 6usize, 0u16)
    wr_u16_be(qpkt, 8usize, 0u16)
    wr_u16_be(qpkt, 10usize, 0u16)
    for k in 0usize..wl { qpkt[12usize + k] = wname[k] }
    let mut pos: usize = 12usize + wl
    if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, TYPE_A) }; pos = pos + 2usize
    if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, CLASS_IN) }; pos = pos + 2usize
    let mut pkt = alloc<u8>(65536usize) in hr
    let rn: i64 = dig_query_live(&ns_ip, 53u16, false, timeout_sec, qpkt, pos, pkt, 65536usize)
    if rn <= 0i64 { return false }
    let mut hdr = alloc<u16>(6usize) in hr
    let mut q_meta = alloc<usize>(256usize) in hr
    let mut rr_meta = alloc<usize>(2048usize) in hr
    let mut name_pool = alloc<u8>(NAME_POOL_CAP) in hr
    let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in hr
    let mut stats = alloc<usize>(2usize) in hr
    let rc: i32 = dns_parse_packet(pkt, rn as usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
    if rc != DNS_OK { return false }
    let an: usize = hdr[3usize] as usize
    let mut i: usize = 0usize
    while i < an {
      let base: usize = i * 8usize
      if base + 7usize < 2048usize {
        if rr_meta[base + 3usize] == (TYPE_A as usize) && rr_meta[base + 7usize] == 4usize {
          let roff: usize = rr_meta[base + 6usize]
          if roff + 4usize <= RDATA_POOL_CAP {
            out_ip[0usize] = rdata_pool[roff]
            out_ip[1usize] = rdata_pool[roff + 1usize]
            out_ip[2usize] = rdata_pool[roff + 2usize]
            out_ip[3usize] = rdata_pool[roff + 3usize]
            return true
          }
        }
      }
      i = i + 1usize
    }
    return false
  }
}

fn dig_resolve_hostname_v6(host: &[u8], host_len: usize, timeout_sec: i64, out_ip6: &mut [u8]) -> bool {
  if host_len == 0usize || host_len > 253usize || out_ip6.len() < 16usize { return false }
  let mut ns_ip = [0u8; 4]
  if !dig_read_resolv_nameserver(&mut ns_ip) { return false }
  region hr6 {
    let mut origin_root = [0u8; 1]
    let mut wname = alloc<u8>(512usize) in hr6
    let wlen: i64 = parse_domain_to_wire(host, 0usize, host_len, &origin_root, 1usize, wname, 0usize, 512usize)
    if wlen <= 0i64 { return false }
    let wl: usize = wlen as usize
    let mut qpkt = alloc<u8>(1024usize) in hr6
    if 12usize + wl + 4usize > 1024usize { return false }
    wr_u16_be(qpkt, 0usize, 0x51a8u16)
    wr_u16_be(qpkt, 2usize, 256u16)
    wr_u16_be(qpkt, 4usize, 1u16)
    wr_u16_be(qpkt, 6usize, 0u16)
    wr_u16_be(qpkt, 8usize, 0u16)
    wr_u16_be(qpkt, 10usize, 0u16)
    for k in 0usize..wl { qpkt[12usize + k] = wname[k] }
    let mut pos: usize = 12usize + wl
    if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, TYPE_AAAA) }; pos = pos + 2usize
    if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, CLASS_IN) }; pos = pos + 2usize
    let mut pkt = alloc<u8>(65536usize) in hr6
    let rn: i64 = dig_query_live(&ns_ip, 53u16, false, timeout_sec, qpkt, pos, pkt, 65536usize)
    if rn <= 0i64 { return false }
    let mut hdr = alloc<u16>(6usize) in hr6
    let mut q_meta = alloc<usize>(256usize) in hr6
    let mut rr_meta = alloc<usize>(2048usize) in hr6
    let mut name_pool = alloc<u8>(NAME_POOL_CAP) in hr6
    let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in hr6
    let mut stats = alloc<usize>(2usize) in hr6
    let rc: i32 = dns_parse_packet(pkt, rn as usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
    if rc != DNS_OK { return false }
    let an: usize = hdr[3usize] as usize
    let mut i: usize = 0usize
    while i < an {
      let base: usize = i * 8usize
      if base + 7usize < 2048usize {
        if rr_meta[base + 3usize] == (TYPE_AAAA as usize) && rr_meta[base + 7usize] == 16usize {
          let roff: usize = rr_meta[base + 6usize]
          if roff + 16usize <= RDATA_POOL_CAP {
            for k in 0usize..16usize { out_ip6[k] = rdata_pool[roff + k] }
            return true
          }
        }
      }
      i = i + 1usize
    }
    return false
  }
}

fn dig_run_trace(
  start_ip: &[u8],
  port: u16,
  use_tcp: bool,
  timeout_sec: i64,
  opt_tries: i64,
  opt_do: bool,
  opt_bufsize: u16,
  query_id: u16,
  wname: &[u8],
  wl: usize,
  qtype: u16,
  qclass: u16
) -> i32 {
  region tr {
    let mut cur_ip = [0u8; 4]
    cur_ip[0usize] = start_ip[0usize]
    cur_ip[1usize] = start_ip[1usize]
    cur_ip[2usize] = start_ip[2usize]
    cur_ip[3usize] = start_ip[3usize]
    let mut qpkt = alloc<u8>(4096usize) in tr
    let mut pkt = alloc<u8>(65536usize) in tr
    let mut hdr = alloc<u16>(6usize) in tr
    let mut q_meta = alloc<usize>(256usize) in tr
    let mut rr_meta = alloc<usize>(2048usize) in tr
    let mut name_pool = alloc<u8>(NAME_POOL_CAP) in tr
    let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in tr
    let mut stats = alloc<usize>(2usize) in tr

    let mut hop: usize = 0usize
    while hop < 12usize {
      // Iterative query: RD=0
      let mut flags: u16 = 0u16
      if opt_do { flags = flags | 32u16 }
      wr_u16_be(qpkt, 0usize, query_id)
      wr_u16_be(qpkt, 2usize, flags)
      wr_u16_be(qpkt, 4usize, 1u16)
      wr_u16_be(qpkt, 6usize, 0u16)
      wr_u16_be(qpkt, 8usize, 0u16)
      wr_u16_be(qpkt, 10usize, if opt_do { 1u16 } else { 0u16 })
      let mut pos: usize = 12usize
      if pos + wl + 16usize > qpkt.len() { stderr_str("phase_dns dig +trace: query too long\n"); return 2i32 }
      for k in 0usize..wl { qpkt[pos + k] = wname[k] }
      pos = pos + wl
      if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, qtype) }; pos = pos + 2usize
      if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, qclass) }; pos = pos + 2usize
      if opt_do && pos + 11usize <= qpkt.len() {
        qpkt[pos] = 0u8; pos = pos + 1usize
        if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, TYPE_OPT) }; pos = pos + 2usize
        if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, opt_bufsize) }; pos = pos + 2usize
        if pos + 4usize <= qpkt.len() { wr_u32_be(qpkt, pos, 32768u32) }; pos = pos + 4usize
        if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, 0u16) }; pos = pos + 2usize
      }

      let t0: u64 = now_ns()
      let mut rn: i64 = -1i64
      let mut a: i64 = 0i64
      while a < opt_tries {
        rn = dig_query_live(&cur_ip, port, use_tcp, timeout_sec, qpkt, pos, pkt, 65536usize)
        if rn > 0i64 { break }
        a = a + 1i64
      }
      if rn > 2i64 && !use_tcp && (pkt[2usize] & 2u8) != 0u8 {
        rn = dig_query_live(&cur_ip, port, true, timeout_sec, qpkt, pos, pkt, 65536usize)
      }
      let t1: u64 = now_ns()
      let qms: u64 = if t1 > t0 { (t1 - t0) / 1000000u64 } else { 0u64 }
      if rn <= 0i64 {
        stderr_str(";; connection timed out; no servers could be reached\n")
        return 9i32
      }
      let pkt_len: usize = rn as usize
      let rc: i32 = dns_parse_packet(pkt, pkt_len, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
      if rc != DNS_OK {
        stderr_str("phase_dns dig +trace: REJECTED ")
        stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      let rflags: u16 = hdr[1usize]
      let rcode: u16 = rflags & 15u16
      let an: usize = hdr[3usize] as usize
      let ns: usize = hdr[4usize] as usize
      let ar: usize = hdr[5usize] as usize
      let total: usize = an + ns + ar

      if an > 0usize {
        for i in 0usize..an {
          let base: usize = i * 8usize
          if base + 7usize < 2048usize {
            let noff: usize = rr_meta[base + 1usize]
            let nlen: usize = rr_meta[base + 2usize]
            let rtype: u16 = rr_meta[base + 3usize] as u16
            let rclass: u16 = rr_meta[base + 4usize] as u16
            let rttl: u32 = rr_meta[base + 5usize] as u32
            let roff: usize = rr_meta[base + 6usize]
            let rlen2: usize = rr_meta[base + 7usize]
            stdout_wire_name(name_pool, noff, nlen)
            stdout_str("\t"); stdout_u64(rttl as u64)
            stdout_str("\t"); stdout_str(dig_class_name(rclass))
            stdout_str("\t"); stdout_str(dig_rr_type_name(rtype))
            stdout_str("\t")
            stdout_rdata(rtype, rclass, rttl, rdata_pool, roff, rlen2)
            stdout_str("\n")
          }
        }
      } else {
        for i in an..(an + ns) {
          let base: usize = i * 8usize
          if base + 7usize < 2048usize {
            let noff: usize = rr_meta[base + 1usize]
            let nlen: usize = rr_meta[base + 2usize]
            let rtype: u16 = rr_meta[base + 3usize] as u16
            let rclass: u16 = rr_meta[base + 4usize] as u16
            let rttl: u32 = rr_meta[base + 5usize] as u32
            let roff: usize = rr_meta[base + 6usize]
            let rlen2: usize = rr_meta[base + 7usize]
            stdout_wire_name(name_pool, noff, nlen)
            stdout_str("\t"); stdout_u64(rttl as u64)
            stdout_str("\t"); stdout_str(dig_class_name(rclass))
            stdout_str("\t"); stdout_str(dig_rr_type_name(rtype))
            stdout_str("\t")
            stdout_rdata(rtype, rclass, rttl, rdata_pool, roff, rlen2)
            stdout_str("\n")
          }
        }
      }
      stdout_str(";; Received "); stdout_u64(pkt_len as u64)
      stdout_str(" bytes from "); dig_stdout_ipv4(&cur_ip)
      stdout_str("#"); stdout_u64(port as u64)
      stdout_str("("); dig_stdout_ipv4(&cur_ip)
      stdout_str(") in "); stdout_u64(qms); stdout_str(" ms\n\n")

      if an > 0usize || (rflags & 1024u16) != 0u16 || rcode != 0u16 || ns == 0usize {
        return 0i32
      }

      // Find glue A record matching any NS referral target
      let mut found_next: bool = false
      let mut first_ns_off: usize = 0usize
      let mut first_ns_len: usize = 0usize
      for i in an..(an + ns) {
        let base: usize = i * 8usize
        if base + 7usize < 2048usize && (rr_meta[base + 3usize] as u16) == TYPE_NS {
          let ns_roff: usize = rr_meta[base + 6usize]
          let ns_rlen: usize = rr_meta[base + 7usize]
          if first_ns_len == 0usize && ns_rlen > 0usize {
            first_ns_off = ns_roff; first_ns_len = ns_rlen
          }
          for j in (an + ns)..total {
            let gb: usize = j * 8usize
            if gb + 7usize < 2048usize && (rr_meta[gb + 3usize] as u16) == TYPE_A && rr_meta[gb + 7usize] == 4usize {
              let goff: usize = rr_meta[gb + 1usize]
              let glen: usize = rr_meta[gb + 2usize]
              if dig_wire_eq_ci(rdata_pool, ns_roff, ns_rlen, name_pool, goff, glen) {
                let ip_off: usize = rr_meta[gb + 6usize]
                cur_ip[0usize] = rdata_pool[ip_off]
                cur_ip[1usize] = rdata_pool[ip_off + 1usize]
                cur_ip[2usize] = rdata_pool[ip_off + 2usize]
                cur_ip[3usize] = rdata_pool[ip_off + 3usize]
                found_next = true
                break
              }
            }
          }
          if found_next { break }
        }
      }

      // Glueless referral fallback: resolve first NS hostname via /etc/resolv.conf
      if !found_next && first_ns_len > 0usize {
        let mut rec_ip = [0u8; 4]
        if dig_read_resolv_nameserver(&mut rec_ip) {
          let mut nqpkt = alloc<u8>(512usize) in tr
          let mut npkt = alloc<u8>(4096usize) in tr
          wr_u16_be(nqpkt, 0usize, 0x2345u16)
          wr_u16_be(nqpkt, 2usize, 256u16) // RD=1
          wr_u16_be(nqpkt, 4usize, 1u16)
          wr_u16_be(nqpkt, 6usize, 0u16)
          wr_u16_be(nqpkt, 8usize, 0u16)
          wr_u16_be(nqpkt, 10usize, 0u16)
          let mut np: usize = 12usize
          if np + first_ns_len + 4usize > nqpkt.len() { return 0i32 }
          for k in 0usize..first_ns_len { nqpkt[np + k] = rdata_pool[first_ns_off + k] }
          np = np + first_ns_len
          if np + 2usize <= nqpkt.len() { wr_u16_be(nqpkt, np, TYPE_A) }; np = np + 2usize
          if np + 2usize <= nqpkt.len() { wr_u16_be(nqpkt, np, CLASS_IN) }; np = np + 2usize
          let nrn: i64 = dig_query_live(&rec_ip, 53u16, false, timeout_sec, nqpkt, np, npkt, 4096usize)
          if nrn > 12i64 {
            let mut nhdr = alloc<u16>(6usize) in tr
            let mut nqm = alloc<usize>(256usize) in tr
            let mut nrm = alloc<usize>(2048usize) in tr
            let mut nnp = alloc<u8>(NAME_POOL_CAP) in tr
            let mut nrp = alloc<u8>(RDATA_POOL_CAP) in tr
            let mut nst = alloc<usize>(2usize) in tr
            if dns_parse_packet(npkt, nrn as usize, nhdr, nqm, nrm, nnp, nrp, nst) == DNS_OK {
              let nan: usize = nhdr[3usize] as usize
              for j in 0usize..nan {
                let nb: usize = j * 8usize
                if nb + 7usize < 2048usize && (nrm[nb + 3usize] as u16) == TYPE_A && nrm[nb + 7usize] == 4usize {
                  let ip_off: usize = nrm[nb + 6usize]
                  cur_ip[0usize] = nrp[ip_off]
                  cur_ip[1usize] = nrp[ip_off + 1usize]
                  cur_ip[2usize] = nrp[ip_off + 2usize]
                  cur_ip[3usize] = nrp[ip_off + 3usize]
                  found_next = true
                  break
                }
              }
            }
          }
        }
      }
      if !found_next { return 0i32 }
      hop = hop + 1usize
    }
    return 0i32
  }
}

fn dig_print_json_rr(rr_meta: &[usize], name_pool: &[u8], rdata_pool: &[u8], start: usize, count: usize) -> ()
  requires rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize
{
  stdout_str("[")
  let mut first: bool = true
  let mut i: usize = start
  let end: usize = start + count
  while i < end {
    let base: usize = i * 8usize
    if base + 7usize >= 2048usize { break }
    let rtype: u16 = rr_meta[base + 3usize] as u16
    if rtype != TYPE_OPT {
      if !first { stdout_str(",") }
      first = false
      stdout_str("{\"name\":\"")
      stdout_wire_name(name_pool, rr_meta[base + 1usize], rr_meta[base + 2usize])
      stdout_str("\",\"ttl\":"); stdout_u64(rr_meta[base + 5usize] as u64)
      stdout_str(",\"class\":\""); stdout_str(dig_class_name(rr_meta[base + 4usize] as u16))
      stdout_str("\",\"type\":\""); stdout_str(dig_rr_type_name(rtype))
      stdout_str("\",\"data\":\"")
      stdout_rdata(rtype, rr_meta[base + 4usize] as u16, rr_meta[base + 5usize] as u32, rdata_pool, rr_meta[base + 6usize], rr_meta[base + 7usize])
      stdout_str("\"}")
    }
    i = i + 1usize
  }
  stdout_str("]")
}

fn dig_print_json(
  hdr: &[u16], q_meta: &[usize], rr_meta: &[usize], name_pool: &[u8], rdata_pool: &[u8], pkt_len: usize
) -> ()
  requires hdr.len() >= 6usize && q_meta.len() >= 256usize && rr_meta.len() >= 2048usize && name_pool.len() >= 16384usize && rdata_pool.len() >= 32768usize
{
  let id: u16 = hdr[0usize]
  let flags: u16 = hdr[1usize]
  let qd: usize = hdr[2usize] as usize
  let an: usize = hdr[3usize] as usize
  let ns: usize = hdr[4usize] as usize
  let ar: usize = hdr[5usize] as usize
  let rcode: u16 = flags & 15u16
  stdout_str("{\"id\":"); stdout_u64(id as u64)
  stdout_str(",\"status\":\""); stdout_str(dig_rcode_name(rcode))
  stdout_str("\",\"bytes\":"); stdout_u64(pkt_len as u64)
  stdout_str(",\"answer\":")
  dig_print_json_rr(rr_meta, name_pool, rdata_pool, 0usize, an)
  stdout_str(",\"authority\":")
  dig_print_json_rr(rr_meta, name_pool, rdata_pool, an, ns)
  stdout_str(",\"additional\":")
  dig_print_json_rr(rr_meta, name_pool, rdata_pool, an + ns, ar)
  let _qd_unused: usize = qd
  stdout_str("}\n")
}

fn run_dig_cli(argc: usize) -> i32 {
  region dr {
    let mut tmp = alloc<u8>(8192usize) in dr
    let mut qname_txt = alloc<u8>(1024usize) in dr
    let mut qname_len: usize = 0usize
    let mut rev_txt = alloc<u8>(256usize) in dr
    let mut rev_len: usize = 0usize
    let mut server = alloc<u8>(256usize) in dr
    let mut server_len: usize = 0usize
    let mut hex_buf = alloc<u8>(16384usize) in dr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut in_path = alloc<u8>(4096usize) in dr
    let mut in_len: usize = 0usize
    let mut emit_query: bool = false
    let mut qtype: u16 = TYPE_A
    let mut qclass: u16 = CLASS_IN
    let mut port: u64 = 53u64
    let mut opt_short: bool = false
    let mut opt_comments: bool = true
    let mut opt_question: bool = true
    let mut opt_answer: bool = true
    let mut opt_authority: bool = true
    let mut opt_additional: bool = true
    let mut opt_stats: bool = true
    let mut opt_rd: bool = true
    let mut opt_aa: bool = false
    let mut opt_ad: bool = false
    let mut opt_cd: bool = false
    let mut opt_do: bool = false
    let mut opt_nsid: bool = false
    let mut opt_expire: bool = false
    let mut opt_ednsflags: u16 = 32768u16
    let mut opt_subnet_on: bool = false
    let mut opt_subnet_v6: bool = false
    let mut opt_subnet_prefix: u8 = 0u8
    let mut opt_subnet_ip = [0u8; 4]
    let mut opt_subnet_ip6 = [0u8; 16]
    let mut opt_ednsopt_on: bool = false
    let mut opt_ednsopt_code: u16 = 0u16
    let mut opt_ednsopt_len: usize = 0usize
    let mut opt_ednsopt_data = alloc<u8>(512usize) in dr
    let mut opt_opcode: u16 = 0u16
    let mut opt_ignore: bool = false
    let mut opt_tcp: bool = false
    let mut opt_json: bool = false
    let mut opt_qr: bool = false
    let mut opt_fail: bool = false
    let mut opt_trace: bool = false
    let mut opt_cmd: bool = true
    let mut opt_identify: bool = false
    let mut opt_ipv4_only: bool = false
    let mut opt_ipv6_only: bool = false
    let mut opt_usec: bool = false
    let mut opt_cl: bool = true
    let mut opt_ttlid: bool = true
    let mut opt_tries: i64 = 3i64
    let mut opt_bufsize: u16 = 4096u16
    let mut timeout_sec: i64 = 3i64
    let mut query_id: u16 = 0x1234u16
    let mut batch_path = alloc<u8>(4096usize) in dr
    let mut batch_len: usize = 0usize

    let mut ai: usize = 2usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "-v") || arg_eq(tmp, n, "--version") {
        stdout_str("DiG 9.10.6 (phase_dns pure-Phase compatible)\n")
        return 0i32
      } else if arg_eq(tmp, n, "+short") {
        opt_short = true
      } else if arg_eq(tmp, n, "+noshort") {
        opt_short = false
      } else if arg_eq(tmp, n, "+noall") {
        opt_comments = false; opt_question = false; opt_answer = false
        opt_authority = false; opt_additional = false; opt_stats = false
      } else if arg_eq(tmp, n, "+all") {
        opt_comments = true; opt_question = true; opt_answer = true
        opt_authority = true; opt_additional = true; opt_stats = true
      } else if arg_eq(tmp, n, "+answer") { opt_answer = true }
      else if arg_eq(tmp, n, "+noanswer") { opt_answer = false }
      else if arg_eq(tmp, n, "+authority") { opt_authority = true }
      else if arg_eq(tmp, n, "+noauthority") { opt_authority = false }
      else if arg_eq(tmp, n, "+additional") { opt_additional = true }
      else if arg_eq(tmp, n, "+noadditional") { opt_additional = false }
      else if arg_eq(tmp, n, "+question") { opt_question = true }
      else if arg_eq(tmp, n, "+noquestion") { opt_question = false }
      else if arg_eq(tmp, n, "+comments") { opt_comments = true }
      else if arg_eq(tmp, n, "+nocomments") { opt_comments = false }
      else if arg_eq(tmp, n, "+stats") { opt_stats = true }
      else if arg_eq(tmp, n, "+nostats") { opt_stats = false }
      else if arg_eq(tmp, n, "+recurse") { opt_rd = true }
      else if arg_eq(tmp, n, "+norecurse") { opt_rd = false }
      else if arg_eq(tmp, n, "+aaonly") || arg_eq(tmp, n, "+aaflag") { opt_aa = true }
      else if arg_eq(tmp, n, "+noaaonly") || arg_eq(tmp, n, "+noaaflag") { opt_aa = false }
      else if arg_eq(tmp, n, "+adflag") { opt_ad = true }
      else if arg_eq(tmp, n, "+noadflag") { opt_ad = false }
      else if arg_eq(tmp, n, "+cdflag") { opt_cd = true }
      else if arg_eq(tmp, n, "+nocdflag") { opt_cd = false }
      else if arg_eq(tmp, n, "+dnssec") { opt_do = true; opt_ad = true }
      else if arg_eq(tmp, n, "+nodnssec") { opt_do = false; opt_ad = false }
      else if arg_eq(tmp, n, "+edns") { opt_do = true }
      else if arg_eq(tmp, n, "+noedns") { opt_do = false }
      else if arg_eq(tmp, n, "+ignore") { opt_ignore = true }
      else if arg_eq(tmp, n, "+noignore") { opt_ignore = false }
      else if arg_eq(tmp, n, "+tcp") || arg_eq(tmp, n, "+vc") { opt_tcp = true }
      else if arg_eq(tmp, n, "+notcp") || arg_eq(tmp, n, "+novc") { opt_tcp = false }
      else if arg_eq(tmp, n, "+nsid") { opt_nsid = true; opt_do = true }
      else if arg_eq(tmp, n, "+nonsid") { opt_nsid = false }
      else if arg_eq(tmp, n, "+expire") { opt_expire = true; opt_do = true }
      else if arg_eq(tmp, n, "+noexpire") { opt_expire = false }
      else if arg_eq(tmp, n, "+nosubnet") { opt_subnet_on = false; opt_subnet_v6 = false }
      else if arg_eq(tmp, n, "+noednsopt") { opt_ednsopt_on = false; opt_ednsopt_len = 0usize }
      else if dig_bytes_eq_prefix(tmp, n, "+ednsopt=") {
        let mut colon: usize = n
        let mut ci2: usize = 9usize
        while ci2 < n { if tmp[ci2] == 58u8 { colon = ci2; break }; ci2 = ci2 + 1usize }
        let cv: i64 = parse_u64_ascii(tmp, 9usize, colon - 9usize)
        if cv < 0i64 || cv > 65535i64 { stderr_str("phase_dns dig: invalid +ednsopt code\n"); return 2i32 }
        let mut dlen: usize = 0usize
        if colon + 1usize < n {
          let hlen: usize = n - (colon + 1usize)
          if (hlen & 1usize) != 0usize || hlen > 1024usize { stderr_str("phase_dns dig: invalid +ednsopt hex\n"); return 2i32 }
          let mut hi2: usize = 0usize
          while hi2 < hlen {
            let a: i32 = hex_val(tmp[colon + 1usize + hi2])
            let b: i32 = hex_val(tmp[colon + 2usize + hi2])
            if a < 0i32 || b < 0i32 { stderr_str("phase_dns dig: invalid +ednsopt hex\n"); return 2i32 }
            opt_ednsopt_data[dlen] = ((a << 4i32) | b) as u8
            dlen = dlen + 1usize
            hi2 = hi2 + 2usize
          }
        }
        opt_ednsopt_code = cv as u16
        opt_ednsopt_len = dlen
        opt_ednsopt_on = true
        opt_do = true
      }
      else if dig_bytes_eq_prefix(tmp, n, "+ednsflags=") {
        let fv: i64 = parse_u64_ascii(tmp, 11usize, n - 11usize)
        if fv < 0i64 || fv > 65535i64 { stderr_str("phase_dns dig: invalid +ednsflags value\n"); return 2i32 }
        opt_ednsflags = fv as u16
        opt_do = true
      }
      else if dig_bytes_eq_prefix(tmp, n, "+subnet=") {
        let mut slash: usize = n
        let mut si: usize = 8usize
        while si < n { if tmp[si] == 47u8 { slash = si; break }; si = si + 1usize }
        if parse_ipv4(tmp, 8usize, slash - 8usize, &mut opt_subnet_ip, 0usize) {
          let mut pfx: i64 = 32i64
          if slash < n {
            pfx = parse_u64_ascii(tmp, slash + 1usize, n - (slash + 1usize))
            if pfx < 0i64 || pfx > 32i64 { stderr_str("phase_dns dig: invalid +subnet prefix\n"); return 2i32 }
          }
          opt_subnet_v6 = false
          opt_subnet_prefix = pfx as u8
          opt_subnet_on = true
          opt_do = true
        } else if parse_ipv6(tmp, 8usize, slash - 8usize, &mut opt_subnet_ip6, 0usize) {
          let mut pfx6: i64 = 128i64
          if slash < n {
            pfx6 = parse_u64_ascii(tmp, slash + 1usize, n - (slash + 1usize))
            if pfx6 < 0i64 || pfx6 > 128i64 { stderr_str("phase_dns dig: invalid +subnet prefix\n"); return 2i32 }
          }
          opt_subnet_v6 = true
          opt_subnet_prefix = pfx6 as u8
          opt_subnet_on = true
          opt_do = true
        } else {
          stderr_str("phase_dns dig: invalid +subnet address\n"); return 2i32
        }
      }
      else if arg_eq(tmp, n, "+noopcode") { opt_opcode = 0u16 }
      else if dig_bytes_eq_prefix(tmp, n, "+opcode=") {
        let ov: i64 = parse_u64_ascii(tmp, 8usize, n - 8usize)
        if ov < 0i64 || ov > 15i64 { stderr_str("phase_dns dig: invalid +opcode value\n"); return 2i32 }
        opt_opcode = ov as u16
      }
      else if arg_eq(tmp, n, "+json") { opt_json = true }
      else if arg_eq(tmp, n, "+qr") { opt_qr = true }
      else if arg_eq(tmp, n, "+noqr") { opt_qr = false }
      else if arg_eq(tmp, n, "+fail") { opt_fail = true }
      else if arg_eq(tmp, n, "+nofail") { opt_fail = false }
      else if arg_eq(tmp, n, "+trace") { opt_trace = true }
      else if arg_eq(tmp, n, "+notrace") { opt_trace = false }
      else if arg_eq(tmp, n, "-4") { opt_ipv4_only = true }
      else if arg_eq(tmp, n, "-6") { opt_ipv6_only = true }
      else if arg_eq(tmp, n, "-u") { opt_usec = true }
      else if arg_eq(tmp, n, "+cl") { opt_cl = true }
      else if arg_eq(tmp, n, "+nocl") { opt_cl = false }
      else if arg_eq(tmp, n, "+ttlid") { opt_ttlid = true }
      else if arg_eq(tmp, n, "+nottlid") { opt_ttlid = false }
      else if arg_eq(tmp, n, "-q") {
        if ai + 1usize >= argc { stderr_str("phase_dns dig: -q requires name\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, qname_txt)
        if vn <= 0i64 || (vn as usize) >= 1024usize { stderr_str("phase_dns dig: invalid -q name\n"); return 2i32 }
        qname_len = vn as usize
      }
      else if arg_eq(tmp, n, "-f") {
        if ai + 1usize >= argc { stderr_str("phase_dns dig: -f requires path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, batch_path)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_dns dig: invalid -f path\n"); return 2i32 }
        batch_len = vn as usize
        batch_path[batch_len] = 0u8
      }
      else if dig_bytes_eq_prefix(tmp, n, "+time=") {
        let tv: i64 = parse_u64_ascii(tmp, 6usize, n - 6usize)
        if tv <= 0i64 || tv > 60i64 { stderr_str("phase_dns dig: invalid +time value\n"); return 2i32 }
        timeout_sec = tv
      }
      else if dig_bytes_eq_prefix(tmp, n, "+tries=") {
        let tv: i64 = parse_u64_ascii(tmp, 7usize, n - 7usize)
        if tv <= 0i64 || tv > 20i64 { stderr_str("phase_dns dig: invalid +tries value\n"); return 2i32 }
        opt_tries = tv
      }
      else if dig_bytes_eq_prefix(tmp, n, "+retry=") {
        let tv: i64 = parse_u64_ascii(tmp, 7usize, n - 7usize)
        if tv < 0i64 || tv > 20i64 { stderr_str("phase_dns dig: invalid +retry value\n"); return 2i32 }
        opt_tries = tv + 1i64
      }
      else if dig_bytes_eq_prefix(tmp, n, "+bufsize=") {
        let bv: i64 = parse_u64_ascii(tmp, 9usize, n - 9usize)
        if bv < 512i64 || bv > 65535i64 { stderr_str("phase_dns dig: invalid +bufsize value\n"); return 2i32 }
        opt_bufsize = bv as u16
        opt_do = true
      }
      else if arg_eq(tmp, n, "+cmd") { opt_cmd = true }
      else if arg_eq(tmp, n, "+nocmd") { if qname_len == 0usize { opt_cmd = false } }
      else if arg_eq(tmp, n, "+identify") { opt_identify = true }
      else if arg_eq(tmp, n, "+noidentify") { opt_identify = false }
      else if arg_eq(tmp, n, "+besteffort") || arg_eq(tmp, n, "+nobesteffort") ||
              arg_eq(tmp, n, "+search") || arg_eq(tmp, n, "+nosearch") ||
              arg_eq(tmp, n, "+multiline") || arg_eq(tmp, n, "+nomultiline") {
        // accepted for dig compatibility
      } else if arg_eq(tmp, n, "--emit-query") {
        emit_query = true
      } else if arg_eq(tmp, n, "--hex") {
        if ai + 1usize >= argc { stderr_str("phase_dns dig: --hex requires value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn <= 0i64 { stderr_str("phase_dns dig: invalid --hex\n"); return 2i32 }
        hex_len = vn as usize
        has_hex = true
      } else if arg_eq(tmp, n, "--in") {
        if ai + 1usize >= argc { stderr_str("phase_dns dig: --in requires path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, in_path)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_dns dig: invalid --in path\n"); return 2i32 }
        in_len = vn as usize
        in_path[in_len] = 0u8
      } else if arg_eq(tmp, n, "-t") {
        if ai + 1usize >= argc { stderr_str("phase_dns dig: -t requires type\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pt: u16 = parse_rr_type_tok(tmp, 0usize, vnu)
        if pt == 0u16 {
          if tok_eq_ci(tmp, 0usize, vnu, "ANY") { qtype = 255u16 }
          else { stderr_str("phase_dns dig: unsupported query type\n"); return 2i32 }
        } else { qtype = pt }
      } else if arg_eq(tmp, n, "-c") {
        if ai + 1usize >= argc { stderr_str("phase_dns dig: -c requires class\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if tok_eq_ci(tmp, 0usize, vnu, "IN") { qclass = 1u16 }
        else if tok_eq_ci(tmp, 0usize, vnu, "CH") { qclass = 3u16 }
        else if tok_eq_ci(tmp, 0usize, vnu, "HS") { qclass = 4u16 }
        else if tok_eq_ci(tmp, 0usize, vnu, "ANY") { qclass = 255u16 }
        else { stderr_str("phase_dns dig: unsupported query class\n"); return 2i32 }
      } else if arg_eq(tmp, n, "-p") {
        if ai + 1usize >= argc { stderr_str("phase_dns dig: -p requires port\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 || pv > 65535i64 { stderr_str("phase_dns dig: invalid port\n"); return 2i32 }
        port = pv as u64
      } else if arg_eq(tmp, n, "-x") {
        if ai + 1usize >= argc { stderr_str("phase_dns dig: -x requires IP address\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, rev_txt)
        if vn <= 0i64 { stderr_str("phase_dns dig: invalid -x address\n"); return 2i32 }
        rev_len = vn as usize
        qtype = TYPE_PTR
      } else if n > 1usize && tmp[0usize] == 64u8 {
        if n - 1usize < 255usize {
          for k in 1usize..n { server[k - 1usize] = tmp[k] }
          server_len = n - 1usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_dns dig: unknown flag\n")
        return 2i32
      } else {
        let pt: u16 = parse_rr_type_tok(tmp, 0usize, n)
        if pt != 0u16 && qname_len > 0usize {
          qtype = pt
        } else if tok_eq_ci(tmp, 0usize, n, "ANY") && qname_len > 0usize {
          qtype = 255u16
        } else if n < 1024usize {
          for k in 0usize..n { qname_txt[k] = tmp[k] }
          qname_len = n
        }
      }
      ai = ai + 1usize
    }

    if batch_len > 0usize {
      let mut fbuf = alloc<u8>(65536usize) in dr
      let mut fn_bytes: i64 = 0i64
      if batch_len == 1usize && batch_path[0usize] == 45u8 {
        let mut got_in: usize = 0usize
        while got_in < 65536usize {
          let rn_in: i64 = read_stdin_bytes(&mut fbuf[got_in..65536usize])
          if rn_in <= 0i64 { break }
          got_in = got_in + (rn_in as usize)
        }
        fn_bytes = got_in as i64
      } else {
        fn_bytes = read_file_all(batch_path, fbuf, 65536usize)
      }
      if fn_bytes <= 0i64 {
        stderr_str("phase_dns dig: failed to read batch file\n")
        return 1i32
      }
      let fnu: usize = fn_bytes as usize
      let mut srv_ip = [0u8; 4]
      let mut have_srv: bool = false
      if server_len > 0usize {
        if !parse_ipv4(server, 0usize, server_len, &mut srv_ip, 0usize) {
          stderr_str("phase_dns dig: @server currently expects IPv4 address\n")
          return 2i32
        }
        have_srv = true
      } else {
        have_srv = dig_read_resolv_nameserver(&mut srv_ip)
      }
      if !have_srv {
        stderr_str("phase_dns dig: no nameserver found\n")
        return 9i32
      }
      let mut bpos: usize = 0usize
      let mut b_origin = [0u8; 1]
      let mut b_wname = alloc<u8>(512usize) in dr
      let mut b_qpkt = alloc<u8>(4096usize) in dr
      let mut b_pkt = alloc<u8>(65536usize) in dr
      let mut b_hdr = alloc<u16>(6usize) in dr
      let mut b_qm = alloc<usize>(256usize) in dr
      let mut b_rm = alloc<usize>(2048usize) in dr
      let mut b_np = alloc<u8>(NAME_POOL_CAP) in dr
      let mut b_rp = alloc<u8>(RDATA_POOL_CAP) in dr
      let mut b_st = alloc<usize>(2usize) in dr
      let mut b_any_fail: bool = false
      while bpos < fnu {
        let ls: usize = bpos
        while bpos < fnu && fbuf[bpos] != 10u8 { bpos = bpos + 1usize }
        let le: usize = bpos
        if bpos < fnu { bpos = bpos + 1usize }
        let mut p2: usize = ls
        while p2 < le && (fbuf[p2] == 32u8 || fbuf[p2] == 9u8 || fbuf[p2] == 13u8) { p2 = p2 + 1usize }
        if p2 >= le || fbuf[p2] == 35u8 || fbuf[p2] == 59u8 { continue }
        let mut lq_len: usize = 0usize
        let mut lq_start: usize = 0usize
        let mut lt: u16 = qtype
        while p2 < le {
          while p2 < le && (fbuf[p2] == 32u8 || fbuf[p2] == 9u8 || fbuf[p2] == 13u8) { p2 = p2 + 1usize }
          if p2 >= le || fbuf[p2] == 35u8 || fbuf[p2] == 59u8 { break }
          let ts: usize = p2
          while p2 < le && fbuf[p2] != 32u8 && fbuf[p2] != 9u8 && fbuf[p2] != 13u8 { p2 = p2 + 1usize }
          let tl: usize = p2 - ts
          if tl > 0usize && fbuf[ts] == 64u8 {
            if !parse_ipv4(fbuf, ts + 1usize, tl - 1usize, &mut srv_ip, 0usize) {
              stderr_str("phase_dns dig: invalid batch @server\n")
              b_any_fail = true
            }
          } else {
            let pt: u16 = parse_rr_type_tok(fbuf, ts, tl)
            if pt != 0u16 && lq_len > 0usize {
              lt = pt
            } else if tok_eq_ci(fbuf, ts, tl, "ANY") && lq_len > 0usize {
              lt = 255u16
            } else {
              lq_start = ts; lq_len = tl
            }
          }
        }
        if lq_len == 0usize { continue }
        let bw: i64 = parse_domain_to_wire(fbuf, lq_start, lq_len, &b_origin, 1usize, b_wname, 0usize, 512usize)
        if bw <= 0i64 {
          stderr_str("phase_dns dig: invalid batch domain\n")
          b_any_fail = true
          continue
        }
        let mut fl: u16 = 0u16
        if opt_rd { fl = fl | 256u16 }
        if opt_ad { fl = fl | 32u16 }
        if opt_cd { fl = fl | 16u16 }
        wr_u16_be(b_qpkt, 0usize, query_id)
        wr_u16_be(b_qpkt, 2usize, fl)
        wr_u16_be(b_qpkt, 4usize, 1u16)
        wr_u16_be(b_qpkt, 6usize, 0u16)
        wr_u16_be(b_qpkt, 8usize, 0u16)
        wr_u16_be(b_qpkt, 10usize, if opt_do { 1u16 } else { 0u16 })
        let mut bp: usize = 12usize
        let bwl: usize = bw as usize
        if bp + bwl + 16usize > b_qpkt.len() { stderr_str("phase_dns dig: batch query too long\n"); b_any_fail = true; continue }
        for k in 0usize..bwl { b_qpkt[bp + k] = b_wname[k] }
        bp = bp + bwl
        if bp + 2usize <= b_qpkt.len() { wr_u16_be(b_qpkt, bp, lt) }; bp = bp + 2usize
        if bp + 2usize <= b_qpkt.len() { wr_u16_be(b_qpkt, bp, qclass) }; bp = bp + 2usize
        if opt_do && bp + 11usize <= b_qpkt.len() {
          b_qpkt[bp] = 0u8; bp = bp + 1usize
          if bp + 2usize <= b_qpkt.len() { wr_u16_be(b_qpkt, bp, TYPE_OPT) }; bp = bp + 2usize
          if bp + 2usize <= b_qpkt.len() { wr_u16_be(b_qpkt, bp, opt_bufsize) }; bp = bp + 2usize
          if bp + 4usize <= b_qpkt.len() { wr_u32_be(b_qpkt, bp, 32768u32) }; bp = bp + 4usize
          if bp + 2usize <= b_qpkt.len() { wr_u16_be(b_qpkt, bp, 0u16) }; bp = bp + 2usize
        }
        let bt0: u64 = now_ns()
        let mut brn: i64 = -1i64
        let mut ba: i64 = 0i64
        while ba < opt_tries {
          brn = dig_query_live(&srv_ip, port as u16, opt_tcp, timeout_sec, b_qpkt, bp, b_pkt, 65536usize)
          if brn > 0i64 { break }
          ba = ba + 1i64
        }
        if brn > 2i64 && !opt_tcp && (b_pkt[2usize] & 2u8) != 0u8 {
          brn = dig_query_live(&srv_ip, port as u16, true, timeout_sec, b_qpkt, bp, b_pkt, 65536usize)
        }
        let bt1: u64 = now_ns()
        let bms: u64 = if bt1 > bt0 { (bt1 - bt0) / 1000000u64 } else { 0u64 }
        if brn <= 0i64 {
          stderr_str(";; connection timed out; no servers could be reached\n")
          b_any_fail = true
          continue
        }
        let brc: i32 = dns_parse_packet(b_pkt, brn as usize, b_hdr, b_qm, b_rm, b_np, b_rp, b_st)
        if brc != DNS_OK {
          stderr_str("phase_dns dig: REJECTED ")
          stderr_str(err_name(brc)); stderr_str("\n")
          b_any_fail = true
          continue
        }
        if opt_json {
          dig_print_json(b_hdr, b_qm, b_rm, b_np, b_rp, brn as usize)
        } else {
          dig_print_response(
            b_hdr, b_qm, b_rm, b_np, b_rp, brn as usize,
            opt_short, opt_comments, opt_question, opt_answer, opt_authority, opt_additional, opt_stats,
            bms, true, &srv_ip, port, opt_identify, opt_usec, opt_cl, opt_ttlid
          )
        }
      }
      if b_any_fail { return 1i32 }
      return 0i32
    }

    let _srv_unused: usize = server_len
    let _port_unused: u64 = port

    let mut pkt = alloc<u8>(65536usize) in dr
    let mut pkt_len: usize = 0usize
    if has_hex {
      let dl: i64 = decode_hex_bytes(hex_buf, hex_len, pkt, 65536usize)
      if dl <= 0i64 { stderr_str("phase_dns dig: invalid hex packet\n"); return 1i32 }
      pkt_len = dl as usize
    } else if in_len > 0usize {
      let rl: i64 = read_file_all(in_path, pkt, 65536usize)
      if rl <= 0i64 { stderr_str("phase_dns dig: failed to read packet file\n"); return 1i32 }
      pkt_len = rl as usize
    } else {
      let mut qpkt = alloc<u8>(4096usize) in dr
      let mut origin_root = [0u8; 1]
      let mut wname = alloc<u8>(512usize) in dr
      let mut wlen: i64 = 0i64
      if rev_len > 0usize {
        let mut ip4 = [0u8; 4]
        let mut ip6 = [0u8; 16]
        if parse_ipv4(rev_txt, 0usize, rev_len, &mut ip4, 0usize) {
          wlen = dig_build_ipv4_ptr_name(&ip4, wname, 512usize) as i64
        } else if parse_ipv6(rev_txt, 0usize, rev_len, &mut ip6, 0usize) {
          wlen = dig_build_ipv6_ptr_name(&ip6, wname, 512usize) as i64
        } else {
          stderr_str("phase_dns dig: invalid -x IP address\n")
          return 2i32
        }
      } else if qname_len > 0usize {
        wlen = parse_domain_to_wire(qname_txt, 0usize, qname_len, &origin_root, 1usize, wname, 0usize, 512usize)
      } else {
        wname[0usize] = 0u8
        wlen = 1i64
      }
      if wlen <= 0i64 {
        stderr_str("phase_dns dig: invalid domain name\n")
        return 2i32
      }
      let mut flags: u16 = (opt_opcode & 15u16) << 11u16
      if opt_aa { flags = flags | 1024u16 }
      if opt_rd { flags = flags | 256u16 }
      if opt_ad { flags = flags | 32u16 }
      if opt_cd { flags = flags | 16u16 }
      let arcount: u16 = if opt_do { 1u16 } else { 0u16 }
      wr_u16_be(qpkt, 0usize, query_id)
      wr_u16_be(qpkt, 2usize, flags)
      wr_u16_be(qpkt, 4usize, 1u16)
      wr_u16_be(qpkt, 6usize, 0u16)
      wr_u16_be(qpkt, 8usize, 0u16)
      wr_u16_be(qpkt, 10usize, arcount)
      let mut pos: usize = 12usize
      let wl: usize = wlen as usize
      if pos + wl + 16usize > qpkt.len() { stderr_str("phase_dns dig: query too long\n"); return 2i32 }
      for k in 0usize..wl { qpkt[pos + k] = wname[k] }
      pos = pos + wl
      if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, qtype) }; pos = pos + 2usize
      if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, qclass) }; pos = pos + 2usize
      let ecs_addr_bytes: usize = if opt_subnet_on { ((opt_subnet_prefix as usize) + 7usize) / 8usize } else { 0usize }
      let ecs_opt_len: usize = if opt_subnet_on { 8usize + ecs_addr_bytes } else { 0usize }
      let ednsopt_total: usize = if opt_ednsopt_on { 4usize + opt_ednsopt_len } else { 0usize }
      let opt_rdlen: usize = (if opt_nsid { 4usize } else { 0usize }) + (if opt_expire { 4usize } else { 0usize }) + ecs_opt_len + ednsopt_total
      if opt_do && pos + 11usize + opt_rdlen <= qpkt.len() {
        qpkt[pos] = 0u8; pos = pos + 1usize
        if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, TYPE_OPT) }; pos = pos + 2usize
        if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, opt_bufsize) }; pos = pos + 2usize
        if pos + 4usize <= qpkt.len() { wr_u32_be(qpkt, pos, opt_ednsflags as u32) }; pos = pos + 4usize
        if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, opt_rdlen as u16) }; pos = pos + 2usize
        if opt_nsid && pos + 4usize <= qpkt.len() {
          if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, 3u16) }; pos = pos + 2usize
          if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, 0u16) }; pos = pos + 2usize
        }
        if opt_expire && pos + 4usize <= qpkt.len() {
          if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, 9u16) }; pos = pos + 2usize
          if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, 0u16) }; pos = pos + 2usize
        }
        if opt_subnet_on && pos + ecs_opt_len <= qpkt.len() {
          if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, 8u16) }; pos = pos + 2usize
          if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, (4usize + ecs_addr_bytes) as u16) }; pos = pos + 2usize
          if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, if opt_subnet_v6 { 2u16 } else { 1u16 }) }; pos = pos + 2usize
          if pos < qpkt.len() { qpkt[pos] = opt_subnet_prefix }; pos = pos + 1usize
          if pos < qpkt.len() { qpkt[pos] = 0u8 }; pos = pos + 1usize
          let mut eb: usize = 0usize
          while eb < ecs_addr_bytes {
            let mut abyte: u8 = if opt_subnet_v6 { if eb < 16usize { opt_subnet_ip6[eb] } else { 0u8 } } else { if eb < 4usize { opt_subnet_ip[eb] } else { 0u8 } }
            let rem_bits: usize = (opt_subnet_prefix as usize) - eb * 8usize
            if rem_bits < 8usize {
              let mask: u8 = (255u8 << (8usize - rem_bits) as u8)
              abyte = abyte & mask
            }
            if pos < qpkt.len() { qpkt[pos] = abyte }; pos = pos + 1usize
            eb = eb + 1usize
          }
        }
        if opt_ednsopt_on && pos + ednsopt_total <= qpkt.len() {
          if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, opt_ednsopt_code) }; pos = pos + 2usize
          if pos + 2usize <= qpkt.len() { wr_u16_be(qpkt, pos, opt_ednsopt_len as u16) }; pos = pos + 2usize
          let mut ei: usize = 0usize
          while ei < opt_ednsopt_len && pos < qpkt.len() {
            qpkt[pos] = opt_ednsopt_data[ei]
            pos = pos + 1usize
            ei = ei + 1usize
          }
        }
      }
      if emit_query {
        dig_print_hex_bytes(qpkt, pos)
        return 0i32
      }
      let mut srv_ip = [0u8; 4]
      let mut srv_ip6 = [0u8; 16]
      let mut srv_is_v6: bool = false
      let mut have_srv: bool = false
      if server_len > 0usize {
        if parse_ipv4(server, 0usize, server_len, &mut srv_ip, 0usize) {
          have_srv = true
        } else if parse_ipv6(server, 0usize, server_len, &mut srv_ip6, 0usize) {
          srv_is_v6 = true
          have_srv = true
        } else {
          if !opt_ipv6_only && dig_resolve_hostname_v4(server, server_len, timeout_sec, &mut srv_ip) {
            have_srv = true
          } else if !opt_ipv4_only && dig_resolve_hostname_v6(server, server_len, timeout_sec, &mut srv_ip6) {
            srv_is_v6 = true
            have_srv = true
          } else {
            stderr_str("phase_dns dig: couldn't get address for '")
            let _sw: i64 = write_stderr_bytes(&server[0usize..server_len])
            stderr_str("': not found\n")
            return 10i32
          }
        }
      } else {
        have_srv = dig_read_resolv_nameserver(&mut srv_ip)
      }
      if !have_srv {
        stderr_str("phase_dns dig: no nameserver found\n")
        return 9i32
      }
      if opt_ipv6_only && !srv_is_v6 {
        stderr_str("phase_dns dig: -6 requires an IPv6 nameserver\n")
        return 2i32
      }
      if opt_ipv4_only && srv_is_v6 {
        stderr_str("phase_dns dig: -4 requires an IPv4 nameserver\n")
        return 2i32
      }
      if opt_trace {
        let mut root_ip = [0u8; 4]
        if server_len > 0usize && !srv_is_v6 {
          root_ip[0usize] = srv_ip[0usize]
          root_ip[1usize] = srv_ip[1usize]
          root_ip[2usize] = srv_ip[2usize]
          root_ip[3usize] = srv_ip[3usize]
        } else {
          // a.root-servers.net. (198.41.0.4)
          root_ip[0usize] = 198u8; root_ip[1usize] = 41u8; root_ip[2usize] = 0u8; root_ip[3usize] = 4u8
        }
        return dig_run_trace(&root_ip, port as u16, opt_tcp, timeout_sec, opt_tries, opt_do, opt_bufsize, query_id, wname, wl, qtype, qclass)
      }
      if opt_qr && !opt_short && !opt_json {
        stdout_str(";; Sending:\n")
        stdout_str(";; ->>HEADER<<- opcode: QUERY, id: ")
        stdout_u64(query_id as u64)
        stdout_str("\n;; QUESTION SECTION:\n;")
        stdout_wire_name(wname, 0usize, wl)
        stdout_str("\t\t\t")
        stdout_str(dig_class_name(qclass))
        stdout_str("\t")
        stdout_str(dig_rr_type_name(qtype))
        stdout_str("\n\n")
      }
      let t0: u64 = now_ns()
      let mut rn: i64 = -1i64
      let mut attempt: i64 = 0i64
      while attempt < opt_tries {
        if srv_is_v6 {
          rn = dig_query_live_v6(&srv_ip6, port as u16, opt_tcp, timeout_sec, qpkt, pos, pkt, 65536usize)
        } else {
          rn = dig_query_live(&srv_ip, port as u16, opt_tcp, timeout_sec, qpkt, pos, pkt, 65536usize)
        }
        if rn > 0i64 { break }
        attempt = attempt + 1i64
      }
      if rn > 2i64 && !opt_tcp && !opt_ignore && (pkt[2usize] & 2u8) != 0u8 {
        if srv_is_v6 {
          rn = dig_query_live_v6(&srv_ip6, port as u16, true, timeout_sec, qpkt, pos, pkt, 65536usize)
        } else {
          rn = dig_query_live(&srv_ip, port as u16, true, timeout_sec, qpkt, pos, pkt, 65536usize)
        }
      }
      let t1: u64 = now_ns()
      let qms: u64 = if t1 > t0 { if opt_usec { (t1 - t0) / 1000u64 } else { (t1 - t0) / 1000000u64 } } else { 0u64 }
      if rn <= 0i64 {
        stderr_str(";; connection timed out; no servers could be reached\n")
        return 9i32
      }
      pkt_len = rn as usize
      let mut hdr = alloc<u16>(6usize) in dr
      let mut q_meta = alloc<usize>(256usize) in dr
      let mut rr_meta = alloc<usize>(2048usize) in dr
      let mut name_pool = alloc<u8>(NAME_POOL_CAP) in dr
      let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in dr
      let mut stats = alloc<usize>(2usize) in dr
      let rc: i32 = dns_parse_packet(pkt, pkt_len, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
      if rc != DNS_OK {
        stderr_str("phase_dns dig: REJECTED ")
        stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      if opt_json {
        dig_print_json(hdr, q_meta, rr_meta, name_pool, rdata_pool, pkt_len)
      } else {
        if opt_cmd && !opt_short {
          stdout_str("\n; <<>> DiG 9.10.6 <<>>")
          let mut ci: usize = 2usize
          while ci < argc {
            let cn: i64 = cli_arg_bytes(ci, tmp)
            if cn > 0i64 {
              stdout_str(" ")
              let _cw: i64 = write_stdout_bytes(&tmp[0usize..(cn as usize)])
            }
            ci = ci + 1usize
          }
          stdout_str("\n; (1 server found)\n;; global options: +cmd\n")
        }
        dig_print_response(
          hdr, q_meta, rr_meta, name_pool, rdata_pool, pkt_len,
          opt_short, opt_comments, opt_question, opt_answer, opt_authority, opt_additional, opt_stats,
          qms, true, &srv_ip, port, opt_identify, opt_usec, opt_cl, opt_ttlid
        )
      }
      if opt_fail && (hdr[1usize] & 15u16) == 2u16 { return 1i32 }
      return 0i32
    }

    let mut hdr = alloc<u16>(6usize) in dr
    let mut q_meta = alloc<usize>(256usize) in dr
    let mut rr_meta = alloc<usize>(2048usize) in dr
    let mut name_pool = alloc<u8>(NAME_POOL_CAP) in dr
    let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in dr
    let mut stats = alloc<usize>(2usize) in dr
    let rc: i32 = dns_parse_packet(pkt, pkt_len, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
    if rc != DNS_OK {
      stderr_str("phase_dns dig: REJECTED ")
      stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    let mut dummy_ip = [0u8; 4]
    if opt_json {
      dig_print_json(hdr, q_meta, rr_meta, name_pool, rdata_pool, pkt_len)
    } else {
      dig_print_response(
        hdr, q_meta, rr_meta, name_pool, rdata_pool, pkt_len,
        opt_short, opt_comments, opt_question, opt_answer, opt_authority, opt_additional, opt_stats,
        0u64, false, &dummy_ip, port, opt_identify, opt_usec, opt_cl, opt_ttlid
      )
    }
    if opt_fail && (hdr[1usize] & 15u16) == 2u16 { return 1i32 }
    return 0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_dns"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase RFC 1035/3596/6891 DNS Wire Engine & BIND Zone Compiler\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_dns inspect (<file.dns> | --hex <hex>) [--no-color]\n")
  stdout_str("  phase_dns roundtrip (<file.dns> | --hex <hex>) [--no-color]\n")
  stdout_str("  phase_dns zone-compile <zone.db> -o <out.wire> [--no-color]\n")
  stdout_str("  phase_dns zone-dump <in.wire> [--no-color]\n")
  stdout_str("  phase_dns selftest [--no-color]\n")
  stdout_str("  phase_dns bench [--count 1000000] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_dns dig [@server] [name] [type] [-t T] [-c C] [-p P] [-x IP] [+short] [+noall +answer] [--emit-query | --hex HEX | --in FILE]\n")
}

// ============================================================================
// 9. CLI Entrypoint (Strict Exit Codes: 0=ok, 1=bad input, 2=usage error)
// ============================================================================

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(8192usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize

    let mut in_path = alloc<u8>(4096usize) in mr
    let mut in_len: usize = 0usize
    let mut out_path = alloc<u8>(4096usize) in mr
    let mut out_len: usize = 0usize
    let mut hex_buf = alloc<u8>(16384usize) in mr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut count: usize = 1000000usize
    let mut jobs: usize = 15usize
    let mut want_help: bool = false

    if argc >= 2usize {
      let c0n: i64 = cli_arg_bytes(1usize, tmp)
      if c0n == 3i64 && arg_eq(tmp, 3usize, "dig") {
        return run_dig_cli(argc)
      }
    }

    let mut ai: usize = 1usize
    while ai < argc {
      let n_i: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if n_i < 0i64 { 0usize } else { n_i as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--hex") {
        if ai + 1usize >= argc { stderr_str("phase_dns: --hex requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn < 0i64 { stderr_str("phase_dns: invalid --hex value\n"); return 2i32 }
        hex_len = vn as usize
        has_hex = true
      } else if arg_eq(tmp, n, "-o") || arg_eq(tmp, n, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_dns: -o requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, out_path)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_dns: invalid -o path\n"); return 2i32 }
        out_len = vn as usize
        out_path[out_len] = 0u8
      } else if arg_eq(tmp, n, "--count") {
        if ai + 1usize >= argc { stderr_str("phase_dns: --count requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 { stderr_str("phase_dns: --count must be > 0\n"); return 2i32 }
        count = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_dns: --jobs requires 1, 15, or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_ascii(tmp, 0usize, vnu)
          if pv <= 0i64 { stderr_str("phase_dns: invalid --jobs value\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_dns: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_dns: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if in_len == 0usize {
        if n >= 4095usize { stderr_str("phase_dns: path too long\n"); return 2i32 }
        for k in 0usize..n { in_path[k] = tmp[k] }
        in_len = n
        in_path[in_len] = 0u8
      } else {
        stderr_str("phase_dns: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(count, jobs, color)
    }

    if arg_eq(cmd, cmd_len, "inspect") || arg_eq(cmd, cmd_len, "roundtrip") {
      let mut pkt = alloc<u8>(65536usize) in mr
      let mut pkt_len: usize = 0usize
      if has_hex {
        let dl: i64 = decode_hex_bytes(hex_buf, hex_len, pkt, 65536usize)
        if dl < 0i64 {
          stderr_str("phase_dns: invalid --hex payload\n")
          return 1i32
        }
        pkt_len = dl as usize
      } else if in_len > 0usize {
        let rl: i64 = read_file_all(in_path, pkt, 65536usize)
        if rl < 0i64 {
          stderr_str("phase_dns: failed to read packet file\n")
          return 1i32
        }
        pkt_len = rl as usize
      } else {
        stderr_str("phase_dns: requires <file.dns> or --hex <hex>\n")
        return 2i32
      }

      let mut hdr = alloc<u16>(6usize) in mr
      let mut q_meta = alloc<usize>(MAX_Q * 4usize) in mr
      let mut rr_meta = alloc<usize>(MAX_RR * 8usize) in mr
      let mut name_pool = alloc<u8>(NAME_POOL_CAP) in mr
      let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in mr
      let mut stats = alloc<usize>(2usize) in mr

      let rc: i32 = dns_parse_packet(pkt, pkt_len, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
      if rc != DNS_OK {
        stderr_str("phase_dns: REJECTED ")
        stderr_str(err_name(rc))
        stderr_str(": ")
        stderr_str(err_desc(rc))
        stderr_str("\n")
        return 1i32
      }

      if arg_eq(cmd, cmd_len, "inspect") {
        print_packet_summary(hdr, q_meta, rr_meta, name_pool, rdata_pool, pkt_len, stats[1usize], color)
        return 0i32
      }

      // roundtrip: re-encode compressed + re-decode + assert exact canonical digest parity
      let d1: u64 = dns_canonical_digest(hdr, q_meta, rr_meta, name_pool, rdata_pool)
      let mut enc = alloc<u8>(65536usize) in mr
      let elen: i64 = dns_encode_packet(hdr, q_meta, rr_meta, name_pool, rdata_pool, true, enc, 65536usize)
      if elen < 0i64 {
        stderr_str("phase_dns roundtrip: encode failed\n")
        return 1i32
      }
      let rc2: i32 = dns_parse_packet(enc, elen as usize, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
      if rc2 != DNS_OK {
        stderr_str("phase_dns roundtrip: re-decode failed\n")
        return 1i32
      }
      let d2: u64 = dns_canonical_digest(hdr, q_meta, rr_meta, name_pool, rdata_pool)
      if d1 != d2 {
        stderr_str("phase_dns roundtrip: canonical digest mismatch\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("ROUNDTRIP OK"); stdout_esc(color, "[0m")
      stdout_str(" in_bytes="); stdout_u64(pkt_len as u64)
      stdout_str(" out_bytes="); stdout_u64(elen as u64)
      stdout_str(" ptrs="); stdout_u64(stats[1usize] as u64)
      stdout_str(" digest="); stdout_hex_u64(d2)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "zone-compile") {
      if in_len == 0usize || out_len == 0usize {
        stderr_str("phase_dns zone-compile: requires <zone.db> -o <out.wire>\n")
        return 2i32
      }
      let zcap: usize = 4194304usize
      let mut zsrc = alloc<u8>(zcap) in mr
      let zlen_i: i64 = read_file_all(in_path, zsrc, zcap)
      if zlen_i < 0i64 {
        stderr_str("phase_dns zone-compile: failed to read zonefile\n")
        return 1i32
      }
      let mut wire = alloc<u8>(zcap) in mr
      let mut rc_out = alloc<usize>(1usize) in mr
      let mut pc_out = alloc<usize>(1usize) in mr
      let wlen: i64 = zone_compile_bytes(zsrc, zlen_i as usize, wire, zcap, rc_out, pc_out)
      if wlen < 0i64 { return 1i32 }
      let wr: i64 = write_file_all(out_path, wire, wlen as usize)
      if wr < 0i64 {
        stderr_str("phase_dns zone-compile: failed to write wire output\n")
        return 1i32
      }
      let wh: u64 = fnv1a_slice(fnv1a_init(), wire, 0usize, wlen as usize)
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
      stdout_str("ZONE COMPILED"); stdout_esc(color, "[0m")
      stdout_str(" records="); stdout_u64(rc_out[0usize] as u64)
      stdout_str(" packets="); stdout_u64(pc_out[0usize] as u64)
      stdout_str(" wire_bytes="); stdout_u64(wlen as u64)
      stdout_str(" wire_digest="); stdout_hex_u64(wh)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "zone-dump") {
      if in_len == 0usize {
        stderr_str("phase_dns zone-dump: requires <in.wire>\n")
        return 2i32
      }
      let wcap: usize = 4194304usize
      let mut wire = alloc<u8>(wcap) in mr
      let wlen_i: i64 = read_file_all(in_path, wire, wcap)
      if wlen_i < 0i64 {
        stderr_str("phase_dns zone-dump: failed to read wire file\n")
        return 1i32
      }
      let wlen: usize = wlen_i as usize
      let mut hdr = alloc<u16>(6usize) in mr
      let mut q_meta = alloc<usize>(MAX_Q * 4usize) in mr
      let mut rr_meta = alloc<usize>(MAX_RR * 8usize) in mr
      let mut name_pool = alloc<u8>(NAME_POOL_CAP) in mr
      let mut rdata_pool = alloc<u8>(RDATA_POOL_CAP) in mr
      let mut stats = alloc<usize>(2usize) in mr
      let mut pkt = alloc<u8>(65536usize) in mr
      let mut obuf = alloc<u8>(65536usize) in mr
      let mut opos = alloc<usize>(1usize) in mr
      opos[0usize] = 0usize

      let mut pos: usize = 0usize
      let mut pkts: usize = 0usize
      let mut rrs: usize = 0usize
      let mut zdigest: u64 = fnv1a_init()
      while pos < wlen {
        if pos + 2usize > wlen {
          buf_flush(obuf, opos)
          stderr_str("phase_dns zone-dump: truncated frame length\n")
          return 1i32
        }
        let flen: usize = if pos + 2usize <= wire.len() { rd_u16_be(wire, pos) as usize } else {
          buf_flush(obuf, opos)
          stderr_str("phase_dns zone-dump: truncated frame length\n")
          return 1i32
        }
        pos = pos + 2usize
        if pos + flen > wlen {
          buf_flush(obuf, opos)
          stderr_str("phase_dns zone-dump: truncated frame payload\n")
          return 1i32
        }
        for k in 0usize..flen { pkt[k] = wire[pos + k] }
        pos = pos + flen
        let rc: i32 = dns_parse_packet(pkt, flen, hdr, q_meta, rr_meta, name_pool, rdata_pool, stats)
        if rc != DNS_OK {
          buf_flush(obuf, opos)
          stderr_str("phase_dns zone-dump: REJECTED ")
          stderr_str(err_name(rc)); stderr_str("\n")
          return 1i32
        }
        let pd: u64 = dns_canonical_digest(hdr, q_meta, rr_meta, name_pool, rdata_pool)
        zdigest = splitmix64(zdigest ^ pd)
        print_packet_summary_buf(obuf, opos, hdr, q_meta, rr_meta, name_pool, rdata_pool, flen, stats[1usize], color)
        pkts = pkts + 1usize
        rrs = rrs + stats[0usize]
      }
      buf_esc(obuf, opos, color, "[1m"); buf_esc(obuf, opos, color, "[38;2;34;211;238m")
      buf_str(obuf, opos, "ZONE DUMP OK"); buf_esc(obuf, opos, color, "[0m")
      buf_str(obuf, opos, " packets="); buf_u64(obuf, opos, pkts as u64)
      buf_str(obuf, opos, " records="); buf_u64(obuf, opos, rrs as u64)
      buf_str(obuf, opos, " digest="); buf_hex_u64(obuf, opos, zdigest)
      buf_byte(obuf, opos, 10u8)
      buf_flush(obuf, opos)
      return 0i32
    }

    stderr_str("phase_dns: unknown command (try --help)\n")
    2i32
  }
}
