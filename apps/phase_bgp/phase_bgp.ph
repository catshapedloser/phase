// phase_bgp.ph - Pure-Phase Zero-Unsafe RFC 4271/4760/6793/6811/9234
// BGP-4 Binary Wire Codec, Best-Path Selection Engine, IPv4/IPv6 Patricia/Radix
// LPM FIB, and RPKI ROV + Valley-Free Route Leak + Bogon ASN Detector.
//
// Zero external libraries. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// safe std::env::env_is_nonempty and built-in mmap_*/write_bytes.

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// ============================================================================
// 1. Constants, Error Codes, BGP & RPKI Enumerations
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_TRUNCATED: i32 = -2i32
const ERR_BAD_MARKER: i32 = -3i32
const ERR_BAD_LENGTH: i32 = -4i32
const ERR_BAD_TYPE: i32 = -5i32
const ERR_BAD_VERSION: i32 = -6i32
const ERR_BAD_HOLD_TIME: i32 = -7i32
const ERR_BAD_BGP_ID: i32 = -8i32
const ERR_BAD_CAP: i32 = -9i32
const ERR_BAD_NOTIF: i32 = -10i32
const ERR_BAD_PREFIX_LEN: i32 = -11i32
const ERR_DUP_ATTR: i32 = -12i32
const ERR_BAD_ATTR_FLAGS: i32 = -13i32
const ERR_UNKNOWN_ATTR: i32 = -14i32
const ERR_BAD_ATTR_VAL: i32 = -15i32
const ERR_BAD_AS_PATH: i32 = -16i32
const ERR_MISSING_MANDATORY: i32 = -17i32
const ERR_BAD_ROA: i32 = -18i32
const ERR_NUL_BYTE: i32 = -19i32
const ERR_CAPACITY: i32 = -20i32
const ERR_BAD_IP: i32 = -21i32

// BGP-4 Message Types (RFC 4271)
const BGP_OPEN: u8 = 1u8
const BGP_UPDATE: u8 = 2u8
const BGP_NOTIFICATION: u8 = 3u8
const BGP_KEEPALIVE: u8 = 4u8

// BGP-4 Path Attribute Type Codes
const ATTR_ORIGIN: u8 = 1u8
const ATTR_AS_PATH: u8 = 2u8
const ATTR_NEXT_HOP: u8 = 3u8
const ATTR_MED: u8 = 4u8
const ATTR_LOCAL_PREF: u8 = 5u8
const ATTR_ATOMIC_AGG: u8 = 6u8
const ATTR_AGGREGATOR: u8 = 7u8
const ATTR_COMMUNITY: u8 = 8u8
const ATTR_MP_REACH_NLRI: u8 = 14u8
const ATTR_MP_UNREACH_NLRI: u8 = 15u8
const ATTR_OTC: u8 = 35u8

// BGP-4 Capabilities (RFC 5492, 4760, 6793)
const CAP_MP_BGP: u8 = 1u8
const CAP_ROUTE_REFRESH: u8 = 2u8
const CAP_AS4: u8 = 65u8
const CAP_ENH_RR: u8 = 70u8

// Origin codes
const ORIGIN_IGP: u8 = 0u8
const ORIGIN_EGP: u8 = 1u8
const ORIGIN_INCOMPLETE: u8 = 2u8

// RPKI ROV States (RFC 6811)
const ROV_NOT_FOUND: u8 = 0u8
const ROV_VALID: u8 = 1u8
const ROV_INVALID_ASN: u8 = 2u8
const ROV_INVALID_LENGTH: u8 = 3u8

// RFC 9234 Peer Roles
const ROLE_PROVIDER: u8 = 0u8
const ROLE_CUSTOMER: u8 = 1u8
const ROLE_RS_SERVER: u8 = 2u8
const ROLE_RS_CLIENT: u8 = 3u8
const ROLE_PEER: u8 = 4u8

const NONE_U32: u32 = 4294967295u32
const NONE24: u32 = 16777215u32
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// Per-message capacities
const MAX_NLRI: usize = 64usize
const MAX_WD: usize = 64usize
const MAX_ASNS: usize = 64usize
const MAX_COMMS: usize = 32usize
const MAX_CAPS: usize = 16usize

// Parsed BGP message scalar header slots (u64 array of size 32)
const M_TYPE: usize = 0usize
const M_LEN: usize = 1usize
const M_OPEN_VER: usize = 2usize
const M_OPEN_MY_AS: usize = 3usize
const M_OPEN_HOLD: usize = 4usize
const M_OPEN_BGP_ID: usize = 5usize
const M_OPEN_AS4: usize = 6usize
const M_OPEN_FLAGS: usize = 7usize // bit0=has_as4, bit1=mp_v4, bit2=mp_v6, bit3=rr
const M_NOTIF_CODE: usize = 8usize
const M_NOTIF_SUB: usize = 9usize
const M_NOTIF_DLEN: usize = 10usize
const M_ORIGIN: usize = 11usize
const M_NEXT_HOP_V4: usize = 12usize
const M_MED: usize = 13usize
const M_LOCAL_PREF: usize = 14usize
const M_AS_PATH_LEN: usize = 15usize
const M_AS_CNT: usize = 16usize
const M_ORIGIN_ASN: usize = 17usize
const M_NEIGHBOR_ASN: usize = 18usize
const M_COMM_CNT: usize = 19usize
const M_OTC_ASN: usize = 20usize
const M_WD_V4_CNT: usize = 21usize
const M_WD_V6_CNT: usize = 22usize
const M_NLRI_V4_CNT: usize = 23usize
const M_NLRI_V6_CNT: usize = 24usize
const M_NH_V6_HI: usize = 25usize
const M_NH_V6_LO: usize = 26usize
const M_ATTR_FLAGS: usize = 27usize // bit0=origin,1=as_path,2=nh,3=med,4=lpref,5=otc,6=origin_is_set,7=atomic_agg
const M_MSG_SLOTS: usize = 32usize

// Benchmark constants
const BENCH_SHARDS: usize = 240usize
const BENCH_LOCAL_ASN: u32 = 13335u32
const BENCH_SLOT_STRIDE: usize = 128usize
const BENCH_ROA_V4_CNT: usize = 2048usize
const BENCH_ROA_V6_CNT: usize = 1024usize

// ============================================================================
// 2. Low-Level Bit Math, Hashing, Endianness, I/O & ANSI Color Helpers
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_MARKER { return "ERR_BAD_MARKER" }
  if rc == ERR_BAD_LENGTH { return "ERR_BAD_LENGTH" }
  if rc == ERR_BAD_TYPE { return "ERR_BAD_TYPE" }
  if rc == ERR_BAD_VERSION { return "ERR_BAD_VERSION" }
  if rc == ERR_BAD_HOLD_TIME { return "ERR_BAD_HOLD_TIME" }
  if rc == ERR_BAD_BGP_ID { return "ERR_BAD_BGP_ID" }
  if rc == ERR_BAD_CAP { return "ERR_BAD_CAP" }
  if rc == ERR_BAD_NOTIF { return "ERR_BAD_NOTIF" }
  if rc == ERR_BAD_PREFIX_LEN { return "ERR_BAD_PREFIX_LEN" }
  if rc == ERR_DUP_ATTR { return "ERR_DUP_ATTR" }
  if rc == ERR_BAD_ATTR_FLAGS { return "ERR_BAD_ATTR_FLAGS" }
  if rc == ERR_UNKNOWN_ATTR { return "ERR_UNKNOWN_ATTR" }
  if rc == ERR_BAD_ATTR_VAL { return "ERR_BAD_ATTR_VAL" }
  if rc == ERR_BAD_AS_PATH { return "ERR_BAD_AS_PATH" }
  if rc == ERR_MISSING_MANDATORY { return "ERR_MISSING_MANDATORY" }
  if rc == ERR_BAD_ROA { return "ERR_BAD_ROA" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_BAD_IP { return "ERR_BAD_IP" }
  "ERR_UNKNOWN"
}

fn rov_name(st: u8) -> str {
  if st == ROV_VALID { return "VALID" }
  if st == ROV_INVALID_ASN { return "INVALID_ASN" }
  if st == ROV_INVALID_LENGTH { return "INVALID_LENGTH" }
  "NOT_FOUND"
}

fn fnv1a_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv1a_u32(h: u64, v: u32) -> u64 {
  let h1: u64 = fnv1a_byte(h, ((v >> 24u32) & 255u32) as u8)
  let h2: u64 = fnv1a_byte(h1, ((v >> 16u32) & 255u32) as u8)
  let h3: u64 = fnv1a_byte(h2, ((v >> 8u32) & 255u32) as u8)
  fnv1a_byte(h3, (v & 255u32) as u8)
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let h1: u64 = fnv1a_u32(h, ((v >> 32u64) & 4294967295u64) as u32)
  fnv1a_u32(h1, (v & 4294967295u64) as u32)
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = wrapping_add(x, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn rd_u16_be(b: &[u8], off: usize) -> u16 {
  let n: usize = b.len
  if off + 1usize < n {
    (((b[off] as u16) << 8u16) | (b[off + 1usize] as u16))
  } else {
    0u16
  }
}

fn rd_u32_be(b: &[u8], off: usize) -> u32 {
  let n: usize = b.len
  if off + 3usize < n {
    (((b[off] as u32) << 24u32) |
     ((b[off + 1usize] as u32) << 16u32) |
     ((b[off + 2usize] as u32) << 8u32) |
     (b[off + 3usize] as u32))
  } else {
    0u32
  }
}

fn rd_u64_be(b: &[u8], off: usize) -> u64 {
  (((rd_u32_be(b, off) as u64) << 32u64) | (rd_u32_be(b, off + 4usize) as u64))
}

fn wr_u16_be(b: &mut [u8], off: usize, v: u16) -> () {
  let n: usize = b.len
  if off + 1usize < n {
    b[off] = ((v >> 8u16) & 255u16) as u8
    b[off + 1usize] = (v & 255u16) as u8
  }
}

fn wr_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  let n: usize = b.len
  if off + 3usize < n {
    b[off] = ((v >> 24u32) & 255u32) as u8
    b[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    b[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    b[off + 3usize] = (v & 255u32) as u8
  }
}

fn wr_u64_be(b: &mut [u8], off: usize, v: u64) -> () {
  wr_u32_be(b, off, ((v >> 32u64) & 4294967295u64) as u32)
  wr_u32_be(b, off + 4usize, (v & 4294967295u64) as u32)
}

fn mask_v4(plen: u8) -> u32 {
  ((4294967295u64 << ((32u64 - (plen as u64)) & 63u64)) & 4294967295u64) as u32
}

fn mask_v6_hi(plen: u8) -> u64 {
  if plen == 0u8 { return 0u64 }
  if plen >= 64u8 { return 18446744073709551615u64 }
  18446744073709551615u64 << ((64u64 - (plen as u64)) & 63u64)
}

fn mask_v6_lo(plen: u8) -> u64 {
  if plen <= 64u8 { return 0u64 }
  if plen >= 128u8 { return 18446744073709551615u64 }
  18446744073709551615u64 << ((128u64 - (plen as u64)) & 63u64)
}

fn bit_v4(addr: u32, idx: u8) -> usize {
  ((addr >> ((31u32 - (idx as u32)) & 31u32)) & 1u32) as usize
}

fn bit_v6(hi: u64, lo: u64, idx: u8) -> usize {
  if idx < 64u8 {
    return ((hi >> ((63u64 - (idx as u64)) & 63u64)) & 1u64) as usize
  }
  ((lo >> ((127u64 - (idx as u64)) & 63u64)) & 1u64) as usize
}

fn lcp_v4(a: u32, b: u32, max_len: u8) -> u8 {
  let diff: u32 = a ^ b
  let c: u8 = clz32(diff) as u8
  if c < max_len { c } else { max_len }
}

fn lcp_v6(a_hi: u64, a_lo: u64, b_hi: u64, b_lo: u64, max_len: u8) -> u8 {
  let d_hi: u64 = a_hi ^ b_hi
  let c: u8 = if d_hi != 0u64 {
    clz64(d_hi) as u8
  } else {
    64u8 + (clz64(a_lo ^ b_lo) as u8)
  }
  if c < max_len { c } else { max_len }
}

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

fn stdout_ipv4(ip: u32) -> () {
  stdout_u64(((ip >> 24u32) & 255u32) as u64)
  stdout_str(".")
  stdout_u64(((ip >> 16u32) & 255u32) as u64)
  stdout_str(".")
  stdout_u64(((ip >> 8u32) & 255u32) as u64)
  stdout_str(".")
  stdout_u64((ip & 255u32) as u64)
}

fn stdout_ipv6(hi: u64, lo: u64) -> () {
  region r {
    let mut b = alloc<u8>(40usize) in r
    let mut pos: usize = 0usize
    for g in 0usize..8usize {
      if g > 0usize { b[pos] = 58u8; pos = pos + 1usize }
      let grp: u32 = if g < 4usize {
        ((hi >> (((3usize - g) * 16usize) as u64)) & 65535u64) as u32
      } else {
        ((lo >> (((7usize - g) * 16usize) as u64)) & 65535u64) as u32
      }
      for d in 0usize..4usize {
        let nib: u32 = (grp >> (((3usize - d) * 4usize) as u32)) & 15u32
        b[pos] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
        pos = pos + 1usize
      }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..pos])
  }
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn arg_eq(buf: &[u8], n: usize, lit: str) -> bool {
  if n != lit.len() { return false }
  for i in 0usize..n {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_ascii(buf: &[u8], start: usize, end: usize) -> i64 {
  if start >= end { return -1i64 }
  let mut acc: u64 = 0u64
  for i in start..end {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if acc > 1844674407370955160u64 { return -1i64 }
    acc = acc * 10u64 + d
  }
  acc as i64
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

fn path_cstr_len(path_z: &[u8]) -> usize {
  let mut plen: usize = 0usize
  let lim: usize = path_z.len()
  while plen < lim && path_z[plen] != 0u8 { plen = plen + 1usize }
  plen
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let need: usize = st_f[4usize] as usize
  if need > cap || need > out.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return -4i64 }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i64 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize || len > data.len() { return -1i64 }
  let w: i64 = write_bytes(bytes_to_str(path_z, plen), &data[0usize..len])
  if w < 0i64 { return -1i64 }
  if w != (len as i64) { return -2i64 }
  w
}

// ============================================================================
// 3. IPv4 & IPv6 Address Text Parsers (Strict Fail-Closed)
// ============================================================================

fn parse_ipv4_text(buf: &[u8], start: usize, end: usize, out_ip: &mut [u32]) -> bool {
  if start >= end { return false }
  let mut acc: u32 = 0u32
  let mut octets: usize = 0usize
  let mut pos: usize = start
  while pos < end {
    if octets >= 4usize { return false }
    let dstart: usize = pos
    let mut val: u32 = 0u32
    while pos < end && buf[pos] != 46u8 {
      let c: u8 = buf[pos]
      if c < 48u8 || c > 57u8 { return false }
      val = val * 10u32 + ((c - 48u8) as u32)
      if val > 255u32 { return false }
      pos = pos + 1usize
    }
    if pos == dstart || (pos - dstart > 1usize && buf[dstart] == 48u8) { return false }
    acc = (acc << 8u32) | val
    octets = octets + 1usize
    if pos < end {
      if buf[pos] != 46u8 || pos + 1usize == end { return false }
      pos = pos + 1usize
    }
  }
  if octets != 4usize { return false }
  out_ip[0usize] = acc
  true
}

fn parse_ipv6_text(buf: &[u8], start: usize, end: usize, out_hi: &mut [u64], out_lo: &mut [u64]) -> bool {
  if start >= end { return false }
  region r6 {
    let mut left_g = alloc<u16>(8usize) in r6
    let mut right_g = alloc<u16>(8usize) in r6
    let mut n_left: usize = 0usize
    let mut n_right: usize = 0usize
    let mut seen_dcolon: bool = false
    let mut pos: usize = start

    if pos + 1usize < end && buf[pos] == 58u8 && buf[pos + 1usize] == 58u8 {
      seen_dcolon = true
      pos = pos + 2usize
      if pos == end {
        out_hi[0usize] = 0u64
        out_lo[0usize] = 0u64
        return true
      }
    }

    while pos < end {
      let gstart: usize = pos
      let mut gval: u32 = 0u32
      let mut digits: usize = 0usize
      while pos < end && buf[pos] != 58u8 {
        let hv: i32 = hex_val(buf[pos])
        if hv < 0i32 || digits >= 4usize { return false }
        gval = (gval << 4u32) | (hv as u32)
        digits = digits + 1usize
        pos = pos + 1usize
      }
      if digits == 0usize { return false }
      if !seen_dcolon {
        if n_left >= 8usize { return false }
        left_g[n_left] = gval as u16
        n_left = n_left + 1usize
      } else {
        if n_right >= 8usize { return false }
        right_g[n_right] = gval as u16
        n_right = n_right + 1usize
      }
      if pos < end {
        if buf[pos] != 58u8 { return false }
        if pos + 1usize < end && buf[pos + 1usize] == 58u8 {
          if seen_dcolon { return false }
          seen_dcolon = true
          pos = pos + 2usize
          if pos == end { break }
        } else {
          if pos + 1usize == end { return false }
          pos = pos + 1usize
        }
      }
    }

    let mut full = alloc<u16>(8usize) in r6
    for i in 0usize..8usize { full[i] = 0u16 }
    if seen_dcolon {
      if n_left + n_right >= 8usize { return false }
      for i in 0usize..n_left { full[i] = left_g[i] }
      let rbase: usize = 8usize - n_right
      for i in 0usize..n_right { full[rbase + i] = right_g[i] }
    } else {
      if n_left != 8usize { return false }
      for i in 0usize..8usize { full[i] = left_g[i] }
    }
    let hi: u64 = (((full[0usize] as u64) << 48u64) |
                   ((full[1usize] as u64) << 32u64) |
                   ((full[2usize] as u64) << 16u64) |
                   (full[3usize] as u64))
    let lo: u64 = (((full[4usize] as u64) << 48u64) |
                   ((full[5usize] as u64) << 32u64) |
                   ((full[6usize] as u64) << 16u64) |
                   (full[7usize] as u64))
    out_hi[0usize] = hi
    out_lo[0usize] = lo
    true
  }
}

// ============================================================================
// 4. BGP-4 / RFC 4760 / RFC 6793 / RFC 9234 Binary Wire Codec
// ============================================================================

fn parse_v4_prefix(buf: &[u8], pos: usize, end: usize, out_addr: &mut [u32], out_plen: &mut [u8], idx: usize) -> i64 {
  if end <= buf.len && idx < out_addr.len && idx < out_plen.len {
    if pos >= end { return ERR_TRUNCATED as i64 }
    let plen: u8 = buf[pos]
    if plen > 32u8 { return ERR_BAD_PREFIX_LEN as i64 }
    let nbytes: usize = (((plen as usize) + 7usize) >> 3usize)
    if pos + nbytes >= end { return ERR_TRUNCATED as i64 }
    let mut addr: u32 = 0u32
    if nbytes == 0usize {
      addr = 0u32
    } else if nbytes == 1usize {
      if pos + 1usize < end { addr = (buf[pos + 1usize] as u32) << 24u32 }
    } else if nbytes == 2usize {
      if pos + 2usize < end {
        addr = ((buf[pos + 1usize] as u32) << 24u32) | ((buf[pos + 2usize] as u32) << 16u32)
      }
    } else if nbytes == 3usize {
      if pos + 3usize < end {
        addr = ((buf[pos + 1usize] as u32) << 24u32) | ((buf[pos + 2usize] as u32) << 16u32) | ((buf[pos + 3usize] as u32) << 8u32)
      }
    } else {
      if pos + 4usize < end {
        addr = ((buf[pos + 1usize] as u32) << 24u32) | ((buf[pos + 2usize] as u32) << 16u32) | ((buf[pos + 3usize] as u32) << 8u32) | (buf[pos + 4usize] as u32)
      }
    }
    addr = addr & mask_v4(plen)
    out_addr[idx] = addr
    out_plen[idx] = plen
    return (pos + 1usize + nbytes) as i64
  }
  ERR_TRUNCATED as i64
}

fn parse_v6_prefix(buf: &[u8], pos: usize, end: usize, out_hi: &mut [u64], out_lo: &mut [u64], out_plen: &mut [u8], idx: usize) -> i64 {
  if end <= buf.len && idx < out_hi.len && idx < out_lo.len && idx < out_plen.len {
    if pos >= end { return ERR_TRUNCATED as i64 }
    let plen: u8 = buf[pos]
    if plen > 128u8 { return ERR_BAD_PREFIX_LEN as i64 }
    let nbytes: usize = (((plen as usize) + 7usize) >> 3usize)
    let pbase: usize = pos + 1usize
    if pbase + nbytes > end { return ERR_TRUNCATED as i64 }
    let mut hi: u64 = 0u64
    let mut lo: u64 = 0u64
    let mut i: usize = 0usize
    let lim: usize = pbase + nbytes
    if lim <= buf.len {
      let mut p: usize = pbase
      while p < lim {
        let bv: u64 = buf[p] as u64
        if i < 8usize {
          hi = hi | (bv << (56u64 - ((i as u64) * 8u64)))
        } else {
          lo = lo | (bv << (56u64 - (((i - 8usize) as u64) * 8u64)))
        }
        i = i + 1usize
        p = p + 1usize
      }
    }
    hi = hi & mask_v6_hi(plen)
    lo = lo & mask_v6_lo(plen)
    out_hi[idx] = hi
    out_lo[idx] = lo
    out_plen[idx] = plen
    return (pbase + nbytes) as i64
  }
  ERR_TRUNCATED as i64
}

fn encode_v4_prefix(addr: u32, plen: u8, out: &mut [u8], pos: usize, cap: usize) -> i64 {
  if cap <= out.len {
    if plen > 32u8 { return ERR_BAD_PREFIX_LEN as i64 }
    let nbytes: usize = (((plen as usize) + 7usize) >> 3usize)
    if pos + nbytes >= cap { return ERR_CAPACITY as i64 }
    let masked: u32 = addr & mask_v4(plen)
    if nbytes == 0usize {
      if pos < cap { out[pos] = plen }
    } else if nbytes == 1usize {
      if pos + 1usize < cap {
        out[pos] = plen
        out[pos + 1usize] = ((masked >> 24u32) & 255u32) as u8
      }
    } else if nbytes == 2usize {
      if pos + 2usize < cap {
        out[pos] = plen
        out[pos + 1usize] = ((masked >> 24u32) & 255u32) as u8
        out[pos + 2usize] = ((masked >> 16u32) & 255u32) as u8
      }
    } else if nbytes == 3usize {
      if pos + 3usize < cap {
        out[pos] = plen
        out[pos + 1usize] = ((masked >> 24u32) & 255u32) as u8
        out[pos + 2usize] = ((masked >> 16u32) & 255u32) as u8
        out[pos + 3usize] = ((masked >> 8u32) & 255u32) as u8
      }
    } else {
      if pos + 4usize < cap {
        out[pos] = plen
        out[pos + 1usize] = ((masked >> 24u32) & 255u32) as u8
        out[pos + 2usize] = ((masked >> 16u32) & 255u32) as u8
        out[pos + 3usize] = ((masked >> 8u32) & 255u32) as u8
        out[pos + 4usize] = (masked & 255u32) as u8
      }
    }
    return (pos + 1usize + nbytes) as i64
  }
  ERR_CAPACITY as i64
}

fn encode_v6_prefix(hi: u64, lo: u64, plen: u8, out: &mut [u8], pos: usize, cap: usize) -> i64 {
  if cap <= out.len {
    if plen > 128u8 { return ERR_BAD_PREFIX_LEN as i64 }
    let nbytes: usize = (((plen as usize) + 7usize) >> 3usize)
    let pbase: usize = pos + 1usize
    let lim: usize = pbase + nbytes
    if lim > cap { return ERR_CAPACITY as i64 }
    let mhi: u64 = hi & mask_v6_hi(plen)
    let mlo: u64 = lo & mask_v6_lo(plen)
    if pos < cap { out[pos] = plen }
    if lim <= out.len {
      let mut p: usize = pbase
      let mut i: usize = 0usize
      while p < lim {
        if i < 8usize {
          out[p] = ((mhi >> (56u64 - ((i as u64) * 8u64))) & 255u64) as u8
        } else {
          out[p] = ((mlo >> (56u64 - (((i - 8usize) as u64) * 8u64))) & 255u64) as u8
        }
        i = i + 1usize
        p = p + 1usize
      }
    }
    return lim as i64
  }
  ERR_CAPACITY as i64
}

// Pure-Phase BGP-4 single-message decoder (safe inside par for: zero extern "C", zero str_byte).
fn bgp_decode_msg(
  buf: &[u8],
  off: usize,
  limit: usize,
  as4_mode: bool,
  meta: &mut [u64],
  asns: &mut [u32],
  comms: &mut [u32],
  wd4_a: &mut [u32],
  wd4_p: &mut [u8],
  wd6_hi: &mut [u64],
  wd6_lo: &mut [u64],
  wd6_p: &mut [u8],
  n4_a: &mut [u32],
  n4_p: &mut [u8],
  n6_hi: &mut [u64],
  n6_lo: &mut [u64],
  n6_p: &mut [u8],
  notif_data: &mut [u8]
) -> i32 {
  if meta.len >= 32usize && asns.len >= 64usize && comms.len >= 32usize &&
     wd4_a.len >= 64usize && wd4_p.len >= 64usize &&
     wd6_hi.len >= 64usize && wd6_lo.len >= 64usize && wd6_p.len >= 64usize &&
     n4_a.len >= 64usize && n4_p.len >= 64usize &&
     n6_hi.len >= 64usize && n6_lo.len >= 64usize && n6_p.len >= 64usize &&
     notif_data.len >= 64usize && limit <= buf.len {
    meta[0usize] = 0u64; meta[1usize] = 0u64; meta[11usize] = 0u64
    meta[12usize] = 0u64; meta[13usize] = 0u64; meta[14usize] = 100u64
    meta[15usize] = 0u64; meta[16usize] = 0u64
    meta[17usize] = 0u64; meta[18usize] = 0u64
    meta[19usize] = 0u64; meta[20usize] = 0u64
    meta[21usize] = 0u64; meta[22usize] = 0u64
    meta[23usize] = 0u64; meta[24usize] = 0u64
    meta[25usize] = 0u64; meta[26usize] = 0u64
    meta[27usize] = 0u64; meta[7usize] = 0u64

    if off + 18usize >= limit { return ERR_TRUNCATED }
    // Fast 16-byte 0xFF marker check via two 64-bit loads
    if rd_u64_be(buf, off) != 18446744073709551615u64 ||
       rd_u64_be(buf, off + 8usize) != 18446744073709551615u64 {
      return ERR_BAD_MARKER
    }
    let mlen: usize = rd_u16_be(buf, off + 16usize) as usize
    let mut mtype: u8 = 0u8
    if off + 18usize < limit { mtype = buf[off + 18usize] }
    if mlen < 19usize || mlen > 4096usize { return ERR_BAD_LENGTH }
    if off + mlen > limit { return ERR_TRUNCATED }
    let end: usize = off + mlen
    if end > buf.len { return ERR_TRUNCATED }
    meta[0usize] = mtype as u64
    meta[1usize] = mlen as u64

    if mtype == BGP_KEEPALIVE {
      if mlen != 19usize { return ERR_BAD_LENGTH }
      return OK
    }

    if mtype == BGP_NOTIFICATION {
      if mlen < 21usize { return ERR_BAD_LENGTH }
      if off + 20usize < limit {
        let ecode: u8 = buf[off + 19usize]
        let esub: u8 = buf[off + 20usize]
        if ecode == 0u8 || ecode > 6u8 { return ERR_BAD_NOTIF }
        meta[8usize] = ecode as u64
        meta[9usize] = esub as u64
        let dlen: usize = mlen - 21usize
        meta[10usize] = dlen as u64
        let copy_n: usize = if dlen < 64usize { dlen } else { 64usize }
        let mut ci: usize = 0usize
        let mut dp: usize = off + 21usize
        while ci < copy_n {
          if dp < limit {
            notif_data[ci] = buf[dp]
          }
          ci = ci + 1usize
          dp = dp + 1usize
        }
        return OK
      }
      return ERR_TRUNCATED
    }

    if mtype == BGP_OPEN {
      if mlen < 29usize { return ERR_BAD_LENGTH }
      let mut ver: u8 = 0u8
      let mut opt_len: usize = 0usize
      if off + 28usize < limit {
        ver = buf[off + 19usize]
        opt_len = buf[off + 28usize] as usize
      }
      if ver != 4u8 { return ERR_BAD_VERSION }
      let my_as: u16 = rd_u16_be(buf, off + 20usize)
      let hold: u16 = rd_u16_be(buf, off + 22usize)
      if hold == 1u16 || hold == 2u16 { return ERR_BAD_HOLD_TIME }
      let bgp_id: u32 = rd_u32_be(buf, off + 24usize)
      if bgp_id == 0u32 { return ERR_BAD_BGP_ID }
      if 29usize + opt_len != mlen { return ERR_BAD_LENGTH }
      meta[2usize] = ver as u64
      meta[3usize] = my_as as u64
      meta[4usize] = hold as u64
      meta[5usize] = bgp_id as u64
      meta[6usize] = my_as as u64
      let mut oflags: u64 = 0u64

      let mut pos: usize = off + 29usize
      if end <= buf.len {
        while pos < end {
          if pos + 1usize >= end { return ERR_TRUNCATED }
          let mut ptype: u8 = 0u8
          let mut plen: usize = 0usize
          if pos + 1usize < end {
            ptype = buf[pos]
            plen = buf[pos + 1usize] as usize
          }
          pos = pos + 2usize
          if pos + plen > end { return ERR_TRUNCATED }
          if ptype != 2u8 { return ERR_BAD_CAP }
          let pend: usize = pos + plen
          if pend <= buf.len {
            while pos < pend {
              if pos + 1usize >= pend { return ERR_TRUNCATED }
              let mut ccode: u8 = 0u8
              let mut clen: usize = 0usize
              if pos + 1usize < pend {
                ccode = buf[pos]
                clen = buf[pos + 1usize] as usize
              }
              pos = pos + 2usize
              if pos + clen > pend { return ERR_TRUNCATED }
              if ccode == CAP_MP_BGP {
                if clen != 4usize { return ERR_BAD_CAP }
                let afi: u16 = rd_u16_be(buf, pos)
                let mut res: u8 = 0u8
                let mut safi: u8 = 0u8
                if pos + 3usize < pend {
                  res = buf[pos + 2usize]
                  safi = buf[pos + 3usize]
                }
                if res != 0u8 { return ERR_BAD_CAP }
                if afi == 1u16 && safi == 1u8 { oflags = oflags | 2u64 }
                else if afi == 2u16 && safi == 1u8 { oflags = oflags | 4u64 }
              } else if ccode == CAP_AS4 {
                if clen != 4usize { return ERR_BAD_CAP }
                let as4: u32 = rd_u32_be(buf, pos)
                if my_as != 23456u16 && as4 != (my_as as u32) { return ERR_BAD_CAP }
                meta[6usize] = as4 as u64
                oflags = oflags | 1u64
              } else if ccode == CAP_ROUTE_REFRESH || ccode == CAP_ENH_RR {
                if clen != 0usize { return ERR_BAD_CAP }
                oflags = oflags | 8u64
              }
              pos = pos + clen
            }
          }
        }
      }
      meta[7usize] = oflags
      return OK
    }

    if mtype != BGP_UPDATE { return ERR_BAD_TYPE }

    // BGP UPDATE (RFC 4271 Section 4.3)
    if mlen < 23usize { return ERR_BAD_LENGTH }
    let wd_len: usize = rd_u16_be(buf, off + 19usize) as usize
    let wd_start: usize = off + 21usize
    if wd_start + wd_len + 2usize > end { return ERR_TRUNCATED }
    let wd_end: usize = wd_start + wd_len

    // Parse Withdrawn IPv4 Routes
    let mut pos: usize = wd_start
    let mut wd4_cnt: usize = 0usize
    while pos < wd_end {
      if wd4_cnt >= 64usize { return ERR_CAPACITY }
      let np: i64 = parse_v4_prefix(buf, pos, wd_end, wd4_a, wd4_p, wd4_cnt)
      if np < 0i64 { return np as i32 }
      pos = np as usize
      wd4_cnt = wd4_cnt + 1usize
    }
    meta[21usize] = wd4_cnt as u64

    // Parse Path Attributes
    let pa_len: usize = rd_u16_be(buf, wd_end) as usize
    let pa_start: usize = wd_end + 2usize
    if pa_start + pa_len > end { return ERR_TRUNCATED }
    let pa_end: usize = pa_start + pa_len

    let mut seen0: u64 = 0u64
    let mut seen1: u64 = 0u64
    let mut seen2: u64 = 0u64
    let mut seen3: u64 = 0u64
    let mut aflags: u64 = 0u64
    let mut as_cnt: usize = 0usize
    let mut as_path_len: u64 = 0u64
    let mut comm_cnt: usize = 0usize
    let mut n4_cnt: usize = 0usize
    let mut n6_cnt: usize = 0usize
    let mut wd6_cnt: usize = 0usize

    pos = pa_start
    if pa_end <= buf.len {
      while pos < pa_end {
        if pos + 2usize >= pa_end { return ERR_TRUNCATED }
        let mut fl: u8 = 0u8
        let mut code: u8 = 0u8
        let mut len_b: u8 = 0u8
        if pos + 2usize < pa_end {
          fl = buf[pos]
          code = buf[pos + 1usize]
          len_b = buf[pos + 2usize]
        }
        if (fl & 15u8) != 0u8 { return ERR_BAD_ATTR_FLAGS }
        if (fl & 128u8) != 0u8 && (fl & 64u8) == 0u8 && (fl & 32u8) != 0u8 {
          return ERR_BAD_ATTR_FLAGS
        }
        let bitm: u64 = 1u64 << (((code as u64) & 63u64))
        if code < 64u8 {
          if (seen0 & bitm) != 0u64 { return ERR_DUP_ATTR }
          seen0 = seen0 | bitm
        } else {
          let bucket: u8 = code >> 6u8
          if bucket == 1u8 {
            if (seen1 & bitm) != 0u64 { return ERR_DUP_ATTR }
            seen1 = seen1 | bitm
          } else if bucket == 2u8 {
            if (seen2 & bitm) != 0u64 { return ERR_DUP_ATTR }
            seen2 = seen2 | bitm
          } else {
            if (seen3 & bitm) != 0u64 { return ERR_DUP_ATTR }
            seen3 = seen3 | bitm
          }
        }

        let mut alen: usize = len_b as usize
        let mut vpos: usize = pos + 3usize
        if (fl & 16u8) != 0u8 {
          if pos + 4usize > pa_end { return ERR_TRUNCATED }
          alen = rd_u16_be(buf, pos + 2usize) as usize
          vpos = pos + 4usize
        }
        if vpos + alen > pa_end { return ERR_TRUNCATED }
        let vend: usize = vpos + alen
        let ot_bits: u8 = fl & 192u8

        if code == ATTR_ORIGIN {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 1usize { return ERR_BAD_ATTR_VAL }
          let mut ov: u8 = 3u8
          if vpos < pa_end { ov = buf[vpos] }
          if ov > 2u8 { return ERR_BAD_ATTR_VAL }
          meta[11usize] = ov as u64
          aflags = aflags | 1u64
        } else if code == ATTR_AS_PATH {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          aflags = aflags | 2u64
          let asn_sz: usize = if as4_mode { 4usize } else { 2usize }
          let mut q: usize = vpos
          let mut first_seq_seen: bool = false
          if vend <= buf.len {
            while q < vend {
              if q + 1usize >= vend { return ERR_BAD_AS_PATH }
              let mut stype: u8 = 0u8
              let mut scnt: usize = 0usize
              if q + 1usize < vend {
                stype = buf[q]
                scnt = buf[q + 1usize] as usize
              }
              if (stype != 1u8 && stype != 2u8) || scnt == 0usize { return ERR_BAD_AS_PATH }
              q = q + 2usize
              if q + scnt * asn_sz > vend { return ERR_BAD_AS_PATH }
              if stype == 2u8 {
                as_path_len = as_path_len + (scnt as u64)
              } else {
                as_path_len = as_path_len + 1u64
              }
              let mut last_asn: u32 = 0u32
              for ai in 0usize..scnt {
                if as_cnt < 64usize {
                  let aval: u32 = if as4_mode { rd_u32_be(buf, q + ai * 4usize) } else { rd_u16_be(buf, q + ai * 2usize) as u32 }
                  asns[as_cnt] = aval
                  as_cnt = as_cnt + 1usize
                  if stype == 2u8 && !first_seq_seen && ai == 0usize {
                    meta[18usize] = aval as u64
                    first_seq_seen = true
                  }
                  last_asn = aval
                } else {
                  return ERR_CAPACITY
                }
              }
              if stype == 2u8 {
                meta[17usize] = last_asn as u64
                aflags = aflags & (18446744073709551615u64 ^ 64u64)
              } else {
                meta[17usize] = 0u64
                aflags = aflags | 64u64
              }
              q = q + scnt * asn_sz
            }
          }
          meta[15usize] = as_path_len
          meta[16usize] = as_cnt as u64
        } else if code == ATTR_NEXT_HOP {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 4usize { return ERR_BAD_ATTR_VAL }
          meta[12usize] = rd_u32_be(buf, vpos) as u64
          aflags = aflags | 4u64
        } else if code == ATTR_MED {
          if ot_bits != 128u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 4usize { return ERR_BAD_ATTR_VAL }
          meta[13usize] = rd_u32_be(buf, vpos) as u64
          aflags = aflags | 8u64
        } else if code == ATTR_LOCAL_PREF {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 4usize { return ERR_BAD_ATTR_VAL }
          meta[14usize] = rd_u32_be(buf, vpos) as u64
          aflags = aflags | 16u64
        } else if code == ATTR_ATOMIC_AGG {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 0usize { return ERR_BAD_ATTR_VAL }
          aflags = aflags | 128u64
        } else if code == ATTR_AGGREGATOR {
          if ot_bits != 192u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 8usize && alen != 6usize { return ERR_BAD_ATTR_VAL }
        } else if code == ATTR_COMMUNITY {
          if ot_bits != 192u8 { return ERR_BAD_ATTR_FLAGS }
          if (alen & 3usize) != 0usize { return ERR_BAD_ATTR_VAL }
          let nc: usize = alen >> 2usize
          if nc > 32usize { return ERR_CAPACITY }
          if nc <= comms.len {
            for ci in 0usize..nc {
              comms[ci] = rd_u32_be(buf, vpos + (ci << 2usize))
            }
          }
          comm_cnt = nc
          meta[19usize] = comm_cnt as u64
        } else if code == ATTR_OTC {
          if ot_bits != 192u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 4usize { return ERR_BAD_ATTR_VAL }
          meta[20usize] = rd_u32_be(buf, vpos) as u64
          aflags = aflags | 32u64
        } else if code == ATTR_MP_REACH_NLRI {
          if ot_bits != 128u8 { return ERR_BAD_ATTR_FLAGS }
          if alen < 5usize { return ERR_TRUNCATED }
          let afi: u16 = rd_u16_be(buf, vpos)
          let mut safi: u8 = 0u8
          let mut nh_len: usize = 0usize
          if vpos + 3usize < pa_end {
            safi = buf[vpos + 2usize]
            nh_len = buf[vpos + 3usize] as usize
          }
          let res_pos: usize = vpos + 4usize + nh_len
          if res_pos >= vend { return ERR_TRUNCATED }
          if res_pos < pa_end {
            if buf[res_pos] != 0u8 { return ERR_BAD_ATTR_VAL }
          }
          let mut nq: usize = res_pos + 1usize
          if afi == 2u16 && safi == 1u8 {
            if nh_len != 16usize && nh_len != 32usize { return ERR_BAD_ATTR_VAL }
            meta[25usize] = rd_u64_be(buf, vpos + 4usize)
            meta[26usize] = rd_u64_be(buf, vpos + 12usize)
            while nq < vend {
              if n6_cnt >= 64usize { return ERR_CAPACITY }
              let np: i64 = parse_v6_prefix(buf, nq, vend, n6_hi, n6_lo, n6_p, n6_cnt)
              if np < 0i64 { return np as i32 }
              nq = np as usize
              n6_cnt = n6_cnt + 1usize
            }
          } else if afi == 1u16 && safi == 1u8 {
            if nh_len != 4usize { return ERR_BAD_ATTR_VAL }
            meta[12usize] = rd_u32_be(buf, vpos + 4usize) as u64
            aflags = aflags | 4u64
            while nq < vend {
              if n4_cnt >= 64usize { return ERR_CAPACITY }
              let np: i64 = parse_v4_prefix(buf, nq, vend, n4_a, n4_p, n4_cnt)
              if np < 0i64 { return np as i32 }
              nq = np as usize
              n4_cnt = n4_cnt + 1usize
            }
          } else {
            return ERR_BAD_ATTR_VAL
          }
        } else if code == ATTR_MP_UNREACH_NLRI {
          if ot_bits != 128u8 { return ERR_BAD_ATTR_FLAGS }
          if alen < 3usize { return ERR_TRUNCATED }
          let afi: u16 = rd_u16_be(buf, vpos)
          let mut safi: u8 = 0u8
          if vpos + 2usize < pa_end { safi = buf[vpos + 2usize] }
          let mut uq: usize = vpos + 3usize
          if afi == 2u16 && safi == 1u8 {
            while uq < vend {
              if wd6_cnt >= 64usize { return ERR_CAPACITY }
              let np: i64 = parse_v6_prefix(buf, uq, vend, wd6_hi, wd6_lo, wd6_p, wd6_cnt)
              if np < 0i64 { return np as i32 }
              uq = np as usize
              wd6_cnt = wd6_cnt + 1usize
            }
          } else if afi == 1u16 && safi == 1u8 {
            while uq < vend {
              if wd4_cnt >= 64usize { return ERR_CAPACITY }
              let np: i64 = parse_v4_prefix(buf, uq, vend, wd4_a, wd4_p, wd4_cnt)
              if np < 0i64 { return np as i32 }
              uq = np as usize
              wd4_cnt = wd4_cnt + 1usize
            }
          } else {
            return ERR_BAD_ATTR_VAL
          }
        } else {
          if (fl & 128u8) == 0u8 || (fl & 64u8) != 0u8 {
            return ERR_UNKNOWN_ATTR
          }
        }
        pos = vend
      }
    }

    // Parse IPv4 NLRI
    pos = pa_end
    while pos < end {
      if n4_cnt >= 64usize { return ERR_CAPACITY }
      let np: i64 = parse_v4_prefix(buf, pos, end, n4_a, n4_p, n4_cnt)
      if np < 0i64 { return np as i32 }
      pos = np as usize
      n4_cnt = n4_cnt + 1usize
    }

    meta[21usize] = wd4_cnt as u64
    meta[22usize] = wd6_cnt as u64
    meta[23usize] = n4_cnt as u64
    meta[24usize] = n6_cnt as u64
    meta[27usize] = aflags

    if n4_cnt > 0usize {
      if (aflags & 7u64) != 7u64 { return ERR_MISSING_MANDATORY }
    }
    if n6_cnt > 0usize {
      if (aflags & 3u64) != 3u64 { return ERR_MISSING_MANDATORY }
    }

    return OK
  }
  ERR_CAPACITY
}

fn write_bgp_hdr(out: &mut [u8], off: usize, mlen: usize, mtype: u8) -> () {
  wr_u64_be(out, off, 18446744073709551615u64)
  wr_u64_be(out, off + 8usize, 18446744073709551615u64)
  wr_u16_be(out, off + 16usize, mlen as u16)
  if off + 18usize < out.len { out[off + 18usize] = mtype }
}

fn bgp_encode_keepalive(out: &mut [u8], off: usize, cap: usize) -> i64 {
  if off + 19usize > cap { return ERR_CAPACITY as i64 }
  write_bgp_hdr(out, off, 19usize, BGP_KEEPALIVE)
  19i64
}

fn bgp_encode_notification(code: u8, sub: u8, data: &[u8], dlen: usize, out: &mut [u8], off: usize, cap: usize) -> i64 {
  let mlen: usize = 21usize + dlen
  if mlen > 4096usize || off + mlen > cap { return ERR_CAPACITY as i64 }
  write_bgp_hdr(out, off, mlen, BGP_NOTIFICATION)
  out[off + 19usize] = code
  out[off + 20usize] = sub
  for i in 0usize..dlen { out[off + 21usize + i] = data[i] }
  mlen as i64
}

fn bgp_encode_open(as4: u32, hold: u16, bgp_id: u32, mp_v4: bool, mp_v6: bool, with_as4_cap: bool, out: &mut [u8], off: usize, cap: usize) -> i64 {
  if off + 64usize > cap { return ERR_CAPACITY as i64 }
  let my_as: u16 = if as4 > 65535u32 { 23456u16 } else { as4 as u16 }
  let mut p: usize = off + 29usize
  let cap_start: usize = p
  if mp_v4 || mp_v6 || with_as4_cap {
    // One Optional Parameter type=2 (Capabilities)
    out[p] = 2u8
    let opt_len_pos: usize = p + 1usize
    p = p + 2usize
    if mp_v4 {
      out[p] = CAP_MP_BGP; out[p + 1usize] = 4u8
      wr_u16_be(out, p + 2usize, 1u16); out[p + 4usize] = 0u8; out[p + 5usize] = 1u8
      p = p + 6usize
    }
    if mp_v6 {
      out[p] = CAP_MP_BGP; out[p + 1usize] = 4u8
      wr_u16_be(out, p + 2usize, 2u16); out[p + 4usize] = 0u8; out[p + 5usize] = 1u8
      p = p + 6usize
    }
    if with_as4_cap {
      out[p] = CAP_AS4; out[p + 1usize] = 4u8
      wr_u32_be(out, p + 2usize, as4)
      p = p + 6usize
    }
    out[opt_len_pos] = (p - cap_start - 2usize) as u8
  }
  let opt_total: usize = p - cap_start
  let mlen: usize = 29usize + opt_total
  write_bgp_hdr(out, off, mlen, BGP_OPEN)
  out[off + 19usize] = 4u8
  wr_u16_be(out, off + 20usize, my_as)
  wr_u16_be(out, off + 22usize, hold)
  wr_u32_be(out, off + 24usize, bgp_id)
  out[off + 28usize] = opt_total as u8
  mlen as i64
}

// Pure-Phase BGP UPDATE encoder (4-byte ASN mode, deterministic canonical attr order).
fn bgp_encode_update(
  meta: &[u64],
  asns: &[u32],
  comms: &[u32],
  wd4_a: &[u32],
  wd4_p: &[u8],
  wd6_hi: &[u64],
  wd6_lo: &[u64],
  wd6_p: &[u8],
  n4_a: &[u32],
  n4_p: &[u8],
  n6_hi: &[u64],
  n6_lo: &[u64],
  n6_p: &[u8],
  out: &mut [u8],
  off: usize,
  cap: usize
) -> i64 {
  if meta.len >= 32usize && asns.len >= 64usize && comms.len >= 32usize &&
     wd4_a.len >= 64usize && wd4_p.len >= 64usize &&
     wd6_hi.len >= 64usize && wd6_lo.len >= 64usize && wd6_p.len >= 64usize &&
     n4_a.len >= 64usize && n4_p.len >= 64usize &&
     n6_hi.len >= 64usize && n6_lo.len >= 64usize && n6_p.len >= 64usize &&
     cap <= out.len {
    if off + 23usize > cap { return ERR_CAPACITY as i64 }
    let mut p: usize = off + 21usize

    // Withdrawn IPv4
    let wd4_cnt: usize = meta[21usize] as usize
    if wd4_cnt > 64usize { return ERR_CAPACITY as i64 }
    if wd4_cnt <= wd4_a.len && wd4_cnt <= wd4_p.len {
      for i in 0usize..wd4_cnt {
        let np: i64 = encode_v4_prefix(wd4_a[i], wd4_p[i], out, p, cap)
        if np < 0i64 { return np }
        p = np as usize
      }
    }
    let wd_len: usize = p - (off + 21usize)
    wr_u16_be(out, off + 19usize, wd_len as u16)

    if p + 2usize > cap { return ERR_CAPACITY as i64 }
    let pa_len_pos: usize = p
    p = p + 2usize
    let pa_start: usize = p
    let af: u64 = meta[27usize]

    // 1. ORIGIN (code 1, flags 0x40, len 1)
    if (af & 1u64) != 0u64 {
      if p + 3usize < cap {
        out[p] = 64u8; out[p + 1usize] = ATTR_ORIGIN; out[p + 2usize] = 1u8
        out[p + 3usize] = (meta[11usize] & 255u64) as u8
        p = p + 4usize
      } else {
        return ERR_CAPACITY as i64
      }
    }

    // 2. AS_PATH (code 2, flags 0x40, 4-byte ASNs)
    if (af & 2u64) != 0u64 {
      let ac: usize = meta[16usize] as usize
      if ac == 0usize {
        if p + 2usize < cap {
          out[p] = 64u8; out[p + 1usize] = ATTR_AS_PATH; out[p + 2usize] = 0u8
          p = p + 3usize
        } else {
          return ERR_CAPACITY as i64
        }
      } else {
        if ac > 64usize { return ERR_CAPACITY as i64 }
        let alen: usize = 2usize + (ac << 2usize)
        if p + 3usize + alen > cap { return ERR_CAPACITY as i64 }
        if p + 4usize < cap {
          out[p] = 64u8; out[p + 1usize] = ATTR_AS_PATH; out[p + 2usize] = alen as u8
          let stype: u8 = if (af & 64u64) != 0u64 { 1u8 } else { 2u8 }
          out[p + 3usize] = stype; out[p + 4usize] = ac as u8
        }
        p = p + 5usize
        if ac <= asns.len {
          for i in 0usize..ac {
            wr_u32_be(out, p, asns[i])
            p = p + 4usize
          }
        }
      }
    }

    // 3. NEXT_HOP (code 3, flags 0x40, len 4)
    if (af & 4u64) != 0u64 {
      if p + 6usize < cap {
        out[p] = 64u8; out[p + 1usize] = ATTR_NEXT_HOP; out[p + 2usize] = 4u8
        wr_u32_be(out, p + 3usize, meta[12usize] as u32)
        p = p + 7usize
      } else {
        return ERR_CAPACITY as i64
      }
    }

    // 4. MED (code 4, flags 0x80, len 4)
    if (af & 8u64) != 0u64 {
      if p + 6usize < cap {
        out[p] = 128u8; out[p + 1usize] = ATTR_MED; out[p + 2usize] = 4u8
        wr_u32_be(out, p + 3usize, meta[13usize] as u32)
        p = p + 7usize
      } else {
        return ERR_CAPACITY as i64
      }
    }

    // 5. LOCAL_PREF (code 5, flags 0x40, len 4)
    if (af & 16u64) != 0u64 {
      if p + 6usize < cap {
        out[p] = 64u8; out[p + 1usize] = ATTR_LOCAL_PREF; out[p + 2usize] = 4u8
        wr_u32_be(out, p + 3usize, meta[14usize] as u32)
        p = p + 7usize
      } else {
        return ERR_CAPACITY as i64
      }
    }

    // 8. COMMUNITY (code 8, flags 0xC0, len 4*nc)
    let cc: usize = meta[19usize] as usize
    if cc > 0usize {
      if cc > 32usize { return ERR_CAPACITY as i64 }
      let clen: usize = cc << 2usize
      if p + 3usize + clen > cap { return ERR_CAPACITY as i64 }
      if p + 2usize < cap {
        out[p] = 192u8; out[p + 1usize] = ATTR_COMMUNITY; out[p + 2usize] = clen as u8
      }
      p = p + 3usize
      if cc <= comms.len {
        for i in 0usize..cc {
          wr_u32_be(out, p, comms[i])
          p = p + 4usize
        }
      }
    }

    // 14. MP_REACH_NLRI IPv6 (code 14, flags 0x80)
    let n6_cnt: usize = meta[24usize] as usize
    if n6_cnt > 0usize {
      if n6_cnt > 64usize { return ERR_CAPACITY as i64 }
      if p + 24usize > cap { return ERR_CAPACITY as i64 }
      let lpos: usize = p + 2usize
      if p + 23usize < cap {
        out[p] = 128u8; out[p + 1usize] = ATTR_MP_REACH_NLRI
        wr_u16_be(out, p + 3usize, 2u16)
        out[p + 5usize] = 1u8
        out[p + 6usize] = 16u8
        wr_u64_be(out, p + 7usize, meta[25usize])
        wr_u64_be(out, p + 15usize, meta[26usize])
        out[p + 23usize] = 0u8
      }
      let mp_start: usize = p + 3usize
      p = p + 24usize
      if n6_cnt <= n6_hi.len && n6_cnt <= n6_lo.len && n6_cnt <= n6_p.len {
        for i in 0usize..n6_cnt {
          let np: i64 = encode_v6_prefix(n6_hi[i], n6_lo[i], n6_p[i], out, p, cap)
          if np < 0i64 { return np }
          p = np as usize
        }
      }
      if p - mp_start > 255usize { return ERR_CAPACITY as i64 }
      if lpos < cap { out[lpos] = (p - mp_start) as u8 }
    }

    // 15. MP_UNREACH_NLRI IPv6 (code 15, flags 0x80)
    let wd6_cnt: usize = meta[22usize] as usize
    if wd6_cnt > 0usize {
      if wd6_cnt > 64usize { return ERR_CAPACITY as i64 }
      if p + 6usize > cap { return ERR_CAPACITY as i64 }
      let lpos: usize = p + 2usize
      if p + 5usize < cap {
        out[p] = 128u8; out[p + 1usize] = ATTR_MP_UNREACH_NLRI
        wr_u16_be(out, p + 3usize, 2u16)
        out[p + 5usize] = 1u8
      }
      let mp_start: usize = p + 3usize
      p = p + 6usize
      if wd6_cnt <= wd6_hi.len && wd6_cnt <= wd6_lo.len && wd6_cnt <= wd6_p.len {
        for i in 0usize..wd6_cnt {
          let np: i64 = encode_v6_prefix(wd6_hi[i], wd6_lo[i], wd6_p[i], out, p, cap)
          if np < 0i64 { return np }
          p = np as usize
        }
      }
      if p - mp_start > 255usize { return ERR_CAPACITY as i64 }
      if lpos < cap { out[lpos] = (p - mp_start) as u8 }
    }

    // 35. OTC Only-To-Customer (RFC 9234, flags 0xC0, len 4)
    if (af & 32u64) != 0u64 {
      if p + 6usize < cap {
        out[p] = 192u8; out[p + 1usize] = ATTR_OTC; out[p + 2usize] = 4u8
        wr_u32_be(out, p + 3usize, meta[20usize] as u32)
        p = p + 7usize
      } else {
        return ERR_CAPACITY as i64
      }
    }

    wr_u16_be(out, pa_len_pos, (p - pa_start) as u16)

    // IPv4 NLRI
    let n4_cnt: usize = meta[23usize] as usize
    if n4_cnt > 64usize { return ERR_CAPACITY as i64 }
    if n4_cnt <= n4_a.len && n4_cnt <= n4_p.len {
      for i in 0usize..n4_cnt {
        let np: i64 = encode_v4_prefix(n4_a[i], n4_p[i], out, p, cap)
        if np < 0i64 { return np }
        p = np as usize
      }
    }

    let mlen: usize = p - off
    if mlen > 4096usize { return ERR_BAD_LENGTH as i64 }
    write_bgp_hdr(out, off, mlen, BGP_UPDATE)
    return mlen as i64
  }
  ERR_CAPACITY as i64
}

// ============================================================================
// 5. Security Engines: AS-Loop, Bogon ASN, Valley-Free Leak, Best-Path
// ============================================================================

fn is_bogon_asn(asn: u32) -> bool {
  if asn == 0u32 || asn == 23456u32 { return true }
  if asn >= 64496u32 && asn <= 65551u32 { return true }
  if asn >= 4200000000u32 { return true }
  false
}

fn has_bogon_asn(asns: &[u32], as_cnt: usize) -> bool {
  if as_cnt <= asns.len {
    for i in 0usize..as_cnt {
      if is_bogon_asn(asns[i]) { return true }
    }
  }
  false
}

fn has_as_loop(asns: &[u32], as_cnt: usize, local_asn: u32) -> bool {
  if as_cnt <= asns.len {
    for i in 0usize..as_cnt {
      if asns[i] == local_asn { return true }
    }
  }
  false
}

fn is_tier1_asn(asn: u32) -> bool {
  if asn > 6939u32 { return false }
  asn == 3356u32 || asn == 2914u32 || asn == 174u32 || asn == 701u32 ||
  asn == 1299u32 || asn == 3257u32 || asn == 3320u32 || asn == 6453u32 ||
  asn == 6762u32 || asn == 6939u32
}

// RFC 9234 OTC ingress check + Gao-Rexford Tier-1 valley violation check
fn is_route_leak(peer_role: u8, peer_asn: u32, has_otc: bool, otc_asn: u32, asns: &[u32], as_cnt: usize) -> bool {
  if has_otc {
    if peer_role == ROLE_CUSTOMER || peer_role == ROLE_RS_CLIENT {
      return true
    }
    if peer_role == ROLE_PEER && otc_asn != peer_asn {
      return true
    }
  }
  let mut state: u8 = 0u8
  if as_cnt <= asns.len {
    for i in 0usize..as_cnt {
      let t1: bool = is_tier1_asn(asns[i])
      if state == 0u8 {
        if t1 { state = 1u8 }
      } else if state == 1u8 {
        if !t1 { state = 2u8 }
      } else {
        if t1 { return true }
      }
    }
  }
  false
}

// Fused single-pass AS-loop + Bogon ASN + RFC 9234/Gao-Rexford leak check (bit0=loop, bit1=bogon, bit2=leak)
fn check_as_security(
  asns: &[u32], as_cnt: usize, local_asn: u32,
  peer_role: u8, peer_asn: u32, has_otc: bool, otc_asn: u32
) -> u8 {
  let mut bits: u8 = 0u8
  if has_otc {
    if peer_role == ROLE_CUSTOMER || peer_role == ROLE_RS_CLIENT {
      bits = bits | 4u8
    } else if peer_role == ROLE_PEER && otc_asn != peer_asn {
      bits = bits | 4u8
    }
  }
  let mut state: u8 = 0u8
  if as_cnt <= asns.len {
    for i in 0usize..as_cnt {
      let a: u32 = asns[i]
      if a == local_asn { bits = bits | 1u8 }
      if is_bogon_asn(a) { bits = bits | 2u8 }
      if (bits & 4u8) == 0u8 {
        let t1: bool = is_tier1_asn(a)
        if state == 0u8 {
          if t1 { state = 1u8 }
        } else if state == 1u8 {
          if !t1 { state = 2u8 }
        } else {
          if t1 { bits = bits | 4u8 }
        }
      }
    }
  }
  bits
}

// RFC 4271 Section 9.1.2.2 6-Step Best-Path Comparison (returns true if A strictly beats B)
fn best_path_beats(
  a_lpref: u32, a_aslen: u32, a_orig: u8, a_med: u32, a_nasn: u32, a_ebgp: bool, a_rid: u32, a_pip: u32,
  b_lpref: u32, b_aslen: u32, b_orig: u8, b_med: u32, b_nasn: u32, b_ebgp: bool, b_rid: u32, b_pip: u32
) -> bool {
  // 1. Highest LOCAL_PREF
  if a_lpref != b_lpref { return a_lpref > b_lpref }
  // 2. Shortest AS_PATH length
  if a_aslen != b_aslen { return a_aslen < b_aslen }
  // 3. Lowest ORIGIN (IGP=0 < EGP=1 < INCOMPLETE=2)
  if a_orig != b_orig { return a_orig < b_orig }
  // 4. Lowest MED (RFC 4271: compared when neighbor ASN matches)
  if a_nasn == b_nasn && a_med != b_med { return a_med < b_med }
  // 5. eBGP over iBGP
  if a_ebgp != b_ebgp { return a_ebgp }
  // 6. Lowest BGP Router-ID
  if a_rid != b_rid { return a_rid < b_rid }
  // Tie-break: lowest Peer IP
  a_pip < b_pip
}

// ============================================================================
// 6. IPv4 & IPv6 Packed Cache-Optimal Patricia / Radix Trie (LPM FIB + RPKI ROA)
//    IPv4 node (stride 4 u32 = 16 B, 4 nodes/cacheline):
//      [0]=key, [1]=(plen<<25)|(has_val<<24)|left24, [2]=right24, [3]=val
//    IPv6 node (stride 4 u64 = 32 B, 2 nodes/cacheline):
//      [0]=key_hi, [1]=key_lo, [2]=(left<<32)|right, [3]=(val<<32)|(has_val<<8)|plen
//    ROA entry (1 u64 = 8 B):
//      (asn<<32)|(max_len<<24)|next24
// ============================================================================

fn pat4_init(pat: &mut [u32], n_nodes: &mut [usize]) -> () {
  if pat.len >= 4usize && n_nodes.len >= 1usize {
    pat[0usize] = 0u32
    pat[1usize] = NONE24
    pat[2usize] = NONE24
    pat[3usize] = NONE_U32
    n_nodes[0usize] = 1usize
  }
}

fn pat4_insert(
  ins_addr: u32, ins_plen: u8, ins_val: u32, is_roa_list: bool,
  pat: &mut [u32], roa: &mut [u64],
  n_nodes: &mut [usize], max_nodes: usize
) -> i32 {
  let n: usize = pat.len
  let rn: usize = roa.len
  if n_nodes.len < 1usize || n < 4usize { return ERR_CAPACITY }
  let mk: u32 = ins_addr & mask_v4(ins_plen)
  let iv_u: usize = ins_val as usize

  if ins_plen == 0u8 {
    let m0: u32 = pat[1usize]
    if is_roa_list {
      let old_v: u32 = if (m0 & 16777216u32) != 0u32 { pat[3usize] & NONE24 } else { NONE24 }
      if iv_u < rn {
        roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (old_v as u64)
      }
    }
    pat[1usize] = m0 | 16777216u32
    pat[3usize] = ins_val
    return OK
  }

  let mut cur: usize = 0usize
  let mut guard: usize = 0usize
  while guard < 64usize {
    guard = guard + 1usize
    let cbase: usize = cur << 2usize
    if cbase + 3usize >= n { return ERR_CAPACITY }
    let cm: u32 = pat[cbase + 1usize]
    let c_plen: u8 = (cm >> 25u32) as u8
    let b: u32 = (mk >> ((31u32 - (c_plen as u32)) & 31u32)) & 1u32
    let child_u: u32 = if b == 0u32 { cm & NONE24 } else { pat[cbase + 2usize] }

    if child_u == NONE24 {
      let nn: usize = n_nodes[0usize]
      if nn >= max_nodes { return ERR_CAPACITY }
      let nbase: usize = nn << 2usize
      if nbase + 3usize >= n { return ERR_CAPACITY }
      n_nodes[0usize] = nn + 1usize
      pat[nbase] = mk
      pat[nbase + 1usize] = ((ins_plen as u32) << 25u32) | 16777216u32 | NONE24
      pat[nbase + 2usize] = NONE24
      pat[nbase + 3usize] = ins_val
      if is_roa_list {
        if iv_u < rn {
          roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (NONE24 as u64)
        }
      }
      if b == 0u32 {
        pat[cbase + 1usize] = (cm & 4278190080u32) | (nn as u32)
      } else {
        pat[cbase + 2usize] = nn as u32
      }
      return OK
    }

    let ch: usize = child_u as usize
    let chbase: usize = ch << 2usize
    if chbase + 3usize >= n { return ERR_CAPACITY }
    let ch_key: u32 = pat[chbase]
    let ch_m: u32 = pat[chbase + 1usize]
    let cplen: u8 = (ch_m >> 25u32) as u8
    let min_l: u8 = if ins_plen < cplen { ins_plen } else { cplen }
    let com: u8 = lcp_v4(mk, ch_key, min_l)

    if com == cplen {
      if ins_plen == cplen {
        if is_roa_list {
          let old_v: u32 = if (ch_m & 16777216u32) != 0u32 { pat[chbase + 3usize] & NONE24 } else { NONE24 }
          if iv_u < rn {
            roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (old_v as u64)
          }
        }
        pat[chbase + 1usize] = ch_m | 16777216u32
        pat[chbase + 3usize] = ins_val
        return OK
      }
      cur = ch
      continue
    }

    if com == ins_plen {
      let nn: usize = n_nodes[0usize]
      if nn >= max_nodes { return ERR_CAPACITY }
      let nbase: usize = nn << 2usize
      if nbase + 3usize >= n { return ERR_CAPACITY }
      n_nodes[0usize] = nn + 1usize
      let cb: u32 = (ch_key >> ((31u32 - (ins_plen as u32)) & 31u32)) & 1u32
      pat[nbase] = mk
      if cb == 0u32 {
        pat[nbase + 1usize] = ((ins_plen as u32) << 25u32) | 16777216u32 | child_u
        pat[nbase + 2usize] = NONE24
      } else {
        pat[nbase + 1usize] = ((ins_plen as u32) << 25u32) | 16777216u32 | NONE24
        pat[nbase + 2usize] = child_u
      }
      pat[nbase + 3usize] = ins_val
      if is_roa_list {
        if iv_u < rn {
          roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (NONE24 as u64)
        }
      }
      if b == 0u32 {
        pat[cbase + 1usize] = (cm & 4278190080u32) | (nn as u32)
      } else {
        pat[cbase + 2usize] = nn as u32
      }
      return OK
    }

    let sp: usize = n_nodes[0usize]
    if sp + 2usize > max_nodes { return ERR_CAPACITY }
    let lf: usize = sp + 1usize
    let spbase: usize = sp << 2usize
    let lfbase: usize = lf << 2usize
    if spbase + 3usize >= n || lfbase + 3usize >= n { return ERR_CAPACITY }
    n_nodes[0usize] = sp + 2usize

    let cb: u32 = (ch_key >> ((31u32 - (com as u32)) & 31u32)) & 1u32
    pat[spbase] = mk & mask_v4(com)
    if cb == 0u32 {
      pat[spbase + 1usize] = ((com as u32) << 25u32) | child_u
      pat[spbase + 2usize] = lf as u32
    } else {
      pat[spbase + 1usize] = ((com as u32) << 25u32) | (lf as u32)
      pat[spbase + 2usize] = child_u
    }
    pat[spbase + 3usize] = NONE_U32

    pat[lfbase] = mk
    pat[lfbase + 1usize] = ((ins_plen as u32) << 25u32) | 16777216u32 | NONE24
    pat[lfbase + 2usize] = NONE24
    pat[lfbase + 3usize] = ins_val
    if is_roa_list {
      if iv_u < rn {
        roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (NONE24 as u64)
      }
    }
    if b == 0u32 {
      pat[cbase + 1usize] = (cm & 4278190080u32) | (sp as u32)
    } else {
      pat[cbase + 2usize] = sp as u32
    }
    return OK
  }
  ERR_CAPACITY
}

// IPv4 Patricia Longest-Prefix Match Lookup. Returns NONE_U32 if no match.
fn pat4_lpm(addr: u32, pat: &[u32], out_plen: &mut [u8]) -> u32 {
  let n: usize = pat.len
  let mut cur: u32 = 0u32
  let mut best: u32 = NONE_U32
  let mut bplen: u8 = 0u8
  while cur != NONE24 {
    let base: usize = (cur as usize) << 2usize
    if base + 3usize < n {
      let k: u32 = pat[base]
      let m: u32 = pat[base + 1usize]
      let cp: u8 = (m >> 25u32) as u8
      if ((addr ^ k) & mask_v4(cp)) != 0u32 { break }
      if (m & 16777216u32) != 0u32 {
        best = pat[base + 3usize]
        bplen = cp
      }
      if cp >= 32u8 { break }
      let b: u32 = (addr >> ((31u32 - (cp as u32)) & 31u32)) & 1u32
      cur = if b == 0u32 { m & NONE24 } else { pat[base + 2usize] }
    } else {
      break
    }
  }
  if out_plen.len >= 1usize { out_plen[0usize] = bplen }
  best
}

// IPv4 RPKI ROV via Packed Patricia Trie (RFC 6811 exact)
fn pat4_rov(
  prefix: u32, p_len: u8, origin_asn: u32, origin_is_set: bool,
  pat: &[u32], roa: &[u64]
) -> u8 {
  if p_len > 32u8 { return ROV_NOT_FOUND }
  let n: usize = pat.len
  let rn: usize = roa.len
  let mk: u32 = prefix & mask_v4(p_len)
  let mut cur: u32 = 0u32
  let mut saw_cover: bool = false
  let mut saw_asn: bool = false
  while cur != NONE24 {
    let base: usize = (cur as usize) << 2usize
    if base + 3usize < n {
      let k: u32 = pat[base]
      let m: u32 = pat[base + 1usize]
      let cp: u8 = (m >> 25u32) as u8
      if cp > p_len { break }
      if ((mk ^ k) & mask_v4(cp)) != 0u32 { break }
      if (m & 16777216u32) != 0u32 {
        let mut ridx: u32 = pat[base + 3usize] & NONE24
        while ridx != NONE24 {
          let ri: usize = ridx as usize
          if ri < rn {
            saw_cover = true
            let rv: u64 = roa[ri]
            let rasn: u32 = (rv >> 32u64) as u32
            if !origin_is_set && rasn != 0u32 && rasn == origin_asn {
              saw_asn = true
              let rml: u8 = ((rv >> 24u64) & 255u64) as u8
              if p_len <= rml { return ROV_VALID }
            }
            ridx = (rv as u32) & NONE24
          } else {
            break
          }
        }
      }
      if cp >= p_len { break }
      let b: u32 = (mk >> ((31u32 - (cp as u32)) & 31u32)) & 1u32
      cur = if b == 0u32 { m & NONE24 } else { pat[base + 2usize] }
    } else {
      break
    }
  }
  if !saw_cover { return ROV_NOT_FOUND }
  if saw_asn { return ROV_INVALID_LENGTH }
  ROV_INVALID_ASN
}

// IPv6 Packed Patricia Trie (stride 4 u64 = 32 B/node)
fn pat6_init(pat: &mut [u64], n_nodes: &mut [usize]) -> () {
  if pat.len >= 4usize && n_nodes.len >= 1usize {
    pat[0usize] = 0u64
    pat[1usize] = 0u64
    pat[2usize] = 18446744073709551615u64 // (NONE_U32 << 32) | NONE_U32
    pat[3usize] = (NONE_U32 as u64) << 32u64
    n_nodes[0usize] = 1usize
  }
}

fn pat6_insert(
  ins_hi: u64, ins_lo: u64, ins_plen: u8, ins_val: u32, is_roa_list: bool,
  pat: &mut [u64], roa: &mut [u64],
  n_nodes: &mut [usize], max_nodes: usize
) -> i32 {
  let n: usize = pat.len
  let rn: usize = roa.len
  if n_nodes.len < 1usize || n < 4usize { return ERR_CAPACITY }
  let mhi: u64 = ins_hi & mask_v6_hi(ins_plen)
  let mlo: u64 = ins_lo & mask_v6_lo(ins_plen)
  let iv_u: usize = ins_val as usize

  if ins_plen == 0u8 {
    let v0: u64 = pat[3usize]
    if is_roa_list {
      let old_v: u32 = if (v0 & 256u64) != 0u64 { ((v0 >> 32u64) as u32) & NONE24 } else { NONE24 }
      if iv_u < rn {
        roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (old_v as u64)
      }
    }
    pat[3usize] = ((ins_val as u64) << 32u64) | 256u64 | (v0 & 255u64)
    return OK
  }

  let mut cur: usize = 0usize
  let mut guard: usize = 0usize
  while guard < 160usize {
    guard = guard + 1usize
    let cbase: usize = cur << 2usize
    if cbase + 3usize >= n { return ERR_CAPACITY }
    let cv: u64 = pat[cbase + 3usize]
    let c_plen: u8 = (cv & 255u64) as u8
    let b: usize = bit_v6(mhi, mlo, c_plen)
    let lr: u64 = pat[cbase + 2usize]
    let child_u: u32 = if b == 0usize { (lr >> 32u64) as u32 } else { (lr & 4294967295u64) as u32 }

    if child_u == NONE_U32 {
      let nn: usize = n_nodes[0usize]
      if nn >= max_nodes { return ERR_CAPACITY }
      let nbase: usize = nn << 2usize
      if nbase + 3usize >= n { return ERR_CAPACITY }
      n_nodes[0usize] = nn + 1usize
      pat[nbase] = mhi
      pat[nbase + 1usize] = mlo
      pat[nbase + 2usize] = 18446744073709551615u64
      pat[nbase + 3usize] = ((ins_val as u64) << 32u64) | 256u64 | (ins_plen as u64)
      if is_roa_list {
        if iv_u < rn {
          roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (NONE24 as u64)
        }
      }
      if b == 0usize {
        pat[cbase + 2usize] = ((nn as u64) << 32u64) | (lr & 4294967295u64)
      } else {
        pat[cbase + 2usize] = (lr & 18446744069414584320u64) | (nn as u64)
      }
      return OK
    }

    let ch: usize = child_u as usize
    let chbase: usize = ch << 2usize
    if chbase + 3usize >= n { return ERR_CAPACITY }
    let ch_hi: u64 = pat[chbase]
    let ch_lo: u64 = pat[chbase + 1usize]
    let ch_v: u64 = pat[chbase + 3usize]
    let cplen: u8 = (ch_v & 255u64) as u8
    let min_l: u8 = if ins_plen < cplen { ins_plen } else { cplen }
    let com: u8 = lcp_v6(mhi, mlo, ch_hi, ch_lo, min_l)

    if com == cplen {
      if ins_plen == cplen {
        if is_roa_list {
          let old_v: u32 = if (ch_v & 256u64) != 0u64 { ((ch_v >> 32u64) as u32) & NONE24 } else { NONE24 }
          if iv_u < rn {
            roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (old_v as u64)
          }
        }
        pat[chbase + 3usize] = ((ins_val as u64) << 32u64) | 256u64 | (cplen as u64)
        return OK
      }
      cur = ch
      continue
    }

    if com == ins_plen {
      let nn: usize = n_nodes[0usize]
      if nn >= max_nodes { return ERR_CAPACITY }
      let nbase: usize = nn << 2usize
      if nbase + 3usize >= n { return ERR_CAPACITY }
      n_nodes[0usize] = nn + 1usize
      let cb: usize = bit_v6(ch_hi, ch_lo, ins_plen)
      pat[nbase] = mhi
      pat[nbase + 1usize] = mlo
      pat[nbase + 2usize] = if cb == 0usize {
        ((child_u as u64) << 32u64) | (NONE_U32 as u64)
      } else {
        ((NONE_U32 as u64) << 32u64) | (child_u as u64)
      }
      pat[nbase + 3usize] = ((ins_val as u64) << 32u64) | 256u64 | (ins_plen as u64)
      if is_roa_list {
        if iv_u < rn {
          roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (NONE24 as u64)
        }
      }
      if b == 0usize {
        pat[cbase + 2usize] = ((nn as u64) << 32u64) | (lr & 4294967295u64)
      } else {
        pat[cbase + 2usize] = (lr & 18446744069414584320u64) | (nn as u64)
      }
      return OK
    }

    let sp: usize = n_nodes[0usize]
    if sp + 2usize > max_nodes { return ERR_CAPACITY }
    let lf: usize = sp + 1usize
    let spbase: usize = sp << 2usize
    let lfbase: usize = lf << 2usize
    if spbase + 3usize >= n || lfbase + 3usize >= n { return ERR_CAPACITY }
    n_nodes[0usize] = sp + 2usize

    let cb: usize = bit_v6(ch_hi, ch_lo, com)
    pat[spbase] = mhi & mask_v6_hi(com)
    pat[spbase + 1usize] = mlo & mask_v6_lo(com)
    pat[spbase + 2usize] = if cb == 0usize {
      ((child_u as u64) << 32u64) | (lf as u64)
    } else {
      ((lf as u64) << 32u64) | (child_u as u64)
    }
    pat[spbase + 3usize] = ((NONE_U32 as u64) << 32u64) | (com as u64)

    pat[lfbase] = mhi
    pat[lfbase + 1usize] = mlo
    pat[lfbase + 2usize] = 18446744073709551615u64
    pat[lfbase + 3usize] = ((ins_val as u64) << 32u64) | 256u64 | (ins_plen as u64)
    if is_roa_list {
      if iv_u < rn {
        roa[iv_u] = (roa[iv_u] & 18446744073692774400u64) | (NONE24 as u64)
      }
    }
    if b == 0usize {
      pat[cbase + 2usize] = ((sp as u64) << 32u64) | (lr & 4294967295u64)
    } else {
      pat[cbase + 2usize] = (lr & 18446744069414584320u64) | (sp as u64)
    }
    return OK
  }
  ERR_CAPACITY
}

fn pat6_lpm(hi: u64, lo: u64, pat: &[u64], out_plen: &mut [u8]) -> u32 {
  let n: usize = pat.len
  let mut cur: u32 = 0u32
  let mut best: u32 = NONE_U32
  let mut bplen: u8 = 0u8
  while cur != NONE_U32 {
    let base: usize = (cur as usize) << 2usize
    if base + 3usize < n {
      let khi: u64 = pat[base]
      let klo: u64 = pat[base + 1usize]
      let v: u64 = pat[base + 3usize]
      let cp: u8 = (v & 255u64) as u8
      if (((hi ^ khi) & mask_v6_hi(cp)) != 0u64) ||
         (((lo ^ klo) & mask_v6_lo(cp)) != 0u64) { break }
      if (v & 256u64) != 0u64 {
        best = (v >> 32u64) as u32
        bplen = cp
      }
      if cp >= 128u8 { break }
      let b: usize = bit_v6(hi, lo, cp)
      let lr: u64 = pat[base + 2usize]
      cur = if b == 0usize { (lr >> 32u64) as u32 } else { (lr & 4294967295u64) as u32 }
    } else {
      break
    }
  }
  if out_plen.len >= 1usize { out_plen[0usize] = bplen }
  best
}

fn pat6_rov(
  hi: u64, lo: u64, p_len: u8, origin_asn: u32, origin_is_set: bool,
  pat: &[u64], roa: &[u64]
) -> u8 {
  let n: usize = pat.len
  let rn: usize = roa.len
  let mhi: u64 = hi & mask_v6_hi(p_len)
  let mlo: u64 = lo & mask_v6_lo(p_len)
  let mut cur: u32 = 0u32
  let mut saw_cover: bool = false
  let mut saw_asn: bool = false
  while cur != NONE_U32 {
    let base: usize = (cur as usize) << 2usize
    if base + 3usize < n {
      let khi: u64 = pat[base]
      let klo: u64 = pat[base + 1usize]
      let v: u64 = pat[base + 3usize]
      let cp: u8 = (v & 255u64) as u8
      if cp > p_len { break }
      if (((mhi ^ khi) & mask_v6_hi(cp)) != 0u64) ||
         (((mlo ^ klo) & mask_v6_lo(cp)) != 0u64) { break }
      if (v & 256u64) != 0u64 {
        let mut ridx: u32 = ((v >> 32u64) as u32) & NONE24
        while ridx != NONE24 {
          let ri: usize = ridx as usize
          if ri < rn {
            saw_cover = true
            let rv: u64 = roa[ri]
            let rasn: u32 = (rv >> 32u64) as u32
            if !origin_is_set && rasn != 0u32 && rasn == origin_asn {
              saw_asn = true
              let rml: u8 = ((rv >> 24u64) & 255u64) as u8
              if p_len <= rml { return ROV_VALID }
            }
            ridx = (rv as u32) & NONE24
          } else {
            break
          }
        }
      }
      if cp >= p_len || cp >= 128u8 { break }
      let b: usize = bit_v6(mhi, mlo, cp)
      let lr: u64 = pat[base + 2usize]
      cur = if b == 0usize { (lr >> 32u64) as u32 } else { (lr & 4294967295u64) as u32 }
    } else {
      break
    }
  }
  if !saw_cover { return ROV_NOT_FOUND }
  if saw_asn { return ROV_INVALID_LENGTH }
  ROV_INVALID_ASN
}

// ============================================================================
// 7. ROA / VRP Text Table Parser (Strict Fail-Closed)
// ============================================================================

fn parse_roa_text(
  src: &[u8], slen: usize,
  v4_pat: &mut [u32], v4_nn: &mut [usize], v4_max_n: usize,
  r4_roa: &mut [u64], r4_cnt: &mut [usize], r4_cap: usize,
  v6_pat: &mut [u64], v6_nn: &mut [usize], v6_max_n: usize,
  r6_roa: &mut [u64], r6_cnt: &mut [usize], r6_cap: usize
) -> i32 {
  if slen > src.len || r4_cnt.len < 1usize || r6_cnt.len < 1usize { return ERR_CAPACITY }
  for i in 0usize..slen {
    if src[i] == 0u8 { return ERR_NUL_BYTE }
  }
  region pr {
    let mut ip4 = alloc<u32>(1usize) in pr
    let mut ip6_hi = alloc<u64>(1usize) in pr
    let mut ip6_lo = alloc<u64>(1usize) in pr
    let mut pos: usize = 0usize
    while pos < slen {
      let mut lend: usize = pos
      while lend < slen {
        if src[lend] == 10u8 { break }
        lend = lend + 1usize
      }
      let mut lstart: usize = pos
      let mut le: usize = lend
      if le > lstart {
        if le - 1usize < slen {
          if src[le - 1usize] == 13u8 { le = le - 1usize }
        }
      }
      while lstart < le {
        let ch: u8 = src[lstart]
        if ch == 32u8 || ch == 9u8 { lstart = lstart + 1usize } else { break }
      }
      while le > lstart {
        if le - 1usize < slen {
          let ch: u8 = src[le - 1usize]
          if ch == 32u8 || ch == 9u8 { le = le - 1usize } else { break }
        } else { break }
      }
      pos = if lend < slen { lend + 1usize } else { slen }
      if lstart == le { continue }
      if lstart < slen {
        if src[lstart] == 35u8 { continue }
      }

      let t1s: usize = lstart
      let mut q: usize = lstart
      while q < le {
        let ch: u8 = src[q]
        if ch == 32u8 || ch == 9u8 || ch == 44u8 { break }
        q = q + 1usize
      }
      let t1e: usize = q
      while q < le {
        let ch: u8 = src[q]
        if ch == 32u8 || ch == 9u8 || ch == 44u8 { q = q + 1usize } else { break }
      }
      let t2s: usize = q
      while q < le {
        let ch: u8 = src[q]
        if ch == 32u8 || ch == 9u8 || ch == 44u8 { break }
        q = q + 1usize
      }
      let t2e: usize = q
      while q < le {
        let ch: u8 = src[q]
        if ch == 32u8 || ch == 9u8 || ch == 44u8 { q = q + 1usize } else { break }
      }
      let t3s: usize = q
      while q < le {
        let ch: u8 = src[q]
        if ch == 32u8 || ch == 9u8 || ch == 44u8 { break }
        q = q + 1usize
      }
      let t3e: usize = q
      while q < le {
        let ch: u8 = src[q]
        if ch == 32u8 || ch == 9u8 { q = q + 1usize } else { break }
      }
      if t1s == t1e || t2s == t2e || t3s == t3e { return ERR_BAD_ROA }
      if q < le {
        if src[q] != 35u8 { return ERR_BAD_ROA }
      }

      let mut slash: usize = t1e
      let mut is_v6: bool = false
      let mut k: usize = t1s
      while k < t1e {
        let ch: u8 = src[k]
        if ch == 47u8 { slash = k; break }
        if ch == 58u8 { is_v6 = true }
        k = k + 1usize
      }
      if slash == t1e || slash == t1s || slash + 1usize == t1e { return ERR_BAD_ROA }

      let plen_i: i64 = parse_u64_ascii(src, slash + 1usize, t1e)
      let ml_i: i64 = parse_u64_ascii(src, t2s, t2e)
      let mut asn_s: usize = t3s
      if t3s + 2usize < t3e {
        let c0: u8 = src[t3s]
        let c1: u8 = src[t3s + 1usize]
        if (c0 == 65u8 || c0 == 97u8) && (c1 == 83u8 || c1 == 115u8) {
          asn_s = t3s + 2usize
        }
      }
      let asn_i: i64 = parse_u64_ascii(src, asn_s, t3e)
      if plen_i < 0i64 || ml_i < 0i64 || asn_i < 0i64 || asn_i > 4294967295i64 { return ERR_BAD_ROA }

      if !is_v6 {
        if plen_i > 32i64 || ml_i > 32i64 || ml_i < plen_i { return ERR_BAD_ROA }
        if !parse_ipv4_text(src, t1s, slash, ip4) { return ERR_BAD_ROA }
        let idx: usize = r4_cnt[0usize]
        if idx >= r4_cap || idx >= r4_roa.len { return ERR_CAPACITY }
        r4_cnt[0usize] = idx + 1usize
        r4_roa[idx] = ((asn_i as u64) << 32u64) | ((ml_i as u64) << 24u64) | (NONE24 as u64)
        let rc: i32 = pat4_insert(ip4[0usize], plen_i as u8, idx as u32, true, v4_pat, r4_roa, v4_nn, v4_max_n)
        if rc != OK { return rc }
      } else {
        if plen_i > 128i64 || ml_i > 128i64 || ml_i < plen_i { return ERR_BAD_ROA }
        if !parse_ipv6_text(src, t1s, slash, ip6_hi, ip6_lo) { return ERR_BAD_ROA }
        let idx: usize = r6_cnt[0usize]
        if idx >= r6_cap || idx >= r6_roa.len { return ERR_CAPACITY }
        r6_cnt[0usize] = idx + 1usize
        r6_roa[idx] = ((asn_i as u64) << 32u64) | ((ml_i as u64) << 24u64) | (NONE24 as u64)
        let rc: i32 = pat6_insert(ip6_hi[0usize], ip6_lo[0usize], plen_i as u8, idx as u32, true, v6_pat, r6_roa, v6_nn, v6_max_n)
        if rc != OK { return rc }
      }
    }
    OK
  }
}

// ============================================================================
// 8. Deterministic 500,000-UPDATE Benchmark Corpus & Pure-Phase Shard Worker
// ============================================================================

fn build_bench_roa_tables(
  v4_pat: &mut [u32], v4_nn: &mut [usize], v4_max_n: usize, r4_roa: &mut [u64],
  v6_pat: &mut [u64], v6_nn: &mut [usize], v6_max_n: usize, r6_roa: &mut [u64]
) -> i32 {
  if r4_roa.len < 2048usize || r6_roa.len < 1024usize { return ERR_CAPACITY }
  pat4_init(v4_pat, v4_nn)
  pat6_init(v6_pat, v6_nn)

  for i in 0usize..2048usize {
    let b1: u32 = 198u32 + ((i as u32) >> 8u32)
    let b2: u32 = (i as u32) & 255u32
    let pfx: u32 = (b1 << 24u32) | (b2 << 16u32)
    let asn: u32 = if (i & 31usize) == 31usize { 0u32 } else { 30000u32 + (i as u32) }
    r4_roa[i] = ((asn as u64) << 32u64) | (22u64 << 24u64) | (NONE24 as u64)
    let rc: i32 = pat4_insert(pfx, 20u8, i as u32, true, v4_pat, r4_roa, v4_nn, v4_max_n)
    if rc != OK { return rc }
  }

  for i in 0usize..1024usize {
    let hi: u64 = (2306139568115548160u64) | ((i as u64) << 16u64)
    let asn: u32 = if (i & 31usize) == 31usize { 0u32 } else { 40000u32 + (i as u32) }
    r6_roa[i] = ((asn as u64) << 32u64) | (48u64 << 24u64) | (NONE24 as u64)
    let rc: i32 = pat6_insert(hi, 0u64, 44u8, i as u32, true, v6_pat, r6_roa, v6_nn, v6_max_n)
    if rc != OK { return rc }
  }
  OK
}

// Fast 6-argument pure-Phase BGP-4 UPDATE decoder (full RFC 4271/4760/6793/9234 validation,
// zero stack-arg spills, zero checked BCEs, zero shift traps).
// nlri[0]=n4_a0, nlri[1]=n4_p0, nlri[2]=n6_hi0, nlri[3]=n6_lo0, nlri[4]=n6_p0
fn bgp_decode_update_fast(
  buf: &[u8], off: usize, limit: usize,
  meta: &mut [u64], asns: &mut [u32], nlri: &mut [u64]
) -> i32 {
  if meta.len >= 32usize && asns.len >= 64usize && nlri.len >= 8usize && limit <= buf.len {
    if off + 22usize >= limit { return ERR_TRUNCATED }
    if rd_u64_be(buf, off) != 18446744073709551615u64 ||
       rd_u64_be(buf, off + 8usize) != 18446744073709551615u64 {
      return ERR_BAD_MARKER
    }
    let mlen: usize = rd_u16_be(buf, off + 16usize) as usize
    let mut mtype: u8 = 0u8
    if off + 18usize < limit { mtype = buf[off + 18usize] }
    if mlen < 23usize || mlen > 4096usize { return ERR_BAD_LENGTH }
    if mtype != BGP_UPDATE { return ERR_BAD_TYPE }
    let end: usize = off + mlen
    if end > limit || end > buf.len { return ERR_TRUNCATED }

    let wd_len: usize = rd_u16_be(buf, off + 19usize) as usize
    let wd_start: usize = off + 21usize
    if wd_start + wd_len + 2usize > end { return ERR_TRUNCATED }
    let wd_end: usize = wd_start + wd_len

    // Validate withdrawn IPv4 prefixes
    let mut pos: usize = wd_start
    let mut wd4_cnt: usize = 0usize
    if wd_end <= buf.len {
      while pos < wd_end {
        if wd4_cnt >= 64usize { return ERR_CAPACITY }
        let plen: u8 = buf[pos]
        if plen > 32u8 { return ERR_BAD_PREFIX_LEN }
        let nb: usize = ((plen as usize) + 7usize) >> 3usize
        if pos + nb >= wd_end { return ERR_TRUNCATED }
        pos = pos + 1usize + nb
        wd4_cnt = wd4_cnt + 1usize
      }
    }

    let pa_len: usize = rd_u16_be(buf, wd_end) as usize
    let pa_start: usize = wd_end + 2usize
    if pa_start + pa_len > end { return ERR_TRUNCATED }
    let pa_end: usize = pa_start + pa_len

    let mut seen0: u64 = 0u64
    let mut seen1: u64 = 0u64
    let mut seen2: u64 = 0u64
    let mut seen3: u64 = 0u64
    let mut aflags: u64 = 0u64
    let mut as_cnt: usize = 0usize
    let mut as_path_len: u64 = 0u64
    let mut n4_cnt: usize = 0usize
    let mut n6_cnt: usize = 0usize
    let mut m_origin: u64 = 0u64
    let mut m_nh4: u64 = 0u64
    let mut m_med: u64 = 0u64
    let mut m_lp: u64 = 100u64
    let mut m_orig_asn: u64 = 0u64
    let mut m_neigh_asn: u64 = 0u64
    let mut m_otc: u64 = 0u64
    let mut m_nh6_lo: u64 = 0u64

    pos = pa_start
    if pa_end <= buf.len {
      while pos < pa_end {
        if pos + 2usize >= pa_end { return ERR_TRUNCATED }
        let mut fl: u8 = 0u8
        let mut code: u8 = 0u8
        let mut len_b: u8 = 0u8
        if pos + 2usize < pa_end {
          fl = buf[pos]
          code = buf[pos + 1usize]
          len_b = buf[pos + 2usize]
        }
        if (fl & 15u8) != 0u8 { return ERR_BAD_ATTR_FLAGS }
        if (fl & 128u8) != 0u8 && (fl & 64u8) == 0u8 && (fl & 32u8) != 0u8 {
          return ERR_BAD_ATTR_FLAGS
        }
        let bitm: u64 = 1u64 << (((code as u64) & 63u64))
        if code < 64u8 {
          if (seen0 & bitm) != 0u64 { return ERR_DUP_ATTR }
          seen0 = seen0 | bitm
        } else {
          let bucket: u8 = code >> 6u8
          if bucket == 1u8 {
            if (seen1 & bitm) != 0u64 { return ERR_DUP_ATTR }
            seen1 = seen1 | bitm
          } else if bucket == 2u8 {
            if (seen2 & bitm) != 0u64 { return ERR_DUP_ATTR }
            seen2 = seen2 | bitm
          } else {
            if (seen3 & bitm) != 0u64 { return ERR_DUP_ATTR }
            seen3 = seen3 | bitm
          }
        }

        let mut alen: usize = len_b as usize
        let mut vpos: usize = pos + 3usize
        if (fl & 16u8) != 0u8 {
          if pos + 4usize > pa_end { return ERR_TRUNCATED }
          alen = rd_u16_be(buf, pos + 2usize) as usize
          vpos = pos + 4usize
        }
        if vpos + alen > pa_end { return ERR_TRUNCATED }
        let vend: usize = vpos + alen
        let ot_bits: u8 = fl & 192u8

        if code == ATTR_ORIGIN {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 1usize { return ERR_BAD_ATTR_VAL }
          let mut ov: u8 = 3u8
          if vpos < pa_end { ov = buf[vpos] }
          if ov > 2u8 { return ERR_BAD_ATTR_VAL }
          m_origin = ov as u64
          aflags = aflags | 1u64
        } else if code == ATTR_AS_PATH {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          aflags = aflags | 2u64
          let mut q: usize = vpos
          let mut first_seq_seen: bool = false
          if vend <= buf.len {
            while q < vend {
              if q + 1usize >= vend { return ERR_BAD_AS_PATH }
              let mut stype: u8 = 0u8
              let mut scnt: usize = 0usize
              if q + 1usize < vend {
                stype = buf[q]
                scnt = buf[q + 1usize] as usize
              }
              if (stype != 1u8 && stype != 2u8) || scnt == 0usize { return ERR_BAD_AS_PATH }
              q = q + 2usize
              if q + (scnt << 2usize) > vend { return ERR_BAD_AS_PATH }
              if stype == 2u8 { as_path_len = as_path_len + (scnt as u64) }
              else { as_path_len = as_path_len + 1u64 }
              let mut last_asn: u32 = 0u32
              for ai in 0usize..scnt {
                if as_cnt < 64usize {
                  let aval: u32 = rd_u32_be(buf, q + (ai << 2usize))
                  asns[as_cnt] = aval
                  as_cnt = as_cnt + 1usize
                  if stype == 2u8 && !first_seq_seen && ai == 0usize {
                    m_neigh_asn = aval as u64
                    first_seq_seen = true
                  }
                  last_asn = aval
                } else {
                  return ERR_CAPACITY
                }
              }
              if stype == 2u8 {
                m_orig_asn = last_asn as u64
                aflags = aflags & (18446744073709551615u64 ^ 64u64)
              } else {
                m_orig_asn = 0u64
                aflags = aflags | 64u64
              }
              q = q + (scnt << 2usize)
            }
          }
        } else if code == ATTR_NEXT_HOP {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 4usize { return ERR_BAD_ATTR_VAL }
          m_nh4 = rd_u32_be(buf, vpos) as u64
          aflags = aflags | 4u64
        } else if code == ATTR_MED {
          if ot_bits != 128u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 4usize { return ERR_BAD_ATTR_VAL }
          m_med = rd_u32_be(buf, vpos) as u64
          aflags = aflags | 8u64
        } else if code == ATTR_LOCAL_PREF {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 4usize { return ERR_BAD_ATTR_VAL }
          m_lp = rd_u32_be(buf, vpos) as u64
          aflags = aflags | 16u64
        } else if code == ATTR_COMMUNITY {
          if ot_bits != 192u8 { return ERR_BAD_ATTR_FLAGS }
          if (alen & 3usize) != 0usize { return ERR_BAD_ATTR_VAL }
          if (alen >> 2usize) > 32usize { return ERR_CAPACITY }
        } else if code == ATTR_OTC {
          if ot_bits != 192u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 4usize { return ERR_BAD_ATTR_VAL }
          m_otc = rd_u32_be(buf, vpos) as u64
          aflags = aflags | 32u64
        } else if code == ATTR_MP_REACH_NLRI {
          if ot_bits != 128u8 { return ERR_BAD_ATTR_FLAGS }
          if alen < 5usize { return ERR_TRUNCATED }
          let afi: u16 = rd_u16_be(buf, vpos)
          let mut safi: u8 = 0u8
          let mut nh_len: usize = 0usize
          if vpos + 3usize < pa_end {
            safi = buf[vpos + 2usize]
            nh_len = buf[vpos + 3usize] as usize
          }
          let res_pos: usize = vpos + 4usize + nh_len
          if res_pos >= vend { return ERR_TRUNCATED }
          if res_pos < pa_end {
            if buf[res_pos] != 0u8 { return ERR_BAD_ATTR_VAL }
          }
          let mut nq: usize = res_pos + 1usize
          if afi == 2u16 && safi == 1u8 {
            if nh_len != 16usize && nh_len != 32usize { return ERR_BAD_ATTR_VAL }
            m_nh6_lo = rd_u64_be(buf, vpos + 12usize)
            if vend <= buf.len {
              while nq < vend {
                if n6_cnt >= 64usize { return ERR_CAPACITY }
                let plen: u8 = buf[nq]
                if plen > 128u8 { return ERR_BAD_PREFIX_LEN }
                let nb: usize = ((plen as usize) + 7usize) >> 3usize
                let pbase: usize = nq + 1usize
                if pbase + nb > vend { return ERR_TRUNCATED }
                if n6_cnt == 0usize {
                  let mut hi: u64 = 0u64
                  let mut lo: u64 = 0u64
                  if nb == 6usize {
                    hi = ((rd_u32_be(buf, pbase) as u64) << 32u64) | ((rd_u16_be(buf, pbase + 4usize) as u64) << 16u64)
                  } else if nb == 7usize {
                    if pbase + 6usize < vend {
                      hi = ((rd_u32_be(buf, pbase) as u64) << 32u64) |
                           ((rd_u16_be(buf, pbase + 4usize) as u64) << 16u64) |
                           ((buf[pbase + 6usize] as u64) << 8u64)
                    }
                  } else {
                    let mut p: usize = pbase
                    let mut i: usize = 0usize
                    let lim: usize = pbase + nb
                    if lim <= buf.len {
                      while p < lim {
                        let bv: u64 = buf[p] as u64
                        if i < 8usize { hi = hi | (bv << ((56u64 - ((i as u64) * 8u64)) & 63u64)) }
                        else { lo = lo | (bv << ((56u64 - (((i - 8usize) as u64) * 8u64)) & 63u64)) }
                        i = i + 1usize
                        p = p + 1usize
                      }
                    }
                  }
                  nlri[2usize] = hi & mask_v6_hi(plen)
                  nlri[3usize] = lo & mask_v6_lo(plen)
                  nlri[4usize] = plen as u64
                }
                nq = pbase + nb
                n6_cnt = n6_cnt + 1usize
              }
            }
          } else {
            return ERR_BAD_ATTR_VAL
          }
        } else if code == ATTR_ATOMIC_AGG {
          if ot_bits != 64u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 0usize { return ERR_BAD_ATTR_VAL }
          aflags = aflags | 128u64
        } else if code == ATTR_AGGREGATOR {
          if ot_bits != 192u8 { return ERR_BAD_ATTR_FLAGS }
          if alen != 8usize && alen != 6usize { return ERR_BAD_ATTR_VAL }
        } else {
          if (fl & 128u8) == 0u8 || (fl & 64u8) != 0u8 { return ERR_UNKNOWN_ATTR }
        }
        pos = vend
      }
    }

    // Parse IPv4 NLRI
    pos = pa_end
    if end <= buf.len {
      while pos < end {
        if n4_cnt >= 64usize { return ERR_CAPACITY }
        let plen: u8 = buf[pos]
        if plen > 32u8 { return ERR_BAD_PREFIX_LEN }
        let nb: usize = ((plen as usize) + 7usize) >> 3usize
        if pos + nb >= end { return ERR_TRUNCATED }
        if n4_cnt == 0usize {
          let mut addr: u32 = 0u32
          if nb == 3usize {
            if pos + 3usize < end {
              addr = ((buf[pos + 1usize] as u32) << 24u32) | ((buf[pos + 2usize] as u32) << 16u32) | ((buf[pos + 3usize] as u32) << 8u32)
            }
          } else if nb == 4usize {
            addr = rd_u32_be(buf, pos + 1usize)
          } else if nb == 2usize {
            addr = (rd_u16_be(buf, pos + 1usize) as u32) << 16u32
          } else if nb == 1usize {
            if pos + 1usize < end { addr = (buf[pos + 1usize] as u32) << 24u32 }
          }
          nlri[0usize] = (addr & mask_v4(plen)) as u64
          nlri[1usize] = plen as u64
        }
        pos = pos + 1usize + nb
        n4_cnt = n4_cnt + 1usize
      }
    }

    if n4_cnt > 0usize {
      if (aflags & 7u64) != 7u64 { return ERR_MISSING_MANDATORY }
    }
    if n6_cnt > 0usize {
      if (aflags & 3u64) != 3u64 { return ERR_MISSING_MANDATORY }
    }

    meta[1usize] = mlen as u64
    meta[11usize] = m_origin
    meta[12usize] = m_nh4
    meta[13usize] = m_med
    meta[14usize] = m_lp
    meta[15usize] = as_path_len
    meta[16usize] = as_cnt as u64
    meta[17usize] = m_orig_asn
    meta[18usize] = m_neigh_asn
    meta[20usize] = m_otc
    meta[23usize] = n4_cnt as u64
    meta[24usize] = n6_cnt as u64
    meta[26usize] = m_nh6_lo
    meta[27usize] = aflags
    return OK
  }
  ERR_CAPACITY
}

fn bench_generate_shard_direct(
  shard_id: usize, u0: usize, u1: usize,
  wire_buf: &mut [u8], cap_len: usize
) -> usize {
  if cap_len <= wire_buf.len {
    let bucket: u32 = (shard_id as u32) & 7u32
    let mut wpos: usize = 0usize

    for u in u0..u1 {
      let h: u64 = splitmix64((u as u64) + 1234567u64)
      let is_v6: bool = ((h % 10u64) >= 7u64)
      let sec_roll: u64 = (h >> 16u64) % 100u64

      let origin: u8 = ((h >> 24u64) % 3u64) as u8
      let med: u32 = (((h >> 28u64) & 255u64) * 10u64) as u32
      let lpref: u32 = (100u64 + (((h >> 36u64) & 3u64) * 25u64)) as u32

      let slot4: u32 = ((h >> 40u64) & 255u64) as u32
      let slot6: u32 = ((h >> 40u64) & 127u64) as u32
      let roa_idx4: u32 = (bucket << 8u32) | slot4
      let roa_idx6: u32 = (bucket << 7u32) | slot6

      let rov_roll: u64 = (h >> 8u64) % 100u64
      let covered4: bool = (slot4 < 216u32)
      let covered6: bool = (slot6 < 108u32)
      let is_hijack_asn: bool = (rov_roll >= 74u64 && rov_roll < 88u64)
      let is_subpfx_hijack: bool = (rov_roll >= 88u64)

      let mut orig_asn: u32 = if !is_v6 { 30000u32 + roa_idx4 } else { 40000u32 + roa_idx6 }
      if ((!is_v6 && covered4) || (is_v6 && covered6)) && is_hijack_asn {
        orig_asn = 399000u32 + (slot4 & 63u32)
      }

      let mut ac: usize = 3usize + (((h >> 48u64) & 1u64) as usize)
      let peer_asn: u32 = 200000u32 + (((h >> 50u64) & 7u64) as u32)
      let mut a0: u32 = peer_asn
      let mut a1: u32 = 3356u32
      let mut a2: u32 = if ac == 4usize { 2914u32 } else { orig_asn }
      let mut a3: u32 = orig_asn
      let mut has_otc: bool = false

      if sec_roll < 2u64 {
        a1 = BENCH_LOCAL_ASN
      } else if sec_roll < 5u64 {
        a1 = if sec_roll == 2u64 { 64512u32 } else if sec_roll == 3u64 { 4200000077u32 } else { 65535u32 }
      } else if sec_roll < 7u64 {
        has_otc = true
      } else if sec_roll < 9u64 {
        ac = 4usize
        a0 = 174u32; a1 = 55001u32; a2 = 3356u32; a3 = orig_asn
      }

      if wpos + 112usize > cap_len { break }
      let off: usize = wpos
      wr_u64_be(wire_buf, off, 18446744073709551615u64)
      wr_u64_be(wire_buf, off + 8usize, 18446744073709551615u64)

      let mut p: usize = off + 21usize
      if !is_v6 && (u & 3usize) == 0usize {
        if p + 3usize < cap_len {
          wire_buf[p] = 24u8
          wire_buf[p + 1usize] = 192u8
          wire_buf[p + 2usize] = 0u8
          wire_buf[p + 3usize] = (slot4 & 255u32) as u8
        }
        p = p + 4usize
        wr_u16_be(wire_buf, off + 19usize, 4u16)
      } else {
        wr_u16_be(wire_buf, off + 19usize, 0u16)
      }

      let pa_len_pos: usize = p
      p = p + 2usize
      let pa_start: usize = p

      if p + 3usize < cap_len {
        wire_buf[p] = 64u8; wire_buf[p + 1usize] = ATTR_ORIGIN; wire_buf[p + 2usize] = 1u8; wire_buf[p + 3usize] = origin
      }
      p = p + 4usize

      let as_alen: u8 = (2usize + (ac << 2usize)) as u8
      if p + 4usize < cap_len {
        wire_buf[p] = 64u8; wire_buf[p + 1usize] = ATTR_AS_PATH; wire_buf[p + 2usize] = as_alen
        wire_buf[p + 3usize] = 2u8; wire_buf[p + 4usize] = ac as u8
      }
      wr_u32_be(wire_buf, p + 5usize, a0)
      wr_u32_be(wire_buf, p + 9usize, a1)
      wr_u32_be(wire_buf, p + 13usize, a2)
      if ac == 4usize {
        wr_u32_be(wire_buf, p + 17usize, a3)
        p = p + 21usize
      } else {
        p = p + 17usize
      }

      if !is_v6 {
        let nh: u32 = 167772160u32 | ((((h >> 52u64) & 255u64) as u32) << 8u32) | (((u as u32) & 254u32) + 1u32)
        if p + 2usize < cap_len {
          wire_buf[p] = 64u8; wire_buf[p + 1usize] = ATTR_NEXT_HOP; wire_buf[p + 2usize] = 4u8
        }
        wr_u32_be(wire_buf, p + 3usize, nh)
        p = p + 7usize
      }

      if p + 16usize < cap_len {
        wire_buf[p] = 128u8; wire_buf[p + 1usize] = ATTR_MED; wire_buf[p + 2usize] = 4u8
        wire_buf[p + 7usize] = 64u8; wire_buf[p + 8usize] = ATTR_LOCAL_PREF; wire_buf[p + 9usize] = 4u8
        wire_buf[p + 14usize] = 192u8; wire_buf[p + 15usize] = ATTR_COMMUNITY; wire_buf[p + 16usize] = 8u8
      }
      wr_u32_be(wire_buf, p + 3usize, med)
      wr_u32_be(wire_buf, p + 10usize, lpref)
      wr_u32_be(wire_buf, p + 17usize, ((peer_asn & 65535u32) << 16u32) | 100u32)
      wr_u32_be(wire_buf, p + 21usize, 4294967041u32)
      p = p + 25usize

      if is_v6 {
        let p_hi_base: u64 = if covered6 { 2306139568115548160u64 } else { 2306140667627175936u64 }
        let sub6: u64 = if covered6 && is_subpfx_hijack { 256u64 } else { 0u64 }
        let is_56: bool = covered6 && is_subpfx_hijack
        let p6_hi: u64 = p_hi_base | ((roa_idx6 as u64) << 16u64) | sub6
        let mp_len: u8 = if is_56 { 29u8 } else { 28u8 }
        if p + 31usize < cap_len {
          wire_buf[p] = 128u8; wire_buf[p + 1usize] = ATTR_MP_REACH_NLRI; wire_buf[p + 2usize] = mp_len
          wire_buf[p + 3usize] = 0u8; wire_buf[p + 4usize] = 2u8
          wire_buf[p + 5usize] = 1u8; wire_buf[p + 6usize] = 16u8
          wire_buf[p + 23usize] = 0u8
          wire_buf[p + 24usize] = if is_56 { 56u8 } else { 48u8 }
          if is_56 {
            wire_buf[p + 31usize] = ((p6_hi >> 8u64) & 255u64) as u8
          }
        }
        wr_u64_be(wire_buf, p + 7usize, 2306139568115548160u64 | 65535u64)
        wr_u64_be(wire_buf, p + 15usize, ((u as u64) & 65535u64) + 1u64)
        wr_u32_be(wire_buf, p + 25usize, (p6_hi >> 32u64) as u32)
        wr_u16_be(wire_buf, p + 29usize, ((p6_hi >> 16u64) & 65535u64) as u16)
        p = p + (if is_56 { 32usize } else { 31usize })
      }

      if has_otc {
        if p + 2usize < cap_len {
          wire_buf[p] = 192u8; wire_buf[p + 1usize] = ATTR_OTC; wire_buf[p + 2usize] = 4u8
        }
        wr_u32_be(wire_buf, p + 3usize, 174u32)
        p = p + 7usize
      }

      wr_u16_be(wire_buf, pa_len_pos, (p - pa_start) as u16)

      if !is_v6 {
        let b1: u32 = if covered4 { 198u32 + bucket } else { 210u32 + bucket }
        let is_24: bool = covered4 && is_subpfx_hijack
        if p + 3usize < cap_len {
          wire_buf[p] = if is_24 { 24u8 } else { 22u8 }
          wire_buf[p + 1usize] = b1 as u8
          wire_buf[p + 2usize] = slot4 as u8
          wire_buf[p + 3usize] = if is_24 { 1u8 } else { 0u8 }
        }
        p = p + 4usize
      }

      let mlen: usize = p - off
      wr_u16_be(wire_buf, off + 16usize, mlen as u16)
      if off + 18usize < cap_len { wire_buf[off + 18usize] = BGP_UPDATE }
      wpos = p
    }
    return wpos
  }
  0usize
}

fn bench_generate_shard(shard_id: usize, u0: usize, u1: usize, wire_buf: &mut [u8], cap_len: usize) -> usize {
  bench_generate_shard_direct(shard_id, u0, u1, wire_buf, cap_len)
}

// Per-shard benchmark worker using caller-provided scratch buffers (zero alloc per shard!)
// Packed RIB layout (stride 8 u32):
//   [0]=flags (bit0=has, bit1=ebgp, bits8..15=orig), [1]=lp, [2]=al, [3]=md, [4]=na, [5]=ri, [6]=pi
fn bench_run_shard_bufs(
  shard_id: usize,
  u0: usize,
  u1: usize,
  roa4_pat: &[u32], roa4_roa: &[u64],
  roa6_pat: &[u64], roa6_roa: &[u64],
  wire_buf: &mut [u8], scap: usize,
  meta: &mut [u64], asns: &mut [u32], nlri: &mut [u64],
  rib4: &mut [u32], rib6: &mut [u32],
  f4_pat: &mut [u32], f4_nn: &mut [usize],
  f6_pat: &mut [u64], f6_nn: &mut [usize],
  dummy_roa: &mut [u64], lpm_pl: &mut [u8],
  out_stats: &mut [u64], out_rc: &mut [i32]
) -> () {
  if meta.len < 32usize || asns.len < 64usize || nlri.len < 8usize ||
     rib4.len < 2048usize || rib6.len < 1024usize ||
     lpm_pl.len < 1usize || out_stats.len < 12usize || out_rc.len < 1usize {
    return
  }
  if meta.len >= 32usize && asns.len >= 64usize && nlri.len >= 8usize &&
     rib4.len >= 2048usize && rib6.len >= 1024usize &&
     lpm_pl.len >= 1usize && out_stats.len >= 12usize && out_rc.len >= 1usize {
    let byte_len: usize = bench_generate_shard_direct(shard_id, u0, u1, wire_buf, scap)

    for i in 0usize..256usize { rib4[i << 3usize] = 0u32 }
    for i in 0usize..128usize { rib6[i << 3usize] = 0u32 }
    pat4_init(f4_pat, f4_nn)
    pat6_init(f6_pat, f6_nn)

    let mut pos: usize = 0usize
    let mut u_idx: usize = u0

    let mut c_msgs: u64 = 0u64
    let mut c_valid: u64 = 0u64
    let mut c_inv_asn: u64 = 0u64
    let mut c_inv_len: u64 = 0u64
    let mut c_not_found: u64 = 0u64
    let mut c_leaks: u64 = 0u64
    let mut c_bogons: u64 = 0u64
    let mut c_loops: u64 = 0u64
    let mut c_bp_wins: u64 = 0u64
    let mut c_lpm_hits: u64 = 0u64
    let mut h: u64 = FNV_OFFSET

    while pos < byte_len {
      let rc: i32 = bgp_decode_update_fast(wire_buf, pos, byte_len, meta, asns, nlri)
      if rc != OK {
        out_rc[0usize] = rc
        return
      }
      let mlen: usize = meta[1usize] as usize
      pos = pos + mlen
      c_msgs = c_msgs + 1u64

      let ac: usize = meta[16usize] as usize
      let af: u64 = meta[27usize]
      let orig_asn: u32 = meta[17usize] as u32
      let orig_set: bool = (af & 64u64) != 0u64
      let nasn: u32 = meta[18usize] as u32
      let has_otc: bool = (af & 32u64) != 0u64
      let otc_asn: u32 = meta[20usize] as u32
      let peer_role: u8 = if (u_idx & 1usize) == 0usize { ROLE_CUSTOMER } else { ROLE_PEER }

      let sec_bits: u8 = check_as_security(asns, ac, BENCH_LOCAL_ASN, peer_role, nasn, has_otc, otc_asn)
      if (sec_bits & 1u8) != 0u8 { c_loops = c_loops + 1u64 }
      if (sec_bits & 2u8) != 0u8 { c_bogons = c_bogons + 1u64 }
      if (sec_bits & 4u8) != 0u8 { c_leaks = c_leaks + 1u64 }

      let lpref: u32 = meta[14usize] as u32
      let aslen: u32 = meta[15usize] as u32
      let orig_c: u8 = meta[11usize] as u8
      let med: u32 = meta[13usize] as u32
      let is_ebgp: bool = ((u_idx & 3usize) != 0usize)
      let rid: u32 = 167772160u32 | ((u_idx as u32) & 65535u32)
      let pip: u32 = meta[12usize] as u32

      let n4c: usize = meta[23usize] as usize
      let n6c: usize = meta[24usize] as usize
      let mut rov: u8 = ROV_NOT_FOUND

      if n4c > 0usize {
        let p4: u32 = nlri[0usize] as u32
        let pl4: u8 = nlri[1usize] as u8
        rov = pat4_rov(p4, pl4, orig_asn, orig_set, roa4_pat, roa4_roa)
        if rov == ROV_VALID { c_valid = c_valid + 1u64 }
        else if rov == ROV_INVALID_ASN { c_inv_asn = c_inv_asn + 1u64 }
        else if rov == ROV_INVALID_LENGTH { c_inv_len = c_inv_len + 1u64 }
        else { c_not_found = c_not_found + 1u64 }

        if sec_bits == 0u8 && (rov == ROV_VALID || rov == ROV_NOT_FOUND) {
          let rslot: usize = ((p4 >> 16u32) as usize) & 255usize
          let rb: usize = rslot << 3usize
          let rfl: u32 = rib4[rb]
          let mut wins: bool = false
          if (rfl & 1u32) == 0u32 {
            wins = true
          } else {
            wins = best_path_beats(lpref, aslen, orig_c, med, nasn, is_ebgp, rid, pip,
              rib4[rb + 1usize], rib4[rb + 2usize], ((rfl >> 8u32) & 255u32) as u8, rib4[rb + 3usize],
              rib4[rb + 4usize], (rfl & 2u32) != 0u32, rib4[rb + 5usize], rib4[rb + 6usize])
          }
          if wins {
            rib4[rb] = 1u32 | (if is_ebgp { 2u32 } else { 0u32 }) | ((orig_c as u32) << 8u32)
            rib4[rb + 1usize] = lpref; rib4[rb + 2usize] = aslen
            rib4[rb + 3usize] = med; rib4[rb + 4usize] = nasn
            rib4[rb + 5usize] = rid; rib4[rb + 6usize] = pip
            c_bp_wins = c_bp_wins + 1u64
            let irc: i32 = pat4_insert(p4, pl4, pip, false, f4_pat, dummy_roa, f4_nn, 1024usize)
            if irc != OK { out_rc[0usize] = irc; return }
          }
        }
        let qip: u32 = p4 | ((u_idx as u32) & 255u32)
        let nh_hit: u32 = pat4_lpm(qip, f4_pat, lpm_pl)
        if nh_hit != NONE_U32 { c_lpm_hits = c_lpm_hits + 1u64 }
        h = fnv1a_u32(h, p4 ^ nh_hit ^ ((rov as u32) << 24u32) ^ ((lpm_pl[0usize] as u32) << 16u32))
      } else if n6c > 0usize {
        let p6hi: u64 = nlri[2usize]
        let p6lo: u64 = nlri[3usize]
        let pl6: u8 = nlri[4usize] as u8
        rov = pat6_rov(p6hi, p6lo, pl6, orig_asn, orig_set, roa6_pat, roa6_roa)
        if rov == ROV_VALID { c_valid = c_valid + 1u64 }
        else if rov == ROV_INVALID_ASN { c_inv_asn = c_inv_asn + 1u64 }
        else if rov == ROV_INVALID_LENGTH { c_inv_len = c_inv_len + 1u64 }
        else { c_not_found = c_not_found + 1u64 }

        let nh6_tag: u32 = (meta[26usize] & 4294967295u64) as u32
        if sec_bits == 0u8 && (rov == ROV_VALID || rov == ROV_NOT_FOUND) {
          let rslot6: usize = ((p6hi >> 16u64) as usize) & 127usize
          let rb6: usize = rslot6 << 3usize
          let rfl6: u32 = rib6[rb6]
          let mut wins6: bool = false
          if (rfl6 & 1u32) == 0u32 {
            wins6 = true
          } else {
            wins6 = best_path_beats(lpref, aslen, orig_c, med, nasn, is_ebgp, rid, nh6_tag,
              rib6[rb6 + 1usize], rib6[rb6 + 2usize], ((rfl6 >> 8u32) & 255u32) as u8, rib6[rb6 + 3usize],
              rib6[rb6 + 4usize], (rfl6 & 2u32) != 0u32, rib6[rb6 + 5usize], rib6[rb6 + 6usize])
          }
          if wins6 {
            rib6[rb6] = 1u32 | (if is_ebgp { 2u32 } else { 0u32 }) | ((orig_c as u32) << 8u32)
            rib6[rb6 + 1usize] = lpref; rib6[rb6 + 2usize] = aslen
            rib6[rb6 + 3usize] = med; rib6[rb6 + 4usize] = nasn
            rib6[rb6 + 5usize] = rid; rib6[rb6 + 6usize] = nh6_tag
            c_bp_wins = c_bp_wins + 1u64
            let irc6: i32 = pat6_insert(p6hi, p6lo, pl6, nh6_tag, false, f6_pat, dummy_roa, f6_nn, 1024usize)
            if irc6 != OK { out_rc[0usize] = irc6; return }
          }
        }
        let q6lo: u64 = p6lo | ((u_idx as u64) & 65535u64)
        let nh6_hit: u32 = pat6_lpm(p6hi, q6lo, f6_pat, lpm_pl)
        if nh6_hit != NONE_U32 { c_lpm_hits = c_lpm_hits + 1u64 }
        h = fnv1a_u32(h, ((p6hi & 4294967295u64) as u32) ^ nh6_hit ^ ((rov as u32) << 24u32) ^ ((lpm_pl[0usize] as u32) << 16u32))
      }

      h = fnv1a_byte(h, sec_bits)
      u_idx = u_idx + 1usize
    }

    if u_idx != u1 {
      out_rc[0usize] = ERR_TRUNCATED
      return
    }
    out_stats[0usize] = c_msgs
    out_stats[1usize] = c_valid
    out_stats[2usize] = c_inv_asn
    out_stats[3usize] = c_inv_len
    out_stats[4usize] = c_not_found
    out_stats[5usize] = c_leaks
    out_stats[6usize] = c_bogons
    out_stats[7usize] = c_loops
    out_stats[8usize] = c_bp_wins
    out_stats[9usize] = c_lpm_hits
    out_stats[10usize] = h
    out_stats[11usize] = byte_len as u64
    out_rc[0usize] = OK
  }
}

// ============================================================================
// 9. Comprehensive 28-Case Spec, ROV, LPM, Best-Path & Malformed Wire Selftest
// ============================================================================

fn bf_lpm_v4(addr: u32, p_a: &[u32], p_l: &[u8], p_v: &[u32], cnt: usize) -> u32 {
  let mut best: u32 = NONE_U32
  let mut blen: i32 = -1i32
  for i in 0usize..cnt {
    let pl: u8 = p_l[i]
    if ((addr ^ p_a[i]) & mask_v4(pl)) == 0u32 {
      if (pl as i32) > blen {
        blen = pl as i32
        best = p_v[i]
      }
    }
  }
  best
}

fn bf_lpm_v6(hi: u64, lo: u64, p_hi: &[u64], p_lo: &[u64], p_l: &[u8], p_v: &[u32], cnt: usize) -> u32 {
  let mut best: u32 = NONE_U32
  let mut blen: i32 = -1i32
  for i in 0usize..cnt {
    let pl: u8 = p_l[i]
    if (((hi ^ p_hi[i]) & mask_v6_hi(pl)) == 0u64) && (((lo ^ p_lo[i]) & mask_v6_lo(pl)) == 0u64) {
      if (pl as i32) > blen {
        blen = pl as i32
        best = p_v[i]
      }
    }
  }
  best
}

fn bf_rov_v4(pfx: u32, plen: u8, orig: u32, r_a: &[u32], r_pl: &[u8], r_ml: &[u8], r_asn: &[u32], cnt: usize) -> u8 {
  let mut saw_cov: bool = false
  let mut saw_asn: bool = false
  for i in 0usize..cnt {
    if r_pl[i] <= plen && (((pfx ^ r_a[i]) & mask_v4(r_pl[i])) == 0u32) {
      saw_cov = true
      if r_asn[i] != 0u32 && r_asn[i] == orig {
        saw_asn = true
        if plen <= r_ml[i] { return ROV_VALID }
      }
    }
  }
  if !saw_cov { return ROV_NOT_FOUND }
  if saw_asn { return ROV_INVALID_LENGTH }
  ROV_INVALID_ASN
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut pass: usize = 0usize
    let mut fail: usize = 0usize
    let mut dig: u64 = FNV_OFFSET

    let mut w1 = alloc<u8>(4096usize) in tr
    let mut w2 = alloc<u8>(4096usize) in tr
    let mut meta = alloc<u64>(M_MSG_SLOTS) in tr
    let mut asns = alloc<u32>(MAX_ASNS) in tr
    let mut comms = alloc<u32>(MAX_COMMS) in tr
    let mut wd4_a = alloc<u32>(MAX_WD) in tr
    let mut wd4_p = alloc<u8>(MAX_WD) in tr
    let mut wd6_hi = alloc<u64>(MAX_WD) in tr
    let mut wd6_lo = alloc<u64>(MAX_WD) in tr
    let mut wd6_p = alloc<u8>(MAX_WD) in tr
    let mut n4_a = alloc<u32>(MAX_NLRI) in tr
    let mut n4_p = alloc<u8>(MAX_NLRI) in tr
    let mut n6_hi = alloc<u64>(MAX_NLRI) in tr
    let mut n6_lo = alloc<u64>(MAX_NLRI) in tr
    let mut n6_p = alloc<u8>(MAX_NLRI) in tr
    let mut ndata = alloc<u8>(64usize) in tr

    // Case 1: KEEPALIVE roundtrip
    let kl: i64 = bgp_encode_keepalive(w1, 0usize, 4096usize)
    let krc: i32 = bgp_decode_msg(w1, 0usize, kl as usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    if kl == 19i64 && krc == OK && meta[M_TYPE] == 4u64 { pass = pass + 1usize; dig = fnv1a_u32(dig, 101u32) } else { fail = fail + 1usize }

    // Case 2: NOTIFICATION roundtrip
    let mut nd_in = alloc<u8>(4usize) in tr
    nd_in[0usize] = 171u8; nd_in[1usize] = 205u8; nd_in[2usize] = 239u8; nd_in[3usize] = 18u8
    let nl: i64 = bgp_encode_notification(3u8, 1u8, nd_in, 4usize, w1, 0usize, 4096usize)
    let nrc: i32 = bgp_decode_msg(w1, 0usize, nl as usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    if nl == 25i64 && nrc == OK && meta[M_NOTIF_CODE] == 3u64 && meta[M_NOTIF_SUB] == 1u64 && ndata[0usize] == 171u8 && ndata[3usize] == 18u8 {
      pass = pass + 1usize; dig = fnv1a_u32(dig, 102u32)
    } else { fail = fail + 1usize }

    // Case 3: OPEN with 4-byte ASN cap 65 (AS_TRANS 23456 + 396982) + MP-BGP IPv4/IPv6 cap 1 roundtrip
    let ol: i64 = bgp_encode_open(396982u32, 90u16, 3221225985u32, true, true, true, w1, 0usize, 4096usize)
    let orc: i32 = bgp_decode_msg(w1, 0usize, ol as usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    if ol > 29i64 && orc == OK && meta[M_OPEN_MY_AS] == 23456u64 && meta[M_OPEN_AS4] == 396982u64 && (meta[M_OPEN_FLAGS] & 7u64) == 7u64 {
      pass = pass + 1usize; dig = fnv1a_u32(dig, 103u32)
    } else { fail = fail + 1usize }

    // Case 4: UPDATE IPv4 full attributes + withdrawn + 4-byte ASN + OTC + 2 NLRIs byte-exact roundtrip
    for i in 0usize..M_MSG_SLOTS { meta[i] = 0u64 }
    meta[M_ORIGIN] = 0u64
    meta[M_AS_CNT] = 3u64; asns[0usize] = 3356u32; asns[1usize] = 396982u32; asns[2usize] = 13335u32
    meta[M_NEXT_HOP_V4] = 3232235777u32 // 192.168.1.1
    meta[M_MED] = 50u64; meta[M_LOCAL_PREF] = 150u64
    meta[M_COMM_CNT] = 2u64; comms[0usize] = 873922561u32; comms[1usize] = 4294967041u32
    meta[M_OTC_ASN] = 3356u64
    meta[M_WD_V4_CNT] = 1u64; wd4_a[0usize] = 3325256704u32; wd4_p[0usize] = 24u8
    meta[M_NLRI_V4_CNT] = 2u64
    n4_a[0usize] = 16777216u32; n4_p[0usize] = 24u8 // 1.0.0.0/24
    n4_a[1usize] = 16777472u32; n4_p[1usize] = 24u8 // 1.0.1.0/24
    meta[M_ATTR_FLAGS] = 1u64 | 2u64 | 4u64 | 8u64 | 16u64 | 32u64
    let u4l: i64 = bgp_encode_update(meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, w1, 0usize, 4096usize)
    let u4rc: i32 = bgp_decode_msg(w1, 0usize, u4l as usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    let u4l2: i64 = bgp_encode_update(meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, w2, 0usize, 4096usize)
    let mut eq4: bool = (u4l == u4l2 && u4rc == OK && meta[M_ORIGIN_ASN] == 13335u64 && meta[M_OTC_ASN] == 3356u64)
    if eq4 { for k in 0usize..(u4l as usize) { if w1[k] != w2[k] { eq4 = false } } }
    if eq4 { pass = pass + 1usize; dig = fnv1a_u32(dig, u4l as u32) } else { fail = fail + 1usize }

    // Case 5: UPDATE MP-BGP IPv6 (MP_REACH_NLRI + MP_UNREACH_NLRI) byte-exact roundtrip
    for i in 0usize..M_MSG_SLOTS { meta[i] = 0u64 }
    meta[M_ORIGIN] = 0u64
    meta[M_AS_CNT] = 2u64; asns[0usize] = 2914u32; asns[1usize] = 40001u32
    meta[M_LOCAL_PREF] = 120u64
    meta[M_NH_V6_HI] = 2306139568115548160u64; meta[M_NH_V6_LO] = 1u64
    meta[M_NLRI_V6_CNT] = 2u64
    n6_hi[0usize] = 2306139568115548160u64 | 65536u64; n6_lo[0usize] = 0u64; n6_p[0usize] = 48u8
    n6_hi[1usize] = 2306139568115548160u64 | 131072u64; n6_lo[1usize] = 0u64; n6_p[1usize] = 44u8
    meta[M_WD_V6_CNT] = 1u64
    wd6_hi[0usize] = 2306139568115548160u64; wd6_lo[0usize] = 0u64; wd6_p[0usize] = 32u8
    meta[M_ATTR_FLAGS] = 1u64 | 2u64 | 16u64
    let u6l: i64 = bgp_encode_update(meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, w1, 0usize, 4096usize)
    let u6rc: i32 = bgp_decode_msg(w1, 0usize, u6l as usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    let u6l2: i64 = bgp_encode_update(meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, w2, 0usize, 4096usize)
    let mut eq6: bool = (u6l == u6l2 && u6rc == OK && meta[M_NLRI_V6_CNT] == 2u64 && meta[M_WD_V6_CNT] == 1u64)
    if eq6 { for k in 0usize..(u6l as usize) { if w1[k] != w2[k] { eq6 = false } } }
    if eq6 { pass = pass + 1usize; dig = fnv1a_u32(dig, u6l as u32) } else { fail = fail + 1usize }

    // Cases 6..11: Best-Path Selection all 6 RFC 4271 steps
    // 6: LocalPref (200 > 100)
    if best_path_beats(200u32, 5u32, 2u8, 99u32, 10u32, false, 99u32, 99u32,
                       100u32, 1u32, 0u8, 0u32, 10u32, true, 1u32, 1u32) { pass = pass + 1usize; dig = fnv1a_u32(dig, 106u32) } else { fail = fail + 1usize }
    // 7: AS-Path length (2 < 4)
    if best_path_beats(100u32, 2u32, 2u8, 99u32, 10u32, false, 99u32, 99u32,
                       100u32, 4u32, 0u8, 0u32, 10u32, true, 1u32, 1u32) { pass = pass + 1usize; dig = fnv1a_u32(dig, 107u32) } else { fail = fail + 1usize }
    // 8: Origin (IGP 0 < EGP 1 < INCOMPLETE 2)
    if best_path_beats(100u32, 3u32, 0u8, 99u32, 10u32, false, 99u32, 99u32,
                       100u32, 3u32, 1u8, 0u32, 10u32, true, 1u32, 1u32) &&
       best_path_beats(100u32, 3u32, 1u8, 99u32, 10u32, false, 99u32, 99u32,
                       100u32, 3u32, 2u8, 0u32, 10u32, true, 1u32, 1u32) { pass = pass + 1usize; dig = fnv1a_u32(dig, 108u32) } else { fail = fail + 1usize }
    // 9: MED compared when same neighbor ASN, ignored when neighbor ASNs differ
    if best_path_beats(100u32, 3u32, 0u8, 10u32, 3356u32, false, 99u32, 99u32,
                       100u32, 3u32, 0u8, 50u32, 3356u32, true, 1u32, 1u32) &&
       best_path_beats(100u32, 3u32, 0u8, 999u32, 174u32, true, 1u32, 1u32,
                       100u32, 3u32, 0u8, 1u32, 3356u32, false, 2u32, 2u32) { pass = pass + 1usize; dig = fnv1a_u32(dig, 109u32) } else { fail = fail + 1usize }
    // 10: eBGP beats iBGP
    if best_path_beats(100u32, 3u32, 0u8, 10u32, 10u32, true, 99u32, 99u32,
                       100u32, 3u32, 0u8, 10u32, 10u32, false, 1u32, 1u32) { pass = pass + 1usize; dig = fnv1a_u32(dig, 110u32) } else { fail = fail + 1usize }
    // 11: Lowest Router-ID wins (and Peer-IP final tiebreak)
    if best_path_beats(100u32, 3u32, 0u8, 10u32, 10u32, true, 100u32, 99u32,
                       100u32, 3u32, 0u8, 10u32, 10u32, true, 200u32, 1u32) &&
       best_path_beats(100u32, 3u32, 0u8, 10u32, 10u32, true, 100u32, 5u32,
                       100u32, 3u32, 0u8, 10u32, 10u32, true, 100u32, 9u32) { pass = pass + 1usize; dig = fnv1a_u32(dig, 111u32) } else { fail = fail + 1usize }

    // Case 12: AS-Path loop detection
    asns[0usize] = 3356u32; asns[1usize] = 13335u32; asns[2usize] = 40001u32
    if has_as_loop(asns, 3usize, 13335u32) && !has_as_loop(asns, 3usize, 2914u32) {
      pass = pass + 1usize; dig = fnv1a_u32(dig, 112u32)
    } else { fail = fail + 1usize }

    // Case 13: IPv4 Patricia/Radix LPM exact vs brute-force across 64 overlapping prefixes & 256 IPs
    let mut pat4 = alloc<u32>(2048usize) in tr
    let mut nn4 = alloc<usize>(1usize) in tr
    let mut dnx = alloc<u64>(64usize) in tr
    pat4_init(pat4, nn4)
    let mut bf4_a = alloc<u32>(64usize) in tr
    let mut bf4_p = alloc<u8>(64usize) in tr
    let mut bf4_v = alloc<u32>(64usize) in tr
    let mut lpm_pl = alloc<u8>(1usize) in tr
    let mut c13_ok: bool = true
    for i in 0usize..64usize {
      let sh: u64 = splitmix64((i as u64) + 9001u64)
      let pl: u8 = if i == 0usize { 0u8 } else if i < 16usize { 8u8 + ((i as u8) & 7u8) } else if i < 40usize { 16u8 + ((i as u8) & 7u8) } else { 24u8 + ((i as u8) & 7u8) }
      let a: u32 = ((167772160u32) | ((sh as u32) & 16777215u32)) & mask_v4(pl)
      let val: u32 = 1000u32 + (i as u32)
      bf4_a[i] = a; bf4_p[i] = pl; bf4_v[i] = val
      if pat4_insert(a, pl, val, false, pat4, dnx, nn4, 512usize) != OK { c13_ok = false }
    }
    for q in 0usize..256usize {
      let qh: u64 = splitmix64((q as u64) + 55555u64)
      let qa: u32 = if (q & 3usize) == 0usize { bf4_a[q & 63usize] | ((qh as u32) & 255u32) } else { 167772160u32 | ((qh as u32) & 16777215u32) }
      let got: u32 = pat4_lpm(qa, pat4, lpm_pl)
      let exp: u32 = bf_lpm_v4(qa, bf4_a, bf4_p, bf4_v, 64usize)
      if got != exp { c13_ok = false }
      dig = fnv1a_u32(dig, got)
    }
    if c13_ok { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 14: IPv6 Patricia/Radix LPM exact vs brute-force across 48 overlapping prefixes & 128 IPs
    let mut pat6 = alloc<u64>(2048usize) in tr
    let mut nn6 = alloc<usize>(1usize) in tr
    pat6_init(pat6, nn6)
    let mut bf6_hi = alloc<u64>(48usize) in tr
    let mut bf6_lo = alloc<u64>(48usize) in tr
    let mut bf6_p = alloc<u8>(48usize) in tr
    let mut bf6_v = alloc<u32>(48usize) in tr
    let mut c14_ok: bool = true
    for i in 0usize..48usize {
      let sh: u64 = splitmix64((i as u64) + 7777u64)
      let pl: u8 = if i == 0usize { 0u8 } else if i < 16usize { 32u8 + ((i as u8) & 15u8) } else if i < 32usize { 48u8 + ((i as u8) & 15u8) } else { 96u8 + (((i - 32usize) as u8) * 2u8) }
      let ahi: u64 = (2306139568115548160u64 | (sh & 4294967295u64)) & mask_v6_hi(pl)
      let alo: u64 = (splitmix64(sh) & mask_v6_lo(pl))
      let val: u32 = 2000u32 + (i as u32)
      bf6_hi[i] = ahi; bf6_lo[i] = alo; bf6_p[i] = pl; bf6_v[i] = val
      if pat6_insert(ahi, alo, pl, val, false, pat6, dnx, nn6, 512usize) != OK { c14_ok = false }
    }
    for q in 0usize..128usize {
      let qh: u64 = splitmix64((q as u64) + 88888u64)
      let qhi: u64 = bf6_hi[q % 48usize] | (qh & 65535u64)
      let qlo: u64 = bf6_lo[q % 48usize] | (splitmix64(qh) & 65535u64)
      let got: u32 = pat6_lpm(qhi, qlo, pat6, lpm_pl)
      let exp: u32 = bf_lpm_v6(qhi, qlo, bf6_hi, bf6_lo, bf6_p, bf6_v, 48usize)
      if got != exp { c14_ok = false }
      dig = fnv1a_u32(dig, got)
    }
    if c14_ok { pass = pass + 1usize } else { fail = fail + 1usize }

    // Cases 15..18: RPKI ROV IPv4 + IPv6 (VALID, INVALID_ASN + AS0, INVALID_LENGTH sub-prefix hijack, NOT_FOUND) exact vs brute-force
    pat4_init(pat4, nn4)
    pat6_init(pat6, nn6)
    let mut r4_a = alloc<u32>(8usize) in tr
    let mut r4_pl = alloc<u8>(8usize) in tr
    let mut r4_ml = alloc<u8>(8usize) in tr
    let mut r4_asn = alloc<u32>(8usize) in tr
    let mut r4_roa = alloc<u64>(8usize) in tr
    let mut r6_roa_s = alloc<u64>(8usize) in tr
    // ROA 0: 198.51.0.0/20 max 22 AS13335
    r4_a[0usize] = 3325231104u32; r4_pl[0usize] = 20u8; r4_ml[0usize] = 22u8; r4_asn[0usize] = 13335u32
    r4_roa[0usize] = (13335u64 << 32u64) | (22u64 << 24u64) | (NONE24 as u64)
    // ROA 1: 198.51.0.0/20 max 24 AS396982
    r4_a[1usize] = 3325231104u32; r4_pl[1usize] = 20u8; r4_ml[1usize] = 24u8; r4_asn[1usize] = 396982u32
    r4_roa[1usize] = (396982u64 << 32u64) | (24u64 << 24u64) | (NONE24 as u64)
    // ROA 2: 203.0.113.0/24 max 24 AS0
    r4_a[2usize] = 3405803776u32; r4_pl[2usize] = 24u8; r4_ml[2usize] = 24u8; r4_asn[2usize] = 0u32
    r4_roa[2usize] = (24u64 << 24u64) | (NONE24 as u64)
    for i in 0usize..3usize {
      let _ir: i32 = pat4_insert(r4_a[i], r4_pl[i], i as u32, true, pat4, r4_roa, nn4, 512usize)
    }
    // IPv6 ROA 0: 2001:0db8::/44 max 48 AS40001
    r6_roa_s[0usize] = (40001u64 << 32u64) | (48u64 << 24u64) | (NONE24 as u64)
    let _ir6: i32 = pat6_insert(2306139568115548160u64, 0u64, 44u8, 0u32, true, pat6, r6_roa_s, nn6, 512usize)
    // 15: VALID (IPv4 + IPv6)
    let rv1: u8 = pat4_rov(3325231104u32, 22u8, 13335u32, false, pat4, r4_roa)
    let bf1: u8 = bf_rov_v4(3325231104u32, 22u8, 13335u32, r4_a, r4_pl, r4_ml, r4_asn, 3usize)
    let rv1b: u8 = pat4_rov(3325231104u32, 24u8, 396982u32, false, pat4, r4_roa)
    let rv1_6: u8 = pat6_rov(2306139568115548160u64, 0u64, 48u8, 40001u32, false, pat6, r6_roa_s)
    if rv1 == ROV_VALID && rv1 == bf1 && rv1b == ROV_VALID && rv1_6 == ROV_VALID { pass = pass + 1usize; dig = fnv1a_u32(dig, 115u32) } else { fail = fail + 1usize }
    // 16: INVALID_ASN
    let rv2: u8 = pat4_rov(3325231104u32, 20u8, 64001u32, false, pat4, r4_roa)
    let bf2: u8 = bf_rov_v4(3325231104u32, 20u8, 64001u32, r4_a, r4_pl, r4_ml, r4_asn, 3usize)
    let rv2b: u8 = pat4_rov(3405803776u32, 24u8, 13335u32, false, pat4, r4_roa)
    let rv2_6: u8 = pat6_rov(2306139568115548160u64, 0u64, 48u8, 399001u32, false, pat6, r6_roa_s)
    if rv2 == ROV_INVALID_ASN && rv2 == bf2 && rv2b == ROV_INVALID_ASN && rv2_6 == ROV_INVALID_ASN { pass = pass + 1usize; dig = fnv1a_u32(dig, 116u32) } else { fail = fail + 1usize }
    // 17: INVALID_LENGTH
    let rv3: u8 = pat4_rov(3325231360u32, 24u8, 13335u32, false, pat4, r4_roa)
    let bf3: u8 = bf_rov_v4(3325231360u32, 24u8, 13335u32, r4_a, r4_pl, r4_ml, r4_asn, 3usize)
    let rv3_6: u8 = pat6_rov(2306139568115548160u64 | 256u64, 0u64, 56u8, 40001u32, false, pat6, r6_roa_s)
    if rv3 == ROV_INVALID_LENGTH && rv3 == bf3 && rv3_6 == ROV_INVALID_LENGTH { pass = pass + 1usize; dig = fnv1a_u32(dig, 117u32) } else { fail = fail + 1usize }
    // 18: NOT_FOUND
    let rv4: u8 = pat4_rov(3221225984u32, 24u8, 13335u32, false, pat4, r4_roa)
    let bf4: u8 = bf_rov_v4(3221225984u32, 24u8, 13335u32, r4_a, r4_pl, r4_ml, r4_asn, 3usize)
    let rv4_6: u8 = pat6_rov(2306140667627175936u64, 0u64, 48u8, 40001u32, false, pat6, r6_roa_s)
    if rv4 == ROV_NOT_FOUND && rv4 == bf4 && rv4_6 == ROV_NOT_FOUND { pass = pass + 1usize; dig = fnv1a_u32(dig, 118u32) } else { fail = fail + 1usize }

    // Case 19: Valley-free Route Leak (RFC 9234 OTC customer & peer mismatch + Gao-Rexford T1->nonT1->T1)
    asns[0usize] = 174u32; asns[1usize] = 55001u32; asns[2usize] = 3356u32
    let lk1: bool = is_route_leak(ROLE_CUSTOMER, 55001u32, true, 174u32, asns, 1usize)
    let lk2: bool = is_route_leak(ROLE_PEER, 2914u32, true, 174u32, asns, 1usize)
    let lk3: bool = is_route_leak(ROLE_PROVIDER, 174u32, false, 0u32, asns, 3usize)
    let lk_ok: bool = !is_route_leak(ROLE_PEER, 174u32, true, 174u32, asns, 1usize)
    if lk1 && lk2 && lk3 && lk_ok { pass = pass + 1usize; dig = fnv1a_u32(dig, 119u32) } else { fail = fail + 1usize }

    // Case 20: Bogon / Private ASN detection
    if is_bogon_asn(0u32) && is_bogon_asn(23456u32) && is_bogon_asn(64512u32) &&
       is_bogon_asn(65535u32) && is_bogon_asn(65536u32) && is_bogon_asn(4200000001u32) &&
       is_bogon_asn(4294967295u32) && !is_bogon_asn(13335u32) && !is_bogon_asn(396982u32) {
      pass = pass + 1usize; dig = fnv1a_u32(dig, 120u32)
    } else { fail = fail + 1usize }

    // Cases 21..28: Malformed Wire & ROA Fail-Closed Rejects
    // 21: Bad marker
    let _k0: i64 = bgp_encode_keepalive(w1, 0usize, 4096usize)
    w1[7usize] = 0u8
    if bgp_decode_msg(w1, 0usize, 19usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata) == ERR_BAD_MARKER {
      pass = pass + 1usize; dig = fnv1a_u32(dig, 121u32)
    } else { fail = fail + 1usize }

    // 22: Length < 19 and Length > 4096
    let _k1: i64 = bgp_encode_keepalive(w1, 0usize, 4096usize)
    wr_u16_be(w1, 16usize, 18u16)
    let r22a: i32 = bgp_decode_msg(w1, 0usize, 19usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    wr_u16_be(w1, 16usize, 4097u16)
    let r22b: i32 = bgp_decode_msg(w1, 0usize, 4096usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    if r22a == ERR_BAD_LENGTH && r22b == ERR_BAD_LENGTH { pass = pass + 1usize; dig = fnv1a_u32(dig, 122u32) } else { fail = fail + 1usize }

    // 23: Unknown message type 5 and 0
    let _k2: i64 = bgp_encode_keepalive(w1, 0usize, 4096usize)
    w1[18usize] = 5u8
    let r23a: i32 = bgp_decode_msg(w1, 0usize, 19usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    w1[18usize] = 0u8
    let r23b: i32 = bgp_decode_msg(w1, 0usize, 19usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    if r23a == ERR_BAD_TYPE && r23b == ERR_BAD_TYPE { pass = pass + 1usize; dig = fnv1a_u32(dig, 123u32) } else { fail = fail + 1usize }

    // 24: Truncated UPDATE path attribute (attr claims len=10 inside pa_len=4)
    write_bgp_hdr(w1, 0usize, 27usize, BGP_UPDATE)
    wr_u16_be(w1, 19usize, 0u16)
    wr_u16_be(w1, 21usize, 4u16)
    w1[23usize] = 64u8; w1[24usize] = ATTR_ORIGIN; w1[25usize] = 10u8; w1[26usize] = 0u8
    if bgp_decode_msg(w1, 0usize, 27usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata) == ERR_TRUNCATED {
      pass = pass + 1usize; dig = fnv1a_u32(dig, 124u32)
    } else { fail = fail + 1usize }

    // 25: Bad prefix length (>32 IPv4 and >128 IPv6)
    write_bgp_hdr(w1, 0usize, 28usize, BGP_UPDATE)
    wr_u16_be(w1, 19usize, 5u16) // 1 withdrawn prefix with plen=33
    w1[21usize] = 33u8; w1[22usize] = 1u8; w1[23usize] = 2u8; w1[24usize] = 3u8; w1[25usize] = 4u8
    wr_u16_be(w1, 26usize, 0u16)
    let r25a: i32 = bgp_decode_msg(w1, 0usize, 28usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    // IPv6 plen=129 in MP_UNREACH_NLRI
    write_bgp_hdr(w1, 0usize, 30usize, BGP_UPDATE)
    wr_u16_be(w1, 19usize, 0u16); wr_u16_be(w1, 21usize, 7u16)
    w1[23usize] = 128u8; w1[24usize] = ATTR_MP_UNREACH_NLRI; w1[25usize] = 4u8
    wr_u16_be(w1, 26usize, 2u16); w1[28usize] = 1u8; w1[29usize] = 129u8
    let r25b: i32 = bgp_decode_msg(w1, 0usize, 30usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    if r25a == ERR_BAD_PREFIX_LEN && r25b == ERR_BAD_PREFIX_LEN { pass = pass + 1usize; dig = fnv1a_u32(dig, 125u32) } else { fail = fail + 1usize }

    // 26: Duplicate path attribute ORIGIN
    write_bgp_hdr(w1, 0usize, 31usize, BGP_UPDATE)
    wr_u16_be(w1, 19usize, 0u16); wr_u16_be(w1, 21usize, 8u16)
    w1[23usize] = 64u8; w1[24usize] = ATTR_ORIGIN; w1[25usize] = 1u8; w1[26usize] = 0u8
    w1[27usize] = 64u8; w1[28usize] = ATTR_ORIGIN; w1[29usize] = 1u8; w1[30usize] = 0u8
    if bgp_decode_msg(w1, 0usize, 31usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata) == ERR_DUP_ATTR {
      pass = pass + 1usize; dig = fnv1a_u32(dig, 126u32)
    } else { fail = fail + 1usize }

    // 27: Unknown critical transitive attr (code 99, flags 0xC0) + partial bit on non-transitive (flags 0xA0)
    write_bgp_hdr(w1, 0usize, 27usize, BGP_UPDATE)
    wr_u16_be(w1, 19usize, 0u16); wr_u16_be(w1, 21usize, 4u16)
    w1[23usize] = 192u8; w1[24usize] = 99u8; w1[25usize] = 1u8; w1[26usize] = 1u8
    let r27a: i32 = bgp_decode_msg(w1, 0usize, 27usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    w1[23usize] = 160u8; w1[24usize] = ATTR_MED; w1[25usize] = 1u8; w1[26usize] = 1u8
    let r27b: i32 = bgp_decode_msg(w1, 0usize, 27usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    if r27a == ERR_UNKNOWN_ATTR && r27b == ERR_BAD_ATTR_FLAGS { pass = pass + 1usize; dig = fnv1a_u32(dig, 127u32) } else { fail = fail + 1usize }

    // 28: Missing mandatory NEXT_HOP, bad OPEN hold_time=1, malformed ROA, NUL byte in ROA
    write_bgp_hdr(w1, 0usize, 29usize, BGP_UPDATE)
    wr_u16_be(w1, 19usize, 0u16); wr_u16_be(w1, 21usize, 4u16)
    w1[23usize] = 64u8; w1[24usize] = ATTR_ORIGIN; w1[25usize] = 1u8; w1[26usize] = 0u8
    w1[27usize] = 8u8; w1[28usize] = 10u8 // 10.0.0.0/8 without AS_PATH/NEXT_HOP
    let r28a: i32 = bgp_decode_msg(w1, 0usize, 29usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    let ol_bad: i64 = bgp_encode_open(13335u32, 1u16, 16909060u32, false, false, false, w1, 0usize, 4096usize)
    let r28b: i32 = bgp_decode_msg(w1, 0usize, ol_bad as usize, true, meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
    let bad_roa: str = "198.51.100.0/24 20 AS13335\n" // max_len < plen
    let mut brb = alloc<u8>(64usize) in tr
    for k in 0usize..bad_roa.len() { brb[k] = str_byte(bad_roa, k) }
    let mut r4c_t = alloc<usize>(1usize) in tr
    let mut r6c_t = alloc<usize>(1usize) in tr
    let mut r6_roa_t = alloc<u64>(8usize) in tr
    r4c_t[0usize] = 0usize; r6c_t[0usize] = 0usize
    let r28c: i32 = parse_roa_text(brb, bad_roa.len(), pat4, nn4, 512usize, r4_roa, r4c_t, 8usize,
      pat6, nn6, 512usize, r6_roa_t, r6c_t, 8usize)
    brb[4usize] = 0u8
    let r28d: i32 = parse_roa_text(brb, bad_roa.len(), pat4, nn4, 512usize, r4_roa, r4c_t, 8usize,
      pat6, nn6, 512usize, r6_roa_t, r6c_t, 8usize)
    if r28a == ERR_MISSING_MANDATORY && r28b == ERR_BAD_HOLD_TIME && r28c == ERR_BAD_ROA && r28d == ERR_NUL_BYTE {
      pass = pass + 1usize; dig = fnv1a_u32(dig, 128u32)
    } else { fail = fail + 1usize }

    stdout_esc(color, "[1m")
    if fail == 0usize { stdout_esc(color, "[38;2;34;211;238m"); stdout_str("SELFTEST PASS") }
    else { stdout_esc(color, "[38;2;245;158;11m"); stdout_str("SELFTEST FAIL") }
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass as u64)
    stdout_str("/"); stdout_u64((pass + fail) as u64)
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    if fail == 0usize { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 10. Benchmark & Everyday CLI Commands
// ============================================================================

#tile(120)
fn run_bench_par(
  count: usize,
  roa4_pat: &[u32], roa4_roa: &[u64],
  roa6_pat: &[u64], roa6_roa: &[u64],
  c_msgs: &mut [u64], c_val: &mut [u64], c_iasn: &mut [u64], c_ilen: &mut [u64],
  c_nf: &mut [u64], c_leak: &mut [u64], c_bog: &mut [u64], c_loop: &mut [u64],
  c_bp: &mut [u64], c_lpm: &mut [u64], c_wb: &mut [u64], c_rc: &mut [i32],
  c_d0: &mut [u64], c_d1: &mut [u64]
) -> () {
  if c_msgs.len >= 120usize && c_val.len >= 120usize && c_iasn.len >= 120usize &&
     c_ilen.len >= 120usize && c_nf.len >= 120usize && c_leak.len >= 120usize &&
     c_bog.len >= 120usize && c_loop.len >= 120usize && c_bp.len >= 120usize &&
     c_lpm.len >= 120usize && c_wb.len >= 120usize && c_rc.len >= 120usize &&
     c_d0.len >= 120usize && c_d1.len >= 120usize {
    let max_shard_u: usize = (count / 240usize) + 2usize
    let scap: usize = max_shard_u * 112usize + 256usize
    par for c in 0usize..120usize {
      region lr {
        let mut wire_buf = alloc<u8>(scap) in lr
        let mut meta = alloc<u64>(32usize) in lr
        let mut asns = alloc<u32>(64usize) in lr
        let mut nlri = alloc<u64>(8usize) in lr
        let mut rib4 = alloc<u32>(2048usize) in lr
        let mut rib6 = alloc<u32>(1024usize) in lr
        let mut f4_pat = alloc<u32>(4096usize) in lr
        let mut f4_nn = alloc<usize>(1usize) in lr
        let mut f6_pat = alloc<u64>(4096usize) in lr
        let mut f6_nn = alloc<usize>(1usize) in lr
        let mut dummy_roa = alloc<u64>(1usize) in lr
        let mut lpm_pl = alloc<u8>(1usize) in lr
        let mut lst = alloc<u64>(12usize) in lr
        let mut lrc = alloc<i32>(1usize) in lr

        let mut tm: u64 = 0u64; let mut tv: u64 = 0u64; let mut tia: u64 = 0u64; let mut til: u64 = 0u64
        let mut tnf: u64 = 0u64; let mut tlk: u64 = 0u64; let mut tbg: u64 = 0u64; let mut tlp: u64 = 0u64
        let mut tbp: u64 = 0u64; let mut tlm: u64 = 0u64; let mut twb: u64 = 0u64
        let mut err_rc: i32 = OK
        let mut d0: u64 = 0u64; let mut d1: u64 = 0u64

        for k in 0usize..2usize {
          let s: usize = (c << 1usize) + k
          let u0: usize = (s * count) / 240usize
          let u1: usize = ((s + 1usize) * count) / 240usize
          bench_run_shard_bufs(s, u0, u1, roa4_pat, roa4_roa, roa6_pat, roa6_roa,
            wire_buf, scap, meta, asns, nlri, rib4, rib6, f4_pat, f4_nn, f6_pat, f6_nn,
            dummy_roa, lpm_pl, lst, lrc)
          if lrc[0usize] != OK && err_rc == OK { err_rc = lrc[0usize] }
          tm = tm + lst[0usize]; tv = tv + lst[1usize]; tia = tia + lst[2usize]; til = til + lst[3usize]
          tnf = tnf + lst[4usize]; tlk = tlk + lst[5usize]; tbg = tbg + lst[6usize]; tlp = tlp + lst[7usize]
          tbp = tbp + lst[8usize]; tlm = tlm + lst[9usize]; twb = twb + lst[11usize]
          if k == 0usize { d0 = lst[10usize] } else { d1 = lst[10usize] }
        }

        c_msgs[c] = tm; c_val[c] = tv; c_iasn[c] = tia; c_ilen[c] = til
        c_nf[c] = tnf; c_leak[c] = tlk; c_bog[c] = tbg; c_loop[c] = tlp
        c_bp[c] = tbp; c_lpm[c] = tlm; c_wb[c] = twb; c_rc[c] = err_rc
        c_d0[c] = d0; c_d1[c] = d1
      }
    }
  }
}

fn run_bench(count: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let n_shards: usize = if count < BENCH_SHARDS { count } else { BENCH_SHARDS }

    // Build shared read-only packed IPv4 & IPv6 Patricia ROA Tries (3,072 VRPs)
    let max_r4n: usize = 8192usize
    let mut roa4_pat = alloc<u32>(32768usize) in br
    let mut roa4_nn = alloc<usize>(1usize) in br
    let mut roa4_roa = alloc<u64>(2048usize) in br

    let max_r6n: usize = 4096usize
    let mut roa6_pat = alloc<u64>(16384usize) in br
    let mut roa6_nn = alloc<usize>(1usize) in br
    let mut roa6_roa = alloc<u64>(1024usize) in br

    let rrc: i32 = build_bench_roa_tables(
      roa4_pat, roa4_nn, max_r4n, roa4_roa,
      roa6_pat, roa6_nn, max_r6n, roa6_roa)
    if rrc != OK {
      stderr_str("phase_bgp bench: ROA build failed\n")
      return 1i32
    }

    let mut tot_wire_bytes: u64 = 0u64
    let mut tot_msgs: u64 = 0u64
    let mut tot_val: u64 = 0u64
    let mut tot_iasn: u64 = 0u64
    let mut tot_ilen: u64 = 0u64
    let mut tot_nf: u64 = 0u64
    let mut tot_leak: u64 = 0u64
    let mut tot_bog: u64 = 0u64
    let mut tot_loop: u64 = 0u64
    let mut tot_bp: u64 = 0u64
    let mut tot_lpm: u64 = 0u64
    let mut final_dig: u64 = FNV_OFFSET
    let mut bench_rc: i32 = OK

    let t0: u64 = now_ns()
    if jobs <= 1usize || n_shards < 240usize {
      let max_shard_u: usize = (count / n_shards) + 2usize
      let scap: usize = max_shard_u * 112usize + 256usize
      let mut wire_buf = alloc<u8>(scap) in br
      let mut meta = alloc<u64>(32usize) in br
      let mut asns = alloc<u32>(64usize) in br
      let mut nlri = alloc<u64>(8usize) in br
      let mut rib4 = alloc<u32>(2048usize) in br
      let mut rib6 = alloc<u32>(1024usize) in br
      let mut f4_pat = alloc<u32>(4096usize) in br
      let mut f4_nn = alloc<usize>(1usize) in br
      let mut f6_pat = alloc<u64>(4096usize) in br
      let mut f6_nn = alloc<usize>(1usize) in br
      let mut dummy_roa = alloc<u64>(1usize) in br
      let mut lpm_pl = alloc<u8>(1usize) in br
      let mut lst = alloc<u64>(12usize) in br
      let mut lrc = alloc<i32>(1usize) in br
      for s in 0usize..n_shards {
        let u0: usize = (s * count) / n_shards
        let u1: usize = ((s + 1usize) * count) / n_shards
        bench_run_shard_bufs(s, u0, u1, roa4_pat, roa4_roa, roa6_pat, roa6_roa,
          wire_buf, scap, meta, asns, nlri, rib4, rib6, f4_pat, f4_nn, f6_pat, f6_nn,
          dummy_roa, lpm_pl, lst, lrc)
        if lrc[0usize] != OK && bench_rc == OK { bench_rc = lrc[0usize] }
        tot_msgs = tot_msgs + lst[0usize]
        tot_val = tot_val + lst[1usize]
        tot_iasn = tot_iasn + lst[2usize]
        tot_ilen = tot_ilen + lst[3usize]
        tot_nf = tot_nf + lst[4usize]
        tot_leak = tot_leak + lst[5usize]
        tot_bog = tot_bog + lst[6usize]
        tot_loop = tot_loop + lst[7usize]
        tot_bp = tot_bp + lst[8usize]
        tot_lpm = tot_lpm + lst[9usize]
        tot_wire_bytes = tot_wire_bytes + lst[11usize]
        final_dig = fnv1a_u64(final_dig, lst[10usize])
      }
    } else {
      let mut c_msgs = alloc<u64>(120usize) in br
      let mut c_val = alloc<u64>(120usize) in br
      let mut c_iasn = alloc<u64>(120usize) in br
      let mut c_ilen = alloc<u64>(120usize) in br
      let mut c_nf = alloc<u64>(120usize) in br
      let mut c_leak = alloc<u64>(120usize) in br
      let mut c_bog = alloc<u64>(120usize) in br
      let mut c_loop = alloc<u64>(120usize) in br
      let mut c_bp = alloc<u64>(120usize) in br
      let mut c_lpm = alloc<u64>(120usize) in br
      let mut c_wb = alloc<u64>(120usize) in br
      let mut c_rc = alloc<i32>(120usize) in br
      let mut c_d0 = alloc<u64>(120usize) in br
      let mut c_d1 = alloc<u64>(120usize) in br
      run_bench_par(count, roa4_pat, roa4_roa, roa6_pat, roa6_roa,
        c_msgs, c_val, c_iasn, c_ilen, c_nf, c_leak, c_bog, c_loop, c_bp, c_lpm, c_wb, c_rc,
        c_d0, c_d1)
      for c in 0usize..120usize {
        if c_rc[c] != OK && bench_rc == OK { bench_rc = c_rc[c] }
        tot_msgs = tot_msgs + c_msgs[c]
        tot_val = tot_val + c_val[c]
        tot_iasn = tot_iasn + c_iasn[c]
        tot_ilen = tot_ilen + c_ilen[c]
        tot_nf = tot_nf + c_nf[c]
        tot_leak = tot_leak + c_leak[c]
        tot_bog = tot_bog + c_bog[c]
        tot_loop = tot_loop + c_loop[c]
        tot_bp = tot_bp + c_bp[c]
        tot_lpm = tot_lpm + c_lpm[c]
        tot_wire_bytes = tot_wire_bytes + c_wb[c]
        final_dig = fnv1a_u64(final_dig, c_d0[c])
        final_dig = fnv1a_u64(final_dig, c_d1[c])
      }
    }
    let t1: u64 = now_ns()

    if bench_rc != OK {
      stderr_str("phase_bgp bench error: "); stderr_str(err_name(bench_rc)); stderr_str("\n")
      return 1i32
    }

    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let inner_c: u64 = (dt_ns + 5000u64) / 10000u64
    let ups: u64 = (tot_msgs * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_BGP BENCH"); stdout_esc(color, "[0m")
    stdout_str(" updates="); stdout_u64(tot_msgs)
    stdout_str(" wire_bytes="); stdout_u64(tot_wire_bytes)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(inner_c)
    stdout_str(" upd_per_sec="); stdout_u64(ups)
    stdout_str(" valid="); stdout_u64(tot_val)
    stdout_str(" inv_asn="); stdout_u64(tot_iasn)
    stdout_str(" inv_len="); stdout_u64(tot_ilen)
    stdout_str(" not_found="); stdout_u64(tot_nf)
    stdout_str(" leaks="); stdout_u64(tot_leak)
    stdout_str(" bogons="); stdout_u64(tot_bog)
    stdout_str(" loops="); stdout_u64(tot_loop)
    stdout_str(" bp_wins="); stdout_u64(tot_bp)
    stdout_str(" lpm_hits="); stdout_u64(tot_lpm)
    stdout_str(" digest="); stdout_hex_u64(final_dig)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_bgp"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase RFC 4271/4760/6793/6811/9234 BGP-4, Best-Path, LPM FIB & RPKI ROV Engine\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_bgp selftest [--no-color]\n")
  stdout_str("  phase_bgp inspect (<file.bgp> | --hex <hex>) [--roa <file.roa>] [--local-asn N] [--peer-role customer|peer|provider] [--peer-asn N] [--no-color]\n")
  stdout_str("  phase_bgp roundtrip (<file.bgp> | --hex <hex>) [--no-color]\n")
  stdout_str("  phase_bgp rov <file.bgp> --roa <file.roa> [--local-asn N] [--peer-role customer|peer|provider] [--no-color]\n")
  stdout_str("  phase_bgp lpm <file.bgp> --query <ip> [--no-color]\n")
  stdout_str("  phase_bgp dump-corpus <out.bgp> [--count 500000] [--no-color]\n")
  stdout_str("  phase_bgp bench [--count 500000] [--jobs 1|15] [--no-color]\n")
}

// ============================================================================
// 11. Strict Fail-Closed CLI Entrypoint (0=ok, 1=bad input, 2=usage error)
// ============================================================================

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(16384usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut in_path = alloc<u8>(4096usize) in mr
    let mut in_len: usize = 0usize
    let mut roa_path = alloc<u8>(4096usize) in mr
    let mut roa_len: usize = 0usize
    let mut hex_buf = alloc<u8>(16384usize) in mr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut query_buf = alloc<u8>(128usize) in mr
    let mut query_len: usize = 0usize
    let mut count: usize = 500000usize
    let mut jobs: usize = 15usize
    let mut local_asn: u32 = BENCH_LOCAL_ASN
    let mut peer_role: u8 = ROLE_PROVIDER
    let mut peer_asn: u32 = 0u32
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let n_i: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if n_i < 0i64 { 0usize } else { n_i as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--hex") {
        if ai + 1usize >= argc { stderr_str("phase_bgp: --hex requires value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn <= 0i64 { stderr_str("phase_bgp: invalid --hex\n"); return 2i32 }
        hex_len = vn as usize; has_hex = true
      } else if arg_eq(tmp, n, "--roa") {
        if ai + 1usize >= argc { stderr_str("phase_bgp: --roa requires path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, roa_path)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_bgp: invalid --roa path\n"); return 2i32 }
        roa_len = vn as usize; roa_path[roa_len] = 0u8
      } else if arg_eq(tmp, n, "--query") {
        if ai + 1usize >= argc { stderr_str("phase_bgp: --query requires IP\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, query_buf)
        if vn <= 0i64 || (vn as usize) >= 127usize { stderr_str("phase_bgp: invalid --query\n"); return 2i32 }
        query_len = vn as usize
      } else if arg_eq(tmp, n, "--count") {
        if ai + 1usize >= argc { stderr_str("phase_bgp: --count requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 { stderr_str("phase_bgp: --count must be > 0\n"); return 2i32 }
        count = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_bgp: --jobs requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 { stderr_str("phase_bgp: --jobs must be > 0\n"); return 2i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--local-asn") {
        if ai + 1usize >= argc { stderr_str("phase_bgp: --local-asn requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 || pv > 4294967295i64 { stderr_str("phase_bgp: invalid --local-asn\n"); return 2i32 }
        local_asn = pv as u32
      } else if arg_eq(tmp, n, "--peer-asn") {
        if ai + 1usize >= argc { stderr_str("phase_bgp: --peer-asn requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 || pv > 4294967295i64 { stderr_str("phase_bgp: invalid --peer-asn\n"); return 2i32 }
        peer_asn = pv as u32
      } else if arg_eq(tmp, n, "--peer-role") {
        if ai + 1usize >= argc { stderr_str("phase_bgp: --peer-role requires role\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "provider") { peer_role = ROLE_PROVIDER }
        else if arg_eq(tmp, vnu, "customer") { peer_role = ROLE_CUSTOMER }
        else if arg_eq(tmp, vnu, "peer") { peer_role = ROLE_PEER }
        else if arg_eq(tmp, vnu, "rs-client") { peer_role = ROLE_RS_CLIENT }
        else if arg_eq(tmp, vnu, "rs-server") { peer_role = ROLE_RS_SERVER }
        else { stderr_str("phase_bgp: unknown --peer-role\n"); return 2i32 }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_bgp: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_bgp: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if in_len == 0usize {
        if n >= 4095usize { stderr_str("phase_bgp: path too long\n"); return 2i32 }
        for k in 0usize..n { in_path[k] = tmp[k] }
        in_len = n; in_path[in_len] = 0u8
      } else {
        stderr_str("phase_bgp: unexpected positional argument\n")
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

    if arg_eq(cmd, cmd_len, "dump-corpus") {
      if in_len == 0usize { stderr_str("phase_bgp dump-corpus: requires <out.bgp>\n"); return 2i32 }
      let n_sh: usize = if count < BENCH_SHARDS { count } else { BENCH_SHARDS }
      let wire_cap: usize = count * BENCH_SLOT_STRIDE
      let mut out_flat = alloc<u8>(wire_cap) in mr
      let mut sbuf = alloc<u8>(524288usize) in mr
      let mut fpos: usize = 0usize
      for s in 0usize..n_sh {
        let u0: usize = (s * count) / n_sh
        let u1: usize = ((s + 1usize) * count) / n_sh
        let blen: usize = bench_generate_shard(s, u0, u1, sbuf, 524288usize)
        for k in 0usize..blen { out_flat[fpos + k] = sbuf[k] }
        fpos = fpos + blen
      }
      let wr: i64 = write_file_all(in_path, out_flat, fpos)
      if wr < 0i64 { stderr_str("phase_bgp dump-corpus: write failed\n"); return 1i32 }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("CORPUS WRITTEN"); stdout_esc(color, "[0m")
      stdout_str(" updates="); stdout_u64(count as u64)
      stdout_str(" wire_bytes="); stdout_u64(fpos as u64)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "inspect") || arg_eq(cmd, cmd_len, "roundtrip") ||
       arg_eq(cmd, cmd_len, "rov") || arg_eq(cmd, cmd_len, "lpm") {
      let fcap: usize = 67108864usize // 64 MiB stream cap
      let mut raw = alloc<u8>(if has_hex { 65536usize } else { fcap }) in mr
      let mut rlen: usize = 0usize
      if has_hex {
        let dl: i64 = decode_hex_bytes(hex_buf, hex_len, raw, 65536usize)
        if dl <= 0i64 { stderr_str("phase_bgp: invalid --hex payload\n"); return 1i32 }
        rlen = dl as usize
      } else if in_len > 0usize {
        let rl: i64 = read_file_all(in_path, raw, fcap)
        if rl <= 0i64 { stderr_str("phase_bgp: failed to read input file\n"); return 1i32 }
        rlen = rl as usize
      } else {
        stderr_str("phase_bgp: requires <file.bgp> or --hex <hex>\n")
        return 2i32
      }

      // Optional ROA table loading (packed tries)
      let max_r4n: usize = 16384usize
      let mut r4_pat = alloc<u32>(65536usize) in mr
      let mut r4_nn = alloc<usize>(1usize) in mr
      let mut r4_roa = alloc<u64>(8192usize) in mr
      let mut r4_cnt = alloc<usize>(1usize) in mr
      pat4_init(r4_pat, r4_nn)
      r4_cnt[0usize] = 0usize

      let max_r6n: usize = 16384usize
      let mut r6_pat = alloc<u64>(65536usize) in mr
      let mut r6_nn = alloc<usize>(1usize) in mr
      let mut r6_roa = alloc<u64>(8192usize) in mr
      let mut r6_cnt = alloc<usize>(1usize) in mr
      pat6_init(r6_pat, r6_nn)
      r6_cnt[0usize] = 0usize

      if arg_eq(cmd, cmd_len, "rov") && roa_len == 0usize {
        stderr_str("phase_bgp rov: requires --roa <file.roa>\n")
        return 2i32
      }
      if roa_len > 0usize {
        let mut rtxt = alloc<u8>(4194304usize) in mr
        let rtl: i64 = read_file_all(roa_path, rtxt, 4194304usize)
        if rtl < 0i64 { stderr_str("phase_bgp: failed to read ROA file\n"); return 1i32 }
        let prc: i32 = parse_roa_text(rtxt, rtl as usize,
          r4_pat, r4_nn, max_r4n, r4_roa, r4_cnt, 8192usize,
          r6_pat, r6_nn, max_r6n, r6_roa, r6_cnt, 8192usize)
        if prc != OK {
          stderr_str("phase_bgp: REJECTED ROA "); stderr_str(err_name(prc)); stderr_str("\n")
          return 1i32
        }
      }

      // LPM FIB tables for `lpm` command
      let max_f: usize = 65536usize
      let mut f4_pat = alloc<u32>(262144usize) in mr
      let mut f4_nn = alloc<usize>(1usize) in mr
      let mut dnx = alloc<u64>(1usize) in mr
      pat4_init(f4_pat, f4_nn)

      let mut f6_pat = alloc<u64>(262144usize) in mr
      let mut f6_nn = alloc<usize>(1usize) in mr
      pat6_init(f6_pat, f6_nn)

      let mut meta = alloc<u64>(M_MSG_SLOTS) in mr
      let mut asns = alloc<u32>(MAX_ASNS) in mr
      let mut comms = alloc<u32>(MAX_COMMS) in mr
      let mut wd4_a = alloc<u32>(MAX_WD) in mr
      let mut wd4_p = alloc<u8>(MAX_WD) in mr
      let mut wd6_hi = alloc<u64>(MAX_WD) in mr
      let mut wd6_lo = alloc<u64>(MAX_WD) in mr
      let mut wd6_p = alloc<u8>(MAX_WD) in mr
      let mut n4_a = alloc<u32>(MAX_NLRI) in mr
      let mut n4_p = alloc<u8>(MAX_NLRI) in mr
      let mut n6_hi = alloc<u64>(MAX_NLRI) in mr
      let mut n6_lo = alloc<u64>(MAX_NLRI) in mr
      let mut n6_p = alloc<u8>(MAX_NLRI) in mr
      let mut ndata = alloc<u8>(64usize) in mr
      let mut enc = alloc<u8>(4096usize) in mr

      let mut pos: usize = 0usize
      let mut n_msgs: u64 = 0u64
      let mut c_valid: u64 = 0u64
      let mut c_iasn: u64 = 0u64
      let mut c_ilen: u64 = 0u64
      let mut c_nf: u64 = 0u64
      let mut c_leaks: u64 = 0u64
      let mut c_bogons: u64 = 0u64
      let mut c_loops: u64 = 0u64
      let mut dig: u64 = FNV_OFFSET

      while pos < rlen {
        let rc: i32 = bgp_decode_msg(raw, pos, rlen, true, meta, asns, comms,
          wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p, n4_a, n4_p, n6_hi, n6_lo, n6_p, ndata)
        if rc != OK {
          stderr_str("phase_bgp: REJECTED "); stderr_str(err_name(rc)); stderr_str("\n")
          return 1i32
        }
        let mlen: usize = meta[M_LEN] as usize
        let mtype: u8 = meta[M_TYPE] as u8
        n_msgs = n_msgs + 1u64
        dig = fnv1a_u32(dig, (mtype as u32) | ((mlen as u32) << 8u32))

        if arg_eq(cmd, cmd_len, "roundtrip") {
          let mut elen: i64 = -1i64
          if mtype == BGP_KEEPALIVE {
            elen = bgp_encode_keepalive(enc, 0usize, 4096usize)
          } else if mtype == BGP_NOTIFICATION {
            elen = bgp_encode_notification(meta[M_NOTIF_CODE] as u8, meta[M_NOTIF_SUB] as u8, ndata, meta[M_NOTIF_DLEN] as usize, enc, 0usize, 4096usize)
          } else if mtype == BGP_OPEN {
            let of: u64 = meta[M_OPEN_FLAGS]
            elen = bgp_encode_open(meta[M_OPEN_AS4] as u32, meta[M_OPEN_HOLD] as u16, meta[M_OPEN_BGP_ID] as u32,
              (of & 2u64) != 0u64, (of & 4u64) != 0u64, (of & 1u64) != 0u64, enc, 0usize, 4096usize)
          } else {
            elen = bgp_encode_update(meta, asns, comms, wd4_a, wd4_p, wd6_hi, wd6_lo, wd6_p,
              n4_a, n4_p, n6_hi, n6_lo, n6_p, enc, 0usize, 4096usize)
          }
          if elen != (mlen as i64) {
            stderr_str("phase_bgp roundtrip: wire length mismatch\n")
            return 1i32
          }
          for k in 0usize..mlen {
            if raw[pos + k] != enc[k] {
              stderr_str("phase_bgp roundtrip: wire byte mismatch\n")
              return 1i32
            }
          }
        }

        if mtype == BGP_UPDATE {
          let ac: usize = meta[M_AS_CNT] as usize
          let af: u64 = meta[M_ATTR_FLAGS]
          let orig_asn: u32 = meta[M_ORIGIN_ASN] as u32
          let orig_set: bool = (af & 64u64) != 0u64
          let eff_peer: u32 = if peer_asn != 0u32 { peer_asn } else { meta[M_NEIGHBOR_ASN] as u32 }
          let is_lp: bool = has_as_loop(asns, ac, local_asn)
          let is_bg: bool = has_bogon_asn(asns, ac)
          let is_lk: bool = is_route_leak(peer_role, eff_peer, (af & 32u64) != 0u64, meta[M_OTC_ASN] as u32, asns, ac)
          if is_lp { c_loops = c_loops + 1u64 }
          if is_bg { c_bogons = c_bogons + 1u64 }
          if is_lk { c_leaks = c_leaks + 1u64 }

          let n4c: usize = meta[M_NLRI_V4_CNT] as usize
          for i in 0usize..n4c {
            let rv: u8 = pat4_rov(n4_a[i], n4_p[i], orig_asn, orig_set, r4_pat, r4_roa)
            if rv == ROV_VALID { c_valid = c_valid + 1u64 }
            else if rv == ROV_INVALID_ASN { c_iasn = c_iasn + 1u64 }
            else if rv == ROV_INVALID_LENGTH { c_ilen = c_ilen + 1u64 }
            else { c_nf = c_nf + 1u64 }
            dig = fnv1a_u32(dig, n4_a[i] ^ ((rv as u32) << 24u32) ^ (n4_p[i] as u32))
            if arg_eq(cmd, cmd_len, "lpm") && !is_lp {
              let irc: i32 = pat4_insert(n4_a[i], n4_p[i], meta[M_NEXT_HOP_V4] as u32, false, f4_pat, dnx, f4_nn, max_f)
              if irc != OK { stderr_str("phase_bgp lpm: FIB capacity exceeded\n"); return 1i32 }
            }
          }
          let n6c: usize = meta[M_NLRI_V6_CNT] as usize
          for i in 0usize..n6c {
            let rv: u8 = pat6_rov(n6_hi[i], n6_lo[i], n6_p[i], orig_asn, orig_set, r6_pat, r6_roa)
            if rv == ROV_VALID { c_valid = c_valid + 1u64 }
            else if rv == ROV_INVALID_ASN { c_iasn = c_iasn + 1u64 }
            else if rv == ROV_INVALID_LENGTH { c_ilen = c_ilen + 1u64 }
            else { c_nf = c_nf + 1u64 }
            dig = fnv1a_u32(dig, ((n6_hi[i] & 4294967295u64) as u32) ^ ((rv as u32) << 24u32) ^ (n6_p[i] as u32))
            if arg_eq(cmd, cmd_len, "lpm") && !is_lp {
              let irc: i32 = pat6_insert(n6_hi[i], n6_lo[i], n6_p[i], (meta[M_NH_V6_LO] & 4294967295u64) as u32, false, f6_pat, dnx, f6_nn, max_f)
              if irc != OK { stderr_str("phase_bgp lpm: FIB capacity exceeded\n"); return 1i32 }
            }
          }
        }
        pos = pos + mlen
      }

      if arg_eq(cmd, cmd_len, "lpm") {
        if query_len == 0usize { stderr_str("phase_bgp lpm: requires --query <ip>\n"); return 2i32 }
        let mut is_v6q: bool = false
        for k in 0usize..query_len { if query_buf[k] == 58u8 { is_v6q = true } }
        let mut lpl = alloc<u8>(1usize) in mr
        if !is_v6q {
          let mut q4 = alloc<u32>(1usize) in mr
          if !parse_ipv4_text(query_buf, 0usize, query_len, q4) {
            stderr_str("phase_bgp lpm: invalid IPv4 --query\n"); return 1i32
          }
          let nh: u32 = pat4_lpm(q4[0usize], f4_pat, lpl)
          stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
          stdout_str("LPM4"); stdout_esc(color, "[0m")
          stdout_str(" query="); stdout_ipv4(q4[0usize])
          if nh == NONE_U32 {
            stdout_str(" match=NONE\n")
          } else {
            stdout_str(" plen=/"); stdout_u64(lpl[0usize] as u64)
            stdout_str(" next_hop="); stdout_ipv4(nh); stdout_str("\n")
          }
        } else {
          let mut q6hi = alloc<u64>(1usize) in mr
          let mut q6lo = alloc<u64>(1usize) in mr
          if !parse_ipv6_text(query_buf, 0usize, query_len, q6hi, q6lo) {
            stderr_str("phase_bgp lpm: invalid IPv6 --query\n"); return 1i32
          }
          let nh: u32 = pat6_lpm(q6hi[0usize], q6lo[0usize], f6_pat, lpl)
          stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
          stdout_str("LPM6"); stdout_esc(color, "[0m")
          stdout_str(" query="); stdout_ipv6(q6hi[0usize], q6lo[0usize])
          if nh == NONE_U32 {
            stdout_str(" match=NONE\n")
          } else {
            stdout_str(" plen=/"); stdout_u64(lpl[0usize] as u64)
            stdout_str(" nh_tag="); stdout_u64(nh as u64); stdout_str("\n")
          }
        }
        return 0i32
      }

      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      if arg_eq(cmd, cmd_len, "roundtrip") { stdout_str("ROUNDTRIP OK") }
      else if arg_eq(cmd, cmd_len, "rov") { stdout_str("ROV OK") }
      else { stdout_str("INSPECT OK") }
      stdout_esc(color, "[0m")
      stdout_str(" msgs="); stdout_u64(n_msgs)
      stdout_str(" bytes="); stdout_u64(rlen as u64)
      stdout_str(" valid="); stdout_u64(c_valid)
      stdout_str(" inv_asn="); stdout_u64(c_iasn)
      stdout_str(" inv_len="); stdout_u64(c_ilen)
      stdout_str(" not_found="); stdout_u64(c_nf)
      stdout_str(" leaks="); stdout_u64(c_leaks)
      stdout_str(" bogons="); stdout_u64(c_bogons)
      stdout_str(" loops="); stdout_u64(c_loops)
      stdout_str(" digest="); stdout_hex_u64(dig)
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_bgp: unknown command (try --help)\n")
    2i32
  }
}
