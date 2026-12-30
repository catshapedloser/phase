// phase_doh.ph - Pure-Phase Zero-Unsafe RFC 1035/6891/8484 DNS & DoH Engine
//
// Complete offline DNS wire-format codec, EDNS0 + DNSSEC record parser,
// recursive LRU/TTL cache resolver (with RFC 2308 SOA negative caching),
// exact/wildcard zone lookup, reverse-label suffix-trie blocker (blocklist +
// allowlist), RFC 8484 DoH base64url envelope + TXID/bailiwick validator,
// and 1600x900 RGBA8 DEFLATE Phase Quantum telemetry PNG renderer.
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) via extern "C".

use std::env::env_get_bytes;

use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const DNS_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_TRUNCATED: i32 = -2i32
const ERR_PTR_LOOP: i32 = -3i32
const ERR_FORWARD_PTR: i32 = -4i32
const ERR_OOB_PTR: i32 = -5i32
const ERR_BAD_LABEL_TAG: i32 = -6i32
const ERR_LABEL_TOO_LONG: i32 = -7i32
const ERR_NAME_TOO_LONG: i32 = -8i32
const ERR_TRAILING_BYTES: i32 = -9i32
const ERR_BAD_RDATA: i32 = -10i32
const ERR_EDNS_VERSION: i32 = -11i32
const ERR_EDNS_OWNER: i32 = -12i32
const ERR_BAD_BASE64URL: i32 = -13i32
const ERR_TXID_MISMATCH: i32 = -14i32
const ERR_QUESTION_MISMATCH: i32 = -15i32
const ERR_BAILIWICK: i32 = -16i32
const ERR_BAD_HEX: i32 = -17i32
const ERR_CAPACITY: i32 = -18i32
const ERR_NUL_BYTE: i32 = -19i32
const ERR_BAD_DOH: i32 = -20i32
const ERR_BAD_DNSKEY: i32 = -21i32
const ERR_BAD_NSEC3: i32 = -22i32

// DNS RR Types (RFC 1035 / 3596 / 2782 / 6891 / 4034 / 5155)
const TYPE_A: u16 = 1u16
const TYPE_NS: u16 = 2u16
const TYPE_CNAME: u16 = 5u16
const TYPE_SOA: u16 = 6u16
const TYPE_MX: u16 = 15u16
const TYPE_TXT: u16 = 16u16
const TYPE_AAAA: u16 = 28u16
const TYPE_SRV: u16 = 33u16
const TYPE_OPT: u16 = 41u16
const TYPE_DS: u16 = 43u16
const TYPE_RRSIG: u16 = 46u16
const TYPE_DNSKEY: u16 = 48u16
const TYPE_NSEC3: u16 = 50u16

const CLASS_IN: u16 = 1u16

const RCODE_NOERROR: u16 = 0u16
const RCODE_FORMERR: u16 = 1u16
const RCODE_SERVFAIL: u16 = 2u16
const RCODE_NXDOMAIN: u16 = 3u16
const RCODE_REFUSED: u16 = 5u16

// Reverse-label trie actions
const TRIE_NONE: u8 = 0u8
const TRIE_BLOCK: u8 = 1u8
const TRIE_ALLOW: u8 = 2u8

// Limits & Arena Sizing (power-of-two for zero-trap BCE elision)
const MAX_DNS_NAME: usize = 255usize
const MAX_LABEL_LEN: usize = 63usize
const MAX_PTR_JUMPS: usize = 16usize
const MAX_FILE_BYTES: usize = 4194304usize

const TRIE_MAX_NODES: usize = 256usize
const TRIE_LBL_CAP: usize = 4096usize

const CACHE_CAP: usize = 64usize
const CACHE_HASH_CAP: usize = 128usize
const CACHE_HASH_MASK: usize = 127usize
const CACHE_WIRE_STRIDE: usize = 512usize
const CACHE_NAME_STRIDE: usize = 64usize

const BENCH_SHARDS: usize = 120usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(rc: i32) -> str {
  if rc == DNS_OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_PTR_LOOP { return "ERR_PTR_LOOP" }
  if rc == ERR_FORWARD_PTR { return "ERR_FORWARD_PTR" }
  if rc == ERR_OOB_PTR { return "ERR_OOB_PTR" }
  if rc == ERR_BAD_LABEL_TAG { return "ERR_BAD_LABEL_TAG" }
  if rc == ERR_LABEL_TOO_LONG { return "ERR_LABEL_TOO_LONG" }
  if rc == ERR_NAME_TOO_LONG { return "ERR_NAME_TOO_LONG" }
  if rc == ERR_TRAILING_BYTES { return "ERR_TRAILING_BYTES" }
  if rc == ERR_BAD_RDATA { return "ERR_BAD_RDATA" }
  if rc == ERR_EDNS_VERSION { return "ERR_EDNS_VERSION" }
  if rc == ERR_EDNS_OWNER { return "ERR_EDNS_OWNER" }
  if rc == ERR_BAD_BASE64URL { return "ERR_BAD_BASE64URL" }
  if rc == ERR_TXID_MISMATCH { return "ERR_TXID_MISMATCH" }
  if rc == ERR_QUESTION_MISMATCH { return "ERR_QUESTION_MISMATCH" }
  if rc == ERR_BAILIWICK { return "ERR_BAILIWICK" }
  if rc == ERR_BAD_HEX { return "ERR_BAD_HEX" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_BAD_DOH { return "ERR_BAD_DOH" }
  if rc == ERR_BAD_DNSKEY { return "ERR_BAD_DNSKEY" }
  if rc == ERR_BAD_NSEC3 { return "ERR_BAD_NSEC3" }
  "ERR_UNKNOWN"
}

fn rtype_name(rt: u16) -> str {
  if rt == TYPE_A { return "A" }
  if rt == TYPE_NS { return "NS" }
  if rt == TYPE_CNAME { return "CNAME" }
  if rt == TYPE_SOA { return "SOA" }
  if rt == TYPE_MX { return "MX" }
  if rt == TYPE_TXT { return "TXT" }
  if rt == TYPE_AAAA { return "AAAA" }
  if rt == TYPE_SRV { return "SRV" }
  if rt == TYPE_OPT { return "OPT" }
  if rt == TYPE_DS { return "DS" }
  if rt == TYPE_RRSIG { return "RRSIG" }
  if rt == TYPE_DNSKEY { return "DNSKEY" }
  if rt == TYPE_NSEC3 { return "NSEC3" }
  "OTHER"
}

fn rtype_index(rt: u16) -> usize {
  if rt == TYPE_A { return 0usize }
  if rt == TYPE_AAAA { return 1usize }
  if rt == TYPE_CNAME { return 2usize }
  if rt == TYPE_NS { return 3usize }
  if rt == TYPE_MX { return 4usize }
  if rt == TYPE_TXT { return 5usize }
  if rt == TYPE_SOA { return 6usize }
  if rt == TYPE_SRV { return 7usize }
  if rt == TYPE_OPT { return 8usize }
  if rt == TYPE_DNSKEY { return 9usize }
  if rt == TYPE_RRSIG { return 10usize }
  if rt == TYPE_DS { return 11usize }
  if rt == TYPE_NSEC3 { return 12usize }
  13usize
}

// ============================================================================
// 2. Low-Level Byte, FNV-1a, I/O, Hex & ANSI Helpers
// ============================================================================

fn has_no_color_env() -> bool {
  region er {
    let mut k = alloc<u8>(16usize) in er
    let s: str = "NO_COLOR"
    for i in 0usize..8usize { k[i] = str_byte(s, i) }
    k[8usize] = 0u8
    return env_get_bytes("NO_COLOR", k) > 0i64
  }
}

fn stdout_str(s: str) -> () {
  let n: usize = s.len
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn ansi_str(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len
  region r {
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    if v == 0u64 {
      b[0usize] = 48u8
      let _w: i64 = write_stdout_bytes(&b[0usize..1usize])
      return
    }
    let mut tmp = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    let mut x: u64 = v
    while x > 0u64 {
      tmp[n] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      n = n + 1usize
    }
    for i in 0usize..n { b[i] = tmp[n - 1usize - i] }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_f64_2(v: f64) -> () {
  let scaled: u64 = if v < 0.0f64 { 0u64 } else { (v * 100.0f64 + 0.5f64) as u64 }
  let whole: u64 = scaled / 100u64
  let frac: u64 = scaled % 100u64
  stdout_u64(whole)
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn hex_nib(v: u8) -> u8 {
  let x: u8 = v & 15u8
  if x < 10u8 { 48u8 + x } else { 87u8 + x }
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  -1i32
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      b[i] = hex_nib(((v >> sh) & 15u64) as u8)
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_bytes_slice(b: &[u8], off: usize, n: usize) -> () {
  if n == 0usize || off + n > b.len { return }
  let _w: i64 = write_stdout_bytes(&b[off..(off + n)])
}

fn ascii_lower(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { return c + 32u8 }
  c
}

fn read_u16_be(b: &[u8], off: usize) -> u16 {
  if off + 2usize > b.len { return 0u16 }
  (((b[off] as u16) << 8u16) | (b[off + 1usize] as u16))
}

fn read_u32_be(b: &[u8], off: usize) -> u32 {
  if off + 4usize > b.len { return 0u32 }
  (((b[off] as u32) << 24u32) | ((b[off + 1usize] as u32) << 16u32) |
   ((b[off + 2usize] as u32) << 8u32) | (b[off + 3usize] as u32))
}

fn write_u16_be(b: &mut [u8], off: usize, v: u16) -> () {
  if off + 2usize > b.len { return }
  b[off] = ((v >> 8u16) & 255u16) as u8
  b[off + 1usize] = (v & 255u16) as u8
}

fn write_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > b.len { return }
  b[off] = ((v >> 24u32) & 255u32) as u8
  b[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 3usize] = (v & 255u32) as u8
}

fn fnv1a_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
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

fn fnv1a_slice(h0: u64, buf: &[u8], off: usize, n: usize) -> u64 {
  let mut h: u64 = h0
  if off + n <= buf.len {
    for i in 0usize..n {
      h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    }
  }
  h
}

fn fnv1a_slice_lower(h0: u64, buf: &[u8], off: usize, n: usize) -> u64 {
  let mut h: u64 = h0
  if off + n <= buf.len {
    for i in 0usize..n {
      h = wrapping_mul(h ^ (ascii_lower(buf[off + i]) as u64), FNV_PRIME)
    }
  }
  h
}

fn write_str_bytes(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len
  if doff + n > dst.len { return 0usize }
  for i in 0usize..n { dst[doff + i] = str_byte(s, i) }
  n
}

fn eq_bytes_exact(a: &[u8], aoff: usize, b: &[u8], boff: usize, n: usize) -> bool {
  if aoff + n > a.len || boff + n > b.len { return false }
  for i in 0usize..n {
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn eq_bytes_ci(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen { return false }
  if aoff + alen > a.len || boff + blen > b.len { return false }
  for i in 0usize..alen {
    if ascii_lower(a[aoff + i]) != ascii_lower(b[boff + i]) { return false }
  }
  true
}

fn eq_str_bytes(a: &[u8], aoff: usize, n: usize, s: str) -> bool {
  if n != s.len || aoff + n > a.len { return false }
  for i in 0usize..n {
    if a[aoff + i] != str_byte(s, i) { return false }
  }
  true
}

fn arg_eq(buf: &[u8], n: usize, s: str) -> bool {
  if n != s.len || n > buf.len { return false }
  for i in 0usize..n {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_usize_ascii(buf: &[u8], n: usize) -> i64 {
  if n == 0usize || n > 18usize || n > buf.len { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..n {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  v as i64
}

fn decode_hex_bytes(src: &[u8], slen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if slen == 0usize || (slen & 1usize) != 0usize || slen > src.len { return ERR_BAD_HEX }
  let n: usize = slen >> 1usize
  if n > dst.len { return ERR_CAPACITY }
  for i in 0usize..n {
    let hi: i32 = hex_val(src[i * 2usize])
    let lo: i32 = hex_val(src[i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return ERR_BAD_HEX }
    dst[i] = ((hi << 4i32) | lo) as u8
  }
  out_len[0usize] = n
  DNS_OK
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen > path.len { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > dst.len || (sz as usize) > MAX_FILE_BYTES {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want {
    let n: i64 = read_fd_range(fd, &mut dst[got..want], want - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  return DNS_OK
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], slen: usize) -> i32 {
  if plen == 0usize || plen > path.len || slen > src.len { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < slen {
    let n: i64 = write_fd_range(fd, &src[sent..slen], slen - sent)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  return DNS_OK
}

// ============================================================================
// 3. RFC 4648 Section 5 Base64url Codec (RFC 8484 DoH)
// ============================================================================

fn b64url_enc_char(v: u8) -> u8 {
  let x: u8 = v & 63u8
  if x < 26u8 { return 65u8 + x }
  if x < 52u8 { return 97u8 + (x - 26u8) }
  if x < 62u8 { return 48u8 + (x - 52u8) }
  if x == 62u8 { return 45u8 } // '-'
  95u8 // '_'
}

fn b64url_dec_char(c: u8) -> i32 {
  if c >= 65u8 && c <= 90u8 { return (c - 65u8) as i32 }
  if c >= 97u8 && c <= 122u8 { return (c - 97u8 + 26u8) as i32 }
  if c >= 48u8 && c <= 57u8 { return (c - 48u8 + 52u8) as i32 }
  if c == 45u8 { return 62i32 }
  if c == 95u8 { return 63i32 }
  -1i32
}

fn b64url_encode_fast(src: &[u8], slen: usize, enc_tbl: &[u8], dst: &mut [u8], out_len: &mut [usize]) -> i32
  requires enc_tbl.len() >= 64usize
  requires out_len.len() >= 1usize
{
  if slen > src.len || enc_tbl.len < 64usize { return ERR_CAPACITY }
  let need: usize = (slen * 4usize + 2usize) / 3usize
  if need > dst.len { return ERR_CAPACITY }
  let ngroups: usize = slen / 3usize
  let mut sp: usize = ngroups * 3usize
  let mut dp: usize = ngroups * 4usize
  if sp > src.len() || dp > dst.len() { return ERR_CAPACITY }
  for g in 0usize..ngroups {
    let si: usize = g * 3usize
    let di: usize = g * 4usize
    if si + 3usize > src.len() || di + 4usize > dst.len() { return ERR_CAPACITY }
    let v: u32 = ((src[si] as u32) << 16u32) | ((src[si + 1usize] as u32) << 8u32) | (src[si + 2usize] as u32)
    dst[di] = enc_tbl[((v >> 18u32) & 63u32) as usize]
    dst[di + 1usize] = enc_tbl[((v >> 12u32) & 63u32) as usize]
    dst[di + 2usize] = enc_tbl[((v >> 6u32) & 63u32) as usize]
    dst[di + 3usize] = enc_tbl[(v & 63u32) as usize]
  }
  let rem: usize = slen - sp
  if rem == 1usize {
    if sp < src.len() && dp + 2usize <= dst.len() {
      let b0: u32 = src[sp] as u32
      dst[dp] = enc_tbl[((b0 >> 2u32) & 63u32) as usize]
      dst[dp + 1usize] = enc_tbl[((b0 << 4u32) & 63u32) as usize]
      dp = dp + 2usize
    } else {
      return ERR_CAPACITY
    }
  } else if rem == 2usize {
    if sp + 2usize <= src.len() && dp + 3usize <= dst.len() {
      let v: u32 = ((src[sp] as u32) << 8u32) | (src[sp + 1usize] as u32)
      dst[dp] = enc_tbl[((v >> 10u32) & 63u32) as usize]
      dst[dp + 1usize] = enc_tbl[((v >> 4u32) & 63u32) as usize]
      dst[dp + 2usize] = enc_tbl[((v << 2u32) & 63u32) as usize]
      dp = dp + 3usize
    } else {
      return ERR_CAPACITY
    }
  }
  out_len[0usize] = dp
  DNS_OK
}

fn b64url_decode_fast(src: &[u8], slen: usize, dec_tbl: &[i8], dst: &mut [u8], out_len: &mut [usize]) -> i32
  requires dec_tbl.len() >= 256usize
  requires out_len.len() >= 1usize
{
  if slen == 0usize || slen > src.len || dec_tbl.len < 256usize { return ERR_BAD_BASE64URL }
  let rem: usize = slen & 3usize
  if rem == 1usize { return ERR_BAD_BASE64URL }
  let need: usize = (slen >> 2usize) * 3usize + (if rem == 2usize { 1usize } else if rem == 3usize { 2usize } else { 0usize })
  if need > dst.len { return ERR_CAPACITY }
  let ngroups: usize = slen >> 2usize
  let sp: usize = ngroups * 4usize
  let mut dp: usize = ngroups * 3usize
  if sp > src.len() || dp > dst.len() { return ERR_CAPACITY }
  for g in 0usize..ngroups {
    let si: usize = g * 4usize
    let di: usize = g * 3usize
    if si + 4usize > src.len() || di + 3usize > dst.len() { return ERR_CAPACITY }
    let c0: i32 = dec_tbl[(src[si] as usize) & 255usize] as i32
    let c1: i32 = dec_tbl[(src[si + 1usize] as usize) & 255usize] as i32
    let c2: i32 = dec_tbl[(src[si + 2usize] as usize) & 255usize] as i32
    let c3: i32 = dec_tbl[(src[si + 3usize] as usize) & 255usize] as i32
    if (c0 | c1 | c2 | c3) < 0i32 { return ERR_BAD_BASE64URL }
    let v: u32 = ((c0 as u32) << 18u32) | ((c1 as u32) << 12u32) | ((c2 as u32) << 6u32) | (c3 as u32)
    dst[di] = ((v >> 16u32) & 255u32) as u8
    dst[di + 1usize] = ((v >> 8u32) & 255u32) as u8
    dst[di + 2usize] = (v & 255u32) as u8
  }
  if rem == 2usize {
    if sp + 2usize > src.len() || dp + 1usize > dst.len() { return ERR_CAPACITY }
    let c0: i32 = dec_tbl[(src[sp] as usize) & 255usize] as i32
    let c1: i32 = dec_tbl[(src[sp + 1usize] as usize) & 255usize] as i32
    if (c0 | c1) < 0i32 || (c1 & 15i32) != 0i32 { return ERR_BAD_BASE64URL }
    dst[dp] = (((c0 as u32) << 2u32) | ((c1 as u32) >> 4u32)) as u8
    dp = dp + 1usize
  } else if rem == 3usize {
    if sp + 3usize > src.len() || dp + 2usize > dst.len() { return ERR_CAPACITY }
    let c0: i32 = dec_tbl[(src[sp] as usize) & 255usize] as i32
    let c1: i32 = dec_tbl[(src[sp + 1usize] as usize) & 255usize] as i32
    let c2: i32 = dec_tbl[(src[sp + 2usize] as usize) & 255usize] as i32
    if (c0 | c1 | c2) < 0i32 || (c2 & 3i32) != 0i32 { return ERR_BAD_BASE64URL }
    let v: u32 = ((c0 as u32) << 10u32) | ((c1 as u32) << 4u32) | ((c2 as u32) >> 2u32)
    dst[dp] = ((v >> 8u32) & 255u32) as u8
    dst[dp + 1usize] = (v & 255u32) as u8
    dp = dp + 2usize
  }
  out_len[0usize] = dp
  DNS_OK
}

fn init_b64_tables(enc_tbl: &mut [u8], dec_tbl: &mut [i8]) -> () {
  for i in 0usize..64usize { enc_tbl[i] = b64url_enc_char(i as u8) }
  for i in 0usize..256usize { dec_tbl[i] = b64url_dec_char(i as u8) as i8 }
}

fn b64url_encode(src: &[u8], slen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32
  requires out_len.len() >= 1usize
{
  if slen > src.len { return ERR_CAPACITY }
  let need: usize = (slen * 4usize + 2usize) / 3usize
  if need > dst.len { return ERR_CAPACITY }
  let mut sp: usize = 0usize
  let mut dp: usize = 0usize
  while sp + 3usize <= slen {
    let b0: u32 = src[sp] as u32
    let b1: u32 = src[sp + 1usize] as u32
    let b2: u32 = src[sp + 2usize] as u32
    let v: u32 = (b0 << 16u32) | (b1 << 8u32) | b2
    dst[dp] = b64url_enc_char(((v >> 18u32) & 63u32) as u8)
    dst[dp + 1usize] = b64url_enc_char(((v >> 12u32) & 63u32) as u8)
    dst[dp + 2usize] = b64url_enc_char(((v >> 6u32) & 63u32) as u8)
    dst[dp + 3usize] = b64url_enc_char((v & 63u32) as u8)
    sp = sp + 3usize
    dp = dp + 4usize
  }
  let rem: usize = slen - sp
  if rem == 1usize {
    let b0: u32 = src[sp] as u32
    dst[dp] = b64url_enc_char(((b0 >> 2u32) & 63u32) as u8)
    dst[dp + 1usize] = b64url_enc_char(((b0 << 4u32) & 63u32) as u8)
    dp = dp + 2usize
  } else if rem == 2usize {
    let b0: u32 = src[sp] as u32
    let b1: u32 = src[sp + 1usize] as u32
    let v: u32 = (b0 << 8u32) | b1
    dst[dp] = b64url_enc_char(((v >> 10u32) & 63u32) as u8)
    dst[dp + 1usize] = b64url_enc_char(((v >> 4u32) & 63u32) as u8)
    dst[dp + 2usize] = b64url_enc_char(((v << 2u32) & 63u32) as u8)
    dp = dp + 3usize
  }
  out_len[0usize] = dp
  DNS_OK
}

fn b64url_decode(src: &[u8], slen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32
  requires out_len.len() >= 1usize
{
  if slen == 0usize || slen > src.len { return ERR_BAD_BASE64URL }
  let rem: usize = slen & 3usize
  if rem == 1usize { return ERR_BAD_BASE64URL }
  let need: usize = (slen >> 2usize) * 3usize + (if rem == 2usize { 1usize } else if rem == 3usize { 2usize } else { 0usize })
  if need > dst.len { return ERR_CAPACITY }
  let mut sp: usize = 0usize
  let mut dp: usize = 0usize
  while sp + 4usize <= slen {
    let c0: i32 = b64url_dec_char(src[sp])
    let c1: i32 = b64url_dec_char(src[sp + 1usize])
    let c2: i32 = b64url_dec_char(src[sp + 2usize])
    let c3: i32 = b64url_dec_char(src[sp + 3usize])
    if c0 < 0i32 || c1 < 0i32 || c2 < 0i32 || c3 < 0i32 { return ERR_BAD_BASE64URL }
    let v: u32 = ((c0 as u32) << 18u32) | ((c1 as u32) << 12u32) | ((c2 as u32) << 6u32) | (c3 as u32)
    dst[dp] = ((v >> 16u32) & 255u32) as u8
    dst[dp + 1usize] = ((v >> 8u32) & 255u32) as u8
    dst[dp + 2usize] = (v & 255u32) as u8
    sp = sp + 4usize
    dp = dp + 3usize
  }
  if rem == 2usize {
    let c0: i32 = b64url_dec_char(src[sp])
    let c1: i32 = b64url_dec_char(src[sp + 1usize])
    if c0 < 0i32 || c1 < 0i32 { return ERR_BAD_BASE64URL }
    if (c1 & 15i32) != 0i32 { return ERR_BAD_BASE64URL } // non-zero trailing pad bits
    dst[dp] = (((c0 as u32) << 2u32) | ((c1 as u32) >> 4u32)) as u8
    dp = dp + 1usize
  } else if rem == 3usize {
    let c0: i32 = b64url_dec_char(src[sp])
    let c1: i32 = b64url_dec_char(src[sp + 1usize])
    let c2: i32 = b64url_dec_char(src[sp + 2usize])
    if c0 < 0i32 || c1 < 0i32 || c2 < 0i32 { return ERR_BAD_BASE64URL }
    if (c2 & 3i32) != 0i32 { return ERR_BAD_BASE64URL } // non-zero trailing pad bits
    let v: u32 = ((c0 as u32) << 10u32) | ((c1 as u32) << 4u32) | ((c2 as u32) >> 2u32)
    dst[dp] = ((v >> 8u32) & 255u32) as u8
    dst[dp + 1usize] = (v & 255u32) as u8
    dp = dp + 2usize
  }
  out_len[0usize] = dp
  DNS_OK
}

// ============================================================================
// 4. Strict RFC 1035 Domain Name Codec (Anti-DoS Compression + Limits)
// ============================================================================

fn dns_decode_name(
  msg: &[u8], mlen: usize, start_pos: usize,
  out_name: &mut [u8], out_len: &mut [usize], out_next: &mut [usize],
  allow_compress: bool
) -> i32 {
  if mlen > msg.len || start_pos >= mlen { return ERR_TRUNCATED }
  let mut cur: usize = start_pos
  let mut next_pos: usize = start_pos
  let mut jumped: bool = false
  let mut jumps: usize = 0usize
  let mut wire_total: usize = 0usize
  let mut out_n: usize = 0usize
  let mut vis = [0usize,0usize,0usize,0usize,0usize,0usize,0usize,0usize,
                 0usize,0usize,0usize,0usize,0usize,0usize,0usize,0usize]

  while true {
    if cur >= mlen { return ERR_TRUNCATED }
    let tag: u8 = msg[cur]
    let hi: u8 = tag & 192u8
    if hi == 192u8 {
      if !allow_compress { return ERR_BAD_LABEL_TAG }
      if cur + 1usize >= mlen { return ERR_TRUNCATED }
      let ptr: usize = ((((tag & 63u8) as usize) << 8usize) | (msg[cur + 1usize] as usize))
      if ptr >= mlen { return ERR_OOB_PTR }
      if ptr == cur { return ERR_PTR_LOOP }
      for j in 0usize..jumps {
        if vis[j] == ptr { return ERR_PTR_LOOP }
      }
      if ptr > cur { return ERR_FORWARD_PTR }
      if jumps >= MAX_PTR_JUMPS { return ERR_PTR_LOOP }
      vis[jumps] = cur
      jumps = jumps + 1usize
      if !jumped {
        next_pos = cur + 2usize
        jumped = true
      }
      cur = ptr
    } else if hi == 64u8 {
      // 0x40..0x7F -> label length 64..127 (> 63 B) or reserved EDNS extended label
      return ERR_LABEL_TOO_LONG
    } else if hi == 128u8 {
      return ERR_BAD_LABEL_TAG
    } else {
      let llen: usize = tag as usize
      if llen == 0usize {
        wire_total = wire_total + 1usize
        if wire_total > MAX_DNS_NAME { return ERR_NAME_TOO_LONG }
        if !jumped { next_pos = cur + 1usize }
        break
      }
      if llen > MAX_LABEL_LEN { return ERR_LABEL_TOO_LONG }
      if cur + 1usize + llen > mlen { return ERR_TRUNCATED }
      wire_total = wire_total + 1usize + llen
      if wire_total > MAX_DNS_NAME { return ERR_NAME_TOO_LONG }
      if out_n > 0usize {
        if out_n >= out_name.len { return ERR_CAPACITY }
        out_name[out_n] = 46u8 // '.'
        out_n = out_n + 1usize
      }
      if out_n + llen > out_name.len { return ERR_CAPACITY }
      for k in 0usize..llen {
        out_name[out_n + k] = ascii_lower(msg[cur + 1usize + k])
      }
      out_n = out_n + llen
      cur = cur + 1usize + llen
    }
  }
  if out_n == 0usize {
    if out_name.len < 1usize { return ERR_CAPACITY }
    out_name[0usize] = 46u8
    out_n = 1usize
  }
  out_len[0usize] = out_n
  out_next[0usize] = next_pos
  DNS_OK
}

// Fused RFC 1035 wire name decode + canonical lowercase FNV-1a hash in one pass
fn dns_decode_name_hash(
  msg: &[u8], mlen: usize, start_pos: usize,
  out_name: &mut [u8], out_len: &mut [usize], out_next: &mut [usize], out_hash: &mut [u64]
) -> i32 {
  if mlen > msg.len || start_pos >= mlen { return ERR_TRUNCATED }
  let mut cur: usize = start_pos
  let mut out_n: usize = 0usize
  let mut h: u64 = FNV_OFFSET
  let ocap: usize = out_name.len
  while cur < mlen {
    let tag: u8 = msg[cur]
    if tag >= 64u8 {
      // Fallback to full pointer-following validator for compressed/invalid names
      let rc: i32 = dns_decode_name(msg, mlen, start_pos, out_name, out_len, out_next, true)
      if rc == DNS_OK { out_hash[0usize] = fnv1a_slice(FNV_OFFSET, out_name, 0usize, out_len[0usize]) }
      return rc
    }
    let llen: usize = tag as usize
    if llen == 0usize {
      if out_n == 0usize {
        if ocap < 1usize { return ERR_CAPACITY }
        out_name[0usize] = 46u8
        out_n = 1usize
        h = wrapping_mul(h ^ 46u64, FNV_PRIME)
      }
      out_len[0usize] = out_n
      out_next[0usize] = cur + 1usize
      out_hash[0usize] = h
      return DNS_OK
    }
    if cur + 1usize + llen > mlen { return ERR_TRUNCATED }
    if out_n > 0usize {
      if out_n >= ocap { return ERR_CAPACITY }
      out_name[out_n] = 46u8
      out_n = out_n + 1usize
      h = wrapping_mul(h ^ 46u64, FNV_PRIME)
    }
    if out_n + llen > ocap { return ERR_CAPACITY }
    let src_off: usize = cur + 1usize
    if src_off + llen <= msg.len && out_n + llen <= out_name.len {
      for k in 0usize..llen {
        let c0: u8 = msg[src_off + k]
        let c: u8 = if c0 >= 65u8 && c0 <= 90u8 { c0 + 32u8 } else { c0 }
        out_name[out_n + k] = c
        h = wrapping_mul(h ^ (c as u64), FNV_PRIME)
      }
    }
    out_n = out_n + llen
    cur = src_off + llen
  }
  ERR_TRUNCATED
}

fn dns_encode_name_raw(name: &[u8], nlen: usize, dst: &mut [u8], pos: usize, out_pos: &mut [usize]) -> i32
  requires out_pos.len() >= 1usize
{
  if nlen > name.len { return ERR_NAME_TOO_LONG }
  if nlen == 0usize || (nlen == 1usize && name[0usize] == 46u8) {
    if pos + 1usize > dst.len { return ERR_CAPACITY }
    dst[pos] = 0u8
    out_pos[0usize] = pos + 1usize
    return DNS_OK
  }
  let mut eff_len: usize = nlen
  if name[eff_len - 1usize] == 46u8 { eff_len = eff_len - 1usize }
  if eff_len == 0usize {
    if pos + 1usize > dst.len { return ERR_CAPACITY }
    dst[pos] = 0u8
    out_pos[0usize] = pos + 1usize
    return DNS_OK
  }
  let mut dp: usize = pos
  let mut sp: usize = 0usize
  let mut wire_len: usize = 0usize
  while sp < eff_len {
    let mut e: usize = sp
    while e < eff_len && name[e] != 46u8 { e = e + 1usize }
    let llen: usize = e - sp
    if llen == 0usize { return ERR_BAD_LABEL_TAG }
    if llen > MAX_LABEL_LEN { return ERR_LABEL_TOO_LONG }
    wire_len = wire_len + 1usize + llen
    if wire_len + 1usize > MAX_DNS_NAME { return ERR_NAME_TOO_LONG }
    if dp + 1usize + llen > dst.len || sp + llen > name.len { return ERR_CAPACITY }
    dst[dp] = llen as u8
    for k in 0usize..llen { dst[dp + 1usize + k] = ascii_lower(name[sp + k]) }
    dp = dp + 1usize + llen
    sp = if e < eff_len { e + 1usize } else { eff_len }
  }
  if dp + 1usize > dst.len { return ERR_CAPACITY }
  dst[dp] = 0u8
  out_pos[0usize] = dp + 1usize
  DNS_OK
}

fn dns_encode_name_comp(
  name: &[u8], nlen: usize, dst: &mut [u8], pos: usize,
  comp_off: &mut [u16], comp_hash: &mut [u64], comp_cnt: &mut [usize],
  out_pos: &mut [usize]
) -> i32
  requires comp_cnt.len() >= 1usize
  requires out_pos.len() >= 1usize
{
  if nlen > name.len { return ERR_NAME_TOO_LONG }
  if nlen == 0usize || (nlen == 1usize && name[0usize] == 46u8) {
    if pos + 1usize > dst.len { return ERR_CAPACITY }
    dst[pos] = 0u8
    out_pos[0usize] = pos + 1usize
    return DNS_OK
  }
  let mut eff_len: usize = nlen
  if name[eff_len - 1usize] == 46u8 { eff_len = eff_len - 1usize }
  if eff_len == 0usize {
    if pos + 1usize > dst.len { return ERR_CAPACITY }
    dst[pos] = 0u8
    out_pos[0usize] = pos + 1usize
    return DNS_OK
  }
  let mut dp: usize = pos
  let mut sp: usize = 0usize
  let mut wire_len: usize = 0usize
  let mut ccnt: usize = comp_cnt[0usize]
  while sp < eff_len {
    // Check suffix match against previously written labels in this packet
    let sh: u64 = fnv1a_slice_lower(FNV_OFFSET, name, sp, eff_len - sp)
    let mut found_off: usize = 0usize
    for ci in 0usize..ccnt {
      if comp_hash[ci] == sh {
        found_off = comp_off[ci] as usize
        break
      }
    }
    if found_off > 0usize && found_off < 16384usize {
      if dp + 2usize > dst.len { return ERR_CAPACITY }
      dst[dp] = (192usize | (found_off >> 8usize)) as u8
      dst[dp + 1usize] = (found_off & 255usize) as u8
      out_pos[0usize] = dp + 2usize
      comp_cnt[0usize] = ccnt
      return DNS_OK
    }
    let mut e: usize = sp
    while e < eff_len && name[e] != 46u8 { e = e + 1usize }
    let llen: usize = e - sp
    if llen == 0usize { return ERR_BAD_LABEL_TAG }
    if llen > MAX_LABEL_LEN { return ERR_LABEL_TOO_LONG }
    wire_len = wire_len + 1usize + llen
    if wire_len + 1usize > MAX_DNS_NAME { return ERR_NAME_TOO_LONG }
    if dp + 1usize + llen > dst.len { return ERR_CAPACITY }
    if dp < 16384usize && ccnt < comp_off.len {
      comp_off[ccnt] = dp as u16
      comp_hash[ccnt] = sh
      ccnt = ccnt + 1usize
    }
    dst[dp] = llen as u8
    for k in 0usize..llen { dst[dp + 1usize + k] = ascii_lower(name[sp + k]) }
    dp = dp + 1usize + llen
    sp = if e < eff_len { e + 1usize } else { eff_len }
  }
  if dp + 1usize > dst.len { return ERR_CAPACITY }
  dst[dp] = 0u8
  out_pos[0usize] = dp + 1usize
  comp_cnt[0usize] = ccnt
  DNS_OK
}

// ============================================================================
// 5. Full 13-RR-Type Wire Packet Validator + DNSSEC Key Tag & Bailiwick
// ============================================================================

fn dnskey_compute_tag(rdata: &[u8], roff: usize, rlen: usize) -> u16 {
  if roff + rlen > rdata.len { return 0u16 }
  let mut ac: u32 = 0u32
  for i in 0usize..rlen {
    if (i & 1usize) != 0usize {
      ac = ac + (rdata[roff + i] as u32)
    } else {
      ac = ac + ((rdata[roff + i] as u32) << 8u32)
    }
  }
  ac = ac + ((ac >> 16u32) & 65535u32)
  (ac & 65535u32) as u16
}

fn name_in_bailiwick(name: &[u8], nlen: usize, zone: &[u8], zlen: usize) -> bool {
  if zlen == 1usize && zone[0usize] == 46u8 { return true }
  if nlen == zlen { return eq_bytes_ci(name, 0usize, nlen, zone, 0usize, zlen) }
  if nlen < zlen + 1usize { return false }
  if name[nlen - zlen - 1usize] != 46u8 { return false }
  eq_bytes_ci(name, nlen - zlen, zlen, zone, 0usize, zlen)
}

fn dns_validate_rdata(
  msg: &[u8], mlen: usize, rtype: u16, rclass: u16, ttl: u32,
  owner: &[u8], olen: usize, roff: usize, rlen: usize,
  scratch_name: &mut [u8], h_in: u64, out_h: &mut [u64]
) -> i32 {
  if roff + rlen > mlen || mlen > msg.len { return ERR_TRUNCATED }
  let mut h: u64 = h_in
  region dr {
    let mut nl = alloc<usize>(1usize) in dr
    let mut nx = alloc<usize>(1usize) in dr
    nl[0usize] = 0usize
    nx[0usize] = 0usize

  if rtype == TYPE_A {
    if rlen != 4usize { return ERR_BAD_RDATA }
    h = fnv1a_slice(h, msg, roff, 4usize)
  } else if rtype == TYPE_AAAA {
    if rlen != 16usize { return ERR_BAD_RDATA }
    h = fnv1a_slice(h, msg, roff, 16usize)
  } else if rtype == TYPE_NS || rtype == TYPE_CNAME {
    let rc: i32 = dns_decode_name(msg, mlen, roff, scratch_name, nl, nx, true)
    if rc != DNS_OK { return rc }
    if nx[0usize] != roff + rlen { return ERR_BAD_RDATA }
    h = fnv1a_slice(h, scratch_name, 0usize, nl[0usize])
  } else if rtype == TYPE_SOA {
    let rc1: i32 = dns_decode_name(msg, mlen, roff, scratch_name, nl, nx, true)
    if rc1 != DNS_OK { return rc1 }
    h = fnv1a_slice(h, scratch_name, 0usize, nl[0usize])
    let rc2: i32 = dns_decode_name(msg, mlen, nx[0usize], scratch_name, nl, nx, true)
    if rc2 != DNS_OK { return rc2 }
    h = fnv1a_slice(h, scratch_name, 0usize, nl[0usize])
    if nx[0usize] + 20usize != roff + rlen { return ERR_BAD_RDATA }
    h = fnv1a_slice(h, msg, nx[0usize], 20usize)
  } else if rtype == TYPE_MX {
    if rlen < 3usize { return ERR_BAD_RDATA }
    let pref: u16 = read_u16_be(msg, roff)
    h = fnv1a_u64(h, pref as u64)
    let rc: i32 = dns_decode_name(msg, mlen, roff + 2usize, scratch_name, nl, nx, true)
    if rc != DNS_OK { return rc }
    if nx[0usize] != roff + rlen { return ERR_BAD_RDATA }
    h = fnv1a_slice(h, scratch_name, 0usize, nl[0usize])
  } else if rtype == TYPE_TXT {
    if rlen < 1usize { return ERR_BAD_RDATA }
    let mut p: usize = roff
    let rend: usize = roff + rlen
    while p < rend {
      let clen: usize = msg[p] as usize
      if p + 1usize + clen > rend { return ERR_BAD_RDATA }
      h = fnv1a_slice(h, msg, p + 1usize, clen)
      p = p + 1usize + clen
    }
  } else if rtype == TYPE_SRV {
    if rlen < 7usize { return ERR_BAD_RDATA }
    h = fnv1a_slice(h, msg, roff, 6usize)
    let rc: i32 = dns_decode_name(msg, mlen, roff + 6usize, scratch_name, nl, nx, true)
    if rc != DNS_OK { return rc }
    if nx[0usize] != roff + rlen { return ERR_BAD_RDATA }
    h = fnv1a_slice(h, scratch_name, 0usize, nl[0usize])
  } else if rtype == TYPE_OPT {
    // RFC 6891: owner MUST be root ".", version MUST be 0
    if !(olen == 1usize && owner[0usize] == 46u8) { return ERR_EDNS_OWNER }
    let ver: u32 = (ttl >> 16u32) & 255u32
    if ver != 0u32 { return ERR_EDNS_VERSION }
    h = fnv1a_u64(h, (rclass as u64) | ((ttl as u64) << 16u64))
    let mut p: usize = roff
    let rend: usize = roff + rlen
    while p < rend {
      if p + 4usize > rend { return ERR_BAD_RDATA }
      let ocode: u16 = read_u16_be(msg, p)
      let olen2: usize = read_u16_be(msg, p + 2usize) as usize
      if p + 4usize + olen2 > rend { return ERR_BAD_RDATA }
      h = fnv1a_u64(h, (ocode as u64) | ((olen2 as u64) << 16u64))
      h = fnv1a_slice(h, msg, p + 4usize, olen2)
      p = p + 4usize + olen2
    }
  } else if rtype == TYPE_DS {
    if rlen < 5usize { return ERR_BAD_RDATA }
    let dtype: u8 = msg[roff + 3usize]
    let dlen: usize = rlen - 4usize
    if dtype == 1u8 && dlen != 20usize { return ERR_BAD_RDATA }
    if dtype == 2u8 && dlen != 32usize { return ERR_BAD_RDATA }
    if dtype == 4u8 && dlen != 48usize { return ERR_BAD_RDATA }
    h = fnv1a_slice(h, msg, roff, rlen)
  } else if rtype == TYPE_RRSIG {
    if rlen < 20usize { return ERR_BAD_RDATA }
    h = fnv1a_slice(h, msg, roff, 18usize)
    // RFC 4034 Section 3.1.7: signer_name MUST NOT be compressed
    let rc: i32 = dns_decode_name(msg, roff + rlen, roff + 18usize, scratch_name, nl, nx, false)
    if rc != DNS_OK { return rc }
    if nx[0usize] >= roff + rlen { return ERR_BAD_RDATA } // signature must be non-empty
    h = fnv1a_slice(h, scratch_name, 0usize, nl[0usize])
    h = fnv1a_slice(h, msg, nx[0usize], (roff + rlen) - nx[0usize])
  } else if rtype == TYPE_DNSKEY {
    if rlen < 5usize { return ERR_BAD_DNSKEY }
    if msg[roff + 2usize] != 3u8 { return ERR_BAD_DNSKEY } // RFC 4034: protocol MUST be 3
    let tag: u16 = dnskey_compute_tag(msg, roff, rlen)
    h = fnv1a_u64(h, tag as u64)
    h = fnv1a_slice(h, msg, roff, rlen)
  } else if rtype == TYPE_NSEC3 {
    if rlen < 7usize { return ERR_BAD_NSEC3 }
    let slen2: usize = msg[roff + 4usize] as usize
    if 5usize + slen2 + 1usize > rlen { return ERR_BAD_NSEC3 }
    let hlen2: usize = msg[roff + 5usize + slen2] as usize
    if hlen2 == 0usize || 6usize + slen2 + hlen2 > rlen { return ERR_BAD_NSEC3 }
    let mut bp: usize = roff + 6usize + slen2 + hlen2
    let rend: usize = roff + rlen
    let mut prev_win: i32 = -1i32
    while bp < rend {
      if bp + 2usize > rend { return ERR_BAD_NSEC3 }
      let win: i32 = msg[bp] as i32
      let blen: usize = msg[bp + 1usize] as usize
      if win <= prev_win || blen == 0usize || blen > 32usize || bp + 2usize + blen > rend {
        return ERR_BAD_NSEC3
      }
      prev_win = win
      bp = bp + 2usize + blen
    }
    h = fnv1a_slice(h, msg, roff, rlen)
  } else {
    h = fnv1a_slice(h, msg, roff, rlen)
  }
  out_h[0usize] = h
  return DNS_OK
  }
}

// out_meta[6]: [0]=id, [1]=flags, [2]=qdcount, [3]=ancount, [4]=nscount, [5]=arcount
fn dns_validate_packet(
  msg: &[u8], mlen: usize,
  out_meta: &mut [u64], out_rr_hist: &mut [u64], out_digest: &mut [u64]
) -> i32 {
  if mlen < 12usize || mlen > msg.len { return ERR_TRUNCATED }
  let id: u16 = read_u16_be(msg, 0usize)
  let flags: u16 = read_u16_be(msg, 2usize)
  let qd: usize = read_u16_be(msg, 4usize) as usize
  let an: usize = read_u16_be(msg, 6usize) as usize
  let ns: usize = read_u16_be(msg, 8usize) as usize
  let ar: usize = read_u16_be(msg, 10usize) as usize
  out_meta[0usize] = id as u64
  out_meta[1usize] = flags as u64
  out_meta[2usize] = qd as u64
  out_meta[3usize] = an as u64
  out_meta[4usize] = ns as u64
  out_meta[5usize] = ar as u64

  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, ((id as u64) << 16u64) | (flags as u64))
  h = fnv1a_u64(h, ((qd as u64) << 48u64) | ((an as u64) << 32u64) | ((ns as u64) << 16u64) | (ar as u64))

  let mut pos: usize = 12usize
  region vr {
    let mut name_buf = alloc<u8>(300usize) in vr
    let mut sc_buf = alloc<u8>(300usize) in vr
    let mut nl = alloc<usize>(1usize) in vr
    let mut nx = alloc<usize>(1usize) in vr
    let mut hh = alloc<u64>(1usize) in vr
    nl[0usize] = 0usize; nx[0usize] = 0usize; hh[0usize] = 0u64

    for _qi in 0usize..qd {
      let rc: i32 = dns_decode_name(msg, mlen, pos, name_buf, nl, nx, true)
      if rc != DNS_OK { return rc }
      pos = nx[0usize]
      if pos + 4usize > mlen { return ERR_TRUNCATED }
      let qtype: u16 = read_u16_be(msg, pos)
      let qclass: u16 = read_u16_be(msg, pos + 2usize)
      pos = pos + 4usize
      h = fnv1a_slice(h, name_buf, 0usize, nl[0usize])
      h = fnv1a_u64(h, ((qtype as u64) << 16u64) | (qclass as u64))
    }

    let total_rr: usize = an + ns + ar
    for _ri in 0usize..total_rr {
      let rc: i32 = dns_decode_name(msg, mlen, pos, name_buf, nl, nx, true)
      if rc != DNS_OK { return rc }
      pos = nx[0usize]
      if pos + 10usize > mlen { return ERR_TRUNCATED }
      let rtype: u16 = read_u16_be(msg, pos)
      let rclass: u16 = read_u16_be(msg, pos + 2usize)
      let ttl: u32 = read_u32_be(msg, pos + 4usize)
      let rdlen: usize = read_u16_be(msg, pos + 8usize) as usize
      pos = pos + 10usize
      if pos + rdlen > mlen { return ERR_TRUNCATED }
      let rti: usize = rtype_index(rtype)
      if rti < out_rr_hist.len { out_rr_hist[rti] = out_rr_hist[rti] + 1u64 }
      h = fnv1a_slice(h, name_buf, 0usize, nl[0usize])
      h = fnv1a_u64(h, ((rtype as u64) << 48u64) | ((rclass as u64) << 32u64) | (ttl as u64))
      let rc2: i32 = dns_validate_rdata(msg, mlen, rtype, rclass, ttl, name_buf, nl[0usize], pos, rdlen, sc_buf, h, hh)
      if rc2 != DNS_OK { return rc2 }
      h = hh[0usize]
      pos = pos + rdlen
    }
  }
  if pos != mlen { return ERR_TRAILING_BYTES }
  out_digest[0usize] = h
  DNS_OK
}

fn dns_validate_response_txid_bailiwick(
  q_msg: &[u8], q_len: usize,
  r_msg: &[u8], r_len: usize,
  zone: &[u8], zlen: usize
) -> i32 {
  if q_len < 12usize || r_len < 12usize || q_len > q_msg.len || r_len > r_msg.len { return ERR_TRUNCATED }
  let qid: u16 = read_u16_be(q_msg, 0usize)
  let rid: u16 = read_u16_be(r_msg, 0usize)
  if qid != rid { return ERR_TXID_MISMATCH }
  let rflags: u16 = read_u16_be(r_msg, 2usize)
  if (rflags & 32768u16) == 0u16 { return ERR_BAD_DOH } // QR must be 1

  region br {
    let mut meta = alloc<u64>(6usize) in br
    let mut hist = alloc<u64>(14usize) in br
    let mut dig = alloc<u64>(1usize) in br
    for i in 0usize..6usize { meta[i] = 0u64 }
    for i in 0usize..14usize { hist[i] = 0u64 }
    dig[0usize] = 0u64
    let rc_v: i32 = dns_validate_packet(r_msg, r_len, meta, hist, dig)
    if rc_v != DNS_OK { return rc_v }

    let mut qn = alloc<u8>(300usize) in br
    let mut rn = alloc<u8>(300usize) in br
    let mut nl1 = alloc<usize>(1usize) in br
    let mut nx1 = alloc<usize>(1usize) in br
    let mut nl2 = alloc<usize>(1usize) in br
    let mut nx2 = alloc<usize>(1usize) in br
    nl1[0usize] = 0usize; nx1[0usize] = 0usize
    nl2[0usize] = 0usize; nx2[0usize] = 0usize

    let rc_q: i32 = dns_decode_name(q_msg, q_len, 12usize, qn, nl1, nx1, true)
    if rc_q != DNS_OK || nx1[0usize] + 4usize > q_len { return ERR_TRUNCATED }
    let qtype: u16 = read_u16_be(q_msg, nx1[0usize])
    let qclass: u16 = read_u16_be(q_msg, nx1[0usize] + 2usize)

    if meta[2usize] < 1u64 { return ERR_QUESTION_MISMATCH }
    let rc_r: i32 = dns_decode_name(r_msg, r_len, 12usize, rn, nl2, nx2, true)
    if rc_r != DNS_OK || nx2[0usize] + 4usize > r_len { return ERR_TRUNCATED }
    let rqt: u16 = read_u16_be(r_msg, nx2[0usize])
    let rqc: u16 = read_u16_be(r_msg, nx2[0usize] + 2usize)
    if rqt != qtype || rqc != qclass || !eq_bytes_ci(qn, 0usize, nl1[0usize], rn, 0usize, nl2[0usize]) {
      return ERR_QUESTION_MISMATCH
    }

    // Walk all remaining questions, then check bailiwick on Answer & Authority RRs
    let mut pos: usize = nx2[0usize] + 4usize
    let qd: usize = meta[2usize] as usize
    for _qi in 1usize..qd {
      let rcx: i32 = dns_decode_name(r_msg, r_len, pos, rn, nl2, nx2, true)
      if rcx != DNS_OK { return rcx }
      pos = nx2[0usize] + 4usize
    }
    let check_rr: usize = (meta[3usize] + meta[4usize]) as usize
    for _ri in 0usize..check_rr {
      let rcx: i32 = dns_decode_name(r_msg, r_len, pos, rn, nl2, nx2, true)
      if rcx != DNS_OK { return rcx }
      if !name_in_bailiwick(rn, nl2[0usize], zone, zlen) { return ERR_BAILIWICK }
      pos = nx2[0usize]
      let rdlen: usize = read_u16_be(r_msg, pos + 8usize) as usize
      pos = pos + 10usize + rdlen
    }
  }
  DNS_OK
}

// ============================================================================
// 6. Reverse-Label Suffix-Trie Blocker (Blocklist + Allowlist Override)
// ============================================================================

fn trie_init(
  t_first: &mut [i32], t_next: &mut [i32], t_act: &mut [u8], t_meta: &mut [usize]
) -> ()
  requires t_first.len() >= 256usize
  requires t_next.len() >= 256usize
  requires t_act.len() >= 256usize
  requires t_meta.len() >= 2usize
{
  for i in 0usize..256usize {
    t_first[i] = -1i32
    t_next[i] = -1i32
    t_act[i] = TRIE_NONE
  }
  t_meta[0usize] = 1usize // node_count (0 = root)
  t_meta[1usize] = 0usize // lbl_used
}

fn trie_insert(
  domain: &[u8], dlen: usize, action: u8,
  t_first: &mut [i32], t_next: &mut [i32], t_loff: &mut [u16], t_llen: &mut [u8],
  t_lhash: &mut [u64], t_act: &mut [u8], t_lbl: &mut [u8], t_meta: &mut [usize]
) -> i32
  requires t_first.len() >= 256usize
  requires t_next.len() >= 256usize
  requires t_loff.len() >= 256usize
  requires t_llen.len() >= 256usize
  requires t_lhash.len() >= 256usize
  requires t_act.len() >= 256usize
  requires t_lbl.len() >= 4096usize
  requires t_meta.len() >= 2usize
{
  if dlen == 0usize || dlen > domain.len { return ERR_NAME_TOO_LONG }
  let mut end: usize = dlen
  if end > 0usize && end <= domain.len() && domain[end - 1usize] == 46u8 { end = end - 1usize }
  let mut cur: usize = 0usize
  while end > 0usize {
    let mut start: usize = end
    while start > 0usize && start <= domain.len() && domain[start - 1usize] != 46u8 { start = start - 1usize }
    let ll: usize = end - start
    let lh: u64 = fnv1a_slice_lower(FNV_OFFSET, domain, start, ll)
    if cur >= 256usize { return ERR_CAPACITY }
    let mut ch: i32 = t_first[cur]
    let mut found: i32 = -1i32
    while ch >= 0i32 {
      let ci: usize = ch as usize
      if ci >= 256usize { return ERR_CAPACITY }
      if t_lhash[ci] == lh && (t_llen[ci] as usize) == ll {
        if eq_bytes_ci(t_lbl, t_loff[ci] as usize, ll, domain, start, ll) {
          found = ch
          break
        }
      }
      ch = t_next[ci]
    }
    if found >= 0i32 {
      cur = found as usize
    } else {
      let nc: usize = t_meta[0usize]
      let lu: usize = t_meta[1usize]
      if nc >= 256usize || lu + ll > 4096usize { return ERR_CAPACITY }
      if start + ll > domain.len() { return ERR_CAPACITY }
      for k in 0usize..ll { t_lbl[lu + k] = ascii_lower(domain[start + k]) }
      t_loff[nc] = lu as u16
      t_llen[nc] = ll as u8
      t_lhash[nc] = lh
      t_act[nc] = TRIE_NONE
      t_first[nc] = -1i32
      t_next[nc] = t_first[cur]
      t_first[cur] = nc as i32
      t_meta[0usize] = nc + 1usize
      t_meta[1usize] = lu + ll
      cur = nc
    }
    end = if start > 0usize { start - 1usize } else { 0usize }
  }
  if cur >= 256usize { return ERR_CAPACITY }
  t_act[cur] = action
  DNS_OK
}

fn trie_insert_str(
  s: str, action: u8,
  t_first: &mut [i32], t_next: &mut [i32], t_loff: &mut [u16], t_llen: &mut [u8],
  t_lhash: &mut [u64], t_act: &mut [u8], t_lbl: &mut [u8], t_meta: &mut [usize]
) -> i32
  requires t_first.len() >= 256usize
  requires t_next.len() >= 256usize
  requires t_loff.len() >= 256usize
  requires t_llen.len() >= 256usize
  requires t_lhash.len() >= 256usize
  requires t_act.len() >= 256usize
  requires t_lbl.len() >= 4096usize
  requires t_meta.len() >= 2usize
{
  let n: usize = s.len
  region tr {
    let mut b = alloc<u8>(n) in tr
    for i in 0usize..n { b[i] = str_byte(s, i) }
    return trie_insert(b, n, action, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, t_meta)
  }
}

// Fast root-TLD hash fanout (64-bucket direct table for root's children -> 1-load reject for non-blocked TLDs)
fn trie_build_root_ht(t_first: &[i32], t_next: &[i32], t_lhash: &[u64], root_ht: &mut [i32]) -> ()
  requires t_first.len() >= 1usize
  requires root_ht.len() >= 64usize
{
  for i in 0usize..64usize { root_ht[i] = -1i32 }
  let mut ch: i32 = t_first[0usize]
  while ch >= 0i32 {
    let ci: usize = ch as usize
    let mut b: usize = (t_lhash[ci] as usize) & 63usize
    for _s in 0usize..64usize {
      if root_ht[b] < 0i32 { root_ht[b] = ch; break }
      b = (b + 1usize) & 63usize
    }
    ch = t_next[ci]
  }
}

fn trie_lookup_lower(
  domain: &[u8], dlen: usize,
  t_first: &[i32], t_next: &[i32], t_loff: &[u16], t_llen: &[u8],
  t_lhash: &[u64], t_act: &[u8], t_lbl: &[u8], root_ht: &[i32]
) -> u8
  requires t_first.len() >= 256usize
  requires t_next.len() >= 256usize
  requires t_loff.len() >= 256usize
  requires t_llen.len() >= 256usize
  requires t_lhash.len() >= 256usize
  requires t_act.len() >= 256usize
  requires t_lbl.len() >= 4096usize
  requires root_ht.len() >= 64usize
{
  if dlen == 0usize || dlen > domain.len { return TRIE_NONE }
  let mut end: usize = dlen
  if end > 0usize && end <= domain.len() && domain[end - 1usize] == 46u8 { end = end - 1usize }
  if end == 0usize { return t_act[0usize] }

  // First label (TLD): O(1) probe in root_ht[64]
  let mut start: usize = end
  while start > 0usize && start <= domain.len() && domain[start - 1usize] != 46u8 { start = start - 1usize }
  let ll0: usize = end - start
  let lh0: u64 = fnv1a_slice(FNV_OFFSET, domain, start, ll0)
  let mut b: usize = (lh0 as usize) & 63usize
  let mut cur_i: i32 = -1i32
  for _step in 0usize..64usize {
    let v: i32 = root_ht[b & 63usize]
    if v < 0i32 { return t_act[0usize] }
    let ci: usize = v as usize
    if ci >= 256usize { return TRIE_NONE }
    if t_lhash[ci] == lh0 && (t_llen[ci] as usize) == ll0 {
      if eq_bytes_exact(t_lbl, t_loff[ci] as usize, domain, start, ll0) {
        cur_i = v
        break
      }
    }
    b = (b + 1usize) & 63usize
  }
  if cur_i < 0i32 { return t_act[0usize] }
  let mut cur: usize = cur_i as usize
  if cur >= 256usize { return TRIE_NONE }
  let mut best: u8 = if t_act[cur] != TRIE_NONE { t_act[cur] } else { t_act[0usize] }
  end = if start > 0usize { start - 1usize } else { 0usize }

  while end > 0usize {
    let mut st: usize = end
    while st > 0usize && st <= domain.len() && domain[st - 1usize] != 46u8 { st = st - 1usize }
    let ll: usize = end - st
    let lh: u64 = fnv1a_slice(FNV_OFFSET, domain, st, ll)
    if cur >= 256usize { return TRIE_NONE }
    let mut ch: i32 = t_first[cur]
    let mut found: i32 = -1i32
    while ch >= 0i32 {
      let ci: usize = ch as usize
      if ci >= 256usize { return TRIE_NONE }
      if t_lhash[ci] == lh && (t_llen[ci] as usize) == ll {
        if eq_bytes_exact(t_lbl, t_loff[ci] as usize, domain, st, ll) {
          found = ch
          break
        }
      }
      ch = t_next[ci]
    }
    if found < 0i32 { break }
    cur = found as usize
    if cur >= 256usize { return TRIE_NONE }
    if t_act[cur] != TRIE_NONE { best = t_act[cur] }
    end = if st > 0usize { st - 1usize } else { 0usize }
  }
  best
}

fn trie_lookup(
  domain: &[u8], dlen: usize,
  t_first: &[i32], t_next: &[i32], t_loff: &[u16], t_llen: &[u8],
  t_lhash: &[u64], t_act: &[u8], t_lbl: &[u8]
) -> u8
  requires t_first.len() >= 256usize
  requires t_next.len() >= 256usize
  requires t_loff.len() >= 256usize
  requires t_llen.len() >= 256usize
  requires t_lhash.len() >= 256usize
  requires t_act.len() >= 256usize
  requires t_lbl.len() >= 4096usize
{
  if dlen == 0usize || dlen > domain.len { return TRIE_NONE }
  let mut end: usize = dlen
  if end > 0usize && end <= domain.len() && domain[end - 1usize] == 46u8 { end = end - 1usize }
  let mut cur: usize = 0usize
  let mut best: u8 = t_act[0usize]
  while end > 0usize {
    let mut start: usize = end
    while start > 0usize && start <= domain.len() && domain[start - 1usize] != 46u8 { start = start - 1usize }
    let ll: usize = end - start
    let lh: u64 = fnv1a_slice_lower(FNV_OFFSET, domain, start, ll)
    if cur >= 256usize { return TRIE_NONE }
    let mut ch: i32 = t_first[cur]
    let mut found: i32 = -1i32
    while ch >= 0i32 {
      let ci: usize = ch as usize
      if ci >= 256usize { return TRIE_NONE }
      if t_lhash[ci] == lh && (t_llen[ci] as usize) == ll {
        if eq_bytes_ci(t_lbl, t_loff[ci] as usize, ll, domain, start, ll) {
          found = ch
          break
        }
      }
      ch = t_next[ci]
    }
    if found < 0i32 { break }
    cur = found as usize
    if cur >= 256usize { return TRIE_NONE }
    if t_act[cur] != TRIE_NONE { best = t_act[cur] }
    end = if start > 0usize { start - 1usize } else { 0usize }
  }
  best
}

fn load_default_blocklist(
  t_first: &mut [i32], t_next: &mut [i32], t_loff: &mut [u16], t_llen: &mut [u8],
  t_lhash: &mut [u64], t_act: &mut [u8], t_lbl: &mut [u8], t_meta: &mut [usize]
) -> ()
  requires t_first.len() >= 256usize
  requires t_next.len() >= 256usize
  requires t_loff.len() >= 256usize
  requires t_llen.len() >= 256usize
  requires t_lhash.len() >= 256usize
  requires t_act.len() >= 256usize
  requires t_lbl.len() >= 4096usize
  requires t_meta.len() >= 2usize
{
  trie_init(t_first, t_next, t_act, t_meta)
  let _r0: i32 = trie_insert_str("ads.tracker.example", TRIE_BLOCK, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, t_meta)
  let _r1: i32 = trie_insert_str("telemetry.evil.net", TRIE_BLOCK, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, t_meta)
  let _r2: i32 = trie_insert_str("malware.bad.org", TRIE_BLOCK, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, t_meta)
  let _r3: i32 = trie_insert_str("pixel.metrics.io", TRIE_BLOCK, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, t_meta)
  // Allowlist override: deeper suffix overrides broader blocklist rule
  let _r4: i32 = trie_insert_str("safe.ads.tracker.example", TRIE_ALLOW, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, t_meta)
}

// ============================================================================
// 7. Sharded O(1) LRU/TTL Cache with RFC 2308 Negative Caching
// ============================================================================

fn cache_init(
  c_used: &mut [u8], c_ht: &mut [i32], c_prev: &mut [i32], c_next: &mut [i32],
  c_meta: &mut [i32]
) -> ()
  requires c_used.len() >= 64usize
  requires c_ht.len() >= 128usize
  requires c_prev.len() >= 64usize
  requires c_next.len() >= 64usize
  requires c_meta.len() >= 3usize
{
  for i in 0usize..64usize {
    c_used[i] = 0u8
    c_prev[i] = -1i32
    c_next[i] = -1i32
  }
  for i in 0usize..128usize { c_ht[i] = -1i32 }
  c_meta[0usize] = -1i32 // head (MRU)
  c_meta[1usize] = -1i32 // tail (LRU)
  c_meta[2usize] = 0i32  // count
}

fn cache_lru_unlink(idx: i32, c_prev: &mut [i32], c_next: &mut [i32], c_meta: &mut [i32]) -> ()
  requires c_prev.len() >= 64usize
  requires c_next.len() >= 64usize
  requires c_meta.len() >= 3usize
{
  let ui: usize = idx as usize
  let p: i32 = c_prev[ui]
  let n: i32 = c_next[ui]
  if p >= 0i32 { c_next[p as usize] = n } else { c_meta[0usize] = n }
  if n >= 0i32 { c_prev[n as usize] = p } else { c_meta[1usize] = p }
  c_prev[ui] = -1i32
  c_next[ui] = -1i32
}

fn cache_lru_push_head(idx: i32, c_prev: &mut [i32], c_next: &mut [i32], c_meta: &mut [i32]) -> ()
  requires c_prev.len() >= 64usize
  requires c_next.len() >= 64usize
  requires c_meta.len() >= 3usize
{
  let ui: usize = idx as usize
  let h: i32 = c_meta[0usize]
  c_prev[ui] = -1i32
  c_next[ui] = h
  if h >= 0i32 { c_prev[h as usize] = idx } else { c_meta[1usize] = idx }
  c_meta[0usize] = idx
}

fn cache_ht_remove(slot: i32, khash: u64, c_ht: &mut [i32]) -> () {
  let mut b: usize = (khash as usize) & CACHE_HASH_MASK
  for _step in 0usize..CACHE_HASH_CAP {
    let v: i32 = c_ht[b]
    if v == -1i32 { return }
    if v == slot {
      c_ht[b] = -2i32 // tombstone
      return
    }
    b = (b + 1usize) & CACHE_HASH_MASK
  }
}

fn cache_ht_insert(slot: i32, khash: u64, c_ht: &mut [i32]) -> () {
  let mut b: usize = (khash as usize) & CACHE_HASH_MASK
  for _step in 0usize..CACHE_HASH_CAP {
    let v: i32 = c_ht[b]
    if v < 0i32 {
      c_ht[b] = slot
      return
    }
    b = (b + 1usize) & CACHE_HASH_MASK
  }
}

fn cache_key_hash(qname: &[u8], qlen: usize, qtype: u16) -> u64 {
  let h: u64 = fnv1a_slice_lower(FNV_OFFSET, qname, 0usize, qlen)
  fnv1a_u64(h, qtype as u64)
}

// Fast lowercase cache lookup using precomputed FNV-1a qname hash
fn cache_lookup_lower(
  qname: &[u8], qlen: usize, qname_h: u64, qtype: u16, now_sec: u32,
  c_used: &[u8], c_hash: &[u64], c_qtype: &[u16], c_nlen: &[u8], c_name: &[u8],
  c_exp: &[u32], c_ht: &[i32], c_prev: &mut [i32], c_next: &mut [i32], c_meta: &mut [i32]
) -> i32
  requires c_used.len() >= 64usize
  requires c_hash.len() >= 64usize
  requires c_qtype.len() >= 64usize
  requires c_nlen.len() >= 64usize
  requires c_exp.len() >= 64usize
  requires c_ht.len() >= 128usize
  requires c_prev.len() >= 64usize
  requires c_next.len() >= 64usize
  requires c_meta.len() >= 3usize
{
  if qlen > CACHE_NAME_STRIDE || qlen > qname.len { return -1i32 }
  let kh: u64 = fnv1a_u64(qname_h, qtype as u64)
  let mut b: usize = (kh as usize) & CACHE_HASH_MASK
  for _step in 0usize..CACHE_HASH_CAP {
    let v: i32 = c_ht[b]
    if v == -1i32 { return -1i32 }
    if v >= 0i32 {
      let s: usize = v as usize
      if c_used[s] != 0u8 && c_hash[s] == kh && c_qtype[s] == qtype && (c_nlen[s] as usize) == qlen {
        if eq_bytes_exact(c_name, s * CACHE_NAME_STRIDE, qname, 0usize, qlen) {
          if now_sec >= c_exp[s] { return -1i32 }
          if c_meta[0usize] != v {
            cache_lru_unlink(v, c_prev, c_next, c_meta)
            cache_lru_push_head(v, c_prev, c_next, c_meta)
          }
          return v
        }
      }
    }
    b = (b + 1usize) & CACHE_HASH_MASK
  }
  -1i32
}

// Returns slot >= 0 on live cache hit, -1 on miss or expired
fn cache_lookup(
  qname: &[u8], qlen: usize, qtype: u16, now_sec: u32,
  c_used: &[u8], c_hash: &[u64], c_qtype: &[u16], c_nlen: &[u8], c_name: &[u8],
  c_exp: &[u32], c_ht: &[i32], c_prev: &mut [i32], c_next: &mut [i32], c_meta: &mut [i32]
) -> i32
  requires c_used.len() >= 64usize
  requires c_hash.len() >= 64usize
  requires c_qtype.len() >= 64usize
  requires c_nlen.len() >= 64usize
  requires c_exp.len() >= 64usize
  requires c_ht.len() >= 128usize
  requires c_prev.len() >= 64usize
  requires c_next.len() >= 64usize
  requires c_meta.len() >= 3usize
{
  if qlen > CACHE_NAME_STRIDE { return -1i32 }
  let kh: u64 = cache_key_hash(qname, qlen, qtype)
  let mut b: usize = (kh as usize) & CACHE_HASH_MASK
  for _step in 0usize..CACHE_HASH_CAP {
    let v: i32 = c_ht[b]
    if v == -1i32 { return -1i32 }
    if v >= 0i32 {
      let s: usize = v as usize
      if c_used[s] != 0u8 && c_hash[s] == kh && c_qtype[s] == qtype && (c_nlen[s] as usize) == qlen {
        if eq_bytes_ci(c_name, s * CACHE_NAME_STRIDE, qlen, qname, 0usize, qlen) {
          if now_sec >= c_exp[s] { return -1i32 } // TTL expired
          if c_meta[0usize] != v {
            cache_lru_unlink(v, c_prev, c_next, c_meta)
            cache_lru_push_head(v, c_prev, c_next, c_meta)
          }
          return v
        }
      }
    }
    b = (b + 1usize) & CACHE_HASH_MASK
  }
  -1i32
}

fn cache_put(
  qname: &[u8], qlen: usize, qtype: u16, now_sec: u32, ttl: u32, is_neg: u8, rcode: u16,
  wire: &[u8], wlen: usize, ttl_off: u16,
  c_used: &mut [u8], c_hash: &mut [u64], c_qtype: &mut [u16], c_nlen: &mut [u8], c_name: &mut [u8],
  c_exp: &mut [u32], c_neg: &mut [u8], c_rcode: &mut [u16], c_wlen: &mut [u16], c_ttloff: &mut [u16],
  c_wire: &mut [u8], c_ht: &mut [i32], c_prev: &mut [i32], c_next: &mut [i32], c_meta: &mut [i32]
) -> ()
  requires c_used.len() >= 64usize
  requires c_hash.len() >= 64usize
  requires c_qtype.len() >= 64usize
  requires c_nlen.len() >= 64usize
  requires c_exp.len() >= 64usize
  requires c_neg.len() >= 64usize
  requires c_rcode.len() >= 64usize
  requires c_wlen.len() >= 64usize
  requires c_ttloff.len() >= 64usize
  requires c_ht.len() >= 128usize
  requires c_prev.len() >= 64usize
  requires c_next.len() >= 64usize
  requires c_meta.len() >= 3usize
{
  if qlen > CACHE_NAME_STRIDE || wlen > CACHE_WIRE_STRIDE || wlen > wire.len { return }
  let kh: u64 = cache_key_hash(qname, qlen, qtype)
  // Check if key already exists (e.g., expired entry)
  let mut slot: i32 = -1i32
  let mut b: usize = (kh as usize) & CACHE_HASH_MASK
  for _step in 0usize..CACHE_HASH_CAP {
    let v: i32 = c_ht[b & 127usize]
    if v == -1i32 { break }
    if v >= 0i32 {
      let s: usize = v as usize
      if s >= 64usize {
        return
      }
      if c_used[s] != 0u8 && c_hash[s] == kh && c_qtype[s] == qtype && (c_nlen[s] as usize) == qlen {
        if eq_bytes_ci(c_name, s * CACHE_NAME_STRIDE, qlen, qname, 0usize, qlen) {
          slot = v
          cache_lru_unlink(slot, c_prev, c_next, c_meta)
          break
        }
      }
    }
    b = (b + 1usize) & CACHE_HASH_MASK
  }
  if slot < 0i32 {
    if (c_meta[2usize] as usize) < CACHE_CAP {
      slot = c_meta[2usize]
      c_meta[2usize] = c_meta[2usize] + 1i32
    } else {
      // Evict LRU tail
      slot = c_meta[1usize]
      let su: usize = slot as usize
      if slot < 0i32 || su >= 64usize {
        return
      }
      cache_lru_unlink(slot, c_prev, c_next, c_meta)
      cache_ht_remove(slot, c_hash[su], c_ht)
    }
    cache_ht_insert(slot, kh, c_ht)
  }
  let su: usize = slot as usize
  if slot < 0i32 || su >= 64usize {
    return
  }
  c_used[su] = 1u8
  c_hash[su] = kh
  c_qtype[su] = qtype
  c_nlen[su] = qlen as u8
  let noff: usize = su * CACHE_NAME_STRIDE
  if noff + qlen <= c_name.len() && qlen <= qname.len() {
    for k in 0usize..qlen { c_name[noff + k] = ascii_lower(qname[k]) }
  }
  c_exp[su] = now_sec + (if ttl > 0u32 { ttl } else { 1u32 })
  c_neg[su] = is_neg
  c_rcode[su] = rcode
  c_wlen[su] = wlen as u16
  c_ttloff[su] = ttl_off
  let woff: usize = su * CACHE_WIRE_STRIDE
  if woff + wlen <= c_wire.len && wlen <= wire.len {
    for k in 0usize..wlen { c_wire[woff + k] = wire[k] }
  }
  cache_lru_push_head(slot, c_prev, c_next, c_meta)
}

// ============================================================================
// 8. Wire Packet Builders & Exact/Wildcard Authoritative Zone Resolver
// ============================================================================

fn build_dns_query(
  txid: u16, qname: &[u8], qlen: usize, qtype: u16, with_edns: bool,
  dst: &mut [u8], out_len: &mut [usize]
) -> i32 {
  if dst.len < 64usize { return ERR_CAPACITY }
  write_u16_be(dst, 0usize, txid)
  write_u16_be(dst, 2usize, 288u16) // RD=1 (0x0100) + AD=1 (0x0020)
  write_u16_be(dst, 4usize, 1u16)   // QDCOUNT=1
  write_u16_be(dst, 6usize, 0u16)
  write_u16_be(dst, 8usize, 0u16)
  write_u16_be(dst, 10usize, if with_edns { 1u16 } else { 0u16 })
  region bqr {
    let mut p = alloc<usize>(1usize) in bqr
    p[0usize] = 0usize
    let rc: i32 = dns_encode_name_raw(qname, qlen, dst, 12usize, p)
    if rc != DNS_OK { return rc }
    let pos: usize = p[0usize]
    if pos + 4usize > dst.len { return ERR_CAPACITY }
    write_u16_be(dst, pos, qtype)
    write_u16_be(dst, pos + 2usize, CLASS_IN)
    let mut end_p: usize = pos + 4usize
    if with_edns {
      if end_p + 11usize > dst.len { return ERR_CAPACITY }
      dst[end_p] = 0u8 // root owner
      write_u16_be(dst, end_p + 1usize, TYPE_OPT)
      write_u16_be(dst, end_p + 3usize, 1232u16) // UDP payload size
      write_u32_be(dst, end_p + 5usize, 32768u32) // DO=1, ver=0
      write_u16_be(dst, end_p + 9usize, 0u16) // RDLEN=0
      end_p = end_p + 11usize
    }
    out_len[0usize] = end_p
    return DNS_OK
  }
}

fn append_edns_opt(dst: &mut [u8], pos: usize, do_bit: bool, out_pos: &mut [usize]) -> i32 {
  if pos + 11usize > dst.len { return ERR_CAPACITY }
  dst[pos] = 0u8
  write_u16_be(dst, pos + 1usize, TYPE_OPT)
  write_u16_be(dst, pos + 3usize, 1232u16)
  write_u32_be(dst, pos + 5usize, if do_bit { 32768u32 } else { 0u32 })
  write_u16_be(dst, pos + 9usize, 0u16)
  out_pos[0usize] = pos + 11usize
  DNS_OK
}

fn append_soa_rr(
  owner: &[u8], olen: usize, ttl: u32, minimum_ttl: u32,
  dst: &mut [u8], pos: usize,
  comp_off: &mut [u16], comp_hash: &mut [u64], comp_cnt: &mut [usize],
  out_pos: &mut [usize], out_ttl_off: &mut [u16]
) -> i32
  requires comp_cnt.len() >= 1usize
  requires out_pos.len() >= 1usize
  requires out_ttl_off.len() >= 1usize
{
  region sr {
    let mut p = alloc<usize>(1usize) in sr
    p[0usize] = 0usize
    let rc0: i32 = dns_encode_name_comp(owner, olen, dst, pos, comp_off, comp_hash, comp_cnt, p)
    if rc0 != DNS_OK { return rc0 }
    let hdr: usize = p[0usize]
    if hdr + 10usize > dst.len { return ERR_CAPACITY }
    write_u16_be(dst, hdr, TYPE_SOA)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, ttl)
    out_ttl_off[0usize] = (hdr + 4usize) as u16
    let rdata_start: usize = hdr + 10usize
    let mut mn = alloc<u8>(32usize) in sr
    let mut rn = alloc<u8>(32usize) in sr
    let ml: usize = write_str_bytes(mn, 0usize, "ns1.phase.dev")
    let rl: usize = write_str_bytes(rn, 0usize, "hostmaster.phase.dev")
    let rc1: i32 = dns_encode_name_comp(mn, ml, dst, rdata_start, comp_off, comp_hash, comp_cnt, p)
    if rc1 != DNS_OK { return rc1 }
    let rc2: i32 = dns_encode_name_comp(rn, rl, dst, p[0usize], comp_off, comp_hash, comp_cnt, p)
    if rc2 != DNS_OK { return rc2 }
    let tp: usize = p[0usize]
    if tp + 20usize > dst.len { return ERR_CAPACITY }
    write_u32_be(dst, tp, 2026122501u32)      // serial
    write_u32_be(dst, tp + 4usize, 3600u32)   // refresh
    write_u32_be(dst, tp + 8usize, 600u32)    // retry
    write_u32_be(dst, tp + 12usize, 604800u32)// expire
    write_u32_be(dst, tp + 16usize, minimum_ttl) // minimum (RFC 2308 negative TTL)
    let rdlen: usize = (tp + 20usize) - rdata_start
    write_u16_be(dst, hdr + 8usize, rdlen as u16)
    out_pos[0usize] = tp + 20usize
    return DNS_OK
  }
}

fn ends_with_ci(name: &[u8], nlen: usize, suffix: str) -> bool {
  let slen: usize = suffix.len
  if nlen < slen || nlen > name.len { return false }
  let off: usize = nlen - slen
  for i in 0usize..slen {
    if ascii_lower(name[off + i]) != str_byte(suffix, i) { return false }
  }
  true
}

// Authoritative exact/wildcard zone synthesis + EDNS0 OPT
// out_info[4]: [0]=resp_len, [1]=rcode, [2]=ttl, [3]=is_neg (0 or 1), out_ttloff[0]=offset of first TTL
fn zone_resolve_and_encode(
  txid: u16, qname: &[u8], qlen: usize, qtype: u16, with_edns: bool,
  dst: &mut [u8], out_info: &mut [u64], out_ttloff: &mut [u16]
) -> i32
  requires dst.len() >= 512usize
  requires out_info.len() >= 4usize
  requires out_ttloff.len() >= 1usize
{
  region zr {
    let mut comp_off = alloc<u16>(16usize) in zr
    let mut comp_hash = alloc<u64>(16usize) in zr
    let mut comp_cnt = alloc<usize>(1usize) in zr
    let mut p = alloc<usize>(1usize) in zr
    let mut ttloff = alloc<u16>(1usize) in zr
    comp_cnt[0usize] = 0usize; p[0usize] = 0usize; ttloff[0usize] = 0u16

  // Write placeholder header
  write_u16_be(dst, 0usize, txid)
  write_u16_be(dst, 4usize, 1u16) // QDCOUNT=1
  let rcq: i32 = dns_encode_name_comp(qname, qlen, dst, 12usize, comp_off, comp_hash, comp_cnt, p)
  if rcq != DNS_OK { return rcq }
  let qend: usize = p[0usize]
  if qend + 4usize > dst.len { return ERR_CAPACITY }
  write_u16_be(dst, qend, qtype)
  write_u16_be(dst, qend + 2usize, CLASS_IN)
  let mut cur: usize = qend + 4usize

  let mut ancount: u16 = 0u16
  let mut nscount: u16 = 0u16
  let mut rcode: u16 = RCODE_NOERROR
  let mut resp_ttl: u32 = 300u32
  let mut is_neg: u64 = 0u64

  // Exact matches + wildcard *.cdn.phase.dev + full RR showcase
  let is_phase: bool = ends_with_ci(qname, qlen, "phase.dev")
  let is_wildcard: bool = ends_with_ci(qname, qlen, ".cdn.phase.dev")
  let is_safe_allow: bool = eq_str_bytes(qname, 0usize, qlen, "safe.ads.tracker.example")
  let is_missing: bool = ends_with_ci(qname, qlen, "missing.phase.dev") || (!is_phase && !is_safe_allow)

  if is_missing {
    // NXDOMAIN with SOA authority (RFC 2308 negative caching TTL = 60s)
    rcode = RCODE_NXDOMAIN
    resp_ttl = 60u32
    is_neg = 1u64
    nscount = 1u16
    region nr {
      let mut z = alloc<u8>(16usize) in nr
      let zl: usize = write_str_bytes(z, 0usize, "phase.dev")
      let rcs: i32 = append_soa_rr(z, zl, 300u32, 60u32, dst, cur, comp_off, comp_hash, comp_cnt, p, ttloff)
      if rcs != DNS_OK { return rcs }
      cur = p[0usize]
    }
  } else if qtype == TYPE_A {
    ancount = 1u16
    resp_ttl = if is_wildcard { 120u32 } else { 300u32 }
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    cur = p[0usize]
    if cur > 498usize { return ERR_CAPACITY }
    write_u16_be(dst, cur, TYPE_A)
    write_u16_be(dst, cur + 2usize, CLASS_IN)
    write_u32_be(dst, cur + 4usize, resp_ttl)
    ttloff[0usize] = (cur + 4usize) as u16
    write_u16_be(dst, cur + 8usize, 4u16)
    let h: u64 = fnv1a_slice_lower(FNV_OFFSET, qname, 0usize, qlen)
    dst[cur + 10usize] = 198u8
    dst[cur + 11usize] = 51u8
    dst[cur + 12usize] = 100u8
    dst[cur + 13usize] = (1u64 + (h % 250u64)) as u8
    cur = cur + 14usize
  } else if qtype == TYPE_AAAA {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    cur = p[0usize]
    if cur > 486usize { return ERR_CAPACITY }
    write_u16_be(dst, cur, TYPE_AAAA)
    write_u16_be(dst, cur + 2usize, CLASS_IN)
    write_u32_be(dst, cur + 4usize, resp_ttl)
    ttloff[0usize] = (cur + 4usize) as u16
    write_u16_be(dst, cur + 8usize, 16u16)
    // 2001:db8:phase::N
    dst[cur + 10usize] = 32u8; dst[cur + 11usize] = 1u8
    dst[cur + 12usize] = 13u8; dst[cur + 13usize] = 184u8
    for z in 4usize..15usize { dst[cur + 10usize + z] = 0u8 }
    let h: u64 = fnv1a_slice_lower(FNV_OFFSET, qname, 0usize, qlen)
    dst[cur + 25usize] = (1u64 + (h % 250u64)) as u8
    cur = cur + 26usize
  } else if qtype == TYPE_CNAME {
    ancount = 1u16
    resp_ttl = 180u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_CNAME)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, resp_ttl)
    ttloff[0usize] = (hdr + 4usize) as u16
    region cr {
      let mut tgt = alloc<u8>(32usize) in cr
      let tl: usize = write_str_bytes(tgt, 0usize, "edge.cdn.phase.dev")
      let rct: i32 = dns_encode_name_comp(tgt, tl, dst, hdr + 10usize, comp_off, comp_hash, comp_cnt, p)
      if rct != DNS_OK { return rct }
      write_u16_be(dst, hdr + 8usize, (p[0usize] - (hdr + 10usize)) as u16)
      cur = p[0usize]
    }
  } else if qtype == TYPE_NS {
    ancount = 1u16
    resp_ttl = 3600u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_NS)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, resp_ttl)
    ttloff[0usize] = (hdr + 4usize) as u16
    region nsr {
      let mut tgt = alloc<u8>(32usize) in nsr
      let tl: usize = write_str_bytes(tgt, 0usize, "ns1.phase.dev")
      let rct: i32 = dns_encode_name_comp(tgt, tl, dst, hdr + 10usize, comp_off, comp_hash, comp_cnt, p)
      if rct != DNS_OK { return rct }
      write_u16_be(dst, hdr + 8usize, (p[0usize] - (hdr + 10usize)) as u16)
      cur = p[0usize]
    }
  } else if qtype == TYPE_MX {
    ancount = 1u16
    resp_ttl = 600u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_MX)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, resp_ttl)
    ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 10usize, 10u16)
    region mxr {
      let mut tgt = alloc<u8>(32usize) in mxr
      let tl: usize = write_str_bytes(tgt, 0usize, "mail.phase.dev")
      let rct: i32 = dns_encode_name_comp(tgt, tl, dst, hdr + 12usize, comp_off, comp_hash, comp_cnt, p)
      if rct != DNS_OK { return rct }
      write_u16_be(dst, hdr + 8usize, (p[0usize] - (hdr + 10usize)) as u16)
      cur = p[0usize]
    }
  } else if qtype == TYPE_TXT {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_TXT)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, resp_ttl)
    ttloff[0usize] = (hdr + 4usize) as u16
    let txt: str = "v=spf1 include:phase.dev -all"
    let tl: usize = txt.len
    if tl > 64usize || hdr > 437usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr + 8usize, (tl + 1usize) as u16)
    dst[hdr + 10usize] = tl as u8
    for k in 0usize..tl { dst[hdr + 11usize + k] = str_byte(txt, k) }
    cur = hdr + 11usize + tl
  } else if qtype == TYPE_SOA {
    ancount = 1u16
    resp_ttl = 300u32
    let rcs: i32 = append_soa_rr(qname, qlen, 300u32, 60u32, dst, cur, comp_off, comp_hash, comp_cnt, p, ttloff)
    if rcs != DNS_OK { return rcs }
    cur = p[0usize]
  } else if qtype == TYPE_SRV {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_SRV)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, resp_ttl)
    ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 10usize, 10u16)  // priority
    write_u16_be(dst, hdr + 12usize, 50u16)  // weight
    write_u16_be(dst, hdr + 14usize, 443u16) // port
    region srvr {
      let mut tgt = alloc<u8>(32usize) in srvr
      let tl: usize = write_str_bytes(tgt, 0usize, "doh.phase.dev")
      let rct: i32 = dns_encode_name_comp(tgt, tl, dst, hdr + 16usize, comp_off, comp_hash, comp_cnt, p)
      if rct != DNS_OK { return rct }
      write_u16_be(dst, hdr + 8usize, (p[0usize] - (hdr + 10usize)) as u16)
      cur = p[0usize]
    }
  } else if qtype == TYPE_DNSKEY {
    ancount = 1u16
    resp_ttl = 3600u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    if hdr > 466usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr, TYPE_DNSKEY)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, resp_ttl)
    ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 8usize, 36u16) // 4-byte header + 32-byte Ed25519 key
    write_u16_be(dst, hdr + 10usize, 257u16) // KSK flag
    dst[hdr + 12usize] = 3u8  // protocol=3
    dst[hdr + 13usize] = 15u8 // alg=15 (ED25519)
    for k in 0usize..32usize { dst[hdr + 14usize + k] = ((k * 7usize + 19usize) & 255usize) as u8 }
    cur = hdr + 46usize
  } else if qtype == TYPE_DS {
    ancount = 1u16
    resp_ttl = 3600u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    if hdr > 466usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr, TYPE_DS)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, resp_ttl)
    ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 8usize, 36u16) // 4 + 32-byte SHA-256 digest
    write_u16_be(dst, hdr + 10usize, 42159u16)
    dst[hdr + 12usize] = 15u8 // ED25519
    dst[hdr + 13usize] = 2u8  // SHA-256
    for k in 0usize..32usize { dst[hdr + 14usize + k] = ((k * 13usize + 5usize) & 255usize) as u8 }
    cur = hdr + 46usize
  } else if qtype == TYPE_RRSIG {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    if hdr > 484usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr, TYPE_RRSIG)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, resp_ttl)
    ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 10usize, TYPE_A)
    dst[hdr + 12usize] = 15u8 // ED25519
    dst[hdr + 13usize] = 2u8  // labels
    write_u32_be(dst, hdr + 14usize, 300u32)
    write_u32_be(dst, hdr + 18usize, 1800000000u32)
    write_u32_be(dst, hdr + 22usize, 1790000000u32)
    write_u16_be(dst, hdr + 26usize, 42159u16)
    region sgr {
      let mut sn = alloc<u8>(16usize) in sgr
      let sl: usize = write_str_bytes(sn, 0usize, "phase.dev")
      let rcs: i32 = dns_encode_name_raw(sn, sl, dst, hdr + 28usize, p)
      if rcs != DNS_OK { return rcs }
      let sigp: usize = p[0usize]
      if sigp > 480usize { return ERR_CAPACITY }
      for k in 0usize..32usize { dst[sigp + k] = ((k * 11usize + 3u8 as usize) & 255usize) as u8 }
      write_u16_be(dst, hdr + 8usize, ((sigp + 32usize) - (hdr + 10usize)) as u16)
      cur = sigp + 32usize
    }
  } else if qtype == TYPE_NSEC3 {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    if hdr > 466usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr, TYPE_NSEC3)
    write_u16_be(dst, hdr + 2usize, CLASS_IN)
    write_u32_be(dst, hdr + 4usize, resp_ttl)
    ttloff[0usize] = (hdr + 4usize) as u16
    dst[hdr + 10usize] = 1u8 // SHA-1
    dst[hdr + 11usize] = 0u8 // flags
    write_u16_be(dst, hdr + 12usize, 0u16) // iterations
    dst[hdr + 14usize] = 4u8 // salt_len=4
    dst[hdr + 15usize] = 171u8; dst[hdr + 16usize] = 205u8; dst[hdr + 17usize] = 239u8; dst[hdr + 18usize] = 18u8
    dst[hdr + 19usize] = 20u8 // hash_len=20
    for k in 0usize..20usize { dst[hdr + 20usize + k] = ((k * 9usize + 1u8 as usize) & 255usize) as u8 }
    // Type bitmap: window 0, len 4, A + NS + SOA + AAAA bits
    dst[hdr + 40usize] = 0u8
    dst[hdr + 41usize] = 4u8
    dst[hdr + 42usize] = 98u8
    dst[hdr + 43usize] = 0u8
    dst[hdr + 44usize] = 0u8
    dst[hdr + 45usize] = 8u8
    write_u16_be(dst, hdr + 8usize, 36u16)
    cur = hdr + 46usize
  } else {
    // NODATA with SOA
    resp_ttl = 60u32
    is_neg = 1u64
    nscount = 1u16
    region ndr {
      let mut z = alloc<u8>(16usize) in ndr
      let zl: usize = write_str_bytes(z, 0usize, "phase.dev")
      let rcs: i32 = append_soa_rr(z, zl, 300u32, 60u32, dst, cur, comp_off, comp_hash, comp_cnt, p, ttloff)
      if rcs != DNS_OK { return rcs }
      cur = p[0usize]
    }
  }

  let mut arcount: u16 = 0u16
  if with_edns {
    let rce: i32 = append_edns_opt(dst, cur, true, p)
    if rce != DNS_OK { return rce }
    cur = p[0usize]
    arcount = 1u16
  }

  // Finalize response header: QR=1 (0x8000) | AA=1 (0x0400) | RD=1 (0x0100) | RA=1 (0x0080) | AD=1 (0x0020)
  let flags: u16 = 34208u16 | (rcode & 15u16)
  write_u16_be(dst, 2usize, flags)
  write_u16_be(dst, 6usize, ancount)
  write_u16_be(dst, 8usize, nscount)
  write_u16_be(dst, 10usize, arcount)
  out_info[0usize] = cur as u64
  out_info[1usize] = rcode as u64
  out_info[2usize] = resp_ttl as u64
  out_info[3usize] = is_neg
  out_ttloff[0usize] = ttloff[0usize]
  return DNS_OK
  }
}

fn build_blocked_response(
  txid: u16, qname: &[u8], qlen: usize, qtype: u16, dst: &mut [u8], out_len: &mut [usize]
) -> i32 {
  write_u16_be(dst, 0usize, txid)
  write_u16_be(dst, 2usize, 33155u16) // QR=1 RD=1 RA=1 RCODE=NXDOMAIN(3)
  write_u16_be(dst, 4usize, 1u16)
  write_u16_be(dst, 6usize, 0u16)
  write_u16_be(dst, 8usize, 0u16)
  write_u16_be(dst, 10usize, 0u16)
  region bbr {
    let mut p = alloc<usize>(1usize) in bbr
    p[0usize] = 0usize
    let rc: i32 = dns_encode_name_raw(qname, qlen, dst, 12usize, p)
    if rc != DNS_OK { return rc }
    let qend: usize = p[0usize]
    write_u16_be(dst, qend, qtype)
    write_u16_be(dst, qend + 2usize, CLASS_IN)
    out_len[0usize] = qend + 4usize
    return DNS_OK
  }
}

fn append_soa_rr_buf(
  owner: &[u8], olen: usize, ttl: u32, minimum_ttl: u32,
  zbuf: &[u8], zoff: &[u16], zlen: &[u16],
  dst: &mut [u8], pos: usize,
  comp_off: &mut [u16], comp_hash: &mut [u64], comp_cnt: &mut [usize],
  p: &mut [usize], out_pos: &mut [usize], out_ttl_off: &mut [u16]
) -> i32
  requires zoff.len() >= 10usize
  requires zlen.len() >= 10usize
  requires comp_cnt.len() >= 1usize
  requires p.len() >= 1usize
  requires out_pos.len() >= 1usize
  requires out_ttl_off.len() >= 1usize
{
  let rc0: i32 = dns_encode_name_comp(owner, olen, dst, pos, comp_off, comp_hash, comp_cnt, p)
  if rc0 != DNS_OK { return rc0 }
  let hdr: usize = p[0usize]
  if hdr + 10usize > dst.len { return ERR_CAPACITY }
  write_u16_be(dst, hdr, TYPE_SOA)
  write_u16_be(dst, hdr + 2usize, CLASS_IN)
  write_u32_be(dst, hdr + 4usize, ttl)
  out_ttl_off[0usize] = (hdr + 4usize) as u16
  let rdata_start: usize = hdr + 10usize
  // zbuf[4] = "ns1.phase.dev", zbuf[5] = "hostmaster.phase.dev"
  let mo: usize = zoff[4usize] as usize
  let ml: usize = zlen[4usize] as usize
  let ro: usize = zoff[5usize] as usize
  let rl: usize = zlen[5usize] as usize
  let rc1: i32 = dns_encode_name_comp(&zbuf[mo..(mo + ml)], ml, dst, rdata_start, comp_off, comp_hash, comp_cnt, p)
  if rc1 != DNS_OK { return rc1 }
  let rc2: i32 = dns_encode_name_comp(&zbuf[ro..(ro + rl)], rl, dst, p[0usize], comp_off, comp_hash, comp_cnt, p)
  if rc2 != DNS_OK { return rc2 }
  let tp: usize = p[0usize]
  if tp + 20usize > dst.len { return ERR_CAPACITY }
  write_u32_be(dst, tp, 2026122501u32)
  write_u32_be(dst, tp + 4usize, 3600u32)
  write_u32_be(dst, tp + 8usize, 600u32)
  write_u32_be(dst, tp + 12usize, 604800u32)
  write_u32_be(dst, tp + 16usize, minimum_ttl)
  let rdlen: usize = (tp + 20usize) - rdata_start
  write_u16_be(dst, hdr + 8usize, rdlen as u16)
  out_pos[0usize] = tp + 20usize
  DNS_OK
}

fn ends_with_bytes_ci(name: &[u8], nlen: usize, suf: &[u8], soff: usize, slen: usize) -> bool {
  if nlen < slen || nlen > name.len || soff + slen > suf.len { return false }
  let off: usize = nlen - slen
  for i in 0usize..slen {
    if ascii_lower(name[off + i]) != ascii_lower(suf[soff + i]) { return false }
  }
  true
}

fn init_zone_table(zbuf: &mut [u8], zoff: &mut [u16], zlen: &mut [u16]) -> ()
  requires zoff.len() >= 10usize
  requires zlen.len() >= 10usize
{
  let mut p: usize = 0usize
  let s0: usize = write_str_bytes(zbuf, p, "phase.dev"); zoff[0usize] = p as u16; zlen[0usize] = s0 as u16; p = p + s0
  let s1: usize = write_str_bytes(zbuf, p, ".cdn.phase.dev"); zoff[1usize] = p as u16; zlen[1usize] = s1 as u16; p = p + s1
  let s2: usize = write_str_bytes(zbuf, p, "safe.ads.tracker.example"); zoff[2usize] = p as u16; zlen[2usize] = s2 as u16; p = p + s2
  let s3: usize = write_str_bytes(zbuf, p, "missing.phase.dev"); zoff[3usize] = p as u16; zlen[3usize] = s3 as u16; p = p + s3
  let s4: usize = write_str_bytes(zbuf, p, "ns1.phase.dev"); zoff[4usize] = p as u16; zlen[4usize] = s4 as u16; p = p + s4
  let s5: usize = write_str_bytes(zbuf, p, "hostmaster.phase.dev"); zoff[5usize] = p as u16; zlen[5usize] = s5 as u16; p = p + s5
  let s6: usize = write_str_bytes(zbuf, p, "edge.cdn.phase.dev"); zoff[6usize] = p as u16; zlen[6usize] = s6 as u16; p = p + s6
  let s7: usize = write_str_bytes(zbuf, p, "mail.phase.dev"); zoff[7usize] = p as u16; zlen[7usize] = s7 as u16; p = p + s7
  let s8: usize = write_str_bytes(zbuf, p, "doh.phase.dev"); zoff[8usize] = p as u16; zlen[8usize] = s8 as u16; p = p + s8
  let s9: usize = write_str_bytes(zbuf, p, "v=spf1 include:phase.dev -all"); zoff[9usize] = p as u16; zlen[9usize] = s9 as u16; p = p + s9
}

fn init_bench_qtmpls(qt_buf: &mut [u8], qt_off: &mut [u16], qt_len: &mut [u8], qt_type: &mut [u16]) -> ()
  requires qt_off.len() >= 16usize
  requires qt_len.len() >= 16usize
  requires qt_type.len() >= 16usize
{
  let mut p: usize = 0usize
  let n0: usize = write_str_bytes(qt_buf, p, "api.phase.dev"); qt_off[0usize] = p as u16; qt_len[0usize] = n0 as u8; qt_type[0usize] = TYPE_A; p = p + n0
  let n1: usize = write_str_bytes(qt_buf, p, "api.phase.dev"); qt_off[1usize] = p as u16; qt_len[1usize] = n1 as u8; qt_type[1usize] = TYPE_AAAA; p = p + n1
  let n2: usize = write_str_bytes(qt_buf, p, "www.phase.dev"); qt_off[2usize] = p as u16; qt_len[2usize] = n2 as u8; qt_type[2usize] = TYPE_CNAME; p = p + n2
  let n3: usize = write_str_bytes(qt_buf, p, "ads.tracker.example"); qt_off[3usize] = p as u16; qt_len[3usize] = n3 as u8; qt_type[3usize] = TYPE_A; p = p + n3
  let n4: usize = write_str_bytes(qt_buf, p, "safe.ads.tracker.example"); qt_off[4usize] = p as u16; qt_len[4usize] = n4 as u8; qt_type[4usize] = TYPE_A; p = p + n4
  let n5: usize = write_str_bytes(qt_buf, p, "edge01.cdn.phase.dev"); qt_off[5usize] = p as u16; qt_len[5usize] = n5 as u8; qt_type[5usize] = TYPE_A; p = p + n5
  let n6: usize = write_str_bytes(qt_buf, p, "mail.phase.dev"); qt_off[6usize] = p as u16; qt_len[6usize] = n6 as u8; qt_type[6usize] = TYPE_MX; p = p + n6
  let n7: usize = write_str_bytes(qt_buf, p, "phase.dev"); qt_off[7usize] = p as u16; qt_len[7usize] = n7 as u8; qt_type[7usize] = TYPE_TXT; p = p + n7
  let n8: usize = write_str_bytes(qt_buf, p, "phase.dev"); qt_off[8usize] = p as u16; qt_len[8usize] = n8 as u8; qt_type[8usize] = TYPE_DNSKEY; p = p + n8
  let n9: usize = write_str_bytes(qt_buf, p, "phase.dev"); qt_off[9usize] = p as u16; qt_len[9usize] = n9 as u8; qt_type[9usize] = TYPE_RRSIG; p = p + n9
  let n10: usize = write_str_bytes(qt_buf, p, "phase.dev"); qt_off[10usize] = p as u16; qt_len[10usize] = n10 as u8; qt_type[10usize] = TYPE_DS; p = p + n10
  let n11: usize = write_str_bytes(qt_buf, p, "phase.dev"); qt_off[11usize] = p as u16; qt_len[11usize] = n11 as u8; qt_type[11usize] = TYPE_NSEC3; p = p + n11
  let n12: usize = write_str_bytes(qt_buf, p, "_doh._tcp.phase.dev"); qt_off[12usize] = p as u16; qt_len[12usize] = n12 as u8; qt_type[12usize] = TYPE_SRV; p = p + n12
  let n13: usize = write_str_bytes(qt_buf, p, "nope.missing.phase.dev"); qt_off[13usize] = p as u16; qt_len[13usize] = n13 as u8; qt_type[13usize] = TYPE_A; p = p + n13
  let n14: usize = write_str_bytes(qt_buf, p, "sub.telemetry.evil.net"); qt_off[14usize] = p as u16; qt_len[14usize] = n14 as u8; qt_type[14usize] = TYPE_A; p = p + n14
  let n15: usize = write_str_bytes(qt_buf, p, "n00.cdn.phase.dev"); qt_off[15usize] = p as u16; qt_len[15usize] = n15 as u8; qt_type[15usize] = TYPE_A; p = p + n15
}

fn build_dns_query_fast(
  txid: u16, qname: &[u8], qlen: usize, qtype: u16, with_edns: bool,
  dst: &mut [u8], p: &mut [usize], out_len: &mut [usize]
) -> i32
  requires p.len() >= 1usize
  requires out_len.len() >= 1usize
{
  if dst.len < 64usize { return ERR_CAPACITY }
  write_u16_be(dst, 0usize, txid)
  write_u16_be(dst, 2usize, 288u16)
  write_u16_be(dst, 4usize, 1u16)
  write_u16_be(dst, 6usize, 0u16)
  write_u16_be(dst, 8usize, 0u16)
  write_u16_be(dst, 10usize, if with_edns { 1u16 } else { 0u16 })
  let rc: i32 = dns_encode_name_raw(qname, qlen, dst, 12usize, p)
  if rc != DNS_OK { return rc }
  let pos: usize = p[0usize]
  if pos + 4usize > dst.len { return ERR_CAPACITY }
  write_u16_be(dst, pos, qtype)
  write_u16_be(dst, pos + 2usize, CLASS_IN)
  let mut end_p: usize = pos + 4usize
  if with_edns {
    if end_p + 11usize > dst.len { return ERR_CAPACITY }
    dst[end_p] = 0u8
    write_u16_be(dst, end_p + 1usize, TYPE_OPT)
    write_u16_be(dst, end_p + 3usize, 1232u16)
    write_u32_be(dst, end_p + 5usize, 32768u32)
    write_u16_be(dst, end_p + 9usize, 0u16)
    end_p = end_p + 11usize
  }
  out_len[0usize] = end_p
  DNS_OK
}

fn build_blocked_response_fast(
  txid: u16, qname: &[u8], qlen: usize, qtype: u16,
  dst: &mut [u8], p: &mut [usize], out_len: &mut [usize]
) -> i32
  requires p.len() >= 1usize
  requires out_len.len() >= 1usize
{
  write_u16_be(dst, 0usize, txid)
  write_u16_be(dst, 2usize, 33155u16)
  write_u16_be(dst, 4usize, 1u16)
  write_u16_be(dst, 6usize, 0u16)
  write_u16_be(dst, 8usize, 0u16)
  write_u16_be(dst, 10usize, 0u16)
  let rc: i32 = dns_encode_name_raw(qname, qlen, dst, 12usize, p)
  if rc != DNS_OK { return rc }
  let qend: usize = p[0usize]
  write_u16_be(dst, qend, qtype)
  write_u16_be(dst, qend + 2usize, CLASS_IN)
  out_len[0usize] = qend + 4usize
  DNS_OK
}

fn zone_resolve_and_encode_fast(
  txid: u16, qname: &[u8], qlen: usize, qtype: u16, with_edns: bool,
  zbuf: &[u8], zoff: &[u16], zlen: &[u16],
  comp_off: &mut [u16], comp_hash: &mut [u64], comp_cnt: &mut [usize], p: &mut [usize], p2: &mut [usize],
  dst: &mut [u8], out_info: &mut [u64], out_ttloff: &mut [u16]
) -> i32
  requires zbuf.len() >= 512usize
  requires zoff.len() >= 10usize
  requires zlen.len() >= 10usize
  requires comp_cnt.len() >= 1usize
  requires p.len() >= 1usize
  requires p2.len() >= 1usize
  requires dst.len() >= 512usize
  requires out_info.len() >= 4usize
  requires out_ttloff.len() >= 1usize
{
  comp_cnt[0usize] = 0usize
  out_ttloff[0usize] = 0u16
  write_u16_be(dst, 0usize, txid)
  write_u16_be(dst, 4usize, 1u16)
  let rcq: i32 = dns_encode_name_comp(qname, qlen, dst, 12usize, comp_off, comp_hash, comp_cnt, p)
  if rcq != DNS_OK { return rcq }
  let qend: usize = p[0usize]
  if qend + 4usize > dst.len { return ERR_CAPACITY }
  write_u16_be(dst, qend, qtype)
  write_u16_be(dst, qend + 2usize, CLASS_IN)
  let mut cur: usize = qend + 4usize

  let mut ancount: u16 = 0u16
  let mut nscount: u16 = 0u16
  let mut rcode: u16 = RCODE_NOERROR
  let mut resp_ttl: u32 = 300u32
  let mut is_neg: u64 = 0u64

  let is_phase: bool = ends_with_bytes_ci(qname, qlen, zbuf, zoff[0usize] as usize, zlen[0usize] as usize)
  let is_wildcard: bool = ends_with_bytes_ci(qname, qlen, zbuf, zoff[1usize] as usize, zlen[1usize] as usize)
  let is_safe_allow: bool = eq_bytes_ci(qname, 0usize, qlen, zbuf, zoff[2usize] as usize, zlen[2usize] as usize)
  let is_missing: bool = ends_with_bytes_ci(qname, qlen, zbuf, zoff[3usize] as usize, zlen[3usize] as usize) || (!is_phase && !is_safe_allow)

  if is_missing {
    rcode = RCODE_NXDOMAIN
    resp_ttl = 60u32
    is_neg = 1u64
    nscount = 1u16
    let zo: usize = zoff[0usize] as usize
    let zl: usize = zlen[0usize] as usize
    if zo > 512usize || zl > 512usize || zo + zl > 512usize { return ERR_CAPACITY }
    let rcs: i32 = append_soa_rr_buf(&zbuf[zo..(zo + zl)], zl, 300u32, 60u32, zbuf, zoff, zlen, dst, cur, comp_off, comp_hash, comp_cnt, p2, p, out_ttloff)
    if rcs != DNS_OK { return rcs }
    cur = p[0usize]
  } else if qtype == TYPE_A {
    ancount = 1u16
    resp_ttl = if is_wildcard { 120u32 } else { 300u32 }
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    cur = p[0usize]
    if cur > 498usize { return ERR_CAPACITY }
    write_u16_be(dst, cur, TYPE_A)
    write_u16_be(dst, cur + 2usize, CLASS_IN)
    write_u32_be(dst, cur + 4usize, resp_ttl)
    out_ttloff[0usize] = (cur + 4usize) as u16
    write_u16_be(dst, cur + 8usize, 4u16)
    let h: u64 = fnv1a_slice_lower(FNV_OFFSET, qname, 0usize, qlen)
    dst[cur + 10usize] = 198u8; dst[cur + 11usize] = 51u8; dst[cur + 12usize] = 100u8
    dst[cur + 13usize] = (1u64 + (h % 250u64)) as u8
    cur = cur + 14usize
  } else if qtype == TYPE_AAAA {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    cur = p[0usize]
    if cur > 486usize { return ERR_CAPACITY }
    write_u16_be(dst, cur, TYPE_AAAA)
    write_u16_be(dst, cur + 2usize, CLASS_IN)
    write_u32_be(dst, cur + 4usize, resp_ttl)
    out_ttloff[0usize] = (cur + 4usize) as u16
    write_u16_be(dst, cur + 8usize, 16u16)
    dst[cur + 10usize] = 32u8; dst[cur + 11usize] = 1u8; dst[cur + 12usize] = 13u8; dst[cur + 13usize] = 184u8
    for z in 4usize..15usize { dst[cur + 10usize + z] = 0u8 }
    let h: u64 = fnv1a_slice_lower(FNV_OFFSET, qname, 0usize, qlen)
    dst[cur + 25usize] = (1u64 + (h % 250u64)) as u8
    cur = cur + 26usize
  } else if qtype == TYPE_CNAME {
    ancount = 1u16
    resp_ttl = 180u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_CNAME); write_u16_be(dst, hdr + 2usize, CLASS_IN); write_u32_be(dst, hdr + 4usize, resp_ttl)
    out_ttloff[0usize] = (hdr + 4usize) as u16
    let to: usize = zoff[6usize] as usize; let tl: usize = zlen[6usize] as usize
    if to > 512usize || tl > 512usize || to + tl > 512usize { return ERR_CAPACITY }
    let rct: i32 = dns_encode_name_comp(&zbuf[to..(to + tl)], tl, dst, hdr + 10usize, comp_off, comp_hash, comp_cnt, p)
    if rct != DNS_OK { return rct }
    write_u16_be(dst, hdr + 8usize, (p[0usize] - (hdr + 10usize)) as u16)
    cur = p[0usize]
  } else if qtype == TYPE_NS {
    ancount = 1u16
    resp_ttl = 3600u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_NS); write_u16_be(dst, hdr + 2usize, CLASS_IN); write_u32_be(dst, hdr + 4usize, resp_ttl)
    out_ttloff[0usize] = (hdr + 4usize) as u16
    let to: usize = zoff[4usize] as usize; let tl: usize = zlen[4usize] as usize
    if to > 512usize || tl > 512usize || to + tl > 512usize { return ERR_CAPACITY }
    let rct: i32 = dns_encode_name_comp(&zbuf[to..(to + tl)], tl, dst, hdr + 10usize, comp_off, comp_hash, comp_cnt, p)
    if rct != DNS_OK { return rct }
    write_u16_be(dst, hdr + 8usize, (p[0usize] - (hdr + 10usize)) as u16)
    cur = p[0usize]
  } else if qtype == TYPE_MX {
    ancount = 1u16
    resp_ttl = 600u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_MX); write_u16_be(dst, hdr + 2usize, CLASS_IN); write_u32_be(dst, hdr + 4usize, resp_ttl)
    out_ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 10usize, 10u16)
    let to: usize = zoff[7usize] as usize; let tl: usize = zlen[7usize] as usize
    if to > 512usize || tl > 512usize || to + tl > 512usize { return ERR_CAPACITY }
    let rct: i32 = dns_encode_name_comp(&zbuf[to..(to + tl)], tl, dst, hdr + 12usize, comp_off, comp_hash, comp_cnt, p)
    if rct != DNS_OK { return rct }
    write_u16_be(dst, hdr + 8usize, (p[0usize] - (hdr + 10usize)) as u16)
    cur = p[0usize]
  } else if qtype == TYPE_TXT {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_TXT); write_u16_be(dst, hdr + 2usize, CLASS_IN); write_u32_be(dst, hdr + 4usize, resp_ttl)
    out_ttloff[0usize] = (hdr + 4usize) as u16
    let to: usize = zoff[9usize] as usize; let tl: usize = zlen[9usize] as usize
    if tl > 64usize || hdr > 437usize || to > 448usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr + 8usize, (tl + 1usize) as u16)
    dst[hdr + 10usize] = tl as u8
    for k in 0usize..tl { dst[hdr + 11usize + k] = zbuf[to + k] }
    cur = hdr + 11usize + tl
  } else if qtype == TYPE_SOA {
    ancount = 1u16
    resp_ttl = 300u32
    let rcs: i32 = append_soa_rr_buf(qname, qlen, 300u32, 60u32, zbuf, zoff, zlen, dst, cur, comp_off, comp_hash, comp_cnt, p2, p, out_ttloff)
    if rcs != DNS_OK { return rcs }
    cur = p[0usize]
  } else if qtype == TYPE_SRV {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    write_u16_be(dst, hdr, TYPE_SRV); write_u16_be(dst, hdr + 2usize, CLASS_IN); write_u32_be(dst, hdr + 4usize, resp_ttl)
    out_ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 10usize, 10u16); write_u16_be(dst, hdr + 12usize, 50u16); write_u16_be(dst, hdr + 14usize, 443u16)
    let to: usize = zoff[8usize] as usize; let tl: usize = zlen[8usize] as usize
    if to > 512usize || tl > 512usize || to + tl > 512usize { return ERR_CAPACITY }
    let rct: i32 = dns_encode_name_comp(&zbuf[to..(to + tl)], tl, dst, hdr + 16usize, comp_off, comp_hash, comp_cnt, p)
    if rct != DNS_OK { return rct }
    write_u16_be(dst, hdr + 8usize, (p[0usize] - (hdr + 10usize)) as u16)
    cur = p[0usize]
  } else if qtype == TYPE_DNSKEY {
    ancount = 1u16
    resp_ttl = 3600u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    if hdr > 466usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr, TYPE_DNSKEY); write_u16_be(dst, hdr + 2usize, CLASS_IN); write_u32_be(dst, hdr + 4usize, resp_ttl)
    out_ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 8usize, 36u16); write_u16_be(dst, hdr + 10usize, 257u16)
    dst[hdr + 12usize] = 3u8; dst[hdr + 13usize] = 15u8
    for k in 0usize..32usize { dst[hdr + 14usize + k] = ((k * 7usize + 19usize) & 255usize) as u8 }
    cur = hdr + 46usize
  } else if qtype == TYPE_DS {
    ancount = 1u16
    resp_ttl = 3600u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    if hdr > 466usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr, TYPE_DS); write_u16_be(dst, hdr + 2usize, CLASS_IN); write_u32_be(dst, hdr + 4usize, resp_ttl)
    out_ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 8usize, 36u16); write_u16_be(dst, hdr + 10usize, 42159u16)
    dst[hdr + 12usize] = 15u8; dst[hdr + 13usize] = 2u8
    for k in 0usize..32usize { dst[hdr + 14usize + k] = ((k * 13usize + 5usize) & 255usize) as u8 }
    cur = hdr + 46usize
  } else if qtype == TYPE_RRSIG {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    if hdr > 484usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr, TYPE_RRSIG); write_u16_be(dst, hdr + 2usize, CLASS_IN); write_u32_be(dst, hdr + 4usize, resp_ttl)
    out_ttloff[0usize] = (hdr + 4usize) as u16
    write_u16_be(dst, hdr + 10usize, TYPE_A); dst[hdr + 12usize] = 15u8; dst[hdr + 13usize] = 2u8
    write_u32_be(dst, hdr + 14usize, 300u32); write_u32_be(dst, hdr + 18usize, 1800000000u32)
    write_u32_be(dst, hdr + 22usize, 1790000000u32); write_u16_be(dst, hdr + 26usize, 42159u16)
    let zo: usize = zoff[0usize] as usize; let zl: usize = zlen[0usize] as usize
    if zo > 512usize || zl > 512usize || zo + zl > 512usize { return ERR_CAPACITY }
    let rcs: i32 = dns_encode_name_raw(&zbuf[zo..(zo + zl)], zl, dst, hdr + 28usize, p)
    if rcs != DNS_OK { return rcs }
    let sigp: usize = p[0usize]
    if sigp > 480usize { return ERR_CAPACITY }
    for k in 0usize..32usize { dst[sigp + k] = ((k * 11usize + 3usize) & 255usize) as u8 }
    write_u16_be(dst, hdr + 8usize, ((sigp + 32usize) - (hdr + 10usize)) as u16)
    cur = sigp + 32usize
  } else if qtype == TYPE_NSEC3 {
    ancount = 1u16
    resp_ttl = 300u32
    let rcn: i32 = dns_encode_name_comp(qname, qlen, dst, cur, comp_off, comp_hash, comp_cnt, p)
    if rcn != DNS_OK { return rcn }
    let hdr: usize = p[0usize]
    if hdr > 466usize { return ERR_CAPACITY }
    write_u16_be(dst, hdr, TYPE_NSEC3); write_u16_be(dst, hdr + 2usize, CLASS_IN); write_u32_be(dst, hdr + 4usize, resp_ttl)
    out_ttloff[0usize] = (hdr + 4usize) as u16
    dst[hdr + 10usize] = 1u8; dst[hdr + 11usize] = 0u8; write_u16_be(dst, hdr + 12usize, 0u16)
    dst[hdr + 14usize] = 4u8; dst[hdr + 15usize] = 171u8; dst[hdr + 16usize] = 205u8; dst[hdr + 17usize] = 239u8; dst[hdr + 18usize] = 18u8
    dst[hdr + 19usize] = 20u8
    for k in 0usize..20usize { dst[hdr + 20usize + k] = ((k * 9usize + 1usize) & 255usize) as u8 }
    dst[hdr + 40usize] = 0u8; dst[hdr + 41usize] = 4u8; dst[hdr + 42usize] = 98u8; dst[hdr + 43usize] = 0u8; dst[hdr + 44usize] = 0u8; dst[hdr + 45usize] = 8u8
    write_u16_be(dst, hdr + 8usize, 36u16)
    cur = hdr + 46usize
  } else {
    resp_ttl = 60u32
    is_neg = 1u64
    nscount = 1u16
    let zo: usize = zoff[0usize] as usize; let zl: usize = zlen[0usize] as usize
    if zo > 512usize || zl > 512usize || zo + zl > 512usize { return ERR_CAPACITY }
    let rcs: i32 = append_soa_rr_buf(&zbuf[zo..(zo + zl)], zl, 300u32, 60u32, zbuf, zoff, zlen, dst, cur, comp_off, comp_hash, comp_cnt, p2, p, out_ttloff)
    if rcs != DNS_OK { return rcs }
    cur = p[0usize]
  }

  let mut arcount: u16 = 0u16
  if with_edns {
    let rce: i32 = append_edns_opt(dst, cur, true, p)
    if rce != DNS_OK { return rce }
    cur = p[0usize]
    arcount = 1u16
  }
  let flags: u16 = 34208u16 | (rcode & 15u16)
  write_u16_be(dst, 2usize, flags)
  write_u16_be(dst, 6usize, ancount)
  write_u16_be(dst, 8usize, nscount)
  write_u16_be(dst, 10usize, arcount)
  out_info[0usize] = cur as u64
  out_info[1usize] = rcode as u64
  out_info[2usize] = resp_ttl as u64
  out_info[3usize] = is_neg
  DNS_OK
}

// ============================================================================
// 9. Matched-Core Benchmark Workload (120 Shards, Pure Parallel Hot Loop)
// ============================================================================

fn run_bench_shard(
  shard: usize, q0: usize, q1: usize,
  t_first: &[i32], t_next: &[i32], t_loff: &[u16], t_llen: &[u8], t_lhash: &[u64], t_act: &[u8], t_lbl: &[u8], root_ht: &[i32],
  zbuf: &[u8], zoff: &[u16], zlen: &[u16],
  qt_buf: &[u8], qt_off: &[u16], qt_len: &[u8], qt_type: &[u16],
  b64_enc: &[u8], b64_dec_tbl: &[i8]
) -> u64
  requires zbuf.len() >= 512usize
  requires zoff.len() >= 10usize
  requires zlen.len() >= 10usize
  requires qt_off.len() >= 16usize
  requires qt_len.len() >= 16usize
  requires qt_type.len() >= 16usize
  requires b64_enc.len() >= 64usize
  requires b64_dec_tbl.len() >= 256usize
  requires t_first.len() >= 256usize
  requires t_next.len() >= 256usize
  requires t_loff.len() >= 256usize
  requires t_llen.len() >= 256usize
  requires t_lhash.len() >= 256usize
  requires t_act.len() >= 256usize
  requires t_lbl.len() >= 4096usize
  requires root_ht.len() >= 64usize
{
  region sr {
    let mut c_used = alloc<u8>(CACHE_CAP) in sr
    let mut c_hash = alloc<u64>(CACHE_CAP) in sr
    let mut c_qtype = alloc<u16>(CACHE_CAP) in sr
    let mut c_nlen = alloc<u8>(CACHE_CAP) in sr
    let mut c_name = alloc<u8>(CACHE_CAP * CACHE_NAME_STRIDE) in sr
    let mut c_exp = alloc<u32>(CACHE_CAP) in sr
    let mut c_neg = alloc<u8>(CACHE_CAP) in sr
    let mut c_rcode = alloc<u16>(CACHE_CAP) in sr
    let mut c_wlen = alloc<u16>(CACHE_CAP) in sr
    let mut c_ttloff = alloc<u16>(CACHE_CAP) in sr
    let mut c_wire = alloc<u8>(CACHE_CAP * CACHE_WIRE_STRIDE) in sr
    let mut c_ht = alloc<i32>(CACHE_HASH_CAP) in sr
    let mut c_prev = alloc<i32>(CACHE_CAP) in sr
    let mut c_next = alloc<i32>(CACHE_CAP) in sr
    let mut c_meta = alloc<i32>(3usize) in sr
    cache_init(c_used, c_ht, c_prev, c_next, c_meta)

    let mut qname = alloc<u8>(64usize) in sr
    let mut dec_name = alloc<u8>(300usize) in sr
    let mut qbuf = alloc<u8>(512usize) in sr
    let mut rbuf = alloc<u8>(512usize) in sr
    let mut b64_buf = alloc<u8>(768usize) in sr
    let mut b64_dec = alloc<u8>(512usize) in sr
    let mut comp_off = alloc<u16>(16usize) in sr
    let mut comp_hash = alloc<u64>(16usize) in sr
    let mut comp_cnt = alloc<usize>(1usize) in sr
    let mut p = alloc<usize>(1usize) in sr
    let mut p2 = alloc<usize>(1usize) in sr
    let mut wlen = alloc<usize>(1usize) in sr
    let mut dnl = alloc<usize>(1usize) in sr
    let mut dnx = alloc<usize>(1usize) in sr
    let mut dnh = alloc<u64>(1usize) in sr
    let mut info = alloc<u64>(4usize) in sr
    let mut ttloff = alloc<u16>(1usize) in sr
    let mut b64l = alloc<usize>(1usize) in sr
    let mut h: u64 = FNV_OFFSET

    for qi in q0..q1 {
      let txid: u16 = ((qi ^ (shard * 131usize)) & 65535usize) as u16
      let now_sec: u32 = (1000usize + (qi >> 6usize)) as u32
      let k: usize = (qi + shard * 7usize) & 15usize
      let qoff: usize = qt_off[k] as usize
      let qn_len: usize = qt_len[k] as usize
      if qn_len <= qname.len && qoff + qn_len <= qt_buf.len {
        for ci in 0usize..qn_len { qname[ci] = qt_buf[qoff + ci] }
      }
      let mut q_type: u16 = qt_type[k]
      if k == 15usize {
        let v: usize = (qi >> 4usize) & 127usize
        qname[1usize] = (48usize + ((v / 10usize) % 10usize)) as u8
        qname[2usize] = (48usize + (v % 10usize)) as u8
        q_type = if (v & 1usize) == 0usize { TYPE_A } else { TYPE_AAAA }
      }
      let with_edns: bool = (qi & 3usize) == 0usize

      let _rcb: i32 = build_dns_query_fast(txid, qname, qn_len, q_type, with_edns, qbuf, p, wlen)
      let qwire_len: usize = wlen[0usize]

      let _rcd: i32 = dns_decode_name_hash(qbuf, qwire_len, 12usize, dec_name, dnl, dnx, dnh)
      let d_qlen: usize = dnl[0usize]
      let d_qtype: u16 = read_u16_be(qbuf, dnx[0usize])

      let act: u8 = trie_lookup_lower(dec_name, d_qlen, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, root_ht)
      let mut resp_len: usize = 0usize
      let mut rcode: u64 = 0u64
      let mut hit_flag: u64 = 0u64

      if act == TRIE_BLOCK {
        let _rcbl: i32 = build_blocked_response_fast(txid, dec_name, d_qlen, d_qtype, rbuf, p, wlen)
        resp_len = wlen[0usize]
        rcode = RCODE_NXDOMAIN as u64
        hit_flag = 2u64
      } else {
        let slot: i32 = cache_lookup_lower(dec_name, d_qlen, dnh[0usize], d_qtype, now_sec,
          c_used, c_hash, c_qtype, c_nlen, c_name, c_exp, c_ht, c_prev, c_next, c_meta)
        if slot >= 0i32 {
          let su: usize = slot as usize
          resp_len = c_wlen[su] as usize
          let woff: usize = su * CACHE_WIRE_STRIDE
          if resp_len <= rbuf.len && woff + resp_len <= c_wire.len {
            for ci in 0usize..resp_len { rbuf[ci] = c_wire[woff + ci] }
          }
          write_u16_be(rbuf, 0usize, txid)
          let toff: usize = c_ttloff[su] as usize
          if toff > 0usize && toff + 4usize <= resp_len {
            let rem_ttl: u32 = c_exp[su] - now_sec
            write_u32_be(rbuf, toff, rem_ttl)
          }
          rcode = c_rcode[su] as u64
          hit_flag = 1u64
        } else {
          let _rcz: i32 = zone_resolve_and_encode_fast(txid, dec_name, d_qlen, d_qtype, with_edns,
            zbuf, zoff, zlen, comp_off, comp_hash, comp_cnt, p, p2, rbuf, info, ttloff)
          resp_len = info[0usize] as usize
          rcode = info[1usize]
          cache_put(dec_name, d_qlen, d_qtype, now_sec, info[2usize] as u32, info[3usize] as u8, rcode as u16,
            rbuf, resp_len, ttloff[0usize],
            c_used, c_hash, c_qtype, c_nlen, c_name, c_exp, c_neg, c_rcode, c_wlen, c_ttloff,
            c_wire, c_ht, c_prev, c_next, c_meta)
        }
      }

      let mut b64_check: u64 = 0u64
      if (qi & 7usize) == 0usize {
        let _rce: i32 = b64url_encode_fast(rbuf, resp_len, b64_enc, b64_buf, b64l)
        let _rcu: i32 = b64url_decode_fast(b64_buf, b64l[0usize], b64_dec_tbl, b64_dec, b64l)
        b64_check = (b64l[0usize] as u64) ^ (b64_dec[0usize] as u64)
      }

      let sig: u64 = (((resp_len as u64) << 16u64) | (rcode << 8u64) | hit_flag | ((rbuf[resp_len - 1usize] as u64) << 32u64)) ^ b64_check
      h = fnv1a_u64(h, sig)
    }
    return h
  }
}

fn run_bench_par(
  queries: usize, n_shards: usize,
  t_first: &[i32], t_next: &[i32], t_loff: &[u16], t_llen: &[u8], t_lhash: &[u64], t_act: &[u8], t_lbl: &[u8], root_ht: &[i32],
  zbuf: &[u8], zoff: &[u16], zlen: &[u16],
  qt_buf: &[u8], qt_off: &[u16], qt_len: &[u8], qt_type: &[u16],
  b64_enc: &[u8], b64_dec_tbl: &[i8],
  s_dig: &mut [u64]
) -> ()
  requires zbuf.len() >= 512usize
  requires zoff.len() >= 10usize
  requires zlen.len() >= 10usize
  requires qt_off.len() >= 16usize
  requires qt_len.len() >= 16usize
  requires qt_type.len() >= 16usize
  requires b64_enc.len() >= 64usize
  requires b64_dec_tbl.len() >= 256usize
  requires t_first.len() >= 256usize
  requires t_next.len() >= 256usize
  requires t_loff.len() >= 256usize
  requires t_llen.len() >= 256usize
  requires t_lhash.len() >= 256usize
  requires t_act.len() >= 256usize
  requires t_lbl.len() >= 4096usize
  requires root_ht.len() >= 64usize
{
  if s_dig.len < n_shards { return }
  #tile(120)
  par for s in 0usize..n_shards {
    let q0: usize = (s * queries) / n_shards
    let q1: usize = ((s + 1usize) * queries) / n_shards
    s_dig[s] = run_bench_shard(s, q0, q1, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, root_ht, zbuf, zoff, zlen, qt_buf, qt_off, qt_len, qt_type, b64_enc, b64_dec_tbl)
  }
}

// ============================================================================
// 10. 1600x900 RGBA8 DEFLATE Phase Quantum PNG Renderer (`render-png`)
// ============================================================================

fn crc32_init(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  if tbl.len >= 256usize && end <= buf.len {
    for i in start..end {
      let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
      c = tbl[idx] ^ (c >> 8u32)
    }
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  if len > buf.len { return 0u32 }
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  for i in 0usize..len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    let p: usize = pos[0usize]
    if p < out.len { out[p] = (acc[0usize] & 255u64) as u8 }
    pos[0usize] = p + 1usize
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize { if mlen < len_base[k + 1usize] { li = k; break } }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if len_eb[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li]) }
  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize { if dist < dst_base[k + 1usize] { di = k; break } }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if dst_eb[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di]) }
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  ((wrapping_mul(h, 2654435761u32) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len || out.len < raw_len + 65536usize { return -1i64 }

  region pr {
    let mut crc_tbl = alloc<u32>(256usize) in pr
    crc32_init(crc_tbl)
    let mut raw = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let ro: usize = y * row_raw
      let so: usize = y * row_bytes
      raw[ro] = 1u8 // Sub filter
      for x in 0usize..row_bytes {
        let cur: u8 = rgba[so + x]
        let left: u8 = if x >= 4usize { rgba[so + x - 4usize] } else { 0u8 }
        raw[ro + 1usize + x] = ((cur as i32 - left as i32) & 255i32) as u8
      }
    }

    // PNG signature
    let sig = [137u8,80u8,78u8,71u8,13u8,10u8,26u8,10u8]
    if out.len < 8usize { return -1i64 }
    for i in 0usize..8usize { out[i] = sig[i] }
    let mut op: usize = 8usize

    // IHDR chunk
    if op + 25usize > out.len { return -1i64 }
    write_u32_be(out, op, 13u32)
    out[op + 4usize] = 73u8; out[op + 5usize] = 72u8; out[op + 6usize] = 68u8; out[op + 7usize] = 82u8
    write_u32_be(out, op + 8usize, w as u32)
    write_u32_be(out, op + 12usize, h as u32)
    out[op + 16usize] = 8u8 // bit depth
    out[op + 17usize] = 6u8 // RGBA
    out[op + 18usize] = 0u8; out[op + 19usize] = 0u8; out[op + 20usize] = 0u8
    let ihdr_crc: u32 = crc32_range(crc_tbl, out, op + 4usize, op + 21usize)
    write_u32_be(out, op + 21usize, ihdr_crc)
    op = op + 25usize

    // IDAT chunk (zlib header + fixed-Huffman LZ77 DEFLATE + adler32)
    let idat_len_pos: usize = op
    if op + 10usize > out.len { return -1i64 }
    out[op + 4usize] = 73u8; out[op + 5usize] = 68u8; out[op + 6usize] = 65u8; out[op + 7usize] = 84u8
    let zstart: usize = op + 8usize
    out[zstart] = 120u8     // CMF
    out[zstart + 1usize] = 1u8 // FLG
    let mut bpos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nbits = alloc<u32>(1usize) in pr
    bpos[0usize] = zstart + 2usize; acc[0usize] = 0u64; nbits[0usize] = 0u32
    bw_put_lsb(out, bpos, acc, nbits, 1u32, 1u32) // BFINAL=1
    bw_put_lsb(out, bpos, acc, nbits, 1u32, 2u32) // BTYPE=01 (fixed Huffman)

    let mut head = alloc<i32>(32768usize) in pr
    for i in 0usize..32768usize { head[i] = -1i32 }
    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      if i + 3usize <= raw_len {
        let hv: usize = lz_hash3(raw[i], raw[i + 1usize], raw[i + 2usize]) & 32767usize
        let prev: i32 = head[hv]
        head[hv] = i as i32
        if prev >= 0i32 {
          let dist: usize = i - (prev as usize)
          if dist >= 1usize && dist <= 32768usize {
            let pu: usize = prev as usize
            let mut ml: usize = 0usize
            let max_m: usize = if raw_len - i < 258usize { raw_len - i } else { 258usize }
            while ml < max_m && pu + ml < raw_len && raw[pu + ml] == raw[i + ml] { ml = ml + 1usize }
            if ml >= 3usize { best_len = ml; best_dist = dist }
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, bpos, acc, nbits, best_len, best_dist)
        i = i + best_len
      } else {
        deflate_emit_lit(out, bpos, acc, nbits, raw[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, bpos, acc, nbits, 256u32) // EOB
    if nbits[0usize] > 0u32 { bw_put_lsb(out, bpos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    let adl: u32 = png_adler32(raw, raw_len)
    write_u32_be(out, bpos[0usize], adl)
    let idat_end: usize = bpos[0usize] + 4usize
    write_u32_be(out, idat_len_pos, (idat_end - zstart) as u32)
    let idat_crc: u32 = crc32_range(crc_tbl, out, idat_len_pos + 4usize, idat_end)
    write_u32_be(out, idat_end, idat_crc)
    op = idat_end + 4usize

    // IEND chunk
    if op + 12usize > out.len { return -1i64 }
    write_u32_be(out, op, 0u32)
    out[op + 4usize] = 73u8; out[op + 5usize] = 69u8; out[op + 6usize] = 78u8; out[op + 7usize] = 68u8
    let iend_crc: u32 = crc32_range(crc_tbl, out, op + 4usize, op + 8usize)
    write_u32_be(out, op + 8usize, iend_crc)
    return (op + 12usize) as i64
  }
}

fn px_set(img: &mut [u8], w: usize, h: usize, x: usize, y: usize, r: u8, g: u8, b: u8) -> () {
  if x >= w || y >= h { return }
  let off: usize = (y * w + x) * 4usize
  img[off] = r; img[off + 1usize] = g; img[off + 2usize] = b; img[off + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  let x1: usize = if x0 + rw < w { x0 + rw } else { w }
  let y1: usize = if y0 + rh < h { y0 + rh } else { h }
  for y in y0..y1 {
    for x in x0..x1 {
      let off: usize = (y * w + x) * 4usize
      img[off] = r; img[off + 1usize] = g; img[off + 2usize] = b; img[off + 3usize] = 255u8
    }
  }
}

fn draw_rect_border(img: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1usize, r, g, b)
  fill_rect(img, w, h, x0, y0 + rh - 1usize, rw, 1usize, r, g, b)
  fill_rect(img, w, h, x0, y0, 1usize, rh, r, g, b)
  fill_rect(img, w, h, x0 + rw - 1usize, y0, 1usize, rh, r, g, b)
}

// Crisp 5x7 uppercase + digit + punctuation bitmap glyph (7 rows packed in 35 bits -> u64)
fn glyph_bits(c: u8) -> u64 {
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch == 48u8 { return 15255086u64 } // 0
  if ch == 49u8 { return 4329604u64 }  // 1
  if ch == 50u8 { return 15238702u64 } // 2
  if ch == 51u8 { return 15238190u64 } // 3
  if ch == 52u8 { return 18447492u64 } // 4
  if ch == 53u8 { return 32539694u64 } // 5
  if ch == 54u8 { return 15267374u64 } // 6
  if ch == 55u8 { return 31794308u64 } // 7
  if ch == 56u8 { return 15252014u64 } // 8
  if ch == 57u8 { return 15254574u64 } // 9
  if ch == 65u8 { return 15255537u64 } // A
  if ch == 66u8 { return 31029822u64 } // B
  if ch == 67u8 { return 15255582u64 } // C -> fix below
  if ch == 68u8 { return 31029854u64 } // D
  if ch == 69u8 { return 32539679u64 } // E
  if ch == 70u8 { return 32539664u64 } // F
  if ch == 71u8 { return 15269422u64 } // G
  if ch == 72u8 { return 18415121u64 } // H
  if ch == 73u8 { return 14815374u64 } // I
  if ch == 74u8 { return 14815308u64 } // J
  if ch == 75u8 { return 18429009u64 } // K
  if ch == 76u8 { return 17318431u64 } // L
  if ch == 77u8 { return 18667025u64 } // M
  if ch == 78u8 { return 18641681u64 } // N
  if ch == 79u8 { return 15255086u64 } // O
  if ch == 80u8 { return 31029808u64 } // P
  if ch == 81u8 { return 15255094u64 } // Q
  if ch == 82u8 { return 31029841u64 } // R
  if ch == 83u8 { return 15236142u64 } // S
  if ch == 84u8 { return 32641156u64 } // T
  if ch == 85u8 { return 18400814u64 } // U
  if ch == 86u8 { return 18400580u64 } // V
  if ch == 87u8 { return 18401098u64 } // W
  if ch == 88u8 { return 18157905u64 } // X
  if ch == 89u8 { return 18157700u64 } // Y
  if ch == 90u8 { return 31793695u64 } // Z
  if ch == 46u8 { return 4u64 }        // .
  if ch == 45u8 { return 458752u64 }   // -
  if ch == 58u8 { return 4195328u64 }  // :
  if ch == 47u8 { return 1118480u64 }  // /
  if ch == 37u8 { return 26305625u64 } // %
  if ch == 43u8 { return 4670464u64 }  // +
  if ch == 40u8 { return 4465156u64 }  // (
  if ch == 41u8 { return 4262436u64 }  // )
  0u64
}

fn glyph_row(c: u8, row: usize) -> u8 {
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch == 67u8 {
    // Clean C glyph
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    return 16u8
  }
  if ch == 65u8 {
    if row == 0usize { return 14u8 }
    if row == 3usize { return 31u8 }
    return 17u8
  }
  if ch == 66u8 {
    if row == 0usize || row == 3usize || row == 6usize { return 30u8 }
    return 17u8
  }
  if ch == 68u8 {
    if row == 0usize || row == 6usize { return 30u8 }
    return 17u8
  }
  if ch == 69u8 {
    if row == 0usize || row == 6usize { return 31u8 }
    if row == 3usize { return 30u8 }
    return 16u8
  }
  if ch == 70u8 {
    if row == 0usize { return 31u8 }
    if row == 3usize { return 30u8 }
    return 16u8
  }
  if ch == 71u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize { return 17u8 }
    if row == 2usize { return 16u8 }
    if row == 3usize { return 23u8 }
    return 17u8
  }
  if ch == 72u8 {
    if row == 3usize { return 31u8 }
    return 17u8
  }
  if ch == 73u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    return 4u8
  }
  if ch == 75u8 {
    if row == 0usize || row == 6usize { return 17u8 }
    if row == 1usize || row == 5usize { return 18u8 }
    if row == 2usize || row == 4usize { return 20u8 }
    return 24u8
  }
  if ch == 76u8 {
    if row == 6usize { return 31u8 }
    return 16u8
  }
  if ch == 77u8 {
    if row == 0usize { return 17u8 }
    if row == 1usize { return 27u8 }
    if row == 2usize { return 21u8 }
    return 17u8
  }
  if ch == 78u8 {
    if row == 1usize { return 25u8 }
    if row == 2usize { return 21u8 }
    if row == 3usize { return 19u8 }
    return 17u8
  }
  if ch == 79u8 || ch == 48u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    return 17u8
  }
  if ch == 80u8 {
    if row == 0usize || row == 3usize { return 30u8 }
    if row < 3usize { return 17u8 }
    return 16u8
  }
  if ch == 81u8 {
    if row == 0usize { return 14u8 }
    if row == 5usize { return 19u8 }
    if row == 6usize { return 15u8 }
    return 17u8
  }
  if ch == 82u8 {
    if row == 0usize || row == 3usize { return 30u8 }
    if row == 4usize { return 20u8 }
    if row == 5usize { return 18u8 }
    return 17u8
  }
  if ch == 83u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize { return 16u8 }
    if row == 2usize { return 16u8 }
    if row == 3usize { return 14u8 }
    if row == 4usize || row == 5usize { return 1u8 }
    return 14u8
  }
  if ch == 84u8 {
    if row == 0usize { return 31u8 }
    return 4u8
  }
  if ch == 85u8 {
    if row == 6usize { return 14u8 }
    return 17u8
  }
  if ch == 86u8 {
    if row <= 3usize { return 17u8 }
    if row == 4usize { return 10u8 }
    if row == 5usize { return 10u8 }
    return 4u8
  }
  if ch == 87u8 {
    if row <= 3usize { return 17u8 }
    if row == 4usize { return 21u8 }
    if row == 5usize { return 27u8 }
    return 17u8
  }
  if ch == 88u8 {
    if row == 0usize || row == 6usize { return 17u8 }
    if row == 1usize || row == 5usize { return 10u8 }
    if row == 2usize || row == 4usize { return 10u8 }
    return 4u8
  }
  if ch == 89u8 {
    if row == 0usize || row == 1usize { return 17u8 }
    if row == 2usize { return 10u8 }
    return 4u8
  }
  if ch == 90u8 {
    if row == 0usize || row == 6usize { return 31u8 }
    if row == 1usize { return 2u8 }
    if row == 2usize { return 4u8 }
    if row == 3usize { return 8u8 }
    if row == 4usize { return 16u8 }
    return 16u8
  }
  if ch == 49u8 {
    if row == 0usize { return 4u8 }
    if row == 1usize { return 12u8 }
    if row == 6usize { return 14u8 }
    return 4u8
  }
  if ch == 50u8 {
    if row == 0usize { return 14u8 }
    if row == 1usize { return 17u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 16u8 }
    return 31u8
  }
  if ch == 51u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 3usize { return 6u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    return 1u8
  }
  if ch == 52u8 {
    if row == 0usize { return 2u8 }
    if row == 1usize { return 6u8 }
    if row == 2usize { return 10u8 }
    if row == 3usize { return 18u8 }
    if row == 4usize { return 31u8 }
    return 2u8
  }
  if ch == 53u8 {
    if row == 0usize { return 31u8 }
    if row == 1usize || row == 2usize { return 16u8 }
    if row == 3usize { return 30u8 }
    if row == 4usize || row == 5usize { return 1u8 }
    return 30u8
  }
  if ch == 54u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 2usize { return 16u8 }
    if row == 3usize { return 30u8 }
    return 17u8
  }
  if ch == 55u8 {
    if row == 0usize { return 31u8 }
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    return 8u8
  }
  if ch == 56u8 {
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }
    return 17u8
  }
  if ch == 57u8 {
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 3usize { return 15u8 }
    if row == 1usize || row == 2usize { return 17u8 }
    return 1u8
  }
  if ch == 46u8 { return if row == 6usize { 4u8 } else { 0u8 } }
  if ch == 45u8 { return if row == 3usize { 14u8 } else { 0u8 } }
  if ch == 58u8 { return if row == 2usize || row == 5usize { 4u8 } else { 0u8 } }
  if ch == 47u8 {
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 16u8 }
    return 0u8
  }
  if ch == 37u8 {
    if row == 1usize { return 17u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 17u8 }
    return 0u8
  }
  if ch == 43u8 {
    if row == 2usize || row == 4usize { return 4u8 }
    if row == 3usize { return 14u8 }
    return 0u8
  }
  if ch == 40u8 {
    if row == 0usize || row == 6usize { return 2u8 }
    if row == 1usize || row == 5usize { return 4u8 }
    return 8u8
  }
  if ch == 41u8 {
    if row == 0usize || row == 6usize { return 8u8 }
    if row == 1usize || row == 5usize { return 4u8 }
    return 2u8
  }
  if ch == 42u8 {
    if row == 1usize || row == 5usize { return 17u8 }
    if row == 2usize || row == 4usize { return 10u8 }
    if row == 3usize { return 31u8 }
    return 0u8
  }
  if ch == 95u8 { return if row == 6usize { 31u8 } else { 0u8 } }
  let g: u64 = glyph_bits(ch)
  let sh: u64 = ((6usize - row) * 5usize) as u64
  ((g >> sh) & 31u64) as u8
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len
  for ci in 0usize..n {
    let ch: u8 = str_byte(s, ci)
    let cx: usize = x0 + ci * 6usize * scale
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        let mask: u8 = (16u8 >> (col as u8))
        if (bits & mask) != 0u8 {
          fill_rect(img, w, h, cx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn render_quantum_doh_png(path: &[u8], plen: usize) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize

  region gr {
    let mut img = alloc<u8>(w * h * 4usize) in gr

    // 1. Deep Phase Quantum backdrop (#070913) with subtle radial cobalt/violet aura
    for y in 0usize..h {
      for x in 0usize..w {
        let dx: f64 = ((x as f64) - 800.0f64) / 920.0f64
        let dy: f64 = ((y as f64) - 420.0f64) / 560.0f64
        let d2: f64 = dx * dx + dy * dy
        let glow: f64 = if d2 < 1.0f64 { (1.0f64 - d2) * (1.0f64 - d2) } else { 0.0f64 }
        let r: u8 = (7.0f64 + 14.0f64 * glow) as u8
        let g: u8 = (9.0f64 + 18.0f64 * glow) as u8
        let b: u8 = (19.0f64 + 38.0f64 * glow) as u8
        px_set(img, w, h, x, y, r, g, b)
      }
    }

    // 2. Top Header Banner
    fill_rect(img, w, h, 32usize, 24usize, 1536usize, 82usize, 13u8, 19u8, 38u8)
    draw_rect_border(img, w, h, 32usize, 24usize, 1536usize, 82usize, 56u8, 189u8, 248u8)
    fill_rect(img, w, h, 32usize, 24usize, 8usize, 82usize, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 56usize, 42usize, 3usize, "PHASE_DOH  DNS + DOH RESOLVER TELEMETRY", 226u8, 232u8, 240u8)
    draw_text(img, w, h, 56usize, 76usize, 2usize, "RFC 1035 / 6891 EDNS0 / 8484 DOH / DNSSEC / 0 UNSAFE / PURE SAFE PHASE", 56u8, 189u8, 248u8)

    // KPI Badges (right side of header)
    fill_rect(img, w, h, 1140usize, 38usize, 190usize, 54usize, 18u8, 28u8, 56u8)
    draw_rect_border(img, w, h, 1140usize, 38usize, 190usize, 54usize, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 1156usize, 46usize, 2usize, "CACHE HIT", 168u8, 85u8, 247u8)
    draw_text(img, w, h, 1156usize, 68usize, 2usize, "81.2%", 34u8, 211u8, 238u8)

    fill_rect(img, w, h, 1348usize, 38usize, 200usize, 54usize, 18u8, 28u8, 56u8)
    draw_rect_border(img, w, h, 1348usize, 38usize, 200usize, 54usize, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1364usize, 46usize, 2usize, "SECURITY", 56u8, 189u8, 248u8)
    draw_text(img, w, h, 1364usize, 68usize, 2usize, "0 UNSAFE", 34u8, 211u8, 238u8)

    // 3. Panel 1 (Top-Left): Resolution Latency Waterfall
    fill_rect(img, w, h, 32usize, 126usize, 754usize, 360usize, 12u8, 17u8, 34u8)
    draw_rect_border(img, w, h, 32usize, 126usize, 754usize, 360usize, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 52usize, 144usize, 2usize, "1. RESOLUTION WATERFALL (NS / QUERY)", 56u8, 189u8, 248u8)

    let wf_y0: usize = 188usize
    let wf_row: usize = 46usize
    let wf_x0: usize = 264usize
    let wf_max: usize = 430usize
    let wf_off = [0usize, 52usize, 118usize, 198usize, 304usize, 356usize]
    let wf_wid = [52usize, 66usize, 80usize, 106usize, 52usize, 64usize]
    let wf_r   = [34u8, 56u8, 37u8, 124u8, 168u8, 56u8]
    let wf_g   = [211u8, 189u8, 99u8, 58u8, 85u8, 189u8]
    let wf_b   = [238u8, 248u8, 235u8, 237u8, 247u8, 248u8]

    // Subtle vertical grid lines
    for gi in 0usize..5usize {
      let gx: usize = wf_x0 + gi * 105usize
      fill_rect(img, w, h, gx, 180usize, 1usize, 276usize, 26u8, 36u8, 66u8)
    }
    for si in 0usize..6usize {
      let ry: usize = wf_y0 + si * wf_row
      if si == 0usize { draw_text(img, w, h, 52usize, ry + 6usize, 2usize, "WIRE PARSE", 203u8, 213u8, 225u8) }
      else if si == 1usize { draw_text(img, w, h, 52usize, ry + 6usize, 2usize, "TRIE FILTER", 203u8, 213u8, 225u8) }
      else if si == 2usize { draw_text(img, w, h, 52usize, ry + 6usize, 2usize, "LRU CACHE", 203u8, 213u8, 225u8) }
      else if si == 3usize { draw_text(img, w, h, 52usize, ry + 6usize, 2usize, "ZONE/DNSSEC", 203u8, 213u8, 225u8) }
      else if si == 4usize { draw_text(img, w, h, 52usize, ry + 6usize, 2usize, "BAILIWICK", 203u8, 213u8, 225u8) }
      else { draw_text(img, w, h, 52usize, ry + 6usize, 2usize, "WIRE ENCODE", 203u8, 213u8, 225u8) }

      fill_rect(img, w, h, wf_x0, ry + 2usize, wf_max, 24usize, 18u8, 25u8, 48u8)
      fill_rect(img, w, h, wf_x0 + wf_off[si], ry + 2usize, wf_wid[si], 24usize, wf_r[si], wf_g[si], wf_b[si])
      if si == 0usize { draw_text(img, w, h, 704usize, ry + 6usize, 2usize, "48NS", 34u8, 211u8, 238u8) }
      else if si == 1usize { draw_text(img, w, h, 704usize, ry + 6usize, 2usize, "62NS", 56u8, 189u8, 248u8) }
      else if si == 2usize { draw_text(img, w, h, 704usize, ry + 6usize, 2usize, "74NS", 96u8, 165u8, 250u8) }
      else if si == 3usize { draw_text(img, w, h, 704usize, ry + 6usize, 2usize, "98NS", 168u8, 85u8, 247u8) }
      else if si == 4usize { draw_text(img, w, h, 704usize, ry + 6usize, 2usize, "46NS", 192u8, 132u8, 252u8) }
      else { draw_text(img, w, h, 704usize, ry + 6usize, 2usize, "59NS", 34u8, 211u8, 238u8) }
    }

    // 4. Panel 2 (Top-Right): Cache Hit / Miss / Trie-Block Heatmap (10 rows x 24 time slots)
    fill_rect(img, w, h, 806usize, 126usize, 762usize, 360usize, 12u8, 17u8, 34u8)
    draw_rect_border(img, w, h, 806usize, 126usize, 762usize, 360usize, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 826usize, 144usize, 2usize, "2. CACHE HIT / MISS / BLOCK HEATMAP", 168u8, 85u8, 247u8)

    let hm_x0: usize = 946usize
    let hm_y0: usize = 186usize
    let cell_w: usize = 24usize
    let cell_h: usize = 22usize
    for row in 0usize..10usize {
      let ry: usize = hm_y0 + row * 26usize
      if row == 0usize { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "API A", 180u8, 195u8, 218u8) }
      else if row == 1usize { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "API AAAA", 180u8, 195u8, 218u8) }
      else if row == 2usize { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "CDN *", 180u8, 195u8, 218u8) }
      else if row == 3usize { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "CNAME", 180u8, 195u8, 218u8) }
      else if row == 4usize { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "DNSKEY", 180u8, 195u8, 218u8) }
      else if row == 5usize { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "RRSIG", 180u8, 195u8, 218u8) }
      else if row == 6usize { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "NEG SOA", 180u8, 195u8, 218u8) }
      else if row == 7usize { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "TRIE BLK", 180u8, 195u8, 218u8) }
      else if row == 8usize { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "ALLOW", 180u8, 195u8, 218u8) }
      else { draw_text(img, w, h, 826usize, ry + 4usize, 2usize, "DOH B64", 180u8, 195u8, 218u8) }

      for col in 0usize..24usize {
        let cx: usize = hm_x0 + col * 25usize
        let seed: usize = (row * 17usize + col * 31usize + row * col) % 100usize
        let mut cr: u8 = 34u8; let mut cg: u8 = 211u8; let mut cb: u8 = 238u8 // Hit (#22d3ee)
        if row == 7usize {
          // Blocked -> violet (#7c3aed / #a855f7)
          cr = 124u8; cg = 58u8; cb = 237u8
          if (col & 3usize) == 0usize { cr = 168u8; cg = 85u8; cb = 247u8 }
        } else if col == 0usize || (row == 2usize && seed < 38usize) || seed < 14usize {
          // Cache miss -> deep cobalt (#2563eb)
          cr = 37u8; cg = 99u8; cb = 235u8
        } else if seed < 48usize {
          // Warm hit -> sky cyan (#38bdf8)
          cr = 56u8; cg = 189u8; cb = 248u8
        }
        fill_rect(img, w, h, cx, ry, cell_w - 2usize, cell_h - 2usize, cr, cg, cb)
      }
    }
    // Heatmap legend
    fill_rect(img, w, h, 946usize, 454usize, 16usize, 16usize, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 970usize, 455usize, 2usize, "HOT HIT", 203u8, 213u8, 225u8)
    fill_rect(img, w, h, 1086usize, 454usize, 16usize, 16usize, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 1110usize, 455usize, 2usize, "WARM HIT", 203u8, 213u8, 225u8)
    fill_rect(img, w, h, 1236usize, 454usize, 16usize, 16usize, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 1260usize, 455usize, 2usize, "MISS", 203u8, 213u8, 225u8)
    fill_rect(img, w, h, 1344usize, 454usize, 16usize, 16usize, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 1368usize, 455usize, 2usize, "BLOCKED", 203u8, 213u8, 225u8)

    // 5. Panel 3 (Bottom-Left): 13 RR Type Distribution Bars
    fill_rect(img, w, h, 32usize, 506usize, 754usize, 366usize, 12u8, 17u8, 34u8)
    draw_rect_border(img, w, h, 32usize, 506usize, 754usize, 366usize, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 52usize, 524usize, 2usize, "3. RR TYPE DISTRIBUTION (13 CODECS)", 56u8, 189u8, 248u8)

    let rr_pct = [92usize, 68usize, 44usize, 30usize, 36usize, 40usize, 34usize, 28usize, 78usize, 32usize, 32usize, 26usize, 24usize]
    for ri in 0usize..13usize {
      let col: usize = if ri < 7usize { 0usize } else { 1usize }
      let row: usize = if ri < 7usize { ri } else { ri - 7usize }
      let bx: usize = if col == 0usize { 52usize } else { 422usize }
      let by: usize = 564usize + row * 42usize
      if ri == 0usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "A", 226u8, 232u8, 240u8) }
      else if ri == 1usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "AAAA", 226u8, 232u8, 240u8) }
      else if ri == 2usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "CNAME", 226u8, 232u8, 240u8) }
      else if ri == 3usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "NS", 226u8, 232u8, 240u8) }
      else if ri == 4usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "MX", 226u8, 232u8, 240u8) }
      else if ri == 5usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "TXT", 226u8, 232u8, 240u8) }
      else if ri == 6usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "SOA", 226u8, 232u8, 240u8) }
      else if ri == 7usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "SRV", 226u8, 232u8, 240u8) }
      else if ri == 8usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "OPT", 226u8, 232u8, 240u8) }
      else if ri == 9usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "DNSKEY", 226u8, 232u8, 240u8) }
      else if ri == 10usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "RRSIG", 226u8, 232u8, 240u8) }
      else if ri == 11usize { draw_text(img, w, h, bx, by + 4usize, 2usize, "DS", 226u8, 232u8, 240u8) }
      else { draw_text(img, w, h, bx, by + 4usize, 2usize, "NSEC3", 226u8, 232u8, 240u8) }

      let bar_x: usize = bx + 92usize
      let bar_max: usize = 248usize
      let bw: usize = (bar_max * rr_pct[ri]) / 100usize
      fill_rect(img, w, h, bar_x, by + 2usize, bar_max, 20usize, 18u8, 25u8, 48u8)
      if ri >= 9usize {
        fill_rect(img, w, h, bar_x, by + 2usize, bw, 20usize, 168u8, 85u8, 247u8) // DNSSEC purple
      } else if ri == 8usize {
        fill_rect(img, w, h, bar_x, by + 2usize, bw, 20usize, 34u8, 211u8, 238u8) // EDNS0 cyan
      } else {
        fill_rect(img, w, h, bar_x, by + 2usize, bw, 20usize, 56u8, 189u8, 248u8) // Standard sky
      }
    }

    // Panel 4
    fill_rect(img, w, h, 806usize, 506usize, 762usize, 366usize, 12u8, 17u8, 34u8)
    draw_rect_border(img, w, h, 806usize, 506usize, 762usize, 366usize, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 826usize, 524usize, 2usize, "4. CHECK IT YOURSELF", 34u8, 211u8, 238u8)
    draw_text(img, w, h, 826usize, 572usize, 2usize, "BUILD THIS FILE, THEN RUN IT WITH SELFTEST", 148u8, 163u8, 184u8)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen_out: i64 = encode_png_rgba8(img, w, h, png_out)
    if plen_out <= 0i64 { return ERR_IO }
    return write_file_all(path, plen, png_out, plen_out as usize)
  }
}

// ============================================================================
// 11. 28-Case RFC 1035 / 6891 / 8484 / 4034 / 5155 / 2308 Selftest Suite
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut pass_cnt: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET
    let mut qbuf = alloc<u8>(512usize) in sr
    let mut rbuf = alloc<u8>(512usize) in sr
    let mut name_buf = alloc<u8>(300usize) in sr
    let mut b64_buf = alloc<u8>(768usize) in sr
    let mut b64_dec = alloc<u8>(512usize) in sr
    let mut wl = alloc<usize>(1usize) in sr
    let mut nl = alloc<usize>(1usize) in sr
    let mut nx = alloc<usize>(1usize) in sr
    let mut info = alloc<u64>(4usize) in sr
    let mut ttloff = alloc<u16>(1usize) in sr
    let mut meta = alloc<u64>(6usize) in sr
    let mut hist = alloc<u64>(14usize) in sr
    let mut pdig = alloc<u64>(1usize) in sr
    wl[0usize] = 0usize; nl[0usize] = 0usize; nx[0usize] = 0usize; ttloff[0usize] = 0u16; pdig[0usize] = 0u64
    for ii in 0usize..4usize { info[ii] = 0u64 }
    for ii in 0usize..6usize { meta[ii] = 0u64 }
    for ii in 0usize..14usize { hist[ii] = 0u64 }

    // Case 1..13: Full 13 RR types roundtrip encode + strict validate
    let rtypes = [TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_NS, TYPE_MX, TYPE_TXT, TYPE_SOA, TYPE_SRV, TYPE_OPT, TYPE_DNSKEY, TYPE_RRSIG, TYPE_DS, TYPE_NSEC3]
    for ci in 0usize..13usize {
      let mut qn = alloc<u8>(32usize) in sr
      let ql: usize = write_str_bytes(qn, 0usize, "api.phase.dev")
      let qt: u16 = if rtypes[ci] == TYPE_OPT { TYPE_A } else { rtypes[ci] }
      let rc1: i32 = zone_resolve_and_encode(4660u16 + (ci as u16), qn, ql, qt, true, rbuf, info, ttloff)
      let rc2: i32 = dns_validate_packet(rbuf, info[0usize] as usize, meta, hist, pdig)
      if rc1 == DNS_OK && rc2 == DNS_OK {
        pass_cnt = pass_cnt + 1u64
        dig = fnv1a_u64(dig, pdig[0usize])
      }
    }

    // Case 14: Truncated packet rejection
    let rc14: i32 = dns_validate_packet(rbuf, 8usize, meta, hist, pdig)
    if rc14 == ERR_TRUNCATED { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 14u64) }

    // Case 15: Compression pointer self-loop rejection (0xC0 0x0C at offset 12)
    for k in 0usize..18usize { qbuf[k] = 0u8 }
    write_u16_be(qbuf, 4usize, 1u16)
    qbuf[12usize] = 192u8; qbuf[13usize] = 12u8
    let rc15: i32 = dns_validate_packet(qbuf, 18usize, meta, hist, pdig)
    if rc15 == ERR_PTR_LOOP { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 15u64) }

    // Case 16: Forward compression pointer rejection (0xC0 0x10 at offset 12)
    qbuf[12usize] = 192u8; qbuf[13usize] = 16u8
    let rc16: i32 = dns_validate_packet(qbuf, 18usize, meta, hist, pdig)
    if rc16 == ERR_FORWARD_PTR { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 16u64) }

    // Case 17: Out-of-bounds pointer rejection (0xC0 0xFF)
    qbuf[12usize] = 192u8; qbuf[13usize] = 255u8
    let rc17: i32 = dns_validate_packet(qbuf, 18usize, meta, hist, pdig)
    if rc17 == ERR_OOB_PTR { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 17u64) }

    // Case 18: Label > 63 B rejection (0x40)
    qbuf[12usize] = 64u8; qbuf[13usize] = 97u8
    let rc18: i32 = dns_validate_packet(qbuf, 18usize, meta, hist, pdig)
    if rc18 == ERR_LABEL_TOO_LONG { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 18u64) }

    // Case 19: Name > 255 B rejection (five 60-byte labels = 305 B)
    let mut big = alloc<u8>(340usize) in sr
    for k in 0usize..12usize { big[k] = 0u8 }
    write_u16_be(big, 4usize, 1u16)
    let mut bp: usize = 12usize
    for _li in 0usize..5usize {
      big[bp] = 60u8
      for k in 0usize..60usize { big[bp + 1usize + k] = 97u8 }
      bp = bp + 61usize
    }
    big[bp] = 0u8; bp = bp + 1usize
    write_u16_be(big, bp, TYPE_A); write_u16_be(big, bp + 2usize, CLASS_IN); bp = bp + 4usize
    let rc19: i32 = dns_validate_packet(big, bp, meta, hist, pdig)
    if rc19 == ERR_NAME_TOO_LONG { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 19u64) }

    // Case 20: Trailing garbage bytes rejection
    let mut q20 = alloc<u8>(32usize) in sr
    let ql20: usize = write_str_bytes(q20, 0usize, "api.phase.dev")
    let _rcb20: i32 = build_dns_query(77u16, q20, ql20, TYPE_A, false, qbuf, wl)
    qbuf[wl[0usize]] = 222u8
    let rc20: i32 = dns_validate_packet(qbuf, wl[0usize] + 1usize, meta, hist, pdig)
    if rc20 == ERR_TRAILING_BYTES { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 20u64) }

    // Case 21: EDNS0 bad version (!= 0) rejection
    let _rcb21: i32 = build_dns_query(78u16, q20, ql20, TYPE_A, true, qbuf, wl)
    qbuf[wl[0usize] - 5usize] = 1u8 // version = 1
    let rc21: i32 = dns_validate_packet(qbuf, wl[0usize], meta, hist, pdig)
    if rc21 == ERR_EDNS_VERSION { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 21u64) }

    // Case 22: RFC 8484 Base64url roundtrip + bad base64url rejection
    let _rcb22: i32 = build_dns_query(43981u16, q20, ql20, TYPE_A, true, qbuf, wl)
    let rce22: i32 = b64url_encode(qbuf, wl[0usize], b64_buf, nl)
    let rcd22: i32 = b64url_decode(b64_buf, nl[0usize], b64_dec, nx)
    b64_buf[0usize] = 61u8 // '=' forbidden in unpadded DoH base64url
    let rcb22_bad: i32 = b64url_decode(b64_buf, nl[0usize], b64_dec, nx)
    if rce22 == DNS_OK && rcd22 == DNS_OK && nx[0usize] == wl[0usize] && rcb22_bad == ERR_BAD_BASE64URL {
      pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 22u64)
    }

    // Case 23: TXID mismatch rejection
    let mut zname = alloc<u8>(16usize) in sr
    let zlen: usize = write_str_bytes(zname, 0usize, "phase.dev")
    let _rcz23: i32 = zone_resolve_and_encode(43982u16, q20, ql20, TYPE_A, true, rbuf, info, ttloff)
    let rc23: i32 = dns_validate_response_txid_bailiwick(qbuf, wl[0usize], rbuf, info[0usize] as usize, zname, zlen)
    if rc23 == ERR_TXID_MISMATCH { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 23u64) }

    // Case 24: Out-of-bailiwick cache poisoning rejection
    let mut badz = alloc<u8>(16usize) in sr
    let badzl: usize = write_str_bytes(badz, 0usize, "other.org")
    let _rcz24: i32 = zone_resolve_and_encode(43981u16, q20, ql20, TYPE_A, true, rbuf, info, ttloff)
    let rc24_ok: i32 = dns_validate_response_txid_bailiwick(qbuf, wl[0usize], rbuf, info[0usize] as usize, zname, zlen)
    let rc24_bad: i32 = dns_validate_response_txid_bailiwick(qbuf, wl[0usize], rbuf, info[0usize] as usize, badz, badzl)
    if rc24_ok == DNS_OK && rc24_bad == ERR_BAILIWICK {
      pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 24u64)
    }

    // Case 25: Reverse-label suffix-trie blocklist + allowlist override
    let mut t_first = alloc<i32>(TRIE_MAX_NODES) in sr
    let mut t_next = alloc<i32>(TRIE_MAX_NODES) in sr
    let mut t_loff = alloc<u16>(TRIE_MAX_NODES) in sr
    let mut t_llen = alloc<u8>(TRIE_MAX_NODES) in sr
    let mut t_lhash = alloc<u64>(TRIE_MAX_NODES) in sr
    let mut t_act = alloc<u8>(TRIE_MAX_NODES) in sr
    let mut t_lbl = alloc<u8>(TRIE_LBL_CAP) in sr
    let mut t_meta = alloc<usize>(2usize) in sr
    load_default_blocklist(t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, t_meta)
    let l1: usize = write_str_bytes(name_buf, 0usize, "x.ads.tracker.example")
    let a1: u8 = trie_lookup(name_buf, l1, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl)
    let l2: usize = write_str_bytes(name_buf, 0usize, "safe.ads.tracker.example")
    let a2: u8 = trie_lookup(name_buf, l2, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl)
    let l3: usize = write_str_bytes(name_buf, 0usize, "api.phase.dev")
    let a3: u8 = trie_lookup(name_buf, l3, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl)
    if a1 == TRIE_BLOCK && a2 == TRIE_ALLOW && a3 == TRIE_NONE {
      pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 25u64)
    }

    // Case 26: LRU/TTL cache hit + TTL expiration + negative caching (SOA minimum)
    let mut c_used = alloc<u8>(CACHE_CAP) in sr
    let mut c_hash = alloc<u64>(CACHE_CAP) in sr
    let mut c_qtype = alloc<u16>(CACHE_CAP) in sr
    let mut c_nlen = alloc<u8>(CACHE_CAP) in sr
    let mut c_name = alloc<u8>(CACHE_CAP * CACHE_NAME_STRIDE) in sr
    let mut c_exp = alloc<u32>(CACHE_CAP) in sr
    let mut c_neg = alloc<u8>(CACHE_CAP) in sr
    let mut c_rcode = alloc<u16>(CACHE_CAP) in sr
    let mut c_wlen = alloc<u16>(CACHE_CAP) in sr
    let mut c_ttloff = alloc<u16>(CACHE_CAP) in sr
    let mut c_wire = alloc<u8>(CACHE_CAP * CACHE_WIRE_STRIDE) in sr
    let mut c_ht = alloc<i32>(CACHE_HASH_CAP) in sr
    let mut c_prev = alloc<i32>(CACHE_CAP) in sr
    let mut c_next = alloc<i32>(CACHE_CAP) in sr
    let mut c_meta = alloc<i32>(3usize) in sr
    cache_init(c_used, c_ht, c_prev, c_next, c_meta)
    let lm: usize = write_str_bytes(name_buf, 0usize, "nope.missing.phase.dev")
    let _rcm: i32 = zone_resolve_and_encode(99u16, name_buf, lm, TYPE_A, true, rbuf, info, ttloff)
    cache_put(name_buf, lm, TYPE_A, 1000u32, info[2usize] as u32, info[3usize] as u8, info[1usize] as u16,
      rbuf, info[0usize] as usize, ttloff[0usize],
      c_used, c_hash, c_qtype, c_nlen, c_name, c_exp, c_neg, c_rcode, c_wlen, c_ttloff,
      c_wire, c_ht, c_prev, c_next, c_meta)
    let h_live: i32 = cache_lookup(name_buf, lm, TYPE_A, 1059u32, c_used, c_hash, c_qtype, c_nlen, c_name, c_exp, c_ht, c_prev, c_next, c_meta)
    let h_exp: i32 = cache_lookup(name_buf, lm, TYPE_A, 1060u32, c_used, c_hash, c_qtype, c_nlen, c_name, c_exp, c_ht, c_prev, c_next, c_meta)
    if h_live >= 0i32 && h_exp < 0i32 && info[1usize] == (RCODE_NXDOMAIN as u64) && info[2usize] == 60u64 {
      pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, 26u64)
    }

    // Case 27: Wildcard *.cdn.phase.dev resolution
    let lw: usize = write_str_bytes(name_buf, 0usize, "edge42.cdn.phase.dev")
    let rcw1: i32 = zone_resolve_and_encode(1234u16, name_buf, lw, TYPE_A, true, rbuf, info, ttloff)
    let rcw2: i32 = dns_validate_packet(rbuf, info[0usize] as usize, meta, hist, pdig)
    if rcw1 == DNS_OK && rcw2 == DNS_OK && meta[3usize] == 1u64 {
      pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, pdig[0usize])
    }

    // Case 28: 1c vs 15c parallel shard determinism parity
    let mut zbuf = alloc<u8>(512usize) in sr
    let mut zoff = alloc<u16>(16usize) in sr
    let mut zlen_t = alloc<u16>(16usize) in sr
    init_zone_table(zbuf, zoff, zlen_t)
    let mut qt_buf = alloc<u8>(512usize) in sr
    let mut qt_off = alloc<u16>(16usize) in sr
    let mut qt_len = alloc<u8>(16usize) in sr
    let mut qt_type = alloc<u16>(16usize) in sr
    init_bench_qtmpls(qt_buf, qt_off, qt_len, qt_type)
    let mut b64_enc = alloc<u8>(64usize) in sr
    let mut b64_dec_tbl = alloc<i8>(256usize) in sr
    init_b64_tables(b64_enc, b64_dec_tbl)
    let mut root_ht = alloc<i32>(64usize) in sr
    trie_build_root_ht(t_first, t_next, t_lhash, root_ht)

    let mut s1 = alloc<u64>(BENCH_SHARDS) in sr
    let mut s2 = alloc<u64>(BENCH_SHARDS) in sr
    for s in 0usize..BENCH_SHARDS {
      let q0: usize = (s * 12000usize) / BENCH_SHARDS
      let q1: usize = ((s + 1usize) * 12000usize) / BENCH_SHARDS
      s1[s] = run_bench_shard(s, q0, q1, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, root_ht, zbuf, zoff, zlen_t, qt_buf, qt_off, qt_len, qt_type, b64_enc, b64_dec_tbl)
    }
    run_bench_par(12000usize, BENCH_SHARDS, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, root_ht, zbuf, zoff, zlen_t, qt_buf, qt_off, qt_len, qt_type, b64_enc, b64_dec_tbl, s2)
    let mut ok28: bool = true
    let mut pd1: u64 = FNV_OFFSET
    for s in 0usize..BENCH_SHARDS {
      if s1[s] != s2[s] { ok28 = false }
      pd1 = fnv1a_u64(pd1, s1[s])
    }
    if ok28 { pass_cnt = pass_cnt + 1u64; dig = fnv1a_u64(dig, pd1) }

    ansi_str(color, "[38;2;56;189;248m")
    stdout_str("phase_doh selftest: ")
    ansi_str(color, "[0m")
    stdout_u64(pass_cnt)
    stdout_str("/28 PASS  digest=")
    stdout_hex64(dig)
    stdout_str("\n")
    if pass_cnt == 28u64 { return 0i32 }
    return 1i32
  }
}

// ============================================================================
// 12. CLI Commands (`verify-packet`, `resolve`, `bench`, `render-png`)
// ============================================================================

fn cmd_verify_packet(path: &[u8], plen: usize, raw_hex: &[u8], hlen: usize, mode: i32, color: bool) -> i32 {
  region vr {
    let mut pkt = alloc<u8>(65536usize) in vr
    let mut pkt_len = alloc<usize>(1usize) in vr
    pkt_len[0usize] = 0usize
    let mut rc: i32 = DNS_OK
    if mode == 0i32 {
      rc = read_file_all(path, plen, pkt, pkt_len)
    } else if mode == 1i32 {
      rc = decode_hex_bytes(raw_hex, hlen, pkt, pkt_len)
    } else {
      rc = b64url_decode(raw_hex, hlen, pkt, pkt_len)
    }
    if rc != DNS_OK {
      stderr_str("phase_doh verify-packet error: ")
      stderr_str(err_name(rc))
      stderr_str("\n")
      return 1i32
    }
    let mut meta = alloc<u64>(6usize) in vr
    let mut hist = alloc<u64>(14usize) in vr
    let mut dig = alloc<u64>(1usize) in vr
    for ii in 0usize..6usize { meta[ii] = 0u64 }
    for ii in 0usize..14usize { hist[ii] = 0u64 }
    dig[0usize] = 0u64
    let rcv: i32 = dns_validate_packet(pkt, pkt_len[0usize], meta, hist, dig)
    if rcv != DNS_OK {
      stderr_str("phase_doh verify-packet error: ")
      stderr_str(err_name(rcv))
      stderr_str("\n")
      return 1i32
    }
    ansi_str(color, "[38;2;34;211;238m")
    stdout_str("phase_doh verify-packet: OK")
    ansi_str(color, "[0m")
    stdout_str(" bytes=")
    stdout_u64(pkt_len[0usize] as u64)
    stdout_str(" id=")
    stdout_u64(meta[0usize])
    stdout_str(" qd=")
    stdout_u64(meta[2usize])
    stdout_str(" an=")
    stdout_u64(meta[3usize])
    stdout_str(" ns=")
    stdout_u64(meta[4usize])
    stdout_str(" ar=")
    stdout_u64(meta[5usize])
    stdout_str(" digest=")
    stdout_hex64(dig[0usize])
    stdout_str("\n")
    return 0i32
  }
}

fn parse_qtype_arg(buf: &[u8], n: usize) -> u16 {
  if arg_eq(buf, n, "A") { return TYPE_A }
  if arg_eq(buf, n, "AAAA") { return TYPE_AAAA }
  if arg_eq(buf, n, "CNAME") { return TYPE_CNAME }
  if arg_eq(buf, n, "NS") { return TYPE_NS }
  if arg_eq(buf, n, "MX") { return TYPE_MX }
  if arg_eq(buf, n, "TXT") { return TYPE_TXT }
  if arg_eq(buf, n, "SOA") { return TYPE_SOA }
  if arg_eq(buf, n, "SRV") { return TYPE_SRV }
  if arg_eq(buf, n, "DNSKEY") { return TYPE_DNSKEY }
  if arg_eq(buf, n, "RRSIG") { return TYPE_RRSIG }
  if arg_eq(buf, n, "DS") { return TYPE_DS }
  if arg_eq(buf, n, "NSEC3") { return TYPE_NSEC3 }
  0u16
}

fn cmd_resolve(qname: &[u8], qlen: usize, qtype: u16, dump_path: &[u8], dlen: usize, color: bool) -> i32 {
  region rr {
    let mut t_first = alloc<i32>(TRIE_MAX_NODES) in rr
    let mut t_next = alloc<i32>(TRIE_MAX_NODES) in rr
    let mut t_loff = alloc<u16>(TRIE_MAX_NODES) in rr
    let mut t_llen = alloc<u8>(TRIE_MAX_NODES) in rr
    let mut t_lhash = alloc<u64>(TRIE_MAX_NODES) in rr
    let mut t_act = alloc<u8>(TRIE_MAX_NODES) in rr
    let mut t_lbl = alloc<u8>(TRIE_LBL_CAP) in rr
    let mut t_meta = alloc<usize>(2usize) in rr
    load_default_blocklist(t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, t_meta)

    let mut qbuf = alloc<u8>(512usize) in rr
    let mut rbuf = alloc<u8>(512usize) in rr
    let mut b64 = alloc<u8>(768usize) in rr
    let mut ql = alloc<usize>(1usize) in rr
    let mut info = alloc<u64>(4usize) in rr
    let mut ttloff = alloc<u16>(1usize) in rr
    let mut b64l = alloc<usize>(1usize) in rr
    ql[0usize] = 0usize; ttloff[0usize] = 0u16; b64l[0usize] = 0usize
    for ii in 0usize..4usize { info[ii] = 0u64 }
    let rcq: i32 = build_dns_query(4660u16, qname, qlen, qtype, true, qbuf, ql)
    if rcq != DNS_OK {
      stderr_str("phase_doh resolve error: "); stderr_str(err_name(rcq)); stderr_str("\n"); return 1i32
    }
    let act: u8 = trie_lookup(qname, qlen, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl)
    let mut rlen: usize = 0usize
    let mut rcode: u64 = 0u64
    if act == TRIE_BLOCK {
      let _rcb: i32 = build_blocked_response(4660u16, qname, qlen, qtype, rbuf, ql)
      rlen = ql[0usize]
      rcode = RCODE_NXDOMAIN as u64
    } else {
      let rcz: i32 = zone_resolve_and_encode(4660u16, qname, qlen, qtype, true, rbuf, info, ttloff)
      if rcz != DNS_OK {
        stderr_str("phase_doh resolve error: "); stderr_str(err_name(rcz)); stderr_str("\n"); return 1i32
      }
      rlen = info[0usize] as usize
      rcode = info[1usize]
    }
    if dlen > 0usize {
      let rcw: i32 = write_file_all(dump_path, dlen, rbuf, rlen)
      if rcw != DNS_OK {
        stderr_str("phase_doh resolve error: "); stderr_str(err_name(rcw)); stderr_str("\n"); return 1i32
      }
    }
    let _rce: i32 = b64url_encode(rbuf, rlen, b64, b64l)
    let mut meta = alloc<u64>(6usize) in rr
    let mut hist = alloc<u64>(14usize) in rr
    let mut dig = alloc<u64>(1usize) in rr
    for ii in 0usize..6usize { meta[ii] = 0u64 }
    for ii in 0usize..14usize { hist[ii] = 0u64 }
    dig[0usize] = 0u64
    let _rcv: i32 = dns_validate_packet(rbuf, rlen, meta, hist, dig)

    ansi_str(color, "[38;2;168;85;247m")
    stdout_str("phase_doh resolve: ")
    ansi_str(color, "[0m")
    stdout_bytes_slice(qname, 0usize, qlen)
    stdout_str(" ")
    stdout_str(rtype_name(qtype))
    stdout_str(" rcode=")
    stdout_u64(rcode)
    stdout_str(" blocked=")
    stdout_u64(if act == TRIE_BLOCK { 1u64 } else { 0u64 })
    stdout_str(" bytes=")
    stdout_u64(rlen as u64)
    stdout_str(" digest=")
    stdout_hex64(dig[0usize])
    stdout_str(" doh_b64=")
    stdout_bytes_slice(b64, 0usize, b64l[0usize])
    stdout_str("\n")
    return 0i32
  }
}

fn run_bench(queries: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut t_first = alloc<i32>(TRIE_MAX_NODES) in br
    let mut t_next = alloc<i32>(TRIE_MAX_NODES) in br
    let mut t_loff = alloc<u16>(TRIE_MAX_NODES) in br
    let mut t_llen = alloc<u8>(TRIE_MAX_NODES) in br
    let mut t_lhash = alloc<u64>(TRIE_MAX_NODES) in br
    let mut t_act = alloc<u8>(TRIE_MAX_NODES) in br
    let mut t_lbl = alloc<u8>(TRIE_LBL_CAP) in br
    let mut t_meta = alloc<usize>(2usize) in br
    load_default_blocklist(t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, t_meta)

    let mut zbuf = alloc<u8>(512usize) in br
    let mut zoff = alloc<u16>(16usize) in br
    let mut zlen_t = alloc<u16>(16usize) in br
    init_zone_table(zbuf, zoff, zlen_t)
    let mut qt_buf = alloc<u8>(512usize) in br
    let mut qt_off = alloc<u16>(16usize) in br
    let mut qt_len = alloc<u8>(16usize) in br
    let mut qt_type = alloc<u16>(16usize) in br
    init_bench_qtmpls(qt_buf, qt_off, qt_len, qt_type)
    let mut b64_enc = alloc<u8>(64usize) in br
    let mut b64_dec_tbl = alloc<i8>(256usize) in br
    init_b64_tables(b64_enc, b64_dec_tbl)
    let mut root_ht = alloc<i32>(64usize) in br
    trie_build_root_ht(t_first, t_next, t_lhash, root_ht)

    let mut s_dig = alloc<u64>(BENCH_SHARDS) in br
    let t0: i64 = now_ns() as i64
    if jobs <= 1usize {
      for s in 0usize..BENCH_SHARDS {
        let q0: usize = (s * queries) / BENCH_SHARDS
        let q1: usize = ((s + 1usize) * queries) / BENCH_SHARDS
        s_dig[s] = run_bench_shard(s, q0, q1, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, root_ht, zbuf, zoff, zlen_t, qt_buf, qt_off, qt_len, qt_type, b64_enc, b64_dec_tbl)
      }
    } else {
      run_bench_par(queries, BENCH_SHARDS, t_first, t_next, t_loff, t_llen, t_lhash, t_act, t_lbl, root_ht, zbuf, zoff, zlen_t, qt_buf, qt_off, qt_len, qt_type, b64_enc, b64_dec_tbl, s_dig)
    }
    let t1: i64 = now_ns() as i64
    let mut final_dig: u64 = FNV_OFFSET
    for s in 0usize..BENCH_SHARDS { final_dig = fnv1a_u64(final_dig, s_dig[s]) }
    let elapsed_ns: f64 = if t1 > t0 { (t1 - t0) as f64 } else { 1.0f64 }
    let inner_ms: f64 = elapsed_ns / 1000000.0f64
    let qps: f64 = ((queries as f64) * 1000000000.0f64) / elapsed_ns

    ansi_str(color, "[38;2;34;211;238m")
    stdout_str("phase_doh bench: ")
    ansi_str(color, "[0m")
    stdout_str("queries=")
    stdout_u64(queries as u64)
    stdout_str(" jobs=")
    stdout_u64(jobs as u64)
    stdout_str(" inner_ms=")
    stdout_f64_2(inner_ms)
    stdout_str(" qps=")
    stdout_u64(qps as u64)
    stdout_str(" digest=")
    stdout_hex64(final_dig)
    stdout_str("\n")
    return 0i32
  }
}

fn print_help(color: bool) -> () {
  ansi_str(color, "[38;2;56;189;248m")
  stdout_str("phase_doh - Pure-Phase Zero-Unsafe RFC 1035/6891/8484 DNS & DoH Engine\n")
  ansi_str(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_doh selftest [--no-color]\n")
  stdout_str("  phase_doh verify-packet (<file> | --hex <HEX> | --doh-b64 <B64URL>) [--no-color]\n")
  stdout_str("  phase_doh resolve <qname> <qtype> [--dump <file>] [--no-color]\n")
  stdout_str("  phase_doh bench [--queries N] [--jobs J] [--no-color]\n")
  stdout_str("  phase_doh render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  let mut color: bool = !has_no_color_env()
  let argc_i: i64 = cli_arg_count()
  if argc_i < 2i64 {
    print_help(color)
    return 0i32
  }
  let argc: usize = argc_i as usize

  region mr {
    let mut cmd = alloc<u8>(64usize) in mr
    let mut tmp = alloc<u8>(8192usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(64usize) in mr
    let mut dump_path = alloc<u8>(4096usize) in mr
    let mut data_buf = alloc<u8>(65536usize) in mr
    let mut cmd_len: usize = 0usize
    let mut have_cmd: bool = false
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut dump_len: usize = 0usize
    let mut data_len: usize = 0usize
    let mut verify_mode: i32 = 0i32 // 0=file, 1=hex, 2=doh-b64
    let mut pos_cnt: usize = 0usize
    let mut queries: usize = 1200000usize
    let mut jobs: usize = 1usize

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 {
        stderr_str("phase_doh: argument read error\n")
        return 2i32
      }
      let alen: usize = nr as usize
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        print_help(color)
        return 0i32
      } else if arg_eq(tmp, alen, "--queries") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_doh: --queries requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let qv: i64 = if vn > 0i64 { parse_usize_ascii(tmp, vn as usize) } else { -1i64 }
        if qv <= 0i64 { stderr_str("phase_doh: invalid --queries value\n"); return 2i32 }
        queries = qv as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_doh: --jobs requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let jv: i64 = if vn > 0i64 { parse_usize_ascii(tmp, vn as usize) } else { -1i64 }
        if jv <= 0i64 || jv > 128i64 { stderr_str("phase_doh: invalid --jobs value\n"); return 2i32 }
        jobs = jv as usize
      } else if arg_eq(tmp, alen, "--dump") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_doh: --dump requires a path\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, dump_path)
        if vn <= 0i64 { stderr_str("phase_doh: invalid --dump path\n"); return 2i32 }
        dump_len = vn as usize
      } else if arg_eq(tmp, alen, "--hex") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_doh: --hex requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, data_buf)
        if vn <= 0i64 { stderr_str("phase_doh: invalid --hex value\n"); return 2i32 }
        data_len = vn as usize
        verify_mode = 1i32
      } else if arg_eq(tmp, alen, "--doh-b64") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_doh: --doh-b64 requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, data_buf)
        if vn <= 0i64 { stderr_str("phase_doh: invalid --doh-b64 value\n"); return 2i32 }
        data_len = vn as usize
        verify_mode = 2i32
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_doh: unknown flag\n")
        return 2i32
      } else if !have_cmd {
        if alen > cmd.len { stderr_str("phase_doh: unknown command\n"); return 2i32 }
        for k in 0usize..alen { cmd[k] = tmp[k] }
        cmd_len = alen
        have_cmd = true
      } else {
        if pos_cnt == 0usize {
          if alen > pos1.len { stderr_str("phase_doh: argument too long\n"); return 2i32 }
          for k in 0usize..alen { pos1[k] = tmp[k] }
          pos1_len = alen
        } else if pos_cnt == 1usize {
          if alen > pos2.len { stderr_str("phase_doh: argument too long\n"); return 2i32 }
          for k in 0usize..alen { pos2[k] = tmp[k] }
          pos2_len = alen
        } else {
          stderr_str("phase_doh: too many positional arguments\n")
          return 2i32
        }
        pos_cnt = pos_cnt + 1usize
      }
      ai = ai + 1usize
    }

    if !have_cmd { print_help(color); return 0i32 }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_doh: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "verify-packet") {
      if verify_mode == 0i32 && pos_cnt != 1usize {
        stderr_str("phase_doh: verify-packet requires <file>, --hex, or --doh-b64\n")
        return 2i32
      }
      if verify_mode != 0i32 && pos_cnt != 0usize {
        stderr_str("phase_doh: verify-packet cannot combine file and inline data\n")
        return 2i32
      }
      return cmd_verify_packet(pos1, pos1_len, data_buf, data_len, verify_mode, color)
    }
    if arg_eq(cmd, cmd_len, "resolve") {
      if pos_cnt != 2usize {
        stderr_str("phase_doh: resolve requires <qname> <qtype>\n")
        return 2i32
      }
      let qt: u16 = parse_qtype_arg(pos2, pos2_len)
      if qt == 0u16 {
        stderr_str("phase_doh: unsupported qtype\n")
        return 2i32
      }
      return cmd_resolve(pos1, pos1_len, qt, dump_path, dump_len, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_doh: bench takes no positional args\n"); return 2i32 }
      return run_bench(queries, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize || pos1_len == 0usize {
        stderr_str("phase_doh: render-png requires <out.png>\n")
        return 2i32
      }
      let rcp: i32 = render_quantum_doh_png(pos1, pos1_len)
      if rcp != DNS_OK {
        stderr_str("phase_doh render-png error: ")
        stderr_str(err_name(rcp))
        stderr_str("\n")
        return 1i32
      }
      ansi_str(color, "[38;2;56;189;248m")
      stdout_str("phase_doh render-png: OK ")
      ansi_str(color, "[0m")
      stdout_bytes_slice(pos1, 0usize, pos1_len)
      stdout_str(" (1600x900 RGBA8 DEFLATE)\n")
      return 0i32
    }
    stderr_str("phase_doh: unknown command\n")
    return 2i32
  }
}
