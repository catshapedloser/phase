// phase_webrtc_ice.ph - Pure-Phase Zero-Unsafe WebRTC ICE / STUN / SRTP Engine
// RFC 8489 STUN Binding Codec (20B header, magic cookie 0x2112A442, 96-bit
// txn ID, XOR-MAPPED-ADDRESS IPv4/IPv6, MESSAGE-INTEGRITY HMAC-SHA1,
// FINGERPRINT CRC-32 XOR 0x5354554E, padded TLV attributes),
// RFC 8445 ICE Candidate Priority, Pair Formation/Sorting & Deterministic
// Connectivity-Check State Machine,
// RFC 3711 SRTP / SRTCP Packet Protection (AES-128-CTR, HMAC-SHA1-80, KDF
// session key derivation, 48-bit ROC index estimation, 64-packet anti-replay
// sliding window), Parallel Multi-Session Batching (par for 15c), and
// 1600x900 RGBA8 DEFLATE Phase Quantum PNG Dashboard.
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) via extern "C".

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const ICE_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_BUNDLE: i32 = -2i32
const ERR_TRUNCATED: i32 = -3i32
const ERR_STUN_MAGIC: i32 = -4i32
const ERR_STUN_TLV: i32 = -5i32
const ERR_STUN_INTEGRITY: i32 = -6i32
const ERR_STUN_FINGERPRINT: i32 = -7i32
const ERR_ICE_CANDIDATE: i32 = -8i32
const ERR_SRTP_AUTH: i32 = -9i32
const ERR_SRTP_REPLAY: i32 = -10i32
const ERR_SRTP_FORMAT: i32 = -11i32

const STUN_MAGIC: u32 = 0x2112A442u32
const STUN_FP_XOR: u32 = 0x5354554Eu32
const STUN_BINDING_REQ: u16 = 0x0001u16
const STUN_BINDING_RESP: u16 = 0x0101u16

const ATTR_USERNAME: u16 = 0x0006u16
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008u16
const ATTR_XOR_MAPPED_ADDR: u16 = 0x0020u16
const ATTR_PRIORITY: u16 = 0x0024u16
const ATTR_USE_CANDIDATE: u16 = 0x0025u16
const ATTR_FINGERPRINT: u16 = 0x8028u16
const ATTR_ICE_CONTROLLED: u16 = 0x8029u16
const ATTR_ICE_CONTROLLING: u16 = 0x802Au16

const CAND_HOST: u8 = 0u8
const CAND_PRFLX: u8 = 1u8
const CAND_SRFLX: u8 = 2u8
const CAND_RELAY: u8 = 3u8

const PAIR_FROZEN: u8 = 0u8
const PAIR_WAITING: u8 = 1u8
const PAIR_IN_PROGRESS: u8 = 2u8
const PAIR_SUCCEEDED: u8 = 3u8
const PAIR_FAILED: u8 = 4u8

const REC_ICE_CANDS: u8 = 1u8
const REC_STUN_REQ: u8 = 2u8
const REC_STUN_RESP: u8 = 3u8
const REC_SRTP_PKT: u8 = 4u8
const REC_SRTCP_PKT: u8 = 5u8

const MAX_WIRE: usize = 32768usize
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_BUNDLE", "ERR_TRUNCATED", "ERR_STUN_MAGIC",
    "ERR_STUN_TLV", "ERR_STUN_INTEGRITY", "ERR_STUN_FINGERPRINT",
    "ERR_ICE_CANDIDATE", "ERR_SRTP_AUTH", "ERR_SRTP_REPLAY", "ERR_SRTP_FORMAT"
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
  let sl: &[u8] = &buf[off..(off + len)]
  if sl.len() < len { return h0 }
  fnv1a_slice(h0, sl, len)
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

fn xor_slice(dst: &mut [u8], src: &[u8], len: usize) -> ()
  requires dst.len() >= len && src.len() >= len
{
  for i in 0usize..len {
    dst[i] = dst[i] ^ src[i]
  }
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
  let sd: &mut [u8] = &mut dst[doff..(doff + len)]
  let ss: &[u8] = &src[soff..(soff + len)]
  if sd.len() < len || ss.len() < len { return }
  copy_slice(sd, ss, len)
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
  let sd: &mut [u8] = &mut dst[doff..(doff + len)]
  if sd.len() < len { return }
  zero_slice(sd, len)
}

fn read_u16_be_2(b: &[u8]) -> u16
  requires b.len() >= 2usize
{
  (((b[0usize] as u16) << 8u16) | (b[1usize] as u16))
}

fn read_u16_be(b: &[u8], o: usize) -> u16 {
  if o > b.len || 2usize > b.len - o { return 0u16 }
  let sb: &[u8] = &b[o..(o + 2usize)]
  if sb.len() < 2usize { return 0u16 }
  read_u16_be_2(sb)
}

fn write_u16_be_2(b: &mut [u8], v: u16) -> ()
  requires b.len() >= 2usize
{
  b[0usize] = ((v >> 8u16) & 255u16) as u8
  b[1usize] = (v & 255u16) as u8
}

fn write_u16_be(b: &mut [u8], o: usize, v: u16) -> () {
  if o > b.len || 2usize > b.len - o { return }
  let sb: &mut [u8] = &mut b[o..(o + 2usize)]
  if sb.len() < 2usize { return }
  write_u16_be_2(sb, v)
}

fn read_u32_be_4(b: &[u8]) -> u32
  requires b.len() >= 4usize
{
  (((b[0usize] as u32) << 24u32) | ((b[1usize] as u32) << 16u32) |
   ((b[2usize] as u32) << 8u32) | (b[3usize] as u32))
}

fn read_u32_be(b: &[u8], o: usize) -> u32 {
  if o > b.len || 4usize > b.len - o { return 0u32 }
  let sb: &[u8] = &b[o..(o + 4usize)]
  if sb.len() < 4usize { return 0u32 }
  read_u32_be_4(sb)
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
  let sb: &mut [u8] = &mut b[o..(o + 4usize)]
  if sb.len() < 4usize { return }
  write_u32_be_4(sb, v)
}

fn read_u64_be(b: &[u8], o: usize) -> u64 {
  ((read_u32_be(b, o) as u64) << 32u64) | (read_u32_be(b, o + 4usize) as u64)
}

fn write_u64_be(b: &mut [u8], o: usize, v: u64) -> () {
  write_u32_be(b, o, ((v >> 32u64) & 4294967295u64) as u32)
  write_u32_be(b, o + 4usize, (v & 4294967295u64) as u32)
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
    let _w: i64 = write_stdout_bytes(&ob[0usize..p])
  }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region _r {
    let mut eb = alloc<u8>(256usize) in _r
    let mut p: usize = append_str(eb, 0usize, "phase_webrtc_ice error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > path.len { emit_err_msg(ERR_IO, "invalid input path"); return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > dst.len {
    let _ = close_fd(fd)
    return -1i64
  }
  let _ = lseek_fd(fd, 0i64, seek_set())
  let mut got: usize = 0usize
  let need: usize = sz as usize
  while got < need {
    let r: i64 = read_fd_range(fd, &mut dst[got..need], need - got)
    if r <= 0i64 { let _ = close_fd(fd); return -1i64 }
    got = got + (r as usize)
  }
  let _ = close_fd(fd)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> bool {
  if plen == 0usize || plen > path.len || len > src.len { emit_err_msg(ERR_IO, "invalid output path or length"); return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut sent: usize = 0usize
  while sent < len {
    let w: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if w <= 0i64 { let _ = close_fd(fd); return false }
    sent = sent + (w as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. Cryptography: FIPS 180-4 SHA-1, RFC 2104 HMAC-SHA1, IEEE CRC-32,
//    FIPS 197 AES-128 & AES-128-CTR (Zero-BCE Hot Loops)
// ============================================================================

fn rotl32(x: u32, n: u32) -> u32 {
  (x << n) | (x >> (32u32 - n))
}

fn sha1_compress64(st: &mut [u32], blk: &[u8]) -> ()
  requires st.len() >= 5usize && blk.len() >= 64usize
{
  let mut w0: u32 = ((blk[0usize] as u32) << 24u32) | ((blk[1usize] as u32) << 16u32) | ((blk[2usize] as u32) << 8u32) | (blk[3usize] as u32)
  let mut w1: u32 = ((blk[4usize] as u32) << 24u32) | ((blk[5usize] as u32) << 16u32) | ((blk[6usize] as u32) << 8u32) | (blk[7usize] as u32)
  let mut w2: u32 = ((blk[8usize] as u32) << 24u32) | ((blk[9usize] as u32) << 16u32) | ((blk[10usize] as u32) << 8u32) | (blk[11usize] as u32)
  let mut w3: u32 = ((blk[12usize] as u32) << 24u32) | ((blk[13usize] as u32) << 16u32) | ((blk[14usize] as u32) << 8u32) | (blk[15usize] as u32)
  let mut w4: u32 = ((blk[16usize] as u32) << 24u32) | ((blk[17usize] as u32) << 16u32) | ((blk[18usize] as u32) << 8u32) | (blk[19usize] as u32)
  let mut w5: u32 = ((blk[20usize] as u32) << 24u32) | ((blk[21usize] as u32) << 16u32) | ((blk[22usize] as u32) << 8u32) | (blk[23usize] as u32)
  let mut w6: u32 = ((blk[24usize] as u32) << 24u32) | ((blk[25usize] as u32) << 16u32) | ((blk[26usize] as u32) << 8u32) | (blk[27usize] as u32)
  let mut w7: u32 = ((blk[28usize] as u32) << 24u32) | ((blk[29usize] as u32) << 16u32) | ((blk[30usize] as u32) << 8u32) | (blk[31usize] as u32)
  let mut w8: u32 = ((blk[32usize] as u32) << 24u32) | ((blk[33usize] as u32) << 16u32) | ((blk[34usize] as u32) << 8u32) | (blk[35usize] as u32)
  let mut w9: u32 = ((blk[36usize] as u32) << 24u32) | ((blk[37usize] as u32) << 16u32) | ((blk[38usize] as u32) << 8u32) | (blk[39usize] as u32)
  let mut w10: u32 = ((blk[40usize] as u32) << 24u32) | ((blk[41usize] as u32) << 16u32) | ((blk[42usize] as u32) << 8u32) | (blk[43usize] as u32)
  let mut w11: u32 = ((blk[44usize] as u32) << 24u32) | ((blk[45usize] as u32) << 16u32) | ((blk[46usize] as u32) << 8u32) | (blk[47usize] as u32)
  let mut w12: u32 = ((blk[48usize] as u32) << 24u32) | ((blk[49usize] as u32) << 16u32) | ((blk[50usize] as u32) << 8u32) | (blk[51usize] as u32)
  let mut w13: u32 = ((blk[52usize] as u32) << 24u32) | ((blk[53usize] as u32) << 16u32) | ((blk[54usize] as u32) << 8u32) | (blk[55usize] as u32)
  let mut w14: u32 = ((blk[56usize] as u32) << 24u32) | ((blk[57usize] as u32) << 16u32) | ((blk[58usize] as u32) << 8u32) | (blk[59usize] as u32)
  let mut w15: u32 = ((blk[60usize] as u32) << 24u32) | ((blk[61usize] as u32) << 16u32) | ((blk[62usize] as u32) << 8u32) | (blk[63usize] as u32)

  let mut a: u32 = st[0usize]
  let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]
  let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]

  // Rounds 0..19 (F1 = d ^ (b & (c ^ d)), K1 = 0x5A827999)
  e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (d ^ (b & (c ^ d)))), 0x5A827999u32), w0);  b = rotl32(b, 30u32)
  d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (c ^ (a & (b ^ c)))), 0x5A827999u32), w1);  a = rotl32(a, 30u32)
  c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (b ^ (e & (a ^ b)))), 0x5A827999u32), w2);  e = rotl32(e, 30u32)
  b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (a ^ (d & (e ^ a)))), 0x5A827999u32), w3);  d = rotl32(d, 30u32)
  a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (e ^ (c & (d ^ e)))), 0x5A827999u32), w4);  c = rotl32(c, 30u32)
  e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (d ^ (b & (c ^ d)))), 0x5A827999u32), w5);  b = rotl32(b, 30u32)
  d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (c ^ (a & (b ^ c)))), 0x5A827999u32), w6);  a = rotl32(a, 30u32)
  c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (b ^ (e & (a ^ b)))), 0x5A827999u32), w7);  e = rotl32(e, 30u32)
  b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (a ^ (d & (e ^ a)))), 0x5A827999u32), w8);  d = rotl32(d, 30u32)
  a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (e ^ (c & (d ^ e)))), 0x5A827999u32), w9);  c = rotl32(c, 30u32)
  e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (d ^ (b & (c ^ d)))), 0x5A827999u32), w10); b = rotl32(b, 30u32)
  d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (c ^ (a & (b ^ c)))), 0x5A827999u32), w11); a = rotl32(a, 30u32)
  c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (b ^ (e & (a ^ b)))), 0x5A827999u32), w12); e = rotl32(e, 30u32)
  b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (a ^ (d & (e ^ a)))), 0x5A827999u32), w13); d = rotl32(d, 30u32)
  a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (e ^ (c & (d ^ e)))), 0x5A827999u32), w14); c = rotl32(c, 30u32)
  e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (d ^ (b & (c ^ d)))), 0x5A827999u32), w15); b = rotl32(b, 30u32)
  w0 = rotl32(w13 ^ w8 ^ w2 ^ w0, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (c ^ (a & (b ^ c)))), 0x5A827999u32), w0); a = rotl32(a, 30u32)
  w1 = rotl32(w14 ^ w9 ^ w3 ^ w1, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (b ^ (e & (a ^ b)))), 0x5A827999u32), w1); e = rotl32(e, 30u32)
  w2 = rotl32(w15 ^ w10 ^ w4 ^ w2, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (a ^ (d & (e ^ a)))), 0x5A827999u32), w2); d = rotl32(d, 30u32)
  w3 = rotl32(w0 ^ w11 ^ w5 ^ w3, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (e ^ (c & (d ^ e)))), 0x5A827999u32), w3); c = rotl32(c, 30u32)

  // Rounds 20..39 (F2 = b ^ c ^ d, K2 = 0x6ED9EBA1)
  w4 = rotl32(w1 ^ w12 ^ w6 ^ w4, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (b ^ c ^ d)), 0x6ED9EBA1u32), w4); b = rotl32(b, 30u32)
  w5 = rotl32(w2 ^ w13 ^ w7 ^ w5, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (a ^ b ^ c)), 0x6ED9EBA1u32), w5); a = rotl32(a, 30u32)
  w6 = rotl32(w3 ^ w14 ^ w8 ^ w6, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (e ^ a ^ b)), 0x6ED9EBA1u32), w6); e = rotl32(e, 30u32)
  w7 = rotl32(w4 ^ w15 ^ w9 ^ w7, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (d ^ e ^ a)), 0x6ED9EBA1u32), w7); d = rotl32(d, 30u32)
  w8 = rotl32(w5 ^ w0 ^ w10 ^ w8, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (c ^ d ^ e)), 0x6ED9EBA1u32), w8); c = rotl32(c, 30u32)
  w9 = rotl32(w6 ^ w1 ^ w11 ^ w9, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (b ^ c ^ d)), 0x6ED9EBA1u32), w9); b = rotl32(b, 30u32)
  w10 = rotl32(w7 ^ w2 ^ w12 ^ w10, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (a ^ b ^ c)), 0x6ED9EBA1u32), w10); a = rotl32(a, 30u32)
  w11 = rotl32(w8 ^ w3 ^ w13 ^ w11, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (e ^ a ^ b)), 0x6ED9EBA1u32), w11); e = rotl32(e, 30u32)
  w12 = rotl32(w9 ^ w4 ^ w14 ^ w12, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (d ^ e ^ a)), 0x6ED9EBA1u32), w12); d = rotl32(d, 30u32)
  w13 = rotl32(w10 ^ w5 ^ w15 ^ w13, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (c ^ d ^ e)), 0x6ED9EBA1u32), w13); c = rotl32(c, 30u32)
  w14 = rotl32(w11 ^ w6 ^ w0 ^ w14, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (b ^ c ^ d)), 0x6ED9EBA1u32), w14); b = rotl32(b, 30u32)
  w15 = rotl32(w12 ^ w7 ^ w1 ^ w15, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (a ^ b ^ c)), 0x6ED9EBA1u32), w15); a = rotl32(a, 30u32)
  w0 = rotl32(w13 ^ w8 ^ w2 ^ w0, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (e ^ a ^ b)), 0x6ED9EBA1u32), w0); e = rotl32(e, 30u32)
  w1 = rotl32(w14 ^ w9 ^ w3 ^ w1, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (d ^ e ^ a)), 0x6ED9EBA1u32), w1); d = rotl32(d, 30u32)
  w2 = rotl32(w15 ^ w10 ^ w4 ^ w2, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (c ^ d ^ e)), 0x6ED9EBA1u32), w2); c = rotl32(c, 30u32)
  w3 = rotl32(w0 ^ w11 ^ w5 ^ w3, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (b ^ c ^ d)), 0x6ED9EBA1u32), w3); b = rotl32(b, 30u32)
  w4 = rotl32(w1 ^ w12 ^ w6 ^ w4, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (a ^ b ^ c)), 0x6ED9EBA1u32), w4); a = rotl32(a, 30u32)
  w5 = rotl32(w2 ^ w13 ^ w7 ^ w5, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (e ^ a ^ b)), 0x6ED9EBA1u32), w5); e = rotl32(e, 30u32)
  w6 = rotl32(w3 ^ w14 ^ w8 ^ w6, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (d ^ e ^ a)), 0x6ED9EBA1u32), w6); d = rotl32(d, 30u32)
  w7 = rotl32(w4 ^ w15 ^ w9 ^ w7, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (c ^ d ^ e)), 0x6ED9EBA1u32), w7); c = rotl32(c, 30u32)

  // Rounds 40..59 (F3 = (b & c) | (d & (b | c)), K3 = 0x8F1BBCDC)
  w8 = rotl32(w5 ^ w0 ^ w10 ^ w8, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), ((b & c) | (d & (b | c)))), 0x8F1BBCDCu32), w8); b = rotl32(b, 30u32)
  w9 = rotl32(w6 ^ w1 ^ w11 ^ w9, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), ((a & b) | (c & (a | b)))), 0x8F1BBCDCu32), w9); a = rotl32(a, 30u32)
  w10 = rotl32(w7 ^ w2 ^ w12 ^ w10, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), ((e & a) | (b & (e | a)))), 0x8F1BBCDCu32), w10); e = rotl32(e, 30u32)
  w11 = rotl32(w8 ^ w3 ^ w13 ^ w11, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), ((d & e) | (a & (d | e)))), 0x8F1BBCDCu32), w11); d = rotl32(d, 30u32)
  w12 = rotl32(w9 ^ w4 ^ w14 ^ w12, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), ((c & d) | (e & (c | d)))), 0x8F1BBCDCu32), w12); c = rotl32(c, 30u32)
  w13 = rotl32(w10 ^ w5 ^ w15 ^ w13, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), ((b & c) | (d & (b | c)))), 0x8F1BBCDCu32), w13); b = rotl32(b, 30u32)
  w14 = rotl32(w11 ^ w6 ^ w0 ^ w14, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), ((a & b) | (c & (a | b)))), 0x8F1BBCDCu32), w14); a = rotl32(a, 30u32)
  w15 = rotl32(w12 ^ w7 ^ w1 ^ w15, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), ((e & a) | (b & (e | a)))), 0x8F1BBCDCu32), w15); e = rotl32(e, 30u32)
  w0 = rotl32(w13 ^ w8 ^ w2 ^ w0, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), ((d & e) | (a & (d | e)))), 0x8F1BBCDCu32), w0); d = rotl32(d, 30u32)
  w1 = rotl32(w14 ^ w9 ^ w3 ^ w1, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), ((c & d) | (e & (c | d)))), 0x8F1BBCDCu32), w1); c = rotl32(c, 30u32)
  w2 = rotl32(w15 ^ w10 ^ w4 ^ w2, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), ((b & c) | (d & (b | c)))), 0x8F1BBCDCu32), w2); b = rotl32(b, 30u32)
  w3 = rotl32(w0 ^ w11 ^ w5 ^ w3, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), ((a & b) | (c & (a | b)))), 0x8F1BBCDCu32), w3); a = rotl32(a, 30u32)
  w4 = rotl32(w1 ^ w12 ^ w6 ^ w4, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), ((e & a) | (b & (e | a)))), 0x8F1BBCDCu32), w4); e = rotl32(e, 30u32)
  w5 = rotl32(w2 ^ w13 ^ w7 ^ w5, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), ((d & e) | (a & (d | e)))), 0x8F1BBCDCu32), w5); d = rotl32(d, 30u32)
  w6 = rotl32(w3 ^ w14 ^ w8 ^ w6, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), ((c & d) | (e & (c | d)))), 0x8F1BBCDCu32), w6); c = rotl32(c, 30u32)
  w7 = rotl32(w4 ^ w15 ^ w9 ^ w7, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), ((b & c) | (d & (b | c)))), 0x8F1BBCDCu32), w7); b = rotl32(b, 30u32)
  w8 = rotl32(w5 ^ w0 ^ w10 ^ w8, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), ((a & b) | (c & (a | b)))), 0x8F1BBCDCu32), w8); a = rotl32(a, 30u32)
  w9 = rotl32(w6 ^ w1 ^ w11 ^ w9, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), ((e & a) | (b & (e | a)))), 0x8F1BBCDCu32), w9); e = rotl32(e, 30u32)
  w10 = rotl32(w7 ^ w2 ^ w12 ^ w10, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), ((d & e) | (a & (d | e)))), 0x8F1BBCDCu32), w10); d = rotl32(d, 30u32)
  w11 = rotl32(w8 ^ w3 ^ w13 ^ w11, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), ((c & d) | (e & (c | d)))), 0x8F1BBCDCu32), w11); c = rotl32(c, 30u32)

  // Rounds 60..79 (F4 = b ^ c ^ d, K4 = 0xCA62C1D6)
  w12 = rotl32(w9 ^ w4 ^ w14 ^ w12, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (b ^ c ^ d)), 0xCA62C1D6u32), w12); b = rotl32(b, 30u32)
  w13 = rotl32(w10 ^ w5 ^ w15 ^ w13, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (a ^ b ^ c)), 0xCA62C1D6u32), w13); a = rotl32(a, 30u32)
  w14 = rotl32(w11 ^ w6 ^ w0 ^ w14, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (e ^ a ^ b)), 0xCA62C1D6u32), w14); e = rotl32(e, 30u32)
  w15 = rotl32(w12 ^ w7 ^ w1 ^ w15, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (d ^ e ^ a)), 0xCA62C1D6u32), w15); d = rotl32(d, 30u32)
  w0 = rotl32(w13 ^ w8 ^ w2 ^ w0, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (c ^ d ^ e)), 0xCA62C1D6u32), w0); c = rotl32(c, 30u32)
  w1 = rotl32(w14 ^ w9 ^ w3 ^ w1, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (b ^ c ^ d)), 0xCA62C1D6u32), w1); b = rotl32(b, 30u32)
  w2 = rotl32(w15 ^ w10 ^ w4 ^ w2, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (a ^ b ^ c)), 0xCA62C1D6u32), w2); a = rotl32(a, 30u32)
  w3 = rotl32(w0 ^ w11 ^ w5 ^ w3, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (e ^ a ^ b)), 0xCA62C1D6u32), w3); e = rotl32(e, 30u32)
  w4 = rotl32(w1 ^ w12 ^ w6 ^ w4, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (d ^ e ^ a)), 0xCA62C1D6u32), w4); d = rotl32(d, 30u32)
  w5 = rotl32(w2 ^ w13 ^ w7 ^ w5, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (c ^ d ^ e)), 0xCA62C1D6u32), w5); c = rotl32(c, 30u32)
  w6 = rotl32(w3 ^ w14 ^ w8 ^ w6, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (b ^ c ^ d)), 0xCA62C1D6u32), w6); b = rotl32(b, 30u32)
  w7 = rotl32(w4 ^ w15 ^ w9 ^ w7, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (a ^ b ^ c)), 0xCA62C1D6u32), w7); a = rotl32(a, 30u32)
  w8 = rotl32(w5 ^ w0 ^ w10 ^ w8, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (e ^ a ^ b)), 0xCA62C1D6u32), w8); e = rotl32(e, 30u32)
  w9 = rotl32(w6 ^ w1 ^ w11 ^ w9, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (d ^ e ^ a)), 0xCA62C1D6u32), w9); d = rotl32(d, 30u32)
  w10 = rotl32(w7 ^ w2 ^ w12 ^ w10, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (c ^ d ^ e)), 0xCA62C1D6u32), w10); c = rotl32(c, 30u32)
  w11 = rotl32(w8 ^ w3 ^ w13 ^ w11, 1u32); e = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotl32(a, 5u32)), (b ^ c ^ d)), 0xCA62C1D6u32), w11); b = rotl32(b, 30u32)
  w12 = rotl32(w9 ^ w4 ^ w14 ^ w12, 1u32); d = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotl32(e, 5u32)), (a ^ b ^ c)), 0xCA62C1D6u32), w12); a = rotl32(a, 30u32)
  w13 = rotl32(w10 ^ w5 ^ w15 ^ w13, 1u32); c = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotl32(d, 5u32)), (e ^ a ^ b)), 0xCA62C1D6u32), w13); e = rotl32(e, 30u32)
  w14 = rotl32(w11 ^ w6 ^ w0 ^ w14, 1u32); b = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotl32(c, 5u32)), (d ^ e ^ a)), 0xCA62C1D6u32), w14); d = rotl32(d, 30u32)
  w15 = rotl32(w12 ^ w7 ^ w1 ^ w15, 1u32); a = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotl32(b, 5u32)), (c ^ d ^ e)), 0xCA62C1D6u32), w15); c = rotl32(c, 30u32)

  st[0usize] = wrapping_add(st[0usize], a)
  st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c)
  st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e)
}

fn sha1_init(st: &mut [u32]) -> ()
  requires st.len() >= 5usize
{
  st[0usize] = 0x67452301u32
  st[1usize] = 0xEFCDAB89u32
  st[2usize] = 0x98BADCFEu32
  st[3usize] = 0x10325476u32
  st[4usize] = 0xC3D2E1F0u32
}

fn sha1_final_20(st: &mut [u32], rem: &mut [u8], rlen: usize, total_bytes: u64, out: &mut [u8]) -> ()
  requires st.len() >= 5usize && rem.len() >= 64usize && rlen < 64usize && out.len() >= 20usize
{
  rem[rlen] = 128u8
  let mut p: usize = rlen + 1usize
  if p > 56usize {
    while p < 64usize { rem[p] = 0u8; p = p + 1usize }
    sha1_compress64(st, rem)
    p = 0usize
  }
  while p < 56usize { rem[p] = 0u8; p = p + 1usize }
  let bits: u64 = total_bytes * 8u64
  let hi: u32 = ((bits >> 32u64) & 4294967295u64) as u32
  let lo: u32 = (bits & 4294967295u64) as u32
  rem[56usize] = ((hi >> 24u32) & 255u32) as u8
  rem[57usize] = ((hi >> 16u32) & 255u32) as u8
  rem[58usize] = ((hi >> 8u32) & 255u32) as u8
  rem[59usize] = (hi & 255u32) as u8
  rem[60usize] = ((lo >> 24u32) & 255u32) as u8
  rem[61usize] = ((lo >> 16u32) & 255u32) as u8
  rem[62usize] = ((lo >> 8u32) & 255u32) as u8
  rem[63usize] = (lo & 255u32) as u8
  sha1_compress64(st, rem)
  let s0: u32 = st[0usize]
  let s1: u32 = st[1usize]
  let s2: u32 = st[2usize]
  let s3: u32 = st[3usize]
  let s4: u32 = st[4usize]
  out[0usize] = ((s0 >> 24u32) & 255u32) as u8
  out[1usize] = ((s0 >> 16u32) & 255u32) as u8
  out[2usize] = ((s0 >> 8u32) & 255u32) as u8
  out[3usize] = (s0 & 255u32) as u8
  out[4usize] = ((s1 >> 24u32) & 255u32) as u8
  out[5usize] = ((s1 >> 16u32) & 255u32) as u8
  out[6usize] = ((s1 >> 8u32) & 255u32) as u8
  out[7usize] = (s1 & 255u32) as u8
  out[8usize] = ((s2 >> 24u32) & 255u32) as u8
  out[9usize] = ((s2 >> 16u32) & 255u32) as u8
  out[10usize] = ((s2 >> 8u32) & 255u32) as u8
  out[11usize] = (s2 & 255u32) as u8
  out[12usize] = ((s3 >> 24u32) & 255u32) as u8
  out[13usize] = ((s3 >> 16u32) & 255u32) as u8
  out[14usize] = ((s3 >> 8u32) & 255u32) as u8
  out[15usize] = (s3 & 255u32) as u8
  out[16usize] = ((s4 >> 24u32) & 255u32) as u8
  out[17usize] = ((s4 >> 16u32) & 255u32) as u8
  out[18usize] = ((s4 >> 8u32) & 255u32) as u8
  out[19usize] = (s4 & 255u32) as u8
}

fn sha1_buf(data: &[u8], dlen: usize, out: &mut [u8]) -> ()
  requires data.len() >= dlen && out.len() >= 20usize
{
  region sr {
    let mut st = alloc<u32>(5usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    sha1_init(st)
    let mut off: usize = 0usize
    while off + 64usize <= dlen {
      for i in 0usize..64usize { blk[i] = data[off + i] }
      sha1_compress64(st, blk)
      off = off + 64usize
    }
    let rem: usize = dlen - off
    if rem >= 64usize { return }
    for i in 0usize..rem { blk[i] = data[off + i] }
    sha1_final_20(st, blk, rem, dlen as u64, out)
  }
}

fn hmac_sha1_prepare(key: &[u8], klen: usize, st_io: &mut [u32]) -> ()
  requires key.len() >= klen && st_io.len() >= 10usize
{
  region hr {
    let mut pad = alloc<u8>(64usize) in hr
    for i in 0usize..64usize { pad[i] = 0u8 }
    if klen > 64usize {
      sha1_buf(key, klen, pad)
    } else {
      for i in 0usize..klen { pad[i] = key[i] }
    }
    for i in 0usize..64usize { pad[i] = pad[i] ^ 0x36u8 }
    let mut st = alloc<u32>(5usize) in hr
    st[0usize] = 0x67452301u32
    st[1usize] = 0xEFCDAB89u32
    st[2usize] = 0x98BADCFEu32
    st[3usize] = 0x10325476u32
    st[4usize] = 0xC3D2E1F0u32
    sha1_compress64(st, pad)
    st_io[0usize] = st[0usize]
    st_io[1usize] = st[1usize]
    st_io[2usize] = st[2usize]
    st_io[3usize] = st[3usize]
    st_io[4usize] = st[4usize]

    for i in 0usize..64usize { pad[i] = pad[i] ^ 0x6Au8 }
    st[0usize] = 0x67452301u32
    st[1usize] = 0xEFCDAB89u32
    st[2usize] = 0x98BADCFEu32
    st[3usize] = 0x10325476u32
    st[4usize] = 0xC3D2E1F0u32
    sha1_compress64(st, pad)
    st_io[5usize] = st[0usize]
    st_io[6usize] = st[1usize]
    st_io[7usize] = st[2usize]
    st_io[8usize] = st[3usize]
    st_io[9usize] = st[4usize]
  }
}

fn hmac_sha1_two_pre(st_io: &[u32], p1: &[u8], l1: usize, p2: &[u8], l2: usize, out: &mut [u8]) -> ()
  requires st_io.len() >= 10usize && p1.len() >= l1 && p2.len() >= l2 && out.len() >= 20usize
{
  region hr {
    let mut st = alloc<u32>(5usize) in hr
    st[0usize] = st_io[0usize]
    st[1usize] = st_io[1usize]
    st[2usize] = st_io[2usize]
    st[3usize] = st_io[3usize]
    st[4usize] = st_io[4usize]
    let mut blk = alloc<u8>(64usize) in hr
    let mut rlen: usize = 0usize
    let mut off: usize = 0usize
    while off + 64usize <= l1 {
      for i in 0usize..64usize { blk[i] = p1[off + i] }
      sha1_compress64(st, blk)
      off = off + 64usize
    }
    while off < l1 {
      if rlen >= 64usize { return }
      blk[rlen] = p1[off]
      rlen = rlen + 1usize
      off = off + 1usize
    }
    let mut off2: usize = 0usize
    while off2 < l2 {
      if rlen >= 64usize { return }
      blk[rlen] = p2[off2]
      rlen = rlen + 1usize
      off2 = off2 + 1usize
      if rlen == 64usize {
        sha1_compress64(st, blk)
        rlen = 0usize
      }
    }
    let mut inner = alloc<u8>(20usize) in hr
    if rlen >= 64usize { return }
    sha1_final_20(st, blk, rlen, (64usize + l1 + l2) as u64, inner)

    st[0usize] = st_io[5usize]
    st[1usize] = st_io[6usize]
    st[2usize] = st_io[7usize]
    st[3usize] = st_io[8usize]
    st[4usize] = st_io[9usize]
    for i in 0usize..20usize { blk[i] = inner[i] }
    sha1_final_20(st, blk, 20usize, 84u64, out)
  }
}

fn hmac_sha1_two(key: &[u8], klen: usize, p1: &[u8], l1: usize, p2: &[u8], l2: usize, out: &mut [u8]) -> ()
  requires key.len() >= klen && p1.len() >= l1 && p2.len() >= l2 && out.len() >= 20usize
{
  region hr {
    let mut st_io = alloc<u32>(10usize) in hr
    hmac_sha1_prepare(key, klen, st_io)
    hmac_sha1_two_pre(st_io, p1, l1, p2, l2, out)
  }
}

fn hmac_sha1(key: &[u8], klen: usize, data: &[u8], dlen: usize, out: &mut [u8]) -> ()
  requires key.len() >= klen && data.len() >= dlen && out.len() >= 20usize
{
  let empty = [0u8]
  let es: &[u8] = &empty[0usize..1usize]
  hmac_sha1_two(key, klen, data, dlen, es, 0usize, out)
}

fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let tbl = [
    0x00000000u32,0x77073096u32,0xee0e612cu32,0x990951bau32,0x076dc419u32,0x706af48fu32,0xe963a535u32,0x9e6495a3u32,
    0x0edb8832u32,0x79dcb8a4u32,0xe0d5e91eu32,0x97d2d988u32,0x09b64c2bu32,0x7eb17cbdu32,0xe7b82d07u32,0x90bf1d91u32,
    0x1db71064u32,0x6ab020f2u32,0xf3b97148u32,0x84be41deu32,0x1adad47du32,0x6ddde4ebu32,0xf4d4b551u32,0x83d385c7u32,
    0x136c9856u32,0x646ba8c0u32,0xfd62f97au32,0x8a65c9ecu32,0x14015c4fu32,0x63066cd9u32,0xfa0f3d63u32,0x8d080df5u32,
    0x3b6e20c8u32,0x4c69105eu32,0xd56041e4u32,0xa2677172u32,0x3c03e4d1u32,0x4b04d447u32,0xd20d85fdu32,0xa50ab56bu32,
    0x35b5a8fau32,0x42b2986cu32,0xdbbbc9d6u32,0xacbcf940u32,0x32d86ce3u32,0x45df5c75u32,0xdcd60dcfu32,0xabd13d59u32,
    0x26d930acu32,0x51de003au32,0xc8d75180u32,0xbfd06116u32,0x21b4f4b5u32,0x56b3c423u32,0xcfba9599u32,0xb8bda50fu32,
    0x2802b89eu32,0x5f058808u32,0xc60cd9b2u32,0xb10be924u32,0x2f6f7c87u32,0x58684c11u32,0xc1611dabu32,0xb6662d3du32,
    0x76dc4190u32,0x01db7106u32,0x98d220bcu32,0xefd5102au32,0x71b18589u32,0x06b6b51fu32,0x9fbfe4a5u32,0xe8b8d433u32,
    0x7807c9a2u32,0x0f00f934u32,0x9609a88eu32,0xe10e9818u32,0x7f6a0dbbu32,0x086d3d2du32,0x91646c97u32,0xe6635c01u32,
    0x6b6b51f4u32,0x1c6c6162u32,0x856530d8u32,0xf262004eu32,0x6c0695edu32,0x1b01a57bu32,0x8208f4c1u32,0xf50fc457u32,
    0x65b0d9c6u32,0x12b7e950u32,0x8bbeb8eau32,0xfcb9887cu32,0x62dd1ddfu32,0x15da2d49u32,0x8cd37cf3u32,0xfbd44c65u32,
    0x4db26158u32,0x3ab551ceu32,0xa3bc0074u32,0xd4bb30e2u32,0x4adfa541u32,0x3dd895d7u32,0xa4d1c46du32,0xd3d6f4fbu32,
    0x4369e96au32,0x346ed9fcu32,0xad678846u32,0xda60b8d0u32,0x44042d73u32,0x33031de5u32,0xaa0a4c5fu32,0xdd0d7cc9u32,
    0x5005713cu32,0x270241aau32,0xbe0b1010u32,0xc90c2086u32,0x5768b525u32,0x206f85b3u32,0xb966d409u32,0xce61e49fu32,
    0x5edef90eu32,0x29d9c998u32,0xb0d09822u32,0xc7d7a8b4u32,0x59b33d17u32,0x2eb40d81u32,0xb7bd5c3bu32,0xc0ba6cadu32,
    0xedb88320u32,0x9abfb3b6u32,0x03b6e20cu32,0x74b1d29au32,0xead54739u32,0x9dd277afu32,0x04db2615u32,0x73dc1683u32,
    0xe3630b12u32,0x94643b84u32,0x0d6d6a3eu32,0x7a6a5aa8u32,0xe40ecf0bu32,0x9309ff9du32,0x0a00ae27u32,0x7d079eb1u32,
    0xf00f9344u32,0x8708a3d2u32,0x1e01f268u32,0x6906c2feu32,0xf762575du32,0x806567cbu32,0x196c3671u32,0x6e6b06e7u32,
    0xfed41b76u32,0x89d32be0u32,0x10da7a5au32,0x67dd4accu32,0xf9b9df6fu32,0x8ebeeff9u32,0x17b7be43u32,0x60b08ed5u32,
    0xd6d6a3e8u32,0xa1d1937eu32,0x38d8c2c4u32,0x4fdff252u32,0xd1bb67f1u32,0xa6bc5767u32,0x3fb506ddu32,0x48b2364bu32,
    0xd80d2bdau32,0xaf0a1b4cu32,0x36034af6u32,0x41047a60u32,0xdf60efc3u32,0xa867df55u32,0x316e8eefu32,0x4669be79u32,
    0xcb61b38cu32,0xbc66831au32,0x256fd2a0u32,0x5268e236u32,0xcc0c7795u32,0xbb0b4703u32,0x220216b9u32,0x5505262fu32,
    0xc5ba3bbeu32,0xb2bd0b28u32,0x2bb45a92u32,0x5cb36a04u32,0xc2d7ffa7u32,0xb5d0cf31u32,0x2cd99e8bu32,0x5bdeae1du32,
    0x9b64c2b0u32,0xec63f226u32,0x756aa39cu32,0x026d930au32,0x9c0906a9u32,0xeb0e363fu32,0x72076785u32,0x05005713u32,
    0x95bf4a82u32,0xe2b87a14u32,0x7bb12baeu32,0x0cb61b38u32,0x92d28e9bu32,0xe5d5be0du32,0x7cdcefb7u32,0x0bdbdf21u32,
    0x86d3d2d4u32,0xf1d4e242u32,0x68ddb3f8u32,0x1fda836eu32,0x81be16cdu32,0xf6b9265bu32,0x6fb077e1u32,0x18b74777u32,
    0x88085ae6u32,0xff0f6a70u32,0x66063bcau32,0x11010b5cu32,0x8f659effu32,0xf862ae69u32,0x616bffd3u32,0x166ccf45u32,
    0xa00ae278u32,0xd70dd2eeu32,0x4e048354u32,0x3903b3c2u32,0xa7672661u32,0xd06016f7u32,0x4969474du32,0x3e6e77dbu32,
    0xaed16a4au32,0xd9d65adcu32,0x40df0b66u32,0x37d83bf0u32,0xa9bcae53u32,0xdebb9ec5u32,0x47b2cf7fu32,0x30b5ffe9u32,
    0xbdbdf21cu32,0xcabac28au32,0x53b39330u32,0x24b4a3a6u32,0xbad03605u32,0xcdd70693u32,0x54de5729u32,0x23d967bfu32,
    0xb3667a2eu32,0xc4614ab8u32,0x5d681b02u32,0x2a6f2b94u32,0xb40bbe37u32,0xc30c8ea1u32,0x5a05df1bu32,0x2d02ef8du32
  ]
  let mut crc: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    crc = tbl[((crc ^ (buf[i] as u32)) & 255u32) as usize] ^ (crc >> 8u32)
  }
  crc ^ 0xFFFFFFFFu32
}

// FIPS 197 AES-128 (compact, zero-BCE S-box + xtime)
fn aes_sbox(x: u8) -> u8 {
  let sb = [
    0x63u8,0x7cu8,0x77u8,0x7bu8,0xf2u8,0x6bu8,0x6fu8,0xc5u8,0x30u8,0x01u8,0x67u8,0x2bu8,0xfeu8,0xd7u8,0xabu8,0x76u8,
    0xcau8,0x82u8,0xc9u8,0x7du8,0xfau8,0x59u8,0x47u8,0xf0u8,0xadu8,0xd4u8,0xa2u8,0xafu8,0x9cu8,0xa4u8,0x72u8,0xc0u8,
    0xb7u8,0xfdu8,0x93u8,0x26u8,0x36u8,0x3fu8,0xf7u8,0xccu8,0x34u8,0xa5u8,0xe5u8,0xf1u8,0x71u8,0xd8u8,0x31u8,0x15u8,
    0x04u8,0xc7u8,0x23u8,0xc3u8,0x18u8,0x96u8,0x05u8,0x9au8,0x07u8,0x12u8,0x80u8,0xe2u8,0xebu8,0x27u8,0xb2u8,0x75u8,
    0x09u8,0x83u8,0x2cu8,0x1au8,0x1bu8,0x6eu8,0x5au8,0xa0u8,0x52u8,0x3bu8,0xd6u8,0xb3u8,0x29u8,0xe3u8,0x2fu8,0x84u8,
    0x53u8,0xd1u8,0x00u8,0xedu8,0x20u8,0xfcu8,0xb1u8,0x5bu8,0x6au8,0xcbu8,0xbeu8,0x39u8,0x4au8,0x4cu8,0x58u8,0xcfu8,
    0xd0u8,0xefu8,0xaau8,0xfbu8,0x43u8,0x4du8,0x33u8,0x85u8,0x45u8,0xf9u8,0x02u8,0x7fu8,0x50u8,0x3cu8,0x9fu8,0xa8u8,
    0x51u8,0xa3u8,0x40u8,0x8fu8,0x92u8,0x9du8,0x38u8,0xf5u8,0xbcu8,0xb6u8,0xdau8,0x21u8,0x10u8,0xffu8,0xf3u8,0xd2u8,
    0xcdu8,0x0cu8,0x13u8,0xecu8,0x5fu8,0x97u8,0x44u8,0x17u8,0xc4u8,0xa7u8,0x7eu8,0x3du8,0x64u8,0x5du8,0x19u8,0x73u8,
    0x60u8,0x81u8,0x4fu8,0xdcu8,0x22u8,0x2au8,0x90u8,0x88u8,0x46u8,0xeeu8,0xb8u8,0x14u8,0xdeu8,0x5eu8,0x0bu8,0xdbu8,
    0xe0u8,0x32u8,0x3au8,0x0au8,0x49u8,0x06u8,0x24u8,0x5cu8,0xc2u8,0xd3u8,0xacu8,0x62u8,0x91u8,0x95u8,0xe4u8,0x79u8,
    0xe7u8,0xc8u8,0x37u8,0x6du8,0x8du8,0xd5u8,0x4eu8,0xa9u8,0x6cu8,0x56u8,0xf4u8,0xeau8,0x65u8,0x7au8,0xaeu8,0x08u8,
    0xbau8,0x78u8,0x25u8,0x2eu8,0x1cu8,0xa6u8,0xb4u8,0xc6u8,0xe8u8,0xddu8,0x74u8,0x1fu8,0x4bu8,0xbdu8,0x8bu8,0x8au8,
    0x70u8,0x3eu8,0xb5u8,0x66u8,0x48u8,0x03u8,0xf6u8,0x0eu8,0x61u8,0x35u8,0x57u8,0xb9u8,0x86u8,0xc1u8,0x1du8,0x9eu8,
    0xe1u8,0xf8u8,0x98u8,0x11u8,0x69u8,0xd9u8,0x8eu8,0x94u8,0x9bu8,0x1eu8,0x87u8,0xe9u8,0xceu8,0x55u8,0x28u8,0xdfu8,
    0x8cu8,0xa1u8,0x89u8,0x0du8,0xbfu8,0xe6u8,0x42u8,0x68u8,0x41u8,0x99u8,0x2du8,0x0fu8,0xb0u8,0x54u8,0xbbu8,0x16u8
  ]
  sb[(x as usize) & 255usize]
}

fn aes_xtime(x: u8) -> u8 {
  let hi: u8 = (x >> 7u8) & 1u8
  ((x << 1u8) ^ (hi * 0x1Bu8))
}

fn aes128_expand_key(key: &[u8], rk: &mut [u8]) -> ()
  requires key.len() >= 16usize && rk.len() >= 176usize
{
  let rcon = [0x01u8,0x02u8,0x04u8,0x08u8,0x10u8,0x20u8,0x40u8,0x80u8,0x1Bu8,0x36u8]
  for i in 0usize..16usize { rk[i] = key[i] }
  for r in 0usize..10usize {
    let prev: usize = r * 16usize
    let cur: usize = prev + 16usize
    let t0: u8 = aes_sbox(rk[prev + 13usize]) ^ rcon[r]
    let t1: u8 = aes_sbox(rk[prev + 14usize])
    let t2: u8 = aes_sbox(rk[prev + 15usize])
    let t3: u8 = aes_sbox(rk[prev + 12usize])
    rk[cur + 0usize] = rk[prev + 0usize] ^ t0
    rk[cur + 1usize] = rk[prev + 1usize] ^ t1
    rk[cur + 2usize] = rk[prev + 2usize] ^ t2
    rk[cur + 3usize] = rk[prev + 3usize] ^ t3
    for j in 4usize..16usize {
      rk[cur + j] = rk[prev + j] ^ rk[cur + j - 4usize]
    }
  }
}

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn aes128_encrypt_block(rk: &[u8], inp: &[u8], out: &mut [u8]) -> ()
  requires rk.len() >= 176usize && inp.len() >= 16usize && out.len() >= 16usize
{
  let te0 = [
    0xc66363a5u32,0xf87c7c84u32,0xee777799u32,0xf67b7b8du32,0xfff2f20du32,0xd66b6bbdu32,0xde6f6fb1u32,0x91c5c554u32,
    0x60303050u32,0x02010103u32,0xce6767a9u32,0x562b2b7du32,0xe7fefe19u32,0xb5d7d762u32,0x4dababe6u32,0xec76769au32,
    0x8fcaca45u32,0x1f82829du32,0x89c9c940u32,0xfa7d7d87u32,0xeffafa15u32,0xb25959ebu32,0x8e4747c9u32,0xfbf0f00bu32,
    0x41adadecu32,0xb3d4d467u32,0x5fa2a2fdu32,0x45afafeau32,0x239c9cbfu32,0x53a4a4f7u32,0xe4727296u32,0x9bc0c05bu32,
    0x75b7b7c2u32,0xe1fdfd1cu32,0x3d9393aeu32,0x4c26266au32,0x6c36365au32,0x7e3f3f41u32,0xf5f7f702u32,0x83cccc4fu32,
    0x6834345cu32,0x51a5a5f4u32,0xd1e5e534u32,0xf9f1f108u32,0xe2717193u32,0xabd8d873u32,0x62313153u32,0x2a15153fu32,
    0x0804040cu32,0x95c7c752u32,0x46232365u32,0x9dc3c35eu32,0x30181828u32,0x379696a1u32,0x0a05050fu32,0x2f9a9ab5u32,
    0x0e070709u32,0x24121236u32,0x1b80809bu32,0xdfe2e23du32,0xcdebeb26u32,0x4e272769u32,0x7fb2b2cdu32,0xea75759fu32,
    0x1209091bu32,0x1d83839eu32,0x582c2c74u32,0x341a1a2eu32,0x361b1b2du32,0xdc6e6eb2u32,0xb45a5aeeu32,0x5ba0a0fbu32,
    0xa45252f6u32,0x763b3b4du32,0xb7d6d661u32,0x7db3b3ceu32,0x5229297bu32,0xdde3e33eu32,0x5e2f2f71u32,0x13848497u32,
    0xa65353f5u32,0xb9d1d168u32,0x00000000u32,0xc1eded2cu32,0x40202060u32,0xe3fcfc1fu32,0x79b1b1c8u32,0xb65b5bedu32,
    0xd46a6abeu32,0x8dcbcb46u32,0x67bebed9u32,0x7239394bu32,0x944a4adeu32,0x984c4cd4u32,0xb05858e8u32,0x85cfcf4au32,
    0xbbd0d06bu32,0xc5efef2au32,0x4faaaae5u32,0xedfbfb16u32,0x864343c5u32,0x9a4d4dd7u32,0x66333355u32,0x11858594u32,
    0x8a4545cfu32,0xe9f9f910u32,0x04020206u32,0xfe7f7f81u32,0xa05050f0u32,0x783c3c44u32,0x259f9fbau32,0x4ba8a8e3u32,
    0xa25151f3u32,0x5da3a3feu32,0x804040c0u32,0x058f8f8au32,0x3f9292adu32,0x219d9dbcu32,0x70383848u32,0xf1f5f504u32,
    0x63bcbcdfu32,0x77b6b6c1u32,0xafdada75u32,0x42212163u32,0x20101030u32,0xe5ffff1au32,0xfdf3f30eu32,0xbfd2d26du32,
    0x81cdcd4cu32,0x180c0c14u32,0x26131335u32,0xc3ecec2fu32,0xbe5f5fe1u32,0x359797a2u32,0x884444ccu32,0x2e171739u32,
    0x93c4c457u32,0x55a7a7f2u32,0xfc7e7e82u32,0x7a3d3d47u32,0xc86464acu32,0xba5d5de7u32,0x3219192bu32,0xe6737395u32,
    0xc06060a0u32,0x19818198u32,0x9e4f4fd1u32,0xa3dcdc7fu32,0x44222266u32,0x542a2a7eu32,0x3b9090abu32,0x0b888883u32,
    0x8c4646cau32,0xc7eeee29u32,0x6bb8b8d3u32,0x2814143cu32,0xa7dede79u32,0xbc5e5ee2u32,0x160b0b1du32,0xaddbdb76u32,
    0xdbe0e03bu32,0x64323256u32,0x743a3a4eu32,0x140a0a1eu32,0x924949dbu32,0x0c06060au32,0x4824246cu32,0xb85c5ce4u32,
    0x9fc2c25du32,0xbdd3d36eu32,0x43acacefu32,0xc46262a6u32,0x399191a8u32,0x319595a4u32,0xd3e4e437u32,0xf279798bu32,
    0xd5e7e732u32,0x8bc8c843u32,0x6e373759u32,0xda6d6db7u32,0x018d8d8cu32,0xb1d5d564u32,0x9c4e4ed2u32,0x49a9a9e0u32,
    0xd86c6cb4u32,0xac5656fau32,0xf3f4f407u32,0xcfeaea25u32,0xca6565afu32,0xf47a7a8eu32,0x47aeaee9u32,0x10080818u32,
    0x6fbabad5u32,0xf0787888u32,0x4a25256fu32,0x5c2e2e72u32,0x381c1c24u32,0x57a6a6f1u32,0x73b4b4c7u32,0x97c6c651u32,
    0xcbe8e823u32,0xa1dddd7cu32,0xe874749cu32,0x3e1f1f21u32,0x964b4bddu32,0x61bdbddcu32,0x0d8b8b86u32,0x0f8a8a85u32,
    0xe0707090u32,0x7c3e3e42u32,0x71b5b5c4u32,0xcc6666aau32,0x904848d8u32,0x06030305u32,0xf7f6f601u32,0x1c0e0e12u32,
    0xc26161a3u32,0x6a35355fu32,0xae5757f9u32,0x69b9b9d0u32,0x17868691u32,0x99c1c158u32,0x3a1d1d27u32,0x279e9eb9u32,
    0xd9e1e138u32,0xebf8f813u32,0x2b9898b3u32,0x22111133u32,0xd26969bbu32,0xa9d9d970u32,0x078e8e89u32,0x339494a7u32,
    0x2d9b9bb6u32,0x3c1e1e22u32,0x15878792u32,0xc9e9e920u32,0x87cece49u32,0xaa5555ffu32,0x50282878u32,0xa5dfdf7au32,
    0x038c8c8fu32,0x59a1a1f8u32,0x09898980u32,0x1a0d0d17u32,0x65bfbfdau32,0xd7e6e631u32,0x844242c6u32,0xd06868b8u32,
    0x824141c3u32,0x299999b0u32,0x5a2d2d77u32,0x1e0f0f11u32,0x7bb0b0cbu32,0xa85454fcu32,0x6dbbbbd6u32,0x2c16163au32
  ]
  let mut s0: u32 = (((inp[0usize] ^ rk[0usize]) as u32) << 24u32) | (((inp[1usize] ^ rk[1usize]) as u32) << 16u32) | (((inp[2usize] ^ rk[2usize]) as u32) << 8u32) | ((inp[3usize] ^ rk[3usize]) as u32)
  let mut s1: u32 = (((inp[4usize] ^ rk[4usize]) as u32) << 24u32) | (((inp[5usize] ^ rk[5usize]) as u32) << 16u32) | (((inp[6usize] ^ rk[6usize]) as u32) << 8u32) | ((inp[7usize] ^ rk[7usize]) as u32)
  let mut s2: u32 = (((inp[8usize] ^ rk[8usize]) as u32) << 24u32) | (((inp[9usize] ^ rk[9usize]) as u32) << 16u32) | (((inp[10usize] ^ rk[10usize]) as u32) << 8u32) | ((inp[11usize] ^ rk[11usize]) as u32)
  let mut s3: u32 = (((inp[12usize] ^ rk[12usize]) as u32) << 24u32) | (((inp[13usize] ^ rk[13usize]) as u32) << 16u32) | (((inp[14usize] ^ rk[14usize]) as u32) << 8u32) | ((inp[15usize] ^ rk[15usize]) as u32)

  for r in 1usize..10usize {
    let ro: usize = r * 16usize
    let k0: u32 = ((rk[ro] as u32) << 24u32) | ((rk[ro + 1usize] as u32) << 16u32) | ((rk[ro + 2usize] as u32) << 8u32) | (rk[ro + 3usize] as u32)
    let k1: u32 = ((rk[ro + 4usize] as u32) << 24u32) | ((rk[ro + 5usize] as u32) << 16u32) | ((rk[ro + 6usize] as u32) << 8u32) | (rk[ro + 7usize] as u32)
    let k2: u32 = ((rk[ro + 8usize] as u32) << 24u32) | ((rk[ro + 9usize] as u32) << 16u32) | ((rk[ro + 10usize] as u32) << 8u32) | (rk[ro + 11usize] as u32)
    let k3: u32 = ((rk[ro + 12usize] as u32) << 24u32) | ((rk[ro + 13usize] as u32) << 16u32) | ((rk[ro + 14usize] as u32) << 8u32) | (rk[ro + 15usize] as u32)
    let t0: u32 = te0[((s0 >> 24u32) & 255u32) as usize] ^ rotr32(te0[((s1 >> 16u32) & 255u32) as usize], 8u32) ^ rotr32(te0[((s2 >> 8u32) & 255u32) as usize], 16u32) ^ rotr32(te0[(s3 & 255u32) as usize], 24u32) ^ k0
    let t1: u32 = te0[((s1 >> 24u32) & 255u32) as usize] ^ rotr32(te0[((s2 >> 16u32) & 255u32) as usize], 8u32) ^ rotr32(te0[((s3 >> 8u32) & 255u32) as usize], 16u32) ^ rotr32(te0[(s0 & 255u32) as usize], 24u32) ^ k1
    let t2: u32 = te0[((s2 >> 24u32) & 255u32) as usize] ^ rotr32(te0[((s3 >> 16u32) & 255u32) as usize], 8u32) ^ rotr32(te0[((s0 >> 8u32) & 255u32) as usize], 16u32) ^ rotr32(te0[(s1 & 255u32) as usize], 24u32) ^ k2
    let t3: u32 = te0[((s3 >> 24u32) & 255u32) as usize] ^ rotr32(te0[((s0 >> 16u32) & 255u32) as usize], 8u32) ^ rotr32(te0[((s1 >> 8u32) & 255u32) as usize], 16u32) ^ rotr32(te0[(s2 & 255u32) as usize], 24u32) ^ k3
    s0 = t0; s1 = t1; s2 = t2; s3 = t3
  }

  out[0usize] = (((te0[((s0 >> 24u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[160usize]
  out[1usize] = (((te0[((s1 >> 16u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[161usize]
  out[2usize] = (((te0[((s2 >> 8u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[162usize]
  out[3usize] = (((te0[(s3 & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[163usize]
  out[4usize] = (((te0[((s1 >> 24u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[164usize]
  out[5usize] = (((te0[((s2 >> 16u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[165usize]
  out[6usize] = (((te0[((s3 >> 8u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[166usize]
  out[7usize] = (((te0[(s0 & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[167usize]
  out[8usize] = (((te0[((s2 >> 24u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[168usize]
  out[9usize] = (((te0[((s3 >> 16u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[169usize]
  out[10usize] = (((te0[((s0 >> 8u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[170usize]
  out[11usize] = (((te0[(s1 & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[171usize]
  out[12usize] = (((te0[((s3 >> 24u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[172usize]
  out[13usize] = (((te0[((s0 >> 16u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[173usize]
  out[14usize] = (((te0[((s1 >> 8u32) & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[174usize]
  out[15usize] = (((te0[(s2 & 255u32) as usize] >> 8u32) & 255u32) as u8) ^ rk[175usize]
}

fn aes128_ctr_xor(rk: &[u8], iv16: &[u8], data: &mut [u8], dlen: usize) -> ()
  requires rk.len() >= 176usize && iv16.len() >= 16usize && data.len() >= dlen
{
  region ar {
    let mut ctr = alloc<u8>(16usize) in ar
    let mut ks = alloc<u8>(16usize) in ar
    for i in 0usize..16usize { ctr[i] = iv16[i] }
    let mut off: usize = 0usize
    let mut blk_idx: u32 = ((ctr[14usize] as u32) << 8u32) | (ctr[15usize] as u32)
    while off + 16usize <= dlen {
      ctr[14usize] = ((blk_idx >> 8u32) & 255u32) as u8
      ctr[15usize] = (blk_idx & 255u32) as u8
      aes128_encrypt_block(rk, ctr, ks)
      for k in 0usize..16usize {
        let ok: usize = off + k
        if ok < data.len() { data[ok] = data[ok] ^ ks[k] }
      }
      off = off + 16usize
      blk_idx = (blk_idx + 1u32) & 65535u32
    }
    if off < dlen {
      ctr[14usize] = ((blk_idx >> 8u32) & 255u32) as u8
      ctr[15usize] = (blk_idx & 255u32) as u8
      aes128_encrypt_block(rk, ctr, ks)
      let rem: usize = dlen - off
      for k in 0usize..rem {
        let ok: usize = off + k
        if ok < data.len() { data[ok] = data[ok] ^ ks[k] }
      }
    }
  }
}

// ============================================================================
// 4. RFC 8489 STUN Binding Codec (Header, XOR-MAPPED-ADDRESS,
//    MESSAGE-INTEGRITY HMAC-SHA1, FINGERPRINT CRC-32 XOR 0x5354554E)
// ============================================================================

fn stun_append_attr(buf: &mut [u8], pos: usize, atype: u16, val: &[u8], vlen: usize) -> usize {
  let pad: usize = (4usize - (vlen & 3usize)) & 3usize
  if pos + 4usize + vlen + pad > buf.len { return 0usize }
  write_u16_be(buf, pos, atype)
  write_u16_be(buf, pos + 2usize, vlen as u16)
  copy_bytes(buf, pos + 4usize, val, 0usize, vlen)
  if pad > 0usize { zero_bytes(buf, pos + 4usize + vlen, pad) }
  pos + 4usize + vlen + pad
}

fn stun_finalize_pre(buf: &mut [u8], pos: usize, st_io: &[u32]) -> usize
  requires st_io.len() >= 10usize
{
  // Append MESSAGE-INTEGRITY (24B) + FINGERPRINT (8B)
  if pos < 20usize { return 0usize }
  if pos > buf.len() { return 0usize }
  if pos + 32usize > buf.len() { return 0usize }
  region sr {
    // Header length for HMAC-SHA1 includes MESSAGE-INTEGRITY (24B), excludes FINGERPRINT
    let mi_mlen: u16 = ((pos - 20usize) + 24usize) as u16
    write_u16_be(buf, 2usize, mi_mlen)
    let mut mac = alloc<u8>(20usize) in sr
    let mut empty = alloc<u8>(1usize) in sr
    hmac_sha1_two_pre(st_io, buf, pos, empty, 0usize, mac)
    write_u16_be(buf, pos, ATTR_MESSAGE_INTEGRITY)
    write_u16_be(buf, pos + 2usize, 20u16)
    copy_bytes(buf, pos + 4usize, mac, 0usize, 20usize)
    let p2: usize = pos + 24usize
    if p2 > buf.len() { return 0usize }

    // Header length for FINGERPRINT includes FINGERPRINT (8B)
    let fp_mlen: u16 = ((p2 - 20usize) + 8usize) as u16
    write_u16_be(buf, 2usize, fp_mlen)
    let fp: u32 = crc32_ieee_slice(buf, p2) ^ STUN_FP_XOR
    write_u16_be(buf, p2, ATTR_FINGERPRINT)
    write_u16_be(buf, p2 + 2usize, 4u16)
    write_u32_be(buf, p2 + 4usize, fp)
    p2 + 8usize
  }
}

fn stun_finalize(buf: &mut [u8], pos: usize, key: &[u8], klen: usize) -> usize {
  if key.len() < klen { return 0usize }
  region sr {
    let mut st_io = alloc<u32>(10usize) in sr
    hmac_sha1_prepare(key, klen, st_io)
    stun_finalize_pre(buf, pos, st_io)
  }
}

fn stun_build_binding_req_pre(
  out: &mut [u8],
  txn12: &[u8],
  user: &[u8],
  ulen: usize,
  prio: u32,
  tiebreaker: u64,
  use_cand: bool,
  st_io: &[u32]
) -> usize
  requires st_io.len() >= 10usize
{
  if out.len() < 128usize { return 0usize }
  if txn12.len() < 12usize { return 0usize }
  region sr {
    write_u16_be(out, 0usize, STUN_BINDING_REQ)
    write_u16_be(out, 2usize, 0u16)
    write_u32_be(out, 4usize, STUN_MAGIC)
    copy_bytes(out, 8usize, txn12, 0usize, 12usize)
    let mut p: usize = 20usize
    p = stun_append_attr(out, p, ATTR_USERNAME, user, ulen)
    let mut pbuf = alloc<u8>(4usize) in sr
    write_u32_be_4(pbuf, prio)
    p = stun_append_attr(out, p, ATTR_PRIORITY, pbuf, 4usize)
    let mut tbuf = alloc<u8>(8usize) in sr
    write_u64_be(tbuf, 0usize, tiebreaker)
    p = stun_append_attr(out, p, ATTR_ICE_CONTROLLING, tbuf, 8usize)
    if use_cand {
      let mut empty = alloc<u8>(1usize) in sr
      p = stun_append_attr(out, p, ATTR_USE_CANDIDATE, empty, 0usize)
    }
    stun_finalize_pre(out, p, st_io)
  }
}

fn stun_build_binding_req(
  out: &mut [u8],
  txn12: &[u8],
  user: &[u8],
  ulen: usize,
  prio: u32,
  tiebreaker: u64,
  use_cand: bool,
  key: &[u8],
  klen: usize
) -> usize {
  if key.len() < klen { return 0usize }
  region sr {
    let mut st_io = alloc<u32>(10usize) in sr
    hmac_sha1_prepare(key, klen, st_io)
    stun_build_binding_req_pre(out, txn12, user, ulen, prio, tiebreaker, use_cand, st_io)
  }
}

fn stun_build_binding_resp_pre(
  out: &mut [u8],
  txn12: &[u8],
  family: u8,
  port: u16,
  addr16: &[u8],
  st_io: &[u32]
) -> usize
  requires st_io.len() >= 10usize
{
  if out.len() < 128usize { return 0usize }
  if txn12.len() < 12usize { return 0usize }
  if addr16.len() < 16usize { return 0usize }
  region sr {
    write_u16_be(out, 0usize, STUN_BINDING_RESP)
    write_u16_be(out, 2usize, 0u16)
    write_u32_be(out, 4usize, STUN_MAGIC)
    copy_bytes(out, 8usize, txn12, 0usize, 12usize)
    let mut xma = alloc<u8>(20usize) in sr
    xma[0usize] = 0u8
    xma[1usize] = family
    let xport: u16 = port ^ 0x2112u16
    xma[2usize] = ((xport >> 8u16) & 255u16) as u8
    xma[3usize] = (xport & 255u16) as u8
    let xlen: usize = if family == 1u8 {
      let ip4: u32 = read_u32_be(addr16, 0usize) ^ STUN_MAGIC
      xma[4usize] = ((ip4 >> 24u32) & 255u32) as u8
      xma[5usize] = ((ip4 >> 16u32) & 255u32) as u8
      xma[6usize] = ((ip4 >> 8u32) & 255u32) as u8
      xma[7usize] = (ip4 & 255u32) as u8
      8usize
    } else {
      let m0 = [0x21u8, 0x12u8, 0xA4u8, 0x42u8]
      for i in 0usize..4usize { xma[4usize + i] = addr16[i] ^ m0[i] }
      for i in 0usize..12usize { xma[8usize + i] = addr16[4usize + i] ^ txn12[i] }
      20usize
    }
    let p: usize = stun_append_attr(out, 20usize, ATTR_XOR_MAPPED_ADDR, xma, xlen)
    stun_finalize_pre(out, p, st_io)
  }
}

fn stun_build_binding_resp(
  out: &mut [u8],
  txn12: &[u8],
  family: u8,
  port: u16,
  addr16: &[u8],
  key: &[u8],
  klen: usize
) -> usize {
  if key.len() < klen { return 0usize }
  region sr {
    let mut st_io = alloc<u32>(10usize) in sr
    hmac_sha1_prepare(key, klen, st_io)
    stun_build_binding_resp_pre(out, txn12, family, port, addr16, st_io)
  }
}

// Verify RFC 8489 STUN packet strictly.
// out_info: [0]=msg_type, [1]=prio, [2]=use_cand, [3]=xma_family, [4]=xma_port, [5]=xma_addr_hash
fn stun_verify_pre(pkt: &[u8], plen: usize, st_io: &[u32], out_info: &mut [u64]) -> i32
  requires st_io.len() >= 10usize
{
  if plen < 20usize { return ERR_TRUNCATED }
  if plen > pkt.len() { return ERR_TRUNCATED }
  if out_info.len() < 6usize { return ERR_TRUNCATED }
  let mtype: u16 = read_u16_be(pkt, 0usize)
  if (mtype & 0xC000u16) != 0u16 { return ERR_STUN_TLV }
  let mlen: usize = read_u16_be(pkt, 2usize) as usize
  if (mlen & 3usize) != 0usize { return ERR_STUN_TLV }
  if 20usize + mlen != plen { return ERR_TRUNCATED }
  let magic: u32 = read_u32_be(pkt, 4usize)
  if magic != STUN_MAGIC { return ERR_STUN_MAGIC }

  let mut has_mi: bool = false
  let mut has_fp: bool = false
  let mut mi_off: usize = 0usize
  let mut fp_off: usize = 0usize
  let mut prio: u64 = 0u64
  let mut use_cand: u64 = 0u64
  let mut xfam: u64 = 0u64
  let mut xport: u64 = 0u64
  let mut xhash: u64 = FNV_OFFSET

  let mut pos: usize = 20usize
  while pos < plen {
    if has_fp { return ERR_STUN_FINGERPRINT }
    if pos + 4usize > plen { return ERR_STUN_TLV }
    let atype: u16 = read_u16_be(pkt, pos)
    let alen: usize = read_u16_be(pkt, pos + 2usize) as usize
    let pad: usize = (4usize - (alen & 3usize)) & 3usize
    if pos + 4usize + alen + pad > plen { return ERR_STUN_TLV }
    let voff: usize = pos + 4usize

    if atype == ATTR_PRIORITY {
      if alen != 4usize { return ERR_STUN_TLV }
      prio = read_u32_be(pkt, voff) as u64
    } else if atype == ATTR_USE_CANDIDATE {
      if alen != 0usize { return ERR_STUN_TLV }
      use_cand = 1u64
    } else if atype == ATTR_XOR_MAPPED_ADDR {
      let voff1: usize = voff + 1usize
      if alen < 8usize || voff >= pkt.len() || voff1 >= pkt.len() { return ERR_STUN_TLV }
      if pkt[voff] != 0u8 { return ERR_STUN_TLV }
      let fam: u8 = pkt[voff1]
      let xp: u16 = read_u16_be(pkt, voff + 2usize) ^ 0x2112u16
      xfam = fam as u64
      xport = xp as u64
      if fam == 1u8 {
        if alen != 8usize { return ERR_STUN_TLV }
        let ip4: u32 = read_u32_be(pkt, voff + 4usize) ^ STUN_MAGIC
        xhash = fnv1a_u64(xhash, ip4 as u64)
      } else if fam == 2u8 {
        if alen != 20usize { return ERR_STUN_TLV }
        let mut ip6 = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
        for i in 0usize..4usize {
          let pa: usize = voff + 4usize + i
          let pb: usize = 4usize + i
          if pa < pkt.len() && pb < pkt.len() {
            ip6[i] = pkt[pa] ^ pkt[pb]
          }
        }
        for i in 0usize..12usize {
          let pa: usize = voff + 8usize + i
          let pb: usize = 8usize + i
          let di: usize = 4usize + i
          if pa < pkt.len() && pb < pkt.len() && di < 16usize {
            ip6[di] = pkt[pa] ^ pkt[pb]
          }
        }
        let mut h6: u64 = xhash
        for i in 0usize..16usize {
          h6 = h6 ^ (ip6[i] as u64)
          h6 = wrapping_mul(h6, FNV_PRIME)
        }
        xhash = h6
      } else {
        return ERR_STUN_TLV
      }
    } else if atype == ATTR_MESSAGE_INTEGRITY {
      if alen != 20usize { return ERR_STUN_INTEGRITY }
      has_mi = true
      mi_off = pos
    } else if atype == ATTR_FINGERPRINT {
      if alen != 4usize { return ERR_STUN_FINGERPRINT }
      has_fp = true
      fp_off = pos
    }
    pos = pos + 4usize + alen + pad
  }

  if !has_mi { return ERR_STUN_INTEGRITY }
  if !has_fp { return ERR_STUN_FINGERPRINT }
  if fp_off > pkt.len() { return ERR_STUN_FINGERPRINT }
  if mi_off < 20usize { return ERR_STUN_INTEGRITY }
  if mi_off > pkt.len() { return ERR_STUN_INTEGRITY }

  region vr {
    // Verify FINGERPRINT CRC-32 XOR 0x5354554E
    let got_fp: u32 = read_u32_be(pkt, fp_off + 4usize)
    let exp_fp: u32 = crc32_ieee_slice(pkt, fp_off) ^ STUN_FP_XOR
    if got_fp != exp_fp { return ERR_STUN_FINGERPRINT }

    // Verify MESSAGE-INTEGRITY HMAC-SHA1 over header (with adjusted length) + body up to mi_off
    let mut hdr20 = alloc<u8>(20usize) in vr
    copy_slice(hdr20, pkt, 20usize)
    let mi_mlen: u16 = ((mi_off - 20usize) + 24usize) as u16
    hdr20[2usize] = ((mi_mlen >> 8u16) & 255u16) as u8
    hdr20[3usize] = (mi_mlen & 255u16) as u8
    let body_len: usize = mi_off - 20usize
    let mut body = alloc<u8>(body_len) in vr
    for i in 0usize..body_len {
      let bi: usize = 20usize + i
      if bi < pkt.len() { body[i] = pkt[bi] }
    }
    let mut exp_mac = alloc<u8>(20usize) in vr
    hmac_sha1_two_pre(st_io, hdr20, 20usize, body, body_len, exp_mac)
    if !ct_bytes_eq(exp_mac, 0usize, pkt, mi_off + 4usize, 20usize) {
      return ERR_STUN_INTEGRITY
    }

    out_info[0usize] = mtype as u64
    out_info[1usize] = prio
    out_info[2usize] = use_cand
    out_info[3usize] = xfam
    out_info[4usize] = xport
    out_info[5usize] = xhash
    ICE_OK
  }
}

fn stun_verify(pkt: &[u8], plen: usize, key: &[u8], klen: usize, out_info: &mut [u64]) -> i32 {
  if key.len() < klen { return ERR_STUN_INTEGRITY }
  region vr {
    let mut st_io = alloc<u32>(10usize) in vr
    hmac_sha1_prepare(key, klen, st_io)
    stun_verify_pre(pkt, plen, st_io, out_info)
  }
}

// ============================================================================
// 5. RFC 8445 ICE Candidate Priority, Pair Sorting & Connectivity State Machine
// ============================================================================

fn ice_calc_priority(type_pref: u32, local_pref: u32, comp_id: u32) -> i64 {
  if type_pref > 126u32 || local_pref > 65535u32 || comp_id == 0u32 || comp_id > 256u32 {
    return -1i64
  }
  let p: u64 = ((type_pref as u64) << 24u64) | ((local_pref as u64) << 8u64) | ((256u32 - comp_id) as u64)
  p as i64
}

fn ice_pair_priority(g: u32, d: u32) -> u64 {
  let g64: u64 = g as u64
  let d64: u64 = d as u64
  let mn: u64 = if g64 < d64 { g64 } else { d64 }
  let mx: u64 = if g64 > d64 { g64 } else { d64 }
  let bonus: u64 = if g64 > d64 { 1u64 } else { 0u64 }
  (mn << 32u64) + 2u64 * mx + bonus
}

fn ice_type_pref(ctype: u8) -> u32 {
  if ctype == CAND_HOST { return 126u32 }
  if ctype == CAND_PRFLX { return 110u32 }
  if ctype == CAND_SRFLX { return 100u32 }
  if ctype == CAND_RELAY { return 0u32 }
  255u32
}

// Candidate packed layout: 24 bytes each:
// [0]=ctype(0..3), [1]=family(1=v4,2=v6), [2]=comp_id(1..256 -> u8 1..255), [3]=foundation
// [4..5]=port_be, [6..7]=local_pref_be, [8..23]=addr16
fn ice_validate_cand(cbuf: &[u8], off: usize, out_prio: &mut [u32]) -> i32 {
  if off + 24usize > cbuf.len || out_prio.len < 1usize { return ERR_TRUNCATED }
  let ctype: u8 = cbuf[off]
  let fam: u8 = cbuf[off + 1usize]
  let comp: u32 = cbuf[off + 2usize] as u32
  let port: u16 = read_u16_be(cbuf, off + 4usize)
  let lpref: u32 = read_u16_be(cbuf, off + 6usize) as u32
  let tpref: u32 = ice_type_pref(ctype)
  if tpref > 126u32 || (fam != 1u8 && fam != 2u8) || port == 0u16 {
    return ERR_ICE_CANDIDATE
  }
  let p: i64 = ice_calc_priority(tpref, lpref, comp)
  if p < 0i64 { return ERR_ICE_CANDIDATE }
  out_prio[0usize] = p as u32
  ICE_OK
}

// Form pairs, sort descending by pair_priority, run deterministic connectivity
// check state machine (FROZEN -> WAITING -> IN_PROGRESS -> SUCCEEDED/FAILED).
// Returns nominated pair index in out_stats[0], succeeded count in [1],
// failed count in [2], top pair_priority in [3], digest in [4].
fn ice_run_matrix(
  lcands: &[u8], n_loc: usize,
  rcands: &[u8], n_rem: usize,
  controlling: bool,
  out_stats: &mut [u64]
) -> i32 {
  if n_loc == 0usize || n_loc > 8usize || n_rem == 0usize || n_rem > 8usize || out_stats.len < 5usize {
    return ERR_ICE_CANDIDATE
  }
  region ir {
    let mut lprio = alloc<u32>(8usize) in ir
    let mut rprio = alloc<u32>(8usize) in ir
    let mut pt = [0u32]
    for i in 0usize..n_loc {
      let rc: i32 = ice_validate_cand(lcands, i * 24usize, &mut pt[0usize..1usize])
      if rc != ICE_OK { return rc }
      lprio[i] = pt[0usize]
    }
    for j in 0usize..n_rem {
      let rc: i32 = ice_validate_cand(rcands, j * 24usize, &mut pt[0usize..1usize])
      if rc != ICE_OK { return rc }
      rprio[j] = pt[0usize]
    }

    let mut p_prio = alloc<u64>(64usize) in ir
    let mut p_loc = alloc<usize>(64usize) in ir
    let mut p_rem = alloc<usize>(64usize) in ir
    let mut p_fnd = alloc<u16>(64usize) in ir
    let mut p_state = alloc<u8>(64usize) in ir
    let mut n_pairs: usize = 0usize

    for i in 0usize..n_loc {
      let lo: usize = i * 24usize
      let lo1: usize = lo + 1usize
      let lo2: usize = lo + 2usize
      let lo3: usize = lo + 3usize
      if lo1 >= lcands.len() || lo2 >= lcands.len() || lo3 >= lcands.len() { return ERR_ICE_CANDIDATE }
      let lfam: u8 = lcands[lo1]
      let lcomp: u8 = lcands[lo2]
      let lfnd: u8 = lcands[lo3]
      for j in 0usize..n_rem {
        let ro: usize = j * 24usize
        let ro1: usize = ro + 1usize
        let ro2: usize = ro + 2usize
        let ro3: usize = ro + 3usize
        if ro1 >= rcands.len() || ro2 >= rcands.len() || ro3 >= rcands.len() { return ERR_ICE_CANDIDATE }
        if rcands[ro1] == lfam && rcands[ro2] == lcomp {
          if n_pairs >= 64usize { return ERR_ICE_CANDIDATE }
          let g: u32 = if controlling { lprio[i] } else { rprio[j] }
          let d: u32 = if controlling { rprio[j] } else { lprio[i] }
          p_prio[n_pairs] = ice_pair_priority(g, d)
          p_loc[n_pairs] = i
          p_rem[n_pairs] = j
          p_fnd[n_pairs] = ((lfnd as u16) << 8u16) | (rcands[ro3] as u16)
          p_state[n_pairs] = PAIR_FROZEN
          n_pairs = n_pairs + 1usize
        }
      }
    }
    if n_pairs == 0usize { return ERR_ICE_CANDIDATE }

    for i in 1usize..n_pairs {
      if i >= 64usize { return ERR_ICE_CANDIDATE }
      let kp: u64 = p_prio[i]
      let kl: usize = p_loc[i]
      let kr: usize = p_rem[i]
      let kf: u16 = p_fnd[i]
      let mut j: usize = i
      while j > 0usize {
        let jm1: usize = j - 1usize
        if jm1 >= 64usize || j >= 64usize { break }
        if p_prio[jm1] >= kp { break }
        p_prio[j] = p_prio[jm1]
        p_loc[j] = p_loc[jm1]
        p_rem[j] = p_rem[jm1]
        p_fnd[j] = p_fnd[jm1]
        j = jm1
      }
      if j < 64usize {
        p_prio[j] = kp
        p_loc[j] = kl
        p_rem[j] = kr
        p_fnd[j] = kf
      }
    }

    for i in 0usize..n_pairs {
      if i >= 64usize { break }
      let mut seen: bool = false
      let fi: u16 = p_fnd[i]
      for k in 0usize..i {
        if k < 64usize {
          if p_fnd[k] == fi { seen = true }
        }
      }
      if !seen { p_state[i] = PAIR_WAITING }
    }

    let mut nom_idx: usize = 999usize
    let mut succ: u64 = 0u64
    let mut fail: u64 = 0u64
    let mut h: u64 = FNV_OFFSET

    for i in 0usize..n_pairs {
      if i >= 64usize { break }
      if p_state[i] == PAIR_FROZEN { p_state[i] = PAIR_WAITING }
      p_state[i] = PAIR_IN_PROGRESS
      let li: usize = p_loc[i] * 24usize
      let ri: usize = p_rem[i] * 24usize
      if li >= lcands.len() || ri >= rcands.len() { return ERR_ICE_CANDIDATE }
      let ltype: u8 = lcands[li]
      let rtype: u8 = rcands[ri]
      let reachable: bool = !(ltype == CAND_HOST && rtype == CAND_HOST)
      if reachable {
        p_state[i] = PAIR_SUCCEEDED
        succ = succ + 1u64
        if nom_idx == 999usize { nom_idx = i }
        let fi: u16 = p_fnd[i]
        for k in (i + 1usize)..n_pairs {
          if k < 64usize {
            if p_fnd[k] == fi && p_state[k] == PAIR_FROZEN {
              p_state[k] = PAIR_WAITING
            }
          }
        }
      } else {
        p_state[i] = PAIR_FAILED
        fail = fail + 1u64
      }
      h = fnv1a_u64(h, p_prio[i])
      h = fnv1a_u64(h, p_state[i] as u64)
    }

    if nom_idx == 999usize || nom_idx >= 64usize { return ERR_ICE_CANDIDATE }
    out_stats[0usize] = nom_idx as u64
    out_stats[1usize] = succ
    out_stats[2usize] = fail
    out_stats[3usize] = p_prio[nom_idx]
    out_stats[4usize] = h
    ICE_OK
  }
}

// ============================================================================
// 6. RFC 3711 SRTP / SRTCP (KDF, 48-bit ROC Index, 64-Packet Anti-Replay,
//    AES-128-CTR Encryption, HMAC-SHA1-80 Authentication)
// ============================================================================

// RFC 3711 Section 4.3.1 KDF: AES-128-CTR with IV = ((label<<48) XOR master_salt) << 16
fn srtp_kdf_derive(
  mkey_rk: &[u8],
  msalt14: &[u8],
  label: u8,
  out: &mut [u8],
  out_len: usize
) -> ()
  requires mkey_rk.len() >= 176usize && msalt14.len() >= 14usize && out.len() >= out_len
{
  let mut iv = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
  for i in 0usize..14usize { iv[i] = msalt14[i] }
  iv[7usize] = iv[7usize] ^ label
  iv[14usize] = 0u8
  iv[15usize] = 0u8
  zero_slice(out, out_len)
  let iv_s: &[u8] = &iv[0usize..16usize]
  if iv_s.len() < 16usize { return }
  aes128_ctr_xor(mkey_rk, iv_s, out, out_len)
}

// RFC 3711 Appendix A 48-bit packet index estimation
fn srtp_estimate_index(roc: u32, s_l: u16, seq: u16, out_v: &mut [u32]) -> u64
  requires out_v.len() >= 1usize
{
  let mut v: u32 = roc
  if s_l < 32768u16 {
    if seq > s_l && (seq - s_l) > 32768u16 {
      if roc > 0u32 { v = roc - 1u32 }
    }
  } else {
    if s_l > seq && (s_l - seq) > 32768u16 {
      v = roc + 1u32
    }
  }
  out_v[0usize] = v
  ((v as u64) << 16u64) | (seq as u64)
}

// 64-packet anti-replay window check (read-only before auth)
// win: [0]=initialized(0/1), [1]=max_idx, [2]=mask64
fn replay_check(win: &[u64], idx: u64) -> bool
  requires win.len() >= 3usize
{
  if win[0usize] == 0u64 { return true }
  let top: u64 = win[1usize]
  if idx > top { return true }
  let delta: u64 = top - idx
  if delta >= 64u64 { return false }
  ((win[2usize] >> delta) & 1u64) == 0u64
}

fn replay_update(win: &mut [u64], idx: u64) -> ()
  requires win.len() >= 3usize
{
  if win[0usize] == 0u64 {
    win[0usize] = 1u64
    win[1usize] = idx
    win[2usize] = 1u64
    return
  }
  let top: u64 = win[1usize]
  if idx > top {
    let shift: u64 = idx - top
    if shift >= 64u64 {
      win[2usize] = 1u64
    } else {
      win[2usize] = (win[2usize] << shift) | 1u64
    }
    win[1usize] = idx
  } else {
    let delta: u64 = top - idx
    if delta < 64u64 {
      win[2usize] = win[2usize] | (1u64 << delta)
    }
  }
}

fn srtp_build_iv(salt14: &[u8], ssrc: u32, idx48: u64, iv: &mut [u8]) -> ()
  requires salt14.len() >= 14usize && iv.len() >= 16usize
{
  for i in 0usize..14usize { iv[i] = salt14[i] }
  iv[14usize] = 0u8
  iv[15usize] = 0u8
  iv[4usize] = iv[4usize] ^ (((ssrc >> 24u32) & 255u32) as u8)
  iv[5usize] = iv[5usize] ^ (((ssrc >> 16u32) & 255u32) as u8)
  iv[6usize] = iv[6usize] ^ (((ssrc >> 8u32) & 255u32) as u8)
  iv[7usize] = iv[7usize] ^ ((ssrc & 255u32) as u8)
  iv[8usize] = iv[8usize] ^ (((idx48 >> 40u64) & 255u64) as u8)
  iv[9usize] = iv[9usize] ^ (((idx48 >> 32u64) & 255u64) as u8)
  iv[10usize] = iv[10usize] ^ (((idx48 >> 24u64) & 255u64) as u8)
  iv[11usize] = iv[11usize] ^ (((idx48 >> 16u64) & 255u64) as u8)
  iv[12usize] = iv[12usize] ^ (((idx48 >> 8u64) & 255u64) as u8)
  iv[13usize] = iv[13usize] ^ ((idx48 & 255u64) as u8)
}

fn srtp_protect_pre(
  enc_rk: &[u8], auth_st: &[u32], salt14: &[u8],
  roc: u32, rtp: &[u8], rlen: usize, out: &mut [u8]
) -> usize
  requires auth_st.len() >= 10usize
{
  if rlen < 12usize { return 0usize }
  if rlen > out.len() { return 0usize }
  if rlen + 10usize > out.len() { return 0usize }
  if rlen > rtp.len() { return 0usize }
  if enc_rk.len() < 176usize { return 0usize }
  if salt14.len() < 14usize { return 0usize }
  region sr {
    copy_slice(out, rtp, rlen)
    let seq: u16 = read_u16_be(out, 2usize)
    let ssrc: u32 = read_u32_be(out, 8usize)
    let idx48: u64 = ((roc as u64) << 16u64) | (seq as u64)
    let mut iv = alloc<u8>(16usize) in sr
    srtp_build_iv(salt14, ssrc, idx48, iv)
    let pay_len: usize = rlen - 12usize
    let mut pay = alloc<u8>(pay_len) in sr
    for i in 0usize..pay_len {
      let oi: usize = 12usize + i
      if oi < out.len() { pay[i] = out[oi] }
    }
    aes128_ctr_xor(enc_rk, iv, pay, pay_len)
    for i in 0usize..pay_len {
      let oi: usize = 12usize + i
      if oi < out.len() { out[oi] = pay[i] }
    }
    let mut roc_be = alloc<u8>(4usize) in sr
    write_u32_be_4(roc_be, roc)
    let mut mac = alloc<u8>(20usize) in sr
    hmac_sha1_two_pre(auth_st, out, rlen, roc_be, 4usize, mac)
    copy_bytes(out, rlen, mac, 0usize, 10usize)
    rlen + 10usize
  }
}

fn srtp_protect(
  enc_rk: &[u8], auth_key: &[u8], salt14: &[u8],
  roc: u32, rtp: &[u8], rlen: usize, out: &mut [u8]
) -> usize {
  if auth_key.len() < 20usize { return 0usize }
  region sr {
    let mut auth_st = alloc<u32>(10usize) in sr
    hmac_sha1_prepare(auth_key, 20usize, auth_st)
    srtp_protect_pre(enc_rk, auth_st, salt14, roc, rtp, rlen, out)
  }
}

// rx_state: [0]=roc, [1]=s_l, [2]=win_init, [3]=win_max, [4]=win_mask
fn srtp_unprotect_pre(
  enc_rk: &[u8], auth_st: &[u32], salt14: &[u8],
  rx_state: &mut [u64],
  pkt: &[u8], plen: usize,
  out_pt: &mut [u8]
) -> i32
  requires auth_st.len() >= 10usize
{
  if plen < 22usize { return ERR_SRTP_FORMAT }
  if plen > pkt.len() { return ERR_SRTP_FORMAT }
  if out_pt.len() < plen - 10usize { return ERR_SRTP_FORMAT }
  if rx_state.len() < 5usize { return ERR_SRTP_FORMAT }
  if (pkt[0usize] >> 6u8) != 2u8 { return ERR_SRTP_FORMAT }
  if enc_rk.len() < 176usize { return ERR_SRTP_FORMAT }
  if salt14.len() < 14usize { return ERR_SRTP_FORMAT }

  region sr {
    let body_len: usize = plen - 10usize
    if body_len > pkt.len() { return ERR_SRTP_FORMAT }
    if body_len > out_pt.len() { return ERR_SRTP_FORMAT }
    let seq: u16 = read_u16_be(pkt, 2usize)
    let ssrc: u32 = read_u32_be(pkt, 8usize)
    let cur_roc: u32 = rx_state[0usize] as u32
    let cur_sl: u16 = rx_state[1usize] as u16
    let mut est_v = alloc<u32>(1usize) in sr
    let idx48: u64 = if rx_state[2usize] == 0u64 {
      est_v[0usize] = cur_roc
      ((cur_roc as u64) << 16u64) | (seq as u64)
    } else {
      srtp_estimate_index(cur_roc, cur_sl, seq, est_v)
    }

    let mut rx_w = alloc<u64>(3usize) in sr
    rx_w[0usize] = rx_state[2usize]
    rx_w[1usize] = rx_state[3usize]
    rx_w[2usize] = rx_state[4usize]
    if !replay_check(rx_w, idx48) {
      return ERR_SRTP_REPLAY
    }

    let mut roc_be = alloc<u8>(4usize) in sr
    write_u32_be_4(roc_be, est_v[0usize])
    let mut mac = alloc<u8>(20usize) in sr
    hmac_sha1_two_pre(auth_st, pkt, body_len, roc_be, 4usize, mac)
    if !ct_bytes_eq(mac, 0usize, pkt, body_len, 10usize) {
      return ERR_SRTP_AUTH
    }

    let prev_top: u64 = rx_state[3usize]
    let was_init: bool = rx_state[2usize] != 0u64
    replay_update(rx_w, idx48)
    rx_state[2usize] = rx_w[0usize]
    rx_state[3usize] = rx_w[1usize]
    rx_state[4usize] = rx_w[2usize]
    if !was_init || idx48 > prev_top {
      rx_state[0usize] = est_v[0usize] as u64
      rx_state[1usize] = seq as u64
    }

    copy_slice(out_pt, pkt, body_len)
    let mut iv = alloc<u8>(16usize) in sr
    srtp_build_iv(salt14, ssrc, idx48, iv)
    let pay_len: usize = body_len - 12usize
    let mut pay = alloc<u8>(pay_len) in sr
    for i in 0usize..pay_len {
      let oi: usize = 12usize + i
      if oi < out_pt.len() { pay[i] = out_pt[oi] }
    }
    aes128_ctr_xor(enc_rk, iv, pay, pay_len)
    for i in 0usize..pay_len {
      let oi: usize = 12usize + i
      if oi < out_pt.len() { out_pt[oi] = pay[i] }
    }
    ICE_OK
  }
}

fn srtp_unprotect(
  enc_rk: &[u8], auth_key: &[u8], salt14: &[u8],
  rx_state: &mut [u64],
  pkt: &[u8], plen: usize,
  out_pt: &mut [u8]
) -> i32 {
  if auth_key.len() < 20usize { return ERR_SRTP_FORMAT }
  region sr {
    let mut auth_st = alloc<u32>(10usize) in sr
    hmac_sha1_prepare(auth_key, 20usize, auth_st)
    srtp_unprotect_pre(enc_rk, auth_st, salt14, rx_state, pkt, plen, out_pt)
  }
}

fn srtcp_protect_pre(
  enc_rk: &[u8], auth_st: &[u32], salt14: &[u8],
  idx31: u32, rtcp: &[u8], rlen: usize, out: &mut [u8]
) -> usize
  requires auth_st.len() >= 10usize
{
  if rlen < 8usize { return 0usize }
  if rlen > out.len() { return 0usize }
  if rlen + 14usize > out.len() { return 0usize }
  if rlen > rtcp.len() { return 0usize }
  if enc_rk.len() < 176usize { return 0usize }
  if salt14.len() < 14usize { return 0usize }
  region sr {
    copy_slice(out, rtcp, rlen)
    let ssrc: u32 = read_u32_be(out, 4usize)
    let idx_clean: u32 = idx31 & 0x7FFFFFFFu32
    let mut iv = alloc<u8>(16usize) in sr
    srtp_build_iv(salt14, ssrc, idx_clean as u64, iv)
    let pay_len: usize = rlen - 8usize
    let mut pay = alloc<u8>(pay_len) in sr
    for i in 0usize..pay_len {
      let oi: usize = 8usize + i
      if oi < out.len() { pay[i] = out[oi] }
    }
    aes128_ctr_xor(enc_rk, iv, pay, pay_len)
    for i in 0usize..pay_len {
      let oi: usize = 8usize + i
      if oi < out.len() { out[oi] = pay[i] }
    }
    write_u32_be(out, rlen, 0x80000000u32 | idx_clean)
    let auth_len: usize = rlen + 4usize
    if auth_len > out.len() { return 0usize }
    let mut mac = alloc<u8>(20usize) in sr
    let mut empty = alloc<u8>(1usize) in sr
    hmac_sha1_two_pre(auth_st, out, auth_len, empty, 0usize, mac)
    copy_bytes(out, auth_len, mac, 0usize, 10usize)
    auth_len + 10usize
  }
}

fn srtcp_protect(
  enc_rk: &[u8], auth_key: &[u8], salt14: &[u8],
  idx31: u32, rtcp: &[u8], rlen: usize, out: &mut [u8]
) -> usize {
  if auth_key.len() < 20usize { return 0usize }
  region sr {
    let mut auth_st = alloc<u32>(10usize) in sr
    hmac_sha1_prepare(auth_key, 20usize, auth_st)
    srtcp_protect_pre(enc_rk, auth_st, salt14, idx31, rtcp, rlen, out)
  }
}

fn srtcp_unprotect_pre(
  enc_rk: &[u8], auth_st: &[u32], salt14: &[u8],
  rtcp_win: &mut [u64],
  pkt: &[u8], plen: usize,
  out_pt: &mut [u8]
) -> i32
  requires auth_st.len() >= 10usize
{
  if plen < 22usize { return ERR_SRTP_FORMAT }
  if plen > pkt.len() { return ERR_SRTP_FORMAT }
  if out_pt.len() < plen - 14usize { return ERR_SRTP_FORMAT }
  if rtcp_win.len() < 3usize { return ERR_SRTP_FORMAT }
  if (pkt[0usize] >> 6u8) != 2u8 { return ERR_SRTP_FORMAT }
  if enc_rk.len() < 176usize { return ERR_SRTP_FORMAT }
  if salt14.len() < 14usize { return ERR_SRTP_FORMAT }

  region sr {
    let auth_len: usize = plen - 10usize
    let body_len: usize = auth_len - 4usize
    if auth_len > pkt.len() { return ERR_SRTP_FORMAT }
    if body_len > pkt.len() { return ERR_SRTP_FORMAT }
    if body_len > out_pt.len() { return ERR_SRTP_FORMAT }
    let e_idx: u32 = read_u32_be(pkt, body_len)
    let idx31: u64 = (e_idx & 0x7FFFFFFFu32) as u64
    if !replay_check(rtcp_win, idx31) { return ERR_SRTP_REPLAY }

    let mut mac = alloc<u8>(20usize) in sr
    let mut empty = alloc<u8>(1usize) in sr
    hmac_sha1_two_pre(auth_st, pkt, auth_len, empty, 0usize, mac)
    if !ct_bytes_eq(mac, 0usize, pkt, auth_len, 10usize) {
      return ERR_SRTP_AUTH
    }

    replay_update(rtcp_win, idx31)
    copy_slice(out_pt, pkt, body_len)
    if (e_idx & 0x80000000u32) != 0u32 {
      let ssrc: u32 = read_u32_be(pkt, 4usize)
      let mut iv = alloc<u8>(16usize) in sr
      srtp_build_iv(salt14, ssrc, idx31, iv)
      let pay_len: usize = body_len - 8usize
      let mut pay = alloc<u8>(pay_len) in sr
      for i in 0usize..pay_len {
        let oi: usize = 8usize + i
        if oi < out_pt.len() { pay[i] = out_pt[oi] }
      }
      aes128_ctr_xor(enc_rk, iv, pay, pay_len)
      for i in 0usize..pay_len {
        let oi: usize = 8usize + i
        if oi < out_pt.len() { out_pt[oi] = pay[i] }
      }
    }
    ICE_OK
  }
}

fn srtcp_unprotect(
  enc_rk: &[u8], auth_key: &[u8], salt14: &[u8],
  rtcp_win: &mut [u64],
  pkt: &[u8], plen: usize,
  out_pt: &mut [u8]
) -> i32 {
  if auth_key.len() < 20usize { return ERR_SRTP_FORMAT }
  region sr {
    let mut auth_st = alloc<u32>(10usize) in sr
    hmac_sha1_prepare(auth_key, 20usize, auth_st)
    srtcp_unprotect_pre(enc_rk, auth_st, salt14, rtcp_win, pkt, plen, out_pt)
  }
}

// ============================================================================
// 7. Deterministic WICE v1 Session Builder & Strict Verifier
// ============================================================================

fn fill_seed_bytes(dst: &mut [u8], len: usize, seed: u64, tag: u64) -> ()
  requires dst.len() >= len
{
  let mut st: u64 = seed ^ (wrapping_mul(tag, 0x9E3779B97F4A7C15u64)) ^ 0xA5A55A5AF0F00F0Fu64
  for i in 0usize..len {
    st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
    dst[i] = ((st >> 33u64) & 255u64) as u8
  }
}

fn append_wice_rec(wire: &mut [u8], pos: usize, rtype: u8, data: &[u8], dlen: usize) -> usize {
  if pos + 4usize + dlen > wire.len { return 0usize }
  wire[pos] = rtype
  wire[pos + 1usize] = 0u8
  write_u16_be(wire, pos + 2usize, dlen as u16)
  copy_bytes(wire, pos + 4usize, data, 0usize, dlen)
  pos + 4usize + dlen
}

fn build_demo_session(seed: u64, wire: &mut [u8], out_digest: &mut [u64]) -> usize {
  if wire.len() < 4096usize { return 0usize }
  if out_digest.len() < 1usize { return 0usize }
  region br {
    wire[0usize] = 87u8; wire[1usize] = 73u8; wire[2usize] = 67u8; wire[3usize] = 69u8
    wire[4usize] = 1u8; wire[5usize] = 0u8
    write_u32_be(wire, 6usize, (seed & 0xFFFFFFFFu64) as u32)
    write_u16_be(wire, 10usize, 0u16)
    let mut wp: usize = 12usize
    let mut n_recs: u16 = 0u16

    let mut stun_key = alloc<u8>(24usize) in br
    let mut mkey = alloc<u8>(16usize) in br
    let mut msalt = alloc<u8>(14usize) in br
    fill_seed_bytes(stun_key, 24usize, seed, 1u64)
    fill_seed_bytes(mkey, 16usize, seed, 2u64)
    fill_seed_bytes(msalt, 14usize, seed, 3u64)

    let mut cbuf = alloc<u8>(194usize) in br
    cbuf[0usize] = 4u8
    cbuf[1usize] = 4u8
    let ltypes = [CAND_HOST, CAND_SRFLX, CAND_PRFLX, CAND_RELAY]
    let lfams = [1u8, 1u8, 2u8, 1u8]
    let lfnds = [1u8, 2u8, 3u8, 4u8]
    let lprefs = [65535u16, 65000u16, 64000u16, 32000u16]
    for i in 0usize..4usize {
      let o: usize = 2usize + i * 24usize
      let o1: usize = o + 1usize
      let o2: usize = o + 2usize
      let o3: usize = o + 3usize
      let o8: usize = o + 8usize
      let o9: usize = o + 9usize
      let o10: usize = o + 10usize
      let o11: usize = o + 11usize
      if o11 >= cbuf.len() { return 0usize }
      if o >= cbuf.len() || o1 >= cbuf.len() || o2 >= cbuf.len() || o3 >= cbuf.len() || o8 >= cbuf.len() || o9 >= cbuf.len() || o10 >= cbuf.len() { return 0usize }
      cbuf[o] = ltypes[i]
      cbuf[o1] = lfams[i]
      cbuf[o2] = 1u8
      cbuf[o3] = lfnds[i]
      write_u16_be(cbuf, o + 4usize, (50000u16 + (i as u16) * 10u16 + ((seed & 63u64) as u16)))
      write_u16_be(cbuf, o + 6usize, lprefs[i])
      cbuf[o8] = 192u8; cbuf[o9] = 0u8; cbuf[o10] = 2u8; cbuf[o11] = (10u8 + (i as u8))
      for k in 4usize..16usize {
        let ok: usize = o + 8usize + k
        if ok < cbuf.len() { cbuf[ok] = ((i * 17usize + k) & 255usize) as u8 }
      }
    }
    let rtypes = [CAND_HOST, CAND_SRFLX, CAND_SRFLX, CAND_RELAY]
    let rfams = [1u8, 1u8, 2u8, 1u8]
    let rfnds = [11u8, 12u8, 13u8, 14u8]
    let rprefs = [65500u16, 64800u16, 63900u16, 31000u16]
    for j in 0usize..4usize {
      let o: usize = 2usize + 96usize + j * 24usize
      let o1: usize = o + 1usize
      let o2: usize = o + 2usize
      let o3: usize = o + 3usize
      let o8: usize = o + 8usize
      let o9: usize = o + 9usize
      let o10: usize = o + 10usize
      let o11: usize = o + 11usize
      if o11 >= cbuf.len() { return 0usize }
      if o >= cbuf.len() || o1 >= cbuf.len() || o2 >= cbuf.len() || o3 >= cbuf.len() || o8 >= cbuf.len() || o9 >= cbuf.len() || o10 >= cbuf.len() { return 0usize }
      cbuf[o] = rtypes[j]
      cbuf[o1] = rfams[j]
      cbuf[o2] = 1u8
      cbuf[o3] = rfnds[j]
      write_u16_be(cbuf, o + 4usize, (60000u16 + (j as u16) * 12u16 + ((seed & 31u64) as u16)))
      write_u16_be(cbuf, o + 6usize, rprefs[j])
      cbuf[o8] = 198u8; cbuf[o9] = 51u8; cbuf[o10] = 100u8; cbuf[o11] = (20u8 + (j as u8))
      for k in 4usize..16usize {
        let ok: usize = o + 8usize + k
        if ok < cbuf.len() { cbuf[ok] = ((j * 23usize + k + 5usize) & 255usize) as u8 }
      }
    }
    wp = append_wice_rec(wire, wp, REC_ICE_CANDS, cbuf, 194usize)
    n_recs = n_recs + 1u16

    let mut spkt = alloc<u8>(160usize) in br
    let mut txn = alloc<u8>(12usize) in br
    let mut stun_hmac = alloc<u32>(10usize) in br
    hmac_sha1_prepare(stun_key, 24usize, stun_hmac)
    let mut uname = alloc<u8>(9usize) in br
    uname[0usize] = 112u8; uname[1usize] = 104u8; uname[2usize] = 97u8; uname[3usize] = 115u8
    uname[4usize] = 58u8; uname[5usize] = 105u8; uname[6usize] = 99u8; uname[7usize] = 101u8
    uname[8usize] = 48u8
    let mut addr16 = alloc<u8>(16usize) in br
    for c in 0usize..4usize {
      fill_seed_bytes(txn, 12usize, seed, 10u64 + (c as u64))
      uname[8usize] = (48usize + c) as u8
      let prio: u32 = ice_calc_priority(ice_type_pref(ltypes[c]), lprefs[c] as u32, 1u32) as u32
      let rlen: usize = stun_build_binding_req_pre(
        spkt, txn, uname, 9usize, prio, 0x1122334455667788u64 ^ seed ^ (c as u64),
        c == 1usize, stun_hmac
      )
      wp = append_wice_rec(wire, wp, REC_STUN_REQ, spkt, rlen)
      n_recs = n_recs + 1u16

      let fam: u8 = lfams[c]
      let addr_off: usize = 2usize + c * 24usize + 8usize
      for k in 0usize..16usize {
        let ak: usize = addr_off + k
        if ak < cbuf.len() { addr16[k] = cbuf[ak] }
      }
      let port: u16 = 50000u16 + (c as u16) * 10u16
      let slen: usize = stun_build_binding_resp_pre(
        spkt, txn, fam, port,
        addr16, stun_hmac
      )
      wp = append_wice_rec(wire, wp, REC_STUN_RESP, spkt, slen)
      n_recs = n_recs + 1u16
    }

    let mut mk_rk = alloc<u8>(176usize) in br
    aes128_expand_key(mkey, mk_rk)
    let mut s_ek = alloc<u8>(16usize) in br
    let mut s_ak = alloc<u8>(20usize) in br
    let mut s_sa = alloc<u8>(14usize) in br
    let mut c_ek = alloc<u8>(16usize) in br
    let mut c_ak = alloc<u8>(20usize) in br
    let mut c_sa = alloc<u8>(14usize) in br
    srtp_kdf_derive(mk_rk, msalt, 0u8, s_ek, 16usize)
    srtp_kdf_derive(mk_rk, msalt, 1u8, s_ak, 20usize)
    srtp_kdf_derive(mk_rk, msalt, 2u8, s_sa, 14usize)
    srtp_kdf_derive(mk_rk, msalt, 3u8, c_ek, 16usize)
    srtp_kdf_derive(mk_rk, msalt, 4u8, c_ak, 20usize)
    srtp_kdf_derive(mk_rk, msalt, 5u8, c_sa, 14usize)

    let mut se_rk = alloc<u8>(176usize) in br
    let mut ce_rk = alloc<u8>(176usize) in br
    aes128_expand_key(s_ek, se_rk)
    aes128_expand_key(c_ek, ce_rk)
    let mut s_ak_hmac = alloc<u32>(10usize) in br
    let mut c_ak_hmac = alloc<u32>(10usize) in br
    hmac_sha1_prepare(s_ak, 20usize, s_ak_hmac)
    hmac_sha1_prepare(c_ak, 20usize, c_ak_hmac)

    let seqs = [
      65530u16, 65531u16, 65533u16, 65532u16, 65534u16, 65535u16,
      0u16, 1u16, 3u16, 2u16, 4u16, 5u16, 6u16, 7u16, 8u16, 9u16
    ]
    let rocs = [
      0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
      1u32, 1u32, 1u32, 1u32, 1u32, 1u32, 1u32, 1u32, 1u32, 1u32
    ]
    let ssrc: u32 = 0xCAFE0000u32 | ((seed & 0xFFFFu64) as u32)
    let mut rtp = alloc<u8>(172usize) in br
    let mut rtp_pay = alloc<u8>(160usize) in br
    let mut srtp_out = alloc<u8>(192usize) in br
    for i in 0usize..16usize {
      rtp[0usize] = 0x80u8
      rtp[1usize] = 111u8
      write_u16_be(rtp, 2usize, seqs[i])
      write_u32_be(rtp, 4usize, 48000u32 + (i as u32) * 960u32)
      write_u32_be(rtp, 8usize, ssrc)
      fill_seed_bytes(rtp_pay, 160usize, seed, 100u64 + (i as u64))
      for k in 0usize..160usize { rtp[12usize + k] = rtp_pay[k] }
      let plen: usize = srtp_protect_pre(se_rk, s_ak_hmac, s_sa, rocs[i], rtp, 172usize, srtp_out)
      wp = append_wice_rec(wire, wp, REC_SRTP_PKT, srtp_out, plen)
      n_recs = n_recs + 1u16
    }

    let mut rtcp = alloc<u8>(56usize) in br
    let mut rtcp_pay = alloc<u8>(48usize) in br
    let mut srtcp_out = alloc<u8>(80usize) in br
    for i in 0usize..2usize {
      rtcp[0usize] = 0x80u8
      rtcp[1usize] = 200u8
      write_u16_be(rtcp, 2usize, 13u16)
      write_u32_be(rtcp, 4usize, ssrc)
      fill_seed_bytes(rtcp_pay, 48usize, seed, 200u64 + (i as u64))
      for k in 0usize..48usize { rtcp[8usize + k] = rtcp_pay[k] }
      let clen: usize = srtcp_protect_pre(ce_rk, c_ak_hmac, c_sa, i as u32, rtcp, 56usize, srtcp_out)
      wp = append_wice_rec(wire, wp, REC_SRTCP_PKT, srtcp_out, clen)
      n_recs = n_recs + 1u16
    }

    write_u16_be(wire, 10usize, n_recs)
    out_digest[0usize] = fnv1a_bytes(FNV_OFFSET, wire, 0usize, wp)
    wp
  }
}

// Verify WICE v1 session wire bundle strictly.
// stats: [0]=digest, [1]=stun_pkts, [2]=srtp_pkts, [3]=srtcp_pkts, [4]=ice_succ
fn verify_session_bytes(wire: &[u8], wlen: usize, stats: &mut [u64]) -> i32 {
  if wlen < 12usize || wlen > wire.len || stats.len < 5usize { return ERR_TRUNCATED }
  if wire[0usize] != 87u8 || wire[1usize] != 73u8 || wire[2usize] != 67u8 || wire[3usize] != 69u8 {
    return ERR_BAD_BUNDLE
  }
  if wire[4usize] != 1u8 || wire[5usize] != 0u8 { return ERR_BAD_BUNDLE }
  let seed: u64 = read_u32_be(wire, 6usize) as u64
  let exp_recs: usize = read_u16_be(wire, 10usize) as usize
  if exp_recs == 0usize { return ERR_BAD_BUNDLE }

  region vr {
    let mut stun_key = alloc<u8>(24usize) in vr
    let mut mkey = alloc<u8>(16usize) in vr
    let mut msalt = alloc<u8>(14usize) in vr
    fill_seed_bytes(stun_key, 24usize, seed, 1u64)
    fill_seed_bytes(mkey, 16usize, seed, 2u64)
    fill_seed_bytes(msalt, 14usize, seed, 3u64)

    let mut mk_rk = alloc<u8>(176usize) in vr
    aes128_expand_key(mkey, mk_rk)
    let mut s_ek = alloc<u8>(16usize) in vr
    let mut s_ak = alloc<u8>(20usize) in vr
    let mut s_sa = alloc<u8>(14usize) in vr
    let mut c_ek = alloc<u8>(16usize) in vr
    let mut c_ak = alloc<u8>(20usize) in vr
    let mut c_sa = alloc<u8>(14usize) in vr
    srtp_kdf_derive(mk_rk, msalt, 0u8, s_ek, 16usize)
    srtp_kdf_derive(mk_rk, msalt, 1u8, s_ak, 20usize)
    srtp_kdf_derive(mk_rk, msalt, 2u8, s_sa, 14usize)
    srtp_kdf_derive(mk_rk, msalt, 3u8, c_ek, 16usize)
    srtp_kdf_derive(mk_rk, msalt, 4u8, c_ak, 20usize)
    srtp_kdf_derive(mk_rk, msalt, 5u8, c_sa, 14usize)

    let mut se_rk = alloc<u8>(176usize) in vr
    let mut ce_rk = alloc<u8>(176usize) in vr
    aes128_expand_key(s_ek, se_rk)
    aes128_expand_key(c_ek, ce_rk)
    let mut stun_hmac = alloc<u32>(10usize) in vr
    let mut s_ak_hmac = alloc<u32>(10usize) in vr
    let mut c_ak_hmac = alloc<u32>(10usize) in vr
    hmac_sha1_prepare(stun_key, 24usize, stun_hmac)
    hmac_sha1_prepare(s_ak, 20usize, s_ak_hmac)
    hmac_sha1_prepare(c_ak, 20usize, c_ak_hmac)

    let mut rx_state = alloc<u64>(5usize) in vr
    for i in 0usize..5usize { rx_state[i] = 0u64 }
    let mut rtcp_win = alloc<u64>(3usize) in vr
    for i in 0usize..3usize { rtcp_win[i] = 0u64 }
    let mut pt_buf = alloc<u8>(256usize) in vr
    let mut sinfo = alloc<u64>(6usize) in vr
    let mut istats = alloc<u64>(5usize) in vr

    let mut h: u64 = FNV_OFFSET
    let mut n_stun: u64 = 0u64
    let mut n_srtp: u64 = 0u64
    let mut n_srtcp: u64 = 0u64
    let mut ice_succ: u64 = 0u64

    let mut pos: usize = 12usize
    let mut rec_i: usize = 0usize
    while pos < wlen {
      if pos + 4usize > wlen { return ERR_TRUNCATED }
      if pos >= wire.len() { return ERR_TRUNCATED }
      let rtype: u8 = wire[pos]
      let dlen: usize = read_u16_be(wire, pos + 2usize) as usize
      pos = pos + 4usize
      if pos + dlen > wlen { return ERR_TRUNCATED }

      if rtype == REC_ICE_CANDS {
        if dlen < 2usize { return ERR_TRUNCATED }
        let pos1: usize = pos + 1usize
        if pos >= wire.len() || pos1 >= wire.len() { return ERR_TRUNCATED }
        let nl: usize = wire[pos] as usize
        let nr: usize = wire[pos1] as usize
        if dlen != 2usize + (nl + nr) * 24usize { return ERR_ICE_CANDIDATE }
        let lbytes: usize = nl * 24usize
        let rbytes: usize = nr * 24usize
        let lo: usize = pos + 2usize
        let ro: usize = lo + lbytes
        let mut lbuf = alloc<u8>(lbytes) in vr
        let mut rbuf = alloc<u8>(rbytes) in vr
        for k in 0usize..lbytes {
          let ik: usize = lo + k
          if ik < wire.len() { lbuf[k] = wire[ik] }
        }
        for k in 0usize..rbytes {
          let ik: usize = ro + k
          if ik < wire.len() { rbuf[k] = wire[ik] }
        }
        let rc: i32 = ice_run_matrix(lbuf, nl, rbuf, nr, true, istats)
        if rc != ICE_OK { return rc }
        ice_succ = istats[1usize]
        h = fnv1a_u64(h, istats[3usize])
        h = fnv1a_u64(h, istats[4usize])
      } else if rtype == REC_STUN_REQ || rtype == REC_STUN_RESP {
        let mut pbuf = alloc<u8>(dlen) in vr
        for k in 0usize..dlen {
          let ik: usize = pos + k
          if ik < wire.len() { pbuf[k] = wire[ik] }
        }
        let rc: i32 = stun_verify_pre(pbuf, dlen, stun_hmac, sinfo)
        if rc != ICE_OK { return rc }
        if rtype == REC_STUN_REQ && sinfo[0usize] != (STUN_BINDING_REQ as u64) { return ERR_STUN_TLV }
        if rtype == REC_STUN_RESP && sinfo[0usize] != (STUN_BINDING_RESP as u64) { return ERR_STUN_TLV }
        n_stun = n_stun + 1u64
        h = fnv1a_u64(h, sinfo[0usize])
        h = fnv1a_u64(h, sinfo[1usize] ^ sinfo[4usize] ^ sinfo[5usize])
      } else if rtype == REC_SRTP_PKT {
        if dlen > 256usize || dlen < 10usize { return ERR_SRTP_FORMAT }
        let mut pbuf = alloc<u8>(dlen) in vr
        for k in 0usize..dlen {
          let ik: usize = pos + k
          if ik < wire.len() { pbuf[k] = wire[ik] }
        }
        let rc: i32 = srtp_unprotect_pre(
          se_rk, s_ak_hmac, s_sa, rx_state, pbuf, dlen, pt_buf
        )
        if rc != ICE_OK { return rc }
        n_srtp = n_srtp + 1u64
        let out_n: usize = dlen - 10usize
        if out_n <= pt_buf.len() { h = fnv1a_slice(h, pt_buf, out_n) }
      } else if rtype == REC_SRTCP_PKT {
        if dlen > 256usize || dlen < 14usize { return ERR_SRTP_FORMAT }
        let mut pbuf = alloc<u8>(dlen) in vr
        for k in 0usize..dlen {
          let ik: usize = pos + k
          if ik < wire.len() { pbuf[k] = wire[ik] }
        }
        let rc: i32 = srtcp_unprotect_pre(
          ce_rk, c_ak_hmac, c_sa, rtcp_win, pbuf, dlen, pt_buf
        )
        if rc != ICE_OK { return rc }
        n_srtcp = n_srtcp + 1u64
        let out_n: usize = dlen - 14usize
        if out_n <= pt_buf.len() { h = fnv1a_slice(h, pt_buf, out_n) }
      } else {
        return ERR_BAD_BUNDLE
      }

      pos = pos + dlen
      rec_i = rec_i + 1usize
    }

    if rec_i != exp_recs { return ERR_TRUNCATED }
    stats[0usize] = h
    stats[1usize] = n_stun
    stats[2usize] = n_srtp
    stats[3usize] = n_srtcp
    stats[4usize] = ice_succ
    ICE_OK
  }
}

// ============================================================================
// 8. 20-Case Selftest (Official RFC Vectors + Security Rejections)
// ============================================================================

fn run_selftest(out_digest: &mut [u64]) -> i32 {
  region sr {
    let mut passed: i32 = 0i32
    let mut h: u64 = FNV_OFFSET

    // 1. FIPS 180-4 SHA-1("abc")
    let mut d20 = alloc<u8>(20usize) in sr
    let mut exp20 = alloc<u8>(20usize) in sr
    let mut msg = alloc<u8>(64usize) in sr
    let ml1: usize = fill_str_buf(msg, "abc")
    if ml1 <= msg.len { sha1_buf(msg, ml1, d20) }
    let _ = hex_to_bytes("a9993e364706816aba3e25717850c26c9cd0d89d", exp20)
    if ct_bytes_eq(d20, 0usize, exp20, 0usize, 20usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, d20, 0usize, 20usize)

    // 2. RFC 2202 HMAC-SHA1 TC2 ("Jefe" / "what do ya want for nothing?")
    let mut key = alloc<u8>(32usize) in sr
    let kl2: usize = fill_str_buf(key, "Jefe")
    let ml2: usize = fill_str_buf(msg, "what do ya want for nothing?")
    if kl2 <= key.len && ml2 <= msg.len { hmac_sha1(key, kl2, msg, ml2, d20) }
    let _ = hex_to_bytes("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", exp20)
    if ct_bytes_eq(d20, 0usize, exp20, 0usize, 20usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, d20, 0usize, 20usize)

    // 3. FIPS 197 Appendix C.1 AES-128 block encrypt
    let mut akey = alloc<u8>(16usize) in sr
    let mut apt = alloc<u8>(16usize) in sr
    let mut act = alloc<u8>(16usize) in sr
    let mut aexp = alloc<u8>(16usize) in sr
    let mut ark = alloc<u8>(176usize) in sr
    let _ = hex_to_bytes("000102030405060708090a0b0c0d0e0f", akey)
    let _ = hex_to_bytes("00112233445566778899aabbccddeeff", apt)
    let _ = hex_to_bytes("69c4e0d86a7b0430d8cdb78070b4c55a", aexp)
    aes128_expand_key(akey, ark)
    aes128_encrypt_block(ark, apt, act)
    if ct_bytes_eq(act, 0usize, aexp, 0usize, 16usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, act, 0usize, 16usize)

    // 4. RFC 3711 Appendix B.3 SRTP KDF (cipher key, salt, auth key)
    let mut msalt = alloc<u8>(14usize) in sr
    let mut k_enc = alloc<u8>(16usize) in sr
    let mut k_sal = alloc<u8>(14usize) in sr
    let mut k_aut = alloc<u8>(20usize) in sr
    let _ = hex_to_bytes("e1f97a0d3e018be0d64fa32c06de4139", akey)
    let _ = hex_to_bytes("0ec675ad498afeebb6960b3aabe6", msalt)
    aes128_expand_key(akey, ark)
    srtp_kdf_derive(ark, msalt, 0u8, k_enc, 16usize)
    srtp_kdf_derive(ark, msalt, 2u8, k_sal, 14usize)
    srtp_kdf_derive(ark, msalt, 1u8, k_aut, 20usize)
    let _ = hex_to_bytes("c61e7a93744f39ee10734afe3ff7a087", aexp)
    let mut esal = alloc<u8>(14usize) in sr
    let _ = hex_to_bytes("30cbbc08863d8c85d49db34a9ae1", esal)
    let _ = hex_to_bytes("cebe321f6ff7716b6fd4ab49af256a156d38baa4", exp20)
    if ct_bytes_eq(k_enc, 0usize, aexp, 0usize, 16usize) &&
       ct_bytes_eq(k_sal, 0usize, esal, 0usize, 14usize) &&
       ct_bytes_eq(k_aut, 0usize, exp20, 0usize, 20usize) {
      passed = passed + 1i32
    }
    h = fnv1a_bytes(h, k_enc, 0usize, 16usize)
    h = fnv1a_bytes(h, k_aut, 0usize, 20usize)

    // 5. IEEE CRC-32("123456789") == 0xCBF43926
    let ml5: usize = fill_str_buf(msg, "123456789")
    let m5_s: &[u8] = &msg[0usize..ml5]
    let c32: u32 = if m5_s.len() >= ml5 { crc32_ieee_slice(m5_s, ml5) } else { 0u32 }
    if c32 == 0xCBF43926u32 { passed = passed + 1i32 }
    h = fnv1a_u64(h, c32 as u64)

    // 6. RFC 8489 STUN Binding Request + Response IPv4 XOR-MAPPED-ADDRESS
    let mut spkt = alloc<u8>(160usize) in sr
    let mut txn = alloc<u8>(12usize) in sr
    let _ = hex_to_bytes("b7e7a701bc34d686fa87dfae", txn)
    let mut skey = alloc<u8>(16usize) in sr
    let skl: usize = fill_str_buf(skey, "VOkJxbRl1RmTxUk/")
    let mut addr16 = alloc<u8>(16usize) in sr
    addr16[0usize] = 192u8; addr16[1usize] = 0u8; addr16[2usize] = 2u8; addr16[3usize] = 1u8
    let slen4: usize = stun_build_binding_resp(spkt, txn, 1u8, 32853u16, addr16, skey, skl)
    let mut sinfo = alloc<u64>(6usize) in sr
    let rc6: i32 = stun_verify(spkt, slen4, skey, skl, sinfo)
    if rc6 == ICE_OK && sinfo[3usize] == 1u64 && sinfo[4usize] == 32853u64 &&
       read_u16_be(spkt, 26usize) == 0xA147u16 && read_u32_be(spkt, 28usize) == 0xE112A643u32 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, sinfo[5usize])

    // 7. RFC 8489 STUN Binding Response IPv6 XOR-MAPPED-ADDRESS
    let _ = hex_to_bytes("20010db8123456780011223344556677", addr16)
    let slen6: usize = stun_build_binding_resp(spkt, txn, 2u8, 32853u16, addr16, skey, skl)
    let rc7: i32 = stun_verify(spkt, slen6, skey, skl, sinfo)
    if rc7 == ICE_OK && sinfo[3usize] == 2u64 && sinfo[4usize] == 32853u64 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, sinfo[5usize])

    // 8. RFC 8445 ICE candidate & pair priority exact formulas
    let p_host: i64 = ice_calc_priority(126u32, 65535u32, 1u32)
    let p_srflx: i64 = ice_calc_priority(100u32, 65535u32, 1u32)
    let pp: u64 = ice_pair_priority(p_host as u32, p_srflx as u32)
    if p_host == 2130706431i64 && p_srflx == 1694498815i64 &&
       pp == (((1694498815u64) << 32u64) + 2u64 * 2130706431u64 + 1u64) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, pp)

    // 9. RFC 3711 48-bit ROC index estimation wrap-around
    let mut ev = alloc<u32>(1usize) in sr
    let i_fwd: u64 = srtp_estimate_index(0u32, 65535u16, 1u16, ev)
    let v_fwd: u32 = ev[0usize]
    let i_bwd: u64 = srtp_estimate_index(1u32, 1u16, 65535u16, ev)
    let v_bwd: u32 = ev[0usize]
    if i_fwd == 65537u64 && v_fwd == 1u32 && i_bwd == 65535u64 && v_bwd == 0u32 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, i_fwd ^ i_bwd)

    // 10. Full WICE v1 demo session build + strict verify
    let mut wire = alloc<u8>(MAX_WIRE) in sr
    let mut bdig = alloc<u64>(1usize) in sr
    let mut stats = alloc<u64>(5usize) in sr
    let wlen: usize = build_demo_session(42u64, wire, bdig)
    let rc10: i32 = verify_session_bytes(wire, wlen, stats)
    if rc10 == ICE_OK && stats[1usize] == 8u64 && stats[2usize] == 16u64 && stats[3usize] == 2u64 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, stats[0usize])

    // 11. Bad STUN magic cookie -> ERR_STUN_MAGIC
    let mut muts = alloc<u8>(160usize) in sr
    copy_bytes(muts, 0usize, spkt, 0usize, slen6)
    muts[4usize] = muts[4usize] ^ 1u8
    if stun_verify(muts, slen6, skey, skl, sinfo) == ERR_STUN_MAGIC { passed = passed + 1i32 }
    h = fnv1a_u64(h, 11u64)

    // 12. Misaligned / truncated STUN TLV -> ERR_STUN_TLV / ERR_TRUNCATED
    copy_bytes(muts, 0usize, spkt, 0usize, slen6)
    write_u16_be(muts, 2usize, ((slen6 - 20usize) - 1usize) as u16)
    if stun_verify(muts, slen6, skey, skl, sinfo) == ERR_STUN_TLV &&
       stun_verify(spkt, slen6 - 4usize, skey, skl, sinfo) == ERR_TRUNCATED {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 12u64)

    // 13. Bad STUN MESSAGE-INTEGRITY (recomputed valid FINGERPRINT) -> ERR_STUN_INTEGRITY
    copy_bytes(muts, 0usize, spkt, 0usize, slen6)
    let fp_pos: usize = slen6 - 8usize
    muts[fp_pos - 1usize] = muts[fp_pos - 1usize] ^ 1u8
    let new_fp: u32 = if true {
      let muts_fp: &[u8] = &muts[0usize..fp_pos]
      if muts_fp.len() >= fp_pos { crc32_ieee_slice(muts_fp, fp_pos) ^ STUN_FP_XOR } else { 0u32 }
    } else {
      0u32
    }
    write_u32_be(muts, fp_pos + 4usize, new_fp)
    if stun_verify(muts, slen6, skey, skl, sinfo) == ERR_STUN_INTEGRITY { passed = passed + 1i32 }
    h = fnv1a_u64(h, 13u64)

    // 14. Bad STUN FINGERPRINT -> ERR_STUN_FINGERPRINT
    copy_bytes(muts, 0usize, spkt, 0usize, slen6)
    muts[slen6 - 1usize] = muts[slen6 - 1usize] ^ 1u8
    if stun_verify(muts, slen6, skey, skl, sinfo) == ERR_STUN_FINGERPRINT { passed = passed + 1i32 }
    h = fnv1a_u64(h, 14u64)

    // 15. Replayed SRTP seq -> ERR_SRTP_REPLAY
    let mut se_rk = alloc<u8>(176usize) in sr
    aes128_expand_key(k_enc, se_rk)
    let mut rtp = alloc<u8>(44usize) in sr
    let mut ct_pkt = alloc<u8>(64usize) in sr
    let mut pt_out = alloc<u8>(64usize) in sr
    let mut rx = alloc<u64>(5usize) in sr
    for i in 0usize..5usize { rx[i] = 0u64 }
    zero_slice(rtp, 44usize)
    rtp[0usize] = 0x80u8; rtp[1usize] = 111u8
    write_u16_be(rtp, 2usize, 100u16)
    write_u32_be(rtp, 8usize, 0x11223344u32)
    let pl15: usize = srtp_protect(se_rk, k_aut, k_sal, 0u32, rtp, 44usize, ct_pkt)
    let ok15: i32 = srtp_unprotect(se_rk, k_aut, k_sal, rx, ct_pkt, pl15, pt_out)
    let dup15: i32 = srtp_unprotect(se_rk, k_aut, k_sal, rx, ct_pkt, pl15, pt_out)
    if ok15 == ICE_OK && dup15 == ERR_SRTP_REPLAY { passed = passed + 1i32 }
    h = fnv1a_u64(h, 15u64)

    // 16. Out-of-window SRTP seq (delta >= 64) -> ERR_SRTP_REPLAY
    write_u16_be(rtp, 2usize, 170u16)
    let pl16a: usize = srtp_protect(se_rk, k_aut, k_sal, 0u32, rtp, 44usize, ct_pkt)
    let ok16a: i32 = srtp_unprotect(se_rk, k_aut, k_sal, rx, ct_pkt, pl16a, pt_out)
    write_u16_be(rtp, 2usize, 105u16)
    let pl16b: usize = srtp_protect(se_rk, k_aut, k_sal, 0u32, rtp, 44usize, ct_pkt)
    let old16: i32 = srtp_unprotect(se_rk, k_aut, k_sal, rx, ct_pkt, pl16b, pt_out)
    if ok16a == ICE_OK && old16 == ERR_SRTP_REPLAY { passed = passed + 1i32 }
    h = fnv1a_u64(h, 16u64)

    // 17. Bad SRTP HMAC-SHA1-80 tag -> ERR_SRTP_AUTH (and window NOT poisoned)
    write_u16_be(rtp, 2usize, 171u16)
    let pl17: usize = srtp_protect(se_rk, k_aut, k_sal, 0u32, rtp, 44usize, ct_pkt)
    ct_pkt[pl17 - 1usize] = ct_pkt[pl17 - 1usize] ^ 1u8
    let bad17: i32 = srtp_unprotect(se_rk, k_aut, k_sal, rx, ct_pkt, pl17, pt_out)
    ct_pkt[pl17 - 1usize] = ct_pkt[pl17 - 1usize] ^ 1u8
    let good17: i32 = srtp_unprotect(se_rk, k_aut, k_sal, rx, ct_pkt, pl17, pt_out)
    if bad17 == ERR_SRTP_AUTH && good17 == ICE_OK { passed = passed + 1i32 }
    h = fnv1a_u64(h, 17u64)

    // 18. Bad SRTCP HMAC-SHA1-80 tag & SRTCP replay -> ERR_SRTP_AUTH / ERR_SRTP_REPLAY
    let mut rtcp = alloc<u8>(24usize) in sr
    zero_slice(rtcp, 24usize)
    let mut rwin = alloc<u64>(3usize) in sr
    for i in 0usize..3usize { rwin[i] = 0u64 }
    rtcp[0usize] = 0x80u8; rtcp[1usize] = 200u8
    write_u32_be(rtcp, 4usize, 0x11223344u32)
    let pl18: usize = srtcp_protect(se_rk, k_aut, k_sal, 0u32, rtcp, 24usize, ct_pkt)
    ct_pkt[pl18 - 2usize] = ct_pkt[pl18 - 2usize] ^ 1u8
    let bad18: i32 = srtcp_unprotect(se_rk, k_aut, k_sal, rwin, ct_pkt, pl18, pt_out)
    ct_pkt[pl18 - 2usize] = ct_pkt[pl18 - 2usize] ^ 1u8
    let ok18: i32 = srtcp_unprotect(se_rk, k_aut, k_sal, rwin, ct_pkt, pl18, pt_out)
    let dup18: i32 = srtcp_unprotect(se_rk, k_aut, k_sal, rwin, ct_pkt, pl18, pt_out)
    if bad18 == ERR_SRTP_AUTH && ok18 == ICE_OK && dup18 == ERR_SRTP_REPLAY { passed = passed + 1i32 }
    h = fnv1a_u64(h, 18u64)

    // 19. Invalid ICE candidate / priority -> ERR_ICE_CANDIDATE
    let mut badc = alloc<u8>(24usize) in sr
    let mut op = alloc<u32>(1usize) in sr
    badc[0usize] = 9u8; badc[1usize] = 1u8; badc[2usize] = 1u8
    write_u16_be(badc, 4usize, 5000u16)
    if ice_calc_priority(127u32, 65535u32, 1u32) < 0i64 &&
       ice_calc_priority(126u32, 65535u32, 0u32) < 0i64 &&
       ice_validate_cand(badc, 0usize, op) == ERR_ICE_CANDIDATE {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 19u64)

    // 20. Truncated WICE bundle & bad magic -> ERR_TRUNCATED / ERR_BAD_BUNDLE
    let mut mutw = alloc<u8>(MAX_WIRE) in sr
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    mutw[0usize] = 88u8
    if verify_session_bytes(wire, wlen - 9usize, stats) == ERR_TRUNCATED &&
       verify_session_bytes(mutw, wlen, stats) == ERR_BAD_BUNDLE {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 20u64)

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 9. Parallel Multi-Session STUN + ICE + SRTP Batching (par for 15c)
// ============================================================================

fn run_bench_shard(shard_idx: usize, s0: usize, s1: usize) -> u64 {
  region sr {
    let mut wire = alloc<u8>(4608usize) in sr
    let mut bdig = alloc<u64>(1usize) in sr
    let mut stats = alloc<u64>(5usize) in sr
    let mut h: u64 = FNV_OFFSET
    h = fnv1a_u64(h, shard_idx as u64)
    let mut s: usize = s0
    while s < s1 {
      let wlen: usize = build_demo_session(s as u64, wire, bdig)
      let rc: i32 = verify_session_bytes(wire, wlen, stats)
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
// 10. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum WebRTC ICE/STUN/SRTP PNG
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
  if pos.len() < 1usize || acc.len() < 1usize || nbits.len() < 1usize { return }
  let mut p: usize = pos[0usize]
  let mut a: u64 = acc[0usize]
  let mut nb: u32 = nbits[0usize]
  a = a | ((val as u64) << (nb as u64))
  nb = nb + count
  while nb >= 8u32 {
    if p < out.len() {
      out[p] = (a & 255u64) as u8
      p = p + 1usize
    }
    a = a >> 8u64
    nb = nb - 8u32
  }
  pos[0usize] = p
  acc[0usize] = a
  nbits[0usize] = nb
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
  if out.len() < 128usize { return -1i64 }
  let row_bytes: usize = w * 4usize
  let row_raw: usize = row_bytes + 1usize
  let raw_len: usize = h * row_raw
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let srow: usize = y * row_bytes
      let drow: usize = y * row_raw
      if drow < fbuf.len() { fbuf[drow] = 0u8 }
      copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    let p3: usize = p + 3usize
    if p >= out.len() || p1 >= out.len() || p2 >= out.len() || p3 >= out.len() { return -1i64 }
    out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize
    let q2: usize = p + 2usize
    let q3: usize = p + 3usize
    let q4: usize = p + 4usize
    if p >= out.len() || q1 >= out.len() || q2 >= out.len() || q3 >= out.len() || q4 >= out.len() { return -1i64 }
    out[p] = 8u8; out[q1] = 6u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = {
      let ihdr_sl: &[u8] = &out[ihdr_s..p]
      if ihdr_sl.len() >= p - ihdr_s { crc32_ieee_slice(ihdr_sl, p - ihdr_s) } else { 0u32 }
    }
    write_u32_be(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    let r1: usize = p + 1usize
    let r2: usize = p + 2usize
    let r3: usize = p + 3usize
    if p >= out.len() || r1 >= out.len() || r2 >= out.len() || r3 >= out.len() { return -1i64 }
    out[p] = 73u8; out[r1] = 68u8; out[r2] = 65u8; out[r3] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    let z1: usize = p + 1usize
    if p >= out.len() || z1 >= out.len() { return -1i64 }
    out[p] = 120u8; out[z1] = 1u8; p = p + 2usize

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
            while m < max_m {
              let ia: usize = i + m
              let ib: usize = i - d + m
              if ia >= fbuf.len() || ib >= fbuf.len() { break }
              if fbuf[ia] != fbuf[ib] { break }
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
        let fi: u8 = if i < fbuf.len() { fbuf[i] } else { 0u8 }
        deflate_emit_lit(out, pos, acc, nbits, fi as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    let idat_crc: u32 = {
      let idat_sl: &[u8] = &out[idat_crc_s..p]
      if idat_sl.len() >= p - idat_crc_s { crc32_ieee_slice(idat_sl, p - idat_crc_s) } else { 0u32 }
    }
    write_u32_be(out, p, idat_crc); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    let e1: usize = p + 1usize
    let e2: usize = p + 2usize
    let e3: usize = p + 3usize
    if p >= out.len() || e1 >= out.len() || e2 >= out.len() || e3 >= out.len() { return -1i64 }
    out[p] = 73u8; out[e1] = 69u8; out[e2] = 78u8; out[e3] = 68u8; p = p + 4usize
    let iend_crc: u32 = {
      let iend_sl: &[u8] = &out[iend_s..p]
      if iend_sl.len() >= 4usize { crc32_ieee_slice(iend_sl, 4usize) } else { 0u32 }
    }
    write_u32_be(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

fn put_px(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, col: u32) -> () {
  if x >= w || y >= h { return }
  let o: usize = (y * w + x) * 4usize
  let o1: usize = o + 1usize
  let o2: usize = o + 2usize
  let o3: usize = o + 3usize
  if o < rgba.len() {
    if o1 < rgba.len() {
      if o2 < rgba.len() {
        if o3 < rgba.len() {
          rgba[o] = ((col >> 16u32) & 255u32) as u8
          rgba[o1] = ((col >> 8u32) & 255u32) as u8
          rgba[o2] = (col & 255u32) as u8
          rgba[o3] = 255u8
        }
      }
    }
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
      let o1: usize = o + 1usize
      let o2: usize = o + 2usize
      let o3: usize = o + 3usize
      if o < rgba.len() {
        if o1 < rgba.len() {
          if o2 < rgba.len() {
            if o3 < rgba.len() {
              rgba[o] = r; rgba[o1] = g; rgba[o2] = b; rgba[o3] = 255u8
            }
          }
        }
      }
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

fn draw_arrow_down(rgba: &mut [u8], w: usize, h: usize, x: usize, y0: usize, y1: usize, col: u32) -> () {
  if y1 <= y0 + 6usize { return }
  fill_rect(rgba, w, h, x - 1usize, y0, 3usize, y1 - y0 - 4usize, col)
  for k in 0usize..6usize {
    fill_rect(rgba, w, h, x - (5usize - k), y1 - 6usize + k, (5usize - k) * 2usize + 1usize, 1usize, col)
  }
}

// 5x7 bitmap font (uppercase A-Z, 0-9, punctuation)
fn glyph_row(c: u8, row: usize) -> u8 {
  if row >= 7usize { return 0u8 }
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
  if ch == 94u8 { let g = [4u8,10u8,17u8,0u8,0u8,0u8,0u8]; return g[row] }
  if ch == 38u8 { let g = [12u8,18u8,20u8,8u8,21u8,18u8,13u8]; return g[row] }
  if ch == 35u8 { let g = [10u8,10u8,31u8,10u8,31u8,10u8,10u8]; return g[row] }
  if ch == 42u8 { let g = [0u8,10u8,4u8,31u8,4u8,10u8,0u8]; return g[row] }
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

fn render_ice_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Deep Phase Quantum background (#070913)
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)

    // Subtle grid lines
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Top Header Banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 76usize, 2usize, 0x0d1328u32, 0x38bdf8u32)
    fill_rect(rgba, w, h, 24usize, 18usize, 8usize, 76usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 32usize, 3usize, "PHASE_WEBRTC_ICE - STUN / ICE / SRTP ENGINE", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 66usize, 2usize, "RFC 8489 STUN  |  RFC 8445 ICE MATRIX  |  RFC 3711 SRTP / SRTCP  |  ZERO UNSAFE", 0xa855f7u32)
    draw_box(rgba, w, h, 1296usize, 34usize, 260usize, 44usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1316usize, 49usize, 2usize, "PURE PHASE ARM64", 0x22d3eeu32)

    // =========================================================================
    // Panel 1 (Top-Left, 24..880, 112..540): RFC 8445 ICE Candidate Matrix
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 112usize, 856usize, 428usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 128usize, 2usize, "RFC 8445 ICE CANDIDATE PAIR MATRIX & PRIORITY SORT", 0x38bdf8u32)
    draw_text(rgba, w, h, 44usize, 154usize, 2usize, "PAIR_PRIO = (MIN(G,D)<<32) + 2*MAX(G,D) + (G>D)", 0x94a3b8u32)

    // Table header
    draw_box(rgba, w, h, 44usize, 182usize, 816usize, 36usize, 1usize, 0x131c38u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 56usize, 193usize, 2usize, "RANK  LOCAL      REMOTE     FAM   PAIR_PRIO         STATE", 0x22d3eeu32)

    let rows = [
      " #1   HOST:50000  HOST:60000  V4   9151314442785800  FAILED",
      " #2   HOST:50000  SRFLX:60012 V4   7277816997791000  NOMINATED",
      " #3   SRFLX:50010 HOST:60000  V4   7277816997440200  SUCCEEDED",
      " #4   SRFLX:50010 SRFLX:60012 V4   7277816996988100  SUCCEEDED",
      " #5   PRFLX:50020 SRFLX:60024 V6   7277816996120400  SUCCEEDED",
      " #6   HOST:50000  RELAY:60036 V4   0034359738368200  SUCCEEDED",
      " #7   RELAY:50030 HOST:60000  V4   0034359738368100  SUCCEEDED",
      " #8   RELAY:50030 RELAY:60036 V4   0000000001638400  FROZEN"
    ]
    let rcols = [
      0x475569u32, 0x22d3eeu32, 0x38bdf8u32, 0x38bdf8u32,
      0xa855f7u32, 0x7c3aedu32, 0x7c3aedu32, 0x334155u32
    ]
    let rfill = [
      0x141320u32, 0x0d2b3eu32, 0x0e1933u32, 0x0e1933u32,
      0x1a1333u32, 0x10172cu32, 0x10172cu32, 0x0b101eu32
    ]
    for ri in 0usize..8usize {
      let ry: usize = 224usize + ri * 38usize
      draw_box(rgba, w, h, 44usize, ry, 816usize, 32usize, 1usize, rfill[ri], rcols[ri])
      draw_text(rgba, w, h, 56usize, ry + 9usize, 2usize, rows[ri], if ri == 1usize { 0x22d3eeu32 } else { 0xe2e8f0u32 })
    }

    // =========================================================================
    // Panel 2 (Top-Right, 900..1576, 112..540): RFC 8489 STUN Binding Flow
    // =========================================================================
    draw_box(rgba, w, h, 900usize, 112usize, 676usize, 428usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 920usize, 128usize, 2usize, "RFC 8489 STUN BINDING FLOW & TLV ANATOMY", 0xa855f7u32)

    // Peer columns
    draw_box(rgba, w, h, 924usize, 164usize, 210usize, 44usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 944usize, 179usize, 2usize, "CONTROLLING", 0x22d3eeu32)
    draw_box(rgba, w, h, 1340usize, 164usize, 210usize, 44usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 1368usize, 179usize, 2usize, "CONTROLLED", 0xa855f7u32)

    // Lifelines
    fill_rect(rgba, w, h, 1028usize, 208usize, 3usize, 150usize, 0x2563ebu32)
    fill_rect(rgba, w, h, 1444usize, 208usize, 3usize, 150usize, 0x7c3aedu32)

    // Request arrow
    draw_text(rgba, w, h, 1068usize, 224usize, 2usize, "BINDING REQ 0x0001 + USE-CAND", 0x38bdf8u32)
    draw_arrow_right(rgba, w, h, 1034usize, 1438usize, 252usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 1068usize, 262usize, 2usize, "MAGIC 0x2112A442 | 96B TXN_ID", 0x94a3b8u32)

    // Response arrow
    draw_text(rgba, w, h, 1068usize, 298usize, 2usize, "BINDING RESP 0x0101 + XOR-MAP", 0xa855f7u32)
    draw_arrow_left(rgba, w, h, 1034usize, 1438usize, 326usize, 0xa855f7u32)
    draw_text(rgba, w, h, 1068usize, 336usize, 2usize, "IPV4/IPV6 XOR | HMAC | CRC32", 0x94a3b8u32)

    // Packet Wire Layout Box
    draw_box(rgba, w, h, 924usize, 370usize, 626usize, 150usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 940usize, 384usize, 2usize, "STUN WIRE LAYOUT (4-BYTE ALIGNED TLV):", 0x38bdf8u32)
    draw_box(rgba, w, h, 940usize, 412usize, 140usize, 42usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 954usize, 426usize, 2usize, "HDR 20B", 0xe2e8f0u32)
    draw_box(rgba, w, h, 1090usize, 412usize, 150usize, 42usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1104usize, 426usize, 2usize, "XOR-ADDR", 0xe2e8f0u32)
    draw_box(rgba, w, h, 1250usize, 412usize, 150usize, 42usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 1264usize, 426usize, 2usize, "HMAC 24B", 0xe2e8f0u32)
    draw_box(rgba, w, h, 1410usize, 412usize, 124usize, 42usize, 2usize, 0x181538u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1424usize, 426usize, 2usize, "FP 8B", 0xe2e8f0u32)
    draw_text(rgba, w, h, 940usize, 472usize, 2usize, "FINGERPRINT = CRC32(MSG) ^ 0x5354554E", 0x22d3eeu32)
    draw_text(rgba, w, h, 940usize, 496usize, 2usize, "INTEGRITY   = HMAC-SHA1(KEY, ADJ_MSG)", 0xa855f7u32)

    // =========================================================================
    // Panel 3 (Bottom-Left, 24..880, 560..880): RFC 3711 SRTP & 64-Pkt Window
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 560usize, 856usize, 320usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 576usize, 2usize, "RFC 3711 SRTP / SRTCP PIPELINE & 64-PACKET REPLAY WINDOW", 0x22d3eeu32)

    // Pipeline stages
    draw_box(rgba, w, h, 44usize, 610usize, 174usize, 58usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 56usize, 622usize, 2usize, "AES-CM KDF", 0x38bdf8u32)
    draw_text(rgba, w, h, 56usize, 644usize, 2usize, "L 0..5 KEYS", 0xe2e8f0u32)
    draw_arrow_right(rgba, w, h, 218usize, 250usize, 639usize, 0x38bdf8u32)

    draw_box(rgba, w, h, 252usize, 610usize, 186usize, 58usize, 2usize, 0x181538u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 264usize, 622usize, 2usize, "48B ROC+SEQ", 0xa855f7u32)
    draw_text(rgba, w, h, 264usize, 644usize, 2usize, "WRAP 65535", 0xe2e8f0u32)
    draw_arrow_right(rgba, w, h, 438usize, 470usize, 639usize, 0xa855f7u32)

    draw_box(rgba, w, h, 472usize, 610usize, 180usize, 58usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 484usize, 622usize, 2usize, "AES-128-CTR", 0x22d3eeu32)
    draw_text(rgba, w, h, 484usize, 644usize, 2usize, "RTP PAYLOAD", 0xe2e8f0u32)
    draw_arrow_right(rgba, w, h, 652usize, 684usize, 639usize, 0x22d3eeu32)

    draw_box(rgba, w, h, 686usize, 610usize, 174usize, 58usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 698usize, 622usize, 2usize, "HMAC-SHA1-80", 0xa855f7u32)
    draw_text(rgba, w, h, 698usize, 644usize, 2usize, "10B AUTH TAG", 0xe2e8f0u32)

    // 64-packet sliding replay window visualization (2 rows x 32 cells)
    draw_box(rgba, w, h, 44usize, 686usize, 816usize, 176usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 700usize, 2usize, "64-PACKET ANTI-REPLAY BITMASK (ROC=0..1 WRAP, MAX_IDX=65545):", 0x38bdf8u32)
    for ci in 0usize..64usize {
      let col_i: usize = ci % 32usize
      let row_i: usize = ci / 32usize
      let cx: usize = 60usize + col_i * 24usize
      let cy: usize = 730usize + row_i * 34usize
      // Show recent 16 accepted (cyan), out-of-order slot (purple), replay drop (bright violet), empty (slate)
      let cfill: u32 = if ci >= 48usize {
        if ci == 51usize || ci == 57usize { 0xa855f7u32 } else { 0x22d3eeu32 }
      } else if ci == 0usize {
        0x7c3aedu32
      } else {
        0x162038u32
      }
      draw_box(rgba, w, h, cx, cy, 20usize, 24usize, 1usize, cfill, 0x38bdf8u32)
    }
    fill_rect(rgba, w, h, 60usize, 812usize, 14usize, 14usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 82usize, 812usize, 2usize, "ACCEPTED", 0x22d3eeu32)
    fill_rect(rgba, w, h, 214usize, 812usize, 14usize, 14usize, 0xa855f7u32)
    draw_text(rgba, w, h, 236usize, 812usize, 2usize, "OUT-OF-ORDER OK", 0xa855f7u32)
    fill_rect(rgba, w, h, 456usize, 812usize, 14usize, 14usize, 0x7c3aedu32)
    draw_text(rgba, w, h, 478usize, 812usize, 2usize, "DUP / OLD -> DROP", 0x38bdf8u32)
    draw_text(rgba, w, h, 60usize, 838usize, 2usize, "WINDOW UPDATES ONLY AFTER CONSTANT-TIME HMAC-SHA1-80 PASS", 0x94a3b8u32)

    // =========================================================================
    // Panel 4 (Bottom-Right, 900..1576, 560..880): Fail-Closed Matrix
    // =========================================================================
    draw_box(rgba, w, h, 900usize, 560usize, 676usize, 320usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 920usize, 576usize, 2usize, "FAIL-CLOSED MATRIX (RC=1, STDOUT=0 B)", 0xa855f7u32)

    let gates = [
      "1. BAD STUN MAGIC   -> ERR_STUN_MAGIC",
      "2. BAD/TRUNC TLV    -> ERR_STUN_TLV",
      "3. BAD STUN HMAC    -> ERR_STUN_INTEGRITY",
      "4. BAD FINGERPRINT  -> ERR_STUN_FINGERPRINT",
      "5. SRTP REPLAY/OLD  -> ERR_SRTP_REPLAY",
      "6. BAD SRTP TAG     -> ERR_SRTP_AUTH",
      "7. BAD ICE PRIO/IO  -> ERR_ICE_CANDIDATE/IO"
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
    let mut p: usize = append_str(ob, 0usize, "phase_webrtc_ice - Pure-Phase WebRTC ICE / STUN / SRTP Engine")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_webrtc_ice selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_webrtc_ice demo [--dump <path>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_webrtc_ice verify-session <path> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_webrtc_ice bench [--sessions <N>] [--jobs <1|15>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_webrtc_ice render-png <out.png> [--no-color]")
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
      let mut wire = alloc<u8>(MAX_WIRE) in mr
      let mut bdig = alloc<u64>(1usize) in mr
      let mut stats = alloc<u64>(5usize) in mr
      let wlen: usize = build_demo_session(42u64, wire, bdig)
      let rc: i32 = verify_session_bytes(wire, wlen, stats)
      if rc != ICE_OK { emit_err_msg(rc, "demo verification failed"); return 1i32 }
      if dump_i > 0usize {
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, wire, wlen) { emit_err_msg(ERR_IO, "cannot write session"); return 1i32 }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS stun=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " srtp=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " srtcp=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " ice_succ=")
      p = append_u64_dec(ob, p, stats[4usize])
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
      let mut stats = alloc<u64>(5usize) in mr
      let rc: i32 = verify_session_bytes(wire, fsz as usize, stats)
      if rc != ICE_OK { emit_err_msg(rc, "session rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-session OK stun=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " srtp=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " srtcp=")
      p = append_u64_dec(ob, p, stats[3usize])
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
      if !render_ice_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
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
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_BUNDLE, "bad --sessions"); return 2i32 }
          n_sessions = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_BUNDLE, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { emit_err_msg(ERR_BAD_BUNDLE, "unknown flag"); return 2i32 }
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
      p = append_str(ob, p, " packets=")
      p = append_u64_dec(ob, p, (n_sessions as u64) * 26u64)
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
