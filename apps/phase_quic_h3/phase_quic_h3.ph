// phase_quic_h3.ph - Pure-Phase Zero-Unsafe QUIC v1 (RFC 9000/9001) + HTTP/3
// (RFC 9114) & QPACK (RFC 9204) Header Compression Engine
//
// Features:
// - QUIC v1 Variable-Length Integers (RFC 9000 Sec. 16: 6/14/30/62-bit exact)
// - Long (Initial) & Short (1-RTT) Packet Headers, Connection IDs,
//   RFC 9000 Appendix A.3 Packet Number Truncation & Reconstruction
// - RFC 9001 Initial Packet Protection: HKDF-SHA256 ("client in", "server in",
//   "quic key", "quic iv", "quic hp"), AES-128-ECB Header Protection Mask,
//   AES-128-GCM (NIST SP 800-38D, 4-bit Shoup GHASH) & ChaCha20-Poly1305 AEAD
//   (RFC 8439) + ChaCha20 Header Protection (RFC 9001 Sec. 5.4.4)
// - QUIC Frames: PADDING, PING, ACK (with ranges), CRYPTO, STREAM (OFF/LEN/FIN),
//   CONNECTION_CLOSE + Multi-Stream Multiplexing with Zero Head-of-Line Blocking
// - HTTP/3 Framing (DATA, HEADERS, SETTINGS) + QPACK Static Table (RFC 9204)
//   with Prefix Integer Coding & RFC 7541 Appendix B Huffman Codec
// - 15-core `par for` multi-connection batching (120 dynamic shards)
// - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG (`render-png`)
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

const QUIC_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_VARINT: i32 = -3i32
const ERR_BAD_TAG: i32 = -4i32
const ERR_UNKNOWN_FRAME: i32 = -5i32
const ERR_RESERVED_BITS: i32 = -6i32
const ERR_STREAM_OVERFLOW: i32 = -7i32
const ERR_TRUNCATED: i32 = -8i32
const ERR_BAD_QPACK: i32 = -9i32

const QUIC_V1: u32 = 0x00000001u32
const MAX_VARINT: u64 = 4611686018427387903u64

// QUIC Frame Types (RFC 9000 Sec. 12.4)
const FRM_PADDING: u64 = 0x00u64
const FRM_PING: u64 = 0x01u64
const FRM_ACK: u64 = 0x02u64
const FRM_CRYPTO: u64 = 0x06u64
const FRM_STREAM_BASE: u64 = 0x08u64
const FRM_CONN_CLOSE: u64 = 0x1cu64
const FRM_APP_CLOSE: u64 = 0x1du64

// HTTP/3 Frame Types (RFC 9114 Sec. 7.2)
const H3_DATA: u64 = 0x00u64
const H3_HEADERS: u64 = 0x01u64
const H3_SETTINGS: u64 = 0x04u64

const MAX_BUNDLE: usize = 65536usize
const MAX_PKT: usize = 1536usize
const MAX_STREAMS: usize = 4usize
const STREAM_BUF_CAP: usize = 256usize
const BENCH_SHARDS: usize = 120usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_MAGIC", "ERR_BAD_VARINT", "ERR_BAD_TAG",
    "ERR_UNKNOWN_FRAME", "ERR_RESERVED_BITS", "ERR_STREAM_OVERFLOW",
    "ERR_TRUNCATED", "ERR_BAD_QPACK"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 9i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, FNV-1a, Formatting & File I/O Helpers
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn rotl32(x: u32, n: u32) -> u32 {
  (x << n) | (x >> (32u32 - n))
}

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
  let sub = &buf[off..(off + len)]
  if sub.len() < len { return h0 }
  fnv1a_slice(h0, sub, len)
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn ct_eq_slice(a: &[u8], b: &[u8], len: usize) -> bool
  requires a.len() >= len && b.len() >= len
{
  let mut diff: u8 = 0u8
  for i in 0usize..len {
    diff = diff | (a[i] ^ b[i])
  }
  diff == 0u8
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
  let ssub = &src[soff..(soff + len)]
  let dsub = &mut dst[doff..(doff + len)]
  if dsub.len() < len || ssub.len() < len { return }
  copy_slice(dsub, ssub, len)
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
  let o1: usize = o + 1usize
  (((b[o] as u16) << 8u16) | (b[o1] as u16))
}

fn w16be(b: &mut [u8], o: usize, v: u16) -> ()
  requires b.len() >= o + 2usize
{
  let o1: usize = o + 1usize
  b[o] = ((v >> 8u16) & 255u16) as u8
  b[o1] = (v & 255u16) as u8
}

fn r32be(b: &[u8], o: usize) -> u32
  requires b.len() >= o + 4usize
{
  let o1: usize = o + 1usize
  let o2: usize = o + 2usize
  let o3: usize = o + 3usize
  (((b[o] as u32) << 24u32) | ((b[o1] as u32) << 16u32) |
   ((b[o2] as u32) << 8u32) | (b[o3] as u32))
}

fn w32be(b: &mut [u8], o: usize, v: u32) -> ()
  requires b.len() >= o + 4usize
{
  let o1: usize = o + 1usize
  let o2: usize = o + 2usize
  let o3: usize = o + 3usize
  b[o] = ((v >> 24u32) & 255u32) as u8
  b[o1] = ((v >> 16u32) & 255u32) as u8
  b[o2] = ((v >> 8u32) & 255u32) as u8
  b[o3] = (v & 255u32) as u8
}

fn r32le(b: &[u8], o: usize) -> u32
  requires b.len() >= o + 4usize
{
  let o1: usize = o + 1usize
  let o2: usize = o + 2usize
  let o3: usize = o + 3usize
  ((b[o] as u32) | ((b[o1] as u32) << 8u32) |
   ((b[o2] as u32) << 16u32) | ((b[o3] as u32) << 24u32))
}

fn w32le(b: &mut [u8], o: usize, v: u32) -> ()
  requires b.len() >= o + 4usize
{
  let o1: usize = o + 1usize
  let o2: usize = o + 2usize
  let o3: usize = o + 3usize
  b[o] = (v & 255u32) as u8
  b[o1] = ((v >> 8u32) & 255u32) as u8
  b[o2] = ((v >> 16u32) & 255u32) as u8
  b[o3] = ((v >> 24u32) & 255u32) as u8
}

fn r64be(b: &[u8], o: usize) -> u64
  requires b.len() >= o + 8usize
{
  let o4: usize = o + 4usize
  if b.len() < o + 4usize || b.len() < o4 + 4usize { return 0u64 }
  ((r32be(b, o) as u64) << 32u64) | (r32be(b, o4) as u64)
}

fn w64be(b: &mut [u8], o: usize, v: u64) -> ()
  requires b.len() >= o + 8usize
{
  let o4: usize = o + 4usize
  if b.len() < o + 4usize || b.len() < o4 + 4usize { return }
  w32be(b, o, ((v >> 32u64) & 0xffffffffu64) as u32)
  w32be(b, o4, (v & 0xffffffffu64) as u32)
}

fn w64le(b: &mut [u8], o: usize, v: u64) -> ()
  requires b.len() >= o + 8usize
{
  let o4: usize = o + 4usize
  if b.len() < o + 4usize || b.len() < o4 + 4usize { return }
  w32le(b, o, (v & 0xffffffffu64) as u32)
  w32le(b, o4, ((v >> 32u64) & 0xffffffffu64) as u32)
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
  if plen == 0usize || plen > 1000usize || plen > path.len() { emit_err_msg(ERR_IO, "invalid input path"); return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let fsz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _ = lseek_fd(fd, 0i64, seek_set())
  if fsz <= 0i64 || (fsz as usize) > max_len || (fsz as usize) > out.len() {
    let _ = close_fd(fd)
    return -1i64
  }
  let mut total: usize = 0usize
  let need: usize = fsz as usize
  while total < need {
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
  if plen == 0usize || plen > 1000usize || plen > path.len() || dlen > data.len() { emit_err_msg(ERR_IO, "invalid output path"); return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut total: usize = 0usize
  while total < dlen {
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
// 3. SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104), HKDF-SHA256 (RFC 5869/9001)
// ============================================================================

fn sha256_init_k(k: &mut [u32]) -> ()
  requires k.len() >= 64usize
{
  let kt = [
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
  for i in 0usize..64usize { k[i] = kt[i] }
}

fn sha256_compress(st: &mut [u32], blk: &[u8], k: &[u32], w: &mut [u32]) -> ()
  requires st.len() >= 8usize && blk.len() >= 64usize && k.len() >= 64usize && w.len() >= 64usize
{
  for i in 0usize..16usize {
    w[i] = r32be(blk, i * 4usize)
  }
  for i in 16usize..64usize {
    let x: u32 = w[i - 15usize]
    let y: u32 = w[i - 2usize]
    let s0: u32 = rotr32(x, 7u32) ^ rotr32(x, 18u32) ^ (x >> 3u32)
    let s1: u32 = rotr32(y, 17u32) ^ rotr32(y, 19u32) ^ (y >> 10u32)
    w[i] = wrapping_add(wrapping_add(wrapping_add(w[i - 16usize], s0), w[i - 7usize]), s1)
  }
  let mut a: u32 = st[0usize]
  let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]
  let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]
  let mut f: u32 = st[5usize]
  let mut g: u32 = st[6usize]
  let mut h: u32 = st[7usize]
  for i in 0usize..64usize {
    let s1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
    let ch: u32 = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let t1: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, s1), ch), k[i]), w[i])
    let s0: u32 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
    let maj: u32 = (a & b) ^ (a & c) ^ (b & c)
    let t2: u32 = wrapping_add(s0, maj)
    h = g; g = f; f = e; e = wrapping_add(d, t1)
    d = c; c = b; b = a; a = wrapping_add(t1, t2)
  }
  st[0usize] = wrapping_add(st[0usize], a)
  st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c)
  st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e)
  st[5usize] = wrapping_add(st[5usize], f)
  st[6usize] = wrapping_add(st[6usize], g)
  st[7usize] = wrapping_add(st[7usize], h)
}

fn sha256_ws(
  msg: &[u8], msg_len: usize, out: &mut [u8],
  k: &[u32], st: &mut [u32], w: &mut [u32], blk: &mut [u8]
) -> ()
  requires msg.len() >= msg_len && out.len() >= 32usize && k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize && blk.len() >= 64usize
{
  st[0usize] = 0x6a09e667u32; st[1usize] = 0xbb67ae85u32
  st[2usize] = 0x3c6ef372u32; st[3usize] = 0xa54ff53au32
  st[4usize] = 0x510e527fu32; st[5usize] = 0x9b05688cu32
  st[6usize] = 0x1f83d9abu32; st[7usize] = 0x5be0cd19u32
  let mut off: usize = 0usize
  while off + 64usize <= msg_len {
    let blk_s = &msg[off..(off + 64usize)]
    if blk_s.len() >= 64usize {
      sha256_compress(st, blk_s, k, w)
    }
    off = off + 64usize
  }
  let rem: usize = msg_len - off
  zero_slice(blk, 64usize)
  for i in 0usize..rem { blk[i] = msg[off + i] }
  blk[rem] = 0x80u8
  if rem >= 56usize {
    sha256_compress(st, blk, k, w)
    zero_slice(blk, 64usize)
  }
  let bits: u64 = (msg_len as u64) * 8u64
  w64be(blk, 56usize, bits)
  sha256_compress(st, blk, k, w)
  for i in 0usize..8usize {
    w32be(out, i * 4usize, st[i])
  }
}

fn hmac_sha256_ws(
  key: &[u8], key_len: usize, msg: &[u8], msg_len: usize, out: &mut [u8],
  k: &[u32], st: &mut [u32], w: &mut [u32], blk: &mut [u8],
  kpad: &mut [u8], inner: &mut [u8]
) -> ()
  requires key.len() >= key_len && msg.len() >= msg_len && out.len() >= 32usize && k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize && blk.len() >= 64usize && kpad.len() >= 64usize && inner.len() >= 64usize + msg_len
{
  zero_slice(kpad, 64usize)
  if key_len > 64usize {
    sha256_ws(key, key_len, kpad, k, st, w, blk)
  } else {
    for i in 0usize..key_len { kpad[i] = key[i] }
  }
  for i in 0usize..64usize { inner[i] = kpad[i] ^ 0x36u8 }
  for i in 0usize..msg_len { inner[64usize + i] = msg[i] }
  sha256_ws(inner, 64usize + msg_len, out, k, st, w, blk)
  for i in 0usize..64usize { inner[i] = kpad[i] ^ 0x5cu8 }
  for i in 0usize..32usize { inner[64usize + i] = out[i] }
  if inner.len() >= 96usize {
    sha256_ws(inner, 96usize, out, k, st, w, blk)
  }
}

fn hkdf_expand_label_ws(
  secret: &[u8], label: &[u8], llen: usize, out: &mut [u8], out_len: usize,
  k: &[u32], st: &mut [u32], w: &mut [u32], blk: &mut [u8],
  kpad: &mut [u8], inner: &mut [u8], info: &mut [u8], tmp32: &mut [u8]
) -> ()
  requires secret.len() >= 32usize && label.len() >= llen && llen <= 32usize && out.len() >= out_len && out_len <= 32usize && k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize && blk.len() >= 64usize && kpad.len() >= 64usize && inner.len() >= 192usize && info.len() >= 64usize && tmp32.len() >= 32usize
{
  let flen: usize = 6usize + llen
  info[0usize] = ((out_len >> 8usize) & 255usize) as u8
  info[1usize] = (out_len & 255usize) as u8
  info[2usize] = flen as u8
  // "tls13 "
  info[3usize] = 116u8; info[4usize] = 108u8; info[5usize] = 115u8
  info[6usize] = 49u8;  info[7usize] = 51u8;  info[8usize] = 32u8
  for i in 0usize..llen { info[9usize + i] = label[i] }
  let cp: usize = 9usize + llen
  info[cp] = 0u8
  info[cp + 1usize] = 1u8
  let info_len: usize = cp + 2usize
  hmac_sha256_ws(secret, 32usize, info, info_len, tmp32, k, st, w, blk, kpad, inner)
  for i in 0usize..out_len { out[i] = tmp32[i] }
}

// RFC 9001 Sec. 5.2 QUIC v1 Initial Key Derivation
fn quic_derive_initial_keys_ws(
  dcid: &[u8], dcid_len: usize, is_client: bool,
  key_out: &mut [u8], iv_out: &mut [u8], hp_out: &mut [u8],
  k: &[u32], st: &mut [u32], w: &mut [u32], blk: &mut [u8],
  kpad: &mut [u8], inner: &mut [u8], info: &mut [u8], tmp32: &mut [u8],
  init_sec: &mut [u8], dir_sec: &mut [u8]
) -> ()
  requires dcid.len() >= dcid_len && dcid_len <= 20usize && key_out.len() >= 16usize && iv_out.len() >= 12usize && hp_out.len() >= 16usize && k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize && blk.len() >= 64usize && kpad.len() >= 64usize && inner.len() >= 192usize && info.len() >= 64usize && tmp32.len() >= 32usize && init_sec.len() >= 32usize && dir_sec.len() >= 32usize
{
  let salt = [
    0x38u8, 0x76u8, 0x2cu8, 0xf7u8, 0xf5u8, 0x59u8, 0x34u8, 0xb3u8,
    0x4du8, 0x17u8, 0x9au8, 0xe6u8, 0xa4u8, 0xc8u8, 0x0cu8, 0xadu8,
    0xccu8, 0xbbu8, 0x7fu8, 0x0au8
  ]
  let l_cin = [99u8,108u8,105u8,101u8,110u8,116u8,32u8,105u8,110u8]
  let l_sin = [115u8,101u8,114u8,118u8,101u8,114u8,32u8,105u8,110u8]
  let l_key = [113u8,117u8,105u8,99u8,32u8,107u8,101u8,121u8]
  let l_iv  = [113u8,117u8,105u8,99u8,32u8,105u8,118u8]
  let l_hp  = [113u8,117u8,105u8,99u8,32u8,104u8,112u8]
  if salt.len() < 20usize || l_cin.len() < 9usize || l_sin.len() < 9usize || l_key.len() < 8usize || l_iv.len() < 7usize || l_hp.len() < 7usize {
    return
  }
  hmac_sha256_ws(&salt, 20usize, dcid, dcid_len, init_sec, k, st, w, blk, kpad, inner)
  if is_client {
    hkdf_expand_label_ws(init_sec, &l_cin, 9usize, dir_sec, 32usize, k, st, w, blk, kpad, inner, info, tmp32)
  } else {
    hkdf_expand_label_ws(init_sec, &l_sin, 9usize, dir_sec, 32usize, k, st, w, blk, kpad, inner, info, tmp32)
  }
  hkdf_expand_label_ws(dir_sec, &l_key, 8usize, key_out, 16usize, k, st, w, blk, kpad, inner, info, tmp32)
  hkdf_expand_label_ws(dir_sec, &l_iv, 7usize, iv_out, 12usize, k, st, w, blk, kpad, inner, info, tmp32)
  hkdf_expand_label_ws(dir_sec, &l_hp, 7usize, hp_out, 16usize, k, st, w, blk, kpad, inner, info, tmp32)
}

// ============================================================================
// 4. AES-128 (FIPS 197) + AES-128-GCM (NIST SP 800-38D, 4-bit Shoup GHASH)
// ============================================================================

fn aes_init_te0(te0: &mut [u32]) -> ()
  requires te0.len() >= 256usize
{
  let tbl = [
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
  for i in 0usize..256usize { te0[i] = tbl[i] }
}

fn ghash_init_red(red: &mut [u64]) -> ()
  requires red.len() >= 16usize
{
  let tbl = [
    0x0000u64, 0x1c20u64, 0x3840u64, 0x2460u64, 0x7080u64, 0x6ca0u64, 0x48c0u64, 0x54e0u64,
    0xe100u64, 0xfd20u64, 0xd940u64, 0xc560u64, 0x9180u64, 0x8da0u64, 0xa9c0u64, 0xb5e0u64
  ]
  for i in 0usize..16usize { red[i] = tbl[i] }
}

fn aes128_expand_key_u32(key: &[u8], rk: &mut [u32], te0: &[u32]) -> ()
  requires key.len() >= 16usize && rk.len() >= 44usize && te0.len() >= 256usize
{
  let rcon = [
    0x01000000u32, 0x02000000u32, 0x04000000u32, 0x08000000u32, 0x10000000u32,
    0x20000000u32, 0x40000000u32, 0x80000000u32, 0x1b000000u32, 0x36000000u32
  ]
  rk[0usize] = r32be(key, 0usize)
  rk[1usize] = r32be(key, 4usize)
  rk[2usize] = r32be(key, 8usize)
  rk[3usize] = r32be(key, 12usize)
  for r in 0usize..10usize {
    let w3: u32 = rk[r * 4usize + 3usize]
    let sub: u32 =
      (((te0[((w3 >> 16u32) & 255u32) as usize] >> 8u32) & 255u32) << 24u32) |
      (((te0[((w3 >> 8u32) & 255u32) as usize] >> 8u32) & 255u32) << 16u32) |
      (((te0[(w3 & 255u32) as usize] >> 8u32) & 255u32) << 8u32) |
      ((te0[((w3 >> 24u32) & 255u32) as usize] >> 8u32) & 255u32)
    let base: usize = (r + 1usize) * 4usize
    rk[base] = rk[r * 4usize] ^ sub ^ rcon[r]
    rk[base + 1usize] = rk[r * 4usize + 1usize] ^ rk[base]
    rk[base + 2usize] = rk[r * 4usize + 2usize] ^ rk[base + 1usize]
    rk[base + 3usize] = rk[r * 4usize + 3usize] ^ rk[base + 2usize]
  }
}

fn aes128_encrypt_block_u32(rk: &[u32], inp: &[u8], out: &mut [u8], te0: &[u32]) -> ()
  requires rk.len() >= 44usize && inp.len() >= 16usize && out.len() >= 16usize && te0.len() >= 256usize
{
  let mut s0: u32 = r32be(inp, 0usize) ^ rk[0usize]
  let mut s1: u32 = r32be(inp, 4usize) ^ rk[1usize]
  let mut s2: u32 = r32be(inp, 8usize) ^ rk[2usize]
  let mut s3: u32 = r32be(inp, 12usize) ^ rk[3usize]
  for r in 1usize..10usize {
    let ro: usize = r * 4usize
    let t0: u32 = te0[((s0 >> 24u32) & 255u32) as usize] ^ rotr32(te0[((s1 >> 16u32) & 255u32) as usize], 8u32) ^ rotr32(te0[((s2 >> 8u32) & 255u32) as usize], 16u32) ^ rotr32(te0[(s3 & 255u32) as usize], 24u32) ^ rk[ro]
    let t1: u32 = te0[((s1 >> 24u32) & 255u32) as usize] ^ rotr32(te0[((s2 >> 16u32) & 255u32) as usize], 8u32) ^ rotr32(te0[((s3 >> 8u32) & 255u32) as usize], 16u32) ^ rotr32(te0[(s0 & 255u32) as usize], 24u32) ^ rk[ro + 1usize]
    let t2: u32 = te0[((s2 >> 24u32) & 255u32) as usize] ^ rotr32(te0[((s3 >> 16u32) & 255u32) as usize], 8u32) ^ rotr32(te0[((s0 >> 8u32) & 255u32) as usize], 16u32) ^ rotr32(te0[(s1 & 255u32) as usize], 24u32) ^ rk[ro + 2usize]
    let t3: u32 = te0[((s3 >> 24u32) & 255u32) as usize] ^ rotr32(te0[((s0 >> 16u32) & 255u32) as usize], 8u32) ^ rotr32(te0[((s1 >> 8u32) & 255u32) as usize], 16u32) ^ rotr32(te0[(s2 & 255u32) as usize], 24u32) ^ rk[ro + 3usize]
    s0 = t0; s1 = t1; s2 = t2; s3 = t3
  }
  let o0: u32 = (((te0[((s0 >> 24u32) & 255u32) as usize] >> 8u32) & 255u32) << 24u32) |
                (((te0[((s1 >> 16u32) & 255u32) as usize] >> 8u32) & 255u32) << 16u32) |
                (((te0[((s2 >> 8u32) & 255u32) as usize] >> 8u32) & 255u32) << 8u32) |
                ((te0[(s3 & 255u32) as usize] >> 8u32) & 255u32)
  let o1: u32 = (((te0[((s1 >> 24u32) & 255u32) as usize] >> 8u32) & 255u32) << 24u32) |
                (((te0[((s2 >> 16u32) & 255u32) as usize] >> 8u32) & 255u32) << 16u32) |
                (((te0[((s3 >> 8u32) & 255u32) as usize] >> 8u32) & 255u32) << 8u32) |
                ((te0[(s0 & 255u32) as usize] >> 8u32) & 255u32)
  let o2: u32 = (((te0[((s2 >> 24u32) & 255u32) as usize] >> 8u32) & 255u32) << 24u32) |
                (((te0[((s3 >> 16u32) & 255u32) as usize] >> 8u32) & 255u32) << 16u32) |
                (((te0[((s0 >> 8u32) & 255u32) as usize] >> 8u32) & 255u32) << 8u32) |
                ((te0[(s1 & 255u32) as usize] >> 8u32) & 255u32)
  let o3: u32 = (((te0[((s3 >> 24u32) & 255u32) as usize] >> 8u32) & 255u32) << 24u32) |
                (((te0[((s0 >> 16u32) & 255u32) as usize] >> 8u32) & 255u32) << 16u32) |
                (((te0[((s1 >> 8u32) & 255u32) as usize] >> 8u32) & 255u32) << 8u32) |
                ((te0[(s2 & 255u32) as usize] >> 8u32) & 255u32)
  w32be(out, 0usize, o0 ^ rk[40usize])
  w32be(out, 4usize, o1 ^ rk[41usize])
  w32be(out, 8usize, o2 ^ rk[42usize])
  w32be(out, 12usize, o3 ^ rk[43usize])
}

// 4-bit Shoup GHASH table: hi[0..16], lo[0..16]
fn ghash_init_table(h_hi: u64, h_lo: u64, tbl_hi: &mut [u64], tbl_lo: &mut [u64]) -> ()
  requires tbl_hi.len() >= 16usize && tbl_lo.len() >= 16usize
{
  tbl_hi[0usize] = 0u64; tbl_lo[0usize] = 0u64
  tbl_hi[8usize] = h_hi; tbl_lo[8usize] = h_lo
  // Shift right by 1 in GF(2^128) (multiply by x): idx 4, 2, 1
  let mut i: usize = 4usize
  while i >= 1usize {
    let ph: u64 = tbl_hi[i * 2usize]
    let pl: u64 = tbl_lo[i * 2usize]
    let lsb: u64 = pl & 1u64
    let nl: u64 = (pl >> 1u64) | (ph << 63u64)
    let nh: u64 = (ph >> 1u64) ^ (if lsb != 0u64 { 0xe100000000000000u64 } else { 0u64 })
    tbl_hi[i] = nh; tbl_lo[i] = nl
    i = i >> 1usize
  }
  let mut base: usize = 2usize
  while base <= 8usize {
    for j in 1usize..base {
      tbl_hi[base + j] = tbl_hi[base] ^ tbl_hi[j]
      tbl_lo[base + j] = tbl_lo[base] ^ tbl_lo[j]
    }
    base = base * 2usize
  }
}

fn ghash_mul_block(y_hi: u64, y_lo: u64, tbl_hi: &[u64], tbl_lo: &[u64], red: &[u64], out: &mut [u64]) -> ()
  requires tbl_hi.len() >= 16usize && tbl_lo.len() >= 16usize && red.len() >= 16usize && out.len() >= 2usize
{
  let mut zh: u64 = 0u64
  let mut zl: u64 = 0u64
  // Process low 64 bits from LSB nibble to MSB nibble, then high 64 bits
  for k in 0usize..16usize {
    let nib: usize = ((y_lo >> ((k * 4usize) as u64)) & 15u64) as usize
    let rem: usize = (zl & 15u64) as usize
    zl = (zl >> 4u64) | (zh << 60u64)
    zh = (zh >> 4u64) ^ (red[rem] << 48u64)
    zh = zh ^ tbl_hi[nib]
    zl = zl ^ tbl_lo[nib]
  }
  for k in 0usize..16usize {
    let nib: usize = ((y_hi >> ((k * 4usize) as u64)) & 15u64) as usize
    let rem: usize = (zl & 15u64) as usize
    zl = (zl >> 4u64) | (zh << 60u64)
    zh = (zh >> 4u64) ^ (red[rem] << 48u64)
    zh = zh ^ tbl_hi[nib]
    zl = zl ^ tbl_lo[nib]
  }
  out[0usize] = zh
  out[1usize] = zl
}

fn ghash_update_bytes(
  y: &mut [u64], data: &[u8], len: usize,
  tbl_hi: &[u64], tbl_lo: &[u64], red: &[u64], tmp16: &mut [u8]
) -> ()
  requires y.len() >= 2usize && data.len() >= len && tbl_hi.len() >= 16usize && tbl_lo.len() >= 16usize && red.len() >= 16usize && tmp16.len() >= 16usize
{
  let mut off: usize = 0usize
  while off + 16usize <= len {
    let o8: usize = off + 8usize
    if data.len() >= off + 8usize && data.len() >= o8 + 8usize {
      let bh: u64 = r64be(data, off)
      let bl: u64 = r64be(data, o8)
      ghash_mul_block(y[0usize] ^ bh, y[1usize] ^ bl, tbl_hi, tbl_lo, red, y)
    }
    off = off + 16usize
  }
  if off < len {
    zero_slice(tmp16, 16usize)
    let rem: usize = len - off
    for i in 0usize..rem { tmp16[i] = data[off + i] }
    let bh: u64 = r64be(tmp16, 0usize)
    let bl: u64 = r64be(tmp16, 8usize)
    ghash_mul_block(y[0usize] ^ bh, y[1usize] ^ bl, tbl_hi, tbl_lo, red, y)
  }
}

fn aes128_gcm_seal_ws(
  rk: &[u32], tbl_hi: &[u64], tbl_lo: &[u64], te0: &[u32], red: &[u64],
  nonce12: &[u8], aad: &[u8], aad_len: usize,
  pt: &[u8], pt_len: usize, ct_out: &mut [u8], tag_out: &mut [u8],
  ctr: &mut [u8], ks: &mut [u8], y: &mut [u64]
) -> ()
  requires rk.len() >= 44usize && tbl_hi.len() >= 16usize && tbl_lo.len() >= 16usize && te0.len() >= 256usize && red.len() >= 16usize && nonce12.len() >= 12usize && aad.len() >= aad_len && pt.len() >= pt_len && ct_out.len() >= pt_len && tag_out.len() >= 16usize && ctr.len() >= 16usize && ks.len() >= 16usize && y.len() >= 2usize
{
  for i in 0usize..12usize { ctr[i] = nonce12[i] }
  w32be(ctr, 12usize, 1u32)
  // Save E(K, J0) into tag_out temporarily
  aes128_encrypt_block_u32(rk, ctr, tag_out, te0)

  let mut cval: u32 = 2u32
  let mut off: usize = 0usize
  while off < pt_len {
    w32be(ctr, 12usize, cval)
    aes128_encrypt_block_u32(rk, ctr, ks, te0)
    let take: usize = if pt_len - off < 16usize { pt_len - off } else { 16usize }
    for i in 0usize..take { ct_out[off + i] = pt[off + i] ^ ks[i] }
    off = off + take
    cval = cval + 1u32
  }

  y[0usize] = 0u64; y[1usize] = 0u64
  ghash_update_bytes(y, aad, aad_len, tbl_hi, tbl_lo, red, ks)
  ghash_update_bytes(y, ct_out, pt_len, tbl_hi, tbl_lo, red, ks)
  let abits: u64 = (aad_len as u64) * 8u64
  let cbits: u64 = (pt_len as u64) * 8u64
  ghash_mul_block(y[0usize] ^ abits, y[1usize] ^ cbits, tbl_hi, tbl_lo, red, y)

  w64be(ks, 0usize, y[0usize])
  w64be(ks, 8usize, y[1usize])
  for i in 0usize..16usize { tag_out[i] = tag_out[i] ^ ks[i] }
}

fn aes128_gcm_open_ws(
  rk: &[u32], tbl_hi: &[u64], tbl_lo: &[u64], te0: &[u32], red: &[u64],
  nonce12: &[u8], aad: &[u8], aad_len: usize,
  ct: &[u8], ct_len: usize, tag: &[u8], pt_out: &mut [u8],
  ctr: &mut [u8], ks: &mut [u8], exp_tag: &mut [u8], y: &mut [u64]
) -> bool
  requires rk.len() >= 44usize && tbl_hi.len() >= 16usize && tbl_lo.len() >= 16usize && te0.len() >= 256usize && red.len() >= 16usize && nonce12.len() >= 12usize && aad.len() >= aad_len && ct.len() >= ct_len && tag.len() >= 16usize && pt_out.len() >= ct_len && ctr.len() >= 16usize && ks.len() >= 16usize && exp_tag.len() >= 16usize && y.len() >= 2usize
{
  for i in 0usize..12usize { ctr[i] = nonce12[i] }
  w32be(ctr, 12usize, 1u32)
  aes128_encrypt_block_u32(rk, ctr, exp_tag, te0)

  y[0usize] = 0u64; y[1usize] = 0u64
  ghash_update_bytes(y, aad, aad_len, tbl_hi, tbl_lo, red, ks)
  ghash_update_bytes(y, ct, ct_len, tbl_hi, tbl_lo, red, ks)
  let abits: u64 = (aad_len as u64) * 8u64
  let cbits: u64 = (ct_len as u64) * 8u64
  ghash_mul_block(y[0usize] ^ abits, y[1usize] ^ cbits, tbl_hi, tbl_lo, red, y)

  w64be(ks, 0usize, y[0usize])
  w64be(ks, 8usize, y[1usize])
  for i in 0usize..16usize { exp_tag[i] = exp_tag[i] ^ ks[i] }
  if !ct_eq_slice(exp_tag, tag, 16usize) { return false }

  let mut cval: u32 = 2u32
  let mut off: usize = 0usize
  while off < ct_len {
    w32be(ctr, 12usize, cval)
    aes128_encrypt_block_u32(rk, ctr, ks, te0)
    let take: usize = if ct_len - off < 16usize { ct_len - off } else { 16usize }
    for i in 0usize..take { pt_out[off + i] = ct[off + i] ^ ks[i] }
    off = off + take
    cval = cval + 1u32
  }
  true
}

fn aes128_gcm_init_key(
  key16: &[u8], rk: &mut [u32], tbl_hi: &mut [u64], tbl_lo: &mut [u64],
  z16: &mut [u8], h16: &mut [u8], te0: &[u32]
) -> ()
  requires key16.len() >= 16usize && rk.len() >= 44usize && tbl_hi.len() >= 16usize && tbl_lo.len() >= 16usize && z16.len() >= 16usize && h16.len() >= 16usize && te0.len() >= 256usize
{
  aes128_expand_key_u32(key16, rk, te0)
  zero_slice(z16, 16usize)
  aes128_encrypt_block_u32(rk, z16, h16, te0)
  ghash_init_table(r64be(h16, 0usize), r64be(h16, 8usize), tbl_hi, tbl_lo)
}

// ============================================================================
// 5. ChaCha20-Poly1305 AEAD (RFC 8439) & ChaCha20 HP (RFC 9001 Sec. 5.4.4)
// ============================================================================

fn cc_qr(st: &mut [u32], a: usize, b: usize, c: usize, d: usize) -> ()
  requires st.len() >= 16usize && a < 16usize && b < 16usize && c < 16usize && d < 16usize
{
  st[a] = st[a] + st[b]; st[d] = rotl32(st[d] ^ st[a], 16u32)
  st[c] = st[c] + st[d]; st[b] = rotl32(st[b] ^ st[c], 12u32)
  st[a] = st[a] + st[b]; st[d] = rotl32(st[d] ^ st[a], 8u32)
  st[c] = st[c] + st[d]; st[b] = rotl32(st[b] ^ st[c], 7u32)
}

fn chacha20_block_ws(
  key32: &[u8], counter: u32, nonce12: &[u8], out64: &mut [u8],
  _init: &mut [u32], _st: &mut [u32]
) -> ()
  requires key32.len() >= 32usize && nonce12.len() >= 12usize && out64.len() >= 64usize && _init.len() >= 16usize && _st.len() >= 16usize
{
  let i0: u32 = 0x61707865u32
  let i1: u32 = 0x3320646eu32
  let i2: u32 = 0x79622d32u32
  let i3: u32 = 0x6b206574u32
  let i4: u32 = r32le(key32, 0usize)
  let i5: u32 = r32le(key32, 4usize)
  let i6: u32 = r32le(key32, 8usize)
  let i7: u32 = r32le(key32, 12usize)
  let i8: u32 = r32le(key32, 16usize)
  let i9: u32 = r32le(key32, 20usize)
  let i10: u32 = r32le(key32, 24usize)
  let i11: u32 = r32le(key32, 28usize)
  let i12: u32 = counter
  let i13: u32 = r32le(nonce12, 0usize)
  let i14: u32 = r32le(nonce12, 4usize)
  let i15: u32 = r32le(nonce12, 8usize)
  let mut s0: u32 = i0; let mut s1: u32 = i1; let mut s2: u32 = i2; let mut s3: u32 = i3
  let mut s4: u32 = i4; let mut s5: u32 = i5; let mut s6: u32 = i6; let mut s7: u32 = i7
  let mut s8: u32 = i8; let mut s9: u32 = i9; let mut s10: u32 = i10; let mut s11: u32 = i11
  let mut s12: u32 = i12; let mut s13: u32 = i13; let mut s14: u32 = i14; let mut s15: u32 = i15
  for _r in 0usize..10usize {
    s0 = wrapping_add(s0, s4); s12 = rotl32(s12 ^ s0, 16u32); s8 = wrapping_add(s8, s12); s4 = rotl32(s4 ^ s8, 12u32)
    s0 = wrapping_add(s0, s4); s12 = rotl32(s12 ^ s0, 8u32);  s8 = wrapping_add(s8, s12); s4 = rotl32(s4 ^ s8, 7u32)
    s1 = wrapping_add(s1, s5); s13 = rotl32(s13 ^ s1, 16u32); s9 = wrapping_add(s9, s13); s5 = rotl32(s5 ^ s9, 12u32)
    s1 = wrapping_add(s1, s5); s13 = rotl32(s13 ^ s1, 8u32);  s9 = wrapping_add(s9, s13); s5 = rotl32(s5 ^ s9, 7u32)
    s2 = wrapping_add(s2, s6); s14 = rotl32(s14 ^ s2, 16u32); s10 = wrapping_add(s10, s14); s6 = rotl32(s6 ^ s10, 12u32)
    s2 = wrapping_add(s2, s6); s14 = rotl32(s14 ^ s2, 8u32);  s10 = wrapping_add(s10, s14); s6 = rotl32(s6 ^ s10, 7u32)
    s3 = wrapping_add(s3, s7); s15 = rotl32(s15 ^ s3, 16u32); s11 = wrapping_add(s11, s15); s7 = rotl32(s7 ^ s11, 12u32)
    s3 = wrapping_add(s3, s7); s15 = rotl32(s15 ^ s3, 8u32);  s11 = wrapping_add(s11, s15); s7 = rotl32(s7 ^ s11, 7u32)
    s0 = wrapping_add(s0, s5); s15 = rotl32(s15 ^ s0, 16u32); s10 = wrapping_add(s10, s15); s5 = rotl32(s5 ^ s10, 12u32)
    s0 = wrapping_add(s0, s5); s15 = rotl32(s15 ^ s0, 8u32);  s10 = wrapping_add(s10, s15); s5 = rotl32(s5 ^ s10, 7u32)
    s1 = wrapping_add(s1, s6); s12 = rotl32(s12 ^ s1, 16u32); s11 = wrapping_add(s11, s12); s6 = rotl32(s6 ^ s11, 12u32)
    s1 = wrapping_add(s1, s6); s12 = rotl32(s12 ^ s1, 8u32);  s11 = wrapping_add(s11, s12); s6 = rotl32(s6 ^ s11, 7u32)
    s2 = wrapping_add(s2, s7); s13 = rotl32(s13 ^ s2, 16u32); s8 = wrapping_add(s8, s13); s7 = rotl32(s7 ^ s8, 12u32)
    s2 = wrapping_add(s2, s7); s13 = rotl32(s13 ^ s2, 8u32);  s8 = wrapping_add(s8, s13); s7 = rotl32(s7 ^ s8, 7u32)
    s3 = wrapping_add(s3, s4); s14 = rotl32(s14 ^ s3, 16u32); s9 = wrapping_add(s9, s14); s4 = rotl32(s4 ^ s9, 12u32)
    s3 = wrapping_add(s3, s4); s14 = rotl32(s14 ^ s3, 8u32);  s9 = wrapping_add(s9, s14); s4 = rotl32(s4 ^ s9, 7u32)
  }
  w32le(out64, 0usize, wrapping_add(s0, i0))
  w32le(out64, 4usize, wrapping_add(s1, i1))
  w32le(out64, 8usize, wrapping_add(s2, i2))
  w32le(out64, 12usize, wrapping_add(s3, i3))
  w32le(out64, 16usize, wrapping_add(s4, i4))
  w32le(out64, 20usize, wrapping_add(s5, i5))
  w32le(out64, 24usize, wrapping_add(s6, i6))
  w32le(out64, 28usize, wrapping_add(s7, i7))
  w32le(out64, 32usize, wrapping_add(s8, i8))
  w32le(out64, 36usize, wrapping_add(s9, i9))
  w32le(out64, 40usize, wrapping_add(s10, i10))
  w32le(out64, 44usize, wrapping_add(s11, i11))
  w32le(out64, 48usize, wrapping_add(s12, i12))
  w32le(out64, 52usize, wrapping_add(s13, i13))
  w32le(out64, 56usize, wrapping_add(s14, i14))
  w32le(out64, 60usize, wrapping_add(s15, i15))
}

fn poly1305_aead_tag_ws(
  otk32: &[u8], aad: &[u8], aad_len: usize, ct: &[u8], ct_len: usize,
  tag_out: &mut [u8], blk16: &mut [u8]
) -> ()
  requires otk32.len() >= 32usize && aad.len() >= aad_len && ct.len() >= ct_len && tag_out.len() >= 16usize && blk16.len() >= 16usize
{
  let t0: u64 = r32le(otk32, 0usize) as u64
  let t1: u64 = r32le(otk32, 4usize) as u64
  let t2: u64 = r32le(otk32, 8usize) as u64
  let t3: u64 = r32le(otk32, 12usize) as u64
  let r0: u64 = t0 & 0x3ffffffu64
  let r1: u64 = ((t0 >> 26u64) | (t1 << 6u64)) & 0x3ffff03u64
  let r2: u64 = ((t1 >> 20u64) | (t2 << 12u64)) & 0x3ffc0ffu64
  let r3: u64 = ((t2 >> 14u64) | (t3 << 18u64)) & 0x3f03fffu64
  let r4: u64 = (t3 >> 8u64) & 0x00fffffu64
  let s1: u64 = r1 * 5u64; let s2: u64 = r2 * 5u64
  let s3: u64 = r3 * 5u64; let s4: u64 = r4 * 5u64
  let pad0: u64 = r32le(otk32, 16usize) as u64
  let pad1: u64 = r32le(otk32, 20usize) as u64
  let pad2: u64 = r32le(otk32, 24usize) as u64
  let pad3: u64 = r32le(otk32, 28usize) as u64

  let mut h0: u64 = 0u64; let mut h1: u64 = 0u64; let mut h2: u64 = 0u64
  let mut h3: u64 = 0u64; let mut h4: u64 = 0u64

  // Phase 0: AAD (padded to 16), Phase 1: CT (padded to 16), Phase 2: lengths
  for phase in 0usize..3usize {
    let slen: usize = if phase == 0usize { aad_len } else if phase == 1usize { ct_len } else { 16usize }
    let mut off: usize = 0usize
    while off < slen {
      let take: usize = if slen - off < 16usize { slen - off } else { 16usize }
      let mut b0: u64 = 0u64
      let mut b1: u64 = 0u64
      let mut b2: u64 = 0u64
      let mut b3: u64 = 0u64
      if phase == 2usize {
        b0 = (aad_len as u64) & 0xffffffffu64
        b1 = ((aad_len as u64) >> 32u64) & 0xffffffffu64
        b2 = (ct_len as u64) & 0xffffffffu64
        b3 = ((ct_len as u64) >> 32u64) & 0xffffffffu64
      } else if phase == 0usize {
        if off + 16usize <= aad_len {
          let o4: usize = off + 4usize
          let o8: usize = off + 8usize
          let o12: usize = off + 12usize
          if aad.len() >= off + 4usize && aad.len() >= o4 + 4usize && aad.len() >= o8 + 4usize && aad.len() >= o12 + 4usize {
            b0 = r32le(aad, off) as u64
            b1 = r32le(aad, o4) as u64
            b2 = r32le(aad, o8) as u64
            b3 = r32le(aad, o12) as u64
          }
        } else {
          zero_slice(blk16, 16usize)
          for i in 0usize..take { blk16[i] = aad[off + i] }
          b0 = r32le(blk16, 0usize) as u64
          b1 = r32le(blk16, 4usize) as u64
          b2 = r32le(blk16, 8usize) as u64
          b3 = r32le(blk16, 12usize) as u64
        }
      } else {
        if off + 16usize <= ct_len {
          let o4: usize = off + 4usize
          let o8: usize = off + 8usize
          let o12: usize = off + 12usize
          if ct.len() >= off + 4usize && ct.len() >= o4 + 4usize && ct.len() >= o8 + 4usize && ct.len() >= o12 + 4usize {
            b0 = r32le(ct, off) as u64
            b1 = r32le(ct, o4) as u64
            b2 = r32le(ct, o8) as u64
            b3 = r32le(ct, o12) as u64
          }
        } else {
          zero_slice(blk16, 16usize)
          for i in 0usize..take { blk16[i] = ct[off + i] }
          b0 = r32le(blk16, 0usize) as u64
          b1 = r32le(blk16, 4usize) as u64
          b2 = r32le(blk16, 8usize) as u64
          b3 = r32le(blk16, 12usize) as u64
        }
      }
      h0 = h0 + (b0 & 0x3ffffffu64)
      h1 = h1 + (((b0 >> 26u64) | (b1 << 6u64)) & 0x3ffffffu64)
      h2 = h2 + (((b1 >> 20u64) | (b2 << 12u64)) & 0x3ffffffu64)
      h3 = h3 + (((b2 >> 14u64) | (b3 << 18u64)) & 0x3ffffffu64)
      h4 = h4 + (b3 >> 8u64) + (1u64 << 24u64)

      let mut d0: u64 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
      let mut d1: u64 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
      let mut d2: u64 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
      let mut d3: u64 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
      let mut d4: u64 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

      let mut c: u64 = d0 >> 26u64; h0 = d0 & 0x3ffffffu64; d1 = d1 + c
      c = d1 >> 26u64; h1 = d1 & 0x3ffffffu64; d2 = d2 + c
      c = d2 >> 26u64; h2 = d2 & 0x3ffffffu64; d3 = d3 + c
      c = d3 >> 26u64; h3 = d3 & 0x3ffffffu64; d4 = d4 + c
      c = d4 >> 26u64; h4 = d4 & 0x3ffffffu64; h0 = h0 + c * 5u64
      c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = h1 + c
      off = off + take
    }
  }

  let mut c: u64 = h1 >> 26u64; h1 = h1 & 0x3ffffffu64; h2 = h2 + c
  c = h2 >> 26u64; h2 = h2 & 0x3ffffffu64; h3 = h3 + c
  c = h3 >> 26u64; h3 = h3 & 0x3ffffffu64; h4 = h4 + c
  c = h4 >> 26u64; h4 = h4 & 0x3ffffffu64; h0 = h0 + c * 5u64
  c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = h1 + c

  let g0: u64 = (h0 + 5u64) & 0x3ffffffu64; c = (h0 + 5u64) >> 26u64
  let g1: u64 = (h1 + c) & 0x3ffffffu64;    c = (h1 + c) >> 26u64
  let g2: u64 = (h2 + c) & 0x3ffffffu64;    c = (h2 + c) >> 26u64
  let g3: u64 = (h3 + c) & 0x3ffffffu64;    c = (h3 + c) >> 26u64
  let g4_raw: u64 = h4 + c
  let mask: u64 = if g4_raw >= (1u64 << 26u64) { 0xffffffffffffffffu64 } else { 0u64 }
  let nmask: u64 = mask ^ 0xffffffffffffffffu64
  h0 = (h0 & nmask) | (g0 & mask)
  h1 = (h1 & nmask) | (g1 & mask)
  h2 = (h2 & nmask) | (g2 & mask)
  h3 = (h3 & nmask) | (g3 & mask)
  h4 = (h4 & nmask) | ((g4_raw & 0x3ffffffu64) & mask)

  let f0: u64 = (h0 | (h1 << 26u64)) & 0xffffffffu64
  let f1: u64 = ((h1 >> 6u64) | (h2 << 20u64)) & 0xffffffffu64
  let f2: u64 = ((h2 >> 12u64) | (h3 << 14u64)) & 0xffffffffu64
  let f3: u64 = ((h3 >> 18u64) | (h4 << 8u64)) & 0xffffffffu64

  let mut acc: u64 = f0 + pad0
  w32le(tag_out, 0usize, (acc & 0xffffffffu64) as u32)
  acc = f1 + pad1 + (acc >> 32u64)
  w32le(tag_out, 4usize, (acc & 0xffffffffu64) as u32)
  acc = f2 + pad2 + (acc >> 32u64)
  w32le(tag_out, 8usize, (acc & 0xffffffffu64) as u32)
  acc = f3 + pad3 + (acc >> 32u64)
  w32le(tag_out, 12usize, (acc & 0xffffffffu64) as u32)
}

fn chacha20_poly1305_seal_ws(
  key32: &[u8], nonce12: &[u8], aad: &[u8], aad_len: usize,
  pt: &[u8], pt_len: usize, ct_out: &mut [u8], tag_out: &mut [u8],
  cc_init: &mut [u32], cc_st: &mut [u32], ks64: &mut [u8], otk64: &mut [u8], blk16: &mut [u8]
) -> ()
  requires key32.len() >= 32usize && nonce12.len() >= 12usize && aad.len() >= aad_len && pt.len() >= pt_len && ct_out.len() >= pt_len && tag_out.len() >= 16usize && cc_init.len() >= 16usize && cc_st.len() >= 16usize && ks64.len() >= 64usize && otk64.len() >= 64usize && blk16.len() >= 16usize
{
  chacha20_block_ws(key32, 0u32, nonce12, otk64, cc_init, cc_st)
  let mut off: usize = 0usize
  let mut ctr: u32 = 1u32
  while off < pt_len {
    chacha20_block_ws(key32, ctr, nonce12, ks64, cc_init, cc_st)
    let take: usize = if pt_len - off < 64usize { pt_len - off } else { 64usize }
    for i in 0usize..take { ct_out[off + i] = pt[off + i] ^ ks64[i] }
    off = off + take
    ctr = ctr + 1u32
  }
  poly1305_aead_tag_ws(otk64, aad, aad_len, ct_out, pt_len, tag_out, blk16)
}

fn chacha20_poly1305_open_ws(
  key32: &[u8], nonce12: &[u8], aad: &[u8], aad_len: usize,
  ct: &[u8], ct_len: usize, tag: &[u8], pt_out: &mut [u8],
  cc_init: &mut [u32], cc_st: &mut [u32], ks64: &mut [u8], otk64: &mut [u8],
  exp_tag: &mut [u8], blk16: &mut [u8]
) -> bool
  requires key32.len() >= 32usize && nonce12.len() >= 12usize && aad.len() >= aad_len && ct.len() >= ct_len && tag.len() >= 16usize && pt_out.len() >= ct_len && cc_init.len() >= 16usize && cc_st.len() >= 16usize && ks64.len() >= 64usize && otk64.len() >= 64usize && exp_tag.len() >= 16usize && blk16.len() >= 16usize
{
  chacha20_block_ws(key32, 0u32, nonce12, otk64, cc_init, cc_st)
  poly1305_aead_tag_ws(otk64, aad, aad_len, ct, ct_len, exp_tag, blk16)
  if !ct_eq_slice(exp_tag, tag, 16usize) { return false }
  let mut off: usize = 0usize
  let mut ctr: u32 = 1u32
  while off < ct_len {
    chacha20_block_ws(key32, ctr, nonce12, ks64, cc_init, cc_st)
    let take: usize = if ct_len - off < 64usize { ct_len - off } else { 64usize }
    for i in 0usize..take { pt_out[off + i] = ct[off + i] ^ ks64[i] }
    off = off + take
    ctr = ctr + 1u32
  }
  true
}

// ============================================================================
// 6. QUIC v1 Varints (RFC 9000 Sec. 16) & PN Reconstruction (Appendix A.3)
// ============================================================================

fn varint_size(v: u64) -> usize {
  if v <= 63u64 { return 1usize }
  if v <= 16383u64 { return 2usize }
  if v <= 1073741823u64 { return 4usize }
  if v <= MAX_VARINT { return 8usize }
  0usize
}

fn varint_encode(buf: &mut [u8], pos: usize, v: u64) -> i64 {
  if v > MAX_VARINT { return -1i64 }
  if v <= 63u64 {
    if pos + 1usize > buf.len { return -1i64 }
    buf[pos] = v as u8
    return (pos + 1usize) as i64
  }
  if v <= 16383u64 {
    if pos + 2usize > buf.len { return -1i64 }
    buf[pos] = (0x40u64 | (v >> 8u64)) as u8
    buf[pos + 1usize] = (v & 255u64) as u8
    return (pos + 2usize) as i64
  }
  if v <= 1073741823u64 {
    if pos + 4usize > buf.len { return -1i64 }
    w32be(buf, pos, (0x80000000u32 | (v as u32)))
    return (pos + 4usize) as i64
  }
  if pos + 8usize > buf.len { return -1i64 }
  w64be(buf, pos, 0xc000000000000000u64 | v)
  (pos + 8usize) as i64
}

fn varint_decode(buf: &[u8], len: usize, pos: usize, out_val: &mut [u64]) -> i64
  requires out_val.len() >= 1usize
{
  if pos >= len || len > buf.len { return -1i64 }
  let b0: u8 = buf[pos]
  let prefix: u8 = b0 >> 6u8
  if prefix == 0u8 {
    out_val[0usize] = (b0 & 0x3fu8) as u64
    return (pos + 1usize) as i64
  }
  if prefix == 1u8 {
    if pos + 2usize > len { return -1i64 }
    out_val[0usize] = (((b0 & 0x3fu8) as u64) << 8u64) | (buf[pos + 1usize] as u64)
    return (pos + 2usize) as i64
  }
  if prefix == 2u8 {
    if pos + 4usize > len { return -1i64 }
    out_val[0usize] = (r32be(buf, pos) & 0x3fffffffu32) as u64
    return (pos + 4usize) as i64
  }
  if pos + 8usize > len { return -1i64 }
  out_val[0usize] = r64be(buf, pos) & 0x3fffffffffffffffu64
  (pos + 8usize) as i64
}

// RFC 9000 Appendix A.3 DecodePacketNumber
fn quic_decode_pn(largest_pn: u64, truncated_pn: u64, pn_nbits: u32) -> u64 {
  let expected_pn: u64 = largest_pn + 1u64
  let pn_win: u64 = 1u64 << (pn_nbits as u64)
  let pn_hwin: u64 = pn_win >> 1u64
  let pn_mask: u64 = pn_win - 1u64
  let cand: u64 = (expected_pn & (0xffffffffffffffffu64 ^ pn_mask)) | (truncated_pn & pn_mask)
  if cand + pn_hwin <= expected_pn && cand < (1u64 << 62u64) - pn_win {
    return cand + pn_win
  }
  if cand > expected_pn + pn_hwin && cand >= pn_win {
    return cand - pn_win
  }
  cand
}

fn quic_make_nonce(iv12: &[u8], pn: u64, nonce_out: &mut [u8]) -> ()
  requires iv12.len() >= 12usize && nonce_out.len() >= 12usize
{
  for i in 0usize..12usize { nonce_out[i] = iv12[i] }
  for i in 0usize..8usize {
    let sh: u64 = ((7usize - i) * 8usize) as u64
    nonce_out[4usize + i] = nonce_out[4usize + i] ^ (((pn >> sh) & 255u64) as u8)
  }
}

// ============================================================================
// 7. HTTP/3 Framing (RFC 9114) & QPACK Static Table + RFC 7541 Huffman
// ============================================================================

fn huff_code_bits(ch: u8) -> u32 {
  // Returns (nbits << 24) | code for printable ASCII 0x20..0x7e
  if ch < 32u8 || ch > 126u8 { return 0u32 }
  let codes = [
    0x06000014u32, 0x0a0003f8u32, 0x0a0003f9u32, 0x0c000ffau32, 0x0d001ff9u32,
    0x06000015u32, 0x080000f8u32, 0x0b0007fau32, 0x0a0003fau32, 0x0a0003fbu32,
    0x080000f9u32, 0x0b0007fbu32, 0x080000fau32, 0x06000016u32, 0x06000017u32,
    0x06000018u32, 0x05000000u32, 0x05000001u32, 0x05000002u32, 0x06000019u32,
    0x0600001au32, 0x0600001bu32, 0x0600001cu32, 0x0600001du32, 0x0600001eu32,
    0x0600001fu32, 0x0700005cu32, 0x080000fbu32, 0x0f007ffcu32, 0x06000020u32,
    0x0c000ffbu32, 0x0a0003fcu32, 0x0d001ffau32, 0x06000021u32, 0x0700005du32,
    0x0700005eu32, 0x0700005fu32, 0x07000060u32, 0x07000061u32, 0x07000062u32,
    0x07000063u32, 0x07000064u32, 0x07000065u32, 0x07000066u32, 0x07000067u32,
    0x07000068u32, 0x07000069u32, 0x0700006au32, 0x0700006bu32, 0x0700006cu32,
    0x0700006du32, 0x0700006eu32, 0x0700006fu32, 0x07000070u32, 0x07000071u32,
    0x07000072u32, 0x080000fcu32, 0x07000073u32, 0x080000fdu32, 0x0d001ffbu32,
    0x1307fff0u32, 0x0d001ffcu32, 0x0e003ffcu32, 0x06000022u32, 0x0f007ffdu32,
    0x05000003u32, 0x06000023u32, 0x05000004u32, 0x06000024u32, 0x05000005u32,
    0x06000025u32, 0x06000026u32, 0x06000027u32, 0x05000006u32, 0x07000074u32,
    0x07000075u32, 0x06000028u32, 0x06000029u32, 0x0600002au32, 0x05000007u32,
    0x0600002bu32, 0x07000076u32, 0x0600002cu32, 0x05000008u32, 0x05000009u32,
    0x0600002du32, 0x07000077u32, 0x07000078u32, 0x07000079u32, 0x0700007au32,
    0x0700007bu32, 0x0f007ffeu32, 0x0b0007fcu32, 0x0e003ffdu32, 0x0d001ffdu32
  ]
  codes[(ch - 32u8) as usize]
}

fn huff_encode(src: &[u8], slen: usize, dst: &mut [u8]) -> i64 {
  let mut acc: u64 = 0u64
  let mut nbits: u32 = 0u32
  let mut p: usize = 0usize
  for i in 0usize..slen {
    let cb: u32 = huff_code_bits(src[i])
    if cb == 0u32 { return -1i64 }
    let l: u32 = cb >> 24u32
    let code: u64 = (cb & 0x00ffffffu32) as u64
    acc = (acc << (l as u64)) | code
    nbits = nbits + l
    while nbits >= 8u32 {
      nbits = nbits - 8u32
      if p >= dst.len { return -1i64 }
      dst[p] = ((acc >> (nbits as u64)) & 255u64) as u8
      p = p + 1usize
    }
  }
  if nbits > 0u32 {
    if p >= dst.len { return -1i64 }
    let pad: u32 = 8u32 - nbits
    let mask: u64 = (1u64 << (pad as u64)) - 1u64
    dst[p] = (((acc << (pad as u64)) | mask) & 255u64) as u8
    p = p + 1usize
  }
  p as i64
}

fn huff_decode(src: &[u8], slen: usize, dst: &mut [u8]) -> i64 {
  let mut acc: u64 = 0u64
  let mut nbits: u32 = 0u32
  let mut si: usize = 0usize
  let mut p: usize = 0usize
  while si < slen || nbits >= 5u32 {
    while nbits < 19u32 && si < slen {
      acc = (acc << 8u64) | (src[si] as u64)
      nbits = nbits + 8u32
      si = si + 1usize
    }
    if nbits < 5u32 { break }
    // Fast lookup for 5..8 bit codes
    let mut matched: bool = false
    let mut mch: u8 = 0u8
    let mut mlen: u32 = 0u32
    for ch in 32usize..127usize {
      let cb: u32 = huff_code_bits(ch as u8)
      let l: u32 = cb >> 24u32
      if l <= nbits {
        let top: u32 = ((acc >> ((nbits - l) as u64)) & ((1u64 << (l as u64)) - 1u64)) as u32
        if top == (cb & 0x00ffffffu32) {
          matched = true; mch = ch as u8; mlen = l; break
        }
      }
    }
    if matched {
      if p >= dst.len { return -1i64 }
      dst[p] = mch; p = p + 1usize
      nbits = nbits - mlen
      acc = acc & ((1u64 << (nbits as u64)) - 1u64)
    } else {
      // Must be EOS padding (all 1s, <= 7 bits) at end of stream
      if si < slen || nbits > 7u32 { return -1i64 }
      let eos_mask: u64 = (1u64 << (nbits as u64)) - 1u64
      if (acc & eos_mask) != eos_mask { return -1i64 }
      nbits = 0u32
      break
    }
  }
  if nbits > 0u32 {
    if nbits > 7u32 { return -1i64 }
    let eos_mask: u64 = (1u64 << (nbits as u64)) - 1u64
    if (acc & eos_mask) != eos_mask { return -1i64 }
  }
  p as i64
}

// QPACK Prefix Integer Encoding/Decoding (RFC 9204 Sec. 4.1.1 / RFC 7541 Sec. 5.1)
fn qpack_enc_int(buf: &mut [u8], pos: usize, prefix_bits: u32, first_mask: u8, val: u64) -> i64 {
  if pos >= buf.len { return -1i64 }
  let max_pre: u64 = (1u64 << (prefix_bits as u64)) - 1u64
  if val < max_pre {
    buf[pos] = first_mask | (val as u8)
    return (pos + 1usize) as i64
  }
  buf[pos] = first_mask | (max_pre as u8)
  let mut p: usize = pos + 1usize
  let mut rem: u64 = val - max_pre
  while rem >= 128u64 {
    if p >= buf.len { return -1i64 }
    buf[p] = ((rem & 127u64) | 128u64) as u8
    rem = rem >> 7u64
    p = p + 1usize
  }
  if p >= buf.len { return -1i64 }
  buf[p] = rem as u8
  (p + 1usize) as i64
}

fn qpack_dec_int(buf: &[u8], len: usize, pos: usize, prefix_bits: u32, out_val: &mut [u64]) -> i64
  requires out_val.len() >= 1usize
{
  if pos >= len || len > buf.len { return -1i64 }
  let max_pre: u64 = (1u64 << (prefix_bits as u64)) - 1u64
  let mut v: u64 = (buf[pos] as u64) & max_pre
  if v < max_pre {
    out_val[0usize] = v
    return (pos + 1usize) as i64
  }
  let mut p: usize = pos + 1usize
  let mut m: u64 = 0u64
  while p < len {
    let b: u64 = buf[p] as u64
    p = p + 1usize
    if m >= 56u64 { return -1i64 }
    v = v + ((b & 127u64) << m)
    if (b & 128u64) == 0u64 {
      out_val[0usize] = v
      return p as i64
    }
    m = m + 7u64
  }
  -1i64
}

// RFC 9204 Appendix A Static Table (pure byte hashing, zero str_byte for par-for purity)
fn qpack_static_hash_name(h0: u64, idx: u64) -> u64 {
  if idx == 0u64 { let b = [58u8,97u8,117u8,116u8,104u8,111u8,114u8,105u8,116u8,121u8]; if b.len() < 10usize { return 0u64 }; return fnv1a_slice(h0, &b, 10usize) }
  if idx == 1u64 { let b = [58u8,112u8,97u8,116u8,104u8]; if b.len() < 5usize { return 0u64 }; return fnv1a_slice(h0, &b, 5usize) }
  if idx == 17u64 || idx == 20u64 { let b = [58u8,109u8,101u8,116u8,104u8,111u8,100u8]; if b.len() < 7usize { return 0u64 }; return fnv1a_slice(h0, &b, 7usize) }
  if idx == 22u64 || idx == 23u64 { let b = [58u8,115u8,99u8,104u8,101u8,109u8,101u8]; if b.len() < 7usize { return 0u64 }; return fnv1a_slice(h0, &b, 7usize) }
  if idx == 25u64 || idx == 27u64 || idx == 63u64 { let b = [58u8,115u8,116u8,97u8,116u8,117u8,115u8]; if b.len() < 7usize { return 0u64 }; return fnv1a_slice(h0, &b, 7usize) }
  if idx == 31u64 { let b = [97u8,99u8,99u8,101u8,112u8,116u8,45u8,101u8,110u8,99u8,111u8,100u8,105u8,110u8,103u8]; if b.len() < 15usize { return 0u64 }; return fnv1a_slice(h0, &b, 15usize) }
  if idx == 36u64 || idx == 40u64 { let b = [99u8,97u8,99u8,104u8,101u8,45u8,99u8,111u8,110u8,116u8,114u8,111u8,108u8]; if b.len() < 13usize { return 0u64 }; return fnv1a_slice(h0, &b, 13usize) }
  if idx == 44u64 || idx == 46u64 || idx == 52u64 { let b = [99u8,111u8,110u8,116u8,101u8,110u8,116u8,45u8,116u8,121u8,112u8,101u8]; if b.len() < 12usize { return 0u64 }; return fnv1a_slice(h0, &b, 12usize) }
  if idx == 92u64 { let b = [115u8,101u8,114u8,118u8,101u8,114u8]; if b.len() < 6usize { return 0u64 }; return fnv1a_slice(h0, &b, 6usize) }
  if idx == 95u64 { let b = [117u8,115u8,101u8,114u8,45u8,97u8,103u8,101u8,110u8,116u8]; if b.len() < 10usize { return 0u64 }; return fnv1a_slice(h0, &b, 10usize) }
  0u64
}

fn qpack_static_hash_val(h0: u64, idx: u64) -> u64 {
  if idx == 1u64 { let b = [47u8]; if b.len() < 1usize { return h0 }; return fnv1a_slice(h0, &b, 1usize) }
  if idx == 17u64 { let b = [71u8,69u8,84u8]; if b.len() < 3usize { return h0 }; return fnv1a_slice(h0, &b, 3usize) }
  if idx == 20u64 { let b = [80u8,79u8,83u8,84u8]; if b.len() < 4usize { return h0 }; return fnv1a_slice(h0, &b, 4usize) }
  if idx == 22u64 { let b = [104u8,116u8,116u8,112u8]; if b.len() < 4usize { return h0 }; return fnv1a_slice(h0, &b, 4usize) }
  if idx == 23u64 { let b = [104u8,116u8,116u8,112u8,115u8]; if b.len() < 5usize { return h0 }; return fnv1a_slice(h0, &b, 5usize) }
  if idx == 25u64 { let b = [50u8,48u8,48u8]; if b.len() < 3usize { return h0 }; return fnv1a_slice(h0, &b, 3usize) }
  if idx == 27u64 { let b = [52u8,48u8,52u8]; if b.len() < 3usize { return h0 }; return fnv1a_slice(h0, &b, 3usize) }
  if idx == 46u64 { let b = [97u8,112u8,112u8,108u8,105u8,99u8,97u8,116u8,105u8,111u8,110u8,47u8,106u8,115u8,111u8,110u8]; if b.len() < 16usize { return h0 }; return fnv1a_slice(h0, &b, 16usize) }
  if idx == 52u64 { let b = [116u8,101u8,120u8,116u8,47u8,112u8,108u8,97u8,105u8,110u8]; if b.len() < 10usize { return h0 }; return fnv1a_slice(h0, &b, 10usize) }
  if idx == 63u64 { let b = [50u8,48u8,52u8]; if b.len() < 3usize { return h0 }; return fnv1a_slice(h0, &b, 3usize) }
  h0
}

fn qpack_encode_request_bytes(
  is_post: bool, auth: &[u8], alen: usize, path: &[u8], plen: usize, use_huffman: bool,
  out: &mut [u8], hbuf: &mut [u8]
) -> i64 {
  if out.len < 8usize { return -1i64 }
  out[0usize] = 0x00u8
  out[1usize] = 0x00u8
  let mut p: usize = 2usize
  let m_idx: u64 = if is_post { 20u64 } else { 17u64 }
  let r1: i64 = qpack_enc_int(out, p, 6u32, 0xc0u8, m_idx)
  if r1 < 0i64 { return -1i64 }
  p = r1 as usize
  let r2: i64 = qpack_enc_int(out, p, 6u32, 0xc0u8, 23u64)
  if r2 < 0i64 { return -1i64 }
  p = r2 as usize
  let r3: i64 = qpack_enc_int(out, p, 4u32, 0x50u8, 0u64)
  if r3 < 0i64 { return -1i64 }
  p = r3 as usize
  if use_huffman {
    let hl: i64 = huff_encode(auth, alen, hbuf)
    if hl < 0i64 { return -1i64 }
    let r3b: i64 = qpack_enc_int(out, p, 7u32, 0x80u8, hl as u64)
    if r3b < 0i64 || (r3b as usize) + (hl as usize) > out.len { return -1i64 }
    p = r3b as usize
    copy_bytes(out, p, hbuf, 0usize, hl as usize); p = p + (hl as usize)
  } else {
    let r3b: i64 = qpack_enc_int(out, p, 7u32, 0x00u8, alen as u64)
    if r3b < 0i64 || (r3b as usize) + alen > out.len { return -1i64 }
    p = r3b as usize
    copy_bytes(out, p, auth, 0usize, alen); p = p + alen
  }
  let r4: i64 = qpack_enc_int(out, p, 4u32, 0x50u8, 1u64)
  if r4 < 0i64 { return -1i64 }
  p = r4 as usize
  let r4b: i64 = qpack_enc_int(out, p, 7u32, 0x00u8, plen as u64)
  if r4b < 0i64 || (r4b as usize) + plen > out.len { return -1i64 }
  p = r4b as usize
  copy_bytes(out, p, path, 0usize, plen); p = p + plen
  qpack_enc_int(out, p, 6u32, 0xc0u8, 46u64)
}

fn qpack_encode_response_200(out: &mut [u8]) -> i64 {
  if out.len < 6usize { return -1i64 }
  out[0usize] = 0x00u8
  out[1usize] = 0x00u8
  let mut p: usize = 2usize
  let r1: i64 = qpack_enc_int(out, p, 6u32, 0xc0u8, 25u64)
  if r1 < 0i64 { return -1i64 }
  p = r1 as usize
  qpack_enc_int(out, p, 6u32, 0xc0u8, 46u64)
}

fn qpack_decode_block(
  buf: &[u8], len: usize, out_hash: &mut [u64], out_hdrs: &mut [u64],
  val_tmp: &mut [u64], dec_tmp: &mut [u8]
) -> i32
  requires out_hash.len() >= 1usize && out_hdrs.len() >= 1usize && val_tmp.len() >= 1usize && dec_tmp.len() >= 128usize
{
  if len < 2usize || len > buf.len { return ERR_BAD_QPACK }
  let p0: i64 = qpack_dec_int(buf, len, 0usize, 8u32, val_tmp)
  if p0 < 0i64 || val_tmp[0usize] != 0u64 { return ERR_BAD_QPACK }
  let p1: i64 = qpack_dec_int(buf, len, p0 as usize, 7u32, val_tmp)
  if p1 < 0i64 || val_tmp[0usize] != 0u64 { return ERR_BAD_QPACK }
  let mut p: usize = p1 as usize
  let mut h: u64 = out_hash[0usize]
  let mut cnt: u64 = 0u64
  while p < len {
    let b: u8 = buf[p]
    if (b & 0x80u8) != 0u8 {
      if (b & 0x40u8) == 0u8 { return ERR_BAD_QPACK }
      let np: i64 = qpack_dec_int(buf, len, p, 6u32, val_tmp)
      if np < 0i64 || val_tmp[0usize] > 98u64 { return ERR_BAD_QPACK }
      let idx: u64 = val_tmp[0usize]
      let hn: u64 = qpack_static_hash_name(h, idx)
      if hn == 0u64 { return ERR_BAD_QPACK }
      h = wrapping_mul(hn ^ 58u64, FNV_PRIME)
      h = qpack_static_hash_val(h, idx)
      p = np as usize
      cnt = cnt + 1u64
    } else if (b & 0xc0u8) == 0x40u8 {
      if (b & 0x10u8) == 0u8 { return ERR_BAD_QPACK }
      let np: i64 = qpack_dec_int(buf, len, p, 4u32, val_tmp)
      if np < 0i64 || val_tmp[0usize] > 98u64 { return ERR_BAD_QPACK }
      let hn: u64 = qpack_static_hash_name(h, val_tmp[0usize])
      if hn == 0u64 { return ERR_BAD_QPACK }
      p = np as usize
      if p >= len { return ERR_BAD_QPACK }
      let is_huff: bool = (buf[p] & 0x80u8) != 0u8
      let vp: i64 = qpack_dec_int(buf, len, p, 7u32, val_tmp)
      if vp < 0i64 { return ERR_BAD_QPACK }
      let vlen: usize = val_tmp[0usize] as usize
      p = vp as usize
      if vlen > len - p { return ERR_BAD_QPACK }
      h = wrapping_mul(hn ^ 58u64, FNV_PRIME)
      if is_huff {
        let dl: i64 = huff_decode(&buf[p..(p + vlen)], vlen, dec_tmp)
        if dl < 0i64 { return ERR_BAD_QPACK }
        h = fnv1a_bytes(h, dec_tmp, 0usize, dl as usize)
      } else {
        h = fnv1a_bytes(h, buf, p, vlen)
      }
      p = p + vlen
      cnt = cnt + 1u64
    } else {
      return ERR_BAD_QPACK
    }
  }
  out_hash[0usize] = h
  out_hdrs[0usize] = out_hdrs[0usize] + cnt
  QUIC_OK
}

fn h3_write_frame(dst: &mut [u8], pos: usize, ftype: u64, payload: &[u8], plen: usize) -> i64 {
  let p1: i64 = varint_encode(dst, pos, ftype)
  if p1 < 0i64 { return -1i64 }
  let p2: i64 = varint_encode(dst, p1 as usize, plen as u64)
  if p2 < 0i64 || (p2 as usize) + plen > dst.len { return -1i64 }
  copy_bytes(dst, p2 as usize, payload, 0usize, plen)
  ((p2 as usize) + plen) as i64
}

fn h3_parse_stream(
  buf: &[u8], len: usize, out_hash: &mut [u64], out_hdrs: &mut [u64],
  val_tmp: &mut [u64], dec_tmp: &mut [u8]
) -> i32
  requires out_hash.len() >= 1usize && out_hdrs.len() >= 1usize && val_tmp.len() >= 1usize && dec_tmp.len() >= 128usize
{
  let mut p: usize = 0usize
  while p < len {
    let p1: i64 = varint_decode(buf, len, p, val_tmp)
    if p1 < 0i64 { return ERR_BAD_VARINT }
    let ftype: u64 = val_tmp[0usize]
    let p2: i64 = varint_decode(buf, len, p1 as usize, val_tmp)
    if p2 < 0i64 { return ERR_BAD_VARINT }
    let flen: usize = val_tmp[0usize] as usize
    p = p2 as usize
    if flen > len - p { return ERR_TRUNCATED }
    if ftype == H3_HEADERS {
      let rc: i32 = qpack_decode_block(&buf[p..(p + flen)], flen, out_hash, out_hdrs, val_tmp, dec_tmp)
      if rc != QUIC_OK { return rc }
    } else if ftype == H3_DATA {
      out_hash[0usize] = fnv1a_bytes(out_hash[0usize], buf, p, flen)
    } else if ftype == H3_SETTINGS {
      out_hash[0usize] = fnv1a_bytes(out_hash[0usize], buf, p, flen)
    } else {
      return ERR_UNKNOWN_FRAME
    }
    p = p + flen
  }
  QUIC_OK
}

// ============================================================================
// 8. QUIC v1 Packet Seal / Open (Initial AES-128-GCM + 1-RTT ChaCha20-Poly1305)
// ============================================================================

fn quic_seal_initial_ws(
  dcid8: &[u8], scid8: &[u8], pn: u64,
  plain: &[u8], plain_len: usize, pkt_out: &mut [u8],
  ae_rk: &[u32], tbl_hi: &[u64], tbl_lo: &[u64], te0: &[u32], red: &[u64], iv12: &[u8], hp_rk: &[u32],
  nonce12: &mut [u8], ctr: &mut [u8], ks: &mut [u8], mask16: &mut [u8], y: &mut [u64]
) -> i64
  requires dcid8.len() >= 8usize && scid8.len() >= 8usize && plain.len() >= plain_len && pkt_out.len() >= 64usize + plain_len + 16usize && ae_rk.len() >= 44usize && tbl_hi.len() >= 16usize && tbl_lo.len() >= 16usize && te0.len() >= 256usize && red.len() >= 16usize && iv12.len() >= 12usize && hp_rk.len() >= 44usize && nonce12.len() >= 12usize && ctr.len() >= 16usize && ks.len() >= 16usize && mask16.len() >= 16usize && y.len() >= 2usize
{
  // Long Header Initial: 1100 0001 (Form=1, Fixed=1, Type=00 Initial, Res=00, PNLen=01 -> 2 bytes)
  let pn_len: usize = 2usize
  if pkt_out.len() < 24usize { return -1i64 }
  pkt_out[0usize] = 0xc1u8
  w32be(pkt_out, 1usize, QUIC_V1)
  pkt_out[5usize] = 8u8
  copy_bytes(pkt_out, 6usize, dcid8, 0usize, 8usize)
  pkt_out[14usize] = 8u8
  copy_bytes(pkt_out, 15usize, scid8, 0usize, 8usize)
  pkt_out[23usize] = 0u8 // Token length = 0
  let mut p: usize = 24usize
  let rem_len: u64 = (pn_len + plain_len + 16usize) as u64
  let lp: i64 = varint_encode(pkt_out, p, rem_len)
  if lp < 0i64 { return -1i64 }
  p = lp as usize
  let pn_off: usize = p
  let pn_off1: usize = pn_off + 1usize
  if pn_off1 >= pkt_out.len() { return -1i64 }
  pkt_out[pn_off] = ((pn >> 8u64) & 255u64) as u8
  pkt_out[pn_off1] = (pn & 255u64) as u8
  p = p + pn_len
  let hdr_len: usize = p

  quic_make_nonce(iv12, pn, nonce12)
  region sr_tmp {
    let mut aad_buf = alloc<u8>(64usize) in sr_tmp
    let mut ct_buf = alloc<u8>(plain_len) in sr_tmp
    let mut tg_buf = alloc<u8>(16usize) in sr_tmp
    copy_bytes(aad_buf, 0usize, pkt_out, 0usize, hdr_len)
    if aad_buf.len() < hdr_len || ct_buf.len() < plain_len || tg_buf.len() < 16usize {
      return -1i64
    }
    aes128_gcm_seal_ws(
      ae_rk, tbl_hi, tbl_lo, te0, red, nonce12,
      aad_buf, hdr_len,
      plain, plain_len,
      ct_buf,
      tg_buf,
      ctr, ks, y
    )
    copy_bytes(pkt_out, hdr_len, ct_buf, 0usize, plain_len)
    copy_bytes(pkt_out, hdr_len + plain_len, tg_buf, 0usize, 16usize)
  }
  let total_len: usize = hdr_len + plain_len + 16usize
  // RFC 9001 Sec. 5.4.3 Header Protection: sample at pn_off + 4 (16 bytes)
  let samp_off: usize = pn_off + 4usize
  if samp_off + 16usize > total_len { return -1i64 }
  region hp_r {
    let mut samp_buf = alloc<u8>(16usize) in hp_r
    copy_bytes(samp_buf, 0usize, pkt_out, samp_off, 16usize)
    aes128_encrypt_block_u32(hp_rk, samp_buf, mask16, te0)
  }
  pkt_out[0usize] = pkt_out[0usize] ^ (mask16[0usize] & 0x0fu8)
  for i in 0usize..pn_len {
    pkt_out[pn_off + i] = pkt_out[pn_off + i] ^ mask16[1usize + i]
  }
  total_len as i64
}

fn quic_open_initial_ws(
  pkt: &[u8], pkt_len: usize, expected_dcid8: &[u8], largest_pn: u64,
  plain_out: &mut [u8], pn_out: &mut [u64], plen_out: &mut [usize],
  ae_rk: &[u32], tbl_hi: &[u64], tbl_lo: &[u64], te0: &[u32], red: &[u64], iv12: &[u8], hp_rk: &[u32],
  work_hdr: &mut [u8], nonce12: &mut [u8], ctr: &mut [u8], ks: &mut [u8],
  mask16: &mut [u8], exp_tag: &mut [u8], y: &mut [u64], val_tmp: &mut [u64]
) -> i32
  requires pkt.len() >= pkt_len && expected_dcid8.len() >= 8usize && plain_out.len() >= MAX_PKT && pn_out.len() >= 1usize && plen_out.len() >= 1usize && ae_rk.len() >= 44usize && tbl_hi.len() >= 16usize && tbl_lo.len() >= 16usize && te0.len() >= 256usize && red.len() >= 16usize && iv12.len() >= 12usize && hp_rk.len() >= 44usize && work_hdr.len() >= 64usize && nonce12.len() >= 12usize && ctr.len() >= 16usize && ks.len() >= 16usize && mask16.len() >= 16usize && exp_tag.len() >= 16usize && y.len() >= 2usize && val_tmp.len() >= 1usize
{
  if pkt_len < 28usize { return ERR_TRUNCATED }
  let f0: u8 = pkt[0usize]
  if (f0 & 0x80u8) == 0u8 || (f0 & 0x40u8) == 0u8 { return ERR_RESERVED_BITS }
  if ((f0 >> 4u8) & 0x03u8) != 0u8 { return ERR_BAD_MAGIC }
  if pkt.len() < 5usize { return ERR_TRUNCATED }
  if r32be(pkt, 1usize) != QUIC_V1 { return ERR_BAD_MAGIC }
  let dcid_len: usize = pkt[5usize] as usize
  if dcid_len != 8usize || 6usize + dcid_len + 1usize > pkt_len { return ERR_TRUNCATED }
  let dcid_s = &pkt[6usize..14usize]
  if dcid_s.len() < 8usize { return ERR_TRUNCATED }
  if !ct_eq_slice(dcid_s, expected_dcid8, 8usize) { return ERR_BAD_MAGIC }
  let scid_len: usize = pkt[14usize] as usize
  let mut p: usize = 15usize + scid_len
  if p >= pkt_len { return ERR_TRUNCATED }
  let tp: i64 = varint_decode(pkt, pkt_len, p, val_tmp)
  if tp < 0i64 { return ERR_BAD_VARINT }
  let tok_len: usize = val_tmp[0usize] as usize
  p = tp as usize
  if tok_len > pkt_len - p { return ERR_TRUNCATED }
  p = p + tok_len
  let lp: i64 = varint_decode(pkt, pkt_len, p, val_tmp)
  if lp < 0i64 { return ERR_BAD_VARINT }
  let rem_len: usize = val_tmp[0usize] as usize
  p = lp as usize
  if rem_len != pkt_len - p || rem_len < 20usize { return ERR_TRUNCATED }

  let pn_off: usize = p
  let samp_off: usize = pn_off + 4usize
  if samp_off + 16usize > pkt_len || pn_off + 4usize > 64usize { return ERR_TRUNCATED }
  let samp_s = &pkt[samp_off..(samp_off + 16usize)]
  if samp_s.len() < 16usize { return ERR_TRUNCATED }
  aes128_encrypt_block_u32(hp_rk, samp_s, mask16, te0)
  let unprot_f0: u8 = f0 ^ (mask16[0usize] & 0x0fu8)
  // RFC 9000 Sec. 17.2: Long Header reserved bits 0x0C MUST be zero
  if (unprot_f0 & 0x0cu8) != 0u8 { return ERR_RESERVED_BITS }
  let pn_len: usize = ((unprot_f0 & 0x03u8) as usize) + 1usize
  if pn_off + pn_len + 16usize > pkt_len { return ERR_TRUNCATED }

  let hdr_len: usize = pn_off + pn_len
  copy_bytes(work_hdr, 0usize, pkt, 0usize, hdr_len)
  work_hdr[0usize] = unprot_f0
  let mut trunc_pn: u64 = 0u64
  for i in 0usize..pn_len {
    let b: u8 = pkt[pn_off + i] ^ mask16[1usize + i]
    work_hdr[pn_off + i] = b
    trunc_pn = (trunc_pn << 8u64) | (b as u64)
  }
  let full_pn: u64 = quic_decode_pn(largest_pn, trunc_pn, (pn_len * 8usize) as u32)
  let ct_len: usize = pkt_len - hdr_len - 16usize
  if ct_len == 0usize || ct_len > MAX_PKT { return ERR_TRUNCATED }

  quic_make_nonce(iv12, full_pn, nonce12)
  let aad_s = &work_hdr[0usize..hdr_len]
  let ct_s = &pkt[hdr_len..(hdr_len + ct_len)]
  let tg_s = &pkt[(hdr_len + ct_len)..(hdr_len + ct_len + 16usize)]
  let po_s = &mut plain_out[0usize..ct_len]
  if aad_s.len() < hdr_len || ct_s.len() < ct_len || tg_s.len() < 16usize || po_s.len() < ct_len {
    return ERR_TRUNCATED
  }
  let ok: bool = aes128_gcm_open_ws(
    ae_rk, tbl_hi, tbl_lo, te0, red, nonce12,
    aad_s, hdr_len,
    ct_s, ct_len,
    tg_s,
    po_s,
    ctr, ks, exp_tag, y
  )
  if !ok { return ERR_BAD_TAG }
  pn_out[0usize] = full_pn
  plen_out[0usize] = ct_len
  QUIC_OK
}

fn quic_seal_short_ws(
  dcid8: &[u8], pn: u64, plain: &[u8], plain_len: usize, pkt_out: &mut [u8],
  key32: &[u8], iv12: &[u8], hp32: &[u8],
  nonce12: &mut [u8], cc_init: &mut [u32], cc_st: &mut [u32],
  ks64: &mut [u8], otk64: &mut [u8], blk16: &mut [u8]
) -> i64
  requires dcid8.len() >= 8usize && plain.len() >= plain_len && pkt_out.len() >= 32usize + plain_len + 16usize && key32.len() >= 32usize && iv12.len() >= 12usize && hp32.len() >= 32usize && nonce12.len() >= 12usize && cc_init.len() >= 16usize && cc_st.len() >= 16usize && ks64.len() >= 64usize && otk64.len() >= 64usize && blk16.len() >= 16usize
{
  // Short Header (1-RTT): 0100 0001 (Form=0, Fixed=1, Spin=0, Res=00, KP=0, PNLen=01 -> 2 bytes)
  let pn_len: usize = 2usize
  pkt_out[0usize] = 0x41u8
  copy_bytes(pkt_out, 1usize, dcid8, 0usize, 8usize)
  let pn_off: usize = 9usize
  pkt_out[pn_off] = ((pn >> 8u64) & 255u64) as u8
  pkt_out[pn_off + 1usize] = (pn & 255u64) as u8
  let hdr_len: usize = pn_off + pn_len

  quic_make_nonce(iv12, pn, nonce12)
  region sr_tmp {
    let mut aad_buf = alloc<u8>(64usize) in sr_tmp
    let mut ct_buf = alloc<u8>(plain_len) in sr_tmp
    let mut tg_buf = alloc<u8>(16usize) in sr_tmp
    copy_bytes(aad_buf, 0usize, pkt_out, 0usize, hdr_len)
    if aad_buf.len() < hdr_len || ct_buf.len() < plain_len || tg_buf.len() < 16usize {
      return -1i64
    }
    chacha20_poly1305_seal_ws(
      key32, nonce12, aad_buf, hdr_len,
      plain, plain_len,
      ct_buf,
      tg_buf,
      cc_init, cc_st, ks64, otk64, blk16
    )
    copy_bytes(pkt_out, hdr_len, ct_buf, 0usize, plain_len)
    copy_bytes(pkt_out, hdr_len + plain_len, tg_buf, 0usize, 16usize)
  }
  let total_len: usize = hdr_len + plain_len + 16usize
  // RFC 9001 Sec. 5.4.4 ChaCha20 Header Protection: counter = sample[0..4] LE, nonce = sample[4..16]
  let samp_off: usize = pn_off + 4usize
  if samp_off + 16usize > total_len || pkt_out.len() < samp_off + 4usize { return -1i64 }
  let hp_ctr: u32 = r32le(pkt_out, samp_off)
  region hp_r {
    let mut hp_nonce = alloc<u8>(12usize) in hp_r
    copy_bytes(hp_nonce, 0usize, pkt_out, samp_off + 4usize, 12usize)
    chacha20_block_ws(hp32, hp_ctr, hp_nonce, ks64, cc_init, cc_st)
  }
  pkt_out[0usize] = pkt_out[0usize] ^ (ks64[0usize] & 0x1fu8)
  for i in 0usize..pn_len {
    pkt_out[pn_off + i] = pkt_out[pn_off + i] ^ ks64[1usize + i]
  }
  total_len as i64
}

fn quic_open_short_ws(
  pkt: &[u8], pkt_len: usize, expected_dcid8: &[u8], largest_pn: u64,
  plain_out: &mut [u8], pn_out: &mut [u64], plen_out: &mut [usize],
  key32: &[u8], iv12: &[u8], hp32: &[u8],
  work_hdr: &mut [u8], nonce12: &mut [u8], cc_init: &mut [u32], cc_st: &mut [u32],
  ks64: &mut [u8], otk64: &mut [u8], exp_tag: &mut [u8], blk16: &mut [u8]
) -> i32
  requires pkt.len() >= pkt_len && expected_dcid8.len() >= 8usize && plain_out.len() >= MAX_PKT && pn_out.len() >= 1usize && plen_out.len() >= 1usize && key32.len() >= 32usize && iv12.len() >= 12usize && hp32.len() >= 32usize && work_hdr.len() >= 64usize && nonce12.len() >= 12usize && cc_init.len() >= 16usize && cc_st.len() >= 16usize && ks64.len() >= 64usize && otk64.len() >= 64usize && exp_tag.len() >= 16usize && blk16.len() >= 16usize
{
  if pkt_len < 29usize { return ERR_TRUNCATED }
  let f0: u8 = pkt[0usize]
  if (f0 & 0x80u8) != 0u8 || (f0 & 0x40u8) == 0u8 { return ERR_RESERVED_BITS }
  let dcid_s = &pkt[1usize..9usize]
  if dcid_s.len() < 8usize { return ERR_TRUNCATED }
  if !ct_eq_slice(dcid_s, expected_dcid8, 8usize) { return ERR_BAD_MAGIC }
  let pn_off: usize = 9usize
  let samp_off: usize = pn_off + 4usize
  if samp_off + 16usize > pkt_len || pkt.len() < samp_off + 4usize { return ERR_TRUNCATED }
  let hp_nonce_s = &pkt[(samp_off + 4usize)..(samp_off + 16usize)]
  if hp_nonce_s.len() < 12usize { return ERR_TRUNCATED }

  let hp_ctr: u32 = r32le(pkt, samp_off)
  chacha20_block_ws(hp32, hp_ctr, hp_nonce_s, ks64, cc_init, cc_st)
  let unprot_f0: u8 = f0 ^ (ks64[0usize] & 0x1fu8)
  // RFC 9000 Sec. 17.3: Short Header reserved bits 0x18 MUST be zero
  if (unprot_f0 & 0x18u8) != 0u8 { return ERR_RESERVED_BITS }
  let pn_len: usize = ((unprot_f0 & 0x03u8) as usize) + 1usize
  let hdr_len: usize = pn_off + pn_len
  if hdr_len + 16usize >= pkt_len { return ERR_TRUNCATED }

  copy_bytes(work_hdr, 0usize, pkt, 0usize, hdr_len)
  work_hdr[0usize] = unprot_f0
  let mut trunc_pn: u64 = 0u64
  for i in 0usize..pn_len {
    let b: u8 = pkt[pn_off + i] ^ ks64[1usize + i]
    work_hdr[pn_off + i] = b
    trunc_pn = (trunc_pn << 8u64) | (b as u64)
  }
  let full_pn: u64 = quic_decode_pn(largest_pn, trunc_pn, (pn_len * 8usize) as u32)
  let ct_len: usize = pkt_len - hdr_len - 16usize
  if ct_len > MAX_PKT { return ERR_TRUNCATED }

  quic_make_nonce(iv12, full_pn, nonce12)
  let aad_s = &work_hdr[0usize..hdr_len]
  let ct_s = &pkt[hdr_len..(hdr_len + ct_len)]
  let tg_s = &pkt[(hdr_len + ct_len)..(hdr_len + ct_len + 16usize)]
  let po_s = &mut plain_out[0usize..ct_len]
  if aad_s.len() < hdr_len || ct_s.len() < ct_len || tg_s.len() < 16usize || po_s.len() < ct_len {
    return ERR_TRUNCATED
  }
  let ok: bool = chacha20_poly1305_open_ws(
    key32, nonce12, aad_s, hdr_len,
    ct_s, ct_len,
    tg_s,
    po_s,
    cc_init, cc_st, ks64, otk64, exp_tag, blk16
  )
  if !ok { return ERR_BAD_TAG }
  pn_out[0usize] = full_pn
  plen_out[0usize] = ct_len
  QUIC_OK
}

// ============================================================================
// 9. QUIC Frame Builder/Parser & Stream Multiplexing (Zero HoL Blocking)
// ============================================================================

fn quic_parse_frames_and_mux(
  plain: &[u8], plen: usize,
  s_buf: &mut [u8], s_got0: &mut [usize], s_gap_off: &mut [usize], s_gap_len: &mut [usize],
  s_fin: &mut [u8], s_deliv: &mut [u8],
  stats: &mut [u64], val_tmp: &mut [u64], dec_tmp: &mut [u8]
) -> i32
  requires plain.len() >= plen && s_buf.len() >= MAX_STREAMS * STREAM_BUF_CAP && s_got0.len() >= MAX_STREAMS && s_gap_off.len() >= MAX_STREAMS && s_gap_len.len() >= MAX_STREAMS && s_fin.len() >= MAX_STREAMS && s_deliv.len() >= MAX_STREAMS && stats.len() >= 8usize && val_tmp.len() >= 1usize && dec_tmp.len() >= 128usize
{
  // stats: [0]=digest, [1]=pkts, [2]=frames, [3]=streams_delivered, [4]=hol_iso, [5]=h3_headers, [6]=acks, [7]=closed
  let mut p: usize = 0usize
  let mut h_val: u64 = stats[0usize]
  let mut hdr_val: u64 = stats[5usize]
  while p < plen {
    let p1: i64 = varint_decode(plain, plen, p, val_tmp)
    if p1 < 0i64 { return ERR_BAD_VARINT }
    let ftype: u64 = val_tmp[0usize]
    p = p1 as usize
    if ftype == FRM_PADDING {
      while p < plen && plain[p] == 0u8 { p = p + 1usize }
      stats[2usize] = stats[2usize] + 1u64
    } else if ftype == FRM_PING {
      stats[2usize] = stats[2usize] + 1u64
      h_val = fnv1a_u64(h_val, 0x50494e47u64)
    } else if ftype == FRM_ACK {
      let a1: i64 = varint_decode(plain, plen, p, val_tmp)
      if a1 < 0i64 { return ERR_BAD_VARINT }
      let largest_ack: u64 = val_tmp[0usize]
      let a2: i64 = varint_decode(plain, plen, a1 as usize, val_tmp)
      if a2 < 0i64 { return ERR_BAD_VARINT }
      let a3: i64 = varint_decode(plain, plen, a2 as usize, val_tmp)
      if a3 < 0i64 { return ERR_BAD_VARINT }
      let range_cnt: u64 = val_tmp[0usize]
      if range_cnt > 16u64 { return ERR_TRUNCATED }
      let a4: i64 = varint_decode(plain, plen, a3 as usize, val_tmp)
      if a4 < 0i64 { return ERR_BAD_VARINT }
      let first_range: u64 = val_tmp[0usize]
      if first_range > largest_ack { return ERR_STREAM_OVERFLOW }
      let mut smallest: u64 = largest_ack - first_range
      p = a4 as usize
      for _ri in 0usize..(range_cnt as usize) {
        let g1: i64 = varint_decode(plain, plen, p, val_tmp)
        if g1 < 0i64 { return ERR_BAD_VARINT }
        let gap: u64 = val_tmp[0usize]
        let g2: i64 = varint_decode(plain, plen, g1 as usize, val_tmp)
        if g2 < 0i64 { return ERR_BAD_VARINT }
        let rlen: u64 = val_tmp[0usize]
        if gap + 2u64 > smallest { return ERR_STREAM_OVERFLOW }
        let hi: u64 = smallest - gap - 2u64
        if rlen > hi { return ERR_STREAM_OVERFLOW }
        smallest = hi - rlen
        p = g2 as usize
      }
      stats[2usize] = stats[2usize] + 1u64
      stats[6usize] = stats[6usize] + 1u64
      h_val = fnv1a_u64(h_val, largest_ack ^ (range_cnt << 16u64))
    } else if ftype == FRM_CRYPTO {
      let c1: i64 = varint_decode(plain, plen, p, val_tmp)
      if c1 < 0i64 { return ERR_BAD_VARINT }
      let coff: u64 = val_tmp[0usize]
      let c2: i64 = varint_decode(plain, plen, c1 as usize, val_tmp)
      if c2 < 0i64 { return ERR_BAD_VARINT }
      let clen: u64 = val_tmp[0usize]
      p = c2 as usize
      if coff > MAX_VARINT - clen || clen > ((plen - p) as u64) { return ERR_STREAM_OVERFLOW }
      h_val = fnv1a_bytes(h_val, plain, p, clen as usize)
      p = p + (clen as usize)
      stats[2usize] = stats[2usize] + 1u64
    } else if ftype >= FRM_STREAM_BASE && ftype <= 0x0fu64 {
      let has_off: bool = (ftype & 0x04u64) != 0u64
      let has_len: bool = (ftype & 0x02u64) != 0u64
      let is_fin: bool = (ftype & 0x01u64) != 0u64
      let s1: i64 = varint_decode(plain, plen, p, val_tmp)
      if s1 < 0i64 { return ERR_BAD_VARINT }
      let sid: u64 = val_tmp[0usize]
      p = s1 as usize
      let mut soff: u64 = 0u64
      if has_off {
        let s2: i64 = varint_decode(plain, plen, p, val_tmp)
        if s2 < 0i64 { return ERR_BAD_VARINT }
        soff = val_tmp[0usize]
        p = s2 as usize
      }
      let mut slen: u64 = (plen - p) as u64
      if has_len {
        let s3: i64 = varint_decode(plain, plen, p, val_tmp)
        if s3 < 0i64 { return ERR_BAD_VARINT }
        slen = val_tmp[0usize]
        p = s3 as usize
      }
      if soff > MAX_VARINT - slen || slen > ((plen - p) as u64) { return ERR_STREAM_OVERFLOW }
      if soff + slen > (STREAM_BUF_CAP as u64) { return ERR_STREAM_OVERFLOW }
      let slot: usize = ((sid >> 2u64) & 3u64) as usize
      if slot >= MAX_STREAMS { return ERR_STREAM_OVERFLOW }
      let base: usize = slot * STREAM_BUF_CAP
      copy_bytes(s_buf, base + (soff as usize), plain, p, slen as usize)
      if soff == 0u64 {
        s_got0[slot] = slen as usize
      } else {
        s_gap_off[slot] = soff as usize
        s_gap_len[slot] = slen as usize
      }
      if is_fin { s_fin[slot] = 1u8 }
      // Check if stream has contiguous data from 0 to FIN
      if s_got0[slot] > 0usize && s_deliv[slot] == 0u8 {
        let mut total_ready: usize = s_got0[slot]
        if s_gap_len[slot] > 0usize && s_gap_off[slot] == total_ready {
          total_ready = total_ready + s_gap_len[slot]
          s_gap_len[slot] = 0usize
        }
        if s_fin[slot] == 1u8 && s_gap_len[slot] == 0usize {
          // If stream 0 is currently blocked on a gap and another stream delivers -> HoL-isolated!
          if slot != 0usize && s_got0[0usize] == 0usize && s_gap_len[0usize] > 0usize {
            stats[4usize] = stats[4usize] + 1u64
          }
          let mut h_box = [h_val]
          let mut hdr_box = [hdr_val]
          if (&mut h_box).len() < 1usize || (&mut hdr_box).len() < 1usize { return ERR_TRUNCATED }
          let rc_h3: i32 = h3_parse_stream(
            &s_buf[base..(base + total_ready)], total_ready,
            &mut h_box, &mut hdr_box, val_tmp, dec_tmp
          )
          if rc_h3 != QUIC_OK { return rc_h3 }
          h_val = h_box[0usize]
          hdr_val = hdr_box[0usize]
          s_deliv[slot] = 1u8
          stats[3usize] = stats[3usize] + 1u64
        }
      }
      p = p + (slen as usize)
      stats[2usize] = stats[2usize] + 1u64
    } else if ftype == FRM_CONN_CLOSE || ftype == FRM_APP_CLOSE {
      let e1: i64 = varint_decode(plain, plen, p, val_tmp)
      if e1 < 0i64 { return ERR_BAD_VARINT }
      let errc: u64 = val_tmp[0usize]
      p = e1 as usize
      if ftype == FRM_CONN_CLOSE {
        let e2: i64 = varint_decode(plain, plen, p, val_tmp)
        if e2 < 0i64 { return ERR_BAD_VARINT }
        p = e2 as usize
      }
      let e3: i64 = varint_decode(plain, plen, p, val_tmp)
      if e3 < 0i64 { return ERR_BAD_VARINT }
      let rlen: usize = val_tmp[0usize] as usize
      p = e3 as usize
      if rlen > plen - p { return ERR_TRUNCATED }
      h_val = fnv1a_u64(h_val, errc)
      h_val = fnv1a_bytes(h_val, plain, p, rlen)
      p = p + rlen
      stats[2usize] = stats[2usize] + 1u64
      stats[7usize] = 1u64
    } else {
      return ERR_UNKNOWN_FRAME
    }
  }
  stats[0usize] = h_val
  stats[5usize] = hdr_val
  QUIC_OK
}

// ============================================================================
// 10. Full 8-Packet .q3b Session Builder & Strict Verifier
// ============================================================================

fn derive_1rtt_keys_ws(
  init_sec: &[u8], is_client: bool,
  key32_out: &mut [u8], iv12_out: &mut [u8], hp32_out: &mut [u8],
  k: &[u32], st: &mut [u32], w: &mut [u32], blk: &mut [u8],
  kpad: &mut [u8], inner: &mut [u8], info: &mut [u8], tmp32: &mut [u8], app_sec: &mut [u8]
) -> ()
  requires init_sec.len() >= 32usize && key32_out.len() >= 32usize && iv12_out.len() >= 12usize && hp32_out.len() >= 32usize && k.len() >= 64usize && st.len() >= 8usize && w.len() >= 64usize && blk.len() >= 64usize && kpad.len() >= 64usize && inner.len() >= 192usize && info.len() >= 64usize && tmp32.len() >= 32usize && app_sec.len() >= 32usize
{
  let l_cap = [99u8,32u8,97u8,112u8,32u8,116u8,114u8,97u8,102u8,102u8,105u8,99u8]
  let l_sap = [115u8,32u8,97u8,112u8,32u8,116u8,114u8,97u8,102u8,102u8,105u8,99u8]
  let l_key = [113u8,117u8,105u8,99u8,32u8,107u8,101u8,121u8]
  let l_iv  = [113u8,117u8,105u8,99u8,32u8,105u8,118u8]
  let l_hp  = [113u8,117u8,105u8,99u8,32u8,104u8,112u8]
  if l_cap.len() < 12usize || l_sap.len() < 12usize || l_key.len() < 8usize || l_iv.len() < 7usize || l_hp.len() < 7usize {
    return
  }
  if is_client {
    hkdf_expand_label_ws(init_sec, &l_cap, 12usize, app_sec, 32usize, k, st, w, blk, kpad, inner, info, tmp32)
  } else {
    hkdf_expand_label_ws(init_sec, &l_sap, 12usize, app_sec, 32usize, k, st, w, blk, kpad, inner, info, tmp32)
  }
  hkdf_expand_label_ws(app_sec, &l_key, 8usize, key32_out, 32usize, k, st, w, blk, kpad, inner, info, tmp32)
  hkdf_expand_label_ws(app_sec, &l_iv, 7usize, iv12_out, 12usize, k, st, w, blk, kpad, inner, info, tmp32)
  hkdf_expand_label_ws(app_sec, &l_hp, 7usize, hp32_out, 32usize, k, st, w, blk, kpad, inner, info, tmp32)
}

fn append_bundle_pkt(wire: &mut [u8], wpos: usize, flags: u8, pkt: &[u8], plen: usize) -> usize {
  wire[wpos] = flags
  if wire.len() >= (wpos + 1usize) + 2usize {
    w16be(wire, wpos + 1usize, plen as u16)
  }
  copy_bytes(wire, wpos + 3usize, pkt, 0usize, plen)
  wpos + 3usize + plen
}

fn build_demo_bundle_ws(
  seed: u64, wire: &mut [u8],
  sha_k: &[u32], aes_te0: &[u32], ghash_red: &[u64], st: &mut [u32], sw: &mut [u32], blk: &mut [u8],
  kpad: &mut [u8], inner: &mut [u8], info: &mut [u8], tmp32: &mut [u8],
  init_sec: &mut [u8], dir_sec: &mut [u8],
  c_key: &mut [u8], c_iv: &mut [u8], c_hp: &mut [u8],
  s_key: &mut [u8], s_iv: &mut [u8], s_hp: &mut [u8],
  c_rk: &mut [u32], c_th: &mut [u64], c_tl: &mut [u64], c_hprk: &mut [u32],
  s_rk: &mut [u32], s_th: &mut [u64], s_tl: &mut [u64], s_hprk: &mut [u32],
  c_app_k: &mut [u8], c_app_iv: &mut [u8], c_app_hp: &mut [u8],
  s_app_k: &mut [u8], s_app_iv: &mut [u8], s_app_hp: &mut [u8],
  nonce12: &mut [u8], ctr: &mut [u8], ks: &mut [u8], mask16: &mut [u8], y: &mut [u64],
  cc_init: &mut [u32], cc_st: &mut [u32], ks64: &mut [u8], otk64: &mut [u8], blk16: &mut [u8],
  plain: &mut [u8], pkt: &mut [u8], h3buf: &mut [u8], qbuf: &mut [u8], tmp: &mut [u8], hbuf: &mut [u8]
) -> usize
  requires wire.len() >= 4096usize && sha_k.len() >= 64usize && aes_te0.len() >= 256usize && ghash_red.len() >= 16usize && st.len() >= 8usize && sw.len() >= 64usize && blk.len() >= 64usize && kpad.len() >= 64usize && inner.len() >= 192usize && info.len() >= 64usize && tmp32.len() >= 32usize && init_sec.len() >= 32usize && dir_sec.len() >= 32usize && c_key.len() >= 16usize && c_iv.len() >= 12usize && c_hp.len() >= 16usize && s_key.len() >= 16usize && s_iv.len() >= 12usize && s_hp.len() >= 16usize && c_rk.len() >= 44usize && c_th.len() >= 16usize && c_tl.len() >= 16usize && c_hprk.len() >= 44usize && s_rk.len() >= 44usize && s_th.len() >= 16usize && s_tl.len() >= 16usize && s_hprk.len() >= 44usize && c_app_k.len() >= 32usize && c_app_iv.len() >= 12usize && c_app_hp.len() >= 32usize && s_app_k.len() >= 32usize && s_app_iv.len() >= 12usize && s_app_hp.len() >= 32usize && nonce12.len() >= 12usize && ctr.len() >= 16usize && ks.len() >= 16usize && mask16.len() >= 16usize && y.len() >= 2usize && cc_init.len() >= 16usize && cc_st.len() >= 16usize && ks64.len() >= 64usize && otk64.len() >= 64usize && blk16.len() >= 16usize && plain.len() >= 512usize && pkt.len() >= MAX_PKT && h3buf.len() >= 256usize && qbuf.len() >= 128usize && tmp.len() >= 128usize && hbuf.len() >= 128usize
{
  let dcid_val: u64 = 0x8394c8f03e515708u64 ^ (wrapping_mul(seed, 0x9e3779b97f4a7c15u64))
  let scid_val: u64 = 0x1122334455667788u64 ^ (wrapping_mul(seed, 0xbf58476d1ce4e5b9u64))
  region br {
  let mut dcid = alloc<u8>(8usize) in br
  let mut scid = alloc<u8>(8usize) in br
  w64be(dcid, 0usize, dcid_val)
  w64be(scid, 0usize, scid_val)

  quic_derive_initial_keys_ws(dcid, 8usize, true, c_key, c_iv, c_hp, sha_k, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec)
  quic_derive_initial_keys_ws(dcid, 8usize, false, s_key, s_iv, s_hp, sha_k, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec)
  aes128_gcm_init_key(c_key, c_rk, c_th, c_tl, ctr, ks, aes_te0)
  aes128_expand_key_u32(c_hp, c_hprk, aes_te0)
  aes128_gcm_init_key(s_key, s_rk, s_th, s_tl, ctr, ks, aes_te0)
  aes128_expand_key_u32(s_hp, s_hprk, aes_te0)

  derive_1rtt_keys_ws(init_sec, true, c_app_k, c_app_iv, c_app_hp, sha_k, st, sw, blk, kpad, inner, info, tmp32, dir_sec)
  derive_1rtt_keys_ws(init_sec, false, s_app_k, s_app_iv, s_app_hp, sha_k, st, sw, blk, kpad, inner, info, tmp32, dir_sec)

  // Bundle header: "Q3B1" + u32_be(8) + dcid(8)
  wire[0usize] = 81u8; wire[1usize] = 51u8; wire[2usize] = 66u8; wire[3usize] = 49u8
  w32be(wire, 4usize, 8u32)
  copy_bytes(wire, 8usize, dcid, 0usize, 8usize)
  let mut wp: usize = 16usize

  // Pkt 1: Client Initial (CRYPTO ClientHello + PADDING)
  let s_ch = [84u8,76u8,83u8,49u8,51u8,95u8,67u8,76u8,73u8,69u8,78u8,84u8,95u8,72u8,69u8,76u8,76u8,79u8,95u8,81u8,85u8,73u8,67u8,49u8]
  plain[0usize] = 0x06u8; plain[1usize] = 0x00u8; plain[2usize] = 24u8
  copy_bytes(plain, 3usize, &s_ch, 0usize, 24usize)
  for i in 27usize..35usize { plain[i] = 0u8 }
  let l1: i64 = if pkt.len() >= 115usize && plain.len() >= 35usize {
    quic_seal_initial_ws(dcid, scid, 1u64, plain, 35usize, pkt, c_rk, c_th, c_tl, aes_te0, ghash_red, c_iv, c_hprk, nonce12, ctr, ks, mask16, y)
  } else { 0i64 }
  wp = append_bundle_pkt(wire, wp, 0u8, pkt, l1 as usize)

  // Pkt 2: Server Initial (ACK pn=1 + CRYPTO ServerHello)
  let s_sh = [84u8,76u8,83u8,49u8,51u8,95u8,83u8,69u8,82u8,86u8,69u8,82u8,95u8,72u8,69u8,76u8,76u8,79u8,95u8,81u8,85u8,73u8,67u8,49u8]
  plain[0usize] = 0x02u8; plain[1usize] = 1u8; plain[2usize] = 5u8; plain[3usize] = 0u8; plain[4usize] = 0u8
  plain[5usize] = 0x06u8; plain[6usize] = 0x00u8; plain[7usize] = 24u8
  copy_bytes(plain, 8usize, &s_sh, 0usize, 24usize)
  let l2: i64 = if pkt.len() >= 112usize && plain.len() >= 32usize {
    quic_seal_initial_ws(dcid, scid, 1u64, plain, 32usize, pkt, s_rk, s_th, s_tl, aes_te0, ghash_red, s_iv, s_hprk, nonce12, ctr, ks, mask16, y)
  } else { 0i64 }
  wp = append_bundle_pkt(wire, wp, 1u8, pkt, l2 as usize)

  // Prepare Stream 0 HTTP/3 payload (HEADERS + DATA), split into head (offset 0) & tail (offset head_len)
  let a0 = [119u8,119u8,119u8,46u8,101u8,120u8,97u8,109u8,112u8,108u8,101u8,46u8,99u8,111u8,109u8]
  let p0 = [47u8,105u8,110u8,100u8,101u8,120u8]
  let d0 = [112u8,104u8,97u8,115u8,101u8,45u8,113u8,117u8,105u8,99u8,45u8,104u8,51u8,45u8,115u8,116u8,114u8,101u8,97u8,109u8,48u8,45u8,98u8,111u8,100u8,121u8]
  let q0l: i64 = qpack_encode_request_bytes(false, &a0, 15usize, &p0, 6usize, true, qbuf, hbuf)
  let h0a: i64 = h3_write_frame(h3buf, 0usize, H3_HEADERS, qbuf, q0l as usize)
  let h0b: i64 = h3_write_frame(h3buf, h0a as usize, H3_DATA, &d0, 26usize)
  let split0: usize = h0a as usize
  let tail0_len: usize = (h0b as usize) - split0

  // Pkt 3: Client 1-RTT Short - Stream 0 OUT-OF-ORDER tail (OFF=1, LEN=1, FIN=1 => 0x0f)
  let mut p: usize = 0usize
  plain[p] = 0x0fu8; p = p + 1usize
  p = varint_encode(plain, p, 0u64) as usize
  p = varint_encode(plain, p, split0 as u64) as usize
  p = varint_encode(plain, p, tail0_len as u64) as usize
  copy_bytes(plain, p, h3buf, split0, tail0_len); p = p + tail0_len
  let l3: i64 = if plain.len() >= p && pkt.len() >= (32usize + p) + 16usize {
    quic_seal_short_ws(dcid, 2u64, plain, p, pkt, c_app_k, c_app_iv, c_app_hp, nonce12, cc_init, cc_st, ks64, otk64, blk16)
  } else { 0i64 }
  wp = append_bundle_pkt(wire, wp, 2u8, pkt, l3 as usize)

  // Pkt 4: Client 1-RTT Short - Stream 4 complete (HoL-isolated!)
  let a4 = [97u8,112u8,105u8,46u8,112u8,104u8,97u8,115u8,101u8,46u8,100u8,101u8,118u8]
  let p4 = [47u8,118u8,49u8,47u8,115u8,116u8,97u8,116u8,117u8,115u8]
  let d4 = [111u8,107u8,61u8,116u8,114u8,117u8,101u8]
  let q4l: i64 = qpack_encode_request_bytes(false, &a4, 13usize, &p4, 10usize, true, qbuf, hbuf)
  let h4a: i64 = h3_write_frame(h3buf, 0usize, H3_HEADERS, qbuf, q4l as usize)
  let h4b: i64 = h3_write_frame(h3buf, h4a as usize, H3_DATA, &d4, 7usize)
  p = 0usize
  plain[p] = 0x0bu8; p = p + 1usize // STREAM LEN=1 FIN=1
  p = varint_encode(plain, p, 4u64) as usize
  p = varint_encode(plain, p, h4b as u64) as usize
  copy_bytes(plain, p, h3buf, 0usize, h4b as usize); p = p + (h4b as usize)
  let l4: i64 = if plain.len() >= p && pkt.len() >= (32usize + p) + 16usize {
    quic_seal_short_ws(dcid, 3u64, plain, p, pkt, c_app_k, c_app_iv, c_app_hp, nonce12, cc_init, cc_st, ks64, otk64, blk16)
  } else { 0i64 }
  wp = append_bundle_pkt(wire, wp, 2u8, pkt, l4 as usize)

  // Pkt 5: Client 1-RTT Short - Stream 8 complete (HoL-isolated!)
  let a8 = [101u8,100u8,103u8,101u8,46u8,112u8,104u8,97u8,115u8,101u8,46u8,100u8,101u8,118u8]
  let p8 = [47u8,118u8,49u8,47u8,109u8,101u8,116u8,114u8,105u8,99u8,115u8]
  let d8 = [114u8,116u8,116u8,95u8,109u8,115u8,61u8,49u8,50u8]
  let q8l: i64 = qpack_encode_request_bytes(true, &a8, 14usize, &p8, 11usize, false, qbuf, hbuf)
  let h8a: i64 = h3_write_frame(h3buf, 0usize, H3_HEADERS, qbuf, q8l as usize)
  let h8b: i64 = h3_write_frame(h3buf, h8a as usize, H3_DATA, &d8, 9usize)
  p = 0usize
  plain[p] = 0x0bu8; p = p + 1usize
  p = varint_encode(plain, p, 8u64) as usize
  p = varint_encode(plain, p, h8b as u64) as usize
  copy_bytes(plain, p, h3buf, 0usize, h8b as usize); p = p + (h8b as usize)
  let l5: i64 = if plain.len() >= p && pkt.len() >= (32usize + p) + 16usize {
    quic_seal_short_ws(dcid, 4u64, plain, p, pkt, c_app_k, c_app_iv, c_app_hp, nonce12, cc_init, cc_st, ks64, otk64, blk16)
  } else { 0i64 }
  wp = append_bundle_pkt(wire, wp, 2u8, pkt, l5 as usize)

  // Pkt 6: Client 1-RTT Short - Stream 0 missing head (offset 0) -> unblocks Stream 0!
  let _ = qpack_encode_request_bytes(false, &a0, 15usize, &p0, 6usize, true, qbuf, hbuf)
  let _ = h3_write_frame(h3buf, 0usize, H3_HEADERS, qbuf, q0l as usize)
  p = 0usize
  plain[p] = 0x0au8; p = p + 1usize // STREAM LEN=1 FIN=0
  p = varint_encode(plain, p, 0u64) as usize
  p = varint_encode(plain, p, split0 as u64) as usize
  copy_bytes(plain, p, h3buf, 0usize, split0); p = p + split0
  let l6: i64 = if plain.len() >= p && pkt.len() >= (32usize + p) + 16usize {
    quic_seal_short_ws(dcid, 5u64, plain, p, pkt, c_app_k, c_app_iv, c_app_hp, nonce12, cc_init, cc_st, ks64, otk64, blk16)
  } else { 0i64 }
  wp = append_bundle_pkt(wire, wp, 2u8, pkt, l6 as usize)

  // Pkt 7: Server 1-RTT Short - ACK (largest=5, range_cnt=1, first=1 [4..5], gap=0, rlen=1 [1..2]) + Stream 12 Response 200 + PING
  let dr = [72u8,84u8,84u8,80u8,51u8,95u8,50u8,48u8,48u8,95u8,79u8,75u8]
  let qr_l: i64 = qpack_encode_response_200(qbuf)
  let hra: i64 = h3_write_frame(h3buf, 0usize, H3_HEADERS, qbuf, qr_l as usize)
  let hrb: i64 = h3_write_frame(h3buf, hra as usize, H3_DATA, &dr, 12usize)
  p = 0usize
  plain[p] = 0x02u8; plain[p + 1usize] = 5u8; plain[p + 2usize] = 3u8
  plain[p + 3usize] = 1u8; plain[p + 4usize] = 1u8; plain[p + 5usize] = 0u8; plain[p + 6usize] = 1u8
  p = p + 7usize
  plain[p] = 0x0bu8; p = p + 1usize
  p = varint_encode(plain, p, 12u64) as usize
  p = varint_encode(plain, p, hrb as u64) as usize
  copy_bytes(plain, p, h3buf, 0usize, hrb as usize); p = p + (hrb as usize)
  plain[p] = 0x01u8; p = p + 1usize // PING
  let l7: i64 = if plain.len() >= p && pkt.len() >= (32usize + p) + 16usize {
    quic_seal_short_ws(dcid, 2u64, plain, p, pkt, s_app_k, s_app_iv, s_app_hp, nonce12, cc_init, cc_st, ks64, otk64, blk16)
  } else { 0i64 }
  wp = append_bundle_pkt(wire, wp, 3u8, pkt, l7 as usize)

  // Pkt 8: Client 1-RTT Short - ACK + CONNECTION_CLOSE (NO_ERROR = 0)
  p = 0usize
  plain[p] = 0x02u8; plain[p + 1usize] = 2u8; plain[p + 2usize] = 1u8; plain[p + 3usize] = 0u8; plain[p + 4usize] = 1u8
  p = p + 5usize
  plain[p] = 0x1cu8; plain[p + 1usize] = 0u8; plain[p + 2usize] = 0u8; plain[p + 3usize] = 4u8
  plain[p + 4usize] = 100u8; plain[p + 5usize] = 111u8; plain[p + 6usize] = 110u8; plain[p + 7usize] = 101u8
  p = p + 8usize
  let _ = tmp
  let l8: i64 = if plain.len() >= p && pkt.len() >= (32usize + p) + 16usize {
    quic_seal_short_ws(dcid, 6u64, plain, p, pkt, c_app_k, c_app_iv, c_app_hp, nonce12, cc_init, cc_st, ks64, otk64, blk16)
  } else { 0i64 }
  wp = append_bundle_pkt(wire, wp, 2u8, pkt, l8 as usize)
  wp
  }
}

fn verify_bundle_ws(
  wire: &[u8], wlen: usize, stats: &mut [u64],
  sha_k: &[u32], aes_te0: &[u32], ghash_red: &[u64], st: &mut [u32], sw: &mut [u32], blk: &mut [u8],
  kpad: &mut [u8], inner: &mut [u8], info: &mut [u8], tmp32: &mut [u8],
  init_sec: &mut [u8], dir_sec: &mut [u8],
  c_key: &mut [u8], c_iv: &mut [u8], c_hp: &mut [u8],
  s_key: &mut [u8], s_iv: &mut [u8], s_hp: &mut [u8],
  c_rk: &mut [u32], c_th: &mut [u64], c_tl: &mut [u64], c_hprk: &mut [u32],
  s_rk: &mut [u32], s_th: &mut [u64], s_tl: &mut [u64], s_hprk: &mut [u32],
  c_app_k: &mut [u8], c_app_iv: &mut [u8], c_app_hp: &mut [u8],
  s_app_k: &mut [u8], s_app_iv: &mut [u8], s_app_hp: &mut [u8],
  work_hdr: &mut [u8], nonce12: &mut [u8], ctr: &mut [u8], ks: &mut [u8],
  mask16: &mut [u8], exp_tag: &mut [u8], y: &mut [u64],
  cc_init: &mut [u32], cc_st: &mut [u32], ks64: &mut [u8], otk64: &mut [u8], blk16: &mut [u8],
  plain: &mut [u8], s_buf: &mut [u8], s_got0: &mut [usize], s_gap_off: &mut [usize],
  s_gap_len: &mut [usize], s_fin: &mut [u8], s_deliv: &mut [u8],
  val_tmp: &mut [u64], dec_tmp: &mut [u8]
) -> i32
  requires wire.len() >= wlen && stats.len() >= 8usize && sha_k.len() >= 64usize && aes_te0.len() >= 256usize && ghash_red.len() >= 16usize && st.len() >= 8usize && sw.len() >= 64usize && blk.len() >= 64usize && kpad.len() >= 64usize && inner.len() >= 192usize && info.len() >= 64usize && tmp32.len() >= 32usize && init_sec.len() >= 32usize && dir_sec.len() >= 32usize && c_key.len() >= 16usize && c_iv.len() >= 12usize && c_hp.len() >= 16usize && s_key.len() >= 16usize && s_iv.len() >= 12usize && s_hp.len() >= 16usize && c_rk.len() >= 44usize && c_th.len() >= 16usize && c_tl.len() >= 16usize && c_hprk.len() >= 44usize && s_rk.len() >= 44usize && s_th.len() >= 16usize && s_tl.len() >= 16usize && s_hprk.len() >= 44usize && c_app_k.len() >= 32usize && c_app_iv.len() >= 12usize && c_app_hp.len() >= 32usize && s_app_k.len() >= 32usize && s_app_iv.len() >= 12usize && s_app_hp.len() >= 32usize && work_hdr.len() >= 64usize && nonce12.len() >= 12usize && ctr.len() >= 16usize && ks.len() >= 16usize && mask16.len() >= 16usize && exp_tag.len() >= 16usize && y.len() >= 2usize && cc_init.len() >= 16usize && cc_st.len() >= 16usize && ks64.len() >= 64usize && otk64.len() >= 64usize && blk16.len() >= 16usize && plain.len() >= MAX_PKT && s_buf.len() >= MAX_STREAMS * STREAM_BUF_CAP && s_got0.len() >= MAX_STREAMS && s_gap_off.len() >= MAX_STREAMS && s_gap_len.len() >= MAX_STREAMS && s_fin.len() >= MAX_STREAMS && s_deliv.len() >= MAX_STREAMS && val_tmp.len() >= 1usize && dec_tmp.len() >= 128usize
{
  if wlen < 16usize { return ERR_TRUNCATED }
  if wire[0usize] != 81u8 || wire[1usize] != 51u8 || wire[2usize] != 66u8 || wire[3usize] != 49u8 {
    return ERR_BAD_MAGIC
  }
  let npkts: usize = r32be(wire, 4usize) as usize
  if npkts == 0usize || npkts > 64usize { return ERR_BAD_MAGIC }
  let dcid = &wire[8usize..16usize]
  if dcid.len() < 8usize { return ERR_TRUNCATED }

  quic_derive_initial_keys_ws(dcid, 8usize, true, c_key, c_iv, c_hp, sha_k, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec)
  quic_derive_initial_keys_ws(dcid, 8usize, false, s_key, s_iv, s_hp, sha_k, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec)
  aes128_gcm_init_key(c_key, c_rk, c_th, c_tl, ctr, ks, aes_te0)
  aes128_expand_key_u32(c_hp, c_hprk, aes_te0)
  aes128_gcm_init_key(s_key, s_rk, s_th, s_tl, ctr, ks, aes_te0)
  aes128_expand_key_u32(s_hp, s_hprk, aes_te0)

  derive_1rtt_keys_ws(init_sec, true, c_app_k, c_app_iv, c_app_hp, sha_k, st, sw, blk, kpad, inner, info, tmp32, dir_sec)
  derive_1rtt_keys_ws(init_sec, false, s_app_k, s_app_iv, s_app_hp, sha_k, st, sw, blk, kpad, inner, info, tmp32, dir_sec)

  for i in 0usize..MAX_STREAMS {
    s_got0[i] = 0usize; s_gap_off[i] = 0usize; s_gap_len[i] = 0usize
    s_fin[i] = 0u8; s_deliv[i] = 0u8
  }
  stats[0usize] = FNV_OFFSET
  for i in 1usize..8usize { stats[i] = 0u64 }

  let mut wp: usize = 16usize
  let mut largest_c: u64 = 0u64
  let mut largest_s: u64 = 0u64
  let mut pn_box = [0u64]
  let mut plen_box = [0usize]
  if pn_box.len() < 1usize || plen_box.len() < 1usize { return ERR_TRUNCATED }

  for _pi in 0usize..npkts {
    if wp + 3usize > wlen || wp >= wire.len() { return ERR_TRUNCATED }
    let flags: u8 = wire[wp]
    if wire.len() < (wp + 1usize) + 2usize { return ERR_TRUNCATED }
    let plen: usize = r16be(wire, wp + 1usize) as usize
    wp = wp + 3usize
    if plen == 0usize || plen > MAX_PKT || plen > wlen - wp || wp + plen > wire.len() { return ERR_TRUNCATED }
    let pkt_s = &wire[wp..(wp + plen)]
    if pkt_s.len() < plen || (&mut pn_box).len() < 1usize || (&mut plen_box).len() < 1usize { return ERR_TRUNCATED }
    let mut rc: i32 = ERR_BAD_MAGIC
    if flags == 0u8 {
      rc = quic_open_initial_ws(
        pkt_s, plen, dcid, largest_c, plain, &mut pn_box, &mut plen_box,
        c_rk, c_th, c_tl, aes_te0, ghash_red, c_iv, c_hprk, work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, val_tmp
      )
      if rc == QUIC_OK && pn_box[0usize] > largest_c { largest_c = pn_box[0usize] }
    } else if flags == 1u8 {
      rc = quic_open_initial_ws(
        pkt_s, plen, dcid, largest_s, plain, &mut pn_box, &mut plen_box,
        s_rk, s_th, s_tl, aes_te0, ghash_red, s_iv, s_hprk, work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, val_tmp
      )
      if rc == QUIC_OK && pn_box[0usize] > largest_s { largest_s = pn_box[0usize] }
    } else if flags == 2u8 {
      rc = quic_open_short_ws(
        pkt_s, plen, dcid, largest_c, plain, &mut pn_box, &mut plen_box,
        c_app_k, c_app_iv, c_app_hp, work_hdr, nonce12, cc_init, cc_st, ks64, otk64, exp_tag, blk16
      )
      if rc == QUIC_OK && pn_box[0usize] > largest_c { largest_c = pn_box[0usize] }
    } else if flags == 3u8 {
      rc = quic_open_short_ws(
        pkt_s, plen, dcid, largest_s, plain, &mut pn_box, &mut plen_box,
        s_app_k, s_app_iv, s_app_hp, work_hdr, nonce12, cc_init, cc_st, ks64, otk64, exp_tag, blk16
      )
      if rc == QUIC_OK && pn_box[0usize] > largest_s { largest_s = pn_box[0usize] }
    } else {
      return ERR_BAD_MAGIC
    }
    if rc != QUIC_OK { return rc }
    stats[0usize] = fnv1a_u64(stats[0usize], pn_box[0usize])
    let p_len0: usize = plen_box[0usize]
    if plain.len() < p_len0 { return ERR_TRUNCATED }
    let frc: i32 = quic_parse_frames_and_mux(
      plain, p_len0, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv,
      stats, val_tmp, dec_tmp
    )
    if frc != QUIC_OK { return frc }
    stats[1usize] = stats[1usize] + 1u64
    wp = wp + plen
  }
  if wp != wlen { return ERR_TRUNCATED }
  QUIC_OK
}

// ============================================================================
// 11. 20-Case Selftest (RFC 9000/9001/9114/9204/7541/8439 + Rejections)
// ============================================================================

fn run_selftest(out_dig: &mut [u64]) -> i32
  requires out_dig.len() >= 1usize
{
  region sr {
    let mut sha_k = alloc<u32>(64usize) in sr; sha256_init_k(sha_k)
    let mut aes_te0 = alloc<u32>(256usize) in sr; aes_init_te0(aes_te0)
    let mut ghash_red = alloc<u64>(16usize) in sr; ghash_init_red(ghash_red)
    let mut st = alloc<u32>(8usize) in sr
    let mut sw = alloc<u32>(64usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    let mut kpad = alloc<u8>(64usize) in sr
    let mut inner = alloc<u8>(192usize) in sr
    let mut info = alloc<u8>(64usize) in sr
    let mut tmp32 = alloc<u8>(32usize) in sr
    let mut init_sec = alloc<u8>(32usize) in sr
    let mut dir_sec = alloc<u8>(32usize) in sr
    let mut c_key = alloc<u8>(16usize) in sr; let mut c_iv = alloc<u8>(12usize) in sr; let mut c_hp = alloc<u8>(16usize) in sr
    let mut s_key = alloc<u8>(16usize) in sr; let mut s_iv = alloc<u8>(12usize) in sr; let mut s_hp = alloc<u8>(16usize) in sr
    let mut c_rk = alloc<u32>(44usize) in sr; let mut c_th = alloc<u64>(16usize) in sr; let mut c_tl = alloc<u64>(16usize) in sr; let mut c_hprk = alloc<u32>(44usize) in sr
    let mut s_rk = alloc<u32>(44usize) in sr; let mut s_th = alloc<u64>(16usize) in sr; let mut s_tl = alloc<u64>(16usize) in sr; let mut s_hprk = alloc<u32>(44usize) in sr
    let mut c_app_k = alloc<u8>(32usize) in sr; let mut c_app_iv = alloc<u8>(12usize) in sr; let mut c_app_hp = alloc<u8>(32usize) in sr
    let mut s_app_k = alloc<u8>(32usize) in sr; let mut s_app_iv = alloc<u8>(12usize) in sr; let mut s_app_hp = alloc<u8>(32usize) in sr
    let mut work_hdr = alloc<u8>(64usize) in sr
    let mut nonce12 = alloc<u8>(12usize) in sr; let mut ctr = alloc<u8>(16usize) in sr
    let mut ks = alloc<u8>(16usize) in sr; let mut mask16 = alloc<u8>(16usize) in sr
    let mut exp_tag = alloc<u8>(16usize) in sr; let mut y = alloc<u64>(2usize) in sr
    let mut cc_init = alloc<u32>(16usize) in sr; let mut cc_st = alloc<u32>(16usize) in sr
    let mut ks64 = alloc<u8>(64usize) in sr; let mut otk64 = alloc<u8>(64usize) in sr; let mut blk16 = alloc<u8>(16usize) in sr
    let mut plain = alloc<u8>(MAX_PKT) in sr; let mut pkt = alloc<u8>(MAX_PKT) in sr
    let mut wire = alloc<u8>(4096usize) in sr; let mut mutw = alloc<u8>(4096usize) in sr
    let mut h3buf = alloc<u8>(256usize) in sr; let mut qbuf = alloc<u8>(128usize) in sr
    let mut tmp = alloc<u8>(128usize) in sr; let mut hbuf = alloc<u8>(128usize) in sr
    let mut s_buf = alloc<u8>(MAX_STREAMS * STREAM_BUF_CAP) in sr
    let mut s_got0 = alloc<usize>(MAX_STREAMS) in sr
    let mut s_gap_off = alloc<usize>(MAX_STREAMS) in sr
    let mut s_gap_len = alloc<usize>(MAX_STREAMS) in sr
    let mut s_fin = alloc<u8>(MAX_STREAMS) in sr
    let mut s_deliv = alloc<u8>(MAX_STREAMS) in sr
    let mut stats = alloc<u64>(8usize) in sr
    let mut val_tmp = alloc<u64>(1usize) in sr
    let mut dec_tmp = alloc<u8>(128usize) in sr

    let mut passed: i32 = 0i32
    let mut h: u64 = FNV_OFFSET

    // 1. RFC 9000 Appendix A.1 Varint 6/14/30/62-bit exact vectors
    let v_in = [37u64, 15293u64, 494878333u64, 151288809941952652u64]
    let v_sz = [1usize, 2usize, 4usize, 8usize]
    let mut ok1: bool = true
    for i in 0usize..4usize {
      let e: i64 = varint_encode(tmp, 0usize, v_in[i])
      let d: i64 = varint_decode(tmp, e as usize, 0usize, val_tmp)
      if e != (v_sz[i] as i64) || d != e || val_tmp[0usize] != v_in[i] { ok1 = false }
      h = fnv1a_u64(h, val_tmp[0usize])
    }
    if varint_encode(tmp, 0usize, MAX_VARINT + 1u64) != -1i64 { ok1 = false }
    if ok1 { passed = passed + 1i32 }

    // 2. RFC 9000 Appendix A.3 Packet Number Reconstruction
    let pn2: u64 = quic_decode_pn(0xa82f30eau64, 0x9b32u64, 16u32)
    if pn2 == 0xa82f9b32u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, pn2)

    // 3. RFC 9001 Appendix A.1 Initial Key Derivation (exact bytes!)
    let rfc_dcid = [0x83u8, 0x94u8, 0xc8u8, 0xf0u8, 0x3eu8, 0x51u8, 0x57u8, 0x08u8]
    if (&rfc_dcid).len() >= 8usize {
      quic_derive_initial_keys_ws(&rfc_dcid, 8usize, true, c_key, c_iv, c_hp, sha_k, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec)
    }
    let exp_ck = [0x1fu8,0x36u8,0x96u8,0x13u8,0xddu8,0x76u8,0xd5u8,0x46u8,0x77u8,0x30u8,0xefu8,0xcbu8,0xe3u8,0xb1u8,0xa2u8,0x2du8]
    let exp_iv = [0xfau8,0x04u8,0x4bu8,0x2fu8,0x42u8,0xa3u8,0xfdu8,0x3bu8,0x46u8,0xfbu8,0x25u8,0x5cu8]
    let exp_hp = [0x9fu8,0x50u8,0x44u8,0x9eu8,0x04u8,0xa0u8,0xe8u8,0x10u8,0x28u8,0x3au8,0x1eu8,0x99u8,0x33u8,0xadu8,0xedu8,0xd2u8]
    if exp_ck.len() >= 16usize && exp_iv.len() >= 12usize && exp_hp.len() >= 16usize {
      if ct_eq_slice(c_key, &exp_ck, 16usize) && ct_eq_slice(c_iv, &exp_iv, 12usize) && ct_eq_slice(c_hp, &exp_hp, 16usize) {
        passed = passed + 1i32
      }
    }
    h = fnv1a_bytes(h, c_key, 0usize, 16usize)

    // 4. FIPS 197 AES-128 ECB test vector (key=00..0f, pt=001122..ff -> 69c4e0d86a7b0430d8cdb78070b4c55a)
    for i in 0usize..16usize { tmp[i] = i as u8; hbuf[i] = ((i << 4usize) | i) as u8 }
    aes128_expand_key_u32(tmp, c_rk, aes_te0)
    aes128_encrypt_block_u32(c_rk, hbuf, mask16, aes_te0)
    let exp_aes = [0x69u8,0xc4u8,0xe0u8,0xd8u8,0x6au8,0x7bu8,0x04u8,0x30u8,0xd8u8,0xcdu8,0xb7u8,0x80u8,0x70u8,0xb4u8,0xc5u8,0x5au8]
    if exp_aes.len() >= 16usize {
      if ct_eq_slice(mask16, &exp_aes, 16usize) { passed = passed + 1i32 }
    }
    h = fnv1a_bytes(h, mask16, 0usize, 16usize)

    // 5. NIST SP 800-38D AES-128-GCM Test Case 2 (key=0, iv=0, pt=0[16] -> ct=0388dace..., tag=ab6e47d4...)
    zero_slice(tmp, 32usize)
    zero_slice(nonce12, 12usize)
    zero_slice(blk16, 16usize)
    aes128_gcm_init_key(tmp, c_rk, c_th, c_tl, ctr, ks, aes_te0)
    aes128_gcm_seal_ws(c_rk, c_th, c_tl, aes_te0, ghash_red, nonce12, blk16, 0usize, tmp, 16usize, hbuf, exp_tag, ctr, ks, y)
    let exp_gcm_ct = [0x03u8,0x88u8,0xdau8,0xceu8,0x60u8,0xb6u8,0xa3u8,0x92u8,0xf3u8,0x28u8,0xc2u8,0xb9u8,0x71u8,0xb2u8,0xfeu8,0x78u8]
    let exp_gcm_tg = [0xabu8,0x6eu8,0x47u8,0xd4u8,0x2cu8,0xecu8,0x13u8,0xbdu8,0xf5u8,0x3au8,0x67u8,0xb2u8,0x12u8,0x57u8,0xbdu8,0xdfu8]
    if exp_gcm_ct.len() >= 16usize && exp_gcm_tg.len() >= 16usize {
      if ct_eq_slice(hbuf, &exp_gcm_ct, 16usize) && ct_eq_slice(exp_tag, &exp_gcm_tg, 16usize) {
        passed = passed + 1i32
      }
    }
    h = fnv1a_bytes(h, exp_tag, 0usize, 16usize)

    // 6. RFC 8439 ChaCha20-Poly1305 seal + open + tamper reject
    for i in 0usize..32usize { c_app_k[i] = (0x80usize + i) as u8 }
    for i in 0usize..12usize { c_app_iv[i] = (0x07usize + i) as u8 }
    let ml6: usize = append_str(tmp, 0usize, "QUICv1-1RTT-ChaCha20-Poly1305")
    let mut ok6a: bool = false
    let mut ok6b: bool = false
    if (&rfc_dcid).len() >= 8usize && tmp.len() >= ml6 && hbuf.len() >= ml6 && dec_tmp.len() >= ml6 {
      chacha20_poly1305_seal_ws(c_app_k, c_app_iv, &rfc_dcid, 8usize, tmp, ml6, hbuf, mask16, cc_init, cc_st, ks64, otk64, blk16)
      ok6a = chacha20_poly1305_open_ws(c_app_k, c_app_iv, &rfc_dcid, 8usize, hbuf, ml6, mask16, dec_tmp, cc_init, cc_st, ks64, otk64, exp_tag, blk16)
      mask16[0usize] = mask16[0usize] ^ 1u8
      ok6b = chacha20_poly1305_open_ws(c_app_k, c_app_iv, &rfc_dcid, 8usize, hbuf, ml6, mask16, dec_tmp, cc_init, cc_st, ks64, otk64, exp_tag, blk16)
      if ok6a && !ok6b && ct_eq_slice(tmp, dec_tmp, ml6) { passed = passed + 1i32 }
    }
    h = fnv1a_bytes(h, hbuf, 0usize, ml6)

    // 7. RFC 7541 Appendix C.4.1 Huffman encode/decode ("www.example.com" -> f1e3c2e5f23a6ba0ab90f4ff)
    let wl7: usize = append_str(tmp, 0usize, "www.example.com")
    let hl7: i64 = huff_encode(tmp, wl7, hbuf)
    let exp_h7 = [0xf1u8,0xe3u8,0xc2u8,0xe5u8,0xf2u8,0x3au8,0x6bu8,0xa0u8,0xabu8,0x90u8,0xf4u8,0xffu8]
    let dl7: i64 = huff_decode(hbuf, hl7 as usize, dec_tmp)
    if exp_h7.len() >= 12usize && dec_tmp.len() >= wl7 && tmp.len() >= wl7 {
      if hl7 == 12i64 && ct_eq_slice(hbuf, &exp_h7, 12usize) && dl7 == (wl7 as i64) && ct_eq_slice(dec_tmp, tmp, wl7) {
        passed = passed + 1i32
      }
    }
    h = fnv1a_bytes(h, hbuf, 0usize, 12usize)

    // 8. QPACK static table encode/decode roundtrip (RFC 9204)
    let a8t = [119u8,119u8,119u8,46u8,101u8,120u8,97u8,109u8,112u8,108u8,101u8,46u8,99u8,111u8,109u8]
    let p8t = [47u8,97u8,112u8,105u8,47u8,118u8,49u8]
    let ql8: i64 = qpack_encode_request_bytes(false, &a8t, 15usize, &p8t, 7usize, true, qbuf, hbuf)
    let mut qh8 = [FNV_OFFSET]; let mut qc8 = [0u64]
    if (&mut qh8).len() >= 1usize && (&mut qc8).len() >= 1usize {
      let qrc8: i32 = qpack_decode_block(qbuf, ql8 as usize, &mut qh8, &mut qc8, val_tmp, dec_tmp)
      if ql8 > 0i64 && qrc8 == QUIC_OK && qc8[0usize] == 5u64 { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, qh8[0usize])

    // 9. Full 8-packet .q3b session build + strict verify (HoL isolation = 2, 4 streams, 17 H3 headers)
    let wlen: usize = build_demo_bundle_ws(
      42u64, wire, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
      c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
      c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
      nonce12, ctr, ks, mask16, y, cc_init, cc_st, ks64, otk64, blk16,
      plain, pkt, h3buf, qbuf, tmp, hbuf
    )
    if wire.len() >= wlen {
      let vrc: i32 = verify_bundle_ws(
        wire, wlen, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp
      )
      if vrc == QUIC_OK && stats[1usize] == 8u64 && stats[3usize] == 4u64 && stats[4usize] == 2u64 && stats[5usize] == 17u64 && stats[7usize] == 1u64 {
        passed = passed + 1i32
      }
    }
    h = fnv1a_u64(h, stats[0usize])

    // 10. IEEE CRC-32 ("123456789" == 0xCBF43926)
    let _ = append_str(tmp, 0usize, "123456789")
    let c32: u32 = crc32_ieee_slice(tmp, 9usize)
    if c32 == 0xcbf43926u32 { passed = passed + 1i32 }
    h = fnv1a_u64(h, c32 as u64)

    // 11. Bad bundle magic -> ERR_BAD_MAGIC
    copy_bytes(mutw, 0usize, wire, 0usize, wlen); mutw[0usize] = 88u8
    if mutw.len() >= wlen {
      if verify_bundle_ws(mutw, wlen, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp) == ERR_BAD_MAGIC { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, 11u64)

    // 12. AES-128-GCM tag 1-bit flip -> ERR_BAD_TAG
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    let p1len: usize = r16be(mutw, 17usize) as usize
    mutw[19usize + p1len - 1usize] = mutw[19usize + p1len - 1usize] ^ 1u8
    if mutw.len() >= wlen {
      if verify_bundle_ws(mutw, wlen, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp) == ERR_BAD_TAG { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, 12u64)

    // 13. ChaCha20-Poly1305 tag 1-bit flip (last packet) -> ERR_BAD_TAG
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    mutw[wlen - 1usize] = mutw[wlen - 1usize] ^ 1u8
    if mutw.len() >= wlen {
      if verify_bundle_ws(mutw, wlen, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp) == ERR_BAD_TAG { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, 13u64)

    // 14. Reserved bits violation (Fixed bit = 0) -> ERR_RESERVED_BITS
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    mutw[19usize] = mutw[19usize] & 0xbfu8
    if mutw.len() >= wlen {
      if verify_bundle_ws(mutw, wlen, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp) == ERR_RESERVED_BITS { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, 14u64)

    // 15. Truncated bundle -> ERR_TRUNCATED
    let wlen_m5: usize = wlen - 5usize
    if wire.len() >= wlen_m5 {
      if verify_bundle_ws(wire, wlen_m5, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp) == ERR_TRUNCATED { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, 15u64)

    // 16. Trailing garbage after bundle -> ERR_TRUNCATED
    copy_bytes(mutw, 0usize, wire, 0usize, wlen); mutw[wlen] = 0xaau8
    let wlen_p1: usize = wlen + 1usize
    if mutw.len() >= wlen_p1 {
      if verify_bundle_ws(mutw, wlen_p1, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp) == ERR_TRUNCATED { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, 16u64)

    // 17. Unknown QUIC frame type (0x1f) -> ERR_UNKNOWN_FRAME
    plain[0usize] = 0x1fu8
    if quic_parse_frames_and_mux(plain, 1usize, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, stats, val_tmp, dec_tmp) == ERR_UNKNOWN_FRAME {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 17u64)

    // 18. Stream offset overflow -> ERR_STREAM_OVERFLOW
    plain[0usize] = 0x0eu8 // STREAM OFF=1 LEN=1
    let mut op: usize = 1usize
    op = varint_encode(plain, op, 0u64) as usize
    op = varint_encode(plain, op, 500u64) as usize
    op = varint_encode(plain, op, 4u64) as usize
    for i in 0usize..4usize { plain[op + i] = 65u8 }
    let op4: usize = op + 4usize
    if plain.len() >= op4 {
      if quic_parse_frames_and_mux(plain, op4, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, stats, val_tmp, dec_tmp) == ERR_STREAM_OVERFLOW {
        passed = passed + 1i32
      }
    }
    h = fnv1a_u64(h, 18u64)

    // 19. Truncated varint -> ERR_BAD_VARINT
    plain[0usize] = 0xc0u8 // 8-byte varint with only 2 bytes
    plain[1usize] = 0x01u8
    if varint_decode(plain, 2usize, 0usize, val_tmp) == -1i64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, 19u64)

    // 20. Invalid QPACK Huffman EOS padding (0-bit in trailing pad) -> ERR_BAD_QPACK
    let bad_h = [0x00u8, 0x00u8, 0x50u8, 0x81u8, 0x00u8] // literal :authority huff len=1 byte=0x00 (bad pad)
    let mut qh20 = alloc<u64>(1usize) in sr; qh20[0usize] = FNV_OFFSET
    let mut qc20 = alloc<u64>(1usize) in sr; qc20[0usize] = 0u64
    if qpack_decode_block(&bad_h, 5usize, qh20, qc20, val_tmp, dec_tmp) == ERR_BAD_QPACK {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 20u64)

    out_dig[0usize] = h
    passed
  }
}

// ============================================================================
// 12. Parallel Multi-Connection Benchmark (120 Dynamic Shards, `par for`)
// ============================================================================

fn run_bench_shard(shard_idx: usize, s0: usize, s1: usize, sha_k: &[u32], aes_te0: &[u32], ghash_red: &[u64]) -> u64
  requires sha_k.len() >= 64usize && aes_te0.len() >= 256usize && ghash_red.len() >= 16usize
{
  region sr {
    let mut st = alloc<u32>(8usize) in sr
    let mut sw = alloc<u32>(64usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    let mut kpad = alloc<u8>(64usize) in sr
    let mut inner = alloc<u8>(192usize) in sr
    let mut info = alloc<u8>(64usize) in sr
    let mut tmp32 = alloc<u8>(32usize) in sr
    let mut init_sec = alloc<u8>(32usize) in sr
    let mut dir_sec = alloc<u8>(32usize) in sr
    let mut c_key = alloc<u8>(16usize) in sr; let mut c_iv = alloc<u8>(12usize) in sr; let mut c_hp = alloc<u8>(16usize) in sr
    let mut s_key = alloc<u8>(16usize) in sr; let mut s_iv = alloc<u8>(12usize) in sr; let mut s_hp = alloc<u8>(16usize) in sr
    let mut c_rk = alloc<u32>(44usize) in sr; let mut c_th = alloc<u64>(16usize) in sr; let mut c_tl = alloc<u64>(16usize) in sr; let mut c_hprk = alloc<u32>(44usize) in sr
    let mut s_rk = alloc<u32>(44usize) in sr; let mut s_th = alloc<u64>(16usize) in sr; let mut s_tl = alloc<u64>(16usize) in sr; let mut s_hprk = alloc<u32>(44usize) in sr
    let mut c_app_k = alloc<u8>(32usize) in sr; let mut c_app_iv = alloc<u8>(12usize) in sr; let mut c_app_hp = alloc<u8>(32usize) in sr
    let mut s_app_k = alloc<u8>(32usize) in sr; let mut s_app_iv = alloc<u8>(12usize) in sr; let mut s_app_hp = alloc<u8>(32usize) in sr
    let mut work_hdr = alloc<u8>(64usize) in sr
    let mut nonce12 = alloc<u8>(12usize) in sr; let mut ctr = alloc<u8>(16usize) in sr
    let mut ks = alloc<u8>(16usize) in sr; let mut mask16 = alloc<u8>(16usize) in sr
    let mut exp_tag = alloc<u8>(16usize) in sr; let mut y = alloc<u64>(2usize) in sr
    let mut cc_init = alloc<u32>(16usize) in sr; let mut cc_st = alloc<u32>(16usize) in sr
    let mut ks64 = alloc<u8>(64usize) in sr; let mut otk64 = alloc<u8>(64usize) in sr; let mut blk16 = alloc<u8>(16usize) in sr
    let mut plain = alloc<u8>(MAX_PKT) in sr; let mut pkt = alloc<u8>(MAX_PKT) in sr
    let mut wire = alloc<u8>(4096usize) in sr
    let mut h3buf = alloc<u8>(256usize) in sr; let mut qbuf = alloc<u8>(128usize) in sr
    let mut tmp = alloc<u8>(128usize) in sr; let mut hbuf = alloc<u8>(128usize) in sr
    let mut s_buf = alloc<u8>(MAX_STREAMS * STREAM_BUF_CAP) in sr
    let mut s_got0 = alloc<usize>(MAX_STREAMS) in sr
    let mut s_gap_off = alloc<usize>(MAX_STREAMS) in sr
    let mut s_gap_len = alloc<usize>(MAX_STREAMS) in sr
    let mut s_fin = alloc<u8>(MAX_STREAMS) in sr
    let mut s_deliv = alloc<u8>(MAX_STREAMS) in sr
    let mut stats = alloc<u64>(8usize) in sr
    let mut val_tmp = alloc<u64>(1usize) in sr
    let mut dec_tmp = alloc<u8>(128usize) in sr

    let mut h: u64 = FNV_OFFSET
    h = fnv1a_u64(h, shard_idx as u64)
    let mut s: usize = s0
    while s < s1 {
      let wlen: usize = build_demo_bundle_ws(
        s as u64, wire, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        nonce12, ctr, ks, mask16, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, pkt, h3buf, qbuf, tmp, hbuf
      )
      if wire.len() < wlen { return 0u64 }
      let rc: i32 = verify_bundle_ws(
        wire, wlen, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp
      )
      h = fnv1a_u64(h, s as u64)
      h = fnv1a_u64(h, rc as u64)
      h = fnv1a_u64(h, stats[0usize])
      s = s + 1usize
    }
    if h == 0u64 { 1u64 } else { h }
  }
}

#tile(120)
fn run_bench_par(n_conns: usize, n_shards: usize, sha_k: &[u32], aes_te0: &[u32], ghash_red: &[u64], s_dig: &mut [u64]) -> ()
  requires s_dig.len() >= n_shards && sha_k.len() >= 64usize && aes_te0.len() >= 256usize && ghash_red.len() >= 16usize
{
  let total_slots: usize = if n_shards >= 120usize { n_shards } else { 120usize }
  par for s in 0usize..total_slots {
    if s < n_shards {
      let s0: usize = (s * n_conns) / n_shards
      let s1: usize = ((s + 1usize) * n_conns) / n_shards
      s_dig[s] = run_bench_shard(s, s0, s1, sha_k, aes_te0, ghash_red)
    }
  }
}

// ============================================================================
// 13. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum QUIC/H3 Dashboard PNG
// ============================================================================

fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut crc: u32 = 0xffffffffu32
  for i in 0usize..len {
    crc = crc ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      if (crc & 1u32) != 0u32 { crc = 0xedb88320u32 ^ (crc >> 1u32) }
      else { crc = crc >> 1u32 }
    }
  }
  crc ^ 0xffffffffu32
}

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

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut a: u64 = acc[0usize]
  let mut n: u32 = nbits[0usize]
  let mut p: usize = pos[0usize]
  let olen: usize = out.len()
  a = a | ((val as u64) << (n as u64))
  n = n + count
  while n >= 8u32 {
    if p < olen {
      out[p] = (a & 255u64) as u8
      p = p + 1usize
    }
    a = a >> 8u64
    n = n - 8u32
  }
  acc[0usize] = a
  nbits[0usize] = n
  pos[0usize] = p
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut rev: u32 = 0u32
  let mut k: u32 = 0u32
  while k < count {
    rev = (rev << 1u32) | ((val >> k) & 1u32)
    k = k + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, count)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 0x30u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 0x190u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 0xc0u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let lb = [
    3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,
    11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,
    35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,
    131usize,163usize,195usize,227usize,258usize
  ]
  let le = [
    0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,
    1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,
    3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,
    5u32,5u32,5u32,5u32,0u32
  ]
  let mut li: usize = 28usize
  if mlen < 258usize {
    li = 0usize
    while li < 28usize {
      let li1: usize = li + 1usize
      if li1 >= lb.len() || lb[li1] > mlen { break }
      li = li1
    }
  }
  if li < lb.len() && li < le.len() {
    deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
    if le[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb[li]) as u32, le[li]) }
  }

  let db = [
    1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,
    17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,
    257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,
    4097usize,6145usize,8193usize,12289usize,16385usize,24577usize
  ]
  let de = [
    0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,
    3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,
    7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,
    11u32,11u32,12u32,12u32,13u32,13u32
  ]
  let mut di: usize = 0usize
  while di < 29usize {
    let di1: usize = di + 1usize
    if di1 >= db.len() || db[di1] > dist { break }
    di = di1
  }
  if di < db.len() && di < de.len() {
    bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
    if de[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db[di]) as u32, de[di]) }
  }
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
      if drow < raw_len { fbuf[drow] = 0u8 }
      copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    if out.len < 65536usize { return -1i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    if out.len < p + 4usize { return -1i64 }
    w32be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize
    if p >= out.len || p1 >= out.len || p2 >= out.len || p3 >= out.len { return -1i64 }
    out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8; p = p + 4usize
    if out.len < p + 4usize { return -1i64 }
    w32be(out, p, w as u32); p = p + 4usize
    if out.len < p + 4usize { return -1i64 }
    w32be(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize; let q2: usize = p + 2usize; let q3: usize = p + 3usize; let q4: usize = p + 4usize
    if p >= out.len || q1 >= out.len || q2 >= out.len || q3 >= out.len || q4 >= out.len { return -1i64 }
    out[p] = 8u8; out[q1] = 6u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8; p = p + 5usize
    let ihdr_len: usize = p - ihdr_s
    let mut ihdr_crc: u32 = 0u32
    region cr1 {
      let mut cb = alloc<u8>(ihdr_len) in cr1
      copy_bytes(cb, 0usize, out, ihdr_s, ihdr_len)
      if cb.len() >= ihdr_len { ihdr_crc = crc32_ieee_slice(cb, ihdr_len) }
    }
    if out.len < p + 4usize { return -1i64 }
    w32be(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    let r1: usize = p + 1usize; let r2: usize = p + 2usize; let r3: usize = p + 3usize
    if p >= out.len || r1 >= out.len || r2 >= out.len || r3 >= out.len { return -1i64 }
    out[p] = 73u8; out[r1] = 68u8; out[r2] = 65u8; out[r3] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    let z1: usize = p + 1usize
    if p >= out.len || z1 >= out.len { return -1i64 }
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
        for di in 0usize..3usize {
          let d: usize = if di == 0usize { 1usize } else if di == 1usize { 4usize } else { row_raw }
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
    if out.len < p + 4usize || out.len < idat_len_pos + 4usize { return -1i64 }
    w32be(out, p, adler); p = p + 4usize
    w32be(out, idat_len_pos, (p - zlib_s) as u32)
    let idat_len: usize = p - idat_crc_s
    let mut idat_crc: u32 = 0u32
    region cr2 {
      let mut cb = alloc<u8>(idat_len) in cr2
      copy_bytes(cb, 0usize, out, idat_crc_s, idat_len)
      if cb.len() >= idat_len { idat_crc = crc32_ieee_slice(cb, idat_len) }
    }
    if out.len < p + 4usize { return -1i64 }
    w32be(out, p, idat_crc); p = p + 4usize

    if out.len < p + 4usize { return -1i64 }
    w32be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    let e1: usize = p + 1usize; let e2: usize = p + 2usize; let e3: usize = p + 3usize
    if p >= out.len || e1 >= out.len || e2 >= out.len || e3 >= out.len { return -1i64 }
    out[p] = 73u8; out[e1] = 69u8; out[e2] = 78u8; out[e3] = 68u8; p = p + 4usize
    let mut iend_crc: u32 = 0u32
    region cr3 {
      let mut cb = alloc<u8>(4usize) in cr3
      copy_bytes(cb, 0usize, out, iend_s, 4usize)
      iend_crc = crc32_ieee_slice(cb, 4usize)
    }
    if out.len < p + 4usize { return -1i64 }
    w32be(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, col: u32) -> () {
  let r: u8 = ((col >> 16u32) & 255u32) as u8
  let g: u8 = ((col >> 8u32) & 255u32) as u8
  let b: u8 = (col & 255u32) as u8
  let y1: usize = if y0 + rh < h { y0 + rh } else { h }
  let x1: usize = if x0 + rw < w { x0 + rw } else { w }
  let mut y: usize = y0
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

fn pick7(row: usize, r0: u8, r1: u8, r2: u8, r3: u8, r4: u8, r5: u8, r6: u8) -> u8 {
  if row == 0usize { return r0 }
  if row == 1usize { return r1 }
  if row == 2usize { return r2 }
  if row == 3usize { return r3 }
  if row == 4usize { return r4 }
  if row == 5usize { return r5 }
  if row == 6usize { return r6 }
  0u8
}

fn glyph_row(c: u8, row: usize) -> u8
  requires row < 7usize
{
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch == 65u8 { return pick7(row, 14u8,17u8,17u8,31u8,17u8,17u8,17u8) }
  if ch == 66u8 { return pick7(row, 30u8,17u8,17u8,30u8,17u8,17u8,30u8) }
  if ch == 67u8 { return pick7(row, 14u8,17u8,16u8,16u8,16u8,17u8,14u8) }
  if ch == 68u8 { return pick7(row, 28u8,18u8,17u8,17u8,17u8,18u8,28u8) }
  if ch == 69u8 { return pick7(row, 31u8,16u8,16u8,30u8,16u8,16u8,31u8) }
  if ch == 70u8 { return pick7(row, 31u8,16u8,16u8,30u8,16u8,16u8,16u8) }
  if ch == 71u8 { return pick7(row, 14u8,17u8,16u8,23u8,17u8,17u8,14u8) }
  if ch == 72u8 { return pick7(row, 17u8,17u8,17u8,31u8,17u8,17u8,17u8) }
  if ch == 73u8 { return pick7(row, 14u8,4u8,4u8,4u8,4u8,4u8,14u8) }
  if ch == 74u8 { return pick7(row, 7u8,2u8,2u8,2u8,18u8,18u8,12u8) }
  if ch == 75u8 { return pick7(row, 17u8,18u8,20u8,24u8,20u8,18u8,17u8) }
  if ch == 76u8 { return pick7(row, 16u8,16u8,16u8,16u8,16u8,16u8,31u8) }
  if ch == 77u8 { return pick7(row, 17u8,27u8,21u8,21u8,17u8,17u8,17u8) }
  if ch == 78u8 { return pick7(row, 17u8,25u8,21u8,19u8,17u8,17u8,17u8) }
  if ch == 79u8 { return pick7(row, 14u8,17u8,17u8,17u8,17u8,17u8,14u8) }
  if ch == 80u8 { return pick7(row, 30u8,17u8,17u8,30u8,16u8,16u8,16u8) }
  if ch == 81u8 { return pick7(row, 14u8,17u8,17u8,17u8,21u8,18u8,13u8) }
  if ch == 82u8 { return pick7(row, 30u8,17u8,17u8,30u8,20u8,18u8,17u8) }
  if ch == 83u8 { return pick7(row, 15u8,16u8,16u8,14u8,1u8,1u8,30u8) }
  if ch == 84u8 { return pick7(row, 31u8,4u8,4u8,4u8,4u8,4u8,4u8) }
  if ch == 85u8 { return pick7(row, 17u8,17u8,17u8,17u8,17u8,17u8,14u8) }
  if ch == 86u8 { return pick7(row, 17u8,17u8,17u8,17u8,17u8,10u8,4u8) }
  if ch == 87u8 { return pick7(row, 17u8,17u8,17u8,21u8,21u8,27u8,17u8) }
  if ch == 88u8 { return pick7(row, 17u8,17u8,10u8,4u8,10u8,17u8,17u8) }
  if ch == 89u8 { return pick7(row, 17u8,17u8,10u8,4u8,4u8,4u8,4u8) }
  if ch == 90u8 { return pick7(row, 31u8,1u8,2u8,4u8,8u8,16u8,31u8) }
  if ch == 48u8 { return pick7(row, 14u8,17u8,19u8,21u8,25u8,17u8,14u8) }
  if ch == 49u8 { return pick7(row, 4u8,12u8,4u8,4u8,4u8,4u8,14u8) }
  if ch == 50u8 { return pick7(row, 14u8,17u8,1u8,6u8,8u8,16u8,31u8) }
  if ch == 51u8 { return pick7(row, 30u8,1u8,1u8,14u8,1u8,1u8,30u8) }
  if ch == 52u8 { return pick7(row, 2u8,6u8,10u8,18u8,31u8,2u8,2u8) }
  if ch == 53u8 { return pick7(row, 31u8,16u8,30u8,1u8,1u8,17u8,14u8) }
  if ch == 54u8 { return pick7(row, 14u8,16u8,30u8,17u8,17u8,17u8,14u8) }
  if ch == 55u8 { return pick7(row, 31u8,1u8,2u8,4u8,8u8,8u8,8u8) }
  if ch == 56u8 { return pick7(row, 14u8,17u8,17u8,14u8,17u8,17u8,14u8) }
  if ch == 57u8 { return pick7(row, 14u8,17u8,17u8,15u8,1u8,1u8,14u8) }
  if ch == 45u8 { return pick7(row, 0u8,0u8,0u8,31u8,0u8,0u8,0u8) }
  if ch == 95u8 { return pick7(row, 0u8,0u8,0u8,0u8,0u8,0u8,31u8) }
  if ch == 58u8 { return pick7(row, 0u8,4u8,4u8,0u8,4u8,4u8,0u8) }
  if ch == 46u8 { return pick7(row, 0u8,0u8,0u8,0u8,0u8,12u8,12u8) }
  if ch == 47u8 { return pick7(row, 1u8,2u8,2u8,4u8,8u8,8u8,16u8) }
  if ch == 40u8 { return pick7(row, 2u8,4u8,8u8,8u8,8u8,4u8,2u8) }
  if ch == 41u8 { return pick7(row, 8u8,4u8,2u8,2u8,2u8,4u8,8u8) }
  if ch == 61u8 { return pick7(row, 0u8,0u8,31u8,0u8,31u8,0u8,0u8) }
  if ch == 62u8 { return pick7(row, 16u8,8u8,4u8,2u8,4u8,8u8,16u8) }
  if ch == 60u8 { return pick7(row, 2u8,4u8,8u8,16u8,8u8,4u8,2u8) }
  if ch == 44u8 { return pick7(row, 0u8,0u8,0u8,0u8,4u8,4u8,8u8) }
  if ch == 43u8 { return pick7(row, 0u8,4u8,4u8,31u8,4u8,4u8,0u8) }
  if ch == 124u8 { return pick7(row, 4u8,4u8,4u8,4u8,4u8,4u8,4u8) }
  if ch == 91u8 { return pick7(row, 14u8,8u8,8u8,8u8,8u8,8u8,14u8) }
  if ch == 93u8 { return pick7(row, 14u8,2u8,2u8,2u8,2u8,2u8,14u8) }
  if ch == 38u8 { return pick7(row, 12u8,18u8,20u8,8u8,21u8,18u8,13u8) }
  if ch == 35u8 { return pick7(row, 10u8,10u8,31u8,10u8,31u8,10u8,10u8) }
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

fn render_quic_h3_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Phase Quantum background (#070913) + subtle grid
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Top Banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 76usize, 2usize, 0x0d1328u32, 0x38bdf8u32)
    fill_rect(rgba, w, h, 24usize, 18usize, 8usize, 76usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 32usize, 3usize, "PHASE_QUIC_H3 - RFC 9000/9001 + HTTP/3 + QPACK", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 66usize, 2usize, "HKDF-SHA256 | AES-128-GCM + ECB HP | CHACHA20-POLY1305 | ZERO-HOL MUX", 0xa855f7u32)
    draw_box(rgba, w, h, 1296usize, 34usize, 260usize, 44usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1316usize, 49usize, 2usize, "PURE PHASE ARM64", 0x22d3eeu32)

    // Panel 1 (Top-Left, 24..776, 112..540): RFC 9001 Packet Protection & Key Schedule
    draw_box(rgba, w, h, 24usize, 112usize, 752usize, 428usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 128usize, 2usize, "RFC 9001 INITIAL & 1-RTT PACKET PROTECTION", 0x38bdf8u32)

    draw_box(rgba, w, h, 52usize, 162usize, 180usize, 40usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 84usize, 175usize, 2usize, "CLIENT", 0x22d3eeu32)
    draw_box(rgba, w, h, 564usize, 162usize, 180usize, 40usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 596usize, 175usize, 2usize, "SERVER", 0xa855f7u32)

    fill_rect(rgba, w, h, 141usize, 202usize, 3usize, 224usize, 0x2563ebu32)
    fill_rect(rgba, w, h, 653usize, 202usize, 3usize, 224usize, 0x7c3aedu32)

    draw_text(rgba, w, h, 164usize, 212usize, 2usize, "1. INITIAL (AES-128-GCM + ECB HP)", 0x38bdf8u32)
    draw_arrow_right(rgba, w, h, 148usize, 648usize, 238usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 164usize, 256usize, 2usize, "2. SERVER INITIAL (ACK + CRYPTO)", 0xa855f7u32)
    draw_arrow_left(rgba, w, h, 148usize, 648usize, 282usize, 0xa855f7u32)
    draw_text(rgba, w, h, 164usize, 300usize, 2usize, "3. 1-RTT SHORT (CHACHA20-POLY1305)", 0x38bdf8u32)
    draw_arrow_right(rgba, w, h, 148usize, 648usize, 326usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 164usize, 344usize, 2usize, "4. H3 200 OK + ACK RANGES + CLOSE", 0x22d3eeu32)
    draw_arrow_left(rgba, w, h, 148usize, 648usize, 370usize, 0x7c3aedu32)

    draw_text(rgba, w, h, 164usize, 394usize, 2usize, "HKDF: QUIC KEY + QUIC IV + QUIC HP", 0x94a3b8u32)

    // Wire Format Bar
    draw_box(rgba, w, h, 44usize, 434usize, 712usize, 88usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 446usize, 2usize, "QUIC V1 WIRE: PROTECTED HDR + AEAD PAYLOAD + 16B TAG", 0x38bdf8u32)
    draw_box(rgba, w, h, 60usize, 474usize, 152usize, 34usize, 1usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 72usize, 484usize, 2usize, "HDR + CID", 0xe2e8f0u32)
    draw_box(rgba, w, h, 220usize, 474usize, 144usize, 34usize, 1usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 232usize, 484usize, 2usize, "HP MASK PN", 0xe2e8f0u32)
    draw_box(rgba, w, h, 372usize, 474usize, 188usize, 34usize, 1usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 384usize, 484usize, 2usize, "AEAD FRAMES", 0xe2e8f0u32)
    draw_box(rgba, w, h, 568usize, 474usize, 172usize, 34usize, 1usize, 0x181538u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 584usize, 484usize, 2usize, "16B TAG", 0xe2e8f0u32)

    // Panel 2 (Top-Right, 796..1576, 112..540): Zero-HoL Stream Multiplexing
    draw_box(rgba, w, h, 796usize, 112usize, 780usize, 428usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 816usize, 128usize, 2usize, "QUIC V1 STREAM MUX - ZERO HEAD-OF-LINE BLOCKING", 0xa855f7u32)
    draw_text(rgba, w, h, 816usize, 154usize, 2usize, "GAP ON STREAM 0 NEVER STALLS STREAMS 4, 8, OR 12", 0x94a3b8u32)

    let slabels = [
      "STREAM #0 :",
      "STREAM #4 :",
      "STREAM #8 :",
      "STREAM #12:"
    ]
    for si in 0usize..4usize {
      let sy: usize = 200usize + si * 70usize
      draw_text(rgba, w, h, 816usize, sy + 12usize, 2usize, slabels[si], 0x38bdf8u32)
      fill_rect(rgba, w, h, 964usize, sy + 20usize, 580usize, 2usize, 0x1e293bu32)
    }

    // Stream 0: OFF>0 HOLD -> HEAD ARRIVES -> DRAIN H3
    draw_box(rgba, w, h, 964usize, 200usize, 172usize, 40usize, 2usize, 0x2e1042u32, 0xa855f7u32)
    draw_text(rgba, w, h, 976usize, 213usize, 2usize, "OFF>0 BUFFER", 0xa855f7u32)
    draw_box(rgba, w, h, 1152usize, 200usize, 168usize, 40usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1164usize, 213usize, 2usize, "OFF=0 ARRIVE", 0xe2e8f0u32)
    draw_box(rgba, w, h, 1336usize, 200usize, 204usize, 40usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1348usize, 213usize, 2usize, "UNBLOCK + H3", 0x22d3eeu32)

    // Stream 4: Instant HoL-isolated delivery
    draw_box(rgba, w, h, 1020usize, 270usize, 240usize, 40usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1032usize, 283usize, 2usize, "GET /V1/STATUS", 0x22d3eeu32)
    draw_box(rgba, w, h, 1280usize, 270usize, 240usize, 40usize, 2usize, 0x0f2540u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 1292usize, 283usize, 2usize, "HOL-ISO DELIVER", 0x38bdf8u32)

    // Stream 8: Instant HoL-isolated delivery
    draw_box(rgba, w, h, 1060usize, 340usize, 240usize, 40usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1072usize, 353usize, 2usize, "POST /V1/METRICS", 0x22d3eeu32)
    draw_box(rgba, w, h, 1320usize, 340usize, 220usize, 40usize, 2usize, 0x0f2540u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 1332usize, 353usize, 2usize, "HOL-ISO DELIVER", 0x38bdf8u32)

    // Stream 12: Server Response 200
    draw_box(rgba, w, h, 1140usize, 410usize, 360usize, 40usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 1156usize, 423usize, 2usize, "H3 :STATUS 200 + DATA OK", 0xa855f7u32)

    draw_text(rgba, w, h, 816usize, 492usize, 2usize, "RESULT: 4 STREAMS DELIVERED, 2 HOL-ISOLATED, 17 QPACK HDRS", 0x22d3eeu32)

    // Panel 3 (Bottom-Left, 24..880, 560..880): HTTP/3 + QPACK & Varints
    draw_box(rgba, w, h, 24usize, 560usize, 856usize, 320usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 576usize, 2usize, "HTTP/3 FRAMING + QPACK STATIC TABLE + RFC 9000 VARINTS", 0x22d3eeu32)

    draw_box(rgba, w, h, 44usize, 608usize, 816usize, 114usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 620usize, 2usize, "QPACK STATIC INDICES (RFC 9204) + RFC 7541 HUFFMAN", 0x38bdf8u32)
    let qlbl = ["#17 GET", "#23 HTTPS", "#25 200", "#46 JSON", "HUFF 12B"]
    let qsub = ["IDX 6+", "IDX 6+", "IDX 6+", "IDX 6+", "EOS PAD"]
    for qi in 0usize..5usize {
      let qx: usize = 60usize + qi * 158usize
      let qbrd: u32 = if qi == 4usize { 0xa855f7u32 } else { 0x22d3eeu32 }
      draw_box(rgba, w, h, qx, 650usize, 144usize, 54usize, 2usize, 0x10182fu32, qbrd)
      draw_text(rgba, w, h, qx + 12usize, 658usize, 2usize, qlbl[qi], 0xe2e8f0u32)
      draw_text(rgba, w, h, qx + 12usize, 682usize, 2usize, qsub[qi], qbrd)
    }

    draw_box(rgba, w, h, 44usize, 738usize, 816usize, 124usize, 2usize, 0x091020u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 60usize, 750usize, 2usize, "RFC 9000 SEC. 16 VARIABLE-LENGTH INTEGER ENCODING", 0xa855f7u32)
    let vlbl = ["00: 6-BIT", "01: 14-BIT", "10: 30-BIT", "11: 62-BIT"]
    let vsub = ["1B <=63", "2B <=16383", "4B <=1G-1", "8B <=4E18"]
    let vcol = [0x38bdf8u32, 0x22d3eeu32, 0x7c3aedu32, 0xa855f7u32]
    for vi in 0usize..4usize {
      let vx: usize = 60usize + vi * 198usize
      draw_box(rgba, w, h, vx, 784usize, 182usize, 62usize, 2usize, 0x10182fu32, vcol[vi])
      draw_text(rgba, w, h, vx + 12usize, 792usize, 2usize, vlbl[vi], 0xe2e8f0u32)
      draw_text(rgba, w, h, vx + 12usize, 820usize, 2usize, vsub[vi], vcol[vi])
    }

    // Panel 4 (Bottom-Right, 900..1576, 560..880): Fail-Closed Matrix
    draw_box(rgba, w, h, 900usize, 560usize, 676usize, 320usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 920usize, 576usize, 2usize, "FAIL-CLOSED MATRIX (RC=1, STDOUT=0 B)", 0xa855f7u32)

    let gates = [
      "1. BAD MAGIC / VER   -> ERR_BAD_MAGIC",
      "2. GCM / POLY TAG    -> ERR_BAD_TAG",
      "3. RESERVED / FIXED  -> ERR_RESERVED_BITS",
      "4. UNKNOWN FRAME     -> ERR_UNKNOWN_FRAME",
      "5. STREAM OVERFLOW   -> ERR_STREAM_OVERFLOW",
      "6. TRUNC / TRAILING  -> ERR_TRUNCATED",
      "7. BAD VARINT/QPACK  -> ERR_BAD_VARINT/QPACK"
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
// 14. CLI Entrypoint (--no-color before & after subcommand, rc=1 / rc=2)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(1024usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_quic_h3 - Pure-Phase QUIC v1 (RFC 9000/9001) + HTTP/3 + QPACK Engine")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_quic_h3 [--no-color] selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_quic_h3 [--no-color] demo [--dump <path>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_quic_h3 [--no-color] inspect <path> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_quic_h3 [--no-color] bench [--conns <N>] [--jobs <1|15>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_quic_h3 [--no-color] render-png <out.png> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
  }
}

fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count() as usize
    let mut no_color: bool = env_no_color_set()
    let mut cmd_idx: usize = 0usize
    for i in 1usize..n_args {
      if arg_is(i, "--no-color") {
        no_color = true
      } else if cmd_idx == 0usize {
        cmd_idx = i
      }
    }
    if cmd_idx == 0usize || arg_is(cmd_idx, "--help") || arg_is(cmd_idx, "-h") {
      print_help(no_color)
      return 0i32
    }

    let mut ob = alloc<u8>(512usize) in mr
    let mut pbuf = alloc<u8>(1024usize) in mr
    let mut v = alloc<u64>(1usize) in mr

    if arg_is(cmd_idx, "selftest") {
      for i in 1usize..n_args {
        if i != cmd_idx && !arg_is(i, "--no-color") {
          emit_err_msg(ERR_BAD_MAGIC, "unknown flag"); return 2i32
        }
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 20i32 {
        emit_err_msg(ERR_BAD_MAGIC, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 20/20 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "demo") {
      let mut dump_i: usize = 0usize
      let mut i: usize = 1usize
      while i < n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { i = i + 1usize }
        else if i > cmd_idx && arg_is(i, "--dump") && i + 1usize < n_args { dump_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_MAGIC, "unknown flag"); return 2i32 }
      }
      let mut sha_k = alloc<u32>(64usize) in mr; sha256_init_k(sha_k)
      let mut aes_te0 = alloc<u32>(256usize) in mr; aes_init_te0(aes_te0)
      let mut ghash_red = alloc<u64>(16usize) in mr; ghash_init_red(ghash_red)
      let mut st = alloc<u32>(8usize) in mr; let mut sw = alloc<u32>(64usize) in mr
      let mut blk = alloc<u8>(64usize) in mr; let mut kpad = alloc<u8>(64usize) in mr
      let mut inner = alloc<u8>(192usize) in mr; let mut info = alloc<u8>(64usize) in mr
      let mut tmp32 = alloc<u8>(32usize) in mr; let mut init_sec = alloc<u8>(32usize) in mr; let mut dir_sec = alloc<u8>(32usize) in mr
      let mut c_key = alloc<u8>(16usize) in mr; let mut c_iv = alloc<u8>(12usize) in mr; let mut c_hp = alloc<u8>(16usize) in mr
      let mut s_key = alloc<u8>(16usize) in mr; let mut s_iv = alloc<u8>(12usize) in mr; let mut s_hp = alloc<u8>(16usize) in mr
      let mut c_rk = alloc<u32>(44usize) in mr; let mut c_th = alloc<u64>(16usize) in mr; let mut c_tl = alloc<u64>(16usize) in mr; let mut c_hprk = alloc<u32>(44usize) in mr
      let mut s_rk = alloc<u32>(44usize) in mr; let mut s_th = alloc<u64>(16usize) in mr; let mut s_tl = alloc<u64>(16usize) in mr; let mut s_hprk = alloc<u32>(44usize) in mr
      let mut c_app_k = alloc<u8>(32usize) in mr; let mut c_app_iv = alloc<u8>(12usize) in mr; let mut c_app_hp = alloc<u8>(32usize) in mr
      let mut s_app_k = alloc<u8>(32usize) in mr; let mut s_app_iv = alloc<u8>(12usize) in mr; let mut s_app_hp = alloc<u8>(32usize) in mr
      let mut work_hdr = alloc<u8>(64usize) in mr; let mut nonce12 = alloc<u8>(12usize) in mr
      let mut ctr = alloc<u8>(16usize) in mr; let mut ks = alloc<u8>(16usize) in mr
      let mut mask16 = alloc<u8>(16usize) in mr; let mut exp_tag = alloc<u8>(16usize) in mr; let mut y = alloc<u64>(2usize) in mr
      let mut cc_init = alloc<u32>(16usize) in mr; let mut cc_st = alloc<u32>(16usize) in mr
      let mut ks64 = alloc<u8>(64usize) in mr; let mut otk64 = alloc<u8>(64usize) in mr; let mut blk16 = alloc<u8>(16usize) in mr
      let mut plain = alloc<u8>(MAX_PKT) in mr; let mut pkt = alloc<u8>(MAX_PKT) in mr
      let mut wire = alloc<u8>(4096usize) in mr; let mut h3buf = alloc<u8>(256usize) in mr
      let mut qbuf = alloc<u8>(128usize) in mr; let mut tmp = alloc<u8>(128usize) in mr; let mut hbuf = alloc<u8>(128usize) in mr
      let mut s_buf = alloc<u8>(MAX_STREAMS * STREAM_BUF_CAP) in mr
      let mut s_got0 = alloc<usize>(MAX_STREAMS) in mr; let mut s_gap_off = alloc<usize>(MAX_STREAMS) in mr
      let mut s_gap_len = alloc<usize>(MAX_STREAMS) in mr; let mut s_fin = alloc<u8>(MAX_STREAMS) in mr
      let mut s_deliv = alloc<u8>(MAX_STREAMS) in mr; let mut stats = alloc<u64>(8usize) in mr
      let mut val_tmp = alloc<u64>(1usize) in mr; let mut dec_tmp = alloc<u8>(128usize) in mr

      let wlen: usize = build_demo_bundle_ws(
        42u64, wire, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        nonce12, ctr, ks, mask16, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, pkt, h3buf, qbuf, tmp, hbuf
      )
      if wire.len() < wlen { emit_err_msg(ERR_TRUNCATED, "demo wire overflow"); return 1i32 }
      let rc: i32 = verify_bundle_ws(
        wire, wlen, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp
      )
      if rc != QUIC_OK { emit_err_msg(rc, "demo verification failed"); return 1i32 }
      if dump_i > 0usize {
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, wire, wlen) { emit_err_msg(ERR_IO, "cannot write bundle"); return 1i32 }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS pkts=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " frames=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " streams=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " hol_iso=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " h3_hdrs=")
      p = append_u64_dec(ob, p, stats[5usize])
      p = append_str(ob, p, " wire_bytes=")
      p = append_u64_dec(ob, p, wlen as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "inspect") {
      let mut path_i: usize = 0usize
      for i in 1usize..n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { }
        else if i > cmd_idx && path_i == 0usize { path_i = i }
        else { emit_err_msg(ERR_BAD_MAGIC, "unknown flag"); return 2i32 }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_MAGIC, "missing bundle path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      let mut wire = alloc<u8>(MAX_BUNDLE) in mr
      let fsz: i64 = read_file_all(pbuf, pl, wire, MAX_BUNDLE)
      if fsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read bundle"); return 1i32 }
      let wlen_in: usize = fsz as usize
      if wire.len() < wlen_in { emit_err_msg(ERR_TRUNCATED, "bundle too large"); return 1i32 }

      let mut sha_k = alloc<u32>(64usize) in mr; sha256_init_k(sha_k)
      let mut aes_te0 = alloc<u32>(256usize) in mr; aes_init_te0(aes_te0)
      let mut ghash_red = alloc<u64>(16usize) in mr; ghash_init_red(ghash_red)
      let mut st = alloc<u32>(8usize) in mr; let mut sw = alloc<u32>(64usize) in mr
      let mut blk = alloc<u8>(64usize) in mr; let mut kpad = alloc<u8>(64usize) in mr
      let mut inner = alloc<u8>(192usize) in mr; let mut info = alloc<u8>(64usize) in mr
      let mut tmp32 = alloc<u8>(32usize) in mr; let mut init_sec = alloc<u8>(32usize) in mr; let mut dir_sec = alloc<u8>(32usize) in mr
      let mut c_key = alloc<u8>(16usize) in mr; let mut c_iv = alloc<u8>(12usize) in mr; let mut c_hp = alloc<u8>(16usize) in mr
      let mut s_key = alloc<u8>(16usize) in mr; let mut s_iv = alloc<u8>(12usize) in mr; let mut s_hp = alloc<u8>(16usize) in mr
      let mut c_rk = alloc<u32>(44usize) in mr; let mut c_th = alloc<u64>(16usize) in mr; let mut c_tl = alloc<u64>(16usize) in mr; let mut c_hprk = alloc<u32>(44usize) in mr
      let mut s_rk = alloc<u32>(44usize) in mr; let mut s_th = alloc<u64>(16usize) in mr; let mut s_tl = alloc<u64>(16usize) in mr; let mut s_hprk = alloc<u32>(44usize) in mr
      let mut c_app_k = alloc<u8>(32usize) in mr; let mut c_app_iv = alloc<u8>(12usize) in mr; let mut c_app_hp = alloc<u8>(32usize) in mr
      let mut s_app_k = alloc<u8>(32usize) in mr; let mut s_app_iv = alloc<u8>(12usize) in mr; let mut s_app_hp = alloc<u8>(32usize) in mr
      let mut work_hdr = alloc<u8>(64usize) in mr; let mut nonce12 = alloc<u8>(12usize) in mr
      let mut ctr = alloc<u8>(16usize) in mr; let mut ks = alloc<u8>(16usize) in mr
      let mut mask16 = alloc<u8>(16usize) in mr; let mut exp_tag = alloc<u8>(16usize) in mr; let mut y = alloc<u64>(2usize) in mr
      let mut cc_init = alloc<u32>(16usize) in mr; let mut cc_st = alloc<u32>(16usize) in mr
      let mut ks64 = alloc<u8>(64usize) in mr; let mut otk64 = alloc<u8>(64usize) in mr; let mut blk16 = alloc<u8>(16usize) in mr
      let mut plain = alloc<u8>(MAX_PKT) in mr
      let mut s_buf = alloc<u8>(MAX_STREAMS * STREAM_BUF_CAP) in mr
      let mut s_got0 = alloc<usize>(MAX_STREAMS) in mr; let mut s_gap_off = alloc<usize>(MAX_STREAMS) in mr
      let mut s_gap_len = alloc<usize>(MAX_STREAMS) in mr; let mut s_fin = alloc<u8>(MAX_STREAMS) in mr
      let mut s_deliv = alloc<u8>(MAX_STREAMS) in mr; let mut stats = alloc<u64>(8usize) in mr
      let mut val_tmp = alloc<u64>(1usize) in mr; let mut dec_tmp = alloc<u8>(128usize) in mr

      let rc: i32 = verify_bundle_ws(
        wire, wlen_in, stats, sha_k, aes_te0, ghash_red, st, sw, blk, kpad, inner, info, tmp32, init_sec, dir_sec,
        c_key, c_iv, c_hp, s_key, s_iv, s_hp, c_rk, c_th, c_tl, c_hprk, s_rk, s_th, s_tl, s_hprk,
        c_app_k, c_app_iv, c_app_hp, s_app_k, s_app_iv, s_app_hp,
        work_hdr, nonce12, ctr, ks, mask16, exp_tag, y, cc_init, cc_st, ks64, otk64, blk16,
        plain, s_buf, s_got0, s_gap_off, s_gap_len, s_fin, s_deliv, val_tmp, dec_tmp
      )
      if rc != QUIC_OK { emit_err_msg(rc, "bundle rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "inspect OK pkts=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " frames=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " streams=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " hol_iso=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " h3_hdrs=")
      p = append_u64_dec(ob, p, stats[5usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "render-png") {
      let mut path_i: usize = 0usize
      for i in 1usize..n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { }
        else if i > cmd_idx && path_i == 0usize { path_i = i }
        else { emit_err_msg(ERR_BAD_MAGIC, "unknown flag"); return 2i32 }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_MAGIC, "missing PNG path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      if !render_quic_h3_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "bench") {
      let mut n_conns: usize = 4800usize
      let mut jobs: usize = 1usize
      let mut i: usize = 1usize
      while i < n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { i = i + 1usize }
        else if i > cmd_idx && arg_is(i, "--conns") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_MAGIC, "bad --conns"); return 2i32 }
          n_conns = v[0usize] as usize; i = i + 2usize
        } else if i > cmd_idx && arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_MAGIC, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { emit_err_msg(ERR_BAD_MAGIC, "unknown flag"); return 2i32 }
      }
      let n_shards: usize = BENCH_SHARDS
      let mut s_dig = alloc<u64>(n_shards) in mr
      let mut sha_k = alloc<u32>(64usize) in mr
      let mut aes_te0 = alloc<u32>(256usize) in mr
      let mut ghash_red = alloc<u64>(16usize) in mr
      sha256_init_k(sha_k)
      aes_init_te0(aes_te0)
      ghash_init_red(ghash_red)
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        for s in 0usize..n_shards {
          let s0: usize = (s * n_conns) / n_shards
          let s1: usize = ((s + 1usize) * n_conns) / n_shards
          s_dig[s] = run_bench_shard(s, s0, s1, sha_k, aes_te0, ghash_red)
        }
      } else {
        run_bench_par(n_conns, n_shards, sha_k, aes_te0, ghash_red, s_dig)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      for s in 0usize..n_shards { d = fnv1a_u64(d, s_dig[s]) }
      let el_ns: u64 = t1 - t0
      let mut p: usize = append_str(ob, 0usize, "bench conns=")
      p = append_u64_dec(ob, p, n_conns as u64)
      p = append_str(ob, p, " packets=")
      p = append_u64_dec(ob, p, (n_conns as u64) * 8u64)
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

    emit_err_msg(ERR_BAD_MAGIC, "unknown command")
    2i32
  }
}
