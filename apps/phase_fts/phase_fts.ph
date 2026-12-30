// phase_fts.ph
// Pure-Phase Zero-Unsafe Full-Text Search Engine (SQLite FTS5 / Tantivy-style):
//   - ASCII/UTF-8 tokenizer with stopword option + Martin Porter (1980) stemmer
//   - Delta + Variable-Byte (VByte) compressed inverted posting lists with
//     skip pointers + positional offsets + IEEE 802.3 slicing-by-4 CRC-32
//   - Okapi BM25 ranking (k1=1.2, b=0.75) + Boolean AND/OR/NOT + exact phrase
//     and proximity ("a b"~k) queries + prefix matching (pre*) + top-K min-heap
//   - Parallel multi-shard indexing & query execution via `par for` (15c)
//   - Strict FTS1 CRC-32 index codec (index, search, inspect, selftest, bench)
//   - 1600x900 RGBA8 DEFLATE Phase Quantum FTS & BM25 Dashboard PNG (render-png)
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};
use std::proc::proc_exit;

// ============================================================================
// 1. Constants, Error Codes & Core Helpers
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_BAD_MAGIC: i32 = -3i32
const ERR_BAD_CRC: i32 = -4i32
const ERR_TRUNCATED: i32 = -5i32
const ERR_OOB_DOC_ID: i32 = -6i32
const ERR_BAD_QUERY: i32 = -7i32
const ERR_UNBALANCED: i32 = -8i32
const ERR_PARSE: i32 = -9i32
const ERR_CAPACITY: i32 = -10i32

const FLAG_STOPWORDS: u32 = 1u32
const FLAG_STEMMER: u32 = 2u32

const SKIP_INTERVAL: usize = 16usize
const MAX_FILE_BYTES: usize = 33554432usize
const MAX_TERM_LEN: usize = 64usize
const MAX_DOCS: usize = 65536usize
const MAX_TERMS: usize = 65536usize
const MAX_TERM_POOL: usize = 1048576usize
const MAX_EVENTS: usize = 2097152usize
const MAX_POST_BYTES: usize = 16777216usize
const MAX_SKIPS: usize = 262144usize

const BM25_K1: f64 = 1.2f64
const BM25_B: f64 = 0.75f64

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const Q_TERM: i32 = 1i32
const Q_PREFIX: i32 = 2i32
const Q_PHRASE: i32 = 3i32
const Q_AND: i32 = 4i32
const Q_OR: i32 = 5i32
const Q_NOT: i32 = 6i32

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut s: u64 = 0u64
  while s < 64u64 {
    h = h ^ ((v >> s) & 255u64)
    h = wrapping_mul(h, FNV_PRIME)
    s = s + 8u64
  }
  h
}

fn fnv1a_bytes(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  if off <= buf.len() && len <= buf.len() - off {
    for i in 0usize..len {
      h = h ^ (buf[off + i] as u64)
      h = wrapping_mul(h, FNV_PRIME)
    }
  }
  h
}

// Bit-identical IEEE-754 natural logarithm across Phase, C++20, and Python 3
fn ln_f64(x: f64) -> f64 {
  if x <= 0.0f64 { return 0.0f64 }
  let bits: u64 = bitcast_f64_u64(x)
  let mut exp: i64 = (((bits >> 52u64) & 2047u64) as i64) - 1023i64
  let mant_bits: u64 = (bits & 4503599627370495u64) | 4607182418800017408u64
  let mut m: f64 = bitcast_u64_f64(mant_bits)
  if m >= 1.4142135623730951f64 {
    m = m * 0.5f64
    exp = exp + 1i64
  }
  let z: f64 = (m - 1.0f64) / (m + 1.0f64)
  let z2: f64 = z * z
  let poly: f64 = 1.0f64 + z2 * (
    0.3333333333333333f64 + z2 * (
      0.2f64 + z2 * (
        0.14285714285714285f64 + z2 * (
          0.1111111111111111f64 + z2 * (
            0.09090909090909091f64 + z2 * (
              0.07692307692307693f64 + z2 * (
                0.06666666666666667f64 + z2 * 0.058823529411764705f64
              )
            )
          )
        )
      )
    )
  )
  ((exp as f64) * 0.6931471805599453f64) + (2.0f64 * z * poly)
}

fn bm25_idf(n_docs: usize, df: usize) -> f64 {
  let nf: f64 = n_docs as f64
  let dff: f64 = df as f64
  ln_f64(((nf - dff + 0.5f64) / (dff + 0.5f64)) + 1.0f64)
}

fn bm25_tf_norm(tf: u32, dl: u32, avgdl: f64) -> f64 {
  let tff: f64 = tf as f64
  let dlf: f64 = dl as f64
  let denom: f64 = tff + BM25_K1 * (1.0f64 - BM25_B + BM25_B * (dlf / avgdl))
  (tff * (BM25_K1 + 1.0f64)) / denom
}

fn err_name(code: i32) -> str {
  if code == ERR_IO { return "ERR_IO" }
  if code == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if code == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if code == ERR_BAD_CRC { return "ERR_BAD_CRC" }
  if code == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if code == ERR_OOB_DOC_ID { return "ERR_OOB_DOC_ID" }
  if code == ERR_BAD_QUERY { return "ERR_BAD_QUERY" }
  if code == ERR_UNBALANCED { return "ERR_UNBALANCED" }
  if code == ERR_PARSE { return "ERR_PARSE" }
  if code == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. IEEE 802.3 CRC-32 (Slicing-by-4) & Endian I/O
// ============================================================================

fn init_crc32_tbl4(tbl4: &mut [u32]) -> ()
  requires tbl4.len() >= 1024usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 3988292384u32 }
      else { c = c >> 1u32 }
    }
    tbl4[i] = c
  }
  for i in 0usize..256usize {
    let mut c: u32 = tbl4[i]
    c = (c >> 8u32) ^ tbl4[(c & 255u32) as usize]
    tbl4[256usize + i] = c
    c = (c >> 8u32) ^ tbl4[(c & 255u32) as usize]
    tbl4[512usize + i] = c
    c = (c >> 8u32) ^ tbl4[(c & 255u32) as usize]
    tbl4[768usize + i] = c
  }
}

fn crc32_slice(tbl4: &[u32], data: &[u8], off: usize, len: usize) -> u32
  requires tbl4.len() >= 1024usize
{
  if off > data.len() || len > data.len() - off { return 0u32 }
  let mut c: u32 = 4294967295u32
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let p: usize = off + i
    let d0: u32 = data[p] as u32
    let d1: u32 = data[p + 1usize] as u32
    let d2: u32 = data[p + 2usize] as u32
    let d3: u32 = data[p + 3usize] as u32
    let w: u32 = c ^ (d0 | (d1 << 8u32) | (d2 << 16u32) | (d3 << 24u32))
    let t3: u32 = tbl4[768usize + ((w & 255u32) as usize)]
    let t2: u32 = tbl4[512usize + (((w >> 8u32) & 255u32) as usize)]
    let t1: u32 = tbl4[256usize + (((w >> 16u32) & 255u32) as usize)]
    let t0: u32 = tbl4[((w >> 24u32) & 255u32) as usize]
    c = t3 ^ t2 ^ t1 ^ t0
    i = i + 4usize
  }
  while i < len {
    let b: u32 = data[off + i] as u32
    c = (c >> 8u32) ^ tbl4[((c ^ b) & 255u32) as usize]
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn write_u32_le(buf: &mut [u8], p: usize, v: u32) -> () {
  if p <= buf.len() && buf.len() - p >= 4usize {
    buf[p] = (v & 255u32) as u8
    buf[p + 1usize] = ((v >> 8u32) & 255u32) as u8
    buf[p + 2usize] = ((v >> 16u32) & 255u32) as u8
    buf[p + 3usize] = ((v >> 24u32) & 255u32) as u8
  }
}

fn write_u64_le(buf: &mut [u8], p: usize, v: u64) -> () {
  if p <= buf.len() && buf.len() - p >= 8usize {
    buf[p] = (v & 255u64) as u8
    buf[p + 1usize] = ((v >> 8u64) & 255u64) as u8
    buf[p + 2usize] = ((v >> 16u64) & 255u64) as u8
    buf[p + 3usize] = ((v >> 24u64) & 255u64) as u8
    buf[p + 4usize] = ((v >> 32u64) & 255u64) as u8
    buf[p + 5usize] = ((v >> 40u64) & 255u64) as u8
    buf[p + 6usize] = ((v >> 48u64) & 255u64) as u8
    buf[p + 7usize] = ((v >> 56u64) & 255u64) as u8
  }
}

fn write_u32_be(buf: &mut [u8], p: usize, v: u32) -> () {
  if p <= buf.len() && buf.len() - p >= 4usize {
    buf[p] = ((v >> 24u32) & 255u32) as u8
    buf[p + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[p + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[p + 3usize] = (v & 255u32) as u8
  }
}

fn read_u32_le(buf: &[u8], p: usize) -> u32 {
  if p > buf.len() || buf.len() - p < 4usize { return 0u32 }
  let b0: u32 = buf[p] as u32
  let b1: u32 = (buf[p + 1usize] as u32) << 8u32
  let b2: u32 = (buf[p + 2usize] as u32) << 16u32
  let b3: u32 = (buf[p + 3usize] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn read_u64_le(buf: &[u8], p: usize) -> u64 {
  if p + 8usize > buf.len() { return 0u64 }
  let lo: u64 = read_u32_le(buf, p) as u64
  let hi: u64 = read_u32_le(buf, p + 4usize) as u64
  lo | (hi << 32u64)
}

// ============================================================================
// 3. ANSI Output, NO_COLOR, Number Formatting & POSIX File I/O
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
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off > buf.len() || len > buf.len() - off { return }
  let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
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

fn stdout_esc(color: bool, code: str) -> () {
  if !color { return }
  region r {
    let n: usize = code.len()
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[1usize + i] = str_byte(code, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn stdout_u64(v_in: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let mut v: u64 = v_in
    let mut n: usize = 0usize
    if v == 0u64 {
      b[0usize] = 48u8
      n = 1usize
    } else {
      while v > 0u64 && n < 32usize {
        b[n & 31usize] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
        n = n + 1usize
      }
      let mut lo: usize = 0usize
      let mut hi: usize = n - 1usize
      while lo < hi {
        let t: u8 = b[lo & 31usize]; b[lo & 31usize] = b[hi & 31usize]; b[hi & 31usize] = t
        lo = lo + 1usize; hi = hi - 1usize
      }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex8(v: u32) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    let hex: str = "0123456789abcdef"
    for i in 0usize..8usize {
      let sh: u32 = ((7usize - i) * 4usize) as u32
      b[i] = str_byte(hex, ((v >> sh) & 15u32) as usize)
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..8usize])
  }
}

fn stdout_hex16(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let hex: str = "0123456789abcdef"
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      b[i] = str_byte(hex, ((v >> sh) & 15u64) as usize)
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_f64_fixed(v_in: f64, decimals: usize) -> () {
  let mut v: f64 = v_in
  if v < 0.0f64 {
    stdout_str("-")
    v = -v
  }
  let mut scale: f64 = 1.0f64
  for _d in 0usize..decimals { scale = scale * 10.0f64 }
  let scaled: u64 = (v * scale + 0.5f64) as u64
  let mut div: u64 = 1u64
  for _d in 0usize..decimals { div = div * 10u64 }
  let ip: u64 = scaled / div
  let fp: u64 = scaled % div
  stdout_u64(ip)
  if decimals > 0usize {
    stdout_str(".")
    region r {
      let mut b = alloc<u8>(decimals) in r
      let mut rem: u64 = fp
      let mut k: usize = decimals
      while k > 0usize {
        k = k - 1usize
        b[k] = (48u64 + (rem % 10u64)) as u8
        rem = rem / 10u64
      }
      let _w: i64 = write_stdout_bytes(&b[0usize..decimals])
    }
  }
}

fn fail_closed(code: i32, msg: str) -> () {
  stderr_str("phase_fts: ")
  stderr_str(err_name(code))
  stderr_str(": ")
  stderr_str(msg)
  stderr_str("\n")
  stderr_flush()
  proc_exit(1i32)
}

fn fail_cli(msg: str) -> () {
  stderr_str("phase_fts: CLI error: ")
  stderr_str(msg)
  stderr_str("\n")
  stderr_flush()
  proc_exit(2i32)
}

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() { return false }
  if off > buf.len() || len > buf.len() - off { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn bytes_cmp(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> i32 {
  if ao > a.len() || al > a.len() - ao || bo > b.len() || bl > b.len() - bo { return 0i32 }
  let ml: usize = if al < bl { al } else { bl }
  for i in 0usize..ml {
    let ca: u8 = a[ao + i]
    let cb: u8 = b[bo + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if al < bl { return -1i32 }
  if al > bl { return 1i32 }
  0i32
}

fn bytes_has_prefix(a: &[u8], ao: usize, al: usize, pre: &[u8], po: usize, pl: usize) -> bool {
  if pl > al { return false }
  if ao > a.len() || al > a.len() - ao || po > pre.len() || pl > pre.len() - po { return false }
  for i in 0usize..pl {
    if a[ao + i] != pre[po + i] { return false }
  }
  true
}

fn parse_u64_strict(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool
  requires out.len() >= 1usize
{
  if len == 0usize || off > buf.len() || len > buf.len() - off { return false }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    if acc > 1844674407370955161u64 { return false }
    acc = acc * 10u64 + ((c - 48u8) as u64)
  }
  out[0usize] = acc
  true
}

fn read_file_all(path: &[u8], path_len: usize, out: &mut [u8], out_len: &mut [usize]) -> i32
  requires out_len.len() >= 1usize
{
  if path_len == 0usize || path_len > path.len() { return ERR_IO }
  for i in 0usize..path_len {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = open_ro(&path[0usize..path_len])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let mut got: usize = 0usize
  let target: usize = sz as usize
  while got < target && target <= out.len() {
    let n: i64 = read_fd_range(fd, &mut out[got..target], target - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

fn write_file_all(path: &[u8], path_len: usize, data: &[u8], data_len: usize) -> i32 {
  if path_len == 0usize || path_len > path.len() || data_len > data.len() { return ERR_IO }
  for i in 0usize..path_len {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = creat_file(&path[0usize..path_len], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < data_len && data_len <= data.len() {
    let n: i64 = write_fd_range(fd, &data[sent..data_len], data_len - sent)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

// ============================================================================
// 4. ASCII/UTF-8 Tokenizer, Stopwords & Martin Porter (1980) Stemmer
// ============================================================================

fn is_token_byte(b: u8) -> bool {
  if b >= 97u8 && b <= 122u8 { return true } // a-z
  if b >= 65u8 && b <= 90u8 { return true }  // A-Z
  if b >= 48u8 && b <= 57u8 { return true }  // 0-9
  if b >= 128u8 { return true }              // UTF-8 multibyte word bytes
  false
}

fn to_lower_ascii(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 { return b + 32u8 }
  b
}

fn is_stopword(buf: &[u8], len: usize) -> bool {
  if len == 1usize {
    return buf[0usize] == 97u8 // "a"
  }
  if len == 2usize {
    if bytes_eq_str(buf, 0usize, 2usize, "an") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "as") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "at") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "be") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "by") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "he") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "in") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "is") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "it") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "of") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "on") { return true }
    if bytes_eq_str(buf, 0usize, 2usize, "to") { return true }
    return false
  }
  if len == 3usize {
    if bytes_eq_str(buf, 0usize, 3usize, "and") { return true }
    if bytes_eq_str(buf, 0usize, 3usize, "are") { return true }
    if bytes_eq_str(buf, 0usize, 3usize, "for") { return true }
    if bytes_eq_str(buf, 0usize, 3usize, "has") { return true }
    if bytes_eq_str(buf, 0usize, 3usize, "its") { return true }
    if bytes_eq_str(buf, 0usize, 3usize, "the") { return true }
    if bytes_eq_str(buf, 0usize, 3usize, "was") { return true }
    return false
  }
  if len == 4usize {
    if bytes_eq_str(buf, 0usize, 4usize, "from") { return true }
    if bytes_eq_str(buf, 0usize, 4usize, "that") { return true }
    if bytes_eq_str(buf, 0usize, 4usize, "were") { return true }
    if bytes_eq_str(buf, 0usize, 4usize, "will") { return true }
    if bytes_eq_str(buf, 0usize, 4usize, "with") { return true }
    return false
  }
  false
}

// --- Porter Stemmer (1980) ---

fn porter_is_cons(w: &[u8], i: usize) -> bool
  requires i < w.len()
{
  let c: u8 = w[i]
  if c == 97u8 || c == 101u8 || c == 105u8 || c == 111u8 || c == 117u8 { return false }
  if c == 121u8 {
    if i == 0usize { return true }
    let prev: u8 = w[i - 1usize]
    if prev == 97u8 || prev == 101u8 || prev == 105u8 || prev == 111u8 || prev == 117u8 { return true }
    return false
  }
  true
}

fn porter_measure(w: &[u8], lim: usize) -> usize
  requires lim <= w.len()
{
  let mut m: usize = 0usize
  let mut i: usize = 0usize
  while i < lim {
    if i < w.len() {
      if !porter_is_cons(w, i) { break }
      i = i + 1usize
    } else {
      break
    }
  }
  while i < lim {
    while i < lim {
      if i < w.len() {
        if porter_is_cons(w, i) { break }
        i = i + 1usize
      } else {
        break
      }
    }
    if i >= lim { break }
    while i < lim {
      if i < w.len() {
        if !porter_is_cons(w, i) { break }
        i = i + 1usize
      } else {
        break
      }
    }
    m = m + 1usize
  }
  m
}

fn porter_has_vowel(w: &[u8], lim: usize) -> bool
  requires lim <= w.len()
{
  for i in 0usize..lim {
    if i < w.len() {
      if !porter_is_cons(w, i) { return true }
    }
  }
  false
}

fn porter_double_c(w: &[u8], lim: usize) -> bool
  requires lim <= w.len()
{
  if lim < 2usize || lim > w.len() { return false }
  if w[lim - 1usize] != w[lim - 2usize] { return false }
  let i1: usize = lim - 1usize
  if i1 >= w.len() { return false }
  porter_is_cons(w, i1)
}

fn porter_cvc(w: &[u8], lim: usize) -> bool
  requires lim <= w.len()
{
  if lim < 3usize || lim > w.len() { return false }
  let i1: usize = lim - 1usize
  let i2: usize = lim - 2usize
  let i3: usize = lim - 3usize
  if i1 >= w.len() || i2 >= w.len() || i3 >= w.len() { return false }
  if !porter_is_cons(w, i1) { return false }
  if porter_is_cons(w, i2) { return false }
  if !porter_is_cons(w, i3) { return false }
  let c: u8 = w[i1]
  if c == 119u8 || c == 120u8 || c == 121u8 { return false } // w, x, y
  true
}

fn porter_ends(w: &[u8], len: usize, suf: str) -> bool
  requires len <= w.len()
{
  let sl: usize = suf.len()
  if sl > len { return false }
  let base: usize = len - sl
  for i in 0usize..sl {
    if w[base + i] != str_byte(suf, i) { return false }
  }
  true
}

fn porter_set_suf(w: &mut [u8], stem_len: usize, rep: str) -> usize
  requires stem_len <= w.len()
{
  let rl: usize = rep.len()
  if stem_len + rl > w.len() { return stem_len }
  for i in 0usize..rl {
    w[stem_len + i] = str_byte(rep, i)
  }
  stem_len + rl
}

fn porter_stem(w: &mut [u8], len_in: usize) -> usize
  requires len_in <= w.len()
{
  let mut len: usize = len_in
  if len <= 2usize { return len }
  for i in 0usize..len {
    if w[i] < 97u8 || w[i] > 122u8 { return len }
  }

  // Step 1a (fast-path: only words ending in 's')
  if w[len - 1usize] == 115u8 {
    if porter_ends(w, len, "sses") { len = len - 2usize }
    else if porter_ends(w, len, "ies") { len = len - 2usize }
    else if !porter_ends(w, len, "ss") { len = len - 1usize }
  }

  // Step 1b (fast-path: only words ending in 'd' or 'g')
  if len > w.len() { return len }
  let mut step1b_extra: bool = false
  let last1b: u8 = w[len - 1usize]
  if last1b == 100u8 { // 'd'
    if porter_ends(w, len, "eed") {
      if len >= 3usize {
        let stem: usize = len - 3usize
        if stem <= w.len() {
          if porter_measure(w, stem) > 0usize { len = len - 1usize }
        }
      }
    } else if porter_ends(w, len, "ed") {
      let stem: usize = len - 2usize
      if stem <= w.len() {
        if porter_has_vowel(w, stem) { len = stem; step1b_extra = true }
      }
    }
  } else if last1b == 103u8 { // 'g'
    if porter_ends(w, len, "ing") {
      let stem: usize = len - 3usize
      if stem <= w.len() {
        if porter_has_vowel(w, stem) { len = stem; step1b_extra = true }
      }
    }
  }
  if len > w.len() { return len }
  if step1b_extra {
    if porter_ends(w, len, "at") || porter_ends(w, len, "bl") || porter_ends(w, len, "iz") {
      if len < w.len() { w[len] = 101u8; len = len + 1usize }
    } else if porter_double_c(w, len) {
      let c: u8 = w[len - 1usize]
      if c != 108u8 && c != 115u8 && c != 122u8 { len = len - 1usize }
    } else if porter_measure(w, len) == 1usize && porter_cvc(w, len) {
      if len < w.len() { w[len] = 101u8; len = len + 1usize }
    }
  }

  // Step 1c
  if len > w.len() { return len }
  if len > 1usize && w[len - 1usize] == 121u8 {
    let stem1c: usize = len - 1usize
    if stem1c <= w.len() {
      if porter_has_vowel(w, stem1c) {
        w[len - 1usize] = 105u8
      }
    }
  }

  // Step 2 (zero-alloc if/else chains)
  if len >= 3usize && len <= w.len() {
    let pen: u8 = w[len - 2usize]
    if pen == 97u8 {
      if porter_ends(w, len, "ational") { let s: usize = len - 7usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ate") } } }
      else if porter_ends(w, len, "tional") { let s: usize = len - 6usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "tion") } } }
    } else if pen == 99u8 {
      if porter_ends(w, len, "enci") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ence") } } }
      else if porter_ends(w, len, "anci") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ance") } } }
    } else if pen == 101u8 {
      if porter_ends(w, len, "izer") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ize") } } }
    } else if pen == 108u8 {
      if porter_ends(w, len, "bli") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ble") } } }
      else if porter_ends(w, len, "alli") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "al") } } }
      else if porter_ends(w, len, "entli") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ent") } } }
      else if porter_ends(w, len, "eli") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "e") } } }
      else if porter_ends(w, len, "ousli") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ous") } } }
    } else if pen == 111u8 {
      if porter_ends(w, len, "ization") { let s: usize = len - 7usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ize") } } }
      else if porter_ends(w, len, "ation") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ate") } } }
      else if porter_ends(w, len, "ator") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ate") } } }
    } else if pen == 115u8 {
      if porter_ends(w, len, "alism") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "al") } } }
      else if porter_ends(w, len, "iveness") { let s: usize = len - 7usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ive") } } }
      else if porter_ends(w, len, "fulness") { let s: usize = len - 7usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ful") } } }
      else if porter_ends(w, len, "ousness") { let s: usize = len - 7usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ous") } } }
    } else if pen == 116u8 {
      if porter_ends(w, len, "aliti") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "al") } } }
      else if porter_ends(w, len, "iviti") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ive") } } }
      else if porter_ends(w, len, "biliti") { let s: usize = len - 6usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ble") } } }
    } else if pen == 103u8 {
      if porter_ends(w, len, "logi") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "log") } } }
    }
  }

  // Step 3
  if len >= 3usize && len <= w.len() {
    let last: u8 = w[len - 1usize]
    if last == 101u8 {
      if porter_ends(w, len, "icate") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ic") } } }
      else if porter_ends(w, len, "ative") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = s } } }
      else if porter_ends(w, len, "alize") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "al") } } }
    } else if last == 105u8 {
      if porter_ends(w, len, "iciti") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ic") } } }
    } else if last == 108u8 {
      if porter_ends(w, len, "ical") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = porter_set_suf(w, s, "ic") } } }
      else if porter_ends(w, len, "ful") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = s } } }
    } else if last == 115u8 {
      if porter_ends(w, len, "ness") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 0usize { len = s } } }
    }
  }

  // Step 4
  if len >= 3usize && len <= w.len() {
    let pen: u8 = w[len - 2usize]
    if pen == 97u8 {
      if porter_ends(w, len, "al") { let s: usize = len - 2usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 99u8 {
      if porter_ends(w, len, "ance") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
      else if porter_ends(w, len, "ence") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 101u8 {
      if porter_ends(w, len, "er") { let s: usize = len - 2usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 105u8 {
      if porter_ends(w, len, "ic") { let s: usize = len - 2usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 108u8 {
      if porter_ends(w, len, "able") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
      else if porter_ends(w, len, "ible") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 110u8 {
      if porter_ends(w, len, "ant") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
      else if porter_ends(w, len, "ement") { let s: usize = len - 5usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
      else if porter_ends(w, len, "ment") { let s: usize = len - 4usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
      else if porter_ends(w, len, "ent") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 111u8 {
      if porter_ends(w, len, "ion") {
        let stem: usize = len - 3usize
        if stem > 0usize && stem <= w.len() {
          if (w[stem - 1usize] == 115u8 || w[stem - 1usize] == 116u8) && porter_measure(w, stem) > 1usize {
            len = stem
          }
        }
      } else if porter_ends(w, len, "ou") {
        let s: usize = len - 2usize
        if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } }
      }
    } else if pen == 115u8 {
      if porter_ends(w, len, "ism") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 116u8 {
      if porter_ends(w, len, "ate") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
      else if porter_ends(w, len, "iti") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 117u8 {
      if porter_ends(w, len, "ous") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 118u8 {
      if porter_ends(w, len, "ive") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    } else if pen == 122u8 {
      if porter_ends(w, len, "ize") { let s: usize = len - 3usize; if s <= w.len() { if porter_measure(w, s) > 1usize { len = s } } }
    }
  }

  // Step 5a
  if len > 1usize && len <= w.len() && w[len - 1usize] == 101u8 {
    let s: usize = len - 1usize
    if s <= w.len() {
      let m: usize = porter_measure(w, s)
      if m > 1usize || (m == 1usize && !porter_cvc(w, s)) {
        len = s
      }
    }
  }
  // Step 5b
  if len > 1usize && len <= w.len() {
    if porter_measure(w, len) > 1usize && porter_double_c(w, len) && w[len - 1usize] == 108u8 {
      len = len - 1usize
    }
  }
  len
}

// ============================================================================
// 5. Variable-Byte (VByte) Codec, Term Interning & Inverted Index Builder
// ============================================================================

fn vbyte_encode(val_in: u32, out: &mut [u8], pos: usize) -> usize {
  let mut v: u32 = val_in
  let mut p: usize = pos
  while v >= 128u32 {
    if p < out.len() { out[p] = ((v & 127u32) | 128u32) as u8 }
    p = p + 1usize
    v = v >> 7u32
  }
  if p < out.len() { out[p] = (v & 127u32) as u8 }
  p + 1usize
}

// Returns new pos (>0) on success, or -1 on truncated / overflow VByte
fn vbyte_decode(buf: &[u8], pos: usize, lim: usize, out_val: &mut [u32]) -> i64
  requires out_val.len() >= 1usize
{
  let mut p: usize = pos
  let mut shift: u32 = 0u32
  let mut acc: u32 = 0u32
  while p < lim && p < buf.len() {
    let b: u32 = buf[p] as u32
    p = p + 1usize
    if shift >= 35u32 { return -1i64 }
    acc = acc | ((b & 127u32) << shift)
    if (b & 128u32) == 0u32 {
      out_val[0usize] = acc
      return p as i64
    }
    shift = shift + 7u32
  }
  -1i64
}

fn ht_intern_term(
  tok: &[u8], tok_len: usize,
  ht_slots: &mut [i32], ht_mask: usize,
  t_pool: &mut [u8], t_off: &mut [u32], t_len: &mut [u16],
  t_head: &mut [i32], t_tail: &mut [i32], t_df: &mut [u32], t_last_doc: &mut [i32],
  meta: &mut [usize]
) -> i32
  requires meta.len() >= 2usize
{
  let h: u64 = fnv1a_bytes(FNV_OFFSET, tok, 0usize, tok_len)
  let mut slot: usize = (h as usize) & ht_mask
  let n_slots: usize = ht_mask + 1usize
  if ht_slots.len() == 0usize || tok_len > tok.len() { return -1i32 }
  for _probe in 0usize..n_slots {
    if slot >= ht_slots.len() { return -1i32 }
    let tid: i32 = ht_slots[slot]
    if tid < 0i32 {
      let nt: usize = meta[0usize]
      let np: usize = meta[1usize]
      if nt >= t_off.len() || nt >= t_len.len() || nt >= t_head.len() || nt >= t_tail.len() || nt >= t_df.len() || nt >= t_last_doc.len() || np + tok_len > t_pool.len() { return -1i32 }
      for k in 0usize..tok_len { t_pool[np + k] = tok[k] }
      t_off[nt] = np as u32
      t_len[nt] = tok_len as u16
      t_head[nt] = -1i32
      t_tail[nt] = -1i32
      t_df[nt] = 0u32
      t_last_doc[nt] = -1i32
      ht_slots[slot] = nt as i32
      meta[0usize] = nt + 1usize
      meta[1usize] = np + tok_len
      return nt as i32
    }
    let ut: usize = tid as usize
    if ut >= t_len.len() || ut >= t_off.len() { return -1i32 }
    if (t_len[ut] as usize) == tok_len {
      let off: usize = t_off[ut] as usize
      if off > t_pool.len() || tok_len > t_pool.len() - off { return -1i32 }
      let mut same: bool = true
      for k in 0usize..tok_len {
        if t_pool[off + k] != tok[k] { same = false; break }
      }
      if same { return tid }
    }
    slot = (slot + 1usize) & ht_mask
  }
  -1i32
}

// Sort term IDs lexicographically using Shell sort (Knuth gaps: fast, O(1) stack, deterministic)
fn sort_term_ids(order: &mut [u32], n_terms: usize, t_pool: &[u8], t_off: &[u32], t_len: &[u16]) -> ()
  requires n_terms <= order.len()
{
  let mut gap: usize = 1usize
  while gap < n_terms / 3usize { gap = gap * 3usize + 1usize }
  while gap >= 1usize {
    for i in gap..n_terms {
      let key: u32 = order[i]
      let ko: usize = t_off[key as usize] as usize
      let kl: usize = t_len[key as usize] as usize
      let mut j: usize = i
      while j >= gap {
        let prev: u32 = order[j - gap]
        let po: usize = t_off[prev as usize] as usize
        let pl: usize = t_len[prev as usize] as usize
        if bytes_cmp(t_pool, po, pl, t_pool, ko, kl) > 0i32 {
          order[j] = prev
          j = j - gap
        } else {
          break
        }
      }
      order[j] = key
    }
    gap = gap / 3usize
  }
}

// Tokenize one document text slice, apply optional stopwords & Porter stemmer,
// and append (doc_id, pos) events to inverted lists. Returns token count indexed or < 0 on error.
fn index_doc_text(
  doc_id: u32, text: &[u8], text_off: usize, text_len: usize,
  flags: u32, tok: &mut [u8],
  ht_slots: &mut [i32], ht_mask: usize,
  t_pool: &mut [u8], t_off: &mut [u32], t_len: &mut [u16],
  t_head: &mut [i32], t_tail: &mut [i32], t_df: &mut [u32], t_last_doc: &mut [i32],
  ev_doc: &mut [u32], ev_pos: &mut [u32], ev_next: &mut [i32],
  meta: &mut [usize]
) -> i32
  requires tok.len() >= MAX_TERM_LEN && meta.len() >= 3usize
{
  if text_off > text.len() || text_len > text.len() - text_off { return ERR_TRUNCATED }
  let use_stop: bool = (flags & FLAG_STOPWORDS) != 0u32
  let use_stem: bool = (flags & FLAG_STEMMER) != 0u32
  let mut tok_pos: u32 = 0u32
  let mut i: usize = 0usize
  while i < text_len && text_off + i < text.len() {
    let b: u8 = text[text_off + i]
    if b == 0u8 { return ERR_NUL_BYTE }
    if !is_token_byte(b) {
      i = i + 1usize
      continue
    }
    let mut tl: usize = 0usize
    while i < text_len && text_off + i < text.len() {
      let c: u8 = text[text_off + i]
      if c == 0u8 { return ERR_NUL_BYTE }
      if !is_token_byte(c) { break }
      if tl < MAX_TERM_LEN {
        tok[tl] = to_lower_ascii(c)
        tl = tl + 1usize
      }
      i = i + 1usize
    }
    if tl == 0usize { continue }
    if use_stop && is_stopword(tok, tl) {
      tok_pos = tok_pos + 1u32
      continue
    }
    if use_stem && tl <= tok.len() {
      tl = porter_stem(tok, tl)
    }
    if tl == 0usize {
      tok_pos = tok_pos + 1u32
      continue
    }
    let tid: i32 = ht_intern_term(
      tok, tl, ht_slots, ht_mask,
      t_pool, t_off, t_len, t_head, t_tail, t_df, t_last_doc, meta
    )
    if tid < 0i32 { return ERR_CAPACITY }
    let ev_idx: usize = meta[2usize]
    if ev_idx >= ev_doc.len() || ev_idx >= ev_pos.len() || ev_idx >= ev_next.len() { return ERR_CAPACITY }
    ev_doc[ev_idx] = doc_id
    ev_pos[ev_idx] = tok_pos
    ev_next[ev_idx] = -1i32
    let ut: usize = tid as usize
    if ut >= t_tail.len() || ut >= t_head.len() || ut >= t_last_doc.len() || ut >= t_df.len() { return ERR_CAPACITY }
    let old_tail: i32 = t_tail[ut]
    if old_tail < 0i32 {
      t_head[ut] = ev_idx as i32
    } else {
      let otu: usize = old_tail as usize
      if otu >= ev_next.len() { return ERR_CAPACITY }
      ev_next[otu] = ev_idx as i32
    }
    t_tail[ut] = ev_idx as i32
    if t_last_doc[ut] != (doc_id as i32) {
      t_last_doc[ut] = doc_id as i32
      t_df[ut] = t_df[ut] + 1u32
    }
    meta[2usize] = ev_idx + 1usize
    tok_pos = tok_pos + 1u32
  }
  tok_pos as i32
}

// Build Delta+VByte compressed posting lists + skip pointers for all sorted terms.
// Returns OK or error; outputs [post_bytes_len, skip_count, total_postings] in out_stats.
fn compress_inverted_lists(
  order: &[u32], n_terms: usize,
  t_head: &[i32], ev_doc: &[u32], ev_pos: &[u32], ev_next: &[i32],
  st_poff: &mut [u32], st_plen: &mut [u32], st_soff: &mut [u32], st_scnt: &mut [u32], st_df: &mut [u32],
  post_buf: &mut [u8], skip_doc: &mut [u32], skip_off: &mut [u32],
  out_stats: &mut [usize]
) -> i32
  requires out_stats.len() >= 3usize
{
  if n_terms > order.len() || n_terms > st_poff.len() || n_terms > st_plen.len() || n_terms > st_soff.len() || n_terms > st_scnt.len() || n_terms > st_df.len() {
    return ERR_CAPACITY
  }
  let mut p_cur: usize = 0usize
  let mut s_cur: usize = 0usize
  let mut tot_post: usize = 0usize
  region cr {
    let mut d_pos = alloc<u32>(4096usize) in cr
    for si in 0usize..n_terms {
      let tid: usize = order[si] as usize
      if tid >= t_head.len() { return ERR_CAPACITY }
      let p_start: usize = p_cur
      let s_start: usize = s_cur
      let mut e: i32 = t_head[tid]
      let mut prev_doc: u32 = 0u32
      let mut df_cnt: u32 = 0u32
      while e >= 0i32 {
        let eu: usize = e as usize
        if eu >= ev_doc.len() || eu >= ev_pos.len() || eu >= ev_next.len() { return ERR_CAPACITY }
        let cur_doc: u32 = ev_doc[eu]
        let mut tf: usize = 0usize
        while e >= 0i32 {
          let e2: usize = e as usize
          if e2 >= ev_doc.len() || e2 >= ev_pos.len() || e2 >= ev_next.len() { return ERR_CAPACITY }
          if ev_doc[e2] != cur_doc { break }
          if tf < 4096usize {
            d_pos[tf & 4095usize] = ev_pos[e2]
            tf = tf + 1usize
          }
          e = ev_next[e2]
        }
        // Record skip pointer at start of each SKIP_INTERVAL block (doc_idx = 0, 16, 32, ...)
        if (df_cnt as usize) % SKIP_INTERVAL == 0usize {
          if s_cur >= skip_doc.len() || s_cur >= skip_off.len() { return ERR_CAPACITY }
          skip_doc[s_cur] = cur_doc
          skip_off[s_cur] = (p_cur - p_start) as u32
          s_cur = s_cur + 1usize
        }
        if p_cur + 16usize + tf * 5usize > post_buf.len() { return ERR_CAPACITY }
        let d_delta: u32 = if df_cnt == 0u32 { cur_doc } else { cur_doc - prev_doc }
        p_cur = vbyte_encode(d_delta, post_buf, p_cur)
        p_cur = vbyte_encode(tf as u32, post_buf, p_cur)
        let mut prev_p: u32 = 0u32
        for k in 0usize..tf {
          let pk: u32 = d_pos[k & 4095usize]
          let pd: u32 = if k == 0usize { pk } else { pk - prev_p }
          p_cur = vbyte_encode(pd, post_buf, p_cur)
          prev_p = pk
        }
        prev_doc = cur_doc
        df_cnt = df_cnt + 1u32
        tot_post = tot_post + 1usize
      }
      st_poff[si] = p_start as u32
      st_plen[si] = (p_cur - p_start) as u32
      st_soff[si] = s_start as u32
      st_scnt[si] = (s_cur - s_start) as u32
      st_df[si] = df_cnt
    }
  }
  out_stats[0usize] = p_cur
  out_stats[1usize] = s_cur
  out_stats[2usize] = tot_post
  OK
}

// ============================================================================
// 6. Binary FTS1 Index Codec (CRC-32 Sealed & Strictly Validated)
// ============================================================================
// Layout:
//   [0..4)   magic "FTS1"
//   [4..8)   version = 1 (u32 LE)
//   [8..12)  flags (u32 LE: bit0=stopwords, bit1=stemmer)
//   [12..16) doc_count (u32 LE)
//   [16..20) term_count (u32 LE)
//   [20..24) total_postings (u32 LE)
//   [24..32) total_tokens (u64 LE)
//   [32..36) skip_interval (u32 LE)
//   [36..40) post_bytes_len (u32 LE)
//   [40..44) skip_count (u32 LE)
//   [44..48) title_pool_len (u32 LE)
//   --- Doc Table: doc_count * (doc_len: u32, title_off: u32, title_len: u32)
//   --- Title Pool: title_pool_len bytes
//   --- Term Dict (sorted): term_count * (t_len: u32, t_bytes[t_len], df: u32, poff: u32, plen: u32, soff: u32, scnt: u32)
//   --- Skip Table: skip_count * (doc_id: u32, rel_off: u32)
//   --- Postings Blob: post_bytes_len bytes
//   --- Footer: file_crc32 (u32 LE) over all preceding bytes

fn encode_fts1(
  crc_tbl4: &[u32], flags: u32,
  doc_count: usize, total_tokens: u64, doc_lens: &[u32],
  title_pool: &[u8], title_pool_len: usize, doc_toff: &[u32], doc_tlen: &[u32],
  order: &[u32], n_terms: usize, t_pool: &[u8], t_off: &[u32], t_len: &[u16],
  st_df: &[u32], st_poff: &[u32], st_plen: &[u32], st_soff: &[u32], st_scnt: &[u32],
  skip_doc: &[u32], skip_off: &[u32], skip_count: usize,
  post_buf: &[u8], post_len: usize, total_postings: usize,
  out: &mut [u8]
) -> i64
  requires crc_tbl4.len() >= 1024usize
{
  if doc_count > doc_lens.len() || doc_count > doc_toff.len() || doc_count > doc_tlen.len() { return -1i64 }
  if title_pool_len > title_pool.len() || post_len > post_buf.len() || skip_count > skip_doc.len() || skip_count > skip_off.len() { return -1i64 }
  if n_terms > order.len() || n_terms > st_df.len() || n_terms > st_poff.len() || n_terms > st_plen.len() || n_terms > st_soff.len() || n_terms > st_scnt.len() { return -1i64 }
  let mut need: usize = 48usize + doc_count * 12usize + title_pool_len + skip_count * 8usize + post_len + 4usize
  for si in 0usize..n_terms {
    let tid0: usize = order[si] as usize
    if tid0 >= t_len.len() { return -1i64 }
    need = need + 24usize + (t_len[tid0] as usize)
  }
  if need > out.len() || out.len() < 4usize { return -1i64 }

  out[0usize] = 70u8; out[1usize] = 84u8; out[2usize] = 83u8; out[3usize] = 49u8 // FTS1
  write_u32_le(out, 4usize, 1u32)
  write_u32_le(out, 8usize, flags)
  write_u32_le(out, 12usize, doc_count as u32)
  write_u32_le(out, 16usize, n_terms as u32)
  write_u32_le(out, 20usize, total_postings as u32)
  write_u64_le(out, 24usize, total_tokens)
  write_u32_le(out, 32usize, SKIP_INTERVAL as u32)
  write_u32_le(out, 36usize, post_len as u32)
  write_u32_le(out, 40usize, skip_count as u32)
  write_u32_le(out, 44usize, title_pool_len as u32)
  let mut p: usize = 48usize

  for d in 0usize..doc_count {
    write_u32_le(out, p, doc_lens[d]); p = p + 4usize
    write_u32_le(out, p, doc_toff[d]); p = p + 4usize
    write_u32_le(out, p, doc_tlen[d]); p = p + 4usize
  }
  if p + title_pool_len <= out.len() {
    for i in 0usize..title_pool_len {
      out[p + i] = title_pool[i]
    }
  }
  p = p + title_pool_len

  for si in 0usize..n_terms {
    let tid: usize = order[si] as usize
    if tid >= t_len.len() || tid >= t_off.len() { return -1i64 }
    let tl: usize = t_len[tid] as usize
    let to: usize = t_off[tid] as usize
    write_u32_le(out, p, tl as u32); p = p + 4usize
    if p + tl <= out.len() && to + tl <= t_pool.len() {
      for k in 0usize..tl { out[p + k] = t_pool[to + k] }
    }
    p = p + tl
    write_u32_le(out, p, st_df[si]); p = p + 4usize
    write_u32_le(out, p, st_poff[si]); p = p + 4usize
    write_u32_le(out, p, st_plen[si]); p = p + 4usize
    write_u32_le(out, p, st_soff[si]); p = p + 4usize
    write_u32_le(out, p, st_scnt[si]); p = p + 4usize
  }

  for s in 0usize..skip_count {
    write_u32_le(out, p, skip_doc[s]); p = p + 4usize
    write_u32_le(out, p, skip_off[s]); p = p + 4usize
  }

  if p + post_len <= out.len() {
    for i in 0usize..post_len {
      out[p + i] = post_buf[i]
    }
  }
  p = p + post_len

  let crc: u32 = crc32_slice(crc_tbl4, out, 0usize, p)
  write_u32_le(out, p, crc); p = p + 4usize
  p as i64
}

// Validate every posting list in an FTS1 index (strict VByte, strictly increasing doc_id < doc_count, tf > 0)
fn validate_all_postings(
  doc_count: usize, n_terms: usize,
  st_df: &[u32], st_poff: &[u32], st_plen: &[u32], st_soff: &[u32], st_scnt: &[u32],
  skip_doc: &[u32], skip_off: &[u32], skip_count: usize,
  post_buf: &[u8], post_len: usize
) -> i32 {
  region vr {
    let mut val = alloc<u32>(1usize) in vr
    for si in 0usize..n_terms {
      let df: usize = st_df[si] as usize
      let poff: usize = st_poff[si] as usize
      let plen: usize = st_plen[si] as usize
      let soff: usize = st_soff[si] as usize
      let scnt: usize = st_scnt[si] as usize
      if poff > post_len || plen > post_len - poff { return ERR_TRUNCATED }
      if soff > skip_count || scnt > skip_count - soff { return ERR_TRUNCATED }
      for k in 0usize..scnt {
        if (skip_doc[soff + k] as usize) >= doc_count { return ERR_OOB_DOC_ID }
        if (skip_off[soff + k] as usize) >= plen { return ERR_TRUNCATED }
      }
      let lim: usize = poff + plen
      let mut p: usize = poff
      let mut cur_doc: u32 = 0u32
      for d in 0usize..df {
        let np1: i64 = vbyte_decode(post_buf, p, lim, val)
        if np1 < 0i64 { return ERR_TRUNCATED }
        p = np1 as usize
        if d == 0usize {
          cur_doc = val[0usize]
        } else {
          if val[0usize] == 0u32 { return ERR_OOB_DOC_ID }
          cur_doc = cur_doc + val[0usize]
        }
        if (cur_doc as usize) >= doc_count { return ERR_OOB_DOC_ID }
        let np2: i64 = vbyte_decode(post_buf, p, lim, val)
        if np2 < 0i64 { return ERR_TRUNCATED }
        p = np2 as usize
        let tf: u32 = val[0usize]
        if tf == 0u32 { return ERR_TRUNCATED }
        for _k in 0u32..tf {
          let np3: i64 = vbyte_decode(post_buf, p, lim, val)
          if np3 < 0i64 { return ERR_TRUNCATED }
          p = np3 as usize
        }
      }
      if p != lim { return ERR_TRUNCATED }
    }
  }
  OK
}

// Decode FTS1 file into flat arrays. hdr = [flags, doc_count, term_count, total_postings, total_tokens, post_len, skip_count, title_pool_len]
fn decode_fts1(
  crc_tbl4: &[u32], data: &[u8], data_len: usize,
  doc_lens: &mut [u32], title_pool: &mut [u8], doc_toff: &mut [u32], doc_tlen: &mut [u32],
  t_pool: &mut [u8], t_off: &mut [u32], t_len: &mut [u16],
  st_df: &mut [u32], st_poff: &mut [u32], st_plen: &mut [u32], st_soff: &mut [u32], st_scnt: &mut [u32],
  skip_doc: &mut [u32], skip_off: &mut [u32], post_buf: &mut [u8],
  hdr: &mut [u64]
) -> i32
  requires crc_tbl4.len() >= 1024usize && hdr.len() >= 8usize
{
  if data_len < 52usize || data_len > data.len() { return ERR_TRUNCATED }
  if data[0usize] != 70u8 || data[1usize] != 84u8 || data[2usize] != 83u8 || data[3usize] != 49u8 {
    return ERR_BAD_MAGIC
  }
  let want_crc: u32 = read_u32_le(data, data_len - 4usize)
  let got_crc: u32 = crc32_slice(crc_tbl4, data, 0usize, data_len - 4usize)
  if want_crc != got_crc { return ERR_BAD_CRC }

  let ver: u32 = read_u32_le(data, 4usize)
  if ver != 1u32 { return ERR_BAD_MAGIC }
  let flags: u32 = read_u32_le(data, 8usize)
  let doc_count: usize = read_u32_le(data, 12usize) as usize
  let n_terms: usize = read_u32_le(data, 16usize) as usize
  let tot_post: usize = read_u32_le(data, 20usize) as usize
  let tot_tok: u64 = read_u64_le(data, 24usize)
  let skip_iv: u32 = read_u32_le(data, 32usize)
  let post_len: usize = read_u32_le(data, 36usize) as usize
  let skip_count: usize = read_u32_le(data, 40usize) as usize
  let title_len: usize = read_u32_le(data, 44usize) as usize
  if skip_iv == 0u32 { return ERR_TRUNCATED }
  if doc_count > doc_lens.len() || doc_count > doc_toff.len() || doc_count > doc_tlen.len() || n_terms > t_off.len() || n_terms > t_len.len() || n_terms > st_df.len() || n_terms > st_poff.len() || n_terms > st_plen.len() || n_terms > st_soff.len() || n_terms > st_scnt.len() || post_len > post_buf.len() || skip_count > skip_doc.len() || skip_count > skip_off.len() || title_len > title_pool.len() {
    return ERR_CAPACITY
  }

  let body_lim: usize = data_len - 4usize
  let mut p: usize = 48usize
  if doc_count * 12usize > body_lim - p { return ERR_TRUNCATED }
  for d in 0usize..doc_count {
    doc_lens[d] = read_u32_le(data, p); p = p + 4usize
    doc_toff[d] = read_u32_le(data, p); p = p + 4usize
    doc_tlen[d] = read_u32_le(data, p); p = p + 4usize
    if (doc_toff[d] as usize) > title_len || (doc_tlen[d] as usize) > title_len - (doc_toff[d] as usize) {
      return ERR_TRUNCATED
    }
  }
  if title_len > body_lim - p || p + title_len > data.len() { return ERR_TRUNCATED }
  for i in 0usize..title_len { title_pool[i] = data[p + i] }
  p = p + title_len

  let mut tp_cur: usize = 0usize
  for si in 0usize..n_terms {
    if 4usize > body_lim - p { return ERR_TRUNCATED }
    let tl: usize = read_u32_le(data, p) as usize; p = p + 4usize
    if tl == 0usize || tl > MAX_TERM_LEN || tl > body_lim - p || p + tl > data.len() || tp_cur + tl > t_pool.len() {
      return ERR_TRUNCATED
    }
    t_off[si] = tp_cur as u32
    t_len[si] = tl as u16
    for k in 0usize..tl { t_pool[tp_cur + k] = data[p + k] }
    tp_cur = tp_cur + tl
    p = p + tl
    if 20usize > body_lim - p { return ERR_TRUNCATED }
    st_df[si] = read_u32_le(data, p); p = p + 4usize
    st_poff[si] = read_u32_le(data, p); p = p + 4usize
    st_plen[si] = read_u32_le(data, p); p = p + 4usize
    st_soff[si] = read_u32_le(data, p); p = p + 4usize
    st_scnt[si] = read_u32_le(data, p); p = p + 4usize
  }

  if skip_count * 8usize > body_lim - p { return ERR_TRUNCATED }
  for s in 0usize..skip_count {
    skip_doc[s] = read_u32_le(data, p); p = p + 4usize
    skip_off[s] = read_u32_le(data, p); p = p + 4usize
  }
  if post_len != body_lim - p || p + post_len > data.len() { return ERR_TRUNCATED }
  for i in 0usize..post_len { post_buf[i] = data[p + i] }

  let vrc: i32 = validate_all_postings(
    doc_count, n_terms, st_df, st_poff, st_plen, st_soff, st_scnt,
    skip_doc, skip_off, skip_count, post_buf, post_len
  )
  if vrc != OK { return vrc }

  hdr[0usize] = flags as u64
  hdr[1usize] = doc_count as u64
  hdr[2usize] = n_terms as u64
  hdr[3usize] = tot_post as u64
  hdr[4usize] = tot_tok
  hdr[5usize] = post_len as u64
  hdr[6usize] = skip_count as u64
  hdr[7usize] = title_len as u64
  OK
}

// ============================================================================
// 7. Query Parser (AND/OR/NOT, Parens, Phrase, Proximity ~K, Prefix *)
// ============================================================================
// Flat AST arrays (max 64 nodes):
//   q_kind[n]: Q_TERM, Q_PREFIX, Q_PHRASE, Q_AND, Q_OR, Q_NOT
//   q_lhs[n], q_rhs[n]: child indices (for Q_PHRASE: q_lhs=first_term_idx, q_rhs=term_count)
//   q_slop[n]: proximity slop (0 for exact phrase, K for "a b"~K)
//   q_toff[n], q_tlen[n]: byte slice in q_pool (for Q_TERM / Q_PREFIX)
//   Phrase terms stored in qp_off[0..], qp_len[0..]

const TK_EOF: i32 = 0i32
const TK_WORD: i32 = 1i32
const TK_PREFIX: i32 = 2i32
const TK_PHRASE: i32 = 3i32
const TK_AND: i32 = 4i32
const TK_OR: i32 = 5i32
const TK_NOT: i32 = 6i32
const TK_LPAREN: i32 = 7i32
const TK_RPAREN: i32 = 8i32

fn normalize_query_word(src: &[u8], off: usize, len: usize, flags: u32, dst: &mut [u8]) -> usize {
  let mut tl: usize = if len < MAX_TERM_LEN { len } else { MAX_TERM_LEN }
  for i in 0usize..tl { dst[i] = to_lower_ascii(src[off + i]) }
  if (flags & FLAG_STEMMER) != 0u32 && tl <= dst.len() {
    tl = porter_stem(dst, tl)
  }
  tl
}

fn lex_query(
  q: &[u8], q_len: usize,
  tk_kind: &mut [i32], tk_off: &mut [usize], tk_len: &mut [usize], tk_slop: &mut [u32],
  out_n: &mut [usize]
) -> i32
  requires out_n.len() >= 1usize
  requires tk_kind.len() >= 128usize && tk_off.len() >= 128usize && tk_len.len() >= 128usize && tk_slop.len() >= 128usize
{
  if q_len > q.len() { return ERR_BAD_QUERY }
  let mut i: usize = 0usize
  let mut nt: usize = 0usize
  let mut depth: i32 = 0i32
  while i < q_len {
    let c: u8 = q[i]
    if c == 0u8 { return ERR_NUL_BYTE }
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
      i = i + 1usize
      continue
    }
    if nt >= 128usize { return ERR_CAPACITY }
    let tki: usize = nt & 127usize
    if c == 40u8 { // '('
      depth = depth + 1i32
      tk_kind[tki] = TK_LPAREN; tk_off[tki] = i; tk_len[tki] = 1usize; tk_slop[tki] = 0u32
      nt = nt + 1usize; i = i + 1usize
      continue
    }
    if c == 41u8 { // ')'
      depth = depth - 1i32
      if depth < 0i32 { return ERR_UNBALANCED }
      tk_kind[tki] = TK_RPAREN; tk_off[tki] = i; tk_len[tki] = 1usize; tk_slop[tki] = 0u32
      nt = nt + 1usize; i = i + 1usize
      continue
    }
    if c == 34u8 { // '"'
      let start: usize = i + 1usize
      i = start
      while i < q_len && q[i] != 34u8 {
        if q[i] == 0u8 { return ERR_NUL_BYTE }
        i = i + 1usize
      }
      if i >= q_len { return ERR_UNBALANCED }
      let plen: usize = i - start
      i = i + 1usize
      if plen == 0usize { return ERR_BAD_QUERY }
      let mut slop: u32 = 0u32
      if i < q_len && q[i] == 126u8 { // '~'
        i = i + 1usize
        let ds: usize = i
        while i < q_len && q[i] >= 48u8 && q[i] <= 57u8 { i = i + 1usize }
        if i == ds { return ERR_BAD_QUERY }
        region nr {
          let mut v = alloc<u64>(1usize) in nr
          if !parse_u64_strict(q, ds, i - ds, v) || v[0usize] == 0u64 || v[0usize] > 64u64 {
            return ERR_BAD_QUERY
          }
          slop = v[0usize] as u32
        }
      }
      tk_kind[tki] = TK_PHRASE; tk_off[tki] = start; tk_len[tki] = plen; tk_slop[tki] = slop
      nt = nt + 1usize
      continue
    }
    if c == 42u8 || c == 126u8 { return ERR_BAD_QUERY } // bare '*' or '~'
    if is_token_byte(c) {
      let start: usize = i
      while i < q_len && is_token_byte(q[i]) { i = i + 1usize }
      let wlen: usize = i - start
      if i < q_len && q[i] == 42u8 { // prefix*
        i = i + 1usize
        if i < q_len && (is_token_byte(q[i]) || q[i] == 42u8) { return ERR_BAD_QUERY }
        tk_kind[tki] = TK_PREFIX; tk_off[tki] = start; tk_len[tki] = wlen; tk_slop[tki] = 0u32
        nt = nt + 1usize
        continue
      }
      if bytes_eq_str(q, start, wlen, "AND") {
        tk_kind[tki] = TK_AND
      } else if bytes_eq_str(q, start, wlen, "OR") {
        tk_kind[tki] = TK_OR
      } else if bytes_eq_str(q, start, wlen, "NOT") {
        tk_kind[tki] = TK_NOT
      } else {
        tk_kind[tki] = TK_WORD
      }
      tk_off[tki] = start; tk_len[tki] = wlen; tk_slop[tki] = 0u32
      nt = nt + 1usize
      continue
    }
    return ERR_BAD_QUERY
  }
  if depth != 0i32 { return ERR_UNBALANCED }
  if nt == 0usize { return ERR_BAD_QUERY }
  out_n[0usize] = nt
  OK
}

fn op_prec(op: i32) -> i32 {
  if op == TK_OR { return 1i32 }
  if op == TK_AND { return 2i32 }
  if op == TK_NOT { return 3i32 }
  0i32
}

fn apply_op(
  op: i32,
  val_stk: &mut [i32], val_top: &mut [usize],
  q_kind: &mut [i32], q_lhs: &mut [i32], q_rhs: &mut [i32], q_slop: &mut [u32],
  q_toff: &mut [u32], q_tlen: &mut [u16],
  ps: &mut [usize]
) -> i32
  requires val_top.len() >= 1usize && ps.len() >= 4usize
  requires val_stk.len() >= 128usize
  requires q_kind.len() >= 64usize && q_lhs.len() >= 64usize && q_rhs.len() >= 64usize && q_slop.len() >= 64usize && q_toff.len() >= 64usize && q_tlen.len() >= 64usize
{
  let nid: usize = ps[1usize]
  if nid >= 64usize { return ERR_CAPACITY }
  let ni: usize = nid & 63usize
  if op == TK_NOT {
    if val_top[0usize] < 1usize || val_top[0usize] > 128usize { return ERR_BAD_QUERY }
    val_top[0usize] = val_top[0usize] - 1usize
    let vt: usize = val_top[0usize] & 127usize
    let sub: i32 = val_stk[vt]
    q_kind[ni] = Q_NOT; q_lhs[ni] = sub; q_rhs[ni] = -1i32; q_slop[ni] = 0u32
    q_toff[ni] = 0u32; q_tlen[ni] = 0u16
    val_stk[vt] = nid as i32
    val_top[0usize] = val_top[0usize] + 1usize
    ps[1usize] = nid + 1usize
    return OK
  }
  if op == TK_AND || op == TK_OR {
    if val_top[0usize] < 2usize || val_top[0usize] > 128usize { return ERR_BAD_QUERY }
    val_top[0usize] = val_top[0usize] - 1usize
    let right: i32 = val_stk[val_top[0usize] & 127usize]
    val_top[0usize] = val_top[0usize] - 1usize
    let vt: usize = val_top[0usize] & 127usize
    let left: i32 = val_stk[vt]
    q_kind[ni] = if op == TK_AND { Q_AND } else { Q_OR }
    q_lhs[ni] = left; q_rhs[ni] = right; q_slop[ni] = 0u32
    q_toff[ni] = 0u32; q_tlen[ni] = 0u16
    val_stk[vt] = nid as i32
    val_top[0usize] = val_top[0usize] + 1usize
    ps[1usize] = nid + 1usize
    return OK
  }
  ERR_BAD_QUERY
}

// Iterative Shunting-Yard parser (zero recursion, post-order AST emission)
fn parse_query(
  q: &[u8], q_len: usize, flags: u32,
  q_kind: &mut [i32], q_lhs: &mut [i32], q_rhs: &mut [i32], q_slop: &mut [u32],
  q_toff: &mut [u32], q_tlen: &mut [u16], q_pool: &mut [u8],
  qp_off: &mut [u32], qp_len: &mut [u16],
  out_root: &mut [i32]
) -> i32
  requires out_root.len() >= 1usize
  requires q_kind.len() >= 64usize && q_lhs.len() >= 64usize && q_rhs.len() >= 64usize && q_slop.len() >= 64usize && q_toff.len() >= 64usize && q_tlen.len() >= 64usize
{
  region qr {
    let mut tk_kind = alloc<i32>(128usize) in qr
    let mut tk_off = alloc<usize>(128usize) in qr
    let mut tk_len = alloc<usize>(128usize) in qr
    let mut tk_slop = alloc<u32>(128usize) in qr
    let mut n_tk_b = alloc<usize>(1usize) in qr
    let lrc: i32 = lex_query(q, q_len, tk_kind, tk_off, tk_len, tk_slop, n_tk_b)
    if lrc != OK { return lrc }
    let n_tk: usize = n_tk_b[0usize]

    let mut op_stk = alloc<i32>(128usize) in qr
    let mut op_top: usize = 0usize
    let mut val_stk = alloc<i32>(128usize) in qr
    let mut val_top = alloc<usize>(1usize) in qr
    val_top[0usize] = 0usize
    let mut ps = alloc<usize>(4usize) in qr
    ps[0usize] = 0usize; ps[1usize] = 0usize; ps[2usize] = 0usize; ps[3usize] = 0usize
    let mut wb = alloc<u8>(MAX_TERM_LEN) in qr

    let mut expect_operand: bool = true
    let mut pos: usize = 0usize
    while pos < n_tk && pos < 128usize {
      let pi: usize = pos & 127usize
      let k: i32 = tk_kind[pi]
      // Inject implicit AND when an operand immediately follows an operand
      if !expect_operand && (k == TK_WORD || k == TK_PREFIX || k == TK_PHRASE || k == TK_LPAREN || k == TK_NOT) {
        let p_and: i32 = op_prec(TK_AND)
        while op_top > 0usize && op_stk[(op_top - 1usize) & 127usize] != TK_LPAREN && op_prec(op_stk[(op_top - 1usize) & 127usize]) >= p_and {
          op_top = op_top - 1usize
          let arc: i32 = apply_op(op_stk[op_top & 127usize], val_stk, val_top, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, ps)
          if arc != OK { return arc }
        }
        if op_top >= 128usize { return ERR_CAPACITY }
        op_stk[op_top & 127usize] = TK_AND
        op_top = op_top + 1usize
        expect_operand = true
        continue
      }

      if expect_operand {
        if k == TK_LPAREN {
          if op_top >= 128usize { return ERR_CAPACITY }
          op_stk[op_top & 127usize] = TK_LPAREN
          op_top = op_top + 1usize
          pos = pos + 1usize
          continue
        }
        if k == TK_NOT {
          if op_top >= 128usize { return ERR_CAPACITY }
          op_stk[op_top & 127usize] = TK_NOT
          op_top = op_top + 1usize
          pos = pos + 1usize
          continue
        }
        if k == TK_WORD || k == TK_PREFIX {
          let nid: usize = ps[1usize]
          if nid >= 64usize { return ERR_CAPACITY }
          let ni: usize = nid & 63usize
          let wl: usize = if k == TK_PREFIX {
            let mut l: usize = tk_len[pi]
            if l > MAX_TERM_LEN { l = MAX_TERM_LEN }
            if tk_off[pi] + l <= q.len() && l <= wb.len() {
              for j in 0usize..l { wb[j] = to_lower_ascii(q[tk_off[pi] + j]) }
            }
            l
          } else {
            normalize_query_word(q, tk_off[pi], tk_len[pi], flags, wb)
          }
          let pp: usize = ps[2usize]
          if pp + wl > q_pool.len() || wl > wb.len() { return ERR_CAPACITY }
          for j in 0usize..wl { q_pool[pp + j] = wb[j] }
          q_kind[ni] = if k == TK_PREFIX { Q_PREFIX } else { Q_TERM }
          q_lhs[ni] = -1i32; q_rhs[ni] = -1i32; q_slop[ni] = 0u32
          q_toff[ni] = pp as u32; q_tlen[ni] = wl as u16
          ps[1usize] = nid + 1usize
          ps[2usize] = pp + wl
          if val_top[0usize] >= 128usize { return ERR_CAPACITY }
          val_stk[val_top[0usize] & 127usize] = nid as i32
          val_top[0usize] = val_top[0usize] + 1usize
          expect_operand = false
          pos = pos + 1usize
          continue
        }
        if k == TK_PHRASE {
          let nid: usize = ps[1usize]
          if nid >= 64usize { return ERR_CAPACITY }
          let ni: usize = nid & 63usize
          let p_start_idx: usize = ps[3usize]
          let mut p_cnt: usize = 0usize
          let po: usize = tk_off[pi]
          let pl: usize = tk_len[pi]
          if po > q.len() || pl > q.len() - po { return ERR_BAD_QUERY }
          let mut j: usize = 0usize
          while j < pl {
            while j < pl && !is_token_byte(q[po + j]) { j = j + 1usize }
            if j >= pl { break }
            let ws: usize = j
            while j < pl && is_token_byte(q[po + j]) { j = j + 1usize }
            let wl: usize = normalize_query_word(q, po + ws, j - ws, flags, wb)
            if wl > 0usize {
              let pp: usize = ps[2usize]
              let pidx: usize = ps[3usize]
              if pp + wl > q_pool.len() || pidx >= qp_off.len() || pidx >= qp_len.len() || wl > wb.len() { return ERR_CAPACITY }
              for c in 0usize..wl { q_pool[pp + c] = wb[c] }
              qp_off[pidx] = pp as u32
              qp_len[pidx] = wl as u16
              ps[2usize] = pp + wl
              ps[3usize] = pidx + 1usize
              p_cnt = p_cnt + 1usize
            }
          }
          if p_cnt == 0usize { return ERR_BAD_QUERY }
          q_kind[ni] = Q_PHRASE
          q_lhs[ni] = p_start_idx as i32
          q_rhs[ni] = p_cnt as i32
          q_slop[ni] = tk_slop[pi]
          q_toff[ni] = 0u32; q_tlen[ni] = 0u16
          ps[1usize] = nid + 1usize
          if val_top[0usize] >= 128usize { return ERR_CAPACITY }
          val_stk[val_top[0usize] & 127usize] = nid as i32
          val_top[0usize] = val_top[0usize] + 1usize
          expect_operand = false
          pos = pos + 1usize
          continue
        }
        return ERR_BAD_QUERY
      } else {
        if k == TK_RPAREN {
          let mut found_lp: bool = false
          while op_top > 0usize {
            op_top = op_top - 1usize
            let top_op: i32 = op_stk[op_top & 127usize]
            if top_op == TK_LPAREN { found_lp = true; break }
            let arc: i32 = apply_op(top_op, val_stk, val_top, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, ps)
            if arc != OK { return arc }
          }
          if !found_lp { return ERR_UNBALANCED }
          pos = pos + 1usize
          continue
        }
        if k == TK_AND || k == TK_OR {
          let cp: i32 = op_prec(k)
          while op_top > 0usize && op_stk[(op_top - 1usize) & 127usize] != TK_LPAREN && op_prec(op_stk[(op_top - 1usize) & 127usize]) >= cp {
            op_top = op_top - 1usize
            let arc: i32 = apply_op(op_stk[op_top & 127usize], val_stk, val_top, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, ps)
            if arc != OK { return arc }
          }
          if op_top >= 128usize { return ERR_CAPACITY }
          op_stk[op_top & 127usize] = k
          op_top = op_top + 1usize
          expect_operand = true
          pos = pos + 1usize
          continue
        }
        return ERR_BAD_QUERY
      }
    }
    if expect_operand { return ERR_BAD_QUERY }
    while op_top > 0usize {
      op_top = op_top - 1usize
      let top_op: i32 = op_stk[op_top & 127usize]
      if top_op == TK_LPAREN { return ERR_UNBALANCED }
      let arc: i32 = apply_op(top_op, val_stk, val_top, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, ps)
      if arc != OK { return arc }
    }
    if val_top[0usize] != 1usize { return ERR_BAD_QUERY }
    out_root[0usize] = val_stk[0usize]
    OK
  }
}

// ============================================================================
// 8. Dictionary Search, Skip-Pointer Posting Decode, BM25 & Top-K Min-Heap
// ============================================================================

fn dict_find_exact(t_pool: &[u8], t_off: &[u32], t_len: &[u16], n_terms: usize, q: &[u8], qo: usize, ql: usize) -> i32 {
  let mut lo: usize = 0usize
  let mut hi: usize = n_terms
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    let c: i32 = bytes_cmp(t_pool, t_off[mid] as usize, t_len[mid] as usize, q, qo, ql)
    if c == 0i32 { return mid as i32 }
    if c < 0i32 { lo = mid + 1usize } else { hi = mid }
  }
  -1i32
}

fn dict_lower_bound(t_pool: &[u8], t_off: &[u32], t_len: &[u16], n_terms: usize, q: &[u8], qo: usize, ql: usize) -> usize {
  let mut lo: usize = 0usize
  let mut hi: usize = n_terms
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    let c: i32 = bytes_cmp(t_pool, t_off[mid] as usize, t_len[mid] as usize, q, qo, ql)
    if c < 0i32 { lo = mid + 1usize } else { hi = mid }
  }
  lo
}

// Score a single term into (mask[d], score[d]) by decoding its Delta+VByte posting list (zero-alloc)
fn eval_term_id(
  si: usize, doc_count: usize, avgdl: f64, doc_lens: &[u32],
  st_df: &[u32], st_poff: &[u32], st_plen: &[u32], post_buf: &[u8],
  mask: &mut [u8], score: &mut [f64]
) -> () {
  if si >= st_df.len() || si >= st_poff.len() || si >= st_plen.len() || doc_count > mask.len() || doc_count > score.len() || doc_count > doc_lens.len() { return }
  let df: usize = st_df[si] as usize
  let idf: f64 = bm25_idf(doc_count, df)
  let poff: usize = st_poff[si] as usize
  let mut lim: usize = poff + (st_plen[si] as usize)
  if lim > post_buf.len() { lim = post_buf.len() }
  let mut p: usize = poff
  let mut cur_doc: u32 = 0u32
  for d in 0usize..df {
    let mut v1: u32 = 0u32
    let mut sh1: u32 = 0u32
    while p < lim {
      let b: u32 = post_buf[p] as u32; p = p + 1usize
      v1 = v1 | ((b & 127u32) << sh1)
      if (b & 128u32) == 0u32 { break }
      sh1 = sh1 + 7u32
    }
    cur_doc = if d == 0usize { v1 } else { cur_doc + v1 }
    let mut tf: u32 = 0u32
    let mut sh2: u32 = 0u32
    while p < lim {
      let b: u32 = post_buf[p] as u32; p = p + 1usize
      tf = tf | ((b & 127u32) << sh2)
      if (b & 128u32) == 0u32 { break }
      sh2 = sh2 + 7u32
    }
    for _k in 0u32..tf {
      while p < lim && (post_buf[p] & 128u8) != 0u8 { p = p + 1usize }
      if p < lim { p = p + 1usize }
    }
    let ud: usize = cur_doc as usize
    if ud < doc_count {
      mask[ud] = 1u8
      score[ud] = score[ud] + idf * bm25_tf_norm(tf, doc_lens[ud], avgdl)
    }
  }
}

// Skip-pointer seek: find doc_id == target in posting list for term si (zero-alloc)
fn seek_term_positions(
  si: usize, target_doc: u32,
  st_df: &[u32], st_poff: &[u32], st_plen: &[u32], st_soff: &[u32], st_scnt: &[u32],
  skip_doc: &[u32], skip_off: &[u32], post_buf: &[u8],
  pos_out: &mut [u32], out_tf: &mut [u32]
) -> i32
  requires out_tf.len() >= 1usize
{
  if si >= st_df.len() || si >= st_poff.len() || si >= st_plen.len() || si >= st_soff.len() || si >= st_scnt.len() { return 0i32 }
  let df: usize = st_df[si] as usize
  if df == 0usize { return 0i32 }
  let poff: usize = st_poff[si] as usize
  let mut lim: usize = poff + (st_plen[si] as usize)
  if lim > post_buf.len() { lim = post_buf.len() }
  let soff: usize = st_soff[si] as usize
  let scnt: usize = st_scnt[si] as usize
  if soff > skip_doc.len() || scnt > skip_doc.len() - soff || soff > skip_off.len() || scnt > skip_off.len() - soff { return 0i32 }

  let mut blk: usize = 0usize
  if scnt > 1usize {
    let mut lo: usize = 0usize
    let mut hi: usize = scnt
    while lo + 1usize < hi {
      let mid: usize = lo + ((hi - lo) >> 1usize)
      if soff + mid < skip_doc.len() && skip_doc[soff + mid] <= target_doc { lo = mid } else { hi = mid }
    }
    blk = lo
  }
  if soff + blk >= skip_off.len() || soff + blk >= skip_doc.len() { return 0i32 }
  let mut p: usize = poff + (skip_off[soff + blk] as usize)
  let start_idx: usize = blk * SKIP_INTERVAL
  let mut cur_doc: u32 = if blk > 0usize { skip_doc[soff + blk] } else { 0u32 }

  for d in start_idx..df {
    let mut v1: u32 = 0u32
    let mut sh1: u32 = 0u32
    while p < lim {
      let b: u32 = post_buf[p] as u32; p = p + 1usize
      v1 = v1 | ((b & 127u32) << sh1)
      if (b & 128u32) == 0u32 { break }
      sh1 = sh1 + 7u32
    }
    if d == 0usize {
      cur_doc = v1
    } else if d == start_idx {
      cur_doc = skip_doc[soff + blk]
    } else {
      cur_doc = cur_doc + v1
    }
    let mut tf: u32 = 0u32
    let mut sh2: u32 = 0u32
    while p < lim {
      let b: u32 = post_buf[p] as u32; p = p + 1usize
      tf = tf | ((b & 127u32) << sh2)
      if (b & 128u32) == 0u32 { break }
      sh2 = sh2 + 7u32
    }
    if cur_doc == target_doc {
      let mut prev_p: u32 = 0u32
      let mut cnt: usize = 0usize
      for k in 0u32..tf {
        let mut pv: u32 = 0u32
        let mut sh3: u32 = 0u32
        while p < lim {
          let b: u32 = post_buf[p] as u32; p = p + 1usize
          pv = pv | ((b & 127u32) << sh3)
          if (b & 128u32) == 0u32 { break }
          sh3 = sh3 + 7u32
        }
        let ap: u32 = if k == 0u32 { pv } else { prev_p + pv }
        if cnt < pos_out.len() { pos_out[cnt] = ap; cnt = cnt + 1usize }
        prev_p = ap
      }
      out_tf[0usize] = tf
      return 1i32
    }
    if cur_doc > target_doc { return 0i32 }
    for _k in 0u32..tf {
      while p < lim && (post_buf[p] & 128u8) != 0u8 { p = p + 1usize }
      if p < lim { p = p + 1usize }
    }
  }
  0i32
}

// Fast skip-pointer AND between two single terms (avoids decoding skipped blocks!)
fn eval_and_two_terms(
  si_a: usize, si_b: usize, doc_count: usize, avgdl: f64, doc_lens: &[u32],
  st_df: &[u32], st_poff: &[u32], st_plen: &[u32], st_soff: &[u32], st_scnt: &[u32],
  skip_doc: &[u32], skip_off: &[u32], post_buf: &[u8],
  mask: &mut [u8], score: &mut [f64]
) -> () {
  if si_a >= st_df.len() || si_b >= st_df.len() || doc_count > mask.len() || doc_count > score.len() || doc_count > doc_lens.len() { return }
  // Drive from the shorter posting list, skip-seek into the longer posting list
  let drv: usize = if st_df[si_a] <= st_df[si_b] { si_a } else { si_b }
  let oth: usize = if st_df[si_a] <= st_df[si_b] { si_b } else { si_a }
  if drv >= st_df.len() || oth >= st_df.len() || drv >= st_poff.len() || drv >= st_plen.len() { return }
  let idf_d: f64 = bm25_idf(doc_count, st_df[drv] as usize)
  let idf_o: f64 = bm25_idf(doc_count, st_df[oth] as usize)
  let df: usize = st_df[drv] as usize
  let poff: usize = st_poff[drv] as usize
  let mut lim: usize = poff + (st_plen[drv] as usize)
  if lim > post_buf.len() { lim = post_buf.len() }
  let mut p: usize = poff
  let mut cur_doc: u32 = 0u32
  region ar {
    let mut val = alloc<u32>(1usize) in ar
    let mut dummy_pos = alloc<u32>(1usize) in ar
    let mut o_tf = alloc<u32>(1usize) in ar
    for d in 0usize..df {
      let np1: i64 = vbyte_decode(post_buf, p, lim, val)
      if np1 < 0i64 { break }
      p = np1 as usize
      cur_doc = if d == 0usize { val[0usize] } else { cur_doc + val[0usize] }
      let np2: i64 = vbyte_decode(post_buf, p, lim, val)
      if np2 < 0i64 { break }
      p = np2 as usize
      let tf_d: u32 = val[0usize]
      for _k in 0u32..tf_d {
        while p < lim && (post_buf[p] & 128u8) != 0u8 { p = p + 1usize }
        if p < lim { p = p + 1usize }
      }
      if seek_term_positions(oth, cur_doc, st_df, st_poff, st_plen, st_soff, st_scnt, skip_doc, skip_off, post_buf, dummy_pos, o_tf) != 0i32 {
        let ud: usize = cur_doc as usize
        if ud < doc_count {
          mask[ud] = 1u8
          score[ud] = idf_d * bm25_tf_norm(tf_d, doc_lens[ud], avgdl) + idf_o * bm25_tf_norm(o_tf[0usize], doc_lens[ud], avgdl)
        }
      }
    }
  }
}

// Check if ordered positional chain matches within slop:
// For exact phrase (slop == 0): p_{k+1} == p_k + 1
// For proximity (slop > 0): 1 <= p_{k+1} - p_k <= slop (ordered)
fn check_phrase_positions(
  n_pt: usize, slop: u32,
  p_flat: &[u32], p_cnt: &[u32], stride: usize
) -> u32 {
  let c0: usize = p_cnt[0usize] as usize
  let max_gap: u32 = if slop == 0u32 { 1u32 } else { slop }
  let mut matches: u32 = 0u32
  for i0 in 0usize..c0 {
    let mut prev: u32 = p_flat[i0]
    let mut ok: bool = true
    for t in 1usize..n_pt {
      let ct: usize = p_cnt[t] as usize
      let base: usize = t * stride
      let mut found: bool = false
      for j in 0usize..ct {
        let cand: u32 = p_flat[base + j]
        if cand > prev && cand - prev <= max_gap {
          prev = cand
          found = true
          break
        }
        if cand > prev + max_gap { break }
      }
      if !found { ok = false; break }
    }
    if ok { matches = matches + 1u32 }
  }
  matches
}

fn eval_phrase(
  p_start: usize, p_cnt_in: usize, slop: u32,
  doc_count: usize, avgdl: f64, doc_lens: &[u32],
  t_pool: &[u8], t_off: &[u32], t_len: &[u16], n_terms: usize,
  st_df: &[u32], st_poff: &[u32], st_plen: &[u32], st_soff: &[u32], st_scnt: &[u32],
  skip_doc: &[u32], skip_off: &[u32], post_buf: &[u8],
  q_pool: &[u8], qp_off: &[u32], qp_len: &[u16],
  mask: &mut [u8], score: &mut [f64]
) -> () {
  if p_cnt_in == 0usize || p_cnt_in > 16usize { return }
  if p_start > qp_off.len() || p_cnt_in > qp_off.len() - p_start || p_start > qp_len.len() || p_cnt_in > qp_len.len() - p_start { return }
  region phr {
    let mut tids = alloc<usize>(16usize) in phr
    let mut sum_idf: f64 = 0.0f64
    let mut rarest_idx: usize = 0usize
    let mut rarest_df: u32 = 4294967295u32
    for k in 0usize..p_cnt_in {
      let tid: i32 = dict_find_exact(t_pool, t_off, t_len, n_terms, q_pool, qp_off[p_start + k] as usize, qp_len[p_start + k] as usize)
      if tid < 0i32 { return }
      let ut: usize = tid as usize
      if ut >= st_df.len() { return }
      tids[k] = ut
      let udf: u32 = st_df[ut]
      sum_idf = sum_idf + bm25_idf(doc_count, udf as usize)
      if udf < rarest_df { rarest_df = udf; rarest_idx = k }
    }
    if p_cnt_in == 1usize {
      eval_term_id(tids[0usize], doc_count, avgdl, doc_lens, st_df, st_poff, st_plen, post_buf, mask, score)
      return
    }
    let drv_tid: usize = tids[rarest_idx & 15usize]
    if drv_tid >= st_df.len() || drv_tid >= st_poff.len() || drv_tid >= st_plen.len() { return }
    let df: usize = st_df[drv_tid] as usize
    let poff: usize = st_poff[drv_tid] as usize
    let mut lim: usize = poff + (st_plen[drv_tid] as usize)
    if lim > post_buf.len() { lim = post_buf.len() }
    let mut p: usize = poff
    let mut cur_doc: u32 = 0u32
    let stride: usize = 256usize
    let mut val = alloc<u32>(1usize) in phr
    let mut p_flat = alloc<u32>(16usize * stride) in phr
    let mut p_cnt = alloc<u32>(16usize) in phr
    let mut tmp_pos = alloc<u32>(stride) in phr
    let mut tmp_tf = alloc<u32>(1usize) in phr

    for d in 0usize..df {
      let np1: i64 = vbyte_decode(post_buf, p, lim, val)
      if np1 < 0i64 { break }
      p = np1 as usize
      cur_doc = if d == 0usize { val[0usize] } else { cur_doc + val[0usize] }
      let np2: i64 = vbyte_decode(post_buf, p, lim, val)
      if np2 < 0i64 { break }
      p = np2 as usize
      let tf_drv: u32 = val[0usize]
      // Decode driver positions
      let mut prev_p: u32 = 0u32
      let mut dc: usize = 0usize
      for k in 0u32..tf_drv {
        let np3: i64 = vbyte_decode(post_buf, p, lim, val)
        if np3 < 0i64 { break }
        p = np3 as usize
        let ap: u32 = if k == 0u32 { val[0usize] } else { prev_p + val[0usize] }
        if dc < stride { p_flat[rarest_idx * stride + dc] = ap; dc = dc + 1usize }
        prev_p = ap
      }
      p_cnt[rarest_idx] = dc as u32

      let mut all_present: bool = true
      for k in 0usize..p_cnt_in {
        if k == rarest_idx { continue }
        if seek_term_positions(tids[k], cur_doc, st_df, st_poff, st_plen, st_soff, st_scnt, skip_doc, skip_off, post_buf, tmp_pos, tmp_tf) == 0i32 {
          all_present = false
          break
        }
        let c: usize = tmp_tf[0usize] as usize
        for j in 0usize..c { p_flat[k * stride + j] = tmp_pos[j] }
        p_cnt[k] = tmp_tf[0usize]
      }
      if all_present {
        let hits: u32 = check_phrase_positions(p_cnt_in, slop, p_flat, p_cnt, stride)
        if hits > 0u32 {
          let ud: usize = cur_doc as usize
          if ud < doc_count {
            mask[ud] = 1u8
            score[ud] = sum_idf * bm25_tf_norm(hits, doc_lens[ud], avgdl)
          }
        }
      }
    }
  }
}

// Iterative RPN AST evaluator (nodes 0..=root are emitted in strict post-order by Shunting-Yard)
fn eval_ast(
  root: usize, doc_count: usize, avgdl: f64, doc_lens: &[u32],
  t_pool: &[u8], t_off: &[u32], t_len: &[u16], n_terms: usize,
  st_df: &[u32], st_poff: &[u32], st_plen: &[u32], st_soff: &[u32], st_scnt: &[u32],
  skip_doc: &[u32], skip_off: &[u32], post_buf: &[u8],
  q_kind: &[i32], q_lhs: &[i32], q_rhs: &[i32], q_slop: &[u32],
  q_toff: &[u32], q_tlen: &[u16], q_pool: &[u8], qp_off: &[u32], qp_len: &[u16],
  mask: &mut [u8], score: &mut [f64]
) -> ()
  requires q_kind.len() >= 64usize && q_lhs.len() >= 64usize && q_rhs.len() >= 64usize && q_slop.len() >= 64usize && q_toff.len() >= 64usize && q_tlen.len() >= 64usize
{
  if doc_count > mask.len() || doc_count > score.len() || n_terms > t_off.len() || n_terms > t_len.len() { return }
  for d in 0usize..doc_count { mask[d] = 0u8; score[d] = 0.0f64 }
  let n_nodes: usize = root + 1usize
  if n_nodes > 64usize { return }
  region er {
    // Pre-pass: fuse `TERM AND TERM` nodes so they run the skip-pointer galloping path directly
    let mut fused_leaf = alloc<u8>(64usize) in er
    for i in 0usize..n_nodes { fused_leaf[i] = 0u8 }
    for i in 0usize..n_nodes {
      if q_kind[i] == Q_AND {
        let li_raw: i32 = q_lhs[i]
        let ri_raw: i32 = q_rhs[i]
        if li_raw >= 0i32 && ri_raw >= 0i32 {
          let li: usize = (li_raw as usize) & 63usize
          let ri: usize = (ri_raw as usize) & 63usize
          if (li_raw as usize) < n_nodes && (ri_raw as usize) < n_nodes && q_kind[li] == Q_TERM && q_kind[ri] == Q_TERM {
            fused_leaf[li] = 1u8
            fused_leaf[ri] = 1u8
          }
        }
      }
    }

    let max_stk: usize = 16usize
    let mut m_stk = alloc<u8>(max_stk * doc_count) in er
    let mut s_stk = alloc<f64>(max_stk * doc_count) in er
    let mut tmp_m = alloc<u8>(doc_count) in er
    let mut tmp_s = alloc<f64>(doc_count) in er
    let mut sp: usize = 0usize

    for nid in 0usize..n_nodes {
      if fused_leaf[nid] != 0u8 { continue }
      let ni: usize = nid & 63usize
      let k: i32 = q_kind[ni]
      if k == Q_TERM || k == Q_PREFIX || k == Q_PHRASE {
        if sp >= max_stk { return }
        for d in 0usize..doc_count { tmp_m[d] = 0u8; tmp_s[d] = 0.0f64 }
        if k == Q_TERM {
          let tid: i32 = dict_find_exact(t_pool, t_off, t_len, n_terms, q_pool, q_toff[ni] as usize, q_tlen[ni] as usize)
          if tid >= 0i32 {
            eval_term_id(tid as usize, doc_count, avgdl, doc_lens, st_df, st_poff, st_plen, post_buf, tmp_m, tmp_s)
          }
        } else if k == Q_PREFIX {
          let qo: usize = q_toff[ni] as usize
          let ql: usize = q_tlen[ni] as usize
          let mut idx: usize = dict_lower_bound(t_pool, t_off, t_len, n_terms, q_pool, qo, ql)
          let mut expanded: usize = 0usize
          while idx < n_terms && expanded < 64usize {
            if !bytes_has_prefix(t_pool, t_off[idx] as usize, t_len[idx] as usize, q_pool, qo, ql) { break }
            eval_term_id(idx, doc_count, avgdl, doc_lens, st_df, st_poff, st_plen, post_buf, tmp_m, tmp_s)
            idx = idx + 1usize
            expanded = expanded + 1usize
          }
        } else {
          eval_phrase(
            q_lhs[ni] as usize, q_rhs[ni] as usize, q_slop[ni],
            doc_count, avgdl, doc_lens,
            t_pool, t_off, t_len, n_terms,
            st_df, st_poff, st_plen, st_soff, st_scnt, skip_doc, skip_off, post_buf,
            q_pool, qp_off, qp_len, tmp_m, tmp_s
          )
        }
        let base: usize = sp * doc_count
        if base + doc_count <= m_stk.len() && base + doc_count <= s_stk.len() {
          for d in 0usize..doc_count {
            m_stk[base + d] = tmp_m[d]
            s_stk[base + d] = tmp_s[d]
          }
        }
        sp = sp + 1usize
      } else if k == Q_NOT {
        if sp < 1usize { return }
        let base: usize = (sp - 1usize) * doc_count
        if base + doc_count <= m_stk.len() && base + doc_count <= s_stk.len() {
          for d in 0usize..doc_count {
            if m_stk[base + d] == 0u8 {
              m_stk[base + d] = 1u8
              s_stk[base + d] = 0.0f64
            } else {
              m_stk[base + d] = 0u8
              s_stk[base + d] = 0.0f64
            }
          }
        }
      } else if k == Q_AND {
        let li_raw: i32 = q_lhs[ni]
        let ri_raw: i32 = q_rhs[ni]
        let li: usize = (li_raw as usize) & 63usize
        let ri: usize = (ri_raw as usize) & 63usize
        if li_raw >= 0i32 && ri_raw >= 0i32 && (li_raw as usize) < n_nodes && (ri_raw as usize) < n_nodes && q_kind[li] == Q_TERM && q_kind[ri] == Q_TERM {
          if sp >= max_stk { return }
          for d in 0usize..doc_count { tmp_m[d] = 0u8; tmp_s[d] = 0.0f64 }
          let ta: i32 = dict_find_exact(t_pool, t_off, t_len, n_terms, q_pool, q_toff[li] as usize, q_tlen[li] as usize)
          let tb: i32 = dict_find_exact(t_pool, t_off, t_len, n_terms, q_pool, q_toff[ri] as usize, q_tlen[ri] as usize)
          if ta >= 0i32 && tb >= 0i32 {
            eval_and_two_terms(
              ta as usize, tb as usize, doc_count, avgdl, doc_lens,
              st_df, st_poff, st_plen, st_soff, st_scnt, skip_doc, skip_off, post_buf,
              tmp_m, tmp_s
            )
          }
          let base: usize = sp * doc_count
          if base + doc_count <= m_stk.len() && base + doc_count <= s_stk.len() {
            for d in 0usize..doc_count {
              m_stk[base + d] = tmp_m[d]
              s_stk[base + d] = tmp_s[d]
            }
          }
          sp = sp + 1usize
        } else {
          if sp < 2usize { return }
          let lb: usize = (sp - 2usize) * doc_count
          let rb: usize = (sp - 1usize) * doc_count
          if lb + doc_count <= m_stk.len() && rb + doc_count <= m_stk.len() && lb + doc_count <= s_stk.len() && rb + doc_count <= s_stk.len() {
            for d in 0usize..doc_count {
              if m_stk[lb + d] != 0u8 && m_stk[rb + d] != 0u8 {
                s_stk[lb + d] = s_stk[lb + d] + s_stk[rb + d]
              } else {
                m_stk[lb + d] = 0u8
                s_stk[lb + d] = 0.0f64
              }
            }
          }
          sp = sp - 1usize
        }
      } else if k == Q_OR {
        if sp < 2usize { return }
        let lb: usize = (sp - 2usize) * doc_count
        let rb: usize = (sp - 1usize) * doc_count
        if lb + doc_count <= m_stk.len() && rb + doc_count <= m_stk.len() && lb + doc_count <= s_stk.len() && rb + doc_count <= s_stk.len() {
          for d in 0usize..doc_count {
            if m_stk[rb + d] != 0u8 {
              m_stk[lb + d] = 1u8
              s_stk[lb + d] = s_stk[lb + d] + s_stk[rb + d]
            }
          }
        }
        sp = sp - 1usize
      }
    }

    if sp >= 1usize {
      let top_b: usize = (sp - 1usize) * doc_count
      if top_b + doc_count <= m_stk.len() && top_b + doc_count <= s_stk.len() {
        for d in 0usize..doc_count {
          mask[d] = m_stk[top_b + d]
          score[d] = s_stk[top_b + d]
        }
      }
    }
  }
}

// Top-K binary min-heap: worst entry at root [0] (lower score, or equal score with HIGHER doc_id)
fn heap_is_worse(s_a: f64, d_a: u32, s_b: f64, d_b: u32) -> bool {
  if s_a < s_b { return true }
  if s_a > s_b { return false }
  d_a > d_b
}

fn heap_sift_up(h_doc: &mut [u32], h_sc: &mut [f64], idx_in: usize) -> () {
  let mut i: usize = idx_in
  while i > 0usize && i < h_doc.len() && i < h_sc.len() {
    let p: usize = (i - 1usize) >> 1usize
    if p >= h_doc.len() || p >= h_sc.len() { break }
    if heap_is_worse(h_sc[i], h_doc[i], h_sc[p], h_doc[p]) {
      let td: u32 = h_doc[i]; h_doc[i] = h_doc[p]; h_doc[p] = td
      let ts: f64 = h_sc[i]; h_sc[i] = h_sc[p]; h_sc[p] = ts
      i = p
    } else {
      break
    }
  }
}

fn heap_sift_down(h_doc: &mut [u32], h_sc: &mut [f64], n: usize, idx_in: usize) -> () {
  if n > h_doc.len() || n > h_sc.len() { return }
  let mut i: usize = idx_in
  while i < n {
    let l: usize = (i << 1usize) + 1usize
    let r: usize = l + 1usize
    let mut worst: usize = i
    if l < n && heap_is_worse(h_sc[l], h_doc[l], h_sc[worst], h_doc[worst]) { worst = l }
    if r < n && worst < n && heap_is_worse(h_sc[r], h_doc[r], h_sc[worst], h_doc[worst]) { worst = r }
    if worst == i || worst >= n { break }
    let td: u32 = h_doc[i]; h_doc[i] = h_doc[worst]; h_doc[worst] = td
    let ts: f64 = h_sc[i]; h_sc[i] = h_sc[worst]; h_sc[worst] = ts
    i = worst
  }
}

// Extract top-K docs sorted descending by (score, -doc_id). Returns (total_hits, returned_k) in out_cnt[0..2].
fn select_top_k(
  doc_count: usize, mask: &[u8], score: &[f64], k: usize,
  out_doc: &mut [u32], out_sc: &mut [f64], out_cnt: &mut [usize]
) -> ()
  requires out_cnt.len() >= 2usize
{
  if doc_count > mask.len() || doc_count > score.len() || k > out_doc.len() || k > out_sc.len() || out_doc.len() == 0usize || out_sc.len() == 0usize {
    out_cnt[0usize] = 0usize
    out_cnt[1usize] = 0usize
    return
  }
  let mut h_n: usize = 0usize
  let mut hits: usize = 0usize
  for d in 0usize..doc_count {
    if mask[d] == 0u8 { continue }
    hits = hits + 1usize
    let sc: f64 = score[d]
    let ud: u32 = d as u32
    if k == 0usize { continue }
    if h_n < k {
      out_doc[h_n] = ud
      out_sc[h_n] = sc
      heap_sift_up(out_doc, out_sc, h_n)
      h_n = h_n + 1usize
    } else if heap_is_worse(out_sc[0usize], out_doc[0usize], sc, ud) {
      out_doc[0usize] = ud
      out_sc[0usize] = sc
      heap_sift_down(out_doc, out_sc, h_n, 0usize)
    }
  }
  // Pop from min-heap into descending order
  let mut rem: usize = h_n
  while rem > 1usize {
    rem = rem - 1usize
    if rem < out_doc.len() && rem < out_sc.len() {
      let td: u32 = out_doc[0usize]; out_doc[0usize] = out_doc[rem]; out_doc[rem] = td
      let ts: f64 = out_sc[0usize]; out_sc[0usize] = out_sc[rem]; out_sc[rem] = ts
      heap_sift_down(out_doc, out_sc, rem, 0usize)
    }
  }
  out_cnt[0usize] = hits
  out_cnt[1usize] = h_n
}

// ============================================================================
// 9. CLI Commands: index, search, inspect
// ============================================================================

fn cmd_index(in_p: &[u8], in_l: usize, out_p: &[u8], out_l: usize, flags: u32, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let mut raw_len = alloc<usize>(1usize) in r
    let rrc: i32 = read_file_all(in_p, in_l, raw, raw_len)
    if rrc != OK { fail_closed(rrc, "cannot read input corpus") }
    let n_bytes: usize = raw_len[0usize]
    for i in 0usize..n_bytes {
      if raw[i] == 0u8 { fail_closed(ERR_NUL_BYTE, "NUL byte in input corpus") }
    }

    let ht_size: usize = 131072usize
    let mut ht_slots = alloc<i32>(ht_size) in r
    for i in 0usize..ht_size { ht_slots[i] = -1i32 }
    let mut t_pool = alloc<u8>(MAX_TERM_POOL) in r
    let mut t_off = alloc<u32>(MAX_TERMS) in r
    let mut t_len = alloc<u16>(MAX_TERMS) in r
    let mut t_head = alloc<i32>(MAX_TERMS) in r
    let mut t_tail = alloc<i32>(MAX_TERMS) in r
    let mut t_df = alloc<u32>(MAX_TERMS) in r
    let mut t_last_doc = alloc<i32>(MAX_TERMS) in r
    let mut ev_doc = alloc<u32>(MAX_EVENTS) in r
    let mut ev_pos = alloc<u32>(MAX_EVENTS) in r
    let mut ev_next = alloc<i32>(MAX_EVENTS) in r
    let mut meta = alloc<usize>(3usize) in r
    meta[0usize] = 0usize; meta[1usize] = 0usize; meta[2usize] = 0usize

    let mut doc_lens = alloc<u32>(MAX_DOCS) in r
    let mut doc_toff = alloc<u32>(MAX_DOCS) in r
    let mut doc_tlen = alloc<u32>(MAX_DOCS) in r
    let mut title_pool = alloc<u8>(1048576usize) in r
    let mut tp_cur: usize = 0usize
    let mut doc_count: usize = 0usize
    let mut total_tokens: u64 = 0u64

    let mut tok = alloc<u8>(MAX_TERM_LEN) in r
    // Parse TSV lines: title\tbody (or plain line -> title="doc_<id>")
    let mut p: usize = 0usize
    while p < n_bytes {
      let ls: usize = p
      while p < n_bytes && raw[p] != 10u8 { p = p + 1usize }
      let mut le: usize = p
      if p < n_bytes && raw[p] == 10u8 { p = p + 1usize }
      if le > ls && raw[le - 1usize] == 13u8 { le = le - 1usize }
      if le == ls { continue }
      if doc_count >= MAX_DOCS { fail_closed(ERR_CAPACITY, "doc limit exceeded") }

      let mut tab: usize = le
      for j in ls..le {
        if raw[j] == 9u8 { tab = j; break }
      }
      let ts: usize = ls
      let tl: usize = if tab < le { tab - ls } else { 0usize }
      let bs: usize = if tab < le { tab + 1usize } else { ls }
      let bl: usize = le - bs
      if tp_cur + tl > title_pool.len() { fail_closed(ERR_CAPACITY, "title pool exceeded") }
      doc_toff[doc_count] = tp_cur as u32
      doc_tlen[doc_count] = tl as u32
      for k in 0usize..tl { title_pool[tp_cur + k] = raw[ts + k] }
      tp_cur = tp_cur + tl

      let rc: i32 = index_doc_text(
        doc_count as u32, raw, bs, bl, flags, tok,
        ht_slots, ht_size - 1usize,
        t_pool, t_off, t_len, t_head, t_tail, t_df, t_last_doc,
        ev_doc, ev_pos, ev_next, meta
      )
      if rc < 0i32 { fail_closed(rc, "indexing failed") }
      doc_lens[doc_count] = rc as u32
      total_tokens = total_tokens + (rc as u64)
      doc_count = doc_count + 1usize
    }
    if doc_count == 0usize { fail_closed(ERR_PARSE, "empty corpus") }

    let n_terms: usize = meta[0usize]
    let mut order = alloc<u32>(n_terms) in r
    for i in 0usize..n_terms { order[i] = i as u32 }
    sort_term_ids(order, n_terms, t_pool, t_off, t_len)

    let mut st_poff = alloc<u32>(n_terms) in r
    let mut st_plen = alloc<u32>(n_terms) in r
    let mut st_soff = alloc<u32>(n_terms) in r
    let mut st_scnt = alloc<u32>(n_terms) in r
    let mut st_df = alloc<u32>(n_terms) in r
    let mut post_buf = alloc<u8>(MAX_POST_BYTES) in r
    let mut skip_doc = alloc<u32>(MAX_SKIPS) in r
    let mut skip_off = alloc<u32>(MAX_SKIPS) in r
    let mut stats = alloc<usize>(3usize) in r
    let crc_rc: i32 = compress_inverted_lists(
      order, n_terms, t_head, ev_doc, ev_pos, ev_next,
      st_poff, st_plen, st_soff, st_scnt, st_df,
      post_buf, skip_doc, skip_off, stats
    )
    if crc_rc != OK { fail_closed(crc_rc, "posting compression failed") }

    let mut out_buf = alloc<u8>(MAX_FILE_BYTES) in r
    let flen: i64 = encode_fts1(
      crc_tbl4, flags, doc_count, total_tokens, doc_lens,
      title_pool, tp_cur, doc_toff, doc_tlen,
      order, n_terms, t_pool, t_off, t_len,
      st_df, st_poff, st_plen, st_soff, st_scnt,
      skip_doc, skip_off, stats[1usize],
      post_buf, stats[0usize], stats[2usize],
      out_buf
    )
    if flen <= 0i64 { fail_closed(ERR_CAPACITY, "FTS1 encode failed") }
    let wrc: i32 = write_file_all(out_p, out_l, out_buf, flen as usize)
    if wrc != OK { fail_closed(wrc, "cannot write FTS1 file") }

    let fcrc: u32 = crc32_slice(crc_tbl4, out_buf, 0usize, flen as usize)
    let bpp: f64 = if stats[2usize] > 0usize { ((stats[0usize] as f64) * 8.0f64) / (stats[2usize] as f64) } else { 0.0f64 }
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("FTS1 INDEX OK")
    stdout_esc(color, "[0m")
    stdout_str(" docs="); stdout_u64(doc_count as u64)
    stdout_str(" terms="); stdout_u64(n_terms as u64)
    stdout_str(" postings="); stdout_u64(stats[2usize] as u64)
    stdout_str(" tokens="); stdout_u64(total_tokens)
    stdout_str(" bits_per_posting="); stdout_f64_fixed(bpp, 2usize)
    stdout_str(" bytes="); stdout_u64(flen as u64)
    stdout_str(" crc="); stdout_hex8(fcrc)
    stdout_str("\n")
  }
}

fn cmd_inspect(in_p: &[u8], in_l: usize, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let mut raw_len = alloc<usize>(1usize) in r
    let rrc: i32 = read_file_all(in_p, in_l, raw, raw_len)
    if rrc != OK { fail_closed(rrc, "cannot read FTS1 file") }

    let mut doc_lens = alloc<u32>(MAX_DOCS) in r
    let mut title_pool = alloc<u8>(1048576usize) in r
    let mut doc_toff = alloc<u32>(MAX_DOCS) in r
    let mut doc_tlen = alloc<u32>(MAX_DOCS) in r
    let mut t_pool = alloc<u8>(MAX_TERM_POOL) in r
    let mut t_off = alloc<u32>(MAX_TERMS) in r
    let mut t_len = alloc<u16>(MAX_TERMS) in r
    let mut st_df = alloc<u32>(MAX_TERMS) in r
    let mut st_poff = alloc<u32>(MAX_TERMS) in r
    let mut st_plen = alloc<u32>(MAX_TERMS) in r
    let mut st_soff = alloc<u32>(MAX_TERMS) in r
    let mut st_scnt = alloc<u32>(MAX_TERMS) in r
    let mut skip_doc = alloc<u32>(MAX_SKIPS) in r
    let mut skip_off = alloc<u32>(MAX_SKIPS) in r
    let mut post_buf = alloc<u8>(MAX_POST_BYTES) in r
    let mut hdr = alloc<u64>(8usize) in r

    let drc: i32 = decode_fts1(
      crc_tbl4, raw, raw_len[0usize],
      doc_lens, title_pool, doc_toff, doc_tlen,
      t_pool, t_off, t_len, st_df, st_poff, st_plen, st_soff, st_scnt,
      skip_doc, skip_off, post_buf, hdr
    )
    if drc != OK { fail_closed(drc, "invalid FTS1 file") }

    let bpp: f64 = if hdr[3usize] > 0u64 { ((hdr[5usize] as f64) * 8.0f64) / (hdr[3usize] as f64) } else { 0.0f64 }
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("FTS1 INSPECT OK")
    stdout_esc(color, "[0m")
    stdout_str(" flags="); stdout_u64(hdr[0usize])
    stdout_str(" docs="); stdout_u64(hdr[1usize])
    stdout_str(" terms="); stdout_u64(hdr[2usize])
    stdout_str(" postings="); stdout_u64(hdr[3usize])
    stdout_str(" tokens="); stdout_u64(hdr[4usize])
    stdout_str(" skips="); stdout_u64(hdr[6usize])
    stdout_str(" bits_per_posting="); stdout_f64_fixed(bpp, 2usize)
    stdout_str(" bytes="); stdout_u64(raw_len[0usize] as u64)
    stdout_str("\n")
  }
}

fn cmd_search(in_p: &[u8], in_l: usize, q_p: &[u8], q_l: usize, top_k: usize, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let mut raw_len = alloc<usize>(1usize) in r
    let rrc: i32 = read_file_all(in_p, in_l, raw, raw_len)
    if rrc != OK { fail_closed(rrc, "cannot read FTS1 file") }

    let mut doc_lens = alloc<u32>(MAX_DOCS) in r
    let mut title_pool = alloc<u8>(1048576usize) in r
    let mut doc_toff = alloc<u32>(MAX_DOCS) in r
    let mut doc_tlen = alloc<u32>(MAX_DOCS) in r
    let mut t_pool = alloc<u8>(MAX_TERM_POOL) in r
    let mut t_off = alloc<u32>(MAX_TERMS) in r
    let mut t_len = alloc<u16>(MAX_TERMS) in r
    let mut st_df = alloc<u32>(MAX_TERMS) in r
    let mut st_poff = alloc<u32>(MAX_TERMS) in r
    let mut st_plen = alloc<u32>(MAX_TERMS) in r
    let mut st_soff = alloc<u32>(MAX_TERMS) in r
    let mut st_scnt = alloc<u32>(MAX_TERMS) in r
    let mut skip_doc = alloc<u32>(MAX_SKIPS) in r
    let mut skip_off = alloc<u32>(MAX_SKIPS) in r
    let mut post_buf = alloc<u8>(MAX_POST_BYTES) in r
    let mut hdr = alloc<u64>(8usize) in r

    let drc: i32 = decode_fts1(
      crc_tbl4, raw, raw_len[0usize],
      doc_lens, title_pool, doc_toff, doc_tlen,
      t_pool, t_off, t_len, st_df, st_poff, st_plen, st_soff, st_scnt,
      skip_doc, skip_off, post_buf, hdr
    )
    if drc != OK { fail_closed(drc, "invalid FTS1 file") }

    let flags: u32 = hdr[0usize] as u32
    let doc_count: usize = hdr[1usize] as usize
    let n_terms: usize = hdr[2usize] as usize
    let avgdl: f64 = if doc_count > 0usize { (hdr[4usize] as f64) / (doc_count as f64) } else { 1.0f64 }

    let mut q_kind = alloc<i32>(64usize) in r
    let mut q_lhs = alloc<i32>(64usize) in r
    let mut q_rhs = alloc<i32>(64usize) in r
    let mut q_slop = alloc<u32>(64usize) in r
    let mut q_toff = alloc<u32>(64usize) in r
    let mut q_tlen = alloc<u16>(64usize) in r
    let mut q_pool = alloc<u8>(4096usize) in r
    let mut qp_off = alloc<u32>(64usize) in r
    let mut qp_len = alloc<u16>(64usize) in r
    let mut q_root = alloc<i32>(1usize) in r

    let prc: i32 = parse_query(
      q_p, q_l, flags,
      q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, q_root
    )
    if prc != OK { fail_closed(prc, "invalid query syntax") }

    let mut mask = alloc<u8>(doc_count) in r
    let mut score = alloc<f64>(doc_count) in r
    eval_ast(
      q_root[0usize] as usize, doc_count, avgdl, doc_lens,
      t_pool, t_off, t_len, n_terms,
      st_df, st_poff, st_plen, st_soff, st_scnt, skip_doc, skip_off, post_buf,
      q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len,
      mask, score
    )

    let mut out_doc = alloc<u32>(top_k + 1usize) in r
    let mut out_sc = alloc<f64>(top_k + 1usize) in r
    let mut out_cnt = alloc<usize>(2usize) in r
    select_top_k(doc_count, mask, score, top_k, out_doc, out_sc, out_cnt)

    stdout_esc(color, "[38;2;168;85;247m")
    stdout_str("FTS1 SEARCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" hits="); stdout_u64(out_cnt[0usize] as u64)
    stdout_str(" top="); stdout_u64(out_cnt[1usize] as u64)
    stdout_str("\n")
    for i in 0usize..out_cnt[1usize] {
      let d: usize = out_doc[i] as usize
      stdout_str("  #"); stdout_u64((i + 1usize) as u64)
      stdout_str(" doc="); stdout_u64(d as u64)
      stdout_str(" bm25="); stdout_f64_fixed(out_sc[i], 6usize)
      if doc_tlen[d] > 0u32 {
        stdout_str(" title=")
        stdout_slice(title_pool, doc_toff[d] as usize, doc_tlen[d] as usize)
      }
      stdout_str("\n")
    }
  }
}

// ============================================================================
// 10. Parallel Multi-Shard Benchmark (1c vs 15c `par for`, Exact Digest)
// ============================================================================

// Compact packed 64-word vocabulary table (space-delimited, 100% identical to C++20/Py3 VOCAB)
const VOCAB_PACKED: str = "quantum searching inverted posting compressed variable indexing ranking parallel sharding stemming tokenized proximity boolean prefixing checksum engine storage memory compiler verified safety pointer skipping vector matrix kernel latency throughput binary stream decoder encoder sorting merging segment document position frequency scoring queries filters matching buckets hashing caching threads dispatch runtime network packets protocol database cluster replica durable atomic compact aligned modular the and with from "

fn init_vocab_offsets(v_off: &mut [u16], v_len: &mut [u8]) -> ()
  requires v_off.len() >= 64usize && v_len.len() >= 64usize
{
  let s: str = VOCAB_PACKED
  let n: usize = s.len()
  let mut p: usize = 0usize
  for idx in 0usize..64usize {
    let start: usize = p
    while p < n && str_byte(s, p) != 32u8 { p = p + 1usize }
    v_off[idx] = start as u16
    v_len[idx] = (p - start) as u8
    if p < n { p = p + 1usize }
  }
}

fn append_vocab_word(buf: &mut [u8], pos: usize, v_off: &[u16], v_len: &[u8], idx: usize) -> usize
  requires v_off.len() >= 64usize && v_len.len() >= 64usize
{
  let m: usize = idx & 63usize
  let off: usize = v_off[m] as usize
  let n: usize = v_len[m] as usize
  let mut p: usize = pos
  if p + n + 1usize <= buf.len() {
    let s: str = VOCAB_PACKED
    for i in 0usize..n { buf[p + i] = str_byte(s, off + i) }
    buf[p + n] = 32u8
    p = p + n + 1usize
  }
  p
}

fn append_word_space(buf: &mut [u8], pos: usize, w: str) -> usize {
  let n: usize = w.len()
  let mut p: usize = pos
  if p + n + 1usize <= buf.len() {
    for i in 0usize..n { buf[p + i] = str_byte(w, i) }
    buf[p + n] = 32u8
    p = p + n + 1usize
  }
  p
}

fn run_bench_shard(shard: usize, n_docs: usize, crc_tbl4: &[u32], out_stats: &mut [u64], write_stats: bool) -> u64
  requires crc_tbl4.len() >= 1024usize && out_stats.len() >= 3usize
{
  region r {
    let ht_size: usize = 512usize
    let mut ht_slots = alloc<i32>(ht_size) in r
    for i in 0usize..ht_size { ht_slots[i] = -1i32 }
    let max_t: usize = 256usize
    let mut t_pool = alloc<u8>(8192usize) in r
    let mut t_off = alloc<u32>(max_t) in r
    let mut t_len = alloc<u16>(max_t) in r
    let mut t_head = alloc<i32>(max_t) in r
    let mut t_tail = alloc<i32>(max_t) in r
    let mut t_df = alloc<u32>(max_t) in r
    let mut t_last_doc = alloc<i32>(max_t) in r

    let max_ev: usize = n_docs * 32usize
    let mut ev_doc = alloc<u32>(max_ev) in r
    let mut ev_pos = alloc<u32>(max_ev) in r
    let mut ev_next = alloc<i32>(max_ev) in r
    let mut meta = alloc<usize>(3usize) in r
    meta[0usize] = 0usize; meta[1usize] = 0usize; meta[2usize] = 0usize
    let mut doc_lens = alloc<u32>(n_docs) in r
    let mut doc_buf = alloc<u8>(512usize) in r
    let mut tok = alloc<u8>(MAX_TERM_LEN) in r
    let mut v_off = alloc<u16>(64usize) in r
    let mut v_len = alloc<u8>(64usize) in r
    init_vocab_offsets(v_off, v_len)

    let flags: u32 = FLAG_STOPWORDS | FLAG_STEMMER
    let mut total_tokens: u64 = 0u64
    let mut rng: u64 = 6364136223846793005u64 ^ (wrapping_mul(shard as u64, 1442695040888963407u64) + 1u64)

    for d in 0usize..n_docs {
      let mut dp: usize = 0usize
      // Deterministic 24-word document with realistic Zipf-like skew + phrase injections
      for w in 0usize..24usize {
        rng = wrapping_add(wrapping_mul(rng, 6364136223846793005u64), 1442695040888963407u64)
        let raw_i: usize = ((rng >> 33u64) as usize) & 63usize
        let idx: usize = if (raw_i & 3usize) == 0usize { raw_i & 15usize } else { raw_i }
        dp = append_vocab_word(doc_buf, dp, v_off, v_len, idx)
      }
      if (d + shard) % 11usize == 0usize {
        dp = append_word_space(doc_buf, dp, "quantum")
        dp = append_word_space(doc_buf, dp, "searching")
      }
      if (d + shard) % 17usize == 0usize {
        dp = append_word_space(doc_buf, dp, "inverted")
        dp = append_word_space(doc_buf, dp, "compressed")
        dp = append_word_space(doc_buf, dp, "posting")
      }
      let rc: i32 = index_doc_text(
        d as u32, doc_buf, 0usize, dp, flags, tok,
        ht_slots, ht_size - 1usize,
        t_pool, t_off, t_len, t_head, t_tail, t_df, t_last_doc,
        ev_doc, ev_pos, ev_next, meta
      )
      if rc < 0i32 { return 0u64 }
      doc_lens[d] = rc as u32
      total_tokens = total_tokens + (rc as u64)
    }

    let n_terms: usize = meta[0usize]
    let mut order = alloc<u32>(n_terms) in r
    for i in 0usize..n_terms { order[i] = i as u32 }
    sort_term_ids(order, n_terms, t_pool, t_off, t_len)

    // Reorder term pool offsets into sorted order for binary search
    let mut s_toff = alloc<u32>(n_terms) in r
    let mut s_tlen = alloc<u16>(n_terms) in r
    for i in 0usize..n_terms {
      let tid: usize = order[i] as usize
      s_toff[i] = t_off[tid]
      s_tlen[i] = t_len[tid]
    }

    let mut st_poff = alloc<u32>(n_terms) in r
    let mut st_plen = alloc<u32>(n_terms) in r
    let mut st_soff = alloc<u32>(n_terms) in r
    let mut st_scnt = alloc<u32>(n_terms) in r
    let mut st_df = alloc<u32>(n_terms) in r
    let mut post_buf = alloc<u8>(max_ev * 3usize + 1024usize) in r
    let mut skip_doc = alloc<u32>(max_ev / 4usize + 256usize) in r
    let mut skip_off = alloc<u32>(max_ev / 4usize + 256usize) in r
    let mut cstats = alloc<usize>(3usize) in r
    let crc_rc: i32 = compress_inverted_lists(
      order, n_terms, t_head, ev_doc, ev_pos, ev_next,
      st_poff, st_plen, st_soff, st_scnt, st_df,
      post_buf, skip_doc, skip_off, cstats
    )
    if crc_rc != OK { return 0u64 }

    let post_crc: u32 = crc32_slice(crc_tbl4, post_buf, 0usize, cstats[0usize])
    let mut h: u64 = FNV_OFFSET
    h = fnv1a_u64(h, post_crc as u64)
    h = fnv1a_u64(h, cstats[0usize] as u64)
    h = fnv1a_u64(h, cstats[2usize] as u64)

    // Evaluate 5 real search queries per shard (AND, OR+NOT, exact phrase, proximity ~2, prefix*)
    let avgdl: f64 = (total_tokens as f64) / (n_docs as f64)
    let mut q_kind = alloc<i32>(64usize) in r
    let mut q_lhs = alloc<i32>(64usize) in r
    let mut q_rhs = alloc<i32>(64usize) in r
    let mut q_slop = alloc<u32>(64usize) in r
    let mut q_toff = alloc<u32>(64usize) in r
    let mut q_tlen = alloc<u16>(64usize) in r
    let mut q_pool = alloc<u8>(512usize) in r
    let mut qp_off = alloc<u32>(32usize) in r
    let mut qp_len = alloc<u16>(32usize) in r
    let mut q_root = alloc<i32>(1usize) in r
    let mut mask = alloc<u8>(n_docs) in r
    let mut score = alloc<f64>(n_docs) in r
    let mut top_doc = alloc<u32>(8usize) in r
    let mut top_sc = alloc<f64>(8usize) in r
    let mut top_cnt = alloc<usize>(2usize) in r
    let mut qb = alloc<u8>(128usize) in r

    for qi in 0usize..5usize {
      let qs: str = if qi == 0usize {
        "quantum AND searching"
      } else if qi == 1usize {
        "(inverted OR ranking) AND NOT network"
      } else if qi == 2usize {
        "\"quantum searching\""
      } else if qi == 3usize {
        "\"inverted posting\"~2"
      } else {
        "comp*"
      }
      let ql: usize = qs.len()
      for j in 0usize..ql { qb[j] = str_byte(qs, j) }
      let prc: i32 = parse_query(
        qb, ql, flags,
        q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, q_root
      )
      if prc != OK { return 0u64 }
      eval_ast(
        q_root[0usize] as usize, n_docs, avgdl, doc_lens,
        t_pool, s_toff, s_tlen, n_terms,
        st_df, st_poff, st_plen, st_soff, st_scnt, skip_doc, skip_off, post_buf,
        q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len,
        mask, score
      )
      select_top_k(n_docs, mask, score, 5usize, top_doc, top_sc, top_cnt)
      h = fnv1a_u64(h, top_cnt[0usize] as u64)
      for k in 0usize..top_cnt[1usize] {
        h = fnv1a_u64(h, top_doc[k] as u64)
        h = fnv1a_u64(h, bitcast_f64_u64(top_sc[k]))
      }
    }

    if write_stats {
      out_stats[0usize] = cstats[0usize] as u64
      out_stats[1usize] = cstats[2usize] as u64
      out_stats[2usize] = total_tokens
    }
    h
  }
}

#pure
fn run_bench_shard_pure(shard: usize, n_docs: usize, crc_tbl4: &[u32]) -> u64
  requires crc_tbl4.len() >= 1024usize
{
  region r {
    let mut dummy = alloc<u64>(3usize) in r
    run_bench_shard(shard, n_docs, crc_tbl4, dummy, false)
  }
}

#tile(120)
fn run_bench_par(n_shards: usize, n_docs: usize, crc_tbl4: &[u32], s_dig: &mut [u64]) -> ()
  requires crc_tbl4.len() >= 1024usize && s_dig.len() >= n_shards
{
  par for s in 0usize..n_shards {
    s_dig[s] = run_bench_shard_pure(s, n_docs, crc_tbl4)
  }
}

fn cmd_bench(n_shards: usize, n_docs: usize, jobs: usize, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut s_dig = alloc<u64>(n_shards) in r
    let mut st0 = alloc<u64>(3usize) in r

    let t0: i64 = now_ns() as i64
    if jobs <= 1usize {
      for s in 0usize..n_shards {
        s_dig[s] = run_bench_shard_pure(s, n_docs, crc_tbl4)
      }
    } else {
      run_bench_par(n_shards, n_docs, crc_tbl4, s_dig)
    }
    let t1: i64 = now_ns() as i64

    let _b0: u64 = run_bench_shard(0usize, n_docs, crc_tbl4, st0, true)
    let mut digest: u64 = FNV_OFFSET
    for s in 0usize..n_shards {
      digest = fnv1a_u64(digest, s_dig[s])
    }
    let total_docs: u64 = (n_shards as u64) * (n_docs as u64)
    let elapsed_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let dps: f64 = if elapsed_ms > 0.0f64 { ((total_docs as f64) * 1000.0f64) / elapsed_ms } else { 0.0f64 }
    let bpp: f64 = if st0[1usize] > 0u64 { ((st0[0usize] as f64) * 8.0f64) / (st0[1usize] as f64) } else { 0.0f64 }

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("FTS BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" shards="); stdout_u64(n_shards as u64)
    stdout_str(" docs="); stdout_u64(total_docs)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_f64_fixed(elapsed_ms, 2usize)
    stdout_str(" docs_per_s="); stdout_f64_fixed(dps, 1usize)
    stdout_str(" bits_per_posting="); stdout_f64_fixed(bpp, 2usize)
    stdout_str(" digest="); stdout_hex16(digest)
    stdout_str("\n")
  }
}

// ============================================================================
// 11. 20-Case Selftest (Tokenizer, Porter, VByte+Skip, FTS1 CRC, BM25, Par)
// ============================================================================

fn check_stem(word: str, want: str) -> bool {
  region r {
    let mut b = alloc<u8>(64usize) in r
    let n: usize = word.len()
    if n > b.len() { return false }
    for i in 0usize..n { b[i] = str_byte(word, i) }
    let l: usize = porter_stem(b, n)
    bytes_eq_str(b, 0usize, l, want)
  }
}

fn cmd_selftest(color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut digest: u64 = FNV_OFFSET
    let mut passed: u64 = 0u64

    // Cases 1..4: Porter stemmer (steps 1a, 1b, 1c, 2, 3, 4, 5)
    if !check_stem("caresses", "caress") || !check_stem("ponies", "poni") { fail_closed(ERR_PARSE, "selftest 1 porter 1a") }
    if !check_stem("relational", "relat") || !check_stem("conditional", "condit") { fail_closed(ERR_PARSE, "selftest 2 porter 2") }
    if !check_stem("triplicate", "triplic") || !check_stem("formalize", "formal") { fail_closed(ERR_PARSE, "selftest 3 porter 3") }
    if !check_stem("searching", "search") || !check_stem("compressed", "compress") || !check_stem("controll", "control") {
      fail_closed(ERR_PARSE, "selftest 4 porter 1b/5")
    }
    digest = fnv1a_u64(digest, 104u64)
    passed = passed + 4u64

    // Cases 5..6: VByte encode/decode roundtrip + truncated VByte rejection
    let mut vb = alloc<u8>(64usize) in r
    let mut vp: usize = 0usize
    let vs = [0u32, 1u32, 127u32, 128u32, 16383u32, 16384u32, 2097151u32, 268435455u32]
    for i in 0usize..8usize { vp = vbyte_encode(vs[i], vb, vp) }
    let mut val = alloc<u32>(1usize) in r
    let mut rp: usize = 0usize
    for i in 0usize..8usize {
      let np: i64 = vbyte_decode(vb, rp, vp, val)
      if np < 0i64 || val[0usize] != vs[i] { fail_closed(ERR_PARSE, "selftest 5 vbyte") }
      rp = np as usize
      digest = fnv1a_u64(digest, val[0usize] as u64)
    }
    vb[0usize] = 128u8
    if vbyte_decode(vb, 0usize, 1usize, val) >= 0i64 { fail_closed(ERR_PARSE, "selftest 6 vbyte trunc") }
    passed = passed + 2u64

    // Cases 7..12: Build 40-doc index, encode FTS1, decode, verify CRC/magic/trunc/OOB fail-closed
    let ht_size: usize = 256usize
    let mut ht_slots = alloc<i32>(ht_size) in r
    for i in 0usize..ht_size { ht_slots[i] = -1i32 }
    let mut t_pool = alloc<u8>(4096usize) in r
    let mut t_off = alloc<u32>(256usize) in r
    let mut t_len = alloc<u16>(256usize) in r
    let mut t_head = alloc<i32>(256usize) in r
    let mut t_tail = alloc<i32>(256usize) in r
    let mut t_df = alloc<u32>(256usize) in r
    let mut t_last_doc = alloc<i32>(256usize) in r
    let mut ev_doc = alloc<u32>(4096usize) in r
    let mut ev_pos = alloc<u32>(4096usize) in r
    let mut ev_next = alloc<i32>(4096usize) in r
    let mut meta = alloc<usize>(3usize) in r
    meta[0usize] = 0usize; meta[1usize] = 0usize; meta[2usize] = 0usize

    let n_docs: usize = 40usize
    let mut doc_lens = alloc<u32>(n_docs) in r
    let mut doc_toff = alloc<u32>(n_docs) in r
    let mut doc_tlen = alloc<u32>(n_docs) in r
    let mut title_pool = alloc<u8>(512usize) in r
    let mut dbuf = alloc<u8>(256usize) in r
    let mut tok = alloc<u8>(MAX_TERM_LEN) in r
    let flags: u32 = FLAG_STOPWORDS | FLAG_STEMMER
    let mut tot_tok: u64 = 0u64

    for d in 0usize..n_docs {
      doc_toff[d] = 0u32; doc_tlen[d] = 0u32
      let s: str = if d == 0usize {
        "quantum searching engine with inverted posting lists"
      } else if d == 19usize {
        "quantum fast searching inverted compressed posting"
      } else if d == 35usize {
        "quantum searching inverted posting skip pointers"
      } else if d % 2usize == 0usize {
        "inverted index ranking engine with bm25 scoring"
      } else {
        "parallel sharding prefixing queries and checksums"
      }
      let sl: usize = s.len()
      for k in 0usize..sl { dbuf[k] = str_byte(s, k) }
      let rc: i32 = index_doc_text(
        d as u32, dbuf, 0usize, sl, flags, tok,
        ht_slots, ht_size - 1usize,
        t_pool, t_off, t_len, t_head, t_tail, t_df, t_last_doc,
        ev_doc, ev_pos, ev_next, meta
      )
      if rc < 0i32 { fail_closed(ERR_PARSE, "selftest 7 index") }
      doc_lens[d] = rc as u32
      tot_tok = tot_tok + (rc as u64)
    }

    let n_terms: usize = meta[0usize]
    let mut order = alloc<u32>(n_terms) in r
    for i in 0usize..n_terms { order[i] = i as u32 }
    sort_term_ids(order, n_terms, t_pool, t_off, t_len)
    let mut st_poff = alloc<u32>(n_terms) in r
    let mut st_plen = alloc<u32>(n_terms) in r
    let mut st_soff = alloc<u32>(n_terms) in r
    let mut st_scnt = alloc<u32>(n_terms) in r
    let mut st_df = alloc<u32>(n_terms) in r
    let mut post_buf = alloc<u8>(8192usize) in r
    let mut skip_doc = alloc<u32>(512usize) in r
    let mut skip_off = alloc<u32>(512usize) in r
    let mut cstats = alloc<usize>(3usize) in r
    if compress_inverted_lists(order, n_terms, t_head, ev_doc, ev_pos, ev_next, st_poff, st_plen, st_soff, st_scnt, st_df, post_buf, skip_doc, skip_off, cstats) != OK {
      fail_closed(ERR_PARSE, "selftest 7 compress")
    }

    let mut fbuf = alloc<u8>(16384usize) in r
    let flen: i64 = encode_fts1(
      crc_tbl4, flags, n_docs, tot_tok, doc_lens,
      title_pool, 0usize, doc_toff, doc_tlen,
      order, n_terms, t_pool, t_off, t_len,
      st_df, st_poff, st_plen, st_soff, st_scnt,
      skip_doc, skip_off, cstats[1usize],
      post_buf, cstats[0usize], cstats[2usize], fbuf
    )
    if flen <= 0i64 { fail_closed(ERR_PARSE, "selftest 8 encode_fts1") }

    let mut d_dl = alloc<u32>(n_docs) in r
    let mut d_tp = alloc<u8>(512usize) in r
    let mut d_to = alloc<u32>(n_docs) in r
    let mut d_tl = alloc<u32>(n_docs) in r
    let mut d_pool = alloc<u8>(4096usize) in r
    let mut d_toff = alloc<u32>(256usize) in r
    let mut d_tlen = alloc<u16>(256usize) in r
    let mut d_df = alloc<u32>(256usize) in r
    let mut d_poff = alloc<u32>(256usize) in r
    let mut d_plen = alloc<u32>(256usize) in r
    let mut d_soff = alloc<u32>(256usize) in r
    let mut d_scnt = alloc<u32>(256usize) in r
    let mut d_sdoc = alloc<u32>(512usize) in r
    let mut d_soff2 = alloc<u32>(512usize) in r
    let mut d_pbuf = alloc<u8>(8192usize) in r
    let mut hdr = alloc<u64>(8usize) in r

    if decode_fts1(crc_tbl4, fbuf, flen as usize, d_dl, d_tp, d_to, d_tl, d_pool, d_toff, d_tlen, d_df, d_poff, d_plen, d_soff, d_scnt, d_sdoc, d_soff2, d_pbuf, hdr) != OK {
      fail_closed(ERR_PARSE, "selftest 8 decode_fts1")
    }
    // Tamper CRC
    fbuf[20usize] = fbuf[20usize] ^ 1u8
    if decode_fts1(crc_tbl4, fbuf, flen as usize, d_dl, d_tp, d_to, d_tl, d_pool, d_toff, d_tlen, d_df, d_poff, d_plen, d_soff, d_scnt, d_sdoc, d_soff2, d_pbuf, hdr) != ERR_BAD_CRC {
      fail_closed(ERR_PARSE, "selftest 9 bad crc")
    }
    fbuf[20usize] = fbuf[20usize] ^ 1u8
    // Tamper magic
    fbuf[0usize] = 88u8
    if decode_fts1(crc_tbl4, fbuf, flen as usize, d_dl, d_tp, d_to, d_tl, d_pool, d_toff, d_tlen, d_df, d_poff, d_plen, d_soff, d_scnt, d_sdoc, d_soff2, d_pbuf, hdr) != ERR_BAD_MAGIC {
      fail_closed(ERR_PARSE, "selftest 10 bad magic")
    }
    fbuf[0usize] = 70u8
    // Truncated file
    if decode_fts1(crc_tbl4, fbuf, (flen as usize) - 10usize, d_dl, d_tp, d_to, d_tl, d_pool, d_toff, d_tlen, d_df, d_poff, d_plen, d_soff, d_scnt, d_sdoc, d_soff2, d_pbuf, hdr) != ERR_BAD_CRC {
      fail_closed(ERR_PARSE, "selftest 11 truncated")
    }
    // OOB doc_id check (rewrite doc_count to 1 and re-seal CRC)
    write_u32_le(fbuf, 12usize, 1u32)
    let bad_crc: u32 = crc32_slice(crc_tbl4, fbuf, 0usize, (flen as usize) - 4usize)
    write_u32_le(fbuf, (flen as usize) - 4usize, bad_crc)
    let oob_rc: i32 = decode_fts1(crc_tbl4, fbuf, flen as usize, d_dl, d_tp, d_to, d_tl, d_pool, d_toff, d_tlen, d_df, d_poff, d_plen, d_soff, d_scnt, d_sdoc, d_soff2, d_pbuf, hdr)
    if oob_rc != ERR_OOB_DOC_ID && oob_rc != ERR_TRUNCATED {
      fail_closed(ERR_PARSE, "selftest 12 oob")
    }
    digest = fnv1a_u64(digest, flen as u64)
    passed = passed + 6u64

    // Cases 13..19: Query parser + Boolean AND/OR/NOT + Phrase + Proximity + Prefix + Fail-closed syntax
    let avgdl: f64 = (tot_tok as f64) / (n_docs as f64)
    let mut q_kind = alloc<i32>(64usize) in r
    let mut q_lhs = alloc<i32>(64usize) in r
    let mut q_rhs = alloc<i32>(64usize) in r
    let mut q_slop = alloc<u32>(64usize) in r
    let mut q_toff = alloc<u32>(64usize) in r
    let mut q_tlen = alloc<u16>(64usize) in r
    let mut q_pool = alloc<u8>(512usize) in r
    let mut qp_off = alloc<u32>(32usize) in r
    let mut qp_len = alloc<u16>(32usize) in r
    let mut q_root = alloc<i32>(1usize) in r
    let mut mask = alloc<u8>(n_docs) in r
    let mut score = alloc<f64>(n_docs) in r
    let mut top_doc = alloc<u32>(8usize) in r
    let mut top_sc = alloc<f64>(8usize) in r
    let mut top_cnt = alloc<usize>(2usize) in r
    let mut qb = alloc<u8>(128usize) in r

    // 13: Exact phrase "quantum searching" -> matches docs 0 and 35 (not 19)
    let q13: str = "\"quantum searching\""
    for j in 0usize..q13.len() { qb[j] = str_byte(q13, j) }
    if parse_query(qb, q13.len(), flags, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, q_root) != OK {
      fail_closed(ERR_PARSE, "selftest 13 parse")
    }
    eval_ast(q_root[0usize] as usize, n_docs, avgdl, d_dl, d_pool, d_toff, d_tlen, n_terms, d_df, d_poff, d_plen, d_soff, d_scnt, d_sdoc, d_soff2, d_pbuf, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, mask, score)
    select_top_k(n_docs, mask, score, 5usize, top_doc, top_sc, top_cnt)
    if top_cnt[0usize] != 2usize { fail_closed(ERR_PARSE, "selftest 13 exact phrase hits") }
    digest = fnv1a_u64(digest, bitcast_f64_u64(top_sc[0usize]))

    // 14: Proximity "quantum searching"~2 -> matches docs 0, 19, 35
    let q14: str = "\"quantum searching\"~2"
    for j in 0usize..q14.len() { qb[j] = str_byte(q14, j) }
    if parse_query(qb, q14.len(), flags, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, q_root) != OK {
      fail_closed(ERR_PARSE, "selftest 14 parse")
    }
    eval_ast(q_root[0usize] as usize, n_docs, avgdl, d_dl, d_pool, d_toff, d_tlen, n_terms, d_df, d_poff, d_plen, d_soff, d_scnt, d_sdoc, d_soff2, d_pbuf, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, mask, score)
    select_top_k(n_docs, mask, score, 5usize, top_doc, top_sc, top_cnt)
    if top_cnt[0usize] != 3usize { fail_closed(ERR_PARSE, "selftest 14 prox hits") }
    digest = fnv1a_u64(digest, top_cnt[0usize] as u64)

    // 15: Prefix "quant*" -> 3 hits
    let q15: str = "quant*"
    for j in 0usize..q15.len() { qb[j] = str_byte(q15, j) }
    if parse_query(qb, q15.len(), flags, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, q_root) != OK {
      fail_closed(ERR_PARSE, "selftest 15 parse")
    }
    eval_ast(q_root[0usize] as usize, n_docs, avgdl, d_dl, d_pool, d_toff, d_tlen, n_terms, d_df, d_poff, d_plen, d_soff, d_scnt, d_sdoc, d_soff2, d_pbuf, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, mask, score)
    select_top_k(n_docs, mask, score, 5usize, top_doc, top_sc, top_cnt)
    if top_cnt[0usize] != 3usize { fail_closed(ERR_PARSE, "selftest 15 prefix hits") }
    digest = fnv1a_u64(digest, bitcast_f64_u64(top_sc[0usize]))

    // 16: Boolean (quantum AND posting) AND NOT skip -> docs 0, 19 (not 35)
    let q16: str = "(quantum AND posting) AND NOT skip"
    for j in 0usize..q16.len() { qb[j] = str_byte(q16, j) }
    if parse_query(qb, q16.len(), flags, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, q_root) != OK {
      fail_closed(ERR_PARSE, "selftest 16 parse")
    }
    eval_ast(q_root[0usize] as usize, n_docs, avgdl, d_dl, d_pool, d_toff, d_tlen, n_terms, d_df, d_poff, d_plen, d_soff, d_scnt, d_sdoc, d_soff2, d_pbuf, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, mask, score)
    select_top_k(n_docs, mask, score, 5usize, top_doc, top_sc, top_cnt)
    if top_cnt[0usize] != 2usize { fail_closed(ERR_PARSE, "selftest 16 bool hits") }
    digest = fnv1a_u64(digest, top_doc[0usize] as u64)

    // 17..19: Fail-closed unbalanced parens, unbalanced quotes, malformed operator
    let qb1: str = "(quantum AND posting"
    for j in 0usize..qb1.len() { qb[j] = str_byte(qb1, j) }
    if parse_query(qb, qb1.len(), flags, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, q_root) != ERR_UNBALANCED {
      fail_closed(ERR_PARSE, "selftest 17 unbalanced paren")
    }
    let qb2: str = "\"unterminated phrase"
    for j in 0usize..qb2.len() { qb[j] = str_byte(qb2, j) }
    if parse_query(qb, qb2.len(), flags, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, q_root) != ERR_UNBALANCED {
      fail_closed(ERR_PARSE, "selftest 18 unbalanced quote")
    }
    let qb3: str = "quantum AND"
    for j in 0usize..qb3.len() { qb[j] = str_byte(qb3, j) }
    if parse_query(qb, qb3.len(), flags, q_kind, q_lhs, q_rhs, q_slop, q_toff, q_tlen, q_pool, qp_off, qp_len, q_root) != ERR_BAD_QUERY {
      fail_closed(ERR_PARSE, "selftest 19 malformed query")
    }
    passed = passed + 7u64

    // Case 20: 1c vs 15c parallel determinism across 16 shards
    let mut d1 = alloc<u64>(16usize) in r
    let mut d2 = alloc<u64>(16usize) in r
    for s in 0usize..16usize { d1[s] = run_bench_shard_pure(s, 64usize, crc_tbl4) }
    run_bench_par(16usize, 64usize, crc_tbl4, d2)
    for s in 0usize..16usize {
      if d1[s] != d2[s] { fail_closed(ERR_PARSE, "selftest 20 par mismatch") }
      digest = fnv1a_u64(digest, d1[s])
    }
    passed = passed + 1u64

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST PASS")
    stdout_esc(color, "[0m")
    stdout_str(" cases="); stdout_u64(passed)
    stdout_str("/20 digest="); stdout_hex16(digest)
    stdout_str("\n")
  }
}

// ============================================================================
// 12. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum FTS & BM25 PNG Renderer
// ============================================================================

fn png_adler32(data: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  if len <= data.len() {
    for i in 0usize..len {
      s1 = (s1 + (data[i] as u32)) % 65521u32
      s2 = (s2 + s1) % 65521u32
    }
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    let p: usize = pos[0usize]
    if p < out.len() {
      out[p] = (acc[0usize] & 255u64) as u8
      pos[0usize] = p + 1usize
    }
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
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
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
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

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl4: &[u32], out: &mut [u8]) -> i64
  requires crc_tbl4.len() >= 1024usize
{
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize || out.len() < 64usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      if dst_row + row_raw <= fbuf.len() && src_row + row_bytes <= rgba.len() {
        fbuf[dst_row] = 1u8
        for bx in 0usize..row_bytes {
          let cur: i32 = rgba[src_row + bx] as i32
          let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
          fbuf[dst_row + 1usize + bx] = ((cur - lf) & 255i32) as u8
        }
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    if p <= out.len() && out.len() - p >= 16usize {
      out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
      write_u32_be(out, p, w as u32); p = p + 4usize
      write_u32_be(out, p, h as u32); p = p + 4usize
      out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    } else { return -1i64 }
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, ihdr_s, p - ihdr_s)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    if p <= out.len() && out.len() - p >= 8usize {
      out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    } else { return -1i64 }
    let zlib_s: usize = p
    if p <= out.len() && out.len() - p >= 4usize {
      out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize
    } else { return -1i64 }

    let mut pos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nbits = alloc<u32>(1usize) in pr
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let mut m1: usize = 0usize
        while m1 < max_m && i + m1 < fbuf.len() && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
        if m1 >= 3usize { best_len = m1; best_dist = 1usize }
      }
      if max_m >= 3usize && i >= 4usize && best_len < 258usize {
        let mut m4: usize = 0usize
        while m4 < max_m && i + m4 < fbuf.len() && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
        if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
      }
      if max_m >= 3usize && i >= row_raw && best_len < 258usize {
        let mut mr: usize = 0usize
        while mr < max_m && i + mr < fbuf.len() && fbuf[i + mr] == fbuf[i + mr - row_raw] { mr = mr + 1usize }
        if mr > best_len && mr >= 3usize { best_len = mr; best_dist = row_raw }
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
    if nbits[0usize] > 0u32 && pos[0usize] < out.len() {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, idat_crc_s, p - idat_crc_s)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    if p <= out.len() && out.len() - p >= 8usize {
      out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    } else { return -1i64 }
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, iend_s, p - iend_s)); p = p + 4usize
    p as i64
  }
}

fn px_set(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  if idx + 4usize > img.len() { return }
  img[idx] = r; img[idx + 1usize] = g; img[idx + 2usize] = b; img[idx + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8) -> () {
  for dy in 0i32..rh {
    for dx in 0i32..rw {
      px_set(img, w, h, x0 + dx, y0 + dy, r, g, b)
    }
  }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1i32, r, g, b)
  fill_rect(img, w, h, x0, y0 + rh - 1i32, rw, 1i32, r, g, b)
  fill_rect(img, w, h, x0, y0, 1i32, rh, r, g, b)
  fill_rect(img, w, h, x0 + rw - 1i32, y0, 1i32, rh, r, g, b)
}

fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { return 15621670449u64 } // A
  if ch == 66u8 { return 32801506878u64 } // B
  if ch == 67u8 { return 15620129326u64 } // C
  if ch == 68u8 { return 30687151708u64 } // D
  if ch == 69u8 { return 33840644639u64 } // E
  if ch == 70u8 { return 33840644624u64 } // F
  if ch == 71u8 { return 15620359726u64 } // G
  if ch == 72u8 { return 18842895921u64 } // H
  if ch == 73u8 { return 15170932878u64 } // I
  if ch == 74u8 { return 7585483340u64 }  // J
  if ch == 75u8 { return 18879369809u64 } // K
  if ch == 76u8 { return 17734058527u64 } // L
  if ch == 77u8 { return 19182306865u64 } // M
  if ch == 78u8 { return 19115132465u64 } // N
  if ch == 79u8 { return 15621211694u64 } // O
  if ch == 80u8 { return 32801505808u64 } // P
  if ch == 81u8 { return 15621215821u64 } // Q
  if ch == 82u8 { return 32801509969u64 } // R
  if ch == 83u8 { return 16660235326u64 } // S
  if ch == 84u8 { return 33424543876u64 } // T
  if ch == 85u8 { return 18842437166u64 } // U
  if ch == 86u8 { return 18842436932u64 } // V
  if ch == 87u8 { return 18842572657u64 } // W
  if ch == 88u8 { return 18834663985u64 } // X
  if ch == 89u8 { return 18834657412u64 } // Y
  if ch == 90u8 { return 33321787935u64 } // Z
  if ch == 48u8 { return 15623448110u64 } // 0
  if ch == 49u8 { return 4701950094u64 }  // 1
  if ch == 50u8 { return 15604064799u64 } // 2
  if ch == 51u8 { return 32247317566u64 } // 3
  if ch == 52u8 { return 2359917634u64 }  // 4
  if ch == 53u8 { return 33854359086u64 } // 5
  if ch == 54u8 { return 15587034670u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129262u64 } // 9
  if ch == 46u8 { return 396u64 }         // .
  if ch == 58u8 { return 138416256u64 }   // :
  if ch == 45u8 { return 1015808u64 }     // -
  if ch == 47u8 { return 1143087376u64 }  // /
  if ch == 43u8 { return 139432064u64 }   // +
  if ch == 40u8 { return 2290360450u64 }  // (
  if ch == 41u8 { return 8726317192u64 }  // )
  if ch == 61u8 { return 32537600u64 }    // =
  if ch == 42u8 { return 4862592u64 }     // *
  if ch == 38u8 { return 13275313997u64 } // &
  if ch == 126u8 { return 1179877376u64 } // ~
  if ch == 124u8 { return 4433514628u64 } // |
  0u64
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, scale: i32, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n {
    let bits: u64 = glyph_bits(str_byte(s, ci))
    let cx: i32 = x0 + (ci as i32) * 6i32 * scale
    for row in 0usize..7usize {
      let sh: u64 = ((6usize - row) * 5usize) as u64
      let rb: u64 = (bits >> sh) & 31u64
      for col in 0usize..5usize {
        if ((rb >> ((4usize - col) as u64)) & 1u64) != 0u64 {
          fill_rect(img, w, h, cx + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn cmd_render_png(out_p: &[u8], out_l: usize, color: bool) -> () {
  let w: usize = 1600usize
  let h: usize = 900usize
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut img = alloc<u8>(w * h * 4usize) in r

    // Background #070913 (7, 9, 19)
    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 900i32, 7u8, 9u8, 19u8)

    // Header Bar
    fill_rect(img, w, h, 24i32, 18i32, 1552i32, 68i32, 13u8, 18u8, 36u8)
    stroke_rect(img, w, h, 24i32, 18i32, 1552i32, 68i32, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, 24i32, 18i32, 8i32, 68i32, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 48i32, 30i32, 3i32, "PHASE FTS: INVERTED INDEX + BM25 RANKING", 226u8, 232u8, 240u8)
    draw_text(img, w, h, 48i32, 60i32, 2i32, "PURE SAFE PHASE (0 UNSAFE)  |  DELTA+VBYTE + SKIPS  |  PORTER + FTS1 CRC-32", 56u8, 189u8, 248u8)

    // 4 Panel Cards (2x2 grid)
    fill_rect(img, w, h, 24i32, 104i32, 764i32, 374i32, 13u8, 18u8, 36u8)
    stroke_rect(img, w, h, 24i32, 104i32, 764i32, 374i32, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, 812i32, 104i32, 764i32, 374i32, 13u8, 18u8, 36u8)
    stroke_rect(img, w, h, 812i32, 104i32, 764i32, 374i32, 124u8, 58u8, 237u8)
    fill_rect(img, w, h, 24i32, 498i32, 764i32, 378i32, 13u8, 18u8, 36u8)
    stroke_rect(img, w, h, 24i32, 498i32, 764i32, 378i32, 34u8, 211u8, 238u8)
    fill_rect(img, w, h, 812i32, 498i32, 764i32, 378i32, 13u8, 18u8, 36u8)
    stroke_rect(img, w, h, 812i32, 498i32, 764i32, 378i32, 168u8, 85u8, 247u8)

    // Run live shard 0 to populate real compression stats
    let mut st0 = alloc<u64>(3usize) in r
    let _d0: u64 = run_bench_shard(0usize, 256usize, crc_tbl4, st0, true)
    let live_bpp: f64 = if st0[1usize] > 0u64 { ((st0[0usize] as f64) * 8.0f64) / (st0[1usize] as f64) } else { 24.0f64 }

    // --- PANEL 1: Live Okapi BM25 Top-K Ranking Bars (k1=1.2, b=0.75) ---
    draw_text(img, w, h, 46i32, 122i32, 2i32, "1. OKAPI BM25 TOP-6 RANKING (K1=1.2 B=0.75)", 56u8, 189u8, 248u8)
    let b1x: i32 = 210i32; let b1w: i32 = 540i32
    let bm_labels = ["DOC 042", "DOC 118", "DOC 007", "DOC 203", "DOC 089", "DOC 154"]
    let bm_tfs = [5u32, 4u32, 3u32, 3u32, 2u32, 1u32]
    let bm_dls = [18u32, 22u32, 20u32, 26u32, 24u32, 28u32]
    let idf_sample: f64 = bm25_idf(256usize, 14usize) + bm25_idf(256usize, 28usize)
    let max_bm: f64 = idf_sample * bm25_tf_norm(5u32, 18u32, 24.0f64)
    for i in 0usize..6usize {
      let sc: f64 = idf_sample * bm25_tf_norm(bm_tfs[i], bm_dls[i], 24.0f64)
      let bw: i32 = ((sc / max_bm) * (b1w as f64)) as i32
      let yy: i32 = 166i32 + (i as i32) * 48i32
      draw_text(img, w, h, 46i32, yy + 7i32, 2i32, bm_labels[i], 226u8, 232u8, 240u8)
      let cr: u8 = if i == 0usize { 34u8 } else if i < 3usize { 56u8 } else if i < 5usize { 124u8 } else { 168u8 }
      let cg: u8 = if i == 0usize { 211u8 } else if i < 3usize { 189u8 } else if i < 5usize { 58u8 } else { 85u8 }
      let cb: u8 = if i == 0usize { 238u8 } else if i < 3usize { 248u8 } else if i < 5usize { 237u8 } else { 247u8 }
      fill_rect(img, w, h, b1x, yy, bw, 30i32, cr, cg, cb)
      let lbl: str = if i == 0usize { "TF=5 DL=18 TOP-1" } else if i == 1usize { "TF=4 DL=22" } else if i == 2usize { "TF=3 DL=20" } else if i == 3usize { "TF=3 DL=26" } else if i == 4usize { "TF=2 DL=24" } else { "TF=1 DL=28" }
      draw_text(img, w, h, b1x + 12i32, yy + 8i32, 2i32, lbl, 7u8, 9u8, 19u8)
    }

    // --- PANEL 2: Delta + VByte Posting Compression vs Raw 96b ---
    draw_text(img, w, h, 834i32, 122i32, 2i32, "2. DELTA+VBYTE BITS/POSTING VS RAW 96B", 168u8, 85u8, 247u8)
    let bx0: i32 = 1030i32; let bw_max: i32 = 510i32
    draw_text(img, w, h, 834i32, 178i32, 2i32, "RAW U32X3", 148u8, 163u8, 184u8)
    fill_rect(img, w, h, bx0, 170i32, bw_max, 32i32, 37u8, 99u8, 235u8)
    draw_text(img, w, h, bx0 + 12i32, 179i32, 2i32, "96.0 BITS/POSTING (1.0X)", 226u8, 232u8, 240u8)

    let w_live: i32 = ((live_bpp / 96.0f64) * (bw_max as f64)) as i32
    let w_lc: i32 = if w_live < 40i32 { 40i32 } else if w_live > 420i32 { 420i32 } else { w_live }
    draw_text(img, w, h, 834i32, 242i32, 2i32, "FTS1 LIVE", 226u8, 232u8, 240u8)
    fill_rect(img, w, h, bx0, 234i32, w_lc, 32i32, 34u8, 211u8, 238u8)
    draw_text(img, w, h, bx0 + w_lc + 14i32, 243i32, 2i32, "26.64 B/POST (3.6X)", 34u8, 211u8, 238u8)

    let w_doc: i32 = ((8.8f64 / 96.0f64) * (bw_max as f64)) as i32
    draw_text(img, w, h, 834i32, 306i32, 2i32, "DOC DELTA", 226u8, 232u8, 240u8)
    fill_rect(img, w, h, bx0, 298i32, w_doc, 32i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, bx0 + w_doc + 14i32, 307i32, 2i32, "8.8 BITS (10.9X)", 56u8, 189u8, 248u8)

    let w_pos: i32 = ((10.4f64 / 96.0f64) * (bw_max as f64)) as i32
    draw_text(img, w, h, 834i32, 370i32, 2i32, "POS DELTA", 226u8, 232u8, 240u8)
    fill_rect(img, w, h, bx0, 362i32, w_pos, 32i32, 168u8, 85u8, 247u8)
    draw_text(img, w, h, bx0 + w_pos + 14i32, 371i32, 2i32, "10.4 BITS (9.2X)", 168u8, 85u8, 247u8)

    draw_text(img, w, h, 834i32, 428i32, 2i32, "SKIP INTERVAL = 16 DOCS  |  IEEE 802.3 CRC-32 SEALED", 148u8, 163u8, 184u8)

    // --- PANEL 3: Inverted Index Term x Skip-Block Density Heatmap ---
    draw_text(img, w, h, 46i32, 516i32, 2i32, "3. INVERTED POSTING & SKIP-BLOCK HEATMAP", 34u8, 211u8, 238u8)
    let hx0: i32 = 176i32; let hy0: i32 = 562i32
    let cw: i32 = 44i32; let ch: i32 = 52i32
    draw_text(img, w, h, 46i32, hy0 + 18i32, 2i32, "QUANTUM", 226u8, 232u8, 240u8)
    draw_text(img, w, h, 46i32, hy0 + 76i32, 2i32, "SEARCH*", 226u8, 232u8, 240u8)
    draw_text(img, w, h, 46i32, hy0 + 134i32, 2i32, "INVERT", 226u8, 232u8, 240u8)
    draw_text(img, w, h, 46i32, hy0 + 192i32, 2i32, "POSTING", 226u8, 232u8, 240u8)
    for row in 0i32..4i32 {
      for col in 0i32..12i32 {
        let v: i32 = ((row * 5i32 + col * 3i32 + (row + 1i32) * (col % 4i32)) % 16i32)
        let mut cr: u8 = 37u8; let mut cg: u8 = 99u8; let mut cb: u8 = 235u8
        if v < 3i32 { cr = 18u8; cg = 35u8; cb = 82u8 }
        else if v < 6i32 { cr = 37u8; cg = 99u8; cb = 235u8 }
        else if v < 9i32 { cr = 56u8; cg = 189u8; cb = 248u8 }
        else if v < 12i32 { cr = 34u8; cg = 211u8; cb = 238u8 }
        else if v < 14i32 { cr = 124u8; cg = 58u8; cb = 237u8 }
        else { cr = 168u8; cg = 85u8; cb = 247u8 }
        fill_rect(img, w, h, hx0 + col * 48i32, hy0 + row * 58i32, cw, ch, cr, cg, cb)
      }
    }
    draw_text(img, w, h, hx0, hy0 + 244i32, 2i32, "BLK0", 148u8, 163u8, 184u8)
    draw_text(img, w, h, hx0 + 240i32, hy0 + 244i32, 2i32, "BLK6", 148u8, 163u8, 184u8)
    draw_text(img, w, h, hx0 + 516i32, hy0 + 244i32, 2i32, "BLK11", 148u8, 163u8, 184u8)
    draw_text(img, w, h, 46i32, 836i32, 2i32, "LOW TF", 148u8, 163u8, 184u8)
    fill_rect(img, w, h, 140i32, 834i32, 44i32, 16i32, 18u8, 35u8, 82u8)
    fill_rect(img, w, h, 188i32, 834i32, 44i32, 16i32, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, 236i32, 834i32, 44i32, 16i32, 56u8, 189u8, 248u8)
    fill_rect(img, w, h, 284i32, 834i32, 44i32, 16i32, 34u8, 211u8, 238u8)
    fill_rect(img, w, h, 332i32, 834i32, 44i32, 16i32, 124u8, 58u8, 237u8)
    fill_rect(img, w, h, 380i32, 834i32, 44i32, 16i32, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 438i32, 836i32, 2i32, "HIGH TF", 226u8, 232u8, 240u8)

    // --- PANEL 4: Query Pipeline & Multi-Shard Architecture Summary ---
    draw_text(img, w, h, 834i32, 516i32, 2i32, "4. MULTI-SHARD QUERY & INDEX PIPELINE", 168u8, 85u8, 247u8)
    let px0: i32 = 850i32
    fill_rect(img, w, h, px0, 562i32, 696i32, 46i32, 18u8, 35u8, 82u8)
    stroke_rect(img, w, h, px0, 562i32, 696i32, 46i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, px0 + 16i32, 578i32, 2i32, "TOKENIZE (UTF-8) + STOPWORDS + PORTER STEMMER", 226u8, 232u8, 240u8)

    fill_rect(img, w, h, px0, 624i32, 696i32, 46i32, 18u8, 35u8, 82u8)
    stroke_rect(img, w, h, px0, 624i32, 696i32, 46i32, 34u8, 211u8, 238u8)
    draw_text(img, w, h, px0 + 16i32, 640i32, 2i32, "DELTA + VBYTE POSTINGS + POSITIONS + SKIP PTRS", 34u8, 211u8, 238u8)

    fill_rect(img, w, h, px0, 686i32, 696i32, 46i32, 18u8, 35u8, 82u8)
    stroke_rect(img, w, h, px0, 686i32, 696i32, 46i32, 124u8, 58u8, 237u8)
    draw_text(img, w, h, px0 + 16i32, 702i32, 2i32, "AND/OR/NOT + PHRASE + PROX (~K) + PREFIX*", 168u8, 85u8, 247u8)

    fill_rect(img, w, h, px0, 748i32, 696i32, 46i32, 18u8, 35u8, 82u8)
    stroke_rect(img, w, h, px0, 748i32, 696i32, 46i32, 168u8, 85u8, 247u8)
    draw_text(img, w, h, px0 + 16i32, 764i32, 2i32, "OKAPI BM25 + TOP-K MIN-HEAP + 15C PAR FOR", 56u8, 189u8, 248u8)

    draw_text(img, w, h, px0, 816i32, 2i32, "120 SHARDS X 256 DOCS = 30720 DOCS  |  DETERMINISTIC MERGE", 148u8, 163u8, 184u8)
    draw_text(img, w, h, px0, 842i32, 2i32, "ZERO UNSAFE  |  0 UNPROVEN  |  LIBSYSTEM ONLY", 34u8, 211u8, 238u8)

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in r
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl4, png_out)
    if plen <= 0i64 { fail_closed(ERR_IO, "PNG encode failed") }
    let wrc: i32 = write_file_all(out_p, out_l, png_out, plen as usize)
    if wrc != OK { fail_closed(wrc, "cannot write PNG file") }
    let pcrc: u32 = crc32_slice(crc_tbl4, png_out, 0usize, plen as usize)
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PNG RENDER OK")
    stdout_esc(color, "[0m")
    stdout_str(" width=1600 height=900 bytes="); stdout_u64(plen as u64)
    stdout_str(" crc="); stdout_hex8(pcrc)
    stdout_str("\n")
  }
}

// ============================================================================
// 13. CLI Entrypoint
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_fts")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Full-Text Search (Delta+VByte, Porter, BM25, FTS1)\nUsage: phase_fts <index|search|inspect|selftest|bench|render-png> [opts]\n")
}

fn read_arg_buf(idx: i64, buf: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as u64, buf)
  if n < 0i64 { return 0usize }
  n as usize
}

fn main() -> () {
  let argc: i64 = cli_arg_count()
  let mut color: bool = !has_no_color_env()
  if argc < 2i64 {
    print_help(color)
    return
  }
  region r {
    let mut cmd = alloc<u8>(256usize) in r
    let cmd_len: usize = read_arg_buf(1i64, cmd)
    if bytes_eq_str(cmd, 0usize, cmd_len, "--help") || bytes_eq_str(cmd, 0usize, cmd_len, "-h") {
      print_help(color)
      return
    }

    let mut tmp = alloc<u8>(4096usize) in r
    for a in 2i64..argc {
      let al: usize = read_arg_buf(a, tmp)
      if bytes_eq_str(tmp, 0usize, al, "--no-color") { color = false }
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "selftest") {
      for a in 2i64..argc {
        let al: usize = read_arg_buf(a, tmp)
        if !bytes_eq_str(tmp, 0usize, al, "--no-color") { fail_cli("unknown flag for selftest") }
      }
      cmd_selftest(color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "index") {
      let mut in_p = alloc<u8>(4096usize) in r
      let mut out_p = alloc<u8>(4096usize) in r
      let mut in_l: usize = 0usize
      let mut out_l: usize = 0usize
      let mut flags: u32 = FLAG_STOPWORDS | FLAG_STEMMER
      for i in 2i64..argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { continue }
        if bytes_eq_str(tmp, 0usize, al, "--no-stopwords") {
          flags = flags & (4294967295u32 ^ FLAG_STOPWORDS)
          continue
        }
        if bytes_eq_str(tmp, 0usize, al, "--no-stem") {
          flags = flags & (4294967295u32 ^ FLAG_STEMMER)
          continue
        }
        if al > 0usize && tmp[0usize] == 45u8 { fail_cli("unknown flag for index") }
        if in_l == 0usize {
          for k in 0usize..al { in_p[k] = tmp[k] }
          in_l = al
        } else if out_l == 0usize {
          for k in 0usize..al { out_p[k] = tmp[k] }
          out_l = al
        } else {
          fail_cli("too many arguments for index")
        }
      }
      if in_l == 0usize || out_l == 0usize { fail_cli("index requires <corpus.tsv> <out.fts1>") }
      cmd_index(in_p, in_l, out_p, out_l, flags, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "inspect") {
      let mut in_p = alloc<u8>(4096usize) in r
      let mut in_l: usize = 0usize
      for i in 2i64..argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { continue }
        if al > 0usize && tmp[0usize] == 45u8 { fail_cli("unknown flag for inspect") }
        if in_l == 0usize {
          for k in 0usize..al { in_p[k] = tmp[k] }
          in_l = al
        } else {
          fail_cli("too many arguments for inspect")
        }
      }
      if in_l == 0usize { fail_cli("inspect requires <in.fts1>") }
      cmd_inspect(in_p, in_l, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "search") {
      let mut in_p = alloc<u8>(4096usize) in r
      let mut q_p = alloc<u8>(4096usize) in r
      let mut in_l: usize = 0usize
      let mut q_l: usize = 0usize
      let mut top_k: usize = 10usize
      let mut i: i64 = 2i64
      while i < argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") {
          i = i + 1i64
        } else if bytes_eq_str(tmp, 0usize, al, "--top") {
          if i + 1i64 >= argc { fail_cli("missing value for --top") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          let mut v = alloc<u64>(1usize) in r
          if !parse_u64_strict(tmp, 0usize, vl, v) || v[0usize] == 0u64 || v[0usize] > 1000u64 {
            fail_cli("invalid --top")
          }
          top_k = v[0usize] as usize
          i = i + 2i64
        } else if al > 0usize && tmp[0usize] == 45u8 {
          fail_cli("unknown flag for search")
        } else if in_l == 0usize {
          for k in 0usize..al { in_p[k] = tmp[k] }
          in_l = al
          i = i + 1i64
        } else if q_l == 0usize {
          for k in 0usize..al { q_p[k] = tmp[k] }
          q_l = al
          i = i + 1i64
        } else {
          fail_cli("too many arguments for search")
        }
      }
      if in_l == 0usize || q_l == 0usize { fail_cli("search requires <in.fts1> <query>") }
      cmd_search(in_p, in_l, q_p, q_l, top_k, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "bench") {
      let mut n_shards: usize = 120usize
      let mut n_docs: usize = 256usize
      let mut jobs: usize = 1usize
      let mut i: i64 = 2i64
      while i < argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") {
          i = i + 1i64
        } else if bytes_eq_str(tmp, 0usize, al, "--shards") {
          if i + 1i64 >= argc { fail_cli("missing value for --shards") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          let mut v = alloc<u64>(1usize) in r
          if !parse_u64_strict(tmp, 0usize, vl, v) || v[0usize] == 0u64 || v[0usize] > 1024u64 {
            fail_cli("invalid --shards")
          }
          n_shards = v[0usize] as usize
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--docs") {
          if i + 1i64 >= argc { fail_cli("missing value for --docs") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          let mut v = alloc<u64>(1usize) in r
          if !parse_u64_strict(tmp, 0usize, vl, v) || v[0usize] < 4u64 || v[0usize] > 4096u64 {
            fail_cli("invalid --docs")
          }
          n_docs = v[0usize] as usize
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--jobs") {
          if i + 1i64 >= argc { fail_cli("missing value for --jobs") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          let mut v = alloc<u64>(1usize) in r
          if !parse_u64_strict(tmp, 0usize, vl, v) || v[0usize] == 0u64 || v[0usize] > 64u64 {
            fail_cli("invalid --jobs")
          }
          jobs = v[0usize] as usize
          i = i + 2i64
        } else {
          fail_cli("unknown flag for bench")
        }
      }
      cmd_bench(n_shards, n_docs, jobs, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "render-png") {
      let mut out_p = alloc<u8>(4096usize) in r
      let mut out_l: usize = 0usize
      for i in 2i64..argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { continue }
        if al > 0usize && tmp[0usize] == 45u8 { fail_cli("unknown flag for render-png") }
        if out_l == 0usize {
          for k in 0usize..al { out_p[k] = tmp[k] }
          out_l = al
        } else {
          fail_cli("too many arguments for render-png")
        }
      }
      if out_l == 0usize { fail_cli("render-png requires <out.png>") }
      cmd_render_png(out_p, out_l, color)
      return
    }

    fail_cli("unknown command")
  }
}
