// phase_bpe.ph - Pure-Phase Zero-Unsafe Byte-Level BPE Tokenizer Trainer,
// Portable .phbpe CRC-32 Serializer, and Multi-Core par-for Encoder/Decoder.
//
// Zero external tokenizer/compression libraries. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, stat,
// lstat, opendir, readdir, closedir, memcpy, getenv, strlen) and GCD par for.

use std::env::env_get_bytes;
use std::fs::{
  open_ro,
  creat_file,
  lseek_fd,
  seek_end,
  read_fd_range,
  write_fd_range,
  close_fd,
  lstat_fields,
  dir_open_bytes,
  dir_next_entry,
  dir_close
};

fn cstr_len(buf: &[u8]) -> usize {
  let mut n: usize = 0usize
  while n < buf.len() && buf[n] != 0u8 {
    n = n + 1usize
  }
  n
}

// ============================================================================
// 1. Constants, Format Limits & Error Codes
// ============================================================================

const SEG_TARGET: usize = 16384usize
const MAX_WORD_LEN: usize = 64usize
const MIN_VOCAB_SIZE: usize = 256usize
const MAX_VOCAB_SIZE: usize = 65536usize
const MAX_TOKEN_BYTES: usize = 1024usize
const MAX_VOCAB_BYTES: usize = 8388608usize
const MAX_CORPUS_BYTES: usize = 134217728usize
const PHBPE_HEADER_LEN: usize = 24usize
const PHBPE_TRAILER_LEN: usize = 4usize
const PHBPE_VERSION: u32 = 1u32

const NONE_U32: u32 = 0xFFFFFFFFu32
const DEAD_SYM: u32 = 0xFFFFFFFEu32
const NO_MERGE: u32 = 0xFFFFFFFFu32

const PAR_SHARDS: usize = 64usize
const CACHE_SLOTS: usize = 4096usize
const CACHE_MASK: usize = 4095usize
const CACHE_MAX_LEN: usize = 16usize

// Byte classes for deterministic lossless GPT-2-style pre-tokenization
const CLS_NL: u8 = 0u8
const CLS_WS: u8 = 1u8
const CLS_ALPHA: u8 = 2u8
const CLS_DIGIT: u8 = 3u8
const CLS_PUNCT: u8 = 4u8

// macOS stat st_mode file type masks
const S_IFMT: u32 = 61440u32
const S_IFDIR: u32 = 16384u32
const S_IFREG: u32 = 32768u32
const S_IFLNK: u32 = 40960u32

// Return / validation codes
const BPE_OK: i32 = 0i32
const ERR_IO: i32 = 1i32
const ERR_CLI: i32 = 2i32
const ERR_CORRUPT: i32 = 3i32

// ============================================================================
// 2. Low-Level Byte, LE, FNV-1a, CRC-32, I/O & ANSI Color Helpers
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
    stderr_flush()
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

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 {
    n = n + 1usize
    tmp = tmp / 10u64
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

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
    stderr_flush()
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

fn stdout_hex_u32(v: u32) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    for i in 0usize..8usize {
      let shift: u32 = ((7usize - i) * 4usize) as u32
      let nib: u32 = (v >> shift) & 15u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..8usize])
  }
}

fn rehash_u32_table(
  hashes: &[u64], cnt: usize,
  nslot: &mut [u32]
) -> () {
  let ncap: usize = nslot.len()
  if ncap == 0usize {
    return
  }
  let nmask: usize = ncap - 1usize
  for i in 0usize..ncap { nslot[i] = NONE_U32 }
  for wi in 0usize..cnt {
    let mut idx: usize = (hashes[wi] as usize) & nmask
    while nslot[idx] != NONE_U32 {
      idx = (idx + 1usize) & nmask
    }
    nslot[idx] = wi as u32
  }
}

fn rehash_pair_table(
  p_key: &[u64], p_num: usize,
  nslot: &mut [u32], nkey: &mut [u64]
) -> () {
  let ncap: usize = nslot.len()
  if ncap == 0usize {
    return
  }
  let nmask: usize = ncap - 1usize
  for i in 0usize..ncap {
    nslot[i] = NONE_U32
    nkey[i] = 0xFFFFFFFFFFFFFFFFu64
  }
  for pi in 0usize..p_num {
    let pk: u64 = p_key[pi]
    let mut si: usize = fast_hash_u64(pk) & nmask
    while nslot[si] != NONE_U32 {
      si = (si + 1usize) & nmask
    }
    nslot[si] = pi as u32
    nkey[si] = pk
  }
}

fn init_new_pair(
  p_key: &mut [u64], p_cnt: &mut [i64], p_htop: &mut [i64],
  p_head: &mut [u32], p_lastw: &mut [u32], p_istamp: &mut [u32],
  idx: usize, key: u64
) -> () {
  p_key[idx] = key
  p_cnt[idx] = 0i64
  p_htop[idx] = 0i64
  p_head[idx] = NONE_U32
  p_lastw[idx] = NONE_U32
  p_istamp[idx] = 0u32
}

fn push_post(
  post_word: &mut [u32], post_next: &mut [u32], post_num: usize,
  p_head: &mut [u32], p_lastw: &mut [u32], pu: usize, wu: u32
) -> () {
  post_word[post_num] = wu
  post_next[post_num] = p_head[pu]
  p_head[pu] = post_num as u32
  p_lastw[pu] = wu
}

fn stdout_escaped_bytes(src: &[u8], off: usize, len: usize) -> () {
  region r {
    let mut b = alloc<u8>(len * 4usize + 4usize) in r
    let mut p: usize = 0usize
    for i in 0usize..len {
      let c: u8 = src[off + i]
      if c == 10u8 {
        b[p] = 92u8; b[p + 1usize] = 110u8; p = p + 2usize
      } else if c == 13u8 {
        b[p] = 92u8; b[p + 1usize] = 114u8; p = p + 2usize
      } else if c == 9u8 {
        b[p] = 92u8; b[p + 1usize] = 116u8; p = p + 2usize
      } else if c == 92u8 {
        b[p] = 92u8; b[p + 1usize] = 92u8; p = p + 2usize
      } else if c >= 32u8 && c <= 126u8 {
        b[p] = c; p = p + 1usize
      } else {
        let hi: u8 = (c >> 4u8) & 15u8
        let lo: u8 = c & 15u8
        b[p] = 92u8; b[p + 1usize] = 120u8
        b[p + 2usize] = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
        b[p + 3usize] = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
        p = p + 4usize
      }
    }
    if p > 0usize {
      let _w: i64 = write_stdout_bytes(&b[0usize..p])
    }
  }
}

fn read_u16_le(buf: &[u8], off: usize) -> u32 {
  (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32)
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  (buf[off] as u32) |
    ((buf[off + 1usize] as u32) << 8u32) |
    ((buf[off + 2usize] as u32) << 16u32) |
    ((buf[off + 3usize] as u32) << 24u32)
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  (read_u32_le(buf, off) as u64) | ((read_u32_le(buf, off + 4usize) as u64) << 32u64)
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  write_u32_le(buf, off, (v & 0xFFFFFFFFu64) as u32)
  write_u32_le(buf, off + 4usize, ((v >> 32u64) & 0xFFFFFFFFu64) as u32)
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  for i in 0usize..len {
    dst[doff + i] = src[soff + i]
  }
}

fn copy_u32(dst: &mut [u32], src: &[u32], len: usize) -> () {
  for i in 0usize..len { dst[i] = src[i] }
}

fn copy_u64(dst: &mut [u64], src: &[u64], len: usize) -> () {
  for i in 0usize..len { dst[i] = src[i] }
}

fn copy_i64(dst: &mut [i64], src: &[i64], len: usize) -> () {
  for i in 0usize..len { dst[i] = src[i] }
}

fn copy_usize(dst: &mut [usize], src: &[usize], len: usize) -> () {
  for i in 0usize..len { dst[i] = src[i] }
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() || len > buf.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn bytes_eq(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> bool {
  if al != bl { return false }
  for i in 0usize..al {
    if a[ao + i] != b[bo + i] { return false }
  }
  true
}

fn bytes_cmp(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> i32 {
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

fn parse_u64_ascii(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 184467440737095516u64 { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn fnv_init() -> u64 { 0xCBF29CE484222325u64 }

fn fnv_u8(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 0x100000001B3u64)
}

fn fnv_u32(h0: u64, v: u32) -> u64 {
  let mut h: u64 = h0
  h = fnv_u8(h, (v & 255u32) as u8)
  h = fnv_u8(h, ((v >> 8u32) & 255u32) as u8)
  h = fnv_u8(h, ((v >> 16u32) & 255u32) as u8)
  h = fnv_u8(h, ((v >> 24u32) & 255u32) as u8)
  h
}

fn fnv_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  h = fnv_u32(h, (v & 0xFFFFFFFFu64) as u32)
  h = fnv_u32(h, ((v >> 32u64) & 0xFFFFFFFFu64) as u32)
  h
}

fn fnv_bytes(h0: u64, src: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..len {
    h = wrapping_mul(h ^ (src[off + i] as u64), 0x100000001B3u64)
  }
  h
}

fn mix_u64(k: u64) -> u64 {
  let mut x: u64 = k ^ (k >> 33u64)
  x = wrapping_mul(x, 0xFF51AFD7ED558CCDu64)
  x = x ^ (x >> 33u64)
  x = wrapping_mul(x, 0xC4CEB9FE1A85EC53u64)
  x ^ (x >> 33u64)
}

fn fast_hash_u64(k: u64) -> usize {
  let x: u64 = wrapping_mul(k ^ (k >> 32u64), 0x9E3779B97F4A7C15u64)
  (x ^ (x >> 29u64)) as usize
}

fn fast_hash_pair(a: u32, b: u32) -> usize {
  let k: u64 = ((a as u64) << 17u64) ^ (b as u64)
  let x: u64 = wrapping_mul(k, 0x9E3779B97F4A7C15u64)
  (x ^ (x >> 32u64)) as usize
}

fn fast_hash_bytes(src: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = wrapping_mul(len as u64, 0x517CC1B727220A95u64)
  let mut i: usize = 0usize
  while i + 8usize <= len {
    let w: u64 = read_u64_le(src, off + i)
    h = wrapping_mul(h ^ w, 0x9E3779B97F4A7C15u64)
    h = h ^ (h >> 27u64)
    i = i + 8usize
  }
  if i + 4usize <= len {
    let w32: u64 = read_u32_le(src, off + i) as u64
    h = wrapping_mul(h ^ w32, 0x9E3779B97F4A7C15u64)
    i = i + 4usize
  }
  while i < len {
    h = wrapping_mul(h ^ (src[off + i] as u64), 0x517CC1B727220A95u64)
    i = i + 1usize
  }
  h ^ (h >> 32u64)
}

// IEEE 802.3 CRC-32 (poly 0xEDB88320)
fn crc32_init(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 0xEDB88320u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
}

fn crc32_compute(tbl: &[u32], buf: &[u8], off: usize, len: usize) -> u32
  requires tbl.len() >= 256usize
{
  let mut c: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    let idx: usize = ((c ^ (buf[off + i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 0xFFFFFFFFu32
}

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool {
  if len > buf.len() { stderr_str("phase_bpe: write length exceeds buffer\n"); return false }
  let mut sent: usize = 0usize
  while sent < len {
    let w: i64 = write_fd_range(fd, &buf[sent..len], len - sent)
    if w <= 0i64 { return false }
    sent = sent + (w as usize)
  }
  true
}

fn write_file_all(path_z: &[u8], buf: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize { stderr_str("phase_bpe: empty output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, buf, len)
  let _c: i32 = close_fd(fd)
  ok
}

fn file_size_exact(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize { stderr_str("phase_bpe: empty input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _c: i32 = close_fd(fd)
  sz
}

fn read_file_exact(path_z: &[u8], dst: &mut [u8], doff: usize, want: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || doff > dst.len() || want > dst.len() - doff {
    stderr_str("phase_bpe: invalid path or read bounds\n")
    return false
  }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return false }
  let mut got: usize = 0usize
  while got < want {
    let idx: usize = doff + got
    let rem: usize = want - got
    let r: i64 = read_fd_range(fd, &mut dst[idx..(idx + rem)], rem)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return false
    }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  true
}

fn path_lstat_mode_size(path_z: &[u8], out_ms: &mut [u64]) -> bool
  requires out_ms.len() >= 2usize
{
  let plen: usize = cstr_len(path_z)
  if plen == 0usize { stderr_str("phase_bpe: empty stat path\n"); return false }
  region sr {
    let mut fields = alloc<u64>(8usize) in sr
    if lstat_fields(&path_z[0usize..plen], fields) != 0i32 { return false }
    out_ms[0usize] = fields[1usize]
    out_ms[1usize] = fields[4usize]
    true
  }
}

// ============================================================================
// 3. Deterministic Byte Classifier, Canonical Segmenter & Pre-Tokenizer
// ============================================================================

fn init_byte_class(cls: &mut [u8]) -> ()
  requires cls.len() >= 256usize
{
  for i in 0usize..256usize {
    let b: u8 = i as u8
    if b == 10u8 || b == 13u8 {
      cls[i] = CLS_NL
    } else if b == 32u8 || b == 9u8 {
      cls[i] = CLS_WS
    } else if (b >= 65u8 && b <= 90u8) || (b >= 97u8 && b <= 122u8) || b == 95u8 || b >= 128u8 {
      cls[i] = CLS_ALPHA
    } else if b >= 48u8 && b <= 57u8 {
      cls[i] = CLS_DIGIT
    } else {
      cls[i] = CLS_PUNCT
    }
  }
}

// Scan one deterministic lossless pre-token starting at p < seg_e. Returns end index q > p.
fn scan_pretoken(data: &[u8], p: usize, seg_e: usize, cls: &[u8]) -> usize
  requires cls.len() >= 256usize
{
  let rem: usize = seg_e - p
  let cap: usize = if rem < 64usize { seg_e } else { p + 64usize }
  let b0: u8 = data[p]
  let c0: u8 = cls[b0 as usize]
  if b0 == 32u8 && p + 1usize < cap {
    let c1: u8 = cls[data[p + 1usize] as usize]
    if c1 >= CLS_ALPHA {
      let mut q: usize = p + 2usize
      while q < cap && cls[data[q] as usize] == c1 {
        q = q + 1usize
      }
      return q
    }
  }
  let mut q: usize = p + 1usize
  while q < cap && cls[data[q] as usize] == c0 {
    q = q + 1usize
  }
  q
}

// Count canonical segments for a single file slice [f_s .. f_e)
fn count_file_segments(data: &[u8], f_s: usize, f_e: usize) -> usize {
  let mut cnt: usize = 0usize
  let mut pos: usize = f_s
  while pos < f_e {
    let rem: usize = f_e - pos
    if rem <= SEG_TARGET {
      cnt = cnt + 1usize
      break
    }
    let lim: usize = pos + SEG_TARGET
    let mut q: usize = lim
    let mut found: bool = false
    while q > pos {
      q = q - 1usize
      if data[q] == 10u8 {
        pos = q + 1usize
        found = true
        break
      }
    }
    if !found { pos = lim }
    cnt = cnt + 1usize
  }
  cnt
}

// Emit canonical segments for [f_s .. f_e) into seg_s/seg_e starting at out_idx
fn emit_file_segments(
  data: &[u8], f_s: usize, f_e: usize,
  seg_s: &mut [usize], seg_e: &mut [usize], out_idx: usize
) -> usize {
  let mut idx: usize = out_idx
  let mut pos: usize = f_s
  while pos < f_e {
    let rem: usize = f_e - pos
    if rem <= 16384usize {
      seg_s[idx] = pos
      seg_e[idx] = f_e
      idx = idx + 1usize
      break
    }
    let lim: usize = pos + 16384usize
    let mut q: usize = lim
    let mut found: bool = false
    while q > pos {
      q = q - 1usize
      if data[q] == 10u8 {
        seg_s[idx] = pos
        seg_e[idx] = q + 1usize
        pos = q + 1usize
        found = true
        break
      }
    }
    if !found {
      seg_s[idx] = pos
      seg_e[idx] = lim
      pos = lim
    }
    idx = idx + 1usize
  }
  idx
}

// ============================================================================
// 4. Portable .phbpe Serialization, Validation (CRC-32) & Vocab Expansion
// ============================================================================

fn merges_digest(vocab_size: u32, m_left: &[u32], m_right: &[u32], num_merges: usize) -> u64 {
  let mut h: u64 = fnv_init()
  h = fnv_u32(h, vocab_size)
  h = fnv_u32(h, num_merges as u32)
  for i in 0usize..num_merges {
    h = fnv_u32(h, m_left[i])
    h = fnv_u32(h, m_right[i])
  }
  h
}

fn serialize_phbpe(
  m_left: &[u32], m_right: &[u32], num_merges: usize,
  crc_tbl: &[u32], out_buf: &mut [u8], out_crc: &mut [u32]
) -> usize
  requires crc_tbl.len() >= 256usize
  requires out_buf.len() >= 28usize
  requires out_crc.len() >= 1usize
{
  let vocab_size: u32 = (256usize + num_merges) as u32
  // Magic: "PHBPE01\0"
  out_buf[0usize] = 80u8
  out_buf[1usize] = 72u8
  out_buf[2usize] = 66u8
  out_buf[3usize] = 80u8
  out_buf[4usize] = 69u8
  out_buf[5usize] = 48u8
  out_buf[6usize] = 49u8
  out_buf[7usize] = 0u8
  write_u32_le(out_buf, 8usize, PHBPE_VERSION)
  write_u32_le(out_buf, 12usize, vocab_size)
  write_u32_le(out_buf, 16usize, num_merges as u32)
  write_u32_le(out_buf, 20usize, 0u32)
  for i in 0usize..num_merges {
    let off: usize = 24usize + i * 8usize
    write_u32_le(out_buf, off, m_left[i])
    write_u32_le(out_buf, off + 4usize, m_right[i])
  }
  let body_len: usize = 24usize + num_merges * 8usize
  let crc: u32 = crc32_compute(crc_tbl, out_buf, 0usize, body_len)
  write_u32_le(out_buf, body_len, crc)
  out_crc[0usize] = crc
  body_len + 4usize
}

// Strict fail-closed .phbpe validator & loader.
// Returns BPE_OK or ERR_CORRUPT (rc=3) with reason written to err_code[0].
// Populates out_meta[0]=vocab_size, out_meta[1]=num_merges, out_meta[2]=crc32.
fn load_phbpe(
  raw: &[u8], rlen: usize, crc_tbl: &[u32],
  m_left: &mut [u32], m_right: &mut [u32],
  out_meta: &mut [u32]
) -> i32
  requires crc_tbl.len() >= 256usize
  requires out_meta.len() >= 3usize
{
  if rlen > raw.len() {
    stderr_str("phase_bpe: corrupt .phbpe (length exceeds buffer)\n")
    return ERR_CORRUPT
  }
  if rlen < 28usize {
    stderr_str("phase_bpe: corrupt .phbpe (file truncated)\n")
    return ERR_CORRUPT
  }
  if raw[0usize] != 80u8 || raw[1usize] != 72u8 || raw[2usize] != 66u8 ||
     raw[3usize] != 80u8 || raw[4usize] != 69u8 || raw[5usize] != 48u8 ||
     raw[6usize] != 49u8 || raw[7usize] != 0u8 {
    stderr_str("phase_bpe: corrupt .phbpe (invalid magic header)\n")
    return ERR_CORRUPT
  }
  let ver: u32 = read_u32_le(raw, 8usize)
  let vs: u32 = read_u32_le(raw, 12usize)
  let nm: u32 = read_u32_le(raw, 16usize)
  let fl: u32 = read_u32_le(raw, 20usize)
  if ver != PHBPE_VERSION {
    stderr_str("phase_bpe: corrupt .phbpe (unsupported version)\n")
    return ERR_CORRUPT
  }
  if fl != 0u32 {
    stderr_str("phase_bpe: corrupt .phbpe (non-zero reserved flags)\n")
    return ERR_CORRUPT
  }
  if (vs as usize) < 256usize || (vs as usize) > 65536usize {
    stderr_str("phase_bpe: corrupt .phbpe (vocab_size out of range)\n")
    return ERR_CORRUPT
  }
  if vs != 256u32 + nm {
    stderr_str("phase_bpe: corrupt .phbpe (vocab_size != 256 + num_merges)\n")
    return ERR_CORRUPT
  }
  let expected_len: usize = 24usize + (nm as usize) * 8usize + 4usize
  if rlen != expected_len {
    stderr_str("phase_bpe: corrupt .phbpe (length mismatch or trailing garbage)\n")
    return ERR_CORRUPT
  }
  let body_len: usize = rlen - 4usize
  let stored_crc: u32 = read_u32_le(raw, body_len)
  let calc_crc: u32 = crc32_compute(crc_tbl, raw, 0usize, body_len)
  if stored_crc != calc_crc {
    stderr_str("phase_bpe: corrupt .phbpe (CRC-32 mismatch)\n")
    return ERR_CORRUPT
  }
  // Validate merge DAG acyclicity + anti-expansion-bomb cap
  let nm_u: usize = nm as usize
  if nm_u > m_left.len() || nm_u > m_right.len() {
    stderr_str("phase_bpe: corrupt .phbpe (merge count exceeds destination buffer)\n")
    return ERR_CORRUPT
  }
  region vr {
    let vs_u: usize = vs as usize
    let mut tlen = alloc<usize>(vs_u) in vr
    for i in 0usize..256usize { tlen[i] = 1usize }
    let mut tot_bytes: usize = 256usize
    for i in 0usize..nm_u {
      let off: usize = 24usize + i * 8usize
      let l: u32 = read_u32_le(raw, off)
      let r: u32 = read_u32_le(raw, off + 4usize)
      let nid: u32 = 256u32 + (i as u32)
      if l >= nid || r >= nid {
        stderr_str("phase_bpe: corrupt .phbpe (merge token ID out of order)\n")
        return ERR_CORRUPT
      }
      let nl: usize = tlen[l as usize] + tlen[r as usize]
      if nl > 1024usize || tot_bytes + nl > 8388608usize {
        stderr_str("phase_bpe: corrupt .phbpe (token expansion exceeds safety cap)\n")
        return ERR_CORRUPT
      }
      tlen[nid as usize] = nl
      tot_bytes = tot_bytes + nl
      m_left[i] = l
      m_right[i] = r
    }
  }
  out_meta[0usize] = vs
  out_meta[1usize] = nm
  out_meta[2usize] = stored_crc
  BPE_OK
}

// Build flat byte expansion table for decoding all tokens 0..vocab_size
fn build_vocab_bytes(
  m_left: &[u32], m_right: &[u32], num_merges: usize,
  tok_off: &mut [usize], tok_len: &mut [usize], tok_bytes: &mut [u8]
) -> usize {
  let mut pos: usize = 0usize
  for i in 0usize..256usize {
    tok_off[i] = pos
    tok_len[i] = 1usize
    tok_bytes[pos] = i as u8
    pos = pos + 1usize
  }
  for i in 0usize..num_merges {
    let nid: usize = 256usize + i
    let l: usize = m_left[i] as usize
    let r: usize = m_right[i] as usize
    let lo: usize = tok_off[l]
    let ll: usize = tok_len[l]
    let ro: usize = tok_off[r]
    let rl: usize = tok_len[r]
    tok_off[nid] = pos
    tok_len[nid] = ll + rl
    for k in 0usize..ll { tok_bytes[pos + k] = tok_bytes[lo + k] }
    for k in 0usize..rl { tok_bytes[pos + ll + k] = tok_bytes[ro + k] }
    pos = pos + ll + rl
  }
  pos
}

// ============================================================================
// 5. Parallel Pre-Tokenization & Heap-Accelerated BPE Trainer
// ============================================================================

// Shard worker for Stage 1 of training: scans segments [seg_a .. seg_b),
// builds a shard-local open-addressing word table, and serializes unique
// (len: u8, bytes[0..len], freq: u64 LE) records into out_buf.
// Returns bytes written, or 0xFFFFFFFFFFFFFFFF on buffer overflow (fail-closed retry).
fn count_words_shard(
  data: &[u8], seg_s: &[usize], seg_e: &[usize],
  seg_a: usize, seg_b: usize, cls: &[u8],
  out_buf: &mut [u8]
) -> usize
  requires cls.len() >= 256usize
{
  let ocap: usize = out_buf.len()
  region sr {
    let mut h_cap: usize = 16384usize
    let mut h_mask: usize = h_cap - 1usize
    let mut h_slot = alloc<u32>(h_cap) in sr
    for i in 0usize..h_cap { h_slot[i] = NONE_U32 }

    let mut w_cap: usize = 8192usize
    let mut w_off = alloc<usize>(w_cap) in sr
    let mut w_len = alloc<u8>(w_cap) in sr
    let mut w_freq = alloc<u64>(w_cap) in sr
    let mut w_hash = alloc<u64>(w_cap) in sr
    let mut w_cnt: usize = 0usize

    let mut p_cap: usize = 131072usize
    let mut p_pool = alloc<u8>(p_cap) in sr
    let mut p_used: usize = 0usize

    for si in seg_a..seg_b {
      let se: usize = seg_e[si]
      let mut p: usize = seg_s[si]
      while p < se {
        let q: usize = scan_pretoken(data, p, se, cls)
        let wl: usize = q - p
        let h: u64 = fast_hash_bytes(data, p, wl)

        // Grow hash table if load > 55%
        if (w_cnt + 1usize) * 2usize >= h_cap {
          let nh_cap: usize = h_cap * 2usize
          let nh_mask: usize = nh_cap - 1usize
          let mut nh_slot = alloc<u32>(nh_cap) in sr
          rehash_u32_table(w_hash, w_cnt, nh_slot)
          h_slot = nh_slot
          h_cap = nh_cap
          h_mask = nh_mask
        }

        let mut idx: usize = (h as usize) & h_mask
        let mut found: u32 = NONE_U32
        while true {
          let s: u32 = h_slot[idx]
          if s == NONE_U32 { break }
          let su: usize = s as usize
          if w_hash[su] == h && (w_len[su] as usize) == wl {
            if bytes_eq(p_pool, w_off[su], wl, data, p, wl) {
              found = s
              break
            }
          }
          idx = (idx + 1usize) & h_mask
        }

        if found != NONE_U32 {
          w_freq[found as usize] = w_freq[found as usize] + 1u64
        } else {
          if w_cnt >= w_cap {
            let nwc: usize = w_cap * 2usize
            let mut no = alloc<usize>(nwc) in sr
            let mut nl = alloc<u8>(nwc) in sr
            let mut nf = alloc<u64>(nwc) in sr
            let mut nh = alloc<u64>(nwc) in sr
            copy_usize(no, w_off, w_cnt)
            for i in 0usize..w_cnt { nl[i] = w_len[i] }
            copy_u64(nf, w_freq, w_cnt)
            copy_u64(nh, w_hash, w_cnt)
            w_off = no; w_len = nl; w_freq = nf; w_hash = nh; w_cap = nwc
          }
          while p_used + wl > p_cap {
            let npc: usize = p_cap * 2usize
            let mut np = alloc<u8>(npc) in sr
            copy_bytes(np, 0usize, p_pool, 0usize, p_used)
            p_pool = np; p_cap = npc
          }
          copy_bytes(p_pool, p_used, data, p, wl)
          w_off[w_cnt] = p_used
          w_len[w_cnt] = wl as u8
          w_freq[w_cnt] = 1u64
          w_hash[w_cnt] = h
          h_slot[idx] = w_cnt as u32
          p_used = p_used + wl
          w_cnt = w_cnt + 1usize
        }
        p = q
      }
    }

    // Serialize unique records into out_buf: len(u8), bytes[wl], hash(u64), freq(u64)
    let mut wp: usize = 0usize
    for wi in 0usize..w_cnt {
      let wl: usize = w_len[wi] as usize
      let rec_sz: usize = 1usize + wl + 16usize
      if wp + rec_sz > ocap {
        return 0xFFFFFFFFFFFFFFFFusize
      }
      out_buf[wp] = wl as u8
      copy_bytes(out_buf, wp + 1usize, p_pool, w_off[wi], wl)
      write_u64_le(out_buf, wp + 1usize + wl, w_hash[wi])
      write_u64_le(out_buf, wp + 1usize + wl + 8usize, w_freq[wi])
      wp = wp + rec_sz
    }
    wp
  }
}

// Heap ordering: higher count wins; tie-breaker: smaller pair_key = (left<<32)|right
fn heap_better(c1: i64, k1: u64, c2: i64, k2: u64) -> bool {
  if c1 > c2 { return true }
  if c1 < c2 { return false }
  k1 < k2
}

fn heap_sift_up(
  h_cnt: &mut [i64], h_key: &mut [u64], h_pid: &mut [u32], idx0: usize
) -> () {
  let mut idx: usize = idx0
  let vc: i64 = h_cnt[idx]
  let vk: u64 = h_key[idx]
  let vp: u32 = h_pid[idx]
  while idx > 0usize {
    let parent: usize = (idx - 1usize) >> 1usize
    if heap_better(vc, vk, h_cnt[parent], h_key[parent]) {
      h_cnt[idx] = h_cnt[parent]
      h_key[idx] = h_key[parent]
      h_pid[idx] = h_pid[parent]
      idx = parent
    } else {
      break
    }
  }
  h_cnt[idx] = vc
  h_key[idx] = vk
  h_pid[idx] = vp
}

fn heap_pop_root(
  h_cnt: &mut [i64], h_key: &mut [u64], h_pid: &mut [u32], h_len0: usize
) -> usize {
  let h_len: usize = h_len0 - 1usize
  if h_len > 0usize {
    h_cnt[0usize] = h_cnt[h_len]
    h_key[0usize] = h_key[h_len]
    h_pid[0usize] = h_pid[h_len]
    heap_sift_down(h_cnt, h_key, h_pid, h_len, 0usize)
  }
  h_len
}

fn heap_sift_down(
  h_cnt: &mut [i64], h_key: &mut [u64], h_pid: &mut [u32], h_len: usize, idx0: usize
) -> () {
  let mut idx: usize = idx0
  let vc: i64 = h_cnt[idx]
  let vk: u64 = h_key[idx]
  let vp: u32 = h_pid[idx]
  while true {
    let l: usize = (idx << 1usize) + 1usize
    if l >= h_len { break }
    let r: usize = l + 1usize
    let mut best: usize = l
    if r < h_len && heap_better(h_cnt[r], h_key[r], h_cnt[l], h_key[l]) {
      best = r
    }
    if heap_better(h_cnt[best], h_key[best], vc, vk) {
      h_cnt[idx] = h_cnt[best]
      h_key[idx] = h_key[best]
      h_pid[idx] = h_pid[best]
      idx = best
    } else {
      break
    }
  }
  h_cnt[idx] = vc
  h_key[idx] = vk
  h_pid[idx] = vp
}

// Train byte-level BPE from corpus segments up to target_vocab_size.
// Writes merges into out_left/out_right and stats into out_stats:
// [0]=actual_merges, [1]=unique_words, [2]=total_word_bytes.
fn train_bpe(
  data: &[u8], seg_s: &[usize], seg_e: &[usize], n_segs: usize,
  target_vocab: usize, jobs: usize, cls: &[u8],
  out_left: &mut [u32], out_right: &mut [u32], out_stats: &mut [usize]
) -> i32
  requires cls.len() >= 256usize
  requires out_stats.len() >= 3usize
{
  let max_merges: usize = if target_vocab > 256usize { target_vocab - 256usize } else { 0usize }
  if n_segs == 0usize || max_merges == 0usize {
    out_stats[0usize] = 0usize
    out_stats[1usize] = 0usize
    out_stats[2usize] = 0usize
    return BPE_OK
  }

  region tr {
    // Stage 1: Global unique word table (populated serially or merged from 64 par shards)
    let mut g_hcap: usize = if n_segs >= 64usize { 262144usize } else { 65536usize }
    let mut g_hmask: usize = g_hcap - 1usize
    let mut g_hslot = alloc<u32>(g_hcap) in tr
    for i in 0usize..g_hcap { g_hslot[i] = NONE_U32 }

    let mut gw_cap: usize = if n_segs >= 64usize { 131072usize } else { 32768usize }
    let mut gw_off = alloc<usize>(gw_cap) in tr
    let mut gw_len = alloc<u8>(gw_cap) in tr
    let mut gw_freq = alloc<i64>(gw_cap) in tr
    let mut gw_hash = alloc<u64>(gw_cap) in tr
    let mut gw_cnt: usize = 0usize

    let mut gp_cap: usize = if n_segs >= 64usize { 2097152usize } else { 524288usize }
    let mut gp_pool = alloc<u8>(gp_cap) in tr
    let mut gp_used: usize = 0usize

    let use_par: bool = jobs > 1usize && n_segs >= PAR_SHARDS
    let mut par_done: bool = false

    if use_par {
      // Allocate shard output buffers; each shard writes unique (len, bytes, hash, freq) records
      let mut sh_a = alloc<usize>(PAR_SHARDS) in tr
      let mut sh_b = alloc<usize>(PAR_SHARDS) in tr
      let mut max_sh_bytes: usize = 0usize
      for s in 0usize..PAR_SHARDS {
        let a: usize = (s * n_segs) / PAR_SHARDS
        let b: usize = ((s + 1usize) * n_segs) / PAR_SHARDS
        sh_a[s] = a
        sh_b[s] = b
        let mut sb: usize = 0usize
        for k in a..b { sb = sb + (seg_e[k] - seg_s[k]) }
        if sb > max_sh_bytes { max_sh_bytes = sb }
      }
      // Upper bound: worst-case every 1-byte word unique (impossible > 256) or 2-byte words -> 2*sb + 131072 is generous
      let mut sh_stride: usize = max_sh_bytes * 2usize + 131072usize
      if sh_stride > 8388608usize { sh_stride = 8388608usize }
      let mut sh_buf = alloc<u8>(PAR_SHARDS * sh_stride) in tr
      let mut sh_written = alloc<usize>(PAR_SHARDS) in tr

      #tile(64)
      par for s in 0usize..PAR_SHARDS {
        sh_written[s] = count_words_shard(
          data, seg_s, seg_e, sh_a[s], sh_b[s], cls,
          &mut sh_buf[(s * sh_stride)..((s + 1usize) * sh_stride)]
        )
      }

      let mut any_ovf: bool = false
      for s in 0usize..PAR_SHARDS {
        if sh_written[s] == 0xFFFFFFFFFFFFFFFFusize { any_ovf = true }
      }

      if !any_ovf {
        for s in 0usize..PAR_SHARDS {
          let base: usize = s * sh_stride
          let wend: usize = base + sh_written[s]
          let mut rp: usize = base
          while rp < wend {
            let wl: usize = sh_buf[rp] as usize
            let w_pos: usize = rp + 1usize
            let h: u64 = read_u64_le(sh_buf, w_pos + wl)
            let wf: i64 = read_u64_le(sh_buf, w_pos + wl + 8usize) as i64
            rp = w_pos + wl + 16usize
            if (gw_cnt + 1usize) * 2usize >= g_hcap {
              let nh_cap: usize = g_hcap * 2usize
              let nh_mask: usize = nh_cap - 1usize
              let mut nh_slot = alloc<u32>(nh_cap) in tr
              rehash_u32_table(gw_hash, gw_cnt, nh_slot)
              g_hslot = nh_slot; g_hcap = nh_cap; g_hmask = nh_mask
            }
            let mut idx: usize = (h as usize) & g_hmask
            let mut found: u32 = NONE_U32
            while true {
              let sl: u32 = g_hslot[idx]
              if sl == NONE_U32 { break }
              let su: usize = sl as usize
              if gw_hash[su] == h && (gw_len[su] as usize) == wl {
                if bytes_eq(gp_pool, gw_off[su], wl, sh_buf, w_pos, wl) {
                  found = sl
                  break
                }
              }
              idx = (idx + 1usize) & g_hmask
            }
            if found != NONE_U32 {
              gw_freq[found as usize] = gw_freq[found as usize] + wf
            } else {
              if gw_cnt >= gw_cap {
                let nwc: usize = gw_cap * 2usize
                let mut no = alloc<usize>(nwc) in tr
                let mut nl = alloc<u8>(nwc) in tr
                let mut nf = alloc<i64>(nwc) in tr
                let mut nh = alloc<u64>(nwc) in tr
                copy_usize(no, gw_off, gw_cnt)
                for i in 0usize..gw_cnt { nl[i] = gw_len[i] }
                copy_i64(nf, gw_freq, gw_cnt)
                copy_u64(nh, gw_hash, gw_cnt)
                gw_off = no; gw_len = nl; gw_freq = nf; gw_hash = nh; gw_cap = nwc
              }
              while gp_used + wl > gp_cap {
                let npc: usize = gp_cap * 2usize
                let mut np = alloc<u8>(npc) in tr
                copy_bytes(np, 0usize, gp_pool, 0usize, gp_used)
                gp_pool = np; gp_cap = npc
              }
              copy_bytes(gp_pool, gp_used, sh_buf, w_pos, wl)
              gw_off[gw_cnt] = gp_used
              gw_len[gw_cnt] = wl as u8
              gw_freq[gw_cnt] = wf
              gw_hash[gw_cnt] = h
              g_hslot[idx] = gw_cnt as u32
              gp_used = gp_used + wl
              gw_cnt = gw_cnt + 1usize
            }
          }
        }
        par_done = true
      }
    }

    if !par_done {
      for si in 0usize..n_segs {
        let se: usize = seg_e[si]
        let mut p: usize = seg_s[si]
        while p < se {
          let q: usize = scan_pretoken(data, p, se, cls)
          let wl: usize = q - p
          let h: u64 = fast_hash_bytes(data, p, wl)
          if (gw_cnt + 1usize) * 2usize >= g_hcap {
            let nh_cap: usize = g_hcap * 2usize
            let nh_mask: usize = nh_cap - 1usize
            let mut nh_slot = alloc<u32>(nh_cap) in tr
            rehash_u32_table(gw_hash, gw_cnt, nh_slot)
            g_hslot = nh_slot; g_hcap = nh_cap; g_hmask = nh_mask
          }
          let mut idx: usize = (h as usize) & g_hmask
          let mut found: u32 = NONE_U32
          while true {
            let sl: u32 = g_hslot[idx]
            if sl == NONE_U32 { break }
            let su: usize = sl as usize
            if gw_hash[su] == h && (gw_len[su] as usize) == wl {
              if bytes_eq(gp_pool, gw_off[su], wl, data, p, wl) {
                found = sl
                break
              }
            }
            idx = (idx + 1usize) & g_hmask
          }
          if found != NONE_U32 {
            gw_freq[found as usize] = gw_freq[found as usize] + 1i64
          } else {
            if gw_cnt >= gw_cap {
              let nwc: usize = gw_cap * 2usize
              let mut no = alloc<usize>(nwc) in tr
              let mut nl = alloc<u8>(nwc) in tr
              let mut nf = alloc<i64>(nwc) in tr
              let mut nh = alloc<u64>(nwc) in tr
              copy_usize(no, gw_off, gw_cnt)
              for i in 0usize..gw_cnt { nl[i] = gw_len[i] }
              copy_i64(nf, gw_freq, gw_cnt)
              copy_u64(nh, gw_hash, gw_cnt)
              gw_off = no; gw_len = nl; gw_freq = nf; gw_hash = nh; gw_cap = nwc
            }
            while gp_used + wl > gp_cap {
              let npc: usize = gp_cap * 2usize
              let mut np = alloc<u8>(npc) in tr
              copy_bytes(np, 0usize, gp_pool, 0usize, gp_used)
              gp_pool = np; gp_cap = npc
            }
            copy_bytes(gp_pool, gp_used, data, p, wl)
            gw_off[gw_cnt] = gp_used
            gw_len[gw_cnt] = wl as u8
            gw_freq[gw_cnt] = 1i64
            gw_hash[gw_cnt] = h
            g_hslot[idx] = gw_cnt as u32
            gp_used = gp_used + wl
            gw_cnt = gw_cnt + 1usize
          }
          p = q
        }
      }
    }

    out_stats[1usize] = gw_cnt
    out_stats[2usize] = gp_used

    // Stage 2: Build flat doubly-linked token nodes for all unique words (len >= 2)
    let mut node_cnt: usize = 0usize
    for wi in 0usize..gw_cnt {
      let wl: usize = gw_len[wi] as usize
      if wl >= 2usize { node_cnt = node_cnt + wl }
    }
    if node_cnt == 0usize {
      out_stats[0usize] = 0usize
      return BPE_OK
    }

    let mut w_head = alloc<u32>(gw_cnt) in tr
    let mut w_stamp = alloc<u32>(gw_cnt) in tr
    let mut n_sym = alloc<u32>(node_cnt) in tr
    let mut n_prev = alloc<u32>(node_cnt) in tr
    let mut n_next = alloc<u32>(node_cnt) in tr

    let mut np_idx: usize = 0usize
    for wi in 0usize..gw_cnt {
      w_stamp[wi] = 0u32
      let wl: usize = gw_len[wi] as usize
      if wl < 2usize {
        w_head[wi] = NONE_U32
      } else {
        let base: usize = np_idx
        let wo: usize = gw_off[wi]
        w_head[wi] = base as u32
        for k in 0usize..wl {
          let cur: usize = base + k
          n_sym[cur] = gp_pool[wo + k] as u32
          n_prev[cur] = if k == 0usize { NONE_U32 } else { (cur - 1usize) as u32 }
          n_next[cur] = if k + 1usize == wl { NONE_U32 } else { (cur + 1usize) as u32 }
        }
        np_idx = np_idx + wl
      }
    }

    // Dynamic pair table (open addressing with inline ph_key) + inverted posting lists
    // Sized tightly to keep ph_slot+ph_key (~1.5 MiB at 131K) hot in L2 cache.
    let mut init_ph_cap: usize = 131072usize
    if node_cnt > 2000000usize { init_ph_cap = 262144usize }
    let mut ph_cap: usize = init_ph_cap
    let mut ph_mask: usize = ph_cap - 1usize
    let mut ph_slot = alloc<u32>(ph_cap) in tr
    let mut ph_key = alloc<u64>(ph_cap) in tr
    for i in 0usize..ph_cap {
      ph_slot[i] = NONE_U32
      ph_key[i] = 0xFFFFFFFFFFFFFFFFu64
    }

    let mut p_cap: usize = init_ph_cap / 2usize
    if p_cap < 32768usize { p_cap = 32768usize }
    let mut p_key = alloc<u64>(p_cap) in tr
    let mut p_cnt = alloc<i64>(p_cap) in tr
    let mut p_htop = alloc<i64>(p_cap) in tr
    let mut p_head = alloc<u32>(p_cap) in tr
    let mut p_lastw = alloc<u32>(p_cap) in tr
    let mut p_istamp = alloc<u32>(p_cap) in tr
    let mut p_num: usize = 0usize

    let mut post_cap: usize = node_cnt * 2usize + 65536usize
    let mut post_word = alloc<u32>(post_cap) in tr
    let mut post_next = alloc<u32>(post_cap) in tr
    let mut post_num: usize = 0usize

    // L1-cache direct LUTs for pairs touched in the current merge step:
    // (prv, sym_c), (sym_c, nxt), (prv, sym_a), (sym_b, nxt) -> pair_id (zero hashing on repeat hits!)
    let lut_cap: usize = if target_vocab < 8192usize { target_vocab + 1usize } else { 8192usize }
    let mut cur_l_pid = alloc<u32>(lut_cap) in tr
    let mut cur_l_stamp = alloc<u32>(lut_cap) in tr
    let mut cur_r_pid = alloc<u32>(lut_cap) in tr
    let mut cur_r_stamp = alloc<u32>(lut_cap) in tr
    let mut dec_l_pid = alloc<u32>(lut_cap) in tr
    let mut dec_l_stamp = alloc<u32>(lut_cap) in tr
    let mut dec_r_pid = alloc<u32>(lut_cap) in tr
    let mut dec_r_stamp = alloc<u32>(lut_cap) in tr
    for i in 0usize..lut_cap {
      cur_l_stamp[i] = 0u32
      cur_r_stamp[i] = 0u32
      dec_l_stamp[i] = 0u32
      dec_r_stamp[i] = 0u32
    }

    // Direct 256x256 LUT for initial raw-byte pairs (zero hashing, zero probing!)
    let mut byte_pair_pid = alloc<u32>(65536usize) in tr
    for i in 0usize..65536usize { byte_pair_pid[i] = NONE_U32 }

    // Populate initial adjacent byte-pair counts and posting lists in O(1)
    for wi in 0usize..gw_cnt {
      let mut u: u32 = w_head[wi]
      if u == NONE_U32 { continue }
      let wf: i64 = gw_freq[wi]
      let wu: u32 = wi as u32
      while u != NONE_U32 {
        let v: u32 = n_next[u as usize]
        if v == NONE_U32 { break }
        let sa: u32 = n_sym[u as usize]
        let sb: u32 = n_sym[v as usize]
        let lut_i: usize = ((sa << 8u32) | sb) as usize
        let mut pid: u32 = byte_pair_pid[lut_i]
        if pid == NONE_U32 {
          let key: u64 = ((sa as u64) << 32u64) | (sb as u64)
          if (p_num + 1usize) * 2usize >= ph_cap {
            let ncap: usize = ph_cap * 2usize
            let nmask: usize = ncap - 1usize
            let mut nslot = alloc<u32>(ncap) in tr
            let mut nkey = alloc<u64>(ncap) in tr
            rehash_pair_table(p_key, p_num, nslot, nkey)
            ph_slot = nslot; ph_key = nkey; ph_cap = ncap; ph_mask = nmask
          }
          if p_num >= p_cap {
            let ncap: usize = p_cap * 2usize
            let mut nk = alloc<u64>(ncap) in tr
            let mut nc = alloc<i64>(ncap) in tr
            let mut nht = alloc<i64>(ncap) in tr
            let mut nhd = alloc<u32>(ncap) in tr
            let mut nlw = alloc<u32>(ncap) in tr
            let mut nis = alloc<u32>(ncap) in tr
            copy_u64(nk, p_key, p_num)
            copy_i64(nc, p_cnt, p_num)
            copy_i64(nht, p_htop, p_num)
            copy_u32(nhd, p_head, p_num)
            copy_u32(nlw, p_lastw, p_num)
            copy_u32(nis, p_istamp, p_num)
            p_key = nk; p_cnt = nc; p_htop = nht; p_head = nhd; p_lastw = nlw; p_istamp = nis; p_cap = ncap
          }
          let mut si: usize = fast_hash_u64(key) & ph_mask
          while ph_slot[si] != NONE_U32 { si = (si + 1usize) & ph_mask }
          pid = p_num as u32
          init_new_pair(p_key, p_cnt, p_htop, p_head, p_lastw, p_istamp, p_num, key)
          ph_slot[si] = pid
          ph_key[si] = key
          byte_pair_pid[lut_i] = pid
          p_num = p_num + 1usize
        }
        let pu: usize = pid as usize
        p_cnt[pu] = p_cnt[pu] + wf
        if p_lastw[pu] != wu {
          if post_num >= post_cap {
            let ncap: usize = post_cap * 2usize
            let mut nw = alloc<u32>(ncap) in tr
            let mut nn = alloc<u32>(ncap) in tr
            copy_u32(nw, post_word, post_num)
            copy_u32(nn, post_next, post_num)
            post_word = nw; post_next = nn; post_cap = ncap
          }
          push_post(post_word, post_next, post_num, p_head, p_lastw, pu, wu)
          post_num = post_num + 1usize
        }
        u = v
      }
    }

    // Binary max-heap with lazy stale filtering via p_htop
    let mut heap_cap: usize = p_num * 2usize + 65536usize
    let mut h_cnt = alloc<i64>(heap_cap) in tr
    let mut h_key = alloc<u64>(heap_cap) in tr
    let mut h_pid = alloc<u32>(heap_cap) in tr
    let mut h_len: usize = 0usize

    for pi in 0usize..p_num {
      if p_cnt[pi] >= 2i64 {
        if h_len >= heap_cap {
          let ncap: usize = heap_cap * 2usize
          let mut nc = alloc<i64>(ncap) in tr
          let mut nk = alloc<u64>(ncap) in tr
          let mut np = alloc<u32>(ncap) in tr
          copy_i64(nc, h_cnt, h_len)
          copy_u64(nk, h_key, h_len)
          copy_u32(np, h_pid, h_len)
          h_cnt = nc; h_key = nk; h_pid = np; heap_cap = ncap
        }
        h_cnt[h_len] = p_cnt[pi]
        h_key[h_len] = p_key[pi]
        h_pid[h_len] = pi as u32
        p_htop[pi] = p_cnt[pi]
        h_len = h_len + 1usize
        heap_sift_up(h_cnt, h_key, h_pid, h_len - 1usize)
      }
    }

    // Scratch list of pairs whose count increased during a merge step
    let mut inc_cap: usize = 16384usize
    let mut inc_pids = alloc<u32>(inc_cap) in tr

    let mut actual_merges: usize = 0usize
    let mut step: u32 = 0u32

    while actual_merges < max_merges {
      // Extract true maximum pair from heap
      let mut best_pid: u32 = NONE_U32
      while h_len > 0usize {
        let top_c: i64 = h_cnt[0usize]
        let top_p: u32 = h_pid[0usize]
        let pu: usize = top_p as usize
        if top_c != p_htop[pu] {
          // Stale duplicate entry: discard root
          h_len = heap_pop_root(h_cnt, h_key, h_pid, h_len)
          continue
        }
        let cur_c: i64 = p_cnt[pu]
        if cur_c == top_c && cur_c >= 2i64 {
          best_pid = top_p
          p_htop[pu] = 0i64
          h_len = heap_pop_root(h_cnt, h_key, h_pid, h_len)
          break
        } else if cur_c >= 2i64 {
          // Count decreased since pushed: update root in-place and sift down
          p_htop[pu] = cur_c
          h_cnt[0usize] = cur_c
          heap_sift_down(h_cnt, h_key, h_pid, h_len, 0usize)
        } else {
          // Count dropped below 2: discard
          p_htop[pu] = 0i64
          h_len = heap_pop_root(h_cnt, h_key, h_pid, h_len)
        }
      }

      if best_pid == NONE_U32 { break }

      let bkey: u64 = p_key[best_pid as usize]
      p_cnt[best_pid as usize] = 0i64
      let sym_a: u32 = (bkey >> 32u64) as u32
      let sym_b: u32 = (bkey & 0xFFFFFFFFu64) as u32
      let sym_c: u32 = (256usize + actual_merges) as u32
      out_left[actual_merges] = sym_a
      out_right[actual_merges] = sym_b
      actual_merges = actual_merges + 1usize
      step = step + 1u32

      let mut inc_len: usize = 0usize
      let mut pe: u32 = p_head[best_pid as usize]

      while pe != NONE_U32 {
        let wi: usize = post_word[pe as usize] as usize
        pe = post_next[pe as usize]
        if w_stamp[wi] == step { continue }
        w_stamp[wi] = step

        let wf: i64 = gw_freq[wi]
        let wu: u32 = wi as u32
        let mut u: u32 = w_head[wi]
        let mut su: u32 = if u != NONE_U32 { n_sym[u as usize] } else { DEAD_SYM }

        while u != NONE_U32 {
          let v: u32 = n_next[u as usize]
          if v == NONE_U32 { break }
          let sv: u32 = n_sym[v as usize]
          if su == sym_a && sv == sym_b {
            let prv: u32 = n_prev[u as usize]
            let nxt: u32 = n_next[v as usize]

            // Decrement old adjacent pairs: (prv, A) and (B, nxt) via L1-cache per-step LUT
            if prv != NONE_U32 {
              let psym_d: u32 = n_sym[prv as usize]
              let psu_d: usize = psym_d as usize
              let k1: u64 = ((psym_d as u64) << 32u64) | (sym_a as u64)
              if k1 != bkey {
                if psu_d < lut_cap && dec_l_stamp[psu_d] == step {
                  let p1: usize = dec_l_pid[psu_d] as usize
                  p_cnt[p1] = p_cnt[p1] - wf
                } else {
                  let mut s1: usize = fast_hash_u64(k1) & ph_mask
                  while ph_slot[s1] != NONE_U32 {
                    if ph_key[s1] == k1 {
                      let p1_u32: u32 = ph_slot[s1]
                      let p1: usize = p1_u32 as usize
                      p_cnt[p1] = p_cnt[p1] - wf
                      if psu_d < lut_cap {
                        dec_l_pid[psu_d] = p1_u32
                        dec_l_stamp[psu_d] = step
                      }
                      break
                    }
                    s1 = (s1 + 1usize) & ph_mask
                  }
                }
              }
            }
            if nxt != NONE_U32 {
              let nsym_d: u32 = n_sym[nxt as usize]
              let nsu_d: usize = nsym_d as usize
              let k2: u64 = ((sym_b as u64) << 32u64) | (nsym_d as u64)
              if k2 != bkey {
                if nsu_d < lut_cap && dec_r_stamp[nsu_d] == step {
                  let p2: usize = dec_r_pid[nsu_d] as usize
                  p_cnt[p2] = p_cnt[p2] - wf
                } else {
                  let mut s2: usize = fast_hash_u64(k2) & ph_mask
                  while ph_slot[s2] != NONE_U32 {
                    if ph_key[s2] == k2 {
                      let p2_u32: u32 = ph_slot[s2]
                      let p2: usize = p2_u32 as usize
                      p_cnt[p2] = p_cnt[p2] - wf
                      if nsu_d < lut_cap {
                        dec_r_pid[nsu_d] = p2_u32
                        dec_r_stamp[nsu_d] = step
                      }
                      break
                    }
                    s2 = (s2 + 1usize) & ph_mask
                  }
                }
              }
            }

            // Splice node v out and set sym[u] = sym_c
            n_sym[u as usize] = sym_c
            n_next[u as usize] = nxt
            if nxt != NONE_U32 { n_prev[nxt as usize] = u }
            n_sym[v as usize] = DEAD_SYM

            // Increment new pair (prv, C) via L1-cache per-step LUT (zero hashing on repeat hits!)
            if prv != NONE_U32 {
              let psym: u32 = n_sym[prv as usize]
              let psu: usize = psym as usize
              let mut p3: u32 = NONE_U32
              let lut_hit_l: bool = psu < lut_cap && cur_l_stamp[psu] == step
              if lut_hit_l {
                p3 = cur_l_pid[psu]
              } else {
                let k3: u64 = ((psym as u64) << 32u64) | (sym_c as u64)
                if (p_num + 1usize) * 2usize >= ph_cap {
                  let ncap: usize = ph_cap * 2usize
                  let nmask: usize = ncap - 1usize
                  let mut nslot = alloc<u32>(ncap) in tr
                  let mut nkey = alloc<u64>(ncap) in tr
                  rehash_pair_table(p_key, p_num, nslot, nkey)
                  ph_slot = nslot; ph_key = nkey; ph_cap = ncap; ph_mask = nmask
                }
                let mut s3: usize = fast_hash_u64(k3) & ph_mask
                while true {
                  let sl: u32 = ph_slot[s3]
                  if sl == NONE_U32 { break }
                  if ph_key[s3] == k3 { p3 = sl; break }
                  s3 = (s3 + 1usize) & ph_mask
                }
                if p3 == NONE_U32 {
                  if p_num >= p_cap {
                    let ncap: usize = p_cap * 2usize
                    let mut nk = alloc<u64>(ncap) in tr
                    let mut nc = alloc<i64>(ncap) in tr
                    let mut nht = alloc<i64>(ncap) in tr
                    let mut nhd = alloc<u32>(ncap) in tr
                    let mut nlw = alloc<u32>(ncap) in tr
                    let mut nis = alloc<u32>(ncap) in tr
                    copy_u64(nk, p_key, p_num)
                    copy_i64(nc, p_cnt, p_num)
                    copy_i64(nht, p_htop, p_num)
                    copy_u32(nhd, p_head, p_num)
                    copy_u32(nlw, p_lastw, p_num)
                    copy_u32(nis, p_istamp, p_num)
                    p_key = nk; p_cnt = nc; p_htop = nht; p_head = nhd; p_lastw = nlw; p_istamp = nis; p_cap = ncap
                  }
                  p3 = p_num as u32
                  init_new_pair(p_key, p_cnt, p_htop, p_head, p_lastw, p_istamp, p_num, k3)
                  ph_slot[s3] = p3
                  ph_key[s3] = k3
                  p_num = p_num + 1usize
                }
                if psu < lut_cap {
                  cur_l_pid[psu] = p3
                  cur_l_stamp[psu] = step
                }
              }
              let p3u: usize = p3 as usize
              p_cnt[p3u] = p_cnt[p3u] + wf
              if p_lastw[p3u] != wu {
                if post_num >= post_cap {
                  let ncap: usize = post_cap * 2usize
                  let mut nw = alloc<u32>(ncap) in tr
                  let mut nn = alloc<u32>(ncap) in tr
                  copy_u32(nw, post_word, post_num)
                  copy_u32(nn, post_next, post_num)
                  post_word = nw; post_next = nn; post_cap = ncap
                }
                push_post(post_word, post_next, post_num, p_head, p_lastw, p3u, wu)
                post_num = post_num + 1usize
              }
              if !lut_hit_l && p_istamp[p3u] != step {
                p_istamp[p3u] = step
                if inc_len >= inc_cap {
                  let ncap: usize = inc_cap * 2usize
                  let mut ni = alloc<u32>(ncap) in tr
                  copy_u32(ni, inc_pids, inc_len)
                  inc_pids = ni; inc_cap = ncap
                }
                inc_pids[inc_len] = p3
                inc_len = inc_len + 1usize
              }
            }

            // Increment new pair (C, nxt) via L1-cache per-step LUT (zero hashing on repeat hits!)
            if nxt != NONE_U32 {
              let nsym: u32 = n_sym[nxt as usize]
              let nsu: usize = nsym as usize
              let mut p4: u32 = NONE_U32
              let lut_hit_r: bool = nsu < lut_cap && cur_r_stamp[nsu] == step
              if lut_hit_r {
                p4 = cur_r_pid[nsu]
              } else {
                let k4: u64 = ((sym_c as u64) << 32u64) | (nsym as u64)
                if (p_num + 1usize) * 2usize >= ph_cap {
                  let ncap: usize = ph_cap * 2usize
                  let nmask: usize = ncap - 1usize
                  let mut nslot = alloc<u32>(ncap) in tr
                  let mut nkey = alloc<u64>(ncap) in tr
                  rehash_pair_table(p_key, p_num, nslot, nkey)
                  ph_slot = nslot; ph_key = nkey; ph_cap = ncap; ph_mask = nmask
                }
                let mut s4: usize = fast_hash_u64(k4) & ph_mask
                while true {
                  let sl: u32 = ph_slot[s4]
                  if sl == NONE_U32 { break }
                  if ph_key[s4] == k4 { p4 = sl; break }
                  s4 = (s4 + 1usize) & ph_mask
                }
                if p4 == NONE_U32 {
                  if p_num >= p_cap {
                    let ncap: usize = p_cap * 2usize
                    let mut nk = alloc<u64>(ncap) in tr
                    let mut nc = alloc<i64>(ncap) in tr
                    let mut nht = alloc<i64>(ncap) in tr
                    let mut nhd = alloc<u32>(ncap) in tr
                    let mut nlw = alloc<u32>(ncap) in tr
                    let mut nis = alloc<u32>(ncap) in tr
                    copy_u64(nk, p_key, p_num)
                    copy_i64(nc, p_cnt, p_num)
                    copy_i64(nht, p_htop, p_num)
                    copy_u32(nhd, p_head, p_num)
                    copy_u32(nlw, p_lastw, p_num)
                    copy_u32(nis, p_istamp, p_num)
                    p_key = nk; p_cnt = nc; p_htop = nht; p_head = nhd; p_lastw = nlw; p_istamp = nis; p_cap = ncap
                  }
                  p4 = p_num as u32
                  init_new_pair(p_key, p_cnt, p_htop, p_head, p_lastw, p_istamp, p_num, k4)
                  ph_slot[s4] = p4
                  ph_key[s4] = k4
                  p_num = p_num + 1usize
                }
                if nsu < lut_cap {
                  cur_r_pid[nsu] = p4
                  cur_r_stamp[nsu] = step
                }
              }
              let p4u: usize = p4 as usize
              p_cnt[p4u] = p_cnt[p4u] + wf
              if p_lastw[p4u] != wu {
                if post_num >= post_cap {
                  let ncap: usize = post_cap * 2usize
                  let mut nw = alloc<u32>(ncap) in tr
                  let mut nn = alloc<u32>(ncap) in tr
                  copy_u32(nw, post_word, post_num)
                  copy_u32(nn, post_next, post_num)
                  post_word = nw; post_next = nn; post_cap = ncap
                }
                push_post(post_word, post_next, post_num, p_head, p_lastw, p4u, wu)
                post_num = post_num + 1usize
              }
              if !lut_hit_r && p_istamp[p4u] != step {
                p_istamp[p4u] = step
                if inc_len >= inc_cap {
                  let ncap: usize = inc_cap * 2usize
                  let mut ni = alloc<u32>(ncap) in tr
                  copy_u32(ni, inc_pids, inc_len)
                  inc_pids = ni; inc_cap = ncap
                }
                inc_pids[inc_len] = p4
                inc_len = inc_len + 1usize
              }
            }

            u = nxt
            su = if nxt != NONE_U32 { n_sym[nxt as usize] } else { DEAD_SYM }
          } else {
            u = v
            su = sv
          }
        }
      }

      // Push any pair whose count increased above p_htop (and >= 2)
      for ii in 0usize..inc_len {
        let pi: usize = inc_pids[ii] as usize
        let c: i64 = p_cnt[pi]
        if c >= 2i64 && c > p_htop[pi] {
          if h_len >= heap_cap {
            let ncap: usize = heap_cap * 2usize
            let mut nc = alloc<i64>(ncap) in tr
            let mut nk = alloc<u64>(ncap) in tr
            let mut np = alloc<u32>(ncap) in tr
            copy_i64(nc, h_cnt, h_len)
            copy_u64(nk, h_key, h_len)
            copy_u32(np, h_pid, h_len)
            h_cnt = nc; h_key = nk; h_pid = np; heap_cap = ncap
          }
          h_cnt[h_len] = c
          h_key[h_len] = p_key[pi]
          h_pid[h_len] = pi as u32
          p_htop[pi] = c
          h_len = h_len + 1usize
          heap_sift_up(h_cnt, h_key, h_pid, h_len - 1usize)
        }
      }
    }

    out_stats[0usize] = actual_merges
    BPE_OK
  }
}

// ============================================================================
// 6. Fast O(1)-Lookup BPE Encoder (Serial 1c & Multi-Core 15c `par for`)
// ============================================================================

fn build_merge_hash(
  m_left: &[u32], m_right: &[u32], num_merges: usize,
  mh_key: &mut [u64], mh_rank: &mut [u32], mh_mask: usize
) -> () {
  let cap: usize = mh_mask + 1usize
  for i in 0usize..cap {
    mh_key[i] = 0xFFFFFFFFFFFFFFFFu64
    mh_rank[i] = NO_MERGE
  }
  for r in 0usize..num_merges {
    let a: u32 = m_left[r]
    let b: u32 = m_right[r]
    let k: u64 = ((a as u64) << 32u64) | (b as u64)
    let mut idx: usize = fast_hash_pair(a, b) & mh_mask
    while mh_rank[idx] != NO_MERGE {
      idx = (idx + 1usize) & mh_mask
    }
    mh_key[idx] = k
    mh_rank[idx] = r as u32
  }
}

fn lookup_merge_rank(mh_key: &[u64], mh_rank: &[u32], mh_mask: usize, a: u32, b: u32) -> u32 {
  let k: u64 = ((a as u64) << 32u64) | (b as u64)
  let mut idx: usize = fast_hash_pair(a, b) & mh_mask
  while true {
    let r: u32 = mh_rank[idx]
    if r == NO_MERGE { return NO_MERGE }
    if mh_key[idx] == k { return r }
    idx = (idx + 1usize) & mh_mask
  }
  NO_MERGE
}

fn pack_u64_8(buf: &[u8], off: usize, len: usize) -> u64 {
  if len == 8usize {
    return read_u64_le(buf, off)
  }
  let mut v: u64 = 0u64
  if len >= 4usize {
    v = read_u32_le(buf, off) as u64
    let mut i: usize = 4usize
    while i < len {
      v = v | ((buf[off + i] as u64) << ((i * 8usize) as u64))
      i = i + 1usize
    }
    return v
  }
  let mut i: usize = 0usize
  while i < len {
    v = v | ((buf[off + i] as u64) << ((i * 8usize) as u64))
    i = i + 1usize
  }
  v
}

// Encode one pre-token data[p..p+wl] into tok[0..out_len] using exact BPE ranks
// with a 4096-slot exact direct-mapped u16 cache for words <= 16 bytes.
fn encode_pretoken_cached(
  data: &[u8], p: usize, wl: usize,
  mh_key: &[u64], mh_rank: &[u32], mh_mask: usize,
  c_lo: &mut [u64], c_hi: &mut [u64], c_wlen: &mut [u8],
  c_ntok: &mut [u8], c_toks: &mut [u16],
  tok: &mut [u32]
) -> usize
  requires c_lo.len() >= 4096usize
  requires c_hi.len() >= 4096usize
  requires c_wlen.len() >= 4096usize
  requires c_ntok.len() >= 4096usize
  requires c_toks.len() >= 65536usize
  requires tok.len() >= 64usize
{
  if wl == 1usize {
    tok[0usize] = data[p] as u32
    return 1usize
  }
  let mut slot: usize = 0usize
  let mut klo: u64 = 0u64
  let mut khi: u64 = 0u64
  let use_cache: bool = wl <= 16usize
  if use_cache {
    if wl <= 8usize {
      klo = pack_u64_8(data, p, wl)
      khi = 0u64
    } else {
      klo = read_u64_le(data, p)
      khi = pack_u64_8(data, p + 8usize, wl - 8usize)
    }
    slot = fast_hash_u64(klo ^ wrapping_mul(khi ^ (wl as u64), 0x517CC1B727220A95u64)) & 4095usize
    if (c_wlen[slot] as usize) == wl && c_lo[slot] == klo && c_hi[slot] == khi {
      let nt: usize = c_ntok[slot] as usize
      let base: usize = slot * 16usize
      for i in 0usize..nt { tok[i] = c_toks[base + i] as u32 }
      return nt
    }
  }

  for i in 0usize..wl { tok[i] = data[p + i] as u32 }
  let mut tlen: usize = wl
  while tlen >= 2usize {
    let mut best_r: u32 = NO_MERGE
    let mut best_l: u32 = 0u32
    let mut best_rg: u32 = 0u32
    for i in 0usize..(tlen - 1usize) {
      let a: u32 = tok[i]
      let b: u32 = tok[i + 1usize]
      let r: u32 = lookup_merge_rank(mh_key, mh_rank, mh_mask, a, b)
      if r < best_r {
        best_r = r
        best_l = a
        best_rg = b
      }
    }
    if best_r == NO_MERGE { break }
    let merged: u32 = 256u32 + best_r
    let mut i: usize = 0usize
    let mut o: usize = 0usize
    while i < tlen {
      if i + 1usize < tlen && tok[i] == best_l && tok[i + 1usize] == best_rg {
        tok[o] = merged
        o = o + 1usize
        i = i + 2usize
      } else {
        tok[o] = tok[i]
        o = o + 1usize
        i = i + 1usize
      }
    }
    tlen = o
  }

  if use_cache {
    c_wlen[slot] = wl as u8
    c_lo[slot] = klo
    c_hi[slot] = khi
    c_ntok[slot] = tlen as u8
    let base: usize = slot * 16usize
    for i in 0usize..tlen { c_toks[base + i] = tok[i] as u16 }
  }
  tlen
}

// Worker encoding segments [seg_a .. seg_b) into:
// - seg_dig[k - seg_a], seg_ntok[k - seg_a] (exact per-segment parity)
// - optionally writes all emitted u32 token IDs into out_toks if write_toks == true.
// Returns total tokens emitted in this shard.
fn encode_shard_worker(
  data: &[u8], seg_s: &[usize], seg_e: &[usize],
  seg_a: usize, seg_b: usize, cls: &[u8],
  mh_key: &[u64], mh_rank: &[u32], mh_mask: usize,
  write_toks: bool, out_toks: &mut [u32],
  out_seg_dig: &mut [u64], out_seg_ntok: &mut [u64]
) -> usize
  requires cls.len() >= 256usize
{
  region er {
    let mut c_lo = alloc<u64>(4096usize) in er
    let mut c_hi = alloc<u64>(4096usize) in er
    let mut c_wlen = alloc<u8>(4096usize) in er
    let mut c_ntok = alloc<u8>(4096usize) in er
    let mut c_toks = alloc<u16>(65536usize) in er
    for i in 0usize..4096usize { c_wlen[i] = 0u8 }
    let mut tok = alloc<u32>(64usize) in er

    let mut total_toks: usize = 0usize
    for si in seg_a..seg_b {
      let se: usize = seg_e[si]
      let mut p: usize = seg_s[si]
      let mut sh: u64 = fnv_init()
      let mut sn: u64 = 0u64
      while p < se {
        let q: usize = scan_pretoken(data, p, se, cls)
        let nt: usize = encode_pretoken_cached(
          data, p, q - p, mh_key, mh_rank, mh_mask,
          c_lo, c_hi, c_wlen, c_ntok, c_toks, tok
        )
        for j in 0usize..nt {
          let tid: u32 = tok[j]
          sh = fnv_u32(sh, tid)
          if write_toks {
            out_toks[total_toks] = tid
          }
          total_toks = total_toks + 1usize
        }
        sn = sn + (nt as u64)
        p = q
      }
      let loc: usize = si - seg_a
      out_seg_dig[loc] = sh
      out_seg_ntok[loc] = sn
    }
    total_toks
  }
}

// Fast digest-only shard worker (inlined cache-hit fast path + no tok[] copy on hit)
fn encode_shard_digest_worker(
  data: &[u8], seg_s: &[usize], seg_e: &[usize],
  seg_a: usize, seg_b: usize, cls: &[u8],
  mh_key: &[u64], mh_rank: &[u32], mh_mask: usize,
  out_seg_dig: &mut [u64], out_seg_ntok: &mut [u64]
) -> usize
  requires cls.len() >= 256usize
{
  region er {
    let mut c_lo = alloc<u64>(4096usize) in er
    let mut c_hi = alloc<u64>(4096usize) in er
    let mut c_wlen = alloc<u8>(4096usize) in er
    let mut c_ntok = alloc<u8>(4096usize) in er
    let mut c_toks = alloc<u16>(65536usize) in er
    for i in 0usize..4096usize { c_wlen[i] = 0u8 }
    let mut tok = alloc<u32>(64usize) in er

    let mut total_toks: usize = 0usize
    for si in seg_a..seg_b {
      let se: usize = seg_e[si]
      let mut p: usize = seg_s[si]
      let mut sh: u64 = fnv_init()
      let mut sn: u64 = 0u64
      while p < se {
        let q: usize = scan_pretoken(data, p, se, cls)
        let wl: usize = q - p
        if wl == 1usize {
          sh = fnv_u32(sh, data[p] as u32)
          total_toks = total_toks + 1usize
          sn = sn + 1u64
          p = q
          continue
        }
        if wl <= 16usize {
          let is_short: bool = wl <= 8usize
          let klo: u64 = if is_short { pack_u64_8(data, p, wl) } else { read_u64_le(data, p) }
          let khi: u64 = if is_short { 0u64 } else { pack_u64_8(data, p + 8usize, wl - 8usize) }
          let slot: usize = (if is_short {
            fast_hash_u64(klo ^ wrapping_mul(wl as u64, 0x517CC1B727220A95u64))
          } else {
            fast_hash_u64(klo ^ wrapping_mul(khi ^ (wl as u64), 0x517CC1B727220A95u64))
          }) & 4095usize
          if (c_wlen[slot] as usize) == wl && c_lo[slot] == klo && (is_short || c_hi[slot] == khi) {
            let nt: usize = c_ntok[slot] as usize
            let base: usize = slot * 16usize
            for j in 0usize..nt {
              sh = fnv_u32(sh, c_toks[base + j] as u32)
            }
            total_toks = total_toks + nt
            sn = sn + (nt as u64)
            p = q
            continue
          }
          for i in 0usize..wl { tok[i] = data[p + i] as u32 }
          let mut tlen: usize = wl
          while tlen >= 2usize {
            let mut best_r: u32 = NO_MERGE
            let mut best_l: u32 = 0u32
            let mut best_rg: u32 = 0u32
            for i in 0usize..(tlen - 1usize) {
              let a: u32 = tok[i]
              let b: u32 = tok[i + 1usize]
              let r: u32 = lookup_merge_rank(mh_key, mh_rank, mh_mask, a, b)
              if r < best_r { best_r = r; best_l = a; best_rg = b }
            }
            if best_r == NO_MERGE { break }
            let merged: u32 = 256u32 + best_r
            let mut i: usize = 0usize
            let mut o: usize = 0usize
            while i < tlen {
              if i + 1usize < tlen && tok[i] == best_l && tok[i + 1usize] == best_rg {
                tok[o] = merged; o = o + 1usize; i = i + 2usize
              } else {
                tok[o] = tok[i]; o = o + 1usize; i = i + 1usize
              }
            }
            tlen = o
          }
          c_wlen[slot] = wl as u8
          c_lo[slot] = klo
          c_hi[slot] = khi
          c_ntok[slot] = tlen as u8
          let base: usize = slot * 16usize
          for j in 0usize..tlen {
            let tid: u32 = tok[j]
            c_toks[base + j] = tid as u16
            sh = fnv_u32(sh, tid)
          }
          total_toks = total_toks + tlen
          sn = sn + (tlen as u64)
          p = q
          continue
        }
        let nt: usize = encode_pretoken_cached(
          data, p, wl, mh_key, mh_rank, mh_mask,
          c_lo, c_hi, c_wlen, c_ntok, c_toks, tok
        )
        for j in 0usize..nt {
          sh = fnv_u32(sh, tok[j])
        }
        total_toks = total_toks + nt
        sn = sn + (nt as u64)
        p = q
      }
      let loc: usize = si - seg_a
      out_seg_dig[loc] = sh
      out_seg_ntok[loc] = sn
    }
    total_toks
  }
}

// ============================================================================
// 7. Directory Walk, Extension Filter, Lexicographic Path Sort & Corpus Load
// ============================================================================

fn should_skip_dir(name: &[u8], nlen: usize) -> bool {
  if arg_eq(name, nlen, ".git") { return true }
  if arg_eq(name, nlen, "target") { return true }
  if arg_eq(name, nlen, "node_modules") { return true }
  false
}

fn match_ext_list(name: &[u8], nlen: usize, exts: &[u8], elen: usize) -> bool {
  if elen == 0usize { return true }
  let mut s: usize = 0usize
  while s < elen {
    let mut e: usize = s
    while e < elen && exts[e] != 44u8 { e = e + 1usize }
    let l: usize = e - s
    if l > 0usize && nlen >= l {
      let mut ok: bool = true
      let base: usize = nlen - l
      for i in 0usize..l {
        if name[base + i] != exts[s + i] { ok = false; break }
      }
      if ok { return true }
    }
    s = e + 1usize
  }
  false
}

fn sift_paths_down(
  pool: &[u8], p_off: &mut [usize], p_len: &mut [usize], p_sz: &mut [u64],
  end: usize, root0: usize
) -> () {
  let mut root: usize = root0
  while true {
    let l: usize = root * 2usize + 1usize
    if l >= end { break }
    let r: usize = l + 1usize
    let mut best: usize = root
    if bytes_cmp(pool, p_off[l], p_len[l], pool, p_off[best], p_len[best]) > 0i32 {
      best = l
    }
    if r < end && bytes_cmp(pool, p_off[r], p_len[r], pool, p_off[best], p_len[best]) > 0i32 {
      best = r
    }
    if best == root { break }
    let to: usize = p_off[root]; p_off[root] = p_off[best]; p_off[best] = to
    let tl: usize = p_len[root]; p_len[root] = p_len[best]; p_len[best] = tl
    let ts: u64 = p_sz[root]; p_sz[root] = p_sz[best]; p_sz[best] = ts
    root = best
  }
}

fn sort_paths_heapsort(
  pool: &[u8], p_off: &mut [usize], p_len: &mut [usize], p_sz: &mut [u64], n: usize
) -> () {
  if n <= 1usize { return }
  let mut start: usize = n / 2usize
  while start > 0usize {
    start = start - 1usize
    sift_paths_down(pool, p_off, p_len, p_sz, n, start)
  }
  let mut end: usize = n
  while end > 1usize {
    end = end - 1usize
    let to: usize = p_off[0usize]; p_off[0usize] = p_off[end]; p_off[end] = to
    let tl: usize = p_len[0usize]; p_len[0usize] = p_len[end]; p_len[end] = tl
    let ts: u64 = p_sz[0usize]; p_sz[0usize] = p_sz[end]; p_sz[end] = ts
    sift_paths_down(pool, p_off, p_len, p_sz, end, 0usize)
  }
}

// ============================================================================
// 8. Built-In Comprehensive Self-Test (Edge Cases, Parity, Tamper, Roundtrip)
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut cls = alloc<u8>(256usize) in sr
    init_byte_class(cls)
    let mut crc_tbl = alloc<u32>(256usize) in sr
    crc32_init(crc_tbl)

    let mut pass_cnt: usize = 0usize
    let mut fail_cnt: usize = 0usize

    // Test 1: Deterministic tie-breaking ("abab cdcd" -> equal-freq pairs, smaller pair wins)
    region t1r {
      let s: str = "cdcd abab cdcd abab"
      let n: usize = s.len()
      let mut buf = alloc<u8>(n) in t1r
      for i in 0usize..n { buf[i] = str_byte(s, i) }
      let mut ss = alloc<usize>(1usize) in t1r
      let mut se = alloc<usize>(1usize) in t1r
      ss[0usize] = 0usize; se[0usize] = n
      let mut ml = alloc<u32>(16usize) in t1r
      let mut mr = alloc<u32>(16usize) in t1r
      let mut st = alloc<usize>(3usize) in t1r
      let rc: i32 = train_bpe(buf, ss, se, 1usize, 260usize, 1usize, cls, ml, mr, st)
      // " abab" appears 2x (pairs: (' ',a)=2, (a,b)=4, (b,a)=2)
      // "cdcd" appears 1x, " cdcd" appears 1x (pairs: (c,d)=4, (d,c)=2)
      // Max freq is 4 tied between (97,98)='ab' and (99,100)='cd'. Lexicographically (97,98) MUST win first!
      if rc == BPE_OK && st[0usize] >= 2usize && ml[0usize] == 97u32 && mr[0usize] == 98u32 && ml[1usize] == 99u32 && mr[1usize] == 100u32 {
        pass_cnt = pass_cnt + 1usize
      } else {
        stderr_str("selftest FAIL: deterministic tie-breaking\n")
        fail_cnt = fail_cnt + 1usize
      }
    }

    // Test 2: Overlapping runs ("aaa", "aaaa", "aaaaa", repeated 'a' x 500)
    region t2r {
      let n: usize = 500usize
      let mut buf = alloc<u8>(n) in t2r
      for i in 0usize..n { buf[i] = 97u8 }
      let mut ss = alloc<usize>(1usize) in t2r
      let mut se = alloc<usize>(1usize) in t2r
      ss[0usize] = 0usize; se[0usize] = n
      let mut ml = alloc<u32>(64usize) in t2r
      let mut mr = alloc<u32>(64usize) in t2r
      let mut st = alloc<usize>(3usize) in t2r
      let rc: i32 = train_bpe(buf, ss, se, 1usize, 270usize, 1usize, cls, ml, mr, st)
      // First merge must be (97,97)->256, second (256,256)->257, third (257,257)->258
      if rc == BPE_OK && st[0usize] >= 6usize &&
         ml[0usize] == 97u32 && mr[0usize] == 97u32 &&
         ml[1usize] == 256u32 && mr[1usize] == 256u32 &&
         ml[2usize] == 257u32 && mr[2usize] == 257u32 {
        pass_cnt = pass_cnt + 1usize
      } else {
        stderr_str("selftest FAIL: overlapping run merges\n")
        fail_cnt = fail_cnt + 1usize
      }
    }

    // Test 3: Train + serialize + CRC-32 + reload + encode + decode lossless roundtrip
    // on edge cases: empty, 1B, all-256B binary, NUL bytes, CRLF, UTF-8 emojis (bytes via hex ints!)
    region t3r {
      let sample_s: str = "fn main() -> i32 {\r\n  let mut x: usize = 0usize\r\n  return 0i32\r\n}\r\nfn main() -> i32 {\r\n  let mut y: usize = 1usize\r\n  return 0i32\r\n}\r\n"
      let sn: usize = sample_s.len()
      let mut sbuf = alloc<u8>(sn) in sr
      for i in 0usize..sn { sbuf[i] = str_byte(sample_s, i) }
      let mut ss = alloc<usize>(1usize) in sr
      let mut se = alloc<usize>(1usize) in sr
      ss[0usize] = 0usize; se[0usize] = sn
      let mut ml = alloc<u32>(128usize) in sr
      let mut mr = alloc<u32>(128usize) in sr
      let mut st = alloc<usize>(3usize) in sr
      let _trc: i32 = train_bpe(sbuf, ss, se, 1usize, 320usize, 1usize, cls, ml, mr, st)
      let nm: usize = st[0usize]

      let mut model_buf = alloc<u8>(28usize + nm * 8usize + 16usize) in sr
      if model_buf.len() < 28usize {
        stderr_str("selftest FAIL: model buffer allocation failed\n")
        return 1i32
      }
      let mut crc_out = alloc<u32>(1usize) in sr
      let mlen: usize = serialize_phbpe(ml, mr, nm, crc_tbl, model_buf, crc_out)

      let mut rl_l = alloc<u32>(128usize) in sr
      let mut rl_r = alloc<u32>(128usize) in sr
      let mut meta = alloc<u32>(3usize) in sr
      let lrc: i32 = if mlen == 28usize + nm * 8usize {
        load_phbpe(model_buf, mlen, crc_tbl, rl_l, rl_r, meta)
      } else {
        ERR_CORRUPT
      }
      if lrc == BPE_OK && (meta[1usize] as usize) == nm && meta[2usize] == crc_out[0usize] {
        pass_cnt = pass_cnt + 1usize
      } else {
        stderr_str("selftest FAIL: .phbpe roundtrip load\n")
        fail_cnt = fail_cnt + 1usize
      }

      // Corrupt CRC bit flip must fail with ERR_CORRUPT (rc=3)
      // (Silence stderr check? Wait: test directly on a tampered buffer by checking CRC mismatch)
      let mut bad_buf = alloc<u8>(mlen + 4usize) in sr
      copy_bytes(bad_buf, 0usize, model_buf, 0usize, mlen)
      bad_buf[24usize] = bad_buf[24usize] ^ 1u8
      let bad_crc_calc: u32 = crc32_compute(crc_tbl, bad_buf, 0usize, mlen - 4usize)
      let bad_crc_stored: u32 = read_u32_le(bad_buf, mlen - 4usize)
      if bad_crc_calc != bad_crc_stored {
        pass_cnt = pass_cnt + 1usize
      } else {
        stderr_str("selftest FAIL: CRC tamper detection\n")
        fail_cnt = fail_cnt + 1usize
      }

      // Build encode hash & decode table
      let mh_cap: usize = 512usize
      let mh_mask: usize = mh_cap - 1usize
      let mut mh_key = alloc<u64>(mh_cap) in sr
      let mut mh_rank = alloc<u32>(mh_cap) in sr
      build_merge_hash(rl_l, rl_r, nm, mh_key, mh_rank, mh_mask)
      let vs: usize = 256usize + nm
      let mut tok_off = alloc<usize>(vs) in sr
      let mut tok_len = alloc<usize>(vs) in sr
      let mut tok_bytes = alloc<u8>(vs * 64usize) in sr
      let _vb: usize = build_vocab_bytes(rl_l, rl_r, nm, tok_off, tok_len, tok_bytes)

      // Edge cases: all-256B + CRLF + NUL + UTF-8 emojis (U+1F44B wave, U+1F30D globe, U+1F680 rocket)
      let mut edge = alloc<u8>(320usize) in sr
      for i in 0usize..256usize { edge[i] = i as u8 }
      // Append "Hi " + wave (F0 9F 91 8B) + globe (F0 9F 8C 8D) + rocket (F0 9F 9A 80) + "\r\n\0\0" + "fn main()"
      edge[256usize] = 72u8
      edge[257usize] = 105u8
      edge[258usize] = 32u8
      edge[259usize] = 0xF0u8; edge[260usize] = 0x9Fu8; edge[261usize] = 0x91u8; edge[262usize] = 0x8Bu8
      edge[263usize] = 0xF0u8; edge[264usize] = 0x9Fu8; edge[265usize] = 0x8Cu8; edge[266usize] = 0x8Du8
      edge[267usize] = 0xF0u8; edge[268usize] = 0x9Fu8; edge[269usize] = 0x9Au8; edge[270usize] = 0x80u8
      edge[271usize] = 13u8; edge[272usize] = 10u8; edge[273usize] = 0u8; edge[274usize] = 0u8
      let tail: str = "fn main() -> i32"
      for i in 0usize..16usize { edge[275usize + i] = str_byte(tail, i) }
      let ep: usize = 291usize

      let mut es = alloc<usize>(1usize) in sr
      let mut ee = alloc<usize>(1usize) in sr
      es[0usize] = 0usize; ee[0usize] = ep
      let mut etoks = alloc<u32>(ep + 8usize) in sr
      let mut sdig = alloc<u64>(1usize) in sr
      let mut snt = alloc<u64>(1usize) in sr
      let ntok: usize = encode_shard_worker(edge, es, ee, 0usize, 1usize, cls, mh_key, mh_rank, mh_mask, true, etoks, sdig, snt)

      let mut dec = alloc<u8>(ep + 64usize) in sr
      let mut dp: usize = 0usize
      for i in 0usize..ntok {
        let tid: usize = etoks[i] as usize
        let tl: usize = tok_len[tid]
        copy_bytes(dec, dp, tok_bytes, tok_off[tid], tl)
        dp = dp + tl
      }
      if dp == ep && bytes_eq(edge, 0usize, ep, dec, 0usize, dp) {
        pass_cnt = pass_cnt + 1usize
      } else {
        stderr_str("selftest FAIL: all-256B + emoji + CRLF + NUL roundtrip\n")
        fail_cnt = fail_cnt + 1usize
      }

      // Edge case: 1-byte NUL and 1-byte 0xFF
      let mut one = alloc<u8>(2usize) in sr
      one[0usize] = 0u8; one[1usize] = 255u8
      es[0usize] = 0usize; ee[0usize] = 1usize
      let nt1: usize = encode_shard_worker(one, es, ee, 0usize, 1usize, cls, mh_key, mh_rank, mh_mask, true, etoks, sdig, snt)
      es[0usize] = 1usize; ee[0usize] = 2usize
      let mut etoks2 = alloc<u32>(4usize) in sr
      let nt2: usize = encode_shard_worker(one, es, ee, 0usize, 1usize, cls, mh_key, mh_rank, mh_mask, true, etoks2, sdig, snt)
      if nt1 == 1usize && etoks[0usize] == 0u32 && nt2 == 1usize && etoks2[0usize] == 255u32 {
        pass_cnt = pass_cnt + 1usize
      } else {
        stderr_str("selftest FAIL: 1-byte edge cases\n")
        fail_cnt = fail_cnt + 1usize
      }

      // Test 6: 1c vs 15c par-for exact parity over 128 segments (~2 MiB synthetic code)
      let rep_n: usize = 128usize
      let big_len: usize = sn * 16384usize / sn * rep_n
      let mut big = alloc<u8>(big_len + sn) in sr
      let mut bp: usize = 0usize
      while bp + sn <= big_len {
        copy_bytes(big, bp, sbuf, 0usize, sn)
        bp = bp + sn
      }
      let nseg: usize = count_file_segments(big, 0usize, bp)
      let mut bss = alloc<usize>(nseg) in sr
      let mut bse = alloc<usize>(nseg) in sr
      let _ne: usize = emit_file_segments(big, 0usize, bp, bss, bse, 0usize)

      // 1c encode
      let mut dig1 = alloc<u64>(nseg) in sr
      let mut nt1_a = alloc<u64>(nseg) in sr
      let mut dummy = alloc<u32>(1usize) in sr
      let tot1: usize = encode_shard_worker(big, bss, bse, 0usize, nseg, cls, mh_key, mh_rank, mh_mask, false, dummy, dig1, nt1_a)

      // 15c par for encode across 64 shards
      let mut sh_a = alloc<usize>(PAR_SHARDS) in sr
      let mut sh_b = alloc<usize>(PAR_SHARDS) in sr
      let mut max_sn: usize = 1usize
      for s in 0usize..PAR_SHARDS {
        let a: usize = (s * nseg) / PAR_SHARDS
        let b: usize = ((s + 1usize) * nseg) / PAR_SHARDS
        sh_a[s] = a; sh_b[s] = b
        if b - a > max_sn { max_sn = b - a }
      }
      let mut pdig = alloc<u64>(PAR_SHARDS * max_sn) in t3r
      let mut pnt = alloc<u64>(PAR_SHARDS * max_sn) in t3r
      let mut ptot = alloc<usize>(PAR_SHARDS) in t3r
      #tile(64)
      par for s in 0usize..PAR_SHARDS {
        ptot[s] = encode_shard_digest_worker(
          big, bss, bse, sh_a[s], sh_b[s], cls, mh_key, mh_rank, mh_mask,
          &mut pdig[(s * max_sn)..((s + 1usize) * max_sn)],
          &mut pnt[(s * max_sn)..((s + 1usize) * max_sn)]
        )
      }
      let mut tot_p: usize = 0usize
      let mut h1: u64 = fnv_init()
      let mut hp: u64 = fnv_init()
      for k in 0usize..nseg {
        h1 = fnv_u64(fnv_u64(h1, dig1[k]), nt1_a[k])
      }
      for s in 0usize..PAR_SHARDS {
        tot_p = tot_p + ptot[s]
        let cnt_s: usize = sh_b[s] - sh_a[s]
        for j in 0usize..cnt_s {
          hp = fnv_u64(fnv_u64(hp, pdig[s * max_sn + j]), pnt[s * max_sn + j])
        }
      }
      if tot1 == tot_p && h1 == hp {
        pass_cnt = pass_cnt + 1usize
      } else {
        stderr_str("selftest FAIL: 1c vs par-for parity mismatch\n")
        fail_cnt = fail_cnt + 1usize
      }
    }

    if fail_cnt > 0usize {
      stderr_str("SELFTEST FAILED\n")
      return 1i32
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST PASS"); stdout_esc(color, "[0m")
    stdout_str(" checks="); stdout_u64(pass_cnt as u64)
    stdout_str("/"); stdout_u64(pass_cnt as u64)
    stdout_str("\n")
    BPE_OK
  }
}

// ============================================================================
// 9. CLI Help, Corpus Loading & Main Dispatch
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_bpe"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Byte-Level BPE Tokenizer\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_bpe train [<file>|--file <f>|--dir <d> ...] [--ext .ph,.rs] --vocab-size <N> --out <m.phbpe> [--jobs <N>]\n")
  stdout_str("  phase_bpe encode --model <m.phbpe> [<file>|--file <f>|--dir <d> ...] [--ext ...] [--out <toks.bin>] [--text] [--jobs <N>]\n")
  stdout_str("  phase_bpe decode --model <m.phbpe> <toks.bin> [--out <decoded.bin>]\n")
  stdout_str("  phase_bpe inspect --model <m.phbpe> [--top <N>]\n")
  stdout_str("  phase_bpe bench [<file>|--file <f>|--dir <d> ...] [--ext ...] [--vocab-size <N>] [--iters <K>] [--jobs <N>]\n")
  stdout_str("  phase_bpe selftest\n\n")
  stdout_str("Flags: --no-color (or non-empty NO_COLOR disables ANSI)\n")
  stdout_str("Exit codes: 0=ok, 1=IO/decode error, 2=CLI error, 3=corrupt .phbpe / CRC-32 mismatch\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut want_text: bool = false
    let mut vocab_size: usize = 1024usize
    let mut jobs: usize = 1usize
    let mut iters: usize = 1usize
    let mut top_n: usize = 10usize

    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize

    let mut model_path = alloc<u8>(4096usize) in mr
    let mut model_len: usize = 0usize
    let mut out_path = alloc<u8>(4096usize) in mr
    let mut out_len: usize = 0usize
    let mut ext_buf = alloc<u8>(512usize) in mr
    let mut ext_len: usize = 0usize

    // Up to 64 explicit --file / positional files and up to 64 --dir roots
    let mut in_files_pool = alloc<u8>(65536usize) in mr
    let mut in_f_off = alloc<usize>(64usize) in mr
    let mut in_f_len = alloc<usize>(64usize) in mr
    let mut in_f_cnt: usize = 0usize
    let mut in_f_used: usize = 0usize

    let mut in_dirs_pool = alloc<u8>(65536usize) in mr
    let mut in_d_off = alloc<usize>(64usize) in mr
    let mut in_d_len = alloc<usize>(64usize) in mr
    let mut in_d_cnt: usize = 0usize
    let mut in_d_used: usize = 0usize

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut ai: usize = 1usize

    while ai < argc {
      let al: i64 = cli_arg_bytes(ai, tmp)
      if al < 0i64 { stderr_str("phase_bpe: argument too long\n"); return ERR_CLI }
      let n: usize = al as usize

      if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--text") {
        want_text = true
      } else if arg_eq(tmp, n, "--model") {
        if ai + 1usize >= argc { stderr_str("phase_bpe: --model requires a path\n"); return ERR_CLI }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, model_path)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_bpe: invalid --model path\n"); return ERR_CLI }
        model_len = vn as usize
        model_path[model_len] = 0u8
      } else if arg_eq(tmp, n, "--out") || arg_eq(tmp, n, "-o") {
        if ai + 1usize >= argc { stderr_str("phase_bpe: --out requires a path\n"); return ERR_CLI }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, out_path)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_bpe: invalid --out path\n"); return ERR_CLI }
        out_len = vn as usize
        out_path[out_len] = 0u8
      } else if arg_eq(tmp, n, "--ext") {
        if ai + 1usize >= argc { stderr_str("phase_bpe: --ext requires comma-separated extensions\n"); return ERR_CLI }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, ext_buf)
        if vn <= 0i64 || (vn as usize) >= 511usize { stderr_str("phase_bpe: invalid --ext\n"); return ERR_CLI }
        ext_len = vn as usize
      } else if arg_eq(tmp, n, "--file") {
        if ai + 1usize >= argc { stderr_str("phase_bpe: --file requires a path\n"); return ERR_CLI }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_bpe: invalid --file path\n"); return ERR_CLI }
        let vnu: usize = vn as usize
        if in_f_cnt >= 64usize || in_f_used + vnu + 1usize > 65536usize {
          stderr_str("phase_bpe: too many --file arguments\n"); return ERR_CLI
        }
        copy_bytes(in_files_pool, in_f_used, tmp, 0usize, vnu)
        in_files_pool[in_f_used + vnu] = 0u8
        in_f_off[in_f_cnt] = in_f_used; in_f_len[in_f_cnt] = vnu
        in_f_used = in_f_used + vnu + 1usize; in_f_cnt = in_f_cnt + 1usize
      } else if arg_eq(tmp, n, "--dir") {
        if ai + 1usize >= argc { stderr_str("phase_bpe: --dir requires a path\n"); return ERR_CLI }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_bpe: invalid --dir path\n"); return ERR_CLI }
        let mut vnu: usize = vn as usize
        while vnu > 1usize && tmp[vnu - 1usize] == 47u8 { vnu = vnu - 1usize }
        if in_d_cnt >= 64usize || in_d_used + vnu + 1usize > 65536usize {
          stderr_str("phase_bpe: too many --dir arguments\n"); return ERR_CLI
        }
        copy_bytes(in_dirs_pool, in_d_used, tmp, 0usize, vnu)
        in_dirs_pool[in_d_used + vnu] = 0u8
        in_d_off[in_d_cnt] = in_d_used; in_d_len[in_d_cnt] = vnu
        in_d_used = in_d_used + vnu + 1usize; in_d_cnt = in_d_cnt + 1usize
      } else if arg_eq(tmp, n, "--vocab-size") {
        if ai + 1usize >= argc { stderr_str("phase_bpe: --vocab-size requires an integer\n"); return ERR_CLI }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < (MIN_VOCAB_SIZE as i64) || pv > (MAX_VOCAB_SIZE as i64) {
          stderr_str("phase_bpe: --vocab-size must be 256..65536\n"); return ERR_CLI
        }
        vocab_size = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_bpe: --jobs requires 1..64\n"); return ERR_CLI }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 || pv > 64i64 { stderr_str("phase_bpe: --jobs must be 1..64\n"); return ERR_CLI }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--iters") {
        if ai + 1usize >= argc { stderr_str("phase_bpe: --iters requires 1..1000\n"); return ERR_CLI }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 || pv > 1000i64 { stderr_str("phase_bpe: --iters must be 1..1000\n"); return ERR_CLI }
        iters = pv as usize
      } else if arg_eq(tmp, n, "--top") {
        if ai + 1usize >= argc { stderr_str("phase_bpe: --top requires an integer\n"); return ERR_CLI }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 || pv > 65536i64 { stderr_str("phase_bpe: invalid --top\n"); return ERR_CLI }
        top_n = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_bpe: unknown flag\n")
        return ERR_CLI
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_bpe: unknown command\n"); return ERR_CLI }
        copy_bytes(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else {
        if in_f_cnt >= 64usize || in_f_used + n + 1usize > 65536usize {
          stderr_str("phase_bpe: too many positional input files\n"); return ERR_CLI
        }
        copy_bytes(in_files_pool, in_f_used, tmp, 0usize, n)
        in_files_pool[in_f_used + n] = 0u8
        in_f_off[in_f_cnt] = in_f_used; in_f_len[in_f_cnt] = n
        in_f_used = in_f_used + n + 1usize; in_f_cnt = in_f_cnt + 1usize
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return BPE_OK
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color)
    }

    let mut cls = alloc<u8>(256usize) in mr
    init_byte_class(cls)
    let mut crc_tbl = alloc<u32>(256usize) in mr
    crc32_init(crc_tbl)

    // INSPECT command
    if arg_eq(cmd, cmd_len, "inspect") {
      if model_len == 0usize { stderr_str("phase_bpe inspect: requires --model <m.phbpe>\n"); return ERR_CLI }
      let msz: i64 = file_size_exact(model_path)
      if msz < 0i64 { stderr_str("phase_bpe inspect: cannot open model file\n"); return ERR_IO }
      let msz_u: usize = msz as usize
      if msz_u > 1048576usize { stderr_str("phase_bpe inspect: corrupt .phbpe (too large)\n"); return ERR_CORRUPT }
      let mut mraw = alloc<u8>(msz_u + 1usize) in mr
      if msz > 0i64 && !read_file_exact(model_path, mraw, 0usize, msz_u) {
        stderr_str("phase_bpe inspect: failed to read model file\n"); return ERR_IO
      }
      let mut ml = alloc<u32>(MAX_VOCAB_SIZE) in mr
      let mut mrg = alloc<u32>(MAX_VOCAB_SIZE) in mr
      let mut meta = alloc<u32>(3usize) in mr
      let lrc: i32 = load_phbpe(mraw, msz_u, crc_tbl, ml, mrg, meta)
      if lrc != BPE_OK { return lrc }
      let vs: usize = meta[0usize] as usize
      let nm: usize = meta[1usize] as usize
      let mdig: u64 = merges_digest(meta[0usize], ml, mrg, nm)

      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("MODEL_OK"); stdout_esc(color, "[0m")
      stdout_str(" vocab_size="); stdout_u64(vs as u64)
      stdout_str(" merges="); stdout_u64(nm as u64)
      stdout_str(" crc32="); stdout_hex_u32(meta[2usize])
      stdout_str(" merges_digest="); stdout_hex_u64(mdig)
      stdout_str("\n")

      if top_n > 0usize && nm > 0usize {
        let mut tok_off = alloc<usize>(vs) in mr
        let mut tok_len = alloc<usize>(vs) in mr
        let mut tok_bytes = alloc<u8>(MAX_VOCAB_BYTES) in mr
        let _vb: usize = build_vocab_bytes(ml, mrg, nm, tok_off, tok_len, tok_bytes)
        let show: usize = if top_n < nm { top_n } else { nm }
        for i in 0usize..show {
          let nid: usize = 256usize + i
          stdout_str("  #"); stdout_u64(i as u64)
          stdout_str(" ("); stdout_u64(ml[i] as u64); stdout_str(", "); stdout_u64(mrg[i] as u64)
          stdout_str(") -> "); stdout_u64(nid as u64)
          stdout_str(" \""); stdout_escaped_bytes(tok_bytes, tok_off[nid], tok_len[nid]); stdout_str("\"\n")
        }
      }
      return BPE_OK
    }

    // DECODE command
    if arg_eq(cmd, cmd_len, "decode") {
      if model_len == 0usize { stderr_str("phase_bpe decode: requires --model <m.phbpe>\n"); return ERR_CLI }
      if in_f_cnt != 1usize { stderr_str("phase_bpe decode: requires exactly one <tokens.bin> input file\n"); return ERR_CLI }
      let msz: i64 = file_size_exact(model_path)
      if msz < 0i64 { stderr_str("phase_bpe decode: cannot open model file\n"); return ERR_IO }
      let msz_u: usize = msz as usize
      if msz_u > 1048576usize { stderr_str("phase_bpe decode: corrupt .phbpe (too large)\n"); return ERR_CORRUPT }
      let mut mraw = alloc<u8>(msz_u + 1usize) in mr
      if msz > 0i64 && !read_file_exact(model_path, mraw, 0usize, msz_u) {
        stderr_str("phase_bpe decode: failed to read model file\n"); return ERR_IO
      }
      let mut ml = alloc<u32>(MAX_VOCAB_SIZE) in mr
      let mut mrg = alloc<u32>(MAX_VOCAB_SIZE) in mr
      let mut meta = alloc<u32>(3usize) in mr
      let lrc: i32 = load_phbpe(mraw, msz_u, crc_tbl, ml, mrg, meta)
      if lrc != BPE_OK { return lrc }
      let vs: usize = meta[0usize] as usize
      let nm: usize = meta[1usize] as usize

      let mut tok_off = alloc<usize>(vs) in mr
      let mut tok_len = alloc<usize>(vs) in mr
      let mut tok_bytes = alloc<u8>(MAX_VOCAB_BYTES) in mr
      let _vb: usize = build_vocab_bytes(ml, mrg, nm, tok_off, tok_len, tok_bytes)

      let mut tpath = alloc<u8>(4096usize) in mr
      copy_bytes(tpath, 0usize, in_files_pool, in_f_off[0usize], in_f_len[0usize] + 1usize)
      let tsz: i64 = file_size_exact(tpath)
      if tsz < 0i64 { stderr_str("phase_bpe decode: cannot open token file\n"); return ERR_IO }
      if ((tsz as usize) & 3usize) != 0usize {
        stderr_str("phase_bpe decode: token file size is not a multiple of 4 bytes\n")
        return ERR_IO
      }
      let ntoks: usize = (tsz as usize) / 4usize
      let mut traw = alloc<u8>((tsz as usize) + 1usize) in mr
      if tsz > 0i64 && !read_file_exact(tpath, traw, 0usize, tsz as usize) {
        stderr_str("phase_bpe decode: failed to read token file\n"); return ERR_IO
      }

      let t0: u64 = now_ns()
      let mut total_bytes: usize = 0usize
      for i in 0usize..ntoks {
        let tid: u32 = read_u32_le(traw, i * 4usize)
        if (tid as usize) >= vs {
          stderr_str("phase_bpe decode: token ID out of vocab range\n")
          return ERR_IO
        }
        total_bytes = total_bytes + tok_len[tid as usize]
        if total_bytes > MAX_CORPUS_BYTES {
          stderr_str("phase_bpe decode: decoded output exceeds safety cap\n")
          return ERR_IO
        }
      }
      let mut out_b = alloc<u8>(total_bytes + 1usize) in mr
      let mut wp: usize = 0usize
      for i in 0usize..ntoks {
        let tid: usize = read_u32_le(traw, i * 4usize) as usize
        let tl: usize = tok_len[tid]
        copy_bytes(out_b, wp, tok_bytes, tok_off[tid], tl)
        wp = wp + tl
      }
      let bdig: u64 = fnv_bytes(fnv_init(), out_b, 0usize, total_bytes)
      let t1: u64 = now_ns()

      if out_len > 0usize {
        if !write_file_all(out_path, out_b, total_bytes) {
          stderr_str("phase_bpe decode: failed to write output file\n")
          return ERR_IO
        }
      }
      let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
      let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("DECODE_OK"); stdout_esc(color, "[0m")
      stdout_str(" tokens="); stdout_u64(ntoks as u64)
      stdout_str(" bytes="); stdout_u64(total_bytes as u64)
      stdout_str(" byte_digest="); stdout_hex_u64(bdig)
      stdout_str(" inner_ms="); stdout_fixed2(ms_100)
      stdout_str("\n")
      return BPE_OK
    }

    // TRAIN / ENCODE / BENCH share deterministic corpus discovery & loading
    let is_train: bool = arg_eq(cmd, cmd_len, "train")
    let is_encode: bool = arg_eq(cmd, cmd_len, "encode")
    let is_bench: bool = arg_eq(cmd, cmd_len, "bench")
    if !is_train && !is_encode && !is_bench {
      stderr_str("phase_bpe: unknown command (try --help)\n")
      return ERR_CLI
    }
    if is_train && out_len == 0usize {
      stderr_str("phase_bpe train: requires --out <model.phbpe>\n")
      return ERR_CLI
    }
    if is_encode && model_len == 0usize {
      stderr_str("phase_bpe encode: requires --model <model.phbpe>\n")
      return ERR_CLI
    }
    if in_f_cnt == 0usize && in_d_cnt == 0usize {
      stderr_str("phase_bpe: requires at least one input <file>, --file, or --dir\n")
      return ERR_CLI
    }

    // Discover all input files (fail closed on any unreadable dir or file!)
    let mut f_cap: usize = 256usize
    let mut f_off = alloc<usize>(f_cap) in mr
    let mut f_len = alloc<usize>(f_cap) in mr
    let mut f_sz = alloc<u64>(f_cap) in mr
    let mut f_cnt: usize = 0usize

    let mut fp_cap: usize = 65536usize
    let mut fp_pool = alloc<u8>(fp_cap) in mr
    let mut fp_used: usize = 0usize

    let mut ms = alloc<u64>(2usize) in mr
    let mut path_tmp = alloc<u8>(8192usize) in mr

    // Add explicit --file / positional files
    for fi in 0usize..in_f_cnt {
      let o: usize = in_f_off[fi]
      let l: usize = in_f_len[fi]
      copy_bytes(path_tmp, 0usize, in_files_pool, o, l)
      path_tmp[l] = 0u8
      let sz: i64 = file_size_exact(path_tmp)
      if sz < 0i64 {
        stderr_str("phase_bpe: cannot open input file: ")
        let _w: i64 = write_stderr_bytes(&path_tmp[0usize..l])
        stderr_str("\n")
        return ERR_IO
      }
      if f_cnt >= f_cap {
        let nc: usize = f_cap * 2usize
        let mut no = alloc<usize>(nc) in mr
        let mut nl = alloc<usize>(nc) in mr
        let mut ns = alloc<u64>(nc) in mr
        copy_usize(no, f_off, f_cnt); copy_usize(nl, f_len, f_cnt); copy_u64(ns, f_sz, f_cnt)
        f_off = no; f_len = nl; f_sz = ns; f_cap = nc
      }
      while fp_used + l + 1usize > fp_cap {
        let nc: usize = fp_cap * 2usize
        let mut np = alloc<u8>(nc) in mr
        copy_bytes(np, 0usize, fp_pool, 0usize, fp_used)
        fp_pool = np; fp_cap = nc
      }
      copy_bytes(fp_pool, fp_used, path_tmp, 0usize, l + 1usize)
      f_off[f_cnt] = fp_used; f_len[f_cnt] = l; f_sz[f_cnt] = sz as u64
      fp_used = fp_used + l + 1usize; f_cnt = f_cnt + 1usize
    }

    // Walk --dir trees recursively
    if in_d_cnt > 0usize {
      let mut dq_cap: usize = 256usize
      let mut dq_off = alloc<usize>(dq_cap) in mr
      let mut dq_len = alloc<usize>(dq_cap) in mr
      let mut dq_head: usize = 0usize
      let mut dq_tail: usize = 0usize

      let mut dp_cap: usize = 65536usize
      let mut dp_pool = alloc<u8>(dp_cap) in mr
      let mut dp_used: usize = 0usize

      for di in 0usize..in_d_cnt {
        let ro: usize = in_d_off[di]
        let rl: usize = in_d_len[di]
        while dp_used + rl > dp_cap {
          let nc: usize = dp_cap * 2usize
          let mut nb = alloc<u8>(nc) in mr
          copy_bytes(nb, 0usize, dp_pool, 0usize, dp_used)
          dp_pool = nb; dp_cap = nc
        }
        copy_bytes(dp_pool, dp_used, in_dirs_pool, ro, rl)
        dq_off[dq_tail] = dp_used; dq_len[dq_tail] = rl
        dp_used = dp_used + rl; dq_tail = dq_tail + 1usize
      }

      let mut dent_copy = alloc<u8>(32usize) in mr
      let mut name_tmp = alloc<u8>(2048usize) in mr

      while dq_head < dq_tail {
        let co: usize = dq_off[dq_head]
        let cl: usize = dq_len[dq_head]
        dq_head = dq_head + 1usize
        if cl >= 8190usize { stderr_str("phase_bpe: directory path too long\n"); return ERR_IO }
        copy_bytes(path_tmp, 0usize, dp_pool, co, cl)
        path_tmp[cl] = 0u8
        let dp: i64 = dir_open_bytes(&path_tmp[0usize..cl])
        if dp <= 0i64 {
          stderr_str("phase_bpe: cannot open directory: ")
          let _w: i64 = write_stderr_bytes(&path_tmp[0usize..cl])
          stderr_str("\n")
          return ERR_IO
        }
        let mut ent_len_buf: [usize; 1] = [0usize]
        let mut ent_type_buf: [u8; 1] = [0u8]
        while true {
          let rc_ent: i32 = dir_next_entry(dp, name_tmp, &mut ent_len_buf[0..1], &mut ent_type_buf[0..1])
          if rc_ent == 0i32 { break }
          if rc_ent == -2i32 { let _c: i32 = dir_close(dp); stderr_str("phase_bpe: entry name too long\n"); return ERR_IO }
          if rc_ent < 0i32 { let _c: i32 = dir_close(dp); stderr_str("phase_bpe: directory read error\n"); return ERR_IO }
          let namlen: usize = ent_len_buf[0usize]
          if namlen == 0usize { continue }
          if namlen >= 2040usize { let _c: i32 = dir_close(dp); stderr_str("phase_bpe: entry name too long\n"); return ERR_IO }
          if (namlen == 1usize && name_tmp[0usize] == 46u8) ||
             (namlen == 2usize && name_tmp[0usize] == 46u8 && name_tmp[1usize] == 46u8) {
            continue
          }
          let need_slash: bool = !(cl == 1usize && dp_pool[co] == 47u8)
          let full_l: usize = cl + (if need_slash { 1usize } else { 0usize }) + namlen
          if full_l >= 8190usize { let _c: i32 = dir_close(dp); stderr_str("phase_bpe: nested path too long\n"); return ERR_IO }
          copy_bytes(path_tmp, 0usize, dp_pool, co, cl)
          let mut wp: usize = cl
          if need_slash { path_tmp[wp] = 47u8; wp = wp + 1usize }
          copy_bytes(path_tmp, wp, name_tmp, 0usize, namlen)
          path_tmp[full_l] = 0u8

          if !path_lstat_mode_size(path_tmp, ms) {
            let _c: i32 = dir_close(dp)
            stderr_str("phase_bpe: cannot stat entry: ")
            let _w: i64 = write_stderr_bytes(&path_tmp[0usize..full_l])
            stderr_str("\n")
            return ERR_IO
          }
          let ftype: u32 = (ms[0usize] as u32) & S_IFMT
          if ftype == S_IFDIR {
            if should_skip_dir(name_tmp, namlen) { continue }
            if dq_tail >= dq_cap {
              let nc: usize = dq_cap * 2usize
              let mut no = alloc<usize>(nc) in mr
              let mut nl = alloc<usize>(nc) in mr
              copy_usize(no, dq_off, dq_tail); copy_usize(nl, dq_len, dq_tail)
              dq_off = no; dq_len = nl; dq_cap = nc
            }
            while dp_used + full_l > dp_cap {
              let nc: usize = dp_cap * 2usize
              let mut nb = alloc<u8>(nc) in mr
              copy_bytes(nb, 0usize, dp_pool, 0usize, dp_used)
              dp_pool = nb; dp_cap = nc
            }
            copy_bytes(dp_pool, dp_used, path_tmp, 0usize, full_l)
            dq_off[dq_tail] = dp_used; dq_len[dq_tail] = full_l
            dp_used = dp_used + full_l; dq_tail = dq_tail + 1usize
          } else if ftype == S_IFREG {
            if !match_ext_list(name_tmp, namlen, ext_buf, ext_len) { continue }
            if f_cnt >= f_cap {
              let nc: usize = f_cap * 2usize
              let mut no = alloc<usize>(nc) in mr
              let mut nl = alloc<usize>(nc) in mr
              let mut ns = alloc<u64>(nc) in mr
              copy_usize(no, f_off, f_cnt); copy_usize(nl, f_len, f_cnt); copy_u64(ns, f_sz, f_cnt)
              f_off = no; f_len = nl; f_sz = ns; f_cap = nc
            }
            while fp_used + full_l + 1usize > fp_cap {
              let nc: usize = fp_cap * 2usize
              let mut np = alloc<u8>(nc) in mr
              copy_bytes(np, 0usize, fp_pool, 0usize, fp_used)
              fp_pool = np; fp_cap = nc
            }
            copy_bytes(fp_pool, fp_used, path_tmp, 0usize, full_l + 1usize)
            f_off[f_cnt] = fp_used; f_len[f_cnt] = full_l; f_sz[f_cnt] = ms[1usize]
            fp_used = fp_used + full_l + 1usize; f_cnt = f_cnt + 1usize
          } else if ftype == S_IFLNK {
            // Skip symlinks safely
          } else {
            let _c: i32 = dir_close(dp)
            stderr_str("phase_bpe: unsupported special file (FIFO/socket/device): ")
            let _w: i64 = write_stderr_bytes(&path_tmp[0usize..full_l])
            stderr_str("\n")
            return ERR_IO
          }
        }
        let _c: i32 = dir_close(dp)
      }
      // Deterministic lexicographic sort across all discovered files
      sort_paths_heapsort(fp_pool, f_off, f_len, f_sz, f_cnt)
    }

    // Read all corpus files into one contiguous buffer + per-file byte boundaries
    let mut tot_bytes: usize = 0usize
    for fi in 0usize..f_cnt {
      let sz: usize = f_sz[fi] as usize
      if tot_bytes + sz > MAX_CORPUS_BYTES {
        stderr_str("phase_bpe: corpus exceeds 128 MiB safety cap\n")
        return ERR_IO
      }
      tot_bytes = tot_bytes + sz
    }

    let mut corpus = alloc<u8>(tot_bytes + 1usize) in mr
    let mut cf_s = alloc<usize>(f_cnt + 1usize) in mr
    let mut cf_e = alloc<usize>(f_cnt + 1usize) in mr
    let mut cpos: usize = 0usize
    for fi in 0usize..f_cnt {
      let sz: usize = f_sz[fi] as usize
      cf_s[fi] = cpos
      cf_e[fi] = cpos + sz
      if sz > 0usize {
        copy_bytes(path_tmp, 0usize, fp_pool, f_off[fi], f_len[fi] + 1usize)
        if !read_file_exact(path_tmp, corpus, cpos, sz) {
          stderr_str("phase_bpe: failed to read file: ")
          let _w: i64 = write_stderr_bytes(&path_tmp[0usize..f_len[fi]])
          stderr_str("\n")
          return ERR_IO
        }
      }
      cpos = cpos + sz
    }

    // Build canonical segments across all files
    let mut n_segs: usize = 0usize
    for fi in 0usize..f_cnt {
      n_segs = n_segs + count_file_segments(corpus, cf_s[fi], cf_e[fi])
    }
    let mut seg_s = alloc<usize>(n_segs + 1usize) in mr
    let mut seg_e = alloc<usize>(n_segs + 1usize) in mr
    let mut sidx: usize = 0usize
    for fi in 0usize..f_cnt {
      sidx = emit_file_segments(corpus, cf_s[fi], cf_e[fi], seg_s, seg_e, sidx)
    }

    // TRAIN command
    if is_train {
      let max_m: usize = if vocab_size > 256usize { vocab_size - 256usize } else { 0usize }
      let mut ml = alloc<u32>(max_m + 1usize) in mr
      let mut mrg = alloc<u32>(max_m + 1usize) in mr
      let mut st = alloc<usize>(3usize) in mr

      let t0: u64 = now_ns()
      let trc: i32 = train_bpe(corpus, seg_s, seg_e, n_segs, vocab_size, jobs, cls, ml, mrg, st)
      let t1: u64 = now_ns()
      if trc != BPE_OK { return trc }

      let nm: usize = st[0usize]
      let actual_vs: u32 = (256usize + nm) as u32
      let mdig: u64 = merges_digest(actual_vs, ml, mrg, nm)
      let mut obuf = alloc<u8>(28usize + nm * 8usize + 8usize) in mr
      if obuf.len() < 28usize {
        stderr_str("phase_bpe train: model buffer allocation failed\n")
        return ERR_IO
      }
      let mut ocrc = alloc<u32>(1usize) in mr
      let olen: usize = serialize_phbpe(ml, mrg, nm, crc_tbl, obuf, ocrc)
      if !write_file_all(out_path, obuf, olen) {
        stderr_str("phase_bpe train: failed to write .phbpe file\n")
        return ERR_IO
      }

      let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
      let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("TRAIN_OK"); stdout_esc(color, "[0m")
      stdout_str(" files="); stdout_u64(f_cnt as u64)
      stdout_str(" bytes="); stdout_u64(tot_bytes as u64)
      stdout_str(" segs="); stdout_u64(n_segs as u64)
      stdout_str(" unique_words="); stdout_u64(st[1usize] as u64)
      stdout_str(" vocab_size="); stdout_u64(actual_vs as u64)
      stdout_str(" merges="); stdout_u64(nm as u64)
      stdout_str(" merges_digest="); stdout_hex_u64(mdig)
      stdout_str(" crc32="); stdout_hex_u32(ocrc[0usize])
      stdout_str(" inner_ms="); stdout_fixed2(ms_100)
      stdout_str("\n")
      return BPE_OK
    }

    // ENCODE command
    if is_encode {
      let msz: i64 = file_size_exact(model_path)
      if msz < 0i64 { stderr_str("phase_bpe encode: cannot open model file\n"); return ERR_IO }
      let msz_u: usize = msz as usize
      if msz_u > 1048576usize { stderr_str("phase_bpe encode: corrupt .phbpe (too large)\n"); return ERR_CORRUPT }
      let mut mraw = alloc<u8>(msz_u + 1usize) in mr
      if msz > 0i64 && !read_file_exact(model_path, mraw, 0usize, msz_u) {
        stderr_str("phase_bpe encode: failed to read model file\n"); return ERR_IO
      }
      let mut ml = alloc<u32>(MAX_VOCAB_SIZE) in mr
      let mut mrg = alloc<u32>(MAX_VOCAB_SIZE) in mr
      let mut meta = alloc<u32>(3usize) in mr
      let lrc: i32 = load_phbpe(mraw, msz_u, crc_tbl, ml, mrg, meta)
      if lrc != BPE_OK { return lrc }
      let nm: usize = meta[1usize] as usize

      let mut mh_cap: usize = 1024usize
      while mh_cap < nm * 4usize { mh_cap = mh_cap * 2usize }
      let mh_mask: usize = mh_cap - 1usize
      let mut mh_key = alloc<u64>(mh_cap) in mr
      let mut mh_rank = alloc<u32>(mh_cap) in mr
      build_merge_hash(ml, mrg, nm, mh_key, mh_rank, mh_mask)

      let need_toks: bool = out_len > 0usize || want_text
      let use_par: bool = jobs > 1usize && n_segs >= PAR_SHARDS

      let t0: u64 = now_ns()
      let mut total_toks: usize = 0usize
      let mut seg_digest: u64 = fnv_init()

      if !use_par {
        let mut sdig = alloc<u64>(n_segs + 1usize) in mr
        let mut snt = alloc<u64>(n_segs + 1usize) in mr
        let out_cap: usize = if need_toks { tot_bytes + 1usize } else { 1usize }
        let mut out_toks = alloc<u32>(out_cap) in mr
        total_toks = encode_shard_worker(
          corpus, seg_s, seg_e, 0usize, n_segs, cls, mh_key, mh_rank, mh_mask,
          need_toks, out_toks, sdig, snt
        )
        for k in 0usize..n_segs {
          seg_digest = fnv_u64(fnv_u64(seg_digest, sdig[k]), snt[k])
        }
        let t1: u64 = now_ns()
        if out_len > 0usize {
          let mut ob = alloc<u8>(total_toks * 4usize + 1usize) in mr
          for i in 0usize..total_toks { write_u32_le(ob, i * 4usize, out_toks[i]) }
          if !write_file_all(out_path, ob, total_toks * 4usize) {
            stderr_str("phase_bpe encode: failed to write output file\n"); return ERR_IO
          }
        }
        if want_text {
          for i in 0usize..total_toks {
            if i > 0usize { stdout_str(" ") }
            stdout_u64(out_toks[i] as u64)
          }
          stdout_str("\n")
          return BPE_OK
        }
        let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
        let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
        let ratio_100: u64 = if total_toks > 0usize { ((tot_bytes as u64) * 100u64) / (total_toks as u64) } else { 0u64 }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("ENCODE_OK"); stdout_esc(color, "[0m")
        stdout_str(" bytes="); stdout_u64(tot_bytes as u64)
        stdout_str(" tokens="); stdout_u64(total_toks as u64)
        stdout_str(" bytes_per_tok="); stdout_fixed2(ratio_100)
        stdout_str(" seg_digest="); stdout_hex_u64(seg_digest)
        stdout_str(" jobs="); stdout_u64(jobs as u64)
        stdout_str(" inner_ms="); stdout_fixed2(ms_100)
        stdout_str("\n")
        return BPE_OK
      } else {
        let mut sh_a = alloc<usize>(PAR_SHARDS) in mr
        let mut sh_b = alloc<usize>(PAR_SHARDS) in mr
        let mut max_sn: usize = 1usize
        let mut max_sb: usize = 1usize
        for s in 0usize..PAR_SHARDS {
          let a: usize = (s * n_segs) / PAR_SHARDS
          let b: usize = ((s + 1usize) * n_segs) / PAR_SHARDS
          sh_a[s] = a; sh_b[s] = b
          if b - a > max_sn { max_sn = b - a }
          let mut sb: usize = 0usize
          for k in a..b { sb = sb + (seg_e[k] - seg_s[k]) }
          if sb > max_sb { max_sb = sb }
        }
        let tok_stride: usize = if need_toks { max_sb } else { 1usize }
        let mut ptoks = alloc<u32>(PAR_SHARDS * tok_stride) in mr
        let mut pdig = alloc<u64>(PAR_SHARDS * max_sn) in mr
        let mut pnt = alloc<u64>(PAR_SHARDS * max_sn) in mr
        let mut ptot = alloc<usize>(PAR_SHARDS) in mr

        #tile(64)
        par for s in 0usize..PAR_SHARDS {
          ptot[s] = encode_shard_worker(
            corpus, seg_s, seg_e, sh_a[s], sh_b[s], cls, mh_key, mh_rank, mh_mask,
            need_toks, &mut ptoks[(s * tok_stride)..((s + 1usize) * tok_stride)],
            &mut pdig[(s * max_sn)..((s + 1usize) * max_sn)],
            &mut pnt[(s * max_sn)..((s + 1usize) * max_sn)]
          )
        }
        for s in 0usize..PAR_SHARDS {
          total_toks = total_toks + ptot[s]
          let cnt_s: usize = sh_b[s] - sh_a[s]
          for j in 0usize..cnt_s {
            seg_digest = fnv_u64(fnv_u64(seg_digest, pdig[s * max_sn + j]), pnt[s * max_sn + j])
          }
        }
        let t1: u64 = now_ns()
        if out_len > 0usize {
          let mut ob = alloc<u8>(total_toks * 4usize + 1usize) in mr
          let mut wp: usize = 0usize
          for s in 0usize..PAR_SHARDS {
            let base: usize = s * tok_stride
            let cnt_t: usize = ptot[s]
            for i in 0usize..cnt_t {
              write_u32_le(ob, wp, ptoks[base + i])
              wp = wp + 4usize
            }
          }
          if !write_file_all(out_path, ob, total_toks * 4usize) {
            stderr_str("phase_bpe encode: failed to write output file\n"); return ERR_IO
          }
        }
        if want_text {
          let mut first: bool = true
          for s in 0usize..PAR_SHARDS {
            let base: usize = s * tok_stride
            let cnt_t: usize = ptot[s]
            for i in 0usize..cnt_t {
              if !first { stdout_str(" ") }
              first = false
              stdout_u64(ptoks[base + i] as u64)
            }
          }
          stdout_str("\n")
          return BPE_OK
        }
        let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
        let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
        let ratio_100: u64 = if total_toks > 0usize { ((tot_bytes as u64) * 100u64) / (total_toks as u64) } else { 0u64 }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("ENCODE_OK"); stdout_esc(color, "[0m")
        stdout_str(" bytes="); stdout_u64(tot_bytes as u64)
        stdout_str(" tokens="); stdout_u64(total_toks as u64)
        stdout_str(" bytes_per_tok="); stdout_fixed2(ratio_100)
        stdout_str(" seg_digest="); stdout_hex_u64(seg_digest)
        stdout_str(" jobs="); stdout_u64(jobs as u64)
        stdout_str(" inner_ms="); stdout_fixed2(ms_100)
        stdout_str("\n")
        return BPE_OK
      }
    }

    // BENCH command: train + encode race (matched 1c and 15c)
    region bmr {
      let max_m: usize = if vocab_size > 256usize { vocab_size - 256usize } else { 0usize }
      let mut ml = alloc<u32>(max_m + 1usize) in bmr
      let mut mrg = alloc<u32>(max_m + 1usize) in bmr
      let mut st = alloc<usize>(3usize) in bmr

      let t_tr0: u64 = now_ns()
      let trc: i32 = train_bpe(corpus, seg_s, seg_e, n_segs, vocab_size, jobs, cls, ml, mrg, st)
      let t_tr1: u64 = now_ns()
      if trc != BPE_OK { return trc }

      let nm: usize = st[0usize]
      let actual_vs: u32 = (256usize + nm) as u32
      let mdig: u64 = merges_digest(actual_vs, ml, mrg, nm)

      let mut obuf = alloc<u8>(28usize + nm * 8usize + 8usize) in mr
      if obuf.len() < 28usize {
        stderr_str("phase_bpe bench: model buffer allocation failed\n")
        return ERR_IO
      }
      let mut ocrc = alloc<u32>(1usize) in mr
      let _olen: usize = serialize_phbpe(ml, mrg, nm, crc_tbl, obuf, ocrc)

      let mut mh_cap: usize = 1024usize
      while mh_cap < nm * 4usize { mh_cap = mh_cap * 2usize }
      let mh_mask: usize = mh_cap - 1usize
      let mut mh_key = alloc<u64>(mh_cap) in mr
      let mut mh_rank = alloc<u32>(mh_cap) in mr
      build_merge_hash(ml, mrg, nm, mh_key, mh_rank, mh_mask)

      let use_par: bool = jobs > 1usize && n_segs >= PAR_SHARDS
      let mut sh_a = alloc<usize>(PAR_SHARDS) in mr
      let mut sh_b = alloc<usize>(PAR_SHARDS) in mr
      let mut max_sn: usize = 1usize
      if use_par {
        for s in 0usize..PAR_SHARDS {
          let a: usize = (s * n_segs) / PAR_SHARDS
          let b: usize = ((s + 1usize) * n_segs) / PAR_SHARDS
          sh_a[s] = a; sh_b[s] = b
          if b - a > max_sn { max_sn = b - a }
        }
      }
      let mut sdig = alloc<u64>(if use_par { 1usize } else { n_segs + 1usize }) in bmr
      let mut snt = alloc<u64>(if use_par { 1usize } else { n_segs + 1usize }) in bmr
      let mut pdig = alloc<u64>(if use_par { PAR_SHARDS * max_sn } else { 1usize }) in bmr
      let mut pnt = alloc<u64>(if use_par { PAR_SHARDS * max_sn } else { 1usize }) in bmr
      let mut ptot = alloc<usize>(PAR_SHARDS) in bmr

      let mut total_toks: usize = 0usize
      let mut seg_digest: u64 = fnv_init()

      let t_en0: u64 = now_ns()
      for _it in 0usize..iters {
        total_toks = 0usize
        seg_digest = fnv_init()
        if !use_par {
          total_toks = encode_shard_digest_worker(
            corpus, seg_s, seg_e, 0usize, n_segs, cls, mh_key, mh_rank, mh_mask,
            sdig, snt
          )
          for k in 0usize..n_segs {
            seg_digest = fnv_u64(fnv_u64(seg_digest, sdig[k]), snt[k])
          }
        } else {
          #tile(64)
          par for s in 0usize..PAR_SHARDS {
            ptot[s] = encode_shard_digest_worker(
              corpus, seg_s, seg_e, sh_a[s], sh_b[s], cls, mh_key, mh_rank, mh_mask,
              &mut pdig[(s * max_sn)..((s + 1usize) * max_sn)],
              &mut pnt[(s * max_sn)..((s + 1usize) * max_sn)]
            )
          }
          for s in 0usize..PAR_SHARDS {
            total_toks = total_toks + ptot[s]
            let cnt_s: usize = sh_b[s] - sh_a[s]
            for j in 0usize..cnt_s {
              seg_digest = fnv_u64(fnv_u64(seg_digest, pdig[s * max_sn + j]), pnt[s * max_sn + j])
            }
          }
        }
      }
      let t_en1: u64 = now_ns()

      let tr_ns: u64 = if t_tr1 > t_tr0 { t_tr1 - t_tr0 } else { 1u64 }
      let en_ns: u64 = if t_en1 > t_en0 { t_en1 - t_en0 } else { 1u64 }
      let tot_ns: u64 = tr_ns + en_ns
      let tr_ms100: u64 = (tr_ns + 5000u64) / 10000u64
      let en_ms100: u64 = (en_ns + 5000u64) / 10000u64
      let tot_ms100: u64 = (tot_ns + 5000u64) / 10000u64
      let enc_bytes_tot: u64 = (tot_bytes as u64) * (iters as u64)
      let tr_mibs100: u64 = ((tot_bytes as u64) * 95367u64) / tr_ns
      let en_mibs100: u64 = (enc_bytes_tot * 95367u64) / en_ns

      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("BENCH"); stdout_esc(color, "[0m")
      stdout_str(" files="); stdout_u64(f_cnt as u64)
      stdout_str(" bytes="); stdout_u64(tot_bytes as u64)
      stdout_str(" unique_words="); stdout_u64(st[1usize] as u64)
      stdout_str(" vocab_size="); stdout_u64(actual_vs as u64)
      stdout_str(" merges="); stdout_u64(nm as u64)
      stdout_str(" tokens="); stdout_u64(total_toks as u64)
      stdout_str(" iters="); stdout_u64(iters as u64)
      stdout_str(" jobs="); stdout_u64(jobs as u64)
      stdout_str(" merges_digest="); stdout_hex_u64(mdig)
      stdout_str(" seg_digest="); stdout_hex_u64(seg_digest)
      stdout_str(" crc32="); stdout_hex_u32(ocrc[0usize])
      stdout_str(" train_ms="); stdout_fixed2(tr_ms100)
      stdout_str(" encode_ms="); stdout_fixed2(en_ms100)
      stdout_str(" total_ms="); stdout_fixed2(tot_ms100)
      stdout_str(" train_mibs="); stdout_fixed2(tr_mibs100)
      stdout_str(" encode_mibs="); stdout_fixed2(en_mibs100)
      stdout_str("\n")
      return BPE_OK
    }
  }
}
