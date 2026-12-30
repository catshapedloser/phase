use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// phase_btree_cow.ph - Pure-Phase Zero-Unsafe LMDB-Style CoW MVCC B+Tree Engine
// Fixed 4,096 B (512 x u64 word-aligned) pages, dual alternating meta-pages
// (slot = txid & 1), Castagnoli CRC-32C (0x82F63B78, slicing-by-4) checksum
// on every page, Copy-on-Write path cloning (never mutates committed pages),
// B+Tree leaf & internal node split / borrow / merge / root collapse, point
// get / put / delete, ordered range scans, MVCC snapshot isolation, deferred
// freelist reclamation (reclaim only when retired_txid <= oldest_snap_txid),
// crash-recovery meta fallback vs strict fail-closed verify-db, 15-core
// par for multi-shard batching, and 1600x900 RGBA8 DEFLATE Phase Quantum PNG.
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) via extern "C".

// Pure safe Phase I/O (zero unsafe, zero extern C).

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_CRC32C: i32 = -3i32
const ERR_TRUNCATED: i32 = -4i32
const ERR_TRAILING_GARBAGE: i32 = -5i32
const ERR_UNORDERED_KEYS: i32 = -6i32
const ERR_CYCLE: i32 = -7i32
const ERR_BAD_ROOT: i32 = -8i32
const ERR_CORRUPT_PAGE: i32 = -9i32
const ERR_CAPACITY: i32 = -10i32
const ERR_BAD_ARG: i32 = -11i32

const PAGE_SIZE: usize = 4096usize
const PAGE_WORDS: usize = 512usize
const PAGE_BODY: usize = 4092usize

// Magic "PBTC" in little-endian: 'P'=0x50, 'B'=0x42, 'T'=0x54, 'C'=0x43
const MAGIC_PBTC: u32 = 0x43544250u32
const FORMAT_VER: u32 = 1u32

// Page Types
const PT_META: u32 = 1u32
const PT_LEAF: u32 = 2u32
const PT_INTERNAL: u32 = 3u32
const PT_FREELIST: u32 = 4u32

// Word offsets inside 512-word (4,096 B) SoA pages
const LEAF_MAX: usize = 240usize
const LEAF_MIN: usize = 120usize
const LEAF_KEYS_W: usize = 4usize
const LEAF_VALS_W: usize = 244usize

const INT_MAX: usize = 330usize
const INT_MIN: usize = 165usize
const INT_KEYS_W: usize = 4usize
const INT_CH_W: usize = 334usize

const FREE_MAX: usize = 336usize
const FREE_TX_W: usize = 4usize
const FREE_PID_W: usize = 340usize

const MAX_DEPTH: usize = 16usize
const MAX_SNAPS: usize = 16usize
const MAX_PENDING_FREE: usize = 1024usize
const MAX_DB_PAGES: usize = 2048usize
const U64_MAX: u64 = 18446744073709551615u64
const MASK32: u64 = 0xFFFFFFFFu64

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// State array indices (st: [u64; 12])
const ST_TXID: usize = 0usize
const ST_ROOT: usize = 1usize
const ST_HEIGHT: usize = 2usize
const ST_LIVE_KEYS: usize = 3usize
const ST_FREE_ROOT: usize = 4usize
const ST_FREE_COUNT: usize = 5usize
const ST_TOTAL_PAGES: usize = 6usize
const ST_RECLAIMED: usize = 7usize
const ST_CAP_PAGES: usize = 8usize
const ST_PEND_LEN: usize = 9usize
const ST_IN_TX: usize = 10usize
const ST_DIRTY_LEN: usize = 11usize

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_MAGIC", "ERR_BAD_CRC32C", "ERR_TRUNCATED",
    "ERR_TRAILING_GARBAGE", "ERR_UNORDERED_KEYS", "ERR_CYCLE",
    "ERR_BAD_ROOT", "ERR_CORRUPT_PAGE", "ERR_CAPACITY", "ERR_BAD_ARG"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 11i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Word/Byte, Formatting, FNV-1a & File I/O Helpers
// ============================================================================

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn splitmix64(x0: u64) -> u64 {
  let mut z: u64 = x0 + 0x9E3779B97F4A7C15u64
  z = wrapping_mul(z ^ (z >> 30u64), 0xBF58476D1CE4E5B9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94D049BB133111EBu64)
  z ^ (z >> 31u64)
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
  let dsl: &mut [u8] = &mut dst[doff..(doff + len)]
  let ssl: &[u8] = &src[soff..(soff + len)]
  if dsl.len() >= len && ssl.len() >= len {
    copy_slice(dsl, ssl, len)
  }
}

fn zero_words(dst: &mut [u64], len: usize) -> ()
  requires dst.len() >= len
{
  for i in 0usize..len {
    dst[i] = 0u64
  }
}

fn zero_page(pages: &mut [u64], pid: usize) -> () {
  let base: usize = pid * 512usize
  if base + 512usize > pages.len { return }
  let psl: &mut [u64] = &mut pages[base..(base + 512usize)]
  if psl.len() >= 512usize {
    zero_words(psl, 512usize)
  }
}

fn copy_page_inner(pages: &mut [u64], db: usize, sb: usize) -> ()
  requires pages.len() >= db + 512usize && pages.len() >= sb + 512usize
{
  for i in 0usize..512usize {
    pages[db + i] = pages[sb + i]
  }
}

fn copy_page(pages: &mut [u64], dst_pid: usize, src_pid: usize) -> () {
  let db: usize = dst_pid * 512usize
  let sb: usize = src_pid * 512usize
  if db + 512usize > pages.len || sb + 512usize > pages.len { return }
  if dst_pid == src_pid { return }
  copy_page_inner(pages, db, sb)
}

fn wr_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o { return }
  b[o] = ((v >> 24u32) & 255u32) as u8
  b[o + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 3usize] = (v & 255u32) as u8
}

fn pages_to_bytes(pages: &[u64], n_pages: usize, out: &mut [u8]) -> ()
  requires pages.len() >= n_pages * 512usize && out.len() >= n_pages * 4096usize
{
  let n_words: usize = n_pages * 512usize
  for i in 0usize..n_words {
    let w: u64 = pages[i]
    let o: usize = i * 8usize
    out[o] = (w & 255u64) as u8
    out[o + 1usize] = ((w >> 8u64) & 255u64) as u8
    out[o + 2usize] = ((w >> 16u64) & 255u64) as u8
    out[o + 3usize] = ((w >> 24u64) & 255u64) as u8
    out[o + 4usize] = ((w >> 32u64) & 255u64) as u8
    out[o + 5usize] = ((w >> 40u64) & 255u64) as u8
    out[o + 6usize] = ((w >> 48u64) & 255u64) as u8
    out[o + 7usize] = ((w >> 56u64) & 255u64) as u8
  }
}

fn bytes_to_pages(buf: &[u8], n_pages: usize, pages: &mut [u64]) -> ()
  requires buf.len() >= n_pages * 4096usize && pages.len() >= n_pages * 512usize
{
  let n_words: usize = n_pages * 512usize
  for i in 0usize..n_words {
    let o: usize = i * 8usize
    pages[i] = (buf[o] as u64) | ((buf[o + 1usize] as u64) << 8u64) |
               ((buf[o + 2usize] as u64) << 16u64) | ((buf[o + 3usize] as u64) << 24u64) |
               ((buf[o + 4usize] as u64) << 32u64) | ((buf[o + 5usize] as u64) << 40u64) |
               ((buf[o + 6usize] as u64) << 48u64) | ((buf[o + 7usize] as u64) << 56u64)
  }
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
    let n: i64 = cli_arg_bytes(idx as usize, b)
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
  let n: i64 = cli_arg_bytes(idx as usize, dst)
  if n <= 0i64 { return 0usize }
  n as usize
}

fn env_no_color_set() -> bool {
  false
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
  if plen == 0usize || plen > 1000usize || plen > path.len() { emit_err_msg(ERR_IO, "invalid path length"); return -1i64 }
  let mh: i32 = open_ro(&path[0usize..plen])
  if mh < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(mh, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || (st_f[4usize] as usize) > max_len || (st_f[4usize] as usize) > out.len() {
    let _ = close_fd(mh)
    return -1i64
  }
  if st_f[4usize] == 0u64 {
    let _ = close_fd(mh)
    return 0i64
  }
  let mut total: usize = 0usize
  let need: usize = st_f[4usize] as usize
  while total < need {
    let n: i64 = read_fd_range(mh, &mut out[total..need], need - total)
    if n <= 0i64 {
      let _ = close_fd(mh)
      return -1i64
    }
    total = total + (n as usize)
  }
  let _ = close_fd(mh)
  total as i64
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> bool {
  plen > 0usize && plen <= 1000usize && plen <= path.len() && dlen <= data.len() && write_bytes(bytes_to_str(path, plen), &data[0usize..dlen]) >= 0i64
}

// ============================================================================
// 3. Castagnoli CRC-32C (0x82F63B78) Slicing-by-8 (Byte + Word) & IEEE CRC-32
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
  for k in 1usize..8usize {
    let prev_off: usize = (k - 1usize) * 256usize
    let cur_off: usize = k * 256usize
    for i in 0usize..256usize {
      let c: u32 = tbl[prev_off + i]
      tbl[cur_off + i] = (c >> 8u32) ^ tbl[(c & 255u32) as usize]
    }
  }
}

fn crc32c_buf(tbl: &[u32], buf: &[u8], len: usize) -> u32
  requires tbl.len() >= 2048usize && buf.len() >= len
{
  let mut crc: u32 = 0xFFFFFFFFu32
  let mut i: usize = 0usize
  while i + 4usize <= len {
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
  crc ^ 0xFFFFFFFFu32
}

// Direct 64-bit word slicing-by-8 CRC-32C over bytes [0..4092] of a 512-word page
fn crc32c_page_words(tbl: &[u32], pg: &[u64]) -> u32
  requires tbl.len() >= 2048usize && pg.len() >= 512usize
{
  let mut crc: u32 = 0xFFFFFFFFu32
  for i in 0usize..511usize {
    let w64: u64 = pg[i]
    let lo: u32 = crc ^ ((w64 & MASK32) as u32)
    let hi: u32 = (w64 >> 32u64) as u32
    crc = tbl[1792usize + ((lo & 255u32) as usize)] ^
          tbl[1536usize + (((lo >> 8u32) & 255u32) as usize)] ^
          tbl[1280usize + (((lo >> 16u32) & 255u32) as usize)] ^
          tbl[1024usize + (((lo >> 24u32) & 255u32) as usize)] ^
          tbl[768usize + ((hi & 255u32) as usize)] ^
          tbl[512usize + (((hi >> 8u32) & 255u32) as usize)] ^
          tbl[256usize + (((hi >> 16u32) & 255u32) as usize)] ^
          tbl[((hi >> 24u32) & 255u32) as usize]
  }
  let last_lo: u32 = (pg[511usize] & MASK32) as u32
  let d: u32 = crc ^ last_lo
  crc = tbl[768usize + ((d & 255u32) as usize)] ^
        tbl[512usize + (((d >> 8u32) & 255u32) as usize)] ^
        tbl[256usize + (((d >> 16u32) & 255u32) as usize)] ^
        tbl[((d >> 24u32) & 255u32) as usize]
  crc ^ 0xFFFFFFFFu32
}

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
// 4. Page Accessors (512-Word = 4,096 B Meta, Leaf, Internal, Freelist + CRC)
// ============================================================================

fn pack_u32_pair(lo: u32, hi: u32) -> u64 {
  (lo as u64) | ((hi as u64) << 32u64)
}

fn lo32(w: u64) -> u32 { (w & MASK32) as u32 }
fn hi32(w: u64) -> u32 { (w >> 32u64) as u32 }

fn seal_page(crc_tbl: &[u32], pages: &mut [u64], pid: usize) -> u32
  requires crc_tbl.len() >= 2048usize
{
  let base: usize = pid * 512usize
  if base + 512usize > pages.len { return 0u32 }
  let c: u32 = {
    let psl: &[u64] = &pages[base..(base + 512usize)]
    if psl.len() >= 512usize { crc32c_page_words(crc_tbl, psl) } else { 0u32 }
  }
  let w511: u64 = pages[base + 511usize]
  pages[base + 511usize] = (w511 & MASK32) | ((c as u64) << 32u64)
  c
}

fn check_page_crc(crc_tbl: &[u32], pages: &[u64], pid: usize) -> bool
  requires crc_tbl.len() >= 2048usize
{
  let base: usize = pid * 512usize
  if base + 512usize > pages.len { return false }
  let expected: u32 = hi32(pages[base + 511usize])
  let psl: &[u64] = &pages[base..(base + 512usize)]
  if psl.len() < 512usize { return false }
  let actual: u32 = crc32c_page_words(crc_tbl, psl)
  expected == actual
}

fn write_meta_page(crc_tbl: &[u32], pages: &mut [u64], slot: usize, st: &[u64]) -> u32
  requires crc_tbl.len() >= 2048usize && st.len() >= 12usize
{
  zero_page(pages, slot)
  let b: usize = slot * 512usize
  if b + 512usize > pages.len { return 0u32 }
  pages[b + 0usize] = pack_u32_pair(MAGIC_PBTC, FORMAT_VER)
  pages[b + 1usize] = pack_u32_pair(4096usize as u32, PT_META)
  pages[b + 2usize] = pack_u32_pair(slot as u32, st[2usize] as u32)
  pages[b + 3usize] = st[0usize]
  pages[b + 4usize] = pack_u32_pair(st[1usize] as u32, st[4usize] as u32)
  pages[b + 5usize] = pack_u32_pair(st[6usize] as u32, st[5usize] as u32)
  pages[b + 6usize] = st[3usize]
  pages[b + 7usize] = st[7usize]
  seal_page(crc_tbl, pages, slot)
}

fn validate_meta_page(crc_tbl: &[u32], pages: &[u64], n_pages: usize, slot: usize) -> i32
  requires crc_tbl.len() >= 2048usize
{
  if slot >= n_pages { return ERR_TRUNCATED }
  let b: usize = slot * 512usize
  if b + 512usize > pages.len { return ERR_TRUNCATED }
  let w0: u64 = pages[b + 0usize]
  let w1: u64 = pages[b + 1usize]
  let w2: u64 = pages[b + 2usize]
  if lo32(w0) != MAGIC_PBTC { return ERR_BAD_MAGIC }
  if hi32(w0) != FORMAT_VER || lo32(w1) != (4096usize as u32) ||
     hi32(w1) != PT_META || lo32(w2) != (slot as u32) {
    return ERR_BAD_MAGIC
  }
  if !check_page_crc(crc_tbl, pages, slot) { return ERR_BAD_CRC32C }
  OK
}

fn pg_id(pages: &[u64], pid: usize) -> u32 { lo32(pages[pid * 512usize + 0usize]) }
fn pg_type(pages: &[u64], pid: usize) -> u32 { hi32(pages[pid * 512usize + 0usize]) }
fn pg_nkeys(pages: &[u64], pid: usize) -> usize { lo32(pages[pid * 512usize + 1usize]) as usize }
fn pg_txid(pages: &[u64], pid: usize) -> u64 { pages[pid * 512usize + 2usize] }
fn pg_aux0(pages: &[u64], pid: usize) -> u32 { lo32(pages[pid * 512usize + 3usize]) }

fn pg_set_hdr(pages: &mut [u64], pid: usize, ptype: u32, nkeys: usize, txid: u64, aux0: u32) -> () {
  let b: usize = pid * 512usize
  pages[b + 0usize] = pack_u32_pair(pid as u32, ptype)
  pages[b + 1usize] = pack_u32_pair(nkeys as u32, 0u32)
  pages[b + 2usize] = txid
  pages[b + 3usize] = pack_u32_pair(aux0, 0u32)
}

fn pg_set_nkeys(pages: &mut [u64], pid: usize, nkeys: usize) -> () {
  pages[pid * 512usize + 1usize] = pack_u32_pair(nkeys as u32, 0u32)
}

fn pg_set_aux0(pages: &mut [u64], pid: usize, aux0: u32) -> () {
  pages[pid * 512usize + 3usize] = pack_u32_pair(aux0, 0u32)
}

fn leaf_key(pages: &[u64], pid: usize, idx: usize) -> u64 {
  pages[pid * 512usize + LEAF_KEYS_W + idx]
}
fn leaf_set_key(pages: &mut [u64], pid: usize, idx: usize, k: u64) -> () {
  pages[pid * 512usize + LEAF_KEYS_W + idx] = k
}
fn leaf_val(pages: &[u64], pid: usize, idx: usize) -> u64 {
  pages[pid * 512usize + LEAF_VALS_W + idx]
}
fn leaf_set_val(pages: &mut [u64], pid: usize, idx: usize, v: u64) -> () {
  pages[pid * 512usize + LEAF_VALS_W + idx] = v
}

fn int_key(pages: &[u64], pid: usize, idx: usize) -> u64 {
  pages[pid * 512usize + INT_KEYS_W + idx]
}
fn int_set_key(pages: &mut [u64], pid: usize, idx: usize, k: u64) -> () {
  pages[pid * 512usize + INT_KEYS_W + idx] = k
}
fn int_ch(pages: &[u64], pid: usize, idx: usize) -> u32 {
  let w: u64 = pages[pid * 512usize + INT_CH_W + (idx >> 1usize)]
  if (idx & 1usize) == 0usize { lo32(w) } else { hi32(w) }
}
fn int_set_ch(pages: &mut [u64], pid: usize, idx: usize, ch: u32) -> () {
  let wi: usize = pid * 512usize + INT_CH_W + (idx >> 1usize)
  let w: u64 = pages[wi]
  if (idx & 1usize) == 0usize {
    pages[wi] = (w & (MASK32 << 32u64)) | (ch as u64)
  } else {
    pages[wi] = (w & MASK32) | ((ch as u64) << 32u64)
  }
}

fn free_tx(pages: &[u64], pid: usize, idx: usize) -> u64 {
  pages[pid * 512usize + FREE_TX_W + idx]
}
fn free_set_tx(pages: &mut [u64], pid: usize, idx: usize, tx: u64) -> () {
  pages[pid * 512usize + FREE_TX_W + idx] = tx
}
fn free_pid(pages: &[u64], pid: usize, idx: usize) -> u32 {
  let w: u64 = pages[pid * 512usize + FREE_PID_W + (idx >> 1usize)]
  if (idx & 1usize) == 0usize { lo32(w) } else { hi32(w) }
}
fn free_set_pid(pages: &mut [u64], pid: usize, idx: usize, fp: u32) -> () {
  let wi: usize = pid * 512usize + FREE_PID_W + (idx >> 1usize)
  let w: u64 = pages[wi]
  if (idx & 1usize) == 0usize {
    pages[wi] = (w & (MASK32 << 32u64)) | (fp as u64)
  } else {
    pages[wi] = (w & MASK32) | ((fp as u64) << 32u64)
  }
}

fn leaf_bsearch_pg(pg: &[u64], k: u64) -> usize
  requires pg.len() >= 512usize
{
  let n: usize = lo32(pg[1usize]) as usize
  let mut lo: usize = 0usize
  let mut hi: usize = if n <= 240usize { n } else { 240usize }
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    if pg[4usize + (mid & 255usize)] < k {
      lo = mid + 1usize
    } else {
      hi = mid
    }
  }
  lo
}

fn leaf_bsearch(pages: &[u64], pid: usize, k: u64) -> usize {
  let base: usize = pid * 512usize
  if base + 512usize > pages.len { return 0usize }
  let psl: &[u64] = &pages[base..(base + 512usize)]
  if psl.len() < 512usize { return 0usize }
  leaf_bsearch_pg(psl, k)
}

fn int_bsearch_pg(pg: &[u64], k: u64) -> usize
  requires pg.len() >= 512usize
{
  let n: usize = lo32(pg[1usize]) as usize
  let mut lo: usize = 0usize
  let mut hi: usize = if n <= 330usize { n } else { 330usize }
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    let mm: usize = if mid < 330usize { mid } else { 0usize }
    if k >= pg[4usize + mm] {
      lo = mid + 1usize
    } else {
      hi = mid
    }
  }
  lo
}

fn int_bsearch(pages: &[u64], pid: usize, k: u64) -> usize {
  let base: usize = pid * 512usize
  if base + 512usize > pages.len { return 0usize }
  let psl: &[u64] = &pages[base..(base + 512usize)]
  if psl.len() < 512usize { return 0usize }
  int_bsearch_pg(psl, k)
}

// ============================================================================
// 5. DB Init, MVCC Snapshots, CoW Page Allocator & Deferred Freelist
// ============================================================================

fn db_init(crc_tbl: &[u32], pages: &mut [u64], cap_pages: usize, st: &mut [u64],
           snap_active: &mut [u8], snap_txid: &mut [u64], snap_root: &mut [u32],
           snap_height: &mut [u32], snap_keys: &mut [u64]) -> ()
  requires crc_tbl.len() >= 2048usize && st.len() >= 12usize &&
           snap_active.len() >= MAX_SNAPS && snap_txid.len() >= MAX_SNAPS &&
           snap_root.len() >= MAX_SNAPS && snap_height.len() >= MAX_SNAPS &&
           snap_keys.len() >= MAX_SNAPS
{
  st[0usize] = 0u64
  st[1usize] = 0u64
  st[2usize] = 0u64
  st[3usize] = 0u64
  st[4usize] = 0u64
  st[5usize] = 0u64
  st[6usize] = 2u64
  st[7usize] = 0u64
  st[8usize] = cap_pages as u64
  st[9usize] = 0u64
  st[10usize] = 0u64
  st[11usize] = 0u64
  for i in 0usize..MAX_SNAPS {
    snap_active[i] = 0u8
    snap_txid[i] = 0u64
    snap_root[i] = 0u32
    snap_height[i] = 0u32
    snap_keys[i] = 0u64
  }
  let _ = write_meta_page(crc_tbl, pages, 0usize, st)
  let _ = write_meta_page(crc_tbl, pages, 1usize, st)
}

fn snap_open(st: &[u64], snap_active: &mut [u8], snap_txid: &mut [u64],
             snap_root: &mut [u32], snap_height: &mut [u32], snap_keys: &mut [u64]) -> i32
  requires st.len() >= 12usize && snap_active.len() >= MAX_SNAPS &&
           snap_txid.len() >= MAX_SNAPS && snap_root.len() >= MAX_SNAPS &&
           snap_height.len() >= MAX_SNAPS && snap_keys.len() >= MAX_SNAPS
{
  for i in 0usize..MAX_SNAPS {
    if snap_active[i] == 0u8 {
      snap_active[i] = 1u8
      snap_txid[i] = st[0usize]
      snap_root[i] = st[1usize] as u32
      snap_height[i] = st[2usize] as u32
      snap_keys[i] = st[3usize]
      return i as i32
    }
  }
  -1i32
}

fn snap_close(snap_active: &mut [u8], sid: i32) -> ()
  requires snap_active.len() >= MAX_SNAPS
{
  if sid >= 0i32 && (sid as usize) < MAX_SNAPS {
    snap_active[sid as usize] = 0u8
  }
}

fn oldest_snap_txid(snap_active: &[u8], snap_txid: &[u64]) -> u64
  requires snap_active.len() >= MAX_SNAPS && snap_txid.len() >= MAX_SNAPS
{
  let mut oldest: u64 = U64_MAX
  for i in 0usize..MAX_SNAPS {
    if snap_active[i] != 0u8 && snap_txid[i] < oldest {
      oldest = snap_txid[i]
    }
  }
  oldest
}

fn record_dirty(st: &mut [u64], dirty_pids: &mut [u32], pid: u32) -> ()
  requires st.len() >= 12usize
{
  let dl: usize = st[11usize] as usize
  if dl < dirty_pids.len {
    dirty_pids[dl] = pid
    st[11usize] = (dl + 1usize) as u64
  }
}

fn retire_page(st: &mut [u64], pend_free: &mut [u32], pid: u32) -> ()
  requires st.len() >= 12usize
{
  if pid < 2u32 { return }
  let pl: usize = st[9usize] as usize
  if pl < pend_free.len {
    pend_free[pl] = pid
    st[9usize] = (pl + 1usize) as u64
  }
}

fn freelist_pop_reclaim(pages: &mut [u64], st: &mut [u64], pend_free: &mut [u32],
                        dirty_pids: &mut [u32], oldest_snap: u64) -> u32
  requires st.len() >= 12usize
{
  let cur_tx: u64 = st[0usize]
  let mut fpid: u32 = st[4usize] as u32
  let mut prev_pid: u32 = 0u32
  let mut hops: usize = 0usize
  while fpid >= 2u32 && hops < MAX_DB_PAGES {
    let n: usize = pg_nkeys(pages, fpid as usize)
    let mut found: usize = n
    let mut i: usize = 0usize
    while i < n {
      let rtx: u64 = free_tx(pages, fpid as usize, i)
      if rtx <= oldest_snap && rtx < cur_tx {
        found = i
        i = n
      } else {
        i = i + 1usize
      }
    }
    if found < n {
      let mut work_pid: u32 = fpid
      if pg_txid(pages, fpid as usize) < cur_tx {
        let tot: usize = st[6usize] as usize
        if tot >= (st[8usize] as usize) { return 0u32 }
        work_pid = tot as u32
        st[6usize] = (tot + 1usize) as u64
        copy_page(pages, work_pid as usize, fpid as usize)
        pg_set_hdr(pages, work_pid as usize, PT_FREELIST, n, cur_tx, pg_aux0(pages, fpid as usize))
        record_dirty(st, dirty_pids, work_pid)
        retire_page(st, pend_free, fpid)
        if prev_pid == 0u32 {
          st[4usize] = work_pid as u64
        } else {
          pg_set_aux0(pages, prev_pid as usize, work_pid)
        }
      }
      let out_pid: u32 = free_pid(pages, work_pid as usize, found)
      let last: usize = n - 1usize
      if found < last {
        free_set_tx(pages, work_pid as usize, found, free_tx(pages, work_pid as usize, last))
        free_set_pid(pages, work_pid as usize, found, free_pid(pages, work_pid as usize, last))
      }
      pg_set_nkeys(pages, work_pid as usize, last)
      st[5usize] = st[5usize] - 1u64
      st[7usize] = st[7usize] + 1u64
      return out_pid
    }
    if pg_txid(pages, fpid as usize) < cur_tx { return 0u32 }
    prev_pid = fpid
    fpid = pg_aux0(pages, fpid as usize)
    hops = hops + 1usize
  }
  0u32
}

fn alloc_page(pages: &mut [u64], st: &mut [u64], pend_free: &mut [u32],
              dirty_pids: &mut [u32], oldest_snap: u64, ptype: u32) -> u32
  requires st.len() >= 12usize
{
  let mut pid: u32 = 0u32
  if st[5usize] > 0u64 {
    pid = freelist_pop_reclaim(pages, st, pend_free, dirty_pids, oldest_snap)
  }
  if pid == 0u32 {
    let tot: usize = st[6usize] as usize
    if tot >= (st[8usize] as usize) { return 0u32 }
    pid = tot as u32
    st[6usize] = (tot + 1usize) as u64
  }
  zero_page(pages, pid as usize)
  pg_set_hdr(pages, pid as usize, ptype, 0usize, st[0usize], 0u32)
  record_dirty(st, dirty_pids, pid)
  pid
}

fn cow_clone_page(pages: &mut [u64], st: &mut [u64], pend_free: &mut [u32],
                  dirty_pids: &mut [u32], oldest_snap: u64, pid: u32) -> u32
  requires st.len() >= 12usize
{
  let cur_tx: u64 = st[0usize]
  if pg_txid(pages, pid as usize) == cur_tx { return pid }
  let ptype: u32 = pg_type(pages, pid as usize)
  let nkeys: usize = pg_nkeys(pages, pid as usize)
  let aux0: u32 = pg_aux0(pages, pid as usize)
  let npid: u32 = alloc_page(pages, st, pend_free, dirty_pids, oldest_snap, ptype)
  if npid == 0u32 { return 0u32 }
  copy_page(pages, npid as usize, pid as usize)
  pg_set_hdr(pages, npid as usize, ptype, nkeys, cur_tx, aux0)
  retire_page(st, pend_free, pid)
  npid
}

fn tx_begin(st: &mut [u64]) -> ()
  requires st.len() >= 12usize
{
  st[0usize] = st[0usize] + 1u64
  st[9usize] = 0u64
  st[11usize] = 0u64
  st[10usize] = 1u64
}

fn tx_commit(crc_tbl: &[u32], pages: &mut [u64], st: &mut [u64],
             pend_free: &mut [u32], dirty_pids: &mut [u32]) -> i32
  requires crc_tbl.len() >= 2048usize && st.len() >= 12usize
{
  let cur_tx: u64 = st[0usize]
  let mut pi: usize = 0usize
  let plen: usize = st[9usize] as usize

  while pi < plen {
    let froot: u32 = st[4usize] as u32
    let mut target: u32 = 0u32
    if froot >= 2u32 && pg_txid(pages, froot as usize) == cur_tx && pg_nkeys(pages, froot as usize) < FREE_MAX {
      target = froot
    } else if froot >= 2u32 && pg_nkeys(pages, froot as usize) < FREE_MAX {
      let tot: usize = st[6usize] as usize
      if tot >= (st[8usize] as usize) { return ERR_CAPACITY }
      target = tot as u32
      st[6usize] = (tot + 1usize) as u64
      let fnk: usize = pg_nkeys(pages, froot as usize)
      let faux: u32 = pg_aux0(pages, froot as usize)
      copy_page(pages, target as usize, froot as usize)
      pg_set_hdr(pages, target as usize, PT_FREELIST, fnk, cur_tx, faux)
      record_dirty(st, dirty_pids, target)
      st[4usize] = target as u64
      let cur_p: usize = st[9usize] as usize
      if cur_p < pend_free.len {
        pend_free[cur_p] = froot
        st[9usize] = (cur_p + 1usize) as u64
      }
    } else {
      let tot: usize = st[6usize] as usize
      if tot >= (st[8usize] as usize) { return ERR_CAPACITY }
      target = tot as u32
      st[6usize] = (tot + 1usize) as u64
      zero_page(pages, target as usize)
      pg_set_hdr(pages, target as usize, PT_FREELIST, 0usize, cur_tx, froot)
      record_dirty(st, dirty_pids, target)
      st[4usize] = target as u64
    }
    let mut n: usize = pg_nkeys(pages, target as usize)
    let cur_plen: usize = st[9usize] as usize
    while pi < cur_plen && n < FREE_MAX {
      free_set_tx(pages, target as usize, n, cur_tx)
      free_set_pid(pages, target as usize, n, pend_free[pi])
      n = n + 1usize
      pi = pi + 1usize
      st[5usize] = st[5usize] + 1u64
    }
    pg_set_nkeys(pages, target as usize, n)
  }

  let dlen: usize = st[11usize] as usize
  for i in 0usize..dlen {
    let dp: usize = dirty_pids[i] as usize
    if dp >= 2usize && dp < (st[6usize] as usize) {
      let _ = seal_page(crc_tbl, pages, dp)
    }
  }

  let slot: usize = (cur_tx & 1u64) as usize
  let _ = write_meta_page(crc_tbl, pages, slot, st)
  st[9usize] = 0u64
  st[11usize] = 0u64
  st[10usize] = 0u64
  OK
}

// ============================================================================
// 6. B+Tree Point Get, Ordered Range Scan, CoW Put & CoW Delete
// ============================================================================

fn btree_get(pages: &[u64], root_pid: u32, key: u64, out_val: &mut [u64]) -> bool
  requires out_val.len() >= 1usize
{
  if root_pid < 2u32 { return false }
  let mut pid: u32 = root_pid
  let mut d: usize = 0usize
  while d < 16usize {
    let pt: u32 = pg_type(pages, pid as usize)
    if pt == PT_LEAF {
      let n: usize = pg_nkeys(pages, pid as usize)
      let idx: usize = leaf_bsearch(pages, pid as usize, key)
      if idx < n && leaf_key(pages, pid as usize, idx) == key {
        out_val[0usize] = leaf_val(pages, pid as usize, idx)
        return true
      }
      return false
    } else if pt == PT_INTERNAL {
      let ci: usize = int_bsearch(pages, pid as usize, key)
      pid = int_ch(pages, pid as usize, ci)
      if pid < 2u32 { return false }
    } else {
      return false
    }
    d = d + 1usize
  }
  false
}

fn btree_range_scan(pages: &[u64], root_pid: u32, lo_key: u64, hi_key: u64,
                    stk_pid: &mut [u32], stk_idx: &mut [usize], out_dig: &mut [u64]) -> u64
  requires stk_pid.len() >= 16usize && stk_idx.len() >= 16usize && out_dig.len() >= 1usize
{
  let mut h: u64 = FNV_OFFSET
  let mut cnt: u64 = 0u64
  if root_pid < 2u32 || lo_key > hi_key {
    out_dig[0usize] = h
    return 0u64
  }
  let mut depth: usize = 0usize
  let mut pid: u32 = root_pid
  while depth < 16usize {
    let pt: u32 = pg_type(pages, pid as usize)
    if pt == PT_LEAF {
      stk_pid[depth] = pid
      stk_idx[depth] = leaf_bsearch(pages, pid as usize, lo_key)
      depth = depth + 1usize
      break
    } else if pt == PT_INTERNAL {
      let ci: usize = int_bsearch(pages, pid as usize, lo_key)
      stk_pid[depth] = pid
      stk_idx[depth] = ci
      depth = depth + 1usize
      pid = int_ch(pages, pid as usize, ci)
      if pid < 2u32 { out_dig[0usize] = h; return 0u64 }
    } else {
      out_dig[0usize] = h
      return 0u64
    }
  }

  let mut done: bool = false
  while !done && depth > 0usize {
    let lpid: u32 = stk_pid[depth - 1usize]
    let n: usize = pg_nkeys(pages, lpid as usize)
    let mut i: usize = stk_idx[depth - 1usize]
    while i < n {
      let k: u64 = leaf_key(pages, lpid as usize, i)
      if k > hi_key {
        done = true
        break
      }
      let v: u64 = leaf_val(pages, lpid as usize, i)
      h = fnv1a_u64(h, k)
      h = fnv1a_u64(h, v)
      cnt = cnt + 1u64
      i = i + 1usize
    }
    if done { break }
    depth = depth - 1usize
    let mut moved: bool = false
    while depth > 0usize {
      let ppid: u32 = stk_pid[depth - 1usize]
      let pn: usize = pg_nkeys(pages, ppid as usize)
      let next_ci: usize = stk_idx[depth - 1usize] + 1usize
      if next_ci <= pn {
        stk_idx[depth - 1usize] = next_ci
        let mut cpid: u32 = int_ch(pages, ppid as usize, next_ci)
        while depth < 16usize && cpid >= 2u32 {
          let cpt: u32 = pg_type(pages, cpid as usize)
          stk_pid[depth] = cpid
          stk_idx[depth] = 0usize
          depth = depth + 1usize
          if cpt == PT_LEAF { break }
          cpid = int_ch(pages, cpid as usize, 0usize)
        }
        moved = true
        break
      }
      depth = depth - 1usize
    }
    if !moved { break }
  }
  out_dig[0usize] = h
  cnt
}

fn leaf_insert_at_pg(pg: &mut [u64], idx: usize, k: u64, v: u64) -> ()
  requires pg.len() >= 512usize
{
  let n: usize = lo32(pg[1usize]) as usize
  if n >= 240usize || idx > n { return }
  let mut i: usize = n
  while i > idx {
    let im1: usize = (i - 1usize) & 255usize
    let ii: usize = i & 255usize
    pg[4usize + ii] = pg[4usize + im1]
    pg[244usize + ii] = pg[244usize + im1]
    i = i - 1usize
  }
  let ix: usize = idx & 255usize
  pg[4usize + ix] = k
  pg[244usize + ix] = v
  pg[1usize] = pack_u32_pair((n + 1usize) as u32, 0u32)
}

fn leaf_insert_at(pages: &mut [u64], pid: usize, idx: usize, k: u64, v: u64) -> () {
  let base: usize = pid * 512usize
  if base + 512usize > pages.len { return }
  let psl: &mut [u64] = &mut pages[base..(base + 512usize)]
  if psl.len() >= 512usize {
    leaf_insert_at_pg(psl, idx, k, v)
  }
}

fn leaf_remove_at_pg(pg: &mut [u64], idx: usize) -> ()
  requires pg.len() >= 512usize
{
  let n: usize = lo32(pg[1usize]) as usize
  if n == 0usize || idx >= n || n > 240usize { return }
  let mut i: usize = idx
  while i + 1usize < n {
    let ip1: usize = (i + 1usize) & 255usize
    let ii: usize = i & 255usize
    pg[4usize + ii] = pg[4usize + ip1]
    pg[244usize + ii] = pg[244usize + ip1]
    i = i + 1usize
  }
  pg[1usize] = pack_u32_pair((n - 1usize) as u32, 0u32)
}

fn leaf_remove_at(pages: &mut [u64], pid: usize, idx: usize) -> () {
  let base: usize = pid * 512usize
  if base + 512usize > pages.len { return }
  let psl: &mut [u64] = &mut pages[base..(base + 512usize)]
  if psl.len() >= 512usize {
    leaf_remove_at_pg(psl, idx)
  }
}

fn int_insert_at(pages: &mut [u64], pid: usize, idx: usize, sep: u64, right_ch: u32) -> () {
  let n: usize = pg_nkeys(pages, pid)
  let mut i: usize = n
  while i > idx {
    int_set_key(pages, pid, i, int_key(pages, pid, i - 1usize))
    int_set_ch(pages, pid, i + 1usize, int_ch(pages, pid, i))
    i = i - 1usize
  }
  int_set_key(pages, pid, idx, sep)
  int_set_ch(pages, pid, idx + 1usize, right_ch)
  pg_set_nkeys(pages, pid, n + 1usize)
}

fn int_remove_at(pages: &mut [u64], pid: usize, key_idx: usize, ch_idx: usize) -> () {
  let n: usize = pg_nkeys(pages, pid)
  let mut i: usize = key_idx
  while i + 1usize < n {
    int_set_key(pages, pid, i, int_key(pages, pid, i + 1usize))
    i = i + 1usize
  }
  let mut j: usize = ch_idx
  while j < n {
    int_set_ch(pages, pid, j, int_ch(pages, pid, j + 1usize))
    j = j + 1usize
  }
  pg_set_nkeys(pages, pid, n - 1usize)
}

fn btree_put(pages: &mut [u64], st: &mut [u64], pend_free: &mut [u32],
             dirty_pids: &mut [u32], oldest_snap: u64,
             path_pid: &mut [u32], path_idx: &mut [usize],
             key: u64, val: u64) -> i32
  requires st.len() >= 12usize && path_pid.len() >= 16usize && path_idx.len() >= 16usize
{
  let root: u32 = st[1usize] as u32
  if root < 2u32 {
    let lpid: u32 = alloc_page(pages, st, pend_free, dirty_pids, oldest_snap, PT_LEAF)
    if lpid == 0u32 { return ERR_CAPACITY }
    leaf_set_key(pages, lpid as usize, 0usize, key)
    leaf_set_val(pages, lpid as usize, 0usize, val)
    pg_set_nkeys(pages, lpid as usize, 1usize)
    st[1usize] = lpid as u64
    st[2usize] = 1u64
    st[3usize] = 1u64
    return OK
  }

  let mut depth: usize = 0usize
  let mut pid: u32 = root
  while depth < 16usize {
    let pt: u32 = pg_type(pages, pid as usize)
    if pt == PT_LEAF {
      path_pid[depth] = pid
      path_idx[depth] = 0usize
      depth = depth + 1usize
      break
    }
    let ci: usize = int_bsearch(pages, pid as usize, key)
    path_pid[depth] = pid
    path_idx[depth] = ci
    depth = depth + 1usize
    pid = int_ch(pages, pid as usize, ci)
  }

  let leaf_d: usize = depth - 1usize
  let old_lpid: u32 = path_pid[leaf_d]
  let lpid: u32 = cow_clone_page(pages, st, pend_free, dirty_pids, oldest_snap, old_lpid)
  if lpid == 0u32 { return ERR_CAPACITY }
  path_pid[leaf_d] = lpid

  let n: usize = pg_nkeys(pages, lpid as usize)
  let pos: usize = leaf_bsearch(pages, lpid as usize, key)

  let mut has_split: bool = false
  let mut split_sep: u64 = 0u64
  let mut split_right: u32 = 0u32

  if pos < n && leaf_key(pages, lpid as usize, pos) == key {
    leaf_set_val(pages, lpid as usize, pos, val)
  } else {
    st[3usize] = st[3usize] + 1u64
    if n < LEAF_MAX {
      leaf_insert_at(pages, lpid as usize, pos, key, val)
    } else {
      let rpid: u32 = alloc_page(pages, st, pend_free, dirty_pids, oldest_snap, PT_LEAF)
      if rpid == 0u32 { return ERR_CAPACITY }
      let mid: usize = (LEAF_MAX + 1usize) / 2usize
      if pos < mid {
        let rcnt: usize = LEAF_MAX - (mid - 1usize)
        for i in 0usize..rcnt {
          leaf_set_key(pages, rpid as usize, i, leaf_key(pages, lpid as usize, mid - 1usize + i))
          leaf_set_val(pages, rpid as usize, i, leaf_val(pages, lpid as usize, mid - 1usize + i))
        }
        pg_set_nkeys(pages, rpid as usize, rcnt)
        pg_set_nkeys(pages, lpid as usize, mid - 1usize)
        leaf_insert_at(pages, lpid as usize, pos, key, val)
      } else {
        let rcnt: usize = LEAF_MAX - mid
        for i in 0usize..rcnt {
          leaf_set_key(pages, rpid as usize, i, leaf_key(pages, lpid as usize, mid + i))
          leaf_set_val(pages, rpid as usize, i, leaf_val(pages, lpid as usize, mid + i))
        }
        pg_set_nkeys(pages, rpid as usize, rcnt)
        pg_set_nkeys(pages, lpid as usize, mid)
        leaf_insert_at(pages, rpid as usize, pos - mid, key, val)
      }
      has_split = true
      split_sep = leaf_key(pages, rpid as usize, 0usize)
      split_right = rpid
    }
  }

  let mut cur_child: u32 = lpid
  let mut d: usize = leaf_d
  while d > 0usize {
    d = d - 1usize
    let old_ppid: u32 = path_pid[d]
    let ci: usize = path_idx[d]
    let ppid: u32 = cow_clone_page(pages, st, pend_free, dirty_pids, oldest_snap, old_ppid)
    if ppid == 0u32 { return ERR_CAPACITY }
    int_set_ch(pages, ppid as usize, ci, cur_child)
    if has_split {
      let pn: usize = pg_nkeys(pages, ppid as usize)
      if pn < INT_MAX {
        int_insert_at(pages, ppid as usize, ci, split_sep, split_right)
        has_split = false
      } else {
        let rpid: u32 = alloc_page(pages, st, pend_free, dirty_pids, oldest_snap, PT_INTERNAL)
        if rpid == 0u32 { return ERR_CAPACITY }
        let mid: usize = INT_MAX / 2usize
        let mut promo: u64 = 0u64
        if ci < mid {
          promo = int_key(pages, ppid as usize, mid - 1usize)
          let rcnt: usize = INT_MAX - mid
          int_set_ch(pages, rpid as usize, 0usize, int_ch(pages, ppid as usize, mid))
          for i in 0usize..rcnt {
            int_set_key(pages, rpid as usize, i, int_key(pages, ppid as usize, mid + i))
            int_set_ch(pages, rpid as usize, i + 1usize, int_ch(pages, ppid as usize, mid + i + 1usize))
          }
          pg_set_nkeys(pages, rpid as usize, rcnt)
          pg_set_nkeys(pages, ppid as usize, mid - 1usize)
          int_insert_at(pages, ppid as usize, ci, split_sep, split_right)
        } else if ci == mid {
          promo = split_sep
          let rcnt: usize = INT_MAX - mid
          int_set_ch(pages, rpid as usize, 0usize, split_right)
          for i in 0usize..rcnt {
            int_set_key(pages, rpid as usize, i, int_key(pages, ppid as usize, mid + i))
            int_set_ch(pages, rpid as usize, i + 1usize, int_ch(pages, ppid as usize, mid + i + 1usize))
          }
          pg_set_nkeys(pages, rpid as usize, rcnt)
          pg_set_nkeys(pages, ppid as usize, mid)
        } else {
          promo = int_key(pages, ppid as usize, mid)
          let rcnt: usize = INT_MAX - (mid + 1usize)
          int_set_ch(pages, rpid as usize, 0usize, int_ch(pages, ppid as usize, mid + 1usize))
          for i in 0usize..rcnt {
            int_set_key(pages, rpid as usize, i, int_key(pages, ppid as usize, mid + 1usize + i))
            int_set_ch(pages, rpid as usize, i + 1usize, int_ch(pages, ppid as usize, mid + 2usize + i))
          }
          pg_set_nkeys(pages, rpid as usize, rcnt)
          pg_set_nkeys(pages, ppid as usize, mid)
          int_insert_at(pages, rpid as usize, ci - (mid + 1usize), split_sep, split_right)
        }
        split_sep = promo
        split_right = rpid
        has_split = true
      }
    }
    cur_child = ppid
  }

  if has_split {
    let nroot: u32 = alloc_page(pages, st, pend_free, dirty_pids, oldest_snap, PT_INTERNAL)
    if nroot == 0u32 { return ERR_CAPACITY }
    int_set_ch(pages, nroot as usize, 0usize, cur_child)
    int_set_key(pages, nroot as usize, 0usize, split_sep)
    int_set_ch(pages, nroot as usize, 1usize, split_right)
    pg_set_nkeys(pages, nroot as usize, 1usize)
    st[1usize] = nroot as u64
    st[2usize] = st[2usize] + 1u64
  } else {
    st[1usize] = cur_child as u64
  }
  OK
}

fn btree_delete(pages: &mut [u64], st: &mut [u64], pend_free: &mut [u32],
                dirty_pids: &mut [u32], oldest_snap: u64,
                path_pid: &mut [u32], path_idx: &mut [usize],
                key: u64) -> i32
  requires st.len() >= 12usize && path_pid.len() >= 16usize && path_idx.len() >= 16usize
{
  let root: u32 = st[1usize] as u32
  if root < 2u32 { return 0i32 }

  let mut depth: usize = 0usize
  let mut pid: u32 = root
  while depth < 16usize {
    let pt: u32 = pg_type(pages, pid as usize)
    if pt == PT_LEAF {
      path_pid[depth] = pid
      path_idx[depth] = 0usize
      depth = depth + 1usize
      break
    }
    let ci: usize = int_bsearch(pages, pid as usize, key)
    path_pid[depth] = pid
    path_idx[depth] = ci
    depth = depth + 1usize
    pid = int_ch(pages, pid as usize, ci)
  }

  let leaf_d: usize = depth - 1usize
  let old_lpid: u32 = path_pid[leaf_d]
  let n0: usize = pg_nkeys(pages, old_lpid as usize)
  let pos: usize = leaf_bsearch(pages, old_lpid as usize, key)
  if pos >= n0 || leaf_key(pages, old_lpid as usize, pos) != key {
    return 0i32
  }

  let lpid: u32 = cow_clone_page(pages, st, pend_free, dirty_pids, oldest_snap, old_lpid)
  if lpid == 0u32 { return ERR_CAPACITY }
  leaf_remove_at(pages, lpid as usize, pos)
  st[3usize] = st[3usize] - 1u64

  if leaf_d == 0usize {
    if pg_nkeys(pages, lpid as usize) == 0usize {
      retire_page(st, pend_free, lpid)
      st[1usize] = 0u64
      st[2usize] = 0u64
    } else {
      st[1usize] = lpid as u64
    }
    return 1i32
  }

  let mut cur: u32 = lpid
  let mut d: usize = leaf_d
  while d > 0usize {
    let p_d: usize = d - 1usize
    let ci: usize = path_idx[p_d]
    let ppid: u32 = cow_clone_page(pages, st, pend_free, dirty_pids, oldest_snap, path_pid[p_d])
    if ppid == 0u32 { return ERR_CAPACITY }
    int_set_ch(pages, ppid as usize, ci, cur)

    let pt: u32 = pg_type(pages, cur as usize)
    let cn: usize = pg_nkeys(pages, cur as usize)
    let mut min_k: usize = INT_MIN
    if pt == PT_LEAF { min_k = LEAF_MIN }
    let pn: usize = pg_nkeys(pages, ppid as usize)

    if cn < min_k {
      let mut done_rebal: bool = false
      if ci > 0usize {
        let old_left: u32 = int_ch(pages, ppid as usize, ci - 1usize)
        let ln: usize = pg_nkeys(pages, old_left as usize)
        if ln > min_k {
          let left: u32 = cow_clone_page(pages, st, pend_free, dirty_pids, oldest_snap, old_left)
          if left == 0u32 { return ERR_CAPACITY }
          int_set_ch(pages, ppid as usize, ci - 1usize, left)
          if pt == PT_LEAF {
            let bk: u64 = leaf_key(pages, left as usize, ln - 1usize)
            let bv: u64 = leaf_val(pages, left as usize, ln - 1usize)
            pg_set_nkeys(pages, left as usize, ln - 1usize)
            leaf_insert_at(pages, cur as usize, 0usize, bk, bv)
            int_set_key(pages, ppid as usize, ci - 1usize, bk)
          } else {
            let sep: u64 = int_key(pages, ppid as usize, ci - 1usize)
            let llast_k: u64 = int_key(pages, left as usize, ln - 1usize)
            let llast_c: u32 = int_ch(pages, left as usize, ln)
            pg_set_nkeys(pages, left as usize, ln - 1usize)
            let mut j: usize = cn
            while j > 0usize {
              int_set_key(pages, cur as usize, j, int_key(pages, cur as usize, j - 1usize))
              int_set_ch(pages, cur as usize, j + 1usize, int_ch(pages, cur as usize, j))
              j = j - 1usize
            }
            int_set_ch(pages, cur as usize, 1usize, int_ch(pages, cur as usize, 0usize))
            int_set_ch(pages, cur as usize, 0usize, llast_c)
            int_set_key(pages, cur as usize, 0usize, sep)
            pg_set_nkeys(pages, cur as usize, cn + 1usize)
            int_set_key(pages, ppid as usize, ci - 1usize, llast_k)
          }
          done_rebal = true
        }
      }
      if !done_rebal && ci < pn {
        let old_right: u32 = int_ch(pages, ppid as usize, ci + 1usize)
        let rn: usize = pg_nkeys(pages, old_right as usize)
        if rn > min_k {
          let right: u32 = cow_clone_page(pages, st, pend_free, dirty_pids, oldest_snap, old_right)
          if right == 0u32 { return ERR_CAPACITY }
          int_set_ch(pages, ppid as usize, ci + 1usize, right)
          if pt == PT_LEAF {
            let bk: u64 = leaf_key(pages, right as usize, 0usize)
            let bv: u64 = leaf_val(pages, right as usize, 0usize)
            leaf_remove_at(pages, right as usize, 0usize)
            leaf_insert_at(pages, cur as usize, cn, bk, bv)
            int_set_key(pages, ppid as usize, ci, leaf_key(pages, right as usize, 0usize))
          } else {
            let sep: u64 = int_key(pages, ppid as usize, ci)
            let rfirst_k: u64 = int_key(pages, right as usize, 0usize)
            let rfirst_c: u32 = int_ch(pages, right as usize, 0usize)
            int_set_key(pages, cur as usize, cn, sep)
            int_set_ch(pages, cur as usize, cn + 1usize, rfirst_c)
            pg_set_nkeys(pages, cur as usize, cn + 1usize)
            int_remove_at(pages, right as usize, 0usize, 0usize)
            int_set_key(pages, ppid as usize, ci, rfirst_k)
          }
          done_rebal = true
        }
      }
      if !done_rebal {
        if ci > 0usize {
          let old_left: u32 = int_ch(pages, ppid as usize, ci - 1usize)
          let left: u32 = cow_clone_page(pages, st, pend_free, dirty_pids, oldest_snap, old_left)
          if left == 0u32 { return ERR_CAPACITY }
          int_set_ch(pages, ppid as usize, ci - 1usize, left)
          let ln: usize = pg_nkeys(pages, left as usize)
          if pt == PT_LEAF {
            for i in 0usize..cn {
              leaf_set_key(pages, left as usize, ln + i, leaf_key(pages, cur as usize, i))
              leaf_set_val(pages, left as usize, ln + i, leaf_val(pages, cur as usize, i))
            }
            pg_set_nkeys(pages, left as usize, ln + cn)
          } else {
            let sep: u64 = int_key(pages, ppid as usize, ci - 1usize)
            int_set_key(pages, left as usize, ln, sep)
            int_set_ch(pages, left as usize, ln + 1usize, int_ch(pages, cur as usize, 0usize))
            for i in 0usize..cn {
              int_set_key(pages, left as usize, ln + 1usize + i, int_key(pages, cur as usize, i))
              int_set_ch(pages, left as usize, ln + 2usize + i, int_ch(pages, cur as usize, i + 1usize))
            }
            pg_set_nkeys(pages, left as usize, ln + 1usize + cn)
          }
          retire_page(st, pend_free, cur)
          int_remove_at(pages, ppid as usize, ci - 1usize, ci)
        } else {
          let old_right: u32 = int_ch(pages, ppid as usize, 1usize)
          let rn: usize = pg_nkeys(pages, old_right as usize)
          if pt == PT_LEAF {
            for i in 0usize..rn {
              leaf_set_key(pages, cur as usize, cn + i, leaf_key(pages, old_right as usize, i))
              leaf_set_val(pages, cur as usize, cn + i, leaf_val(pages, old_right as usize, i))
            }
            pg_set_nkeys(pages, cur as usize, cn + rn)
          } else {
            let sep: u64 = int_key(pages, ppid as usize, 0usize)
            int_set_key(pages, cur as usize, cn, sep)
            int_set_ch(pages, cur as usize, cn + 1usize, int_ch(pages, old_right as usize, 0usize))
            for i in 0usize..rn {
              int_set_key(pages, cur as usize, cn + 1usize + i, int_key(pages, old_right as usize, i))
              int_set_ch(pages, cur as usize, cn + 2usize + i, int_ch(pages, old_right as usize, i + 1usize))
            }
            pg_set_nkeys(pages, cur as usize, cn + 1usize + rn)
          }
          retire_page(st, pend_free, old_right)
          int_remove_at(pages, ppid as usize, 0usize, 1usize)
        }
      }
    }
    cur = ppid
    d = p_d
  }

  if pg_type(pages, cur as usize) == PT_INTERNAL && pg_nkeys(pages, cur as usize) == 0usize {
    let nroot: u32 = int_ch(pages, cur as usize, 0usize)
    retire_page(st, pend_free, cur)
    st[1usize] = nroot as u64
    st[2usize] = st[2usize] - 1u64
  } else {
    st[1usize] = cur as u64
  }
  1i32
}

// ============================================================================
// 7. Strict Integrity Verifier & Crash-Recovery Meta Fallback
// ============================================================================

fn verify_tree_and_freelist(crc_tbl: &[u32], pages: &[u64], n_pages: usize,
                            active_slot: usize, out_stats: &mut [u64]) -> i32
  requires crc_tbl.len() >= 2048usize && out_stats.len() >= 8usize
{
  let mb: usize = active_slot * 512usize
  let height: u32 = hi32(pages[mb + 2usize])
  let txid: u64 = pages[mb + 3usize]
  let root_pid: u32 = lo32(pages[mb + 4usize])
  let free_root: u32 = hi32(pages[mb + 4usize])
  let total_pages: u32 = lo32(pages[mb + 5usize])
  let free_count: u32 = hi32(pages[mb + 5usize])
  let live_keys: u64 = pages[mb + 6usize]
  let reclaimed: u64 = pages[mb + 7usize]

  if total_pages < 2u32 { return ERR_TRUNCATED }
  if n_pages < (total_pages as usize) { return ERR_TRUNCATED }
  if n_pages > (total_pages as usize) { return ERR_TRAILING_GARBAGE }
  if (total_pages as usize) > MAX_DB_PAGES { return ERR_CAPACITY }

  for p in 2usize..(total_pages as usize) {
    if !check_page_crc(crc_tbl, pages, p) { return ERR_BAD_CRC32C }
  }

  region vr {
    let tp: usize = total_pages as usize
    let mut vis = alloc<u8>(tp) in vr
    for i in 0usize..tp { vis[i] = 0u8 }

    let mut counted_keys: u64 = 0u64
    let mut tree_dig: u64 = FNV_OFFSET

    if root_pid == 0u32 {
      if height != 0u32 || live_keys != 0u64 { return ERR_BAD_ROOT }
    } else {
      if root_pid < 2u32 || root_pid >= total_pages || height == 0u32 || (height as usize) > 16usize {
        return ERR_BAD_ROOT
      }
      let mut s_pid = alloc<u32>(16usize) in vr
      let mut s_ci = alloc<usize>(16usize) in vr
      let mut s_has_lo = alloc<u8>(16usize) in vr
      let mut s_lo = alloc<u64>(16usize) in vr
      let mut s_has_hi = alloc<u8>(16usize) in vr
      let mut s_hi = alloc<u64>(16usize) in vr

      let mut sp: usize = 1usize
      s_pid[0usize] = root_pid; s_ci[0usize] = 0usize
      s_has_lo[0usize] = 0u8; s_lo[0usize] = 0u64
      s_has_hi[0usize] = 0u8; s_hi[0usize] = 0u64

      while sp > 0usize {
        let top: usize = sp - 1usize
        let pid: u32 = s_pid[top]
        let ci: usize = s_ci[top]
        if ci == 0usize {
          if pid < 2u32 || pid >= total_pages { return ERR_BAD_ROOT }
          if vis[pid as usize] != 0u8 { return ERR_CYCLE }
          vis[pid as usize] = 1u8
          if pg_id(pages, pid as usize) != pid { return ERR_CORRUPT_PAGE }
          let pt: u32 = pg_type(pages, pid as usize)
          let nk: usize = pg_nkeys(pages, pid as usize)
          if sp == (height as usize) {
            if pt != PT_LEAF || nk == 0usize || nk > LEAF_MAX { return ERR_CORRUPT_PAGE }
            let mut prev_k: u64 = 0u64
            for i in 0usize..nk {
              let k: u64 = leaf_key(pages, pid as usize, i)
              let v: u64 = leaf_val(pages, pid as usize, i)
              if i > 0usize && k <= prev_k { return ERR_UNORDERED_KEYS }
              if s_has_lo[top] != 0u8 && k < s_lo[top] { return ERR_UNORDERED_KEYS }
              if s_has_hi[top] != 0u8 && k >= s_hi[top] { return ERR_UNORDERED_KEYS }
              prev_k = k
              tree_dig = fnv1a_u64(tree_dig, k)
              tree_dig = fnv1a_u64(tree_dig, v)
              counted_keys = counted_keys + 1u64
            }
            sp = sp - 1usize
            continue
          } else {
            if pt != PT_INTERNAL || nk == 0usize || nk > INT_MAX { return ERR_CORRUPT_PAGE }
            let mut prev_k: u64 = 0u64
            for i in 0usize..nk {
              let k: u64 = int_key(pages, pid as usize, i)
              if i > 0usize && k <= prev_k { return ERR_UNORDERED_KEYS }
              if s_has_lo[top] != 0u8 && k < s_lo[top] { return ERR_UNORDERED_KEYS }
              if s_has_hi[top] != 0u8 && k >= s_hi[top] { return ERR_UNORDERED_KEYS }
              prev_k = k
            }
          }
        }
        let nk: usize = pg_nkeys(pages, pid as usize)
        if ci <= nk {
          s_ci[top] = ci + 1usize
          let cpid: u32 = int_ch(pages, pid as usize, ci)
          if cpid < 2u32 || cpid >= total_pages { return ERR_BAD_ROOT }
          if sp >= 16usize { return ERR_CYCLE }
          s_pid[sp] = cpid; s_ci[sp] = 0usize
          if ci > 0usize {
            s_has_lo[sp] = 1u8; s_lo[sp] = int_key(pages, pid as usize, ci - 1usize)
          } else {
            s_has_lo[sp] = s_has_lo[top]; s_lo[sp] = s_lo[top]
          }
          if ci < nk {
            s_has_hi[sp] = 1u8; s_hi[sp] = int_key(pages, pid as usize, ci)
          } else {
            s_has_hi[sp] = s_has_hi[top]; s_hi[sp] = s_hi[top]
          }
          sp = sp + 1usize
        } else {
          sp = sp - 1usize
        }
      }
      if counted_keys != live_keys { return ERR_CORRUPT_PAGE }
    }

    let mut fpid: u32 = free_root
    let mut counted_free: u32 = 0u32
    while fpid != 0u32 {
      if fpid < 2u32 || fpid >= total_pages { return ERR_BAD_ROOT }
      if vis[fpid as usize] != 0u8 { return ERR_CYCLE }
      vis[fpid as usize] = 2u8
      if pg_id(pages, fpid as usize) != fpid || pg_type(pages, fpid as usize) != PT_FREELIST {
        return ERR_CORRUPT_PAGE
      }
      let fnk: usize = pg_nkeys(pages, fpid as usize)
      if fnk > FREE_MAX { return ERR_CORRUPT_PAGE }
      for i in 0usize..fnk {
        let ep: u32 = free_pid(pages, fpid as usize, i)
        if ep < 2u32 || ep >= total_pages { return ERR_BAD_ROOT }
        if vis[ep as usize] != 0u8 { return ERR_CYCLE }
        vis[ep as usize] = 3u8
        counted_free = counted_free + 1u32
      }
      fpid = pg_aux0(pages, fpid as usize)
    }
    if counted_free != free_count { return ERR_CORRUPT_PAGE }

    out_stats[0usize] = tree_dig
    out_stats[1usize] = txid
    out_stats[2usize] = root_pid as u64
    out_stats[3usize] = height as u64
    out_stats[4usize] = live_keys
    out_stats[5usize] = total_pages as u64
    out_stats[6usize] = free_count as u64
    out_stats[7usize] = reclaimed
    OK
  }
}

fn verify_db_strict(crc_tbl: &[u32], pages: &[u64], file_len: usize, out_stats: &mut [u64]) -> i32
  requires crc_tbl.len() >= 2048usize && out_stats.len() >= 8usize
{
  if file_len < 2usize * 4096usize { return ERR_TRUNCATED }
  if (file_len % 4096usize) != 0usize { return ERR_TRAILING_GARBAGE }
  let n_pages: usize = file_len / 4096usize
  let r0: i32 = validate_meta_page(crc_tbl, pages, n_pages, 0usize)
  if r0 != OK { return r0 }
  let r1: i32 = validate_meta_page(crc_tbl, pages, n_pages, 1usize)
  if r1 != OK { return r1 }
  let tx0: u64 = pages[3usize]
  let tx1: u64 = pages[512usize + 3usize]
  let active: usize = if tx1 >= tx0 { 1usize } else { 0usize }
  verify_tree_and_freelist(crc_tbl, pages, n_pages, active, out_stats)
}

fn open_recover_db(crc_tbl: &[u32], pages: &[u64], file_len: usize, out_stats: &mut [u64],
                   out_slot: &mut [usize]) -> i32
  requires crc_tbl.len() >= 2048usize && out_stats.len() >= 8usize && out_slot.len() >= 1usize
{
  if file_len < 2usize * 4096usize { return ERR_TRUNCATED }
  if (file_len % 4096usize) != 0usize { return ERR_TRAILING_GARBAGE }
  let n_pages: usize = file_len / 4096usize
  let r0: i32 = validate_meta_page(crc_tbl, pages, n_pages, 0usize)
  let r1: i32 = validate_meta_page(crc_tbl, pages, n_pages, 1usize)
  if r0 != OK && r1 != OK { return r0 }
  let mut active: usize = 0usize
  if r0 == OK && r1 == OK {
    active = if pages[512usize + 3usize] >= pages[3usize] { 1usize } else { 0usize }
  } else if r1 == OK {
    active = 1usize
  } else {
    active = 0usize
  }
  out_slot[0usize] = active
  let tp: usize = lo32(pages[active * 512usize + 5usize]) as usize
  if tp > n_pages { return ERR_TRUNCATED }
  verify_tree_and_freelist(crc_tbl, pages, tp, active, out_stats)
}

// ============================================================================
// 8. Demo Builder & 20-Case Selftest (3-Way Parity)
// ============================================================================

fn run_demo_db(crc_tbl: &[u32], pages: &mut [u64], cap_pages: usize,
               out_stats: &mut [u64], out_extra: &mut [u64]) -> i32
  requires crc_tbl.len() >= 2048usize && out_stats.len() >= 8usize && out_extra.len() >= 4usize
{
  region dr {
    let mut st = alloc<u64>(12usize) in dr
    let mut snap_active = alloc<u8>(MAX_SNAPS) in dr
    let mut snap_txid = alloc<u64>(MAX_SNAPS) in dr
    let mut snap_root = alloc<u32>(MAX_SNAPS) in dr
    let mut snap_height = alloc<u32>(MAX_SNAPS) in dr
    let mut snap_keys = alloc<u64>(MAX_SNAPS) in dr
    let mut pend_free = alloc<u32>(MAX_PENDING_FREE) in dr
    let mut dirty_pids = alloc<u32>(MAX_PENDING_FREE) in dr
    let mut path_pid = alloc<u32>(16usize) in dr
    let mut path_idx = alloc<usize>(16usize) in dr
    let mut val_out = alloc<u64>(1usize) in dr
    let mut dig_out = alloc<u64>(1usize) in dr
    let mut rec_stats = alloc<u64>(8usize) in dr
    let mut rec_slot = alloc<usize>(1usize) in dr

    db_init(crc_tbl, pages, cap_pages, st, snap_active, snap_txid, snap_root, snap_height, snap_keys)

    tx_begin(st)
    let mut oldest: u64 = oldest_snap_txid(snap_active, snap_txid)
    for i in 0usize..600usize {
      let rc: i32 = btree_put(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64((i as u64) + 1000u64), (i as u64) * 10u64 + 1u64)
      if rc != OK { return rc }
    }
    let rc1: i32 = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    if rc1 != OK { return rc1 }

    let s1: i32 = snap_open(st, snap_active, snap_txid, snap_root, snap_height, snap_keys)
    let s1_root: u32 = snap_root[s1 as usize]

    tx_begin(st)
    oldest = oldest_snap_txid(snap_active, snap_txid)
    for i in 0usize..150usize {
      let rc: i32 = btree_put(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64((i as u64) + 1000u64), (i as u64) * 100u64 + 2u64)
      if rc != OK { return rc }
    }
    for i in 600usize..750usize {
      let rc: i32 = btree_put(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64((i as u64) + 1000u64), (i as u64) * 10u64 + 2u64)
      if rc != OK { return rc }
    }
    let rc2: i32 = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    if rc2 != OK { return rc2 }

    let mut s1_ok: u64 = 1u64
    let s1_cnt: u64 = btree_range_scan(pages, s1_root, 0u64, U64_MAX, path_pid, path_idx, dig_out)
    if s1_cnt != 600u64 { s1_ok = 0u64 }
    let k0: u64 = splitmix64(1000u64)
    if !btree_get(pages, s1_root, k0, val_out) || val_out[0usize] != 1u64 { s1_ok = 0u64 }
    if !btree_get(pages, st[1usize] as u32, k0, val_out) || val_out[0usize] != 2u64 { s1_ok = 0u64 }
    let reclaimed_while_pinned: u64 = st[7usize]

    tx_begin(st)
    oldest = oldest_snap_txid(snap_active, snap_txid)
    for i in 150usize..450usize {
      let drc: i32 = btree_delete(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64((i as u64) + 1000u64))
      if drc != 1i32 { return ERR_CORRUPT_PAGE }
    }
    let rc3: i32 = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    if rc3 != OK { return rc3 }

    snap_close(snap_active, s1)

    tx_begin(st)
    oldest = oldest_snap_txid(snap_active, snap_txid)
    for i in 750usize..1000usize {
      let rc: i32 = btree_put(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64((i as u64) + 1000u64), (i as u64) * 10u64 + 4u64)
      if rc != OK { return rc }
    }
    let rc4: i32 = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    if rc4 != OK { return rc4 }

    let fbytes: usize = (st[6usize] as usize) * 4096usize
    let saved_w: u64 = pages[12usize]
    pages[12usize] = saved_w ^ 0xFFu64
    let rec_rc: i32 = open_recover_db(crc_tbl, pages, fbytes, rec_stats, rec_slot)
    let strict_rc: i32 = verify_db_strict(crc_tbl, pages, fbytes, rec_stats)
    pages[12usize] = saved_w

    let crash_ok: u64 = if rec_rc == OK && rec_slot[0usize] == 1usize && strict_rc == ERR_BAD_CRC32C { 1u64 } else { 0u64 }

    let vrc: i32 = verify_db_strict(crc_tbl, pages, fbytes, out_stats)
    if vrc != OK { return vrc }
    out_extra[0usize] = s1_ok
    out_extra[1usize] = reclaimed_while_pinned
    out_extra[2usize] = crash_ok
    out_extra[3usize] = dig_out[0usize]
    OK
  }
}

fn run_selftest(out_digest: &mut [u64]) -> i32
  requires out_digest.len() >= 1usize
{
  region tr {
    let mut crc_tbl = alloc<u32>(2048usize) in tr
    crc32c_init_table(crc_tbl)
    let cap: usize = 128usize
    let mut pages = alloc<u64>(cap * 512usize) in tr
    let mut st = alloc<u64>(12usize) in tr
    let mut snap_active = alloc<u8>(MAX_SNAPS) in tr
    let mut snap_txid = alloc<u64>(MAX_SNAPS) in tr
    let mut snap_root = alloc<u32>(MAX_SNAPS) in tr
    let mut snap_height = alloc<u32>(MAX_SNAPS) in tr
    let mut snap_keys = alloc<u64>(MAX_SNAPS) in tr
    let mut pend_free = alloc<u32>(MAX_PENDING_FREE) in tr
    let mut dirty_pids = alloc<u32>(MAX_PENDING_FREE) in tr
    let mut path_pid = alloc<u32>(16usize) in tr
    let mut path_idx = alloc<usize>(16usize) in tr
    let mut val_out = alloc<u64>(1usize) in tr
    let mut dig_out = alloc<u64>(1usize) in tr
    let mut stats = alloc<u64>(8usize) in tr
    let mut extra = alloc<u64>(4usize) in tr
    let mut rec_slot = alloc<usize>(1usize) in tr

    let mut passed: i32 = 0i32
    let mut h: u64 = FNV_OFFSET

    // 1
    let mut v9 = alloc<u8>(9usize) in tr
    for i in 0usize..9usize { v9[i] = (49usize + i) as u8 }
    let c32c: u32 = crc32c_buf(crc_tbl, v9, 9usize)
    let c32i: u32 = crc32_ieee_slice(v9, 9usize)
    if c32c == 0xE3069283u32 && c32i == 0xCBF43926u32 { passed = passed + 1i32 }
    h = fnv1a_u64(h, c32c as u64); h = fnv1a_u64(h, c32i as u64)

    // 2
    db_init(crc_tbl, pages, cap, st, snap_active, snap_txid, snap_root, snap_height, snap_keys)
    if verify_db_strict(crc_tbl, pages, 2usize * 4096usize, stats) == OK && stats[4usize] == 0u64 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, stats[0usize])

    // 3
    tx_begin(st)
    let _ = btree_put(pages, st, pend_free, dirty_pids, U64_MAX, path_pid, path_idx, 42u64, 100u64)
    let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    let g1: bool = btree_get(pages, st[1usize] as u32, 42u64, val_out) && val_out[0usize] == 100u64
    tx_begin(st)
    let _ = btree_put(pages, st, pend_free, dirty_pids, U64_MAX, path_pid, path_idx, 42u64, 200u64)
    let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    let g2: bool = btree_get(pages, st[1usize] as u32, 42u64, val_out) && val_out[0usize] == 200u64
    tx_begin(st)
    let d1: i32 = btree_delete(pages, st, pend_free, dirty_pids, U64_MAX, path_pid, path_idx, 42u64)
    let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    if g1 && g2 && d1 == 1i32 && st[1usize] == 0u64 && st[2usize] == 0u64 &&
       verify_db_strict(crc_tbl, pages, (st[6usize] as usize) * 4096usize, stats) == OK {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 3u64)

    // 4
    db_init(crc_tbl, pages, cap, st, snap_active, snap_txid, snap_root, snap_height, snap_keys)
    tx_begin(st)
    for i in 0usize..300usize {
      let _ = btree_put(pages, st, pend_free, dirty_pids, U64_MAX, path_pid, path_idx, (i as u64) * 3u64, (i as u64) + 7u64)
    }
    let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    let sc4: u64 = btree_range_scan(pages, st[1usize] as u32, 30u64, 600u64, path_pid, path_idx, dig_out)
    if st[2usize] == 2u64 && sc4 == 191u64 &&
       verify_db_strict(crc_tbl, pages, (st[6usize] as usize) * 4096usize, stats) == OK {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, dig_out[0usize])

    // 5
    let m1_tx: u64 = pages[512usize + 3usize]
    let m0_tx_before: u64 = pages[3usize]
    tx_begin(st)
    let _ = btree_put(pages, st, pend_free, dirty_pids, U64_MAX, path_pid, path_idx, 9999u64, 555u64)
    let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    let m0_tx_after: u64 = pages[3usize]
    if m1_tx == 1u64 && m0_tx_before == 0u64 && m0_tx_after == 2u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, m0_tx_after)

    // 6 & 7
    let drc: i32 = run_demo_db(crc_tbl, pages, cap, stats, extra)
    if drc == OK && extra[0usize] == 1u64 && stats[4usize] == 700u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, stats[0usize]); h = fnv1a_u64(h, extra[3usize])
    if extra[1usize] == 0u64 && stats[7usize] > 0u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, stats[7usize])

    // 8
    db_init(crc_tbl, pages, cap, st, snap_active, snap_txid, snap_root, snap_height, snap_keys)
    tx_begin(st)
    for i in 0usize..500usize {
      let _ = btree_put(pages, st, pend_free, dirty_pids, U64_MAX, path_pid, path_idx, (i as u64) + 1u64, (i as u64) * 2u64)
    }
    let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    let h_before: u64 = st[2usize]
    tx_begin(st)
    for i in 0usize..420usize {
      let _ = btree_delete(pages, st, pend_free, dirty_pids, U64_MAX, path_pid, path_idx, (i as u64) + 1u64)
    }
    let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)
    if h_before == 2u64 && st[2usize] == 1u64 && st[3usize] == 80u64 &&
       verify_db_strict(crc_tbl, pages, (st[6usize] as usize) * 4096usize, stats) == OK {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, stats[0usize])

    // 9
    let c9a: u64 = btree_range_scan(pages, st[1usize] as u32, 1000u64, 2000u64, path_pid, path_idx, dig_out)
    let c9b: u64 = btree_range_scan(pages, st[1usize] as u32, 450u64, 450u64, path_pid, path_idx, dig_out)
    let c9c: u64 = btree_range_scan(pages, st[1usize] as u32, 0u64, U64_MAX, path_pid, path_idx, dig_out)
    if c9a == 0u64 && c9b == 1u64 && c9c == 80u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, dig_out[0usize])

    // 10
    if extra[2usize] == 1u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, 10u64)

    // 11..20
    let _ = run_demo_db(crc_tbl, pages, cap, stats, extra)
    let flen: usize = (stats[5usize] as usize) * 4096usize

    let w11: u64 = pages[25usize]
    pages[25usize] = w11 ^ 1u64
    if verify_db_strict(crc_tbl, pages, flen, stats) == ERR_BAD_CRC32C { passed = passed + 1i32 }
    pages[25usize] = w11
    h = fnv1a_u64(h, 11u64)

    let w12: u64 = pages[0usize]
    pages[0usize] = w12 ^ 0xFFu64
    if verify_db_strict(crc_tbl, pages, flen, stats) == ERR_BAD_MAGIC { passed = passed + 1i32 }
    pages[0usize] = w12
    h = fnv1a_u64(h, 12u64)

    let w13: u64 = pages[2usize * 512usize + 6usize]
    pages[2usize * 512usize + 6usize] = w13 ^ 0x80u64
    if verify_db_strict(crc_tbl, pages, flen, stats) == ERR_BAD_CRC32C { passed = passed + 1i32 }
    pages[2usize * 512usize + 6usize] = w13
    h = fnv1a_u64(h, 13u64)

    if verify_db_strict(crc_tbl, pages, 4096usize, stats) == ERR_TRUNCATED &&
       verify_db_strict(crc_tbl, pages, flen - 4096usize, stats) == ERR_TRUNCATED { passed = passed + 1i32 }
    h = fnv1a_u64(h, 14u64)

    if verify_db_strict(crc_tbl, pages, flen - 7usize, stats) == ERR_TRAILING_GARBAGE &&
       verify_db_strict(crc_tbl, pages, flen + 4096usize, stats) == ERR_TRAILING_GARBAGE { passed = passed + 1i32 }
    h = fnv1a_u64(h, 15u64)

    let _ = verify_db_strict(crc_tbl, pages, flen, stats)
    let active_root: usize = stats[2usize] as usize
    let first_leaf: usize = int_ch(pages, active_root, 0usize) as usize
    let k_orig0: u64 = leaf_key(pages, first_leaf, 0usize)
    let k_orig1: u64 = leaf_key(pages, first_leaf, 1usize)
    leaf_set_key(pages, first_leaf, 0usize, k_orig1)
    leaf_set_key(pages, first_leaf, 1usize, k_orig0)
    let _ = seal_page(crc_tbl, pages, first_leaf)
    if verify_db_strict(crc_tbl, pages, flen, stats) == ERR_UNORDERED_KEYS { passed = passed + 1i32 }
    leaf_set_key(pages, first_leaf, 0usize, k_orig0)
    leaf_set_key(pages, first_leaf, 1usize, k_orig1)
    let _ = seal_page(crc_tbl, pages, first_leaf)
    h = fnv1a_u64(h, 16u64)

    let sep0: u64 = int_key(pages, active_root, 0usize)
    int_set_key(pages, active_root, 0usize, 0u64)
    let _ = seal_page(crc_tbl, pages, active_root)
    if verify_db_strict(crc_tbl, pages, flen, stats) == ERR_UNORDERED_KEYS { passed = passed + 1i32 }
    int_set_key(pages, active_root, 0usize, sep0)
    let _ = seal_page(crc_tbl, pages, active_root)
    h = fnv1a_u64(h, 17u64)

    let ch1: u32 = int_ch(pages, active_root, 1usize)
    int_set_ch(pages, active_root, 1usize, first_leaf as u32)
    let _ = seal_page(crc_tbl, pages, active_root)
    if verify_db_strict(crc_tbl, pages, flen, stats) == ERR_CYCLE { passed = passed + 1i32 }
    int_set_ch(pages, active_root, 1usize, ch1)
    let _ = seal_page(crc_tbl, pages, active_root)
    h = fnv1a_u64(h, 18u64)

    let fl_head: usize = hi32(pages[4usize]) as usize
    let fl_next: u32 = pg_aux0(pages, fl_head)
    pg_set_aux0(pages, fl_head, fl_head as u32)
    let _ = seal_page(crc_tbl, pages, fl_head)
    if verify_db_strict(crc_tbl, pages, flen, stats) == ERR_CYCLE { passed = passed + 1i32 }
    pg_set_aux0(pages, fl_head, fl_next)
    let _ = seal_page(crc_tbl, pages, fl_head)
    h = fnv1a_u64(h, 19u64)

    let w4_orig: u64 = pages[4usize]
    pages[4usize] = pack_u32_pair(1u32, hi32(w4_orig))
    let _ = seal_page(crc_tbl, pages, 0usize)
    let r20a: i32 = verify_db_strict(crc_tbl, pages, flen, stats)
    pages[4usize] = pack_u32_pair(99999u32, hi32(w4_orig))
    let _ = seal_page(crc_tbl, pages, 0usize)
    let r20b: i32 = verify_db_strict(crc_tbl, pages, flen, stats)
    pages[4usize] = w4_orig
    let _ = seal_page(crc_tbl, pages, 0usize)
    if r20a == ERR_BAD_ROOT && r20b == ERR_BAD_ROOT &&
       open_recover_db(crc_tbl, pages, flen, stats, rec_slot) == OK {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 20u64)

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 9. Multi-Shard CoW MVCC B+Tree Benchmark (1c & 15c par for #tile)
// ============================================================================

fn run_bench_shard_ws(shard_idx: usize, ops_per_shard: usize, crc_tbl: &[u32],
                      pages: &mut [u64], st: &mut [u64],
                      snap_active: &mut [u8], snap_txid: &mut [u64],
                      snap_root: &mut [u32], snap_height: &mut [u32], snap_keys: &mut [u64],
                      pend_free: &mut [u32], dirty_pids: &mut [u32],
                      path_pid: &mut [u32], path_idx: &mut [usize],
                      val_out: &mut [u64], dig_out: &mut [u64]) -> u64
  requires crc_tbl.len() >= 2048usize && st.len() >= 12usize &&
           snap_active.len() >= MAX_SNAPS && snap_txid.len() >= MAX_SNAPS &&
           snap_root.len() >= MAX_SNAPS && snap_height.len() >= MAX_SNAPS &&
           snap_keys.len() >= MAX_SNAPS && path_pid.len() >= 16usize &&
           path_idx.len() >= 16usize && val_out.len() >= 1usize && dig_out.len() >= 1usize
{
  let cap: usize = if ops_per_shard <= 2400usize { 64usize } else { 256usize }
  let n_base: usize = if ops_per_shard >= 64usize { ops_per_shard } else { 64usize }
  let n_q: usize = n_base / 4usize
  let n_half: usize = n_base / 2usize
  let seed: u64 = ((shard_idx as u64) + 1u64) * 1000003u64

  db_init(crc_tbl, pages, cap, st, snap_active, snap_txid, snap_root, snap_height, snap_keys)

  tx_begin(st)
  let mut oldest: u64 = oldest_snap_txid(snap_active, snap_txid)
  for i in 0usize..n_base {
    let _ = btree_put(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64(seed + (i as u64)), (i as u64) + 1u64)
  }
  let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)

  let s1: i32 = snap_open(st, snap_active, snap_txid, snap_root, snap_height, snap_keys)
  let s1_root: u32 = snap_root[s1 as usize]

  tx_begin(st)
  oldest = oldest_snap_txid(snap_active, snap_txid)
  for i in 0usize..n_q {
    let _ = btree_put(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64(seed + (i as u64)), (i as u64) * 7u64 + 2u64)
  }
  for i in n_base..(n_base + n_q) {
    let _ = btree_put(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64(seed + (i as u64)), (i as u64) + 2u64)
  }
  let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)

  let mut h: u64 = fnv1a_u64(FNV_OFFSET, shard_idx as u64)
  for i in 0usize..n_q {
    if btree_get(pages, s1_root, splitmix64(seed + (i as u64)), val_out) {
      h = fnv1a_u64(h, val_out[0usize])
    }
  }

  tx_begin(st)
  oldest = oldest_snap_txid(snap_active, snap_txid)
  for i in n_q..(n_q + n_half) {
    let _ = btree_delete(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64(seed + (i as u64)))
  }
  let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)

  snap_close(snap_active, s1)

  tx_begin(st)
  oldest = oldest_snap_txid(snap_active, snap_txid)
  for i in (n_base + n_q)..(n_base + n_q + n_half) {
    let _ = btree_put(pages, st, pend_free, dirty_pids, oldest, path_pid, path_idx, splitmix64(seed + (i as u64)), (i as u64) + 4u64)
  }
  let _ = tx_commit(crc_tbl, pages, st, pend_free, dirty_pids)

  let froot: u32 = st[1usize] as u32
  for i in 0usize..n_base {
    if btree_get(pages, froot, splitmix64(seed + (i as u64)), val_out) {
      h = fnv1a_u64(h, val_out[0usize])
    }
  }
  let sc: u64 = btree_range_scan(pages, froot, 0u64, U64_MAX, path_pid, path_idx, dig_out)
  h = fnv1a_u64(h, sc)
  h = fnv1a_u64(h, dig_out[0usize])
  h = fnv1a_u64(h, st[3usize])
  h = fnv1a_u64(h, st[7usize])
  h = fnv1a_u64(h, st[2usize])
  if h == 0u64 { 1u64 } else { h }
}

fn run_bench_shard(shard_idx: usize, ops_per_shard: usize, crc_tbl: &[u32]) -> u64
  requires crc_tbl.len() >= 2048usize
{
  let cap_p: usize = if ops_per_shard <= 2400usize { 64usize } else { 256usize }
  region sr {
    let mut pages = alloc<u64>(cap_p * 512usize) in sr
    let mut st = alloc<u64>(12usize) in sr
    let mut snap_active = alloc<u8>(16usize) in sr
    let mut snap_txid = alloc<u64>(16usize) in sr
    let mut snap_root = alloc<u32>(16usize) in sr
    let mut snap_height = alloc<u32>(16usize) in sr
    let mut snap_keys = alloc<u64>(16usize) in sr
    let mut pend_free = alloc<u32>(256usize) in sr
    let mut dirty_pids = alloc<u32>(256usize) in sr
    let mut path_pid = alloc<u32>(16usize) in sr
    let mut path_idx = alloc<usize>(16usize) in sr
    let mut val_out = alloc<u64>(1usize) in sr
    let mut dig_out = alloc<u64>(1usize) in sr
    run_bench_shard_ws(
      shard_idx, ops_per_shard, crc_tbl, pages, st,
      snap_active, snap_txid, snap_root, snap_height, snap_keys,
      pend_free, dirty_pids, path_pid, path_idx, val_out, dig_out
    )
  }
}

#tile(60)
fn run_bench_par(n_shards: usize, ops_per_shard: usize, crc_tbl: &[u32], s_dig: &mut [u64]) -> ()
  requires s_dig.len() >= n_shards && crc_tbl.len() >= 2048usize
{
  let total_slots: usize = if n_shards >= 64usize { n_shards } else { 64usize }
  par for s in 0usize..total_slots {
    if s < n_shards {
      s_dig[s] = run_bench_shard(s, ops_per_shard, crc_tbl)
    }
  }
}

// ============================================================================
// 10. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  for i in 0usize..len {
    a = (a + (buf[i] as u32)) % 65521u32
    b = (b + a) % 65521u32
  }
  (b << 16u32) | a
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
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

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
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

fn encode_png_rgba_deflate(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64
  requires out.len() >= 2097152usize
{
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

    wr_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    wr_u32_be(out, p, w as u32); p = p + 4usize
    wr_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let ihdr_len: usize = p - ihdr_s
    let mut ihdr_crc: u32 = 0u32
    if p <= out.len && ihdr_s <= p {
      let ihdr_sl: &[u8] = &out[ihdr_s..p]
      if ihdr_sl.len() >= ihdr_len { ihdr_crc = crc32_ieee_slice(ihdr_sl, ihdr_len) }
    }
    wr_u32_be(out, p, ihdr_crc); p = p + 4usize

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
    wr_u32_be(out, p, adler); p = p + 4usize
    wr_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    let idat_crc_len: usize = p - idat_crc_s
    let mut idat_crc: u32 = 0u32
    if p <= out.len && idat_crc_s <= p {
      let idat_sl: &[u8] = &out[idat_crc_s..p]
      if idat_sl.len() >= idat_crc_len { idat_crc = crc32_ieee_slice(idat_sl, idat_crc_len) }
    }
    wr_u32_be(out, p, idat_crc); p = p + 4usize

    wr_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let mut iend_crc: u32 = 0u32
    if p <= out.len && iend_s <= p {
      let iend_sl: &[u8] = &out[iend_s..p]
      if iend_sl.len() >= 4usize { iend_crc = crc32_ieee_slice(iend_sl, 4usize) }
    }
    wr_u32_be(out, p, iend_crc); p = p + 4usize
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

fn draw_arrow_down(rgba: &mut [u8], w: usize, h: usize, x: usize, y0: usize, y1: usize, col: u32) -> () {
  if y1 <= y0 + 6usize { return }
  fill_rect(rgba, w, h, x - 1usize, y0, 3usize, y1 - y0 - 4usize, col)
  for k in 0usize..6usize {
    fill_rect(rgba, w, h, x - (5usize - k), y1 - 6usize + k, (5usize - k) * 2usize + 1usize, 1usize, col)
  }
}

fn draw_arrow_right(rgba: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, y: usize, col: u32) -> () {
  if x1 <= x0 + 6usize { return }
  fill_rect(rgba, w, h, x0, y - 1usize, x1 - x0 - 4usize, 3usize, col)
  for k in 0usize..6usize {
    fill_rect(rgba, w, h, x1 - 6usize + k, y - (5usize - k), 1usize, (5usize - k) * 2usize + 1usize, col)
  }
}

fn glyph_row(c: u8, row: usize) -> u8 {
  if row >= 7usize { return 0u8 }
  let mut ch: u8 = c
  if c >= 97u8 && c <= 122u8 { ch = c - 32u8 }
  let mut bits: u64 = 0u64
  if ch == 65u8 { bits = 18842895918u64 }
  if ch == 66u8 { bits = 32801506878u64 }
  if ch == 67u8 { bits = 15620129326u64 }
  if ch == 68u8 { bits = 30687151708u64 }
  if ch == 69u8 { bits = 33840644639u64 }
  if ch == 70u8 { bits = 17734517279u64 }
  if ch == 71u8 { bits = 15621407278u64 }
  if ch == 72u8 { bits = 18842895921u64 }
  if ch == 73u8 { bits = 15170932878u64 }
  if ch == 74u8 { bits = 13507823687u64 }
  if ch == 75u8 { bits = 18879369809u64 }
  if ch == 76u8 { bits = 33840185872u64 }
  if ch == 77u8 { bits = 18842572657u64 }
  if ch == 78u8 { bits = 18842507057u64 }
  if ch == 79u8 { bits = 15621211694u64 }
  if ch == 80u8 { bits = 17734518334u64 }
  if ch == 81u8 { bits = 14585218606u64 }
  if ch == 82u8 { bits = 18879563326u64 }
  if ch == 83u8 { bits = 32247333391u64 }
  if ch == 84u8 { bits = 4433514655u64 }
  if ch == 85u8 { bits = 15621211697u64 }
  if ch == 86u8 { bits = 4648912433u64 }
  if ch == 87u8 { bits = 19182306865u64 }
  if ch == 88u8 { bits = 18834663985u64 }
  if ch == 89u8 { bits = 4433521201u64 }
  if ch == 90u8 { bits = 33831389247u64 }
  if ch == 48u8 { bits = 15629733422u64 }
  if ch == 49u8 { bits = 15170933124u64 }
  if ch == 50u8 { bits = 33831454254u64 }
  if ch == 51u8 { bits = 32247317566u64 }
  if ch == 52u8 { bits = 2247698626u64 }
  if ch == 53u8 { bits = 15603923487u64 }
  if ch == 54u8 { bits = 15621224974u64 }
  if ch == 55u8 { bits = 8866891839u64 }
  if ch == 56u8 { bits = 15621113390u64 }
  if ch == 57u8 { bits = 15067498030u64 }
  if ch == 45u8 { bits = 1015808u64 }
  if ch == 95u8 { bits = 33285996544u64 }
  if ch == 58u8 { bits = 138416256u64 }
  if ch == 46u8 { bits = 13287555072u64 }
  if ch == 47u8 { bits = 17456826433u64 }
  if ch == 40u8 { bits = 2290360450u64 }
  if ch == 41u8 { bits = 8726317192u64 }
  if ch == 61u8 { bits = 32537600u64 }
  if ch == 62u8 { bits = 17452568848u64 }
  if ch == 60u8 { bits = 2290622594u64 }
  if ch == 44u8 { bits = 8728346624u64 }
  if ch == 43u8 { bits = 139432064u64 }
  if ch == 124u8 { bits = 4433514628u64 }
  if ch == 91u8 { bits = 15309480206u64 }
  if ch == 93u8 { bits = 15101659214u64 }
  if ch == 38u8 { bits = 14584926796u64 }
  ((bits >> ((row * 5usize) as u64)) & 31u64) as u8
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

fn render_btree_cow_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 76usize, 2usize, 0x0d1328u32, 0x38bdf8u32)
    fill_rect(rgba, w, h, 24usize, 18usize, 8usize, 76usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 30usize, 3usize, "PHASE_BTREE_COW - LMDB COW MVCC B+TREE", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 66usize, 2usize, "DUAL META-PAGES  |  COW PATH CLONING  |  MVCC SNAPSHOTS  |  CRC-32C 4K", 0xa855f7u32)
    draw_box(rgba, w, h, 1296usize, 34usize, 260usize, 44usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1316usize, 49usize, 2usize, "PURE PHASE ARM64", 0x22d3eeu32)

    draw_box(rgba, w, h, 24usize, 112usize, 756usize, 428usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 128usize, 2usize, "DUAL ALTERNATING META-PAGES & COW PATH CLONING", 0x38bdf8u32)

    draw_box(rgba, w, h, 56usize, 166usize, 310usize, 60usize, 2usize, 0x0e2038u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 72usize, 178usize, 2usize, "META 0 (EVEN TXID=2)", 0x38bdf8u32)
    draw_text(rgba, w, h, 72usize, 202usize, 2usize, "ROOT=P2  CRC32C=OK", 0x94a3b8u32)

    draw_box(rgba, w, h, 430usize, 166usize, 310usize, 60usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 446usize, 178usize, 2usize, "META 1 (ODD TXID=3)", 0xa855f7u32)
    draw_text(rgba, w, h, 446usize, 202usize, 2usize, "ROOT=P7  CRC32C=OK", 0x22d3eeu32)

    draw_arrow_down(rgba, w, h, 210usize, 226usize, 270usize, 0x38bdf8u32)
    draw_arrow_down(rgba, w, h, 584usize, 226usize, 270usize, 0xa855f7u32)

    draw_box(rgba, w, h, 90usize, 272usize, 240usize, 56usize, 2usize, 0x101c34u32, 0x2563ebu32)
    draw_text(rgba, w, h, 108usize, 284usize, 2usize, "OLD ROOT P2", 0x38bdf8u32)
    draw_text(rgba, w, h, 108usize, 306usize, 2usize, "IMMUTABLE (S1)", 0x94a3b8u32)

    draw_box(rgba, w, h, 464usize, 272usize, 240usize, 56usize, 2usize, 0x24133du32, 0x7c3aedu32)
    draw_text(rgba, w, h, 482usize, 284usize, 2usize, "COW ROOT P7", 0xa855f7u32)
    draw_text(rgba, w, h, 482usize, 306usize, 2usize, "CLONED PATH", 0x22d3eeu32)

    draw_arrow_down(rgba, w, h, 150usize, 328usize, 386usize, 0x38bdf8u32)
    fill_rect(rgba, w, h, 260usize, 328usize, 2usize, 22usize, 0x22d3eeu32)
    fill_rect(rgba, w, h, 500usize, 328usize, 2usize, 22usize, 0x22d3eeu32)
    fill_rect(rgba, w, h, 260usize, 348usize, 242usize, 2usize, 0x22d3eeu32)
    draw_arrow_down(rgba, w, h, 380usize, 350usize, 386usize, 0x22d3eeu32)
    draw_arrow_down(rgba, w, h, 624usize, 328usize, 386usize, 0xa855f7u32)

    draw_box(rgba, w, h, 48usize, 388usize, 206usize, 66usize, 2usize, 0x101c34u32, 0x2563ebu32)
    draw_text(rgba, w, h, 62usize, 400usize, 2usize, "LEAF P3 (OLD)", 0x38bdf8u32)
    draw_text(rgba, w, h, 62usize, 426usize, 2usize, "RETIRED TX=3", 0x94a3b8u32)

    draw_box(rgba, w, h, 278usize, 388usize, 224usize, 66usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 292usize, 400usize, 2usize, "LEAF P4 (SHARED)", 0x22d3eeu32)
    draw_text(rgba, w, h, 292usize, 426usize, 2usize, "ZERO-COPY REUSE", 0xe2e8f0u32)

    draw_box(rgba, w, h, 526usize, 388usize, 226usize, 66usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 540usize, 400usize, 2usize, "LEAF P8 (NEW)", 0xa855f7u32)
    draw_text(rgba, w, h, 540usize, 426usize, 2usize, "COW UPDATED", 0x22d3eeu32)

    draw_text(rgba, w, h, 48usize, 484usize, 2usize, "WRITES NEVER MUTATE COMMITTED PAGES - ATOMIC META FLIP", 0x22d3eeu32)

    draw_box(rgba, w, h, 800usize, 112usize, 776usize, 428usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 820usize, 128usize, 2usize, "MVCC SNAPSHOT ISOLATION & DEFERRED RECLAMATION", 0xa855f7u32)
    draw_text(rgba, w, h, 820usize, 156usize, 2usize, "RECLAIM ONLY WHEN RETIRED_TXID <= OLDEST_SNAP_TXID", 0x94a3b8u32)

    draw_box(rgba, w, h, 824usize, 194usize, 728usize, 64usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 840usize, 206usize, 2usize, "TX1: INSERT 600 KEYS -> OPEN SNAPSHOT S1 (TXID=1)", 0x22d3eeu32)
    draw_text(rgba, w, h, 840usize, 232usize, 2usize, "S1 PINS ROOT P2  |  READS 600 KEYS LOCK-FREE", 0xe2e8f0u32)

    draw_box(rgba, w, h, 824usize, 272usize, 728usize, 64usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 840usize, 284usize, 2usize, "TX2 & TX3: OVERWRITE + DELETE 300 (MERGE/BORROW)", 0xa855f7u32)
    draw_text(rgba, w, h, 840usize, 310usize, 2usize, "OLD PAGES RETIRED TO FREELIST  |  RECLAIMED = 0", 0x38bdf8u32)

    draw_box(rgba, w, h, 824usize, 350usize, 728usize, 64usize, 2usize, 0x0e2038u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 840usize, 362usize, 2usize, "S1 CLOSES -> OLDEST_SNAP_TXID = U64_MAX", 0x38bdf8u32)
    draw_text(rgba, w, h, 840usize, 388usize, 2usize, "RETIRED TX2 & TX3 PAGES BECOME RECLAIMABLE", 0xe2e8f0u32)

    draw_box(rgba, w, h, 824usize, 428usize, 728usize, 64usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 840usize, 440usize, 2usize, "TX4: INSERT 250 KEYS -> FREELIST REUSE ACTIVE", 0x22d3eeu32)
    draw_text(rgba, w, h, 840usize, 466usize, 2usize, "RECLAIMED PAGES > 0  |  ZERO ORPHANS OR LEAKS", 0xa855f7u32)

    draw_box(rgba, w, h, 24usize, 560usize, 856usize, 320usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 576usize, 2usize, "4,096 B SOA PAGE LAYOUT & CRASH-META RECOVERY", 0x22d3eeu32)

    draw_box(rgba, w, h, 44usize, 610usize, 816usize, 108usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 622usize, 2usize, "PT_LEAF (4096 B): 240 SORTED U64 KEYS + 240 U64 VALS", 0x38bdf8u32)
    draw_box(rgba, w, h, 60usize, 654usize, 120usize, 46usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 72usize, 670usize, 2usize, "HDR 32B", 0xe2e8f0u32)
    draw_box(rgba, w, h, 188usize, 654usize, 248usize, 46usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 206usize, 670usize, 2usize, "KEYS[240] 1920B", 0x22d3eeu32)
    draw_box(rgba, w, h, 444usize, 654usize, 248usize, 46usize, 2usize, 0x181538u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 462usize, 670usize, 2usize, "VALS[240] 1920B", 0xa855f7u32)
    draw_box(rgba, w, h, 700usize, 654usize, 144usize, 46usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 712usize, 670usize, 2usize, "CRC32C 4B", 0xe2e8f0u32)

    draw_box(rgba, w, h, 44usize, 734usize, 816usize, 126usize, 2usize, 0x091020u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 60usize, 748usize, 2usize, "CRASH RECOVERY VS STRICT VERIFY-DB", 0xa855f7u32)
    draw_box(rgba, w, h, 60usize, 782usize, 232usize, 58usize, 2usize, 0x2e1042u32, 0xa855f7u32)
    draw_text(rgba, w, h, 74usize, 794usize, 2usize, "META 0 (TX=4)", 0xa855f7u32)
    draw_text(rgba, w, h, 74usize, 816usize, 2usize, "TORN CRC32C", 0xe2e8f0u32)
    draw_arrow_right(rgba, w, h, 298usize, 354usize, 811usize, 0x22d3eeu32)
    draw_box(rgba, w, h, 360usize, 782usize, 244usize, 58usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 374usize, 794usize, 2usize, "FALLBACK META 1", 0x22d3eeu32)
    draw_text(rgba, w, h, 374usize, 816usize, 2usize, "TX=3 INTACT", 0xe2e8f0u32)
    draw_box(rgba, w, h, 618usize, 782usize, 226usize, 58usize, 2usize, 0x161233u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 630usize, 794usize, 2usize, "VERIFY-DB:", 0x38bdf8u32)
    draw_text(rgba, w, h, 630usize, 816usize, 2usize, "STRICT RC=1", 0xa855f7u32)

    draw_box(rgba, w, h, 900usize, 560usize, 676usize, 320usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 920usize, 576usize, 2usize, "FAIL-CLOSED MATRIX (RC=1, STDOUT=0 B)", 0xa855f7u32)

    let gates = [
      "1. BAD MAGIC / VER  -> ERR_BAD_MAGIC",
      "2. CORRUPT CRC-32C  -> ERR_BAD_CRC32C",
      "3. TRUNCATED FILE   -> ERR_TRUNCATED",
      "4. TRAILING GARBAGE -> ERR_TRAILING_GARBAGE",
      "5. UNORDERED KEYS   -> ERR_UNORDERED_KEYS",
      "6. TREE/FREE CYCLE  -> ERR_CYCLE",
      "7. BAD ROOT / IO    -> ERR_BAD_ROOT / IO"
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
    let mut ob = alloc<u8>(512usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_btree_cow - Pure-Phase LMDB-Style CoW MVCC B+Tree Engine")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_btree_cow [--no-color] selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_btree_cow [--no-color] demo [--dump <path>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_btree_cow [--no-color] verify-db <path> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_btree_cow [--no-color] bench [--shards <N>] [--ops <N>] [--jobs <1|15>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_btree_cow [--no-color] render-png <out.png> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
  }
}

fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count() as usize
    let mut no_color: bool = env_no_color_set()

    let mut cmd_idx: usize = 1usize
    while cmd_idx < n_args && arg_is(cmd_idx, "--no-color") {
      no_color = true
      cmd_idx = cmd_idx + 1usize
    }
    for i in cmd_idx..n_args {
      if arg_is(i, "--no-color") { no_color = true }
    }

    if cmd_idx >= n_args || arg_is(cmd_idx, "--help") || arg_is(cmd_idx, "-h") {
      print_help(no_color)
      return 0i32
    }

    let mut ob = alloc<u8>(512usize) in mr
    let mut pbuf = alloc<u8>(1024usize) in mr
    let mut v = alloc<u64>(1usize) in mr

    if arg_is(cmd_idx, "selftest") {
      for i in (cmd_idx + 1usize)..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32 }
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 20i32 {
        emit_err_msg(ERR_CORRUPT_PAGE, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 20/20 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "demo") {
      let mut dump_i: usize = 0usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump") && i + 1usize < n_args { dump_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32 }
      }
      let mut crc_tbl = alloc<u32>(2048usize) in mr
      crc32c_init_table(crc_tbl)
      let cap: usize = 128usize
      let mut pages = alloc<u64>(cap * 512usize) in mr
      let mut stats = alloc<u64>(8usize) in mr
      let mut extra = alloc<u64>(4usize) in mr
      let rc: i32 = run_demo_db(crc_tbl, pages, cap, stats, extra)
      if rc != OK || extra[0usize] != 1u64 || extra[2usize] != 1u64 {
        emit_err_msg(rc, "demo failed")
        return 1i32
      }
      let np: usize = stats[5usize] as usize
      let fbytes: usize = np * 4096usize
      if dump_i > 0usize {
        let mut raw = alloc<u8>(fbytes) in mr
        if pages.len() < np * 512usize || raw.len() < np * 4096usize {
          emit_err_msg(ERR_IO, "buffer size mismatch")
          return 1i32
        }
        pages_to_bytes(pages, np, raw)
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, raw, fbytes) {
          emit_err_msg(ERR_IO, "cannot write .pbt file")
          return 1i32
        }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS txid=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " keys=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " pages=")
      p = append_u64_dec(ob, p, stats[5usize])
      p = append_str(ob, p, " reclaimed=")
      p = append_u64_dec(ob, p, stats[7usize])
      p = append_str(ob, p, " mvcc=ok crash_fb=ok bytes=")
      p = append_u64_dec(ob, p, fbytes as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "verify-db") {
      let mut path_i: usize = 0usize
      for i in (cmd_idx + 1usize)..n_args {
        if arg_is(i, "--no-color") { continue }
        if path_i == 0usize {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 { emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32 }
          path_i = i
        } else {
          emit_err_msg(ERR_BAD_ARG, "unexpected argument")
          return 2i32
        }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_ARG, "missing .pbt path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      let max_bytes: usize = MAX_DB_PAGES * 4096usize
      let mut raw = alloc<u8>(max_bytes) in mr
      let fsz: i64 = read_file_all(pbuf, pl, raw, max_bytes)
      if fsz < 0i64 { emit_err_msg(ERR_IO, "cannot read .pbt file"); return 1i32 }
      let flen: usize = fsz as usize
      if flen < 2usize * 4096usize { emit_err_msg(ERR_TRUNCATED, "database rejected"); return 1i32 }
      if (flen % 4096usize) != 0usize { emit_err_msg(ERR_TRAILING_GARBAGE, "database rejected"); return 1i32 }
      let np: usize = flen / 4096usize
      let mut pages = alloc<u64>(np * 512usize) in mr
      if raw.len() < np * 4096usize || pages.len() < np * 512usize {
        emit_err_msg(ERR_IO, "buffer size mismatch")
        return 1i32
      }
      bytes_to_pages(raw, np, pages)
      let mut crc_tbl = alloc<u32>(2048usize) in mr
      crc32c_init_table(crc_tbl)
      let mut stats = alloc<u64>(8usize) in mr
      let rc: i32 = verify_db_strict(crc_tbl, pages, flen, stats)
      if rc != OK { emit_err_msg(rc, "database rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-db OK txid=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " keys=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " pages=")
      p = append_u64_dec(ob, p, stats[5usize])
      p = append_str(ob, p, " free=")
      p = append_u64_dec(ob, p, stats[6usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "render-png") {
      let mut path_i: usize = 0usize
      for i in (cmd_idx + 1usize)..n_args {
        if arg_is(i, "--no-color") { continue }
        if path_i == 0usize {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 { emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32 }
          path_i = i
        } else {
          emit_err_msg(ERR_BAD_ARG, "unexpected argument")
          return 2i32
        }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_ARG, "missing PNG path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      if !render_btree_cow_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "bench") {
      let mut n_shards: usize = 60usize
      let mut ops_per_shard: usize = 2400usize
      let mut jobs: usize = 1usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--shards") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 || v[0usize] > 256u64 {
            emit_err_msg(ERR_BAD_ARG, "bad --shards"); return 2i32
          }
          n_shards = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--ops") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] < 64u64 || v[0usize] > 4000u64 {
            emit_err_msg(ERR_BAD_ARG, "bad --ops"); return 2i32
          }
          ops_per_shard = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 {
            emit_err_msg(ERR_BAD_ARG, "bad --jobs"); return 2i32
          }
          jobs = v[0usize] as usize; i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32
        }
      }
      let mut s_dig = alloc<u64>(n_shards) in mr
      let mut crc_tbl = alloc<u32>(2048usize) in mr
      crc32c_init_table(crc_tbl)
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        let cap_1c: usize = if ops_per_shard <= 2400usize { 64usize } else { 256usize }
        let mut pages = alloc<u64>(cap_1c * 512usize) in mr
        let mut st = alloc<u64>(12usize) in mr
        let mut snap_active = alloc<u8>(MAX_SNAPS) in mr
        let mut snap_txid = alloc<u64>(MAX_SNAPS) in mr
        let mut snap_root = alloc<u32>(MAX_SNAPS) in mr
        let mut snap_height = alloc<u32>(MAX_SNAPS) in mr
        let mut snap_keys = alloc<u64>(MAX_SNAPS) in mr
        let mut pend_free = alloc<u32>(MAX_PENDING_FREE) in mr
        let mut dirty_pids = alloc<u32>(MAX_PENDING_FREE) in mr
        let mut path_pid = alloc<u32>(16usize) in mr
        let mut path_idx = alloc<usize>(16usize) in mr
        let mut val_out = alloc<u64>(1usize) in mr
        let mut dig_out = alloc<u64>(1usize) in mr
        for s in 0usize..n_shards {
          s_dig[s] = run_bench_shard_ws(
            s, ops_per_shard, crc_tbl, pages, st,
            snap_active, snap_txid, snap_root, snap_height, snap_keys,
            pend_free, dirty_pids, path_pid, path_idx, val_out, dig_out
          )
        }
      } else {
        run_bench_par(n_shards, ops_per_shard, crc_tbl, s_dig)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      for s in 0usize..n_shards { d = fnv1a_u64(d, s_dig[s]) }
      let el_ns: u64 = t1 - t0
      let total_ops: u64 = (n_shards as u64) * (((ops_per_shard * 3usize) + ((ops_per_shard / 4usize) * 3usize)) as u64)
      let mut p: usize = append_str(ob, 0usize, "bench shards=")
      p = append_u64_dec(ob, p, n_shards as u64)
      p = append_str(ob, p, " ops=")
      p = append_u64_dec(ob, p, total_ops)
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

    emit_err_msg(ERR_BAD_ARG, "unknown command")
    2i32
  }
}
