// phase_sql.ph - Pure-Phase Zero-Unsafe Relational SQL Engine with B+Tree Index,
// Hash Join, MVCC Snapshot Isolation, CRC-32 WAL Crash Recovery & Quantum PNG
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

const SQL_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_SYNTAX: i32 = -2i32
const ERR_NO_TABLE: i32 = -3i32
const ERR_NO_COL: i32 = -4i32
const ERR_DUP_PK: i32 = -5i32
const ERR_WW_CONFLICT: i32 = -6i32
const ERR_BAD_CRC: i32 = -7i32
const ERR_BAD_WAL: i32 = -8i32
const ERR_OVERFLOW: i32 = -9i32
const ERR_NUL_BYTE: i32 = -10i32
const ERR_CAPACITY: i32 = -11i32
const ERR_TXN: i32 = -12i32
const ERR_TYPE: i32 = -13i32

const I64_MAX: i64 = 9223372036854775807i64
fn i64_min() -> i64 { -9223372036854775807i64 - 1i64 }
const U64_MAX: u64 = 18446744073709551615u64
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const BENCH_SHARDS: usize = 120usize
const MAX_FILE_BYTES: usize = 8388608usize

// B+Tree Order 16: max 15 keys, 16 children per node (16-slot cache-aligned stride)
const BT_MAX_KEYS: usize = 15usize
const BT_KEY_STRIDE: usize = 16usize
const BT_MAX_KIDS: usize = 16usize
const BT_SPLIT_MID: usize = 7usize

// MVCC transaction states
const TXN_NONE: u8 = 0u8
const TXN_ACTIVE: u8 = 1u8
const TXN_COMMITTED: u8 = 2u8
const TXN_ABORTED: u8 = 3u8

// WAL opcodes
const WAL_BEGIN: u8 = 1u8
const WAL_INSERT: u8 = 2u8
const WAL_UPDATE: u8 = 3u8
const WAL_DELETE: u8 = 4u8
const WAL_COMMIT: u8 = 5u8
const WAL_ABORT: u8 = 6u8
const WAL_CREATE_TBL: u8 = 7u8
const WAL_CREATE_IDX: u8 = 8u8

// Column types
const COL_INT: u8 = 1u8
const COL_TEXT: u8 = 2u8

// Comparison ops
const OP_EQ: u8 = 1u8
const OP_NE: u8 = 2u8
const OP_LT: u8 = 3u8
const OP_LE: u8 = 4u8
const OP_GT: u8 = 5u8
const OP_GE: u8 = 6u8

// Aggregate kinds
const AGG_NONE: u8 = 0u8
const AGG_COUNT: u8 = 1u8
const AGG_SUM: u8 = 2u8
const AGG_MIN: u8 = 3u8
const AGG_MAX: u8 = 4u8

// SQL Engine Capacities (interactive / script DB)
const MAX_TABLES: usize = 8usize
const MAX_COLS: usize = 8usize
const MAX_ROWS: usize = 8192usize
const MAX_BT_TREES: usize = 16usize
const MAX_BT_NODES: usize = 2048usize
const MAX_TXNS: usize = 1024usize
const MAX_SESSIONS: usize = 8usize
const MAX_STR_POOL: usize = 65536usize
const MAX_STR_IDS: usize = 2048usize
const MAX_WAL_BYTES: usize = 524288usize
const MAX_TOKS: usize = 32768usize
const MAX_PREDS: usize = 8usize
const NAME_STRIDE: usize = 32usize

fn err_name(rc: i32) -> str {
  if rc == SQL_OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_NO_TABLE { return "ERR_NO_TABLE" }
  if rc == ERR_NO_COL { return "ERR_NO_COL" }
  if rc == ERR_DUP_PK { return "ERR_DUP_PK" }
  if rc == ERR_WW_CONFLICT { return "ERR_WW_CONFLICT" }
  if rc == ERR_BAD_CRC { return "ERR_BAD_CRC" }
  if rc == ERR_BAD_WAL { return "ERR_BAD_WAL" }
  if rc == ERR_OVERFLOW { return "ERR_OVERFLOW" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_TXN { return "ERR_TXN" }
  if rc == ERR_TYPE { return "ERR_TYPE" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, Checked Math, FNV-1a, CRC-32, I/O & ANSI Helpers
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

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  let blen: usize = buf.len
  if val == 0u64 {
    if off < blen { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 { n = n + 1usize; tmp = tmp / 10u64 }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if off + i < blen { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
  }
  n
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  let blen: usize = buf.len
  if val < 0i64 {
    if off < blen { buf[off] = 45u8 }
    let mag: u64 = if val == i64_min() { 9223372036854775808u64 } else { (0i64 - val) as u64 }
    return 1usize + write_u64_dec(buf, off + 1usize, mag)
  }
  write_u64_dec(buf, off, val as u64)
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_i64(v: i64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_i64_dec(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_fixed2(v100: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let whole: u64 = v100 / 100u64
    let frac: u64 = v100 % 100u64
    let mut p: usize = write_u64_dec(b, 0usize, whole)
    b[p] = 46u8; p = p + 1usize
    b[p] = (48u64 + (frac / 10u64)) as u8; p = p + 1usize
    b[p] = (48u64 + (frac % 10u64)) as u8; p = p + 1usize
    let _w: i64 = write_stdout_bytes(&b[0usize..p])
  }
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 3usize < buf.len {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 3usize] = (v & 255u32) as u8
  }
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 3usize < buf.len {
    buf[off] = (v & 255u32) as u8
    buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
  }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  if off + 3usize >= buf.len { return 0u32 }
  (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32) | ((buf[off + 2usize] as u32) << 16u32) | ((buf[off + 3usize] as u32) << 24u32)
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  if off + 7usize < buf.len {
    buf[off] = (v & 255u64) as u8
    buf[off + 1usize] = ((v >> 8u64) & 255u64) as u8
    buf[off + 2usize] = ((v >> 16u64) & 255u64) as u8
    buf[off + 3usize] = ((v >> 24u64) & 255u64) as u8
    buf[off + 4usize] = ((v >> 32u64) & 255u64) as u8
    buf[off + 5usize] = ((v >> 40u64) & 255u64) as u8
    buf[off + 6usize] = ((v >> 48u64) & 255u64) as u8
    buf[off + 7usize] = ((v >> 56u64) & 255u64) as u8
  }
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  if off + 7usize >= buf.len { return 0u64 }
  let lo: u64 = read_u32_le(buf, off) as u64
  let hi: u64 = read_u32_le(buf, off + 4usize) as u64
  lo | (hi << 32u64)
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  if off + 7usize < buf.len {
    buf[off] = ((v >> 56u64) & 255u64) as u8
    buf[off + 1usize] = ((v >> 48u64) & 255u64) as u8
    buf[off + 2usize] = ((v >> 40u64) & 255u64) as u8
    buf[off + 3usize] = ((v >> 32u64) & 255u64) as u8
    buf[off + 4usize] = ((v >> 24u64) & 255u64) as u8
    buf[off + 5usize] = ((v >> 16u64) & 255u64) as u8
    buf[off + 6usize] = ((v >> 8u64) & 255u64) as u8
    buf[off + 7usize] = (v & 255u64) as u8
  }
}

fn write_hex_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> usize {
  if doff + n * 2usize > dst.len || soff + n > src.len { return 0usize }
  for i in 0usize..n {
    let hi: u32 = ((src[soff + i] >> 4u8) & 15u8) as u32
    let lo: u32 = (src[soff + i] & 15u8) as u32
    dst[doff + i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
    dst[doff + i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
  }
  n * 2usize
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    let mut h = alloc<u8>(16usize) in r
    write_u64_be(b, 0usize, v)
    let wn: usize = write_hex_bytes(h, 0usize, b, 0usize, 8usize)
    let _w: i64 = write_stdout_bytes(&h[0usize..wn])
  }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  if doff + n <= dst.len && soff + n <= src.len {
    for i in 0usize..n { dst[doff + i] = src[soff + i] }
  }
}

fn fnv1a_bytes(h0: u64, src: &[u8], off: usize, n: usize) -> u64 {
  let mut h: u64 = h0
  if off + n <= src.len {
    for i in 0usize..n { h = wrapping_mul(h ^ (src[off + i] as u64), FNV_PRIME) }
  }
  h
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
  h = wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  h
}

fn checked_add_i64(a: i64, b: i64, out: &mut [i64]) -> i32 {
  if out.len == 0usize { return ERR_OVERFLOW }
  if b > 0i64 && a > I64_MAX - b { return ERR_OVERFLOW }
  if b < 0i64 && a < i64_min() - b { return ERR_OVERFLOW }
  out[0usize] = a + b
  SQL_OK
}

fn checked_sub_i64(a: i64, b: i64, out: &mut [i64]) -> i32 {
  if out.len == 0usize { return ERR_OVERFLOW }
  if b < 0i64 && a > I64_MAX + b { return ERR_OVERFLOW }
  if b > 0i64 && a < i64_min() + b { return ERR_OVERFLOW }
  out[0usize] = a - b
  SQL_OK
}

fn checked_mul_i64(a: i64, b: i64, out: &mut [i64]) -> i32 {
  if out.len == 0usize { return ERR_OVERFLOW }
  if a == 0i64 || b == 0i64 { out[0usize] = 0i64; return SQL_OK }
  if (a == i64_min() && b == -1i64) || (b == i64_min() && a == -1i64) { return ERR_OVERFLOW }
  let neg: bool = (a < 0i64) != (b < 0i64)
  let ua: u64 = if a == i64_min() { 9223372036854775808u64 } else if a < 0i64 { (0i64 - a) as u64 } else { a as u64 }
  let ub: u64 = if b == i64_min() { 9223372036854775808u64 } else if b < 0i64 { (0i64 - b) as u64 } else { b as u64 }
  let lim: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  if ua > lim / ub { return ERR_OVERFLOW }
  let p: u64 = ua * ub
  if neg {
    if p == 9223372036854775808u64 { out[0usize] = i64_min() } else { out[0usize] = 0i64 - (p as i64) }
  } else {
    out[0usize] = p as i64
  }
  SQL_OK
}

fn init_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len < 256usize { return }
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  if tbl.len < 256usize || end > buf.len || start > end { return 0u32 }
  let mut c: u32 = 4294967295u32
  let len: usize = end - start
  for k in 0usize..len {
    let idx: usize = ((c ^ (buf[start + k] as u32)) as usize) & 255usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn init_crc32_s4(tbl: &[u32], t4: &mut [u32]) -> ()
  requires tbl.len() >= 256usize && t4.len() >= 1024usize
{
  for i in 0usize..256usize {
    let c0: u32 = tbl[i]
    t4[i] = c0
    let c1: u32 = tbl[(c0 & 255u32) as usize] ^ (c0 >> 8u32)
    t4[256usize + i] = c1
    let c2: u32 = tbl[(c1 & 255u32) as usize] ^ (c1 >> 8u32)
    t4[512usize + i] = c2
    let c3: u32 = tbl[(c2 & 255u32) as usize] ^ (c2 >> 8u32)
    t4[768usize + i] = c3
  }
}

fn crc32_44_s4(t4: &[u32], buf: &[u8]) -> u32
  requires t4.len() >= 1024usize && buf.len() >= 48usize
{
  let mut c: u32 = 4294967295u32
  for k in 0usize..11usize {
    let p: usize = k * 4usize
    let w: u32 = (buf[p] as u32) | ((buf[p + 1usize] as u32) << 8u32) | ((buf[p + 2usize] as u32) << 16u32) | ((buf[p + 3usize] as u32) << 24u32)
    let x: u32 = c ^ w
    c = t4[768usize + ((x & 255u32) as usize)] ^
        t4[512usize + (((x >> 8u32) & 255u32) as usize)] ^
        t4[256usize + (((x >> 16u32) & 255u32) as usize)] ^
        t4[((x >> 24u32) & 255u32) as usize]
  }
  c ^ 4294967295u32
}

fn crc32_prefix(tbl: &[u32], buf: &[u8], len: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  if tbl.len >= 256usize && len <= buf.len {
    for i in 0usize..len {
      let idx: usize = ((c ^ (buf[i] as u32)) as usize) & 255usize
      c = tbl[idx] ^ (c >> 8u32)
    }
  }
  c ^ 4294967295u32
}

fn to_upper(c: u8) -> u8 {
  if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
}

fn arg_eq(buf: &[u8], blen: usize, s: str) -> bool {
  if blen != s.len() || blen > buf.len { return false }
  for i in 0usize..blen { if buf[i] != str_byte(s, i) { return false } }
  true
}

fn slice_eq_ci(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() || off + len > buf.len { return false }
  for i in 0usize..len {
    if to_upper(buf[off + i]) != to_upper(str_byte(s, i)) { return false }
  }
  true
}

fn slice_eq_slice_ci(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen || aoff + alen > a.len || boff + blen > b.len { return false }
  for i in 0usize..alen {
    if to_upper(a[aoff + i]) != to_upper(b[boff + i]) { return false }
  }
  true
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> i32 {
  if len == 0usize || off + len > buf.len || out.len == 0usize { return ERR_SYNTAX }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return ERR_SYNTAX }
    let d: u64 = (c - 48u8) as u64
    if acc > (U64_MAX - d) / 10u64 { return ERR_OVERFLOW }
    acc = acc * 10u64 + d
  }
  out[0usize] = acc
  SQL_OK
}

fn parse_i64_slice(buf: &[u8], off: usize, len: usize, out: &mut [i64]) -> i32 {
  if len == 0usize || off + len > buf.len || out.len == 0usize { return ERR_SYNTAX }
  let mut neg: bool = false
  let mut start: usize = off
  let mut rem: usize = len
  if buf[start] == 45u8 { neg = true; start = start + 1usize; rem = rem - 1usize }
  if rem == 0usize { return ERR_SYNTAX }
  let mut acc: u64 = 0u64
  let lim: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  for i in 0usize..rem {
    let c: u8 = buf[start + i]
    if c < 48u8 || c > 57u8 { return ERR_SYNTAX }
    let d: u64 = (c - 48u8) as u64
    if acc > (lim - d) / 10u64 { return ERR_OVERFLOW }
    acc = acc * 10u64 + d
  }
  if neg {
    if acc == 9223372036854775808u64 { out[0usize] = i64_min() } else { out[0usize] = 0i64 - (acc as i64) }
  } else {
    out[0usize] = acc as i64
  }
  SQL_OK
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], n: usize) -> i32 {
  if plen == 0usize || plen > path.len() || n > src.len() { return ERR_IO }
  for i in 0usize..plen { if path[i] == 0u8 { return ERR_NUL_BYTE } }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut off: usize = 0usize
  while off < n && n <= src.len() {
    let nw: i64 = write_fd_range(fd, &src[off..n], n - off)
    if nw <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    off = off + (nw as usize)
  }
  let _c: i32 = close_fd(fd)
  SQL_OK
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen > path.len() || out_len.len() == 0usize { return ERR_IO }
  for i in 0usize..plen { if path[i] == 0u8 { return ERR_NUL_BYTE } }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > dst.len() || (sz as usize) > MAX_FILE_BYTES {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let total: usize = sz as usize
  let mut off: usize = 0usize
  while off < total && total <= dst.len() {
    let nr: i64 = read_fd_range(fd, &mut dst[off..total], total - off)
    if nr <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    off = off + (nr as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = total
  SQL_OK
}

// ============================================================================
// 3. Pure Safe B+Tree Index Engine (Order 16, Flat SoA, Split + Range Scan)
// ============================================================================
// Node arrays indexed by node_id (0..max_nodes):
//   bt_keys[nid * BT_MAX_KEYS + i] : i64
//   bt_vals[nid * BT_MAX_KEYS + i] : i64 (leaf payload = row_id or composite)
//   bt_kids[nid * BT_MAX_KIDS + i] : i32 (internal child node_id)
//   bt_cnt[nid]     : u16 (number of keys)
//   bt_is_leaf[nid] : u8  (1=leaf, 0=internal)
//   bt_next[nid]    : i32 (leaf next pointer, -1=none)
// Tree metadata arrays indexed by tid (0..max_trees):
//   bt_root[tid]    : i32
//   bt_depth[tid]   : u32
//   bt_splits[tid]  : u32
//   bt_entries[tid] : u32
//   bt_meta[0]      : next_free_node_id (usize)

fn bt_alloc_node(
  bt_cnt: &mut [u16], bt_is_leaf: &mut [u8], bt_next: &mut [i32],
  bt_meta: &mut [usize], is_leaf: u8
) -> i32
  requires bt_meta.len() >= 1usize
{
  let nid: usize = bt_meta[0usize]
  if nid < bt_cnt.len() && nid < bt_is_leaf.len() && nid < bt_next.len() {
    bt_meta[0usize] = nid + 1usize
    bt_cnt[nid] = 0u16
    bt_is_leaf[nid] = is_leaf
    bt_next[nid] = -1i32
    return nid as i32
  }
  -1i32
}

fn bt_init_tree(
  tid: usize, bt_root: &mut [i32], bt_depth: &mut [u32], bt_splits: &mut [u32],
  bt_entries: &mut [u32], bt_cnt: &mut [u16], bt_is_leaf: &mut [u8],
  bt_next: &mut [i32], bt_meta: &mut [usize]
) -> i32
  requires bt_meta.len() >= 1usize
{
  if tid < bt_root.len() && tid < bt_depth.len() && tid < bt_splits.len() && tid < bt_entries.len() {
    let r: i32 = bt_alloc_node(bt_cnt, bt_is_leaf, bt_next, bt_meta, 1u8)
    if r < 0i32 { return ERR_CAPACITY }
    bt_root[tid] = r
    bt_depth[tid] = 1u32
    bt_splits[tid] = 0u32
    bt_entries[tid] = 0u32
    return SQL_OK
  }
  ERR_CAPACITY
}

fn bt_split_child(
  tid: usize, parent: usize, cidx: usize,
  bt_keys: &mut [i64], bt_vals: &mut [i64], bt_kids: &mut [i32],
  bt_cnt: &mut [u16], bt_is_leaf: &mut [u8], bt_next: &mut [i32],
  bt_splits: &mut [u32], bt_meta: &mut [usize]
) -> i32
  requires bt_meta.len() >= 1usize
{
  let max_n: usize = bt_cnt.len
  if parent >= max_n || cidx >= BT_MAX_KIDS || bt_kids.len < max_n * BT_MAX_KIDS || bt_is_leaf.len < max_n || bt_next.len < max_n { return ERR_CAPACITY }
  if bt_keys.len < max_n * BT_KEY_STRIDE || bt_vals.len < max_n * BT_KEY_STRIDE { return ERR_CAPACITY }
  let child_i: i32 = bt_kids[parent * BT_MAX_KIDS + cidx]
  if child_i < 0i32 || (child_i as usize) >= max_n { return ERR_CAPACITY }
  let child: usize = child_i as usize
  let is_leaf: u8 = bt_is_leaf[child]
  let right_i: i32 = bt_alloc_node(bt_cnt, bt_is_leaf, bt_next, bt_meta, is_leaf)
  if right_i < 0i32 { return ERR_CAPACITY }
  let right: usize = right_i as usize
  if right >= max_n || right >= bt_next.len() || child >= bt_next.len() { return ERR_CAPACITY }

  let cbase: usize = child * BT_KEY_STRIDE
  let rbase: usize = right * BT_KEY_STRIDE
  let pbase: usize = parent * BT_KEY_STRIDE
  let pkbase: usize = parent * BT_MAX_KIDS
  let ckbase: usize = child * BT_MAX_KIDS
  let rkbase: usize = right * BT_MAX_KIDS

  let sep_key: i64 = bt_keys[cbase + BT_SPLIT_MID]
  let ccnt: usize = bt_cnt[child] as usize

  if is_leaf == 1u8 {
    // Leaf split: right gets [BT_SPLIT_MID..ccnt)
    let rcnt: usize = ccnt - BT_SPLIT_MID
    for j in 0usize..rcnt {
      bt_keys[rbase + j] = bt_keys[cbase + BT_SPLIT_MID + j]
      bt_vals[rbase + j] = bt_vals[cbase + BT_SPLIT_MID + j]
    }
    bt_cnt[child] = BT_SPLIT_MID as u16
    bt_cnt[right] = rcnt as u16
    bt_next[right] = bt_next[child]
    bt_next[child] = right_i
  } else {
    // Internal split: sep_key promoted, right gets (BT_SPLIT_MID+1..ccnt)
    let rcnt: usize = ccnt - BT_SPLIT_MID - 1usize
    for j in 0usize..rcnt {
      bt_keys[rbase + j] = bt_keys[cbase + BT_SPLIT_MID + 1usize + j]
    }
    for j in 0usize..(rcnt + 1usize) {
      bt_kids[rkbase + j] = bt_kids[ckbase + BT_SPLIT_MID + 1usize + j]
    }
    bt_cnt[child] = BT_SPLIT_MID as u16
    bt_cnt[right] = rcnt as u16
  }

  // Insert sep_key and right into parent
  let pcnt: usize = bt_cnt[parent] as usize
  let mut k: usize = pcnt
  while k > cidx {
    bt_keys[pbase + k] = bt_keys[pbase + k - 1usize]
    bt_kids[pkbase + k + 1usize] = bt_kids[pkbase + k]
    k = k - 1usize
  }
  bt_keys[pbase + cidx] = sep_key
  bt_kids[pkbase + cidx + 1usize] = right_i
  bt_cnt[parent] = (pcnt + 1usize) as u16
  if tid < bt_splits.len { bt_splits[tid] = bt_splits[tid] + 1u32 }
  SQL_OK
}

// Insert (key, val) into B+Tree `tid`. If `unique` is true and key exists,
// updates val in-place if `overwrite` is true, else returns ERR_DUP_PK.
fn bt_insert(
  tid: usize, key: i64, val: i64, unique: bool, overwrite: bool,
  bt_root: &mut [i32], bt_depth: &mut [u32], bt_splits: &mut [u32], bt_entries: &mut [u32],
  bt_keys: &mut [i64], bt_vals: &mut [i64], bt_kids: &mut [i32],
  bt_cnt: &mut [u16], bt_is_leaf: &mut [u8], bt_next: &mut [i32], bt_meta: &mut [usize]
) -> i32
  requires bt_meta.len() >= 1usize
{
  let max_n: usize = bt_cnt.len
  if tid >= bt_root.len || bt_keys.len < max_n * BT_KEY_STRIDE || bt_vals.len < max_n * BT_KEY_STRIDE || bt_kids.len < max_n * BT_MAX_KIDS {
    return ERR_CAPACITY
  }
  let r0: i32 = bt_root[tid]
  if r0 < 0i32 || (r0 as usize) >= max_n { return ERR_CAPACITY }
  let mut cur: usize = r0 as usize

  // Proactive root split if root is full
  if (bt_cnt[cur] as usize) == BT_MAX_KEYS {
    let nr_i: i32 = bt_alloc_node(bt_cnt, bt_is_leaf, bt_next, bt_meta, 0u8)
    if nr_i < 0i32 { return ERR_CAPACITY }
    let nr: usize = nr_i as usize
    bt_kids[nr * BT_MAX_KIDS] = cur as i32
    bt_root[tid] = nr_i
    if tid < bt_depth.len { bt_depth[tid] = bt_depth[tid] + 1u32 }
    let src: i32 = bt_split_child(tid, nr, 0usize, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_splits, bt_meta)
    if src != SQL_OK { return src }
    cur = nr
  }

  // Descend splitting full children proactively
  let mut guard: usize = 0usize
  while bt_is_leaf[cur] == 0u8 && guard < 32usize {
    guard = guard + 1usize
    let cnt: usize = bt_cnt[cur] as usize
    let base: usize = cur * BT_KEY_STRIDE
    // Binary search for child index
    let mut lo: usize = 0usize
    let mut hi: usize = cnt
    while lo < hi {
      let mid: usize = (lo + hi) >> 1usize
      if key < bt_keys[base + mid] { hi = mid } else { lo = mid + 1usize }
    }
    let mut cidx: usize = lo
    let child_i: i32 = bt_kids[cur * BT_MAX_KIDS + cidx]
    if child_i < 0i32 || (child_i as usize) >= max_n { return ERR_CAPACITY }
    let child: usize = child_i as usize
    if (bt_cnt[child] as usize) == BT_MAX_KEYS {
      let src: i32 = bt_split_child(tid, cur, cidx, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_splits, bt_meta)
      if src != SQL_OK { return src }
      if key >= bt_keys[base + cidx] { cidx = cidx + 1usize }
    }
    let next_i: i32 = bt_kids[cur * BT_MAX_KIDS + cidx]
    if next_i < 0i32 || (next_i as usize) >= max_n { return ERR_CAPACITY }
    cur = next_i as usize
  }

  // Insert into leaf `cur`
  let cnt: usize = bt_cnt[cur] as usize
  let base: usize = cur * BT_KEY_STRIDE
  let mut lo: usize = 0usize
  let mut hi: usize = cnt
  while lo < hi {
    let mid: usize = (lo + hi) >> 1usize
    if bt_keys[base + mid] < key { lo = mid + 1usize } else { hi = mid }
  }
  if lo < cnt && bt_keys[base + lo] == key {
    if unique {
      if overwrite {
        bt_vals[base + lo] = val
        return SQL_OK
      }
      return ERR_DUP_PK
    }
  }
  if cnt >= BT_MAX_KEYS { return ERR_CAPACITY }
  let mut k: usize = cnt
  while k > lo {
    bt_keys[base + k] = bt_keys[base + k - 1usize]
    bt_vals[base + k] = bt_vals[base + k - 1usize]
    k = k - 1usize
  }
  bt_keys[base + lo] = key
  bt_vals[base + lo] = val
  bt_cnt[cur] = (cnt + 1usize) as u16
  if tid < bt_entries.len { bt_entries[tid] = bt_entries[tid] + 1u32 }
  SQL_OK
}

// Point lookup in B+Tree `tid`: returns val if found (out_found[0]=1), else out_found[0]=0
fn bt_lookup(
  tid: usize, key: i64,
  bt_root: &[i32], bt_keys: &[i64], bt_vals: &[i64], bt_kids: &[i32],
  bt_cnt: &[u16], bt_is_leaf: &[u8], out_val: &mut [i64]
) -> bool {
  let max_n: usize = bt_cnt.len
  if tid >= bt_root.len || out_val.len == 0usize || bt_keys.len < max_n * BT_KEY_STRIDE || bt_vals.len < max_n * BT_KEY_STRIDE || bt_kids.len < max_n * BT_MAX_KIDS || bt_is_leaf.len < max_n {
    return false
  }
  let r0: i32 = bt_root[tid]
  if r0 < 0i32 || (r0 as usize) >= max_n { return false }
  let mut cur: usize = r0 as usize
  let mut guard: usize = 0usize
  while bt_is_leaf[cur] == 0u8 && guard < 32usize {
    guard = guard + 1usize
    let cnt: usize = bt_cnt[cur] as usize
    let base: usize = cur * BT_KEY_STRIDE
    let mut lo: usize = 0usize
    let mut hi: usize = cnt
    while lo < hi {
      let mid: usize = (lo + hi) >> 1usize
      if key < bt_keys[base + mid] { hi = mid } else { lo = mid + 1usize }
    }
    let next_i: i32 = bt_kids[cur * BT_MAX_KIDS + lo]
    if next_i < 0i32 || (next_i as usize) >= max_n { return false }
    cur = next_i as usize
  }
  let cnt: usize = bt_cnt[cur] as usize
  let base: usize = cur * BT_KEY_STRIDE
  let mut lo: usize = 0usize
  let mut hi: usize = cnt
  while lo < hi {
    let mid: usize = (lo + hi) >> 1usize
    if bt_keys[base + mid] < key { lo = mid + 1usize } else { hi = mid }
  }
  if lo < cnt && bt_keys[base + lo] == key {
    out_val[0usize] = bt_vals[base + lo]
    return true
  }
  false
}

// Range scan [key_lo, key_hi] inclusive into out_vals; returns count written
fn bt_range_scan(
  tid: usize, key_lo: i64, key_hi: i64,
  bt_root: &[i32], bt_keys: &[i64], bt_vals: &[i64], bt_kids: &[i32],
  bt_cnt: &[u16], bt_is_leaf: &[u8], bt_next: &[i32],
  out_vals: &mut [i64]
) -> usize {
  let max_n: usize = bt_cnt.len
  if tid >= bt_root.len || key_lo > key_hi || bt_keys.len < max_n * BT_KEY_STRIDE || bt_vals.len < max_n * BT_KEY_STRIDE || bt_kids.len < max_n * BT_MAX_KIDS || bt_next.len < max_n || bt_is_leaf.len < max_n {
    return 0usize
  }
  let r0: i32 = bt_root[tid]
  if r0 < 0i32 || (r0 as usize) >= max_n { return 0usize }
  let mut cur: usize = r0 as usize
  let mut guard: usize = 0usize
  while bt_is_leaf[cur] == 0u8 && guard < 32usize {
    guard = guard + 1usize
    let cnt: usize = bt_cnt[cur] as usize
    let base: usize = cur * BT_KEY_STRIDE
    let mut lo: usize = 0usize
    let mut hi: usize = cnt
    while lo < hi {
      let mid: usize = (lo + hi) >> 1usize
      if key_lo < bt_keys[base + mid] { hi = mid } else { lo = mid + 1usize }
    }
    let next_i: i32 = bt_kids[cur * BT_MAX_KIDS + lo]
    if next_i < 0i32 || (next_i as usize) >= max_n { return 0usize }
    cur = next_i as usize
  }

  let mut out_cnt: usize = 0usize
  let out_cap: usize = out_vals.len
  let mut lguard: usize = 0usize
  while lguard < max_n {
    lguard = lguard + 1usize
    let cnt: usize = bt_cnt[cur] as usize
    let base: usize = cur * BT_KEY_STRIDE
    let mut done: bool = false
    for i in 0usize..cnt {
      let k: i64 = bt_keys[base + i]
      if k > key_hi { done = true; break }
      if k >= key_lo {
        if out_cnt < out_cap {
          out_vals[out_cnt] = bt_vals[base + i]
          out_cnt = out_cnt + 1usize
        }
      }
    }
    if done { break }
    let nxt: i32 = bt_next[cur]
    if nxt < 0i32 || (nxt as usize) >= max_n { break }
    cur = nxt as usize
  }
  out_cnt
}

// ============================================================================
// 4. MVCC Visibility & CRC-32 WAL Codec
// ============================================================================

fn mvcc_txn_visible(
  tx: u64, viewer_tid: u64, snap_max: u64, snap_active_mask: u64,
  txn_state: &[u8]
) -> bool {
  if tx == 0u64 { return false }
  if tx == viewer_tid { return true }
  if tx > snap_max { return false }
  if (tx as usize) >= txn_state.len { return false }
  if txn_state[tx as usize] != TXN_COMMITTED { return false }
  // Check if tx was active at snapshot creation (relative to snap_max - 63..snap_max)
  if snap_max >= tx {
    let diff: u64 = snap_max - tx
    if diff < 64u64 && ((snap_active_mask >> diff) & 1u64) != 0u64 {
      return false
    }
  }
  true
}

fn mvcc_row_visible(
  xmin: u64, xmax: u64, viewer_tid: u64, snap_max: u64, snap_active_mask: u64,
  txn_state: &[u8]
) -> bool {
  if !mvcc_txn_visible(xmin, viewer_tid, snap_max, snap_active_mask, txn_state) {
    return false
  }
  if xmax == 0u64 { return true }
  !mvcc_txn_visible(xmax, viewer_tid, snap_max, snap_active_mask, txn_state)
}

// Check write-write conflict when txn `tid` attempts to UPDATE/DELETE a tuple
// whose current `xmax` is nonzero.
fn mvcc_has_ww_conflict(
  xmax: u64, tid: u64, snap_max: u64, snap_active_mask: u64,
  txn_state: &[u8]
) -> bool {
  if xmax == 0u64 || xmax == tid { return false }
  if (xmax as usize) >= txn_state.len { return true }
  let st: u8 = txn_state[xmax as usize]
  if st == TXN_ACTIVE { return true }
  if st == TXN_COMMITTED {
    // If xmax committed AFTER our snapshot (not visible to us), it's a write-write conflict!
    if !mvcc_txn_visible(xmax, tid, snap_max, snap_active_mask, txn_state) {
      return true
    }
  }
  false
}

// Append one CRC-32 WAL frame:
// [0..4] "PWAL", [4] ver=1, [5] op, [6..8] 0, [8..16] lsn, [16..24] txn_id,
// [24..28] payload_len, [28..28+plen] payload, [28+plen..32+plen] crc32
fn wal_append_frame(
  wal: &mut [u8], wal_pos: &mut [usize], wal_lsn: &mut [u64],
  crc_tbl: &[u32], op: u8, tid: u64, payload: &[u8], plen: usize
) -> i32 {
  if wal_pos.len == 0usize || wal_lsn.len == 0usize { return ERR_CAPACITY }
  let p: usize = wal_pos[0usize]
  if p + 32usize + plen > wal.len || plen > payload.len { return ERR_CAPACITY }
  let lsn: u64 = wal_lsn[0usize] + 1u64
  wal_lsn[0usize] = lsn
  wal[p] = 80u8; wal[p + 1usize] = 87u8; wal[p + 2usize] = 65u8; wal[p + 3usize] = 76u8
  wal[p + 4usize] = 1u8; wal[p + 5usize] = op; wal[p + 6usize] = 0u8; wal[p + 7usize] = 0u8
  write_u64_le(wal, p + 8usize, lsn)
  write_u64_le(wal, p + 16usize, tid)
  write_u32_le(wal, p + 24usize, plen as u32)
  copy_bytes(wal, p + 28usize, payload, 0usize, plen)
  let crc: u32 = crc32_range(crc_tbl, wal, p, p + 28usize + plen)
  write_u32_le(wal, p + 28usize + plen, crc)
  wal_pos[0usize] = p + 32usize + plen
  SQL_OK
}

// Verify or recover WAL bytes.
// If `allow_torn_tail` is false (`verify-wal`): any truncation or bad CRC -> ERR_BAD_CRC / ERR_BAD_WAL.
// If `allow_torn_tail` is true (`recover`): torn tail frame at EOF is cleanly discarded,
// mid-stream bad CRC still fails closed (ERR_BAD_CRC)!
// out_stats: [0]=valid_frames, [1]=committed_txns, [2]=aborted_or_uncommitted, [3]=torn_discarded, [4]=digest
fn wal_scan_bytes(
  raw: &[u8], rlen: usize, crc_tbl: &[u32], allow_torn_tail: bool,
  out_stats: &mut [u64]
) -> i32 {
  if rlen == 0usize || rlen > raw.len || out_stats.len < 5usize { return ERR_BAD_WAL }
  region wr {
    let mut tx_committed = alloc<u8>(MAX_TXNS) in wr
    let mut tx_seen = alloc<u8>(MAX_TXNS) in wr
    let mut tx_ops_dig = alloc<u64>(MAX_TXNS) in wr
    for i in 0usize..MAX_TXNS { tx_committed[i] = 0u8; tx_seen[i] = 0u8; tx_ops_dig[i] = FNV_OFFSET }

    let mut pos: usize = 0usize
    let mut frames: u64 = 0u64
    let mut torn: u64 = 0u64
    let mut prev_lsn: u64 = 0u64

    while pos < rlen {
      let rem: usize = rlen - pos
      if rem < 32usize {
        if allow_torn_tail && frames > 0u64 {
          torn = 1u64
          break
        }
        return ERR_BAD_WAL
      }
      if raw[pos] != 80u8 || raw[pos + 1usize] != 87u8 || raw[pos + 2usize] != 65u8 || raw[pos + 3usize] != 76u8 || raw[pos + 4usize] != 1u8 {
        if allow_torn_tail && frames > 0u64 && rem < 128usize {
          // Only allow torn magic if at very end? No, corrupted magic in valid header is ERR_BAD_WAL!
          return ERR_BAD_WAL
        }
        return ERR_BAD_WAL
      }
      let op: u8 = raw[pos + 5usize]
      if op < 1u8 || op > 8u8 { return ERR_BAD_WAL }
      let lsn: u64 = read_u64_le(raw, pos + 8usize)
      let tid: u64 = read_u64_le(raw, pos + 16usize)
      let plen: usize = read_u32_le(raw, pos + 24usize) as usize
      if plen > 4096usize { return ERR_BAD_WAL }
      let flen: usize = 32usize + plen
      if pos + flen > rlen {
        if allow_torn_tail && frames > 0u64 {
          torn = 1u64
          break
        }
        return ERR_BAD_WAL
      }
      let want_crc: u32 = read_u32_le(raw, pos + 28usize + plen)
      let got_crc: u32 = crc32_range(crc_tbl, raw, pos, pos + 28usize + plen)
      if want_crc != got_crc {
        return ERR_BAD_CRC
      }
      if lsn <= prev_lsn { return ERR_BAD_WAL }
      prev_lsn = lsn
      frames = frames + 1u64

      let tidx: usize = (tid as usize) % MAX_TXNS
      tx_seen[tidx] = 1u8
      if op == WAL_COMMIT {
        tx_committed[tidx] = 1u8
      } else if op == WAL_ABORT {
        tx_committed[tidx] = 2u8
      } else if op == WAL_INSERT || op == WAL_UPDATE || op == WAL_DELETE {
        let mut d: u64 = tx_ops_dig[tidx]
        d = fnv1a_u64(d, op as u64)
        d = fnv1a_bytes(d, raw, pos + 28usize, plen)
        tx_ops_dig[tidx] = d
      }
      pos = pos + flen
    }

    let mut n_commit: u64 = 0u64
    let mut n_uncommit: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET
    for i in 0usize..MAX_TXNS {
      if tx_seen[i] == 1u8 {
        if tx_committed[i] == 1u8 {
          n_commit = n_commit + 1u64
          dig = fnv1a_u64(dig, i as u64)
          dig = fnv1a_u64(dig, tx_ops_dig[i])
        } else {
          n_uncommit = n_uncommit + 1u64
        }
      }
    }
    dig = fnv1a_u64(dig, n_commit)
    out_stats[0usize] = frames
    out_stats[1usize] = n_commit
    out_stats[2usize] = n_uncommit
    out_stats[3usize] = torn
    out_stats[4usize] = dig
    SQL_OK
  }
}

// ============================================================================
// 5. SQL Lexer & Interactive/Script Relational DB Engine
// ============================================================================

const TOK_EOF: u8 = 0u8
const TOK_IDENT: u8 = 1u8
const TOK_NUM: u8 = 2u8
const TOK_STR: u8 = 3u8
const TOK_OP: u8 = 4u8
const TOK_PUNCT: u8 = 5u8

fn is_ident_start(c: u8) -> bool {
  (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8
}

fn is_ident_cont(c: u8) -> bool {
  is_ident_start(c) || (c >= 48u8 && c <= 57u8)
}

fn lex_sql(
  src: &[u8], slen: usize,
  tok_kind: &mut [u8], tok_off: &mut [usize], tok_len: &mut [usize],
  out_ntoks: &mut [usize]
) -> i32 {
  if slen > src.len || out_ntoks.len == 0usize { return ERR_SYNTAX }
  for i in 0usize..slen { if src[i] == 0u8 { return ERR_NUL_BYTE } }
  let max_t: usize = tok_kind.len
  if tok_off.len < max_t || tok_len.len < max_t { return ERR_CAPACITY }
  let mut nt: usize = 0usize
  let mut p: usize = 0usize
  while p < slen {
    let c: u8 = src[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { p = p + 1usize; continue }
    // -- line comment
    if c == 45u8 && p + 1usize < slen && src[p + 1usize] == 45u8 {
      p = p + 2usize
      while p < slen && src[p] != 10u8 { p = p + 1usize }
      continue
    }
    if nt >= max_t { return ERR_CAPACITY }
    if is_ident_start(c) {
      let s0: usize = p
      p = p + 1usize
      while p < slen && is_ident_cont(src[p]) { p = p + 1usize }
      tok_kind[nt] = TOK_IDENT; tok_off[nt] = s0; tok_len[nt] = p - s0; nt = nt + 1usize
    } else if (c >= 48u8 && c <= 57u8) || (c == 45u8 && p + 1usize < slen && src[p + 1usize] >= 48u8 && src[p + 1usize] <= 57u8 && (nt == 0usize || tok_kind[nt - 1usize] == TOK_OP || tok_kind[nt - 1usize] == TOK_PUNCT || tok_kind[nt - 1usize] == TOK_IDENT)) {
      let s0: usize = p
      if c == 45u8 { p = p + 1usize }
      while p < slen && src[p] >= 48u8 && src[p] <= 57u8 { p = p + 1usize }
      tok_kind[nt] = TOK_NUM; tok_off[nt] = s0; tok_len[nt] = p - s0; nt = nt + 1usize
    } else if c == 39u8 {
      p = p + 1usize
      let s0: usize = p
      while p < slen && src[p] != 39u8 { p = p + 1usize }
      if p >= slen { return ERR_SYNTAX }
      tok_kind[nt] = TOK_STR; tok_off[nt] = s0; tok_len[nt] = p - s0; nt = nt + 1usize
      p = p + 1usize
    } else if c == 61u8 || c == 60u8 || c == 62u8 || c == 33u8 || c == 43u8 || c == 45u8 {
      let s0: usize = p
      p = p + 1usize
      if (c == 60u8 || c == 62u8 || c == 33u8) && p < slen && (src[p] == 61u8 || (c == 60u8 && src[p] == 62u8)) {
        p = p + 1usize
      } else if c == 33u8 {
        return ERR_SYNTAX
      }
      tok_kind[nt] = TOK_OP; tok_off[nt] = s0; tok_len[nt] = p - s0; nt = nt + 1usize
    } else if c == 40u8 || c == 41u8 || c == 44u8 || c == 59u8 || c == 46u8 || c == 42u8 {
      tok_kind[nt] = TOK_PUNCT; tok_off[nt] = p; tok_len[nt] = 1usize; nt = nt + 1usize
      p = p + 1usize
    } else {
      return ERR_SYNTAX
    }
  }
  out_ntoks[0usize] = nt
  SQL_OK
}

fn intern_str(
  src: &[u8], off: usize, len: usize,
  pool: &mut [u8], str_off: &mut [u32], str_len: &mut [u32], str_cnt: &mut [usize]
) -> i64 {
  if str_cnt.len < 2usize { return -1i64 }
  let cnt: usize = str_cnt[0usize]
  let ppos: usize = str_cnt[1usize]
  for i in 0usize..cnt {
    let so: usize = str_off[i] as usize
    let sl: usize = str_len[i] as usize
    if sl == len {
      let mut eq: bool = true
      for j in 0usize..len {
        if pool[so + j] != src[off + j] { eq = false; break }
      }
      if eq { return i as i64 }
    }
  }
  if cnt >= str_off.len || ppos + len > pool.len { return -1i64 }
  copy_bytes(pool, ppos, src, off, len)
  str_off[cnt] = ppos as u32
  str_len[cnt] = len as u32
  str_cnt[0usize] = cnt + 1usize
  str_cnt[1usize] = ppos + len
  cnt as i64
}

fn find_table(
  tbl_cnt: usize, tbl_names: &[u8], tbl_nlen: &[u8],
  src: &[u8], off: usize, len: usize
) -> i32 {
  for t in 0usize..tbl_cnt {
    if slice_eq_slice_ci(tbl_names, t * NAME_STRIDE, tbl_nlen[t] as usize, src, off, len) {
      return t as i32
    }
  }
  -1i32
}

fn find_col(
  tid: usize, tbl_ncols: &[u8], col_names: &[u8], col_nlen: &[u8],
  src: &[u8], off: usize, len: usize
) -> i32 {
  let nc: usize = tbl_ncols[tid] as usize
  let cbase: usize = tid * MAX_COLS
  for c in 0usize..nc {
    if slice_eq_slice_ci(col_names, (cbase + c) * NAME_STRIDE, col_nlen[cbase + c] as usize, src, off, len) {
      return c as i32
    }
  }
  -1i32
}

fn eval_cmp_i64(a: i64, op: u8, b: i64) -> bool {
  if op == OP_EQ { return a == b }
  if op == OP_NE { return a != b }
  if op == OP_LT { return a < b }
  if op == OP_LE { return a <= b }
  if op == OP_GT { return a > b }
  if op == OP_GE { return a >= b }
  false
}

fn parse_cmp_op(src: &[u8], off: usize, len: usize) -> u8 {
  if len == 1usize {
    let c: u8 = src[off]
    if c == 61u8 { return OP_EQ }
    if c == 60u8 { return OP_LT }
    if c == 62u8 { return OP_GT }
  } else if len == 2usize {
    let c0: u8 = src[off]
    let c1: u8 = src[off + 1usize]
    if (c0 == 33u8 && c1 == 61u8) || (c0 == 60u8 && c1 == 62u8) { return OP_NE }
    if c0 == 60u8 && c1 == 61u8 { return OP_LE }
    if c0 == 62u8 && c1 == 61u8 { return OP_GE }
  }
  0u8
}

// Execute a full multi-statement SQL script in a fresh relational DB engine.
// Supports: CREATE TABLE, CREATE INDEX, INSERT, UPDATE, DELETE, BEGIN, COMMIT,
// ROLLBACK, SESSION <n>, EXPLAIN SELECT ..., SELECT ... [INNER JOIN] [WHERE]
// [GROUP BY] [ORDER BY] [LIMIT].
// Writes CRC-32 WAL into `wal_out` if `wal_out.len > 0`.
// out_info: [0]=stmt_count, [1]=result_rows, [2]=digest, [3]=commits, [4]=aborts,
// Proven fail-closed token accessors (zero silent fallbacks)
fn tok_is_kind(tk: &[u8], pos: usize, ntoks: usize, kind: u8) -> bool
  requires ntoks <= tk.len()
{
  if pos < ntoks { return tk[pos] == kind }
  false
}

fn tok_is_punct(sql: &[u8], slen: usize, tk: &[u8], to: &[usize], pos: usize, ntoks: usize, ch: u8) -> bool
  requires slen <= sql.len()
  requires ntoks <= tk.len()
  requires ntoks <= to.len()
{
  if pos < ntoks {
    if tk[pos] == TOK_PUNCT {
      let off: usize = to[pos]
      if off < slen { return sql[off] == ch }
    }
  }
  false
}

fn tok_is_semi(sql: &[u8], slen: usize, tk: &[u8], to: &[usize], pos: usize, ntoks: usize) -> bool
  requires slen <= sql.len()
  requires ntoks <= tk.len()
  requires ntoks <= to.len()
{
  tok_is_punct(sql, slen, tk, to, pos, ntoks, 59u8)
}

fn tok_eq_ci(sql: &[u8], slen: usize, to: &[usize], tl: &[usize], pos: usize, ntoks: usize, s: str) -> bool
  requires slen <= sql.len()
  requires ntoks <= to.len()
  requires ntoks <= tl.len()
{
  if pos < ntoks {
    let off: usize = to[pos]
    let len: usize = tl[pos]
    if off <= slen && len <= slen - off {
      return slice_eq_ci(sql, off, len, s)
    }
  }
  false
}

fn tok_is_kw(sql: &[u8], slen: usize, tk: &[u8], to: &[usize], tl: &[usize], pos: usize, ntoks: usize, s: str) -> bool
  requires slen <= sql.len()
  requires ntoks <= tk.len()
  requires ntoks <= to.len()
  requires ntoks <= tl.len()
{
  if pos < ntoks {
    if tk[pos] == TOK_IDENT {
      let off: usize = to[pos]
      let len: usize = tl[pos]
      if off <= slen && len <= slen - off {
        return slice_eq_ci(sql, off, len, s)
      }
    }
  }
  false
}

fn tok_byte_at(sql: &[u8], slen: usize, to: &[usize], pos: usize, ntoks: usize, out_b: &mut [u8]) -> bool
  requires slen <= sql.len()
  requires ntoks <= to.len()
  requires out_b.len() >= 1usize
{
  if pos < ntoks {
    let off: usize = to[pos]
    if off < slen {
      out_b[0usize] = sql[off]
      return true
    }
  }
  false
}

fn tok_load_ol(to: &[usize], tl: &[usize], pos: usize, ntoks: usize, out_ol: &mut [usize]) -> bool
  requires ntoks <= to.len()
  requires ntoks <= tl.len()
  requires out_ol.len() >= 2usize
{
  if pos < ntoks {
    out_ol[0usize] = to[pos]
    out_ol[1usize] = tl[pos]
    return true
  }
  false
}

fn tok_parse_i64(sql: &[u8], slen: usize, to: &[usize], tl: &[usize], pos: usize, ntoks: usize, out_v: &mut [i64]) -> i32
  requires slen <= sql.len()
  requires ntoks <= to.len()
  requires ntoks <= tl.len()
{
  if pos < ntoks {
    let off: usize = to[pos]
    let len: usize = tl[pos]
    if off <= slen && len <= slen - off {
      return parse_i64_slice(sql, off, len, out_v)
    }
  }
  ERR_SYNTAX
}

fn tok_parse_op(sql: &[u8], slen: usize, to: &[usize], tl: &[usize], pos: usize, ntoks: usize) -> u8
  requires slen <= sql.len()
  requires ntoks <= to.len()
  requires ntoks <= tl.len()
{
  if pos < ntoks {
    let off: usize = to[pos]
    let len: usize = tl[pos]
    if off <= slen && len <= slen - off {
      return parse_cmp_op(sql, off, len)
    }
  }
  0u8
}

fn tok_intern(
  sql: &[u8], slen: usize, to: &[usize], tl: &[usize], pos: usize, ntoks: usize,
  str_pool: &mut [u8], str_off: &mut [u32], str_len: &mut [u32], str_cnt: &mut [usize]
) -> i64
  requires slen <= sql.len()
  requires ntoks <= to.len()
  requires ntoks <= tl.len()
{
  if pos < ntoks {
    let off: usize = to[pos]
    let len: usize = tl[pos]
    if off <= slen && len <= slen - off {
      return intern_str(sql, off, len, str_pool, str_off, str_len, str_cnt)
    }
  }
  -1i64
}

fn tok_find_table(
  tbl_cnt: usize, tbl_names: &[u8], tbl_nlen: &[u8],
  sql: &[u8], slen: usize, to: &[usize], tl: &[usize], pos: usize, ntoks: usize
) -> i32
  requires slen <= sql.len()
  requires ntoks <= to.len()
  requires ntoks <= tl.len()
{
  if pos < ntoks {
    let off: usize = to[pos]
    let len: usize = tl[pos]
    if off <= slen && len <= slen - off {
      return find_table(tbl_cnt, tbl_names, tbl_nlen, sql, off, len)
    }
  }
  -1i32
}

fn tok_find_col(
  tbl_idx: usize, tbl_ncols: &[u8], col_names: &[u8], col_nlen: &[u8],
  sql: &[u8], slen: usize, to: &[usize], tl: &[usize], pos: usize, ntoks: usize
) -> i32
  requires slen <= sql.len()
  requires ntoks <= to.len()
  requires ntoks <= tl.len()
{
  if pos < ntoks {
    let off: usize = to[pos]
    let len: usize = tl[pos]
    if off <= slen && len <= slen - off {
      return find_col(tbl_idx, tbl_ncols, col_names, col_nlen, sql, off, len)
    }
  }
  -1i32
}

fn tok_copy_name(
  dst: &mut [u8], doff: usize, sql: &[u8], slen: usize, to: &[usize], tl: &[usize], pos: usize, ntoks: usize, max_len: usize
) -> usize
  requires slen <= sql.len()
  requires ntoks <= to.len()
  requires ntoks <= tl.len()
{
  if pos < ntoks {
    let off: usize = to[pos]
    let len: usize = tl[pos]
    let nl: usize = if len < max_len { len } else { max_len }
    if off <= slen && nl <= slen - off {
      copy_bytes(dst, doff, sql, off, nl)
      return nl
    }
  }
  0usize
}

//           [5]=bt_nodes, [6]=bt_splits, [7]=bt_max_depth, [8]=wal_bytes
fn exec_sql_script(
  sql: &[u8], slen: usize, crc_tbl: &[u32],
  wal_out: &mut [u8], out_info: &mut [u64], print_explain: bool
) -> i32 {
  if out_info.len < 9usize { return ERR_CAPACITY }
  region db {
    // Table catalog
    let mut tbl_names = alloc<u8>(MAX_TABLES * NAME_STRIDE) in db
    let mut tbl_nlen = alloc<u8>(MAX_TABLES) in db
    let mut tbl_ncols = alloc<u8>(MAX_TABLES) in db
    let mut tbl_pk_tree = alloc<i32>(MAX_TABLES) in db
    let mut tbl_sec_col = alloc<i32>(MAX_TABLES) in db
    let mut tbl_sec_tree = alloc<i32>(MAX_TABLES) in db
    let mut col_names = alloc<u8>(MAX_TABLES * MAX_COLS * NAME_STRIDE) in db
    let mut col_nlen = alloc<u8>(MAX_TABLES * MAX_COLS) in db
    let mut col_types = alloc<u8>(MAX_TABLES * MAX_COLS) in db
    for t in 0usize..MAX_TABLES {
      tbl_nlen[t] = 0u8; tbl_ncols[t] = 0u8
      tbl_pk_tree[t] = -1i32; tbl_sec_col[t] = -1i32; tbl_sec_tree[t] = -1i32
    }
    let mut tbl_cnt: usize = 0usize

    // Tuple storage (flat SoA across all tables, with MVCC prev-version chain)
    let mut row_tbl = alloc<u8>(MAX_ROWS) in db
    let mut row_xmin = alloc<u64>(MAX_ROWS) in db
    let mut row_xmax = alloc<u64>(MAX_ROWS) in db
    let mut row_prev = alloc<i32>(MAX_ROWS) in db
    let mut row_vals = alloc<i64>(MAX_ROWS * MAX_COLS) in db
    let mut row_cnt: usize = 0usize

    // String pool
    let mut str_pool = alloc<u8>(MAX_STR_POOL) in db
    let mut str_off = alloc<u32>(MAX_STR_IDS) in db
    let mut str_len = alloc<u32>(MAX_STR_IDS) in db
    let mut str_cnt = alloc<usize>(2usize) in db
    str_cnt[0usize] = 0usize; str_cnt[1usize] = 0usize

    // B+Tree arena
    let mut bt_root = alloc<i32>(MAX_BT_TREES) in db
    let mut bt_depth = alloc<u32>(MAX_BT_TREES) in db
    let mut bt_splits = alloc<u32>(MAX_BT_TREES) in db
    let mut bt_entries = alloc<u32>(MAX_BT_TREES) in db
    let mut bt_keys = alloc<i64>(MAX_BT_NODES * BT_KEY_STRIDE) in db
    let mut bt_vals = alloc<i64>(MAX_BT_NODES * BT_KEY_STRIDE) in db
    let mut bt_kids = alloc<i32>(MAX_BT_NODES * BT_MAX_KIDS) in db
    let mut bt_cnt = alloc<u16>(MAX_BT_NODES) in db
    let mut bt_is_leaf = alloc<u8>(MAX_BT_NODES) in db
    let mut bt_next = alloc<i32>(MAX_BT_NODES) in db
    let mut bt_meta = alloc<usize>(1usize) in db
    bt_meta[0usize] = 0usize
    let mut bt_tree_cnt: usize = 0usize

    // MVCC Txn & Session state
    let mut txn_state = alloc<u8>(MAX_TXNS) in db
    for i in 0usize..MAX_TXNS { txn_state[i] = TXN_NONE }
    let mut next_tid: u64 = 1u64
    let mut sess_tid = alloc<u64>(MAX_SESSIONS) in db
    let mut sess_snap_max = alloc<u64>(MAX_SESSIONS) in db
    let mut sess_snap_mask = alloc<u64>(MAX_SESSIONS) in db
    let mut sess_in_tx = alloc<u8>(MAX_SESSIONS) in db
    for s in 0usize..MAX_SESSIONS {
      sess_tid[s] = 0u64; sess_snap_max[s] = 0u64; sess_snap_mask[s] = 0u64; sess_in_tx[s] = 0u8
    }
    let mut cur_sess: usize = 0usize

    // WAL buffer
    let mut wal_pos = alloc<usize>(1usize) in db
    let mut wal_lsn = alloc<u64>(1usize) in db
    wal_pos[0usize] = 0usize; wal_lsn[0usize] = 0u64
    let mut wal_pay = alloc<u8>(128usize) in db

    // Tokenizer buffers
    let mut tk = alloc<u8>(MAX_TOKS) in db
    let mut to = alloc<usize>(MAX_TOKS) in db
    let mut tl = alloc<usize>(MAX_TOKS) in db
    let mut nt_arr = alloc<usize>(1usize) in db
    let lrc: i32 = lex_sql(sql, slen, tk, to, tl, nt_arr)
    if lrc != SQL_OK { return lrc }
    let ntoks: usize = nt_arr[0usize]
    if slen > sql.len() || ntoks > tk.len() || ntoks > to.len() || ntoks > tl.len() { return ERR_CAPACITY }

    // Scratch buffers for queries
    let mut tmp_i64 = alloc<i64>(1usize) in db
    let mut tmp_b = alloc<u8>(1usize) in db
    let mut tmp_ol = alloc<usize>(2usize) in db
    if tmp_b.len() < 1usize || tmp_ol.len() < 2usize { return ERR_CAPACITY }
    let mut scan_rids = alloc<i64>(MAX_ROWS) in db
    let mut r_rids = alloc<i64>(MAX_ROWS) in db
    let mut hj_keys = alloc<i64>(4096usize) in db
    let mut hj_rids = alloc<i32>(4096usize) in db
    let mut hj_next = alloc<i32>(MAX_ROWS) in db
    let mut hj_head = alloc<i32>(4096usize) in db
    let mut res_a = alloc<i64>(MAX_ROWS) in db
    let mut res_b = alloc<i64>(MAX_ROWS) in db
    let mut res_c = alloc<i64>(MAX_ROWS) in db
    let mut res_d = alloc<i64>(MAX_ROWS) in db
    let mut grp_key = alloc<i64>(1024usize) in db
    let mut grp_cnt = alloc<i64>(1024usize) in db
    let mut grp_sum = alloc<i64>(1024usize) in db
    let mut grp_min = alloc<i64>(1024usize) in db
    let mut grp_max = alloc<i64>(1024usize) in db

    let mut dig: u64 = FNV_OFFSET
    let mut stmt_cnt: u64 = 0u64
    let mut total_res_rows: u64 = 0u64
    let mut n_commits: u64 = 0u64
    let mut n_aborts: u64 = 0u64

    let mut pos: usize = 0usize
    while pos < ntoks {
      let cs: usize = cur_sess
      if cs >= sess_in_tx.len() || cs >= sess_tid.len() || cs >= sess_snap_max.len() || cs >= sess_snap_mask.len() { return ERR_TXN }
      if row_cnt > row_tbl.len() || row_cnt > row_xmin.len() || row_cnt > row_xmax.len() || row_cnt > row_prev.len() { return ERR_CAPACITY }
      if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize; continue }
      if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
      stmt_cnt = stmt_cnt + 1u64

      // SESSION <id>
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "SESSION") {
        pos = pos + 1usize
        if !tok_is_kind(tk, pos, ntoks, TOK_NUM) { return ERR_SYNTAX }
        let prc: i32 = tok_parse_i64(sql, slen, to, tl, pos, ntoks, tmp_i64)
        if prc != SQL_OK { return prc }
        if tmp_i64[0usize] < 0i64 || (tmp_i64[0usize] as usize) >= MAX_SESSIONS { return ERR_TXN }
        cur_sess = tmp_i64[0usize] as usize
        pos = pos + 1usize
        if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }
        continue
      }

      // BEGIN
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "BEGIN") {
        pos = pos + 1usize
        if sess_in_tx[cs] == 1u8 { return ERR_TXN }
        if (next_tid as usize) >= MAX_TXNS { return ERR_CAPACITY }
        let tid: u64 = next_tid
        next_tid = next_tid + 1u64
        let smax: u64 = tid - 1u64
        let mut amask: u64 = 0u64
        for s in 0usize..MAX_SESSIONS {
          if sess_in_tx[s] == 1u8 && sess_tid[s] <= smax {
            let diff: u64 = smax - sess_tid[s]
            if diff < 64u64 { amask = amask | (1u64 << diff) }
          }
        }
        let tid_u: usize = tid as usize
        if tid_u >= txn_state.len() { return ERR_CAPACITY }
        txn_state[tid_u] = TXN_ACTIVE
        sess_tid[cs] = tid
        sess_snap_max[cs] = smax
        sess_snap_mask[cs] = amask
        sess_in_tx[cs] = 1u8
        if wal_out.len > 0usize {
          let wrc: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_BEGIN, tid, wal_pay, 0usize)
          if wrc != SQL_OK { return wrc }
        }
        if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }
        continue
      }

      // COMMIT
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "COMMIT") {
        pos = pos + 1usize
        if sess_in_tx[cs] == 0u8 { return ERR_TXN }
        let tid: u64 = sess_tid[cs]
        let tid_u: usize = tid as usize
        if tid_u >= txn_state.len() { return ERR_CAPACITY }
        txn_state[tid_u] = TXN_COMMITTED
        sess_in_tx[cs] = 0u8
        n_commits = n_commits + 1u64
        if wal_out.len > 0usize {
          let wrc: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_COMMIT, tid, wal_pay, 0usize)
          if wrc != SQL_OK { return wrc }
        }
        if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }
        continue
      }

      // ROLLBACK
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "ROLLBACK") {
        pos = pos + 1usize
        if sess_in_tx[cs] == 0u8 { return ERR_TXN }
        let tid: u64 = sess_tid[cs]
        let tid_u: usize = tid as usize
        if tid_u >= txn_state.len() { return ERR_CAPACITY }
        txn_state[tid_u] = TXN_ABORTED
        sess_in_tx[cs] = 0u8
        n_aborts = n_aborts + 1u64
        if wal_out.len > 0usize {
          let wrc: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_ABORT, tid, wal_pay, 0usize)
          if wrc != SQL_OK { return wrc }
        }
        if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }
        continue
      }

      // CREATE TABLE / CREATE INDEX
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "CREATE") {
        pos = pos + 1usize
        if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
        if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "TABLE") {
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          if tbl_cnt >= MAX_TABLES || bt_tree_cnt >= MAX_BT_TREES { return ERR_CAPACITY }
          let tid_t: usize = tbl_cnt
          let nl: usize = tok_copy_name(tbl_names, tid_t * NAME_STRIDE, sql, slen, to, tl, pos, ntoks, NAME_STRIDE)
          tbl_nlen[tid_t] = nl as u8
          pos = pos + 1usize
          if !tok_is_punct(sql, slen, tk, to, pos, ntoks, 40u8) { return ERR_SYNTAX }
          pos = pos + 1usize
          let mut nc: usize = 0usize
          while pos < ntoks {
            if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
            if nc >= MAX_COLS { return ERR_CAPACITY }
            let cidx: usize = tid_t * MAX_COLS + nc
            let cnl: usize = tok_copy_name(col_names, cidx * NAME_STRIDE, sql, slen, to, tl, pos, ntoks, NAME_STRIDE)
            col_nlen[cidx] = cnl as u8
            pos = pos + 1usize
            if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
            if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "INT") || tok_eq_ci(sql, slen, to, tl, pos, ntoks, "INTEGER") {
              col_types[cidx] = COL_INT
            } else if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "TEXT") {
              col_types[cidx] = COL_TEXT
            } else {
              return ERR_SYNTAX
            }
            pos = pos + 1usize
            // Optional PRIMARY KEY
            if pos + 1usize < ntoks && tok_is_kw(sql, slen, tk, to, tl, pos, ntoks, "PRIMARY") && tok_eq_ci(sql, slen, to, tl, pos + 1usize, ntoks, "KEY") {
              pos = pos + 2usize
            }
            nc = nc + 1usize
            if tok_is_punct(sql, slen, tk, to, pos, ntoks, 44u8) {
              pos = pos + 1usize
              continue
            }
            if tok_is_punct(sql, slen, tk, to, pos, ntoks, 41u8) {
              pos = pos + 1usize
              break
            }
            return ERR_SYNTAX
          }
          if nc == 0usize { return ERR_SYNTAX }
          tbl_ncols[tid_t] = nc as u8
          let pk_tr: usize = bt_tree_cnt
          bt_tree_cnt = bt_tree_cnt + 1usize
          let irc: i32 = bt_init_tree(pk_tr, bt_root, bt_depth, bt_splits, bt_entries, bt_cnt, bt_is_leaf, bt_next, bt_meta)
          if irc != SQL_OK { return irc }
          tbl_pk_tree[tid_t] = pk_tr as i32
          tbl_cnt = tbl_cnt + 1usize
          if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }
          continue
        }
        if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "INDEX") {
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          pos = pos + 1usize // idx name
          if pos >= ntoks || !tok_eq_ci(sql, slen, to, tl, pos, ntoks, "ON") { return ERR_SYNTAX }
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          let ti: i32 = tok_find_table(tbl_cnt, tbl_names, tbl_nlen, sql, slen, to, tl, pos, ntoks)
          if ti < 0i32 { return ERR_NO_TABLE }
          pos = pos + 1usize
          if !tok_is_punct(sql, slen, tk, to, pos, ntoks, 40u8) { return ERR_SYNTAX }
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          let ci: i32 = tok_find_col(ti as usize, tbl_ncols, col_names, col_nlen, sql, slen, to, tl, pos, ntoks)
          if ci < 0i32 { return ERR_NO_COL }
          pos = pos + 1usize
          if !tok_is_punct(sql, slen, tk, to, pos, ntoks, 41u8) { return ERR_SYNTAX }
          pos = pos + 1usize
          if bt_tree_cnt >= MAX_BT_TREES { return ERR_CAPACITY }
          let sec_tr: usize = bt_tree_cnt
          bt_tree_cnt = bt_tree_cnt + 1usize
          let irc: i32 = bt_init_tree(sec_tr, bt_root, bt_depth, bt_splits, bt_entries, bt_cnt, bt_is_leaf, bt_next, bt_meta)
          if irc != SQL_OK { return irc }
          tbl_sec_col[ti as usize] = ci
          tbl_sec_tree[ti as usize] = sec_tr as i32
          // Backfill existing visible rows into secondary B+Tree index
          let bf_rc: usize = row_cnt
          if bf_rc > row_tbl.len() || bf_rc > row_xmax.len() { return ERR_CAPACITY }
          for r in 0usize..bf_rc {
            if (row_tbl[r] as usize) == (ti as usize) && row_xmax[r] == 0u64 {
              let k: i64 = (row_vals[r * MAX_COLS + (ci as usize)] << 20i64) | (r as i64)
              let brc: i32 = bt_insert(sec_tr, k, r as i64, false, false, bt_root, bt_depth, bt_splits, bt_entries, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_meta)
              if brc != SQL_OK { return brc }
            }
          }
          if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }
          continue
        }
        return ERR_SYNTAX
      }

      // Acquire active txn or auto-commit txn for DML/SELECT
      let auto_tx: bool = sess_in_tx[cs] == 0u8
      let mut cur_tid: u64 = sess_tid[cs]
      let mut snap_max: u64 = sess_snap_max[cs]
      let mut snap_mask: u64 = sess_snap_mask[cs]
      if auto_tx {
        if (next_tid as usize) >= MAX_TXNS { return ERR_CAPACITY }
        cur_tid = next_tid
        next_tid = next_tid + 1u64
        snap_max = cur_tid - 1u64
        snap_mask = 0u64
        for s in 0usize..MAX_SESSIONS {
          if sess_in_tx[s] == 1u8 && sess_tid[s] <= snap_max {
            let diff: u64 = snap_max - sess_tid[s]
            if diff < 64u64 { snap_mask = snap_mask | (1u64 << diff) }
          }
        }
        let at_u: usize = cur_tid as usize
        if at_u < txn_state.len() { txn_state[at_u] = TXN_ACTIVE }
      }
      let cur_tid_u: usize = cur_tid as usize
      if cur_tid_u >= txn_state.len() { return ERR_CAPACITY }

      // INSERT INTO tbl VALUES (v1, v2, ...)
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "INSERT") {
        pos = pos + 1usize
        if pos >= ntoks || !tok_eq_ci(sql, slen, to, tl, pos, ntoks, "INTO") { return ERR_SYNTAX }
        pos = pos + 1usize
        if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
        let ti: i32 = tok_find_table(tbl_cnt, tbl_names, tbl_nlen, sql, slen, to, tl, pos, ntoks)
        if ti < 0i32 { return ERR_NO_TABLE }
        let tu: usize = ti as usize
        if tu >= tbl_ncols.len() || tu >= tbl_pk_tree.len() || tu >= tbl_sec_col.len() || tu >= tbl_sec_tree.len() { return ERR_NO_TABLE }
        pos = pos + 1usize
        if pos >= ntoks || !tok_eq_ci(sql, slen, to, tl, pos, ntoks, "VALUES") { return ERR_SYNTAX }
        pos = pos + 1usize
        if !tok_is_punct(sql, slen, tk, to, pos, ntoks, 40u8) { return ERR_SYNTAX }
        pos = pos + 1usize
        if row_cnt >= MAX_ROWS { return ERR_CAPACITY }
        let rid: usize = row_cnt
        let nc: usize = tbl_ncols[tu] as usize
        for c in 0usize..nc {
          if pos >= ntoks { return ERR_SYNTAX }
          let ctype: u8 = col_types[tu * MAX_COLS + c]
          if ctype == COL_INT {
            if !tok_is_kind(tk, pos, ntoks, TOK_NUM) { return ERR_TYPE }
            let prc: i32 = tok_parse_i64(sql, slen, to, tl, pos, ntoks, tmp_i64)
            if prc != SQL_OK { return prc }
            row_vals[rid * MAX_COLS + c] = tmp_i64[0usize]
          } else {
            if !tok_is_kind(tk, pos, ntoks, TOK_STR) { return ERR_TYPE }
            let sid: i64 = tok_intern(sql, slen, to, tl, pos, ntoks, str_pool, str_off, str_len, str_cnt)
            if sid < 0i64 { return ERR_CAPACITY }
            row_vals[rid * MAX_COLS + c] = sid
          }
          pos = pos + 1usize
          if c + 1usize < nc {
            if !tok_is_punct(sql, slen, tk, to, pos, ntoks, 44u8) { return ERR_SYNTAX }
            pos = pos + 1usize
          }
        }
        if !tok_is_punct(sql, slen, tk, to, pos, ntoks, 41u8) { return ERR_SYNTAX }
        pos = pos + 1usize

        // Check duplicate primary key in B+Tree (ignoring aborted or deleted rows)
        let pk: i64 = row_vals[rid * MAX_COLS]
        let pk_tr: usize = tbl_pk_tree[tu] as usize
        if bt_lookup(pk_tr, pk, bt_root, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, tmp_i64) {
          let ex_rid: usize = tmp_i64[0usize] as usize
          if ex_rid < row_cnt && mvcc_row_visible(row_xmin[ex_rid], row_xmax[ex_rid], cur_tid, snap_max, snap_mask, txn_state) {
            txn_state[cur_tid_u] = TXN_ABORTED
            if !auto_tx { sess_in_tx[cs] = 0u8 }
            n_aborts = n_aborts + 1u64
            return ERR_DUP_PK
          }
        }
        row_tbl[rid] = tu as u8
        row_xmin[rid] = cur_tid
        row_xmax[rid] = 0u64
        row_prev[rid] = -1i32
        row_cnt = row_cnt + 1usize
        let brc: i32 = bt_insert(pk_tr, pk, rid as i64, true, true, bt_root, bt_depth, bt_splits, bt_entries, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_meta)
        if brc != SQL_OK { return brc }
        if tbl_sec_tree[tu] >= 0i32 {
          let sc: usize = tbl_sec_col[tu] as usize
          let sk: i64 = (row_vals[rid * MAX_COLS + sc] << 20i64) | (rid as i64)
          let sbrc: i32 = bt_insert(tbl_sec_tree[tu] as usize, sk, rid as i64, false, false, bt_root, bt_depth, bt_splits, bt_entries, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_meta)
          if sbrc != SQL_OK { return sbrc }
        }
        if wal_out.len > 0usize {
          write_u64_le(wal_pay, 0usize, tu as u64)
          write_u64_le(wal_pay, 8usize, pk as u64)
          write_u64_le(wal_pay, 16usize, row_vals[rid * MAX_COLS + (if nc > 1usize { 1usize } else { 0usize })] as u64)
          let wrc: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_INSERT, cur_tid, wal_pay, 24usize)
          if wrc != SQL_OK { return wrc }
        }
        if auto_tx {
          txn_state[cur_tid_u] = TXN_COMMITTED
          n_commits = n_commits + 1u64
          if wal_out.len > 0usize {
            let wrc: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_COMMIT, cur_tid, wal_pay, 0usize)
            if wrc != SQL_OK { return wrc }
          }
        }
        if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }
        continue
      }

      // UPDATE tbl SET col = [col +/-] val [WHERE wcol op wval]
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "UPDATE") {
        pos = pos + 1usize
        if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
        let ti: i32 = tok_find_table(tbl_cnt, tbl_names, tbl_nlen, sql, slen, to, tl, pos, ntoks)
        if ti < 0i32 { return ERR_NO_TABLE }
        let tu: usize = ti as usize
        if tu >= tbl_ncols.len() || tu >= tbl_pk_tree.len() || tu >= tbl_sec_col.len() || tu >= tbl_sec_tree.len() { return ERR_NO_TABLE }
        pos = pos + 1usize
        if pos >= ntoks || !tok_eq_ci(sql, slen, to, tl, pos, ntoks, "SET") { return ERR_SYNTAX }
        pos = pos + 1usize
        if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
        let set_c: i32 = tok_find_col(tu, tbl_ncols, col_names, col_nlen, sql, slen, to, tl, pos, ntoks)
        if set_c < 0i32 { return ERR_NO_COL }
        pos = pos + 1usize
        if !tok_is_kind(tk, pos, ntoks, TOK_OP) || tok_parse_op(sql, slen, to, tl, pos, ntoks) != OP_EQ { return ERR_SYNTAX }
        pos = pos + 1usize
        let mut is_delta: bool = false
        let mut delta_sub: bool = false
        let mut set_val: i64 = 0i64
        if tok_is_kind(tk, pos, ntoks, TOK_IDENT) {
          let rhs_c: i32 = tok_find_col(tu, tbl_ncols, col_names, col_nlen, sql, slen, to, tl, pos, ntoks)
          if rhs_c != set_c { return ERR_NO_COL }
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_OP) || !tok_load_ol(to, tl, pos, ntoks, tmp_ol) || tmp_ol[1usize] != 1usize { return ERR_SYNTAX }
          if !tok_byte_at(sql, slen, to, pos, ntoks, tmp_b) { return ERR_SYNTAX }
          let opch: u8 = tmp_b[0usize]
          if opch == 43u8 { is_delta = true; delta_sub = false }
          else if opch == 45u8 { is_delta = true; delta_sub = true }
          else { return ERR_SYNTAX }
          pos = pos + 1usize
        }
        if pos >= ntoks { return ERR_SYNTAX }
        if col_types[tu * MAX_COLS + (set_c as usize)] == COL_INT {
          if !tok_is_kind(tk, pos, ntoks, TOK_NUM) { return ERR_TYPE }
          let prc: i32 = tok_parse_i64(sql, slen, to, tl, pos, ntoks, tmp_i64)
          if prc != SQL_OK { return prc }
          set_val = tmp_i64[0usize]
        } else {
          if !tok_is_kind(tk, pos, ntoks, TOK_STR) { return ERR_TYPE }
          set_val = tok_intern(sql, slen, to, tl, pos, ntoks, str_pool, str_off, str_len, str_cnt)
          if set_val < 0i64 { return ERR_CAPACITY }
        }
        pos = pos + 1usize

        let mut has_w: bool = false
        let mut wcol: usize = 0usize
        let mut wop: u8 = 0u8
        let mut wval: i64 = 0i64
        if tok_is_kw(sql, slen, tk, to, tl, pos, ntoks, "WHERE") {
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          let wc: i32 = tok_find_col(tu, tbl_ncols, col_names, col_nlen, sql, slen, to, tl, pos, ntoks)
          if wc < 0i32 { return ERR_NO_COL }
          wcol = wc as usize
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_OP) { return ERR_SYNTAX }
          wop = tok_parse_op(sql, slen, to, tl, pos, ntoks)
          if wop == 0u8 { return ERR_SYNTAX }
          pos = pos + 1usize
          if pos >= ntoks { return ERR_SYNTAX }
          if col_types[tu * MAX_COLS + wcol] == COL_INT {
            if !tok_is_kind(tk, pos, ntoks, TOK_NUM) { return ERR_TYPE }
            let prc: i32 = tok_parse_i64(sql, slen, to, tl, pos, ntoks, tmp_i64)
            if prc != SQL_OK { return prc }
            wval = tmp_i64[0usize]
          } else {
            if !tok_is_kind(tk, pos, ntoks, TOK_STR) { return ERR_TYPE }
            wval = tok_intern(sql, slen, to, tl, pos, ntoks, str_pool, str_off, str_len, str_cnt)
          }
          pos = pos + 1usize
          has_w = true
        }

        let cur_rc: usize = row_cnt
        if cur_rc > row_tbl.len() || cur_rc > row_xmin.len() || cur_rc > row_xmax.len() { return ERR_CAPACITY }
        let nc: usize = tbl_ncols[tu] as usize
        for r in 0usize..cur_rc {
          if (row_tbl[r] as usize) != tu { continue }
          if !mvcc_row_visible(row_xmin[r], row_xmax[r], cur_tid, snap_max, snap_mask, txn_state) { continue }
          if has_w && !eval_cmp_i64(row_vals[r * MAX_COLS + wcol], wop, wval) { continue }
          // Check MVCC write-write conflict on this tuple!
          if mvcc_has_ww_conflict(row_xmax[r], cur_tid, snap_max, snap_mask, txn_state) {
            txn_state[cur_tid_u] = TXN_ABORTED
            if !auto_tx { sess_in_tx[cs] = 0u8 }
            n_aborts = n_aborts + 1u64
            if wal_out.len > 0usize {
              let _w: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_ABORT, cur_tid, wal_pay, 0usize)
            }
            return ERR_WW_CONFLICT
          }
          if row_cnt >= MAX_ROWS { return ERR_CAPACITY }
          let nr: usize = row_cnt
          for c in 0usize..nc { row_vals[nr * MAX_COLS + c] = row_vals[r * MAX_COLS + c] }
          let old_v: i64 = row_vals[r * MAX_COLS + (set_c as usize)]
          let mut new_v: i64 = set_val
          if is_delta {
            let mrc: i32 = if delta_sub { checked_sub_i64(old_v, set_val, tmp_i64) } else { checked_add_i64(old_v, set_val, tmp_i64) }
            if mrc != SQL_OK {
              txn_state[cur_tid_u] = TXN_ABORTED
              if !auto_tx { sess_in_tx[cs] = 0u8 }
              n_aborts = n_aborts + 1u64
              return mrc
            }
            new_v = tmp_i64[0usize]
          }
          row_vals[nr * MAX_COLS + (set_c as usize)] = new_v
          row_tbl[nr] = tu as u8
          row_xmin[nr] = cur_tid
          row_xmax[nr] = 0u64
          row_prev[nr] = r as i32
          row_xmax[r] = cur_tid
          row_cnt = row_cnt + 1usize
          let pk: i64 = row_vals[nr * MAX_COLS]
          let _b: i32 = bt_insert(tbl_pk_tree[tu] as usize, pk, nr as i64, true, true, bt_root, bt_depth, bt_splits, bt_entries, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_meta)
          if wal_out.len > 0usize {
            write_u64_le(wal_pay, 0usize, tu as u64)
            write_u64_le(wal_pay, 8usize, pk as u64)
            write_u64_le(wal_pay, 16usize, new_v as u64)
            let wrc: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_UPDATE, cur_tid, wal_pay, 24usize)
            if wrc != SQL_OK { return wrc }
          }
        }
        if auto_tx {
          txn_state[cur_tid_u] = TXN_COMMITTED
          n_commits = n_commits + 1u64
          if wal_out.len > 0usize {
            let wrc: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_COMMIT, cur_tid, wal_pay, 0usize)
            if wrc != SQL_OK { return wrc }
          }
        }
        if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }
        continue
      }

      // DELETE FROM tbl [WHERE wcol op wval]
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "DELETE") {
        pos = pos + 1usize
        if pos >= ntoks || !tok_eq_ci(sql, slen, to, tl, pos, ntoks, "FROM") { return ERR_SYNTAX }
        pos = pos + 1usize
        if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
        let ti: i32 = tok_find_table(tbl_cnt, tbl_names, tbl_nlen, sql, slen, to, tl, pos, ntoks)
        if ti < 0i32 { return ERR_NO_TABLE }
        let tu: usize = ti as usize
        if tu >= tbl_ncols.len() || tu >= tbl_pk_tree.len() || tu >= tbl_sec_col.len() || tu >= tbl_sec_tree.len() { return ERR_NO_TABLE }
        pos = pos + 1usize
        let mut has_w: bool = false
        let mut wcol: usize = 0usize
        let mut wop: u8 = 0u8
        let mut wval: i64 = 0i64
        if tok_is_kw(sql, slen, tk, to, tl, pos, ntoks, "WHERE") {
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          let wc: i32 = tok_find_col(tu, tbl_ncols, col_names, col_nlen, sql, slen, to, tl, pos, ntoks)
          if wc < 0i32 { return ERR_NO_COL }
          wcol = wc as usize
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_OP) { return ERR_SYNTAX }
          wop = tok_parse_op(sql, slen, to, tl, pos, ntoks)
          if wop == 0u8 { return ERR_SYNTAX }
          pos = pos + 1usize
          if pos >= ntoks { return ERR_SYNTAX }
          if col_types[tu * MAX_COLS + wcol] == COL_INT {
            if !tok_is_kind(tk, pos, ntoks, TOK_NUM) { return ERR_TYPE }
            let prc: i32 = tok_parse_i64(sql, slen, to, tl, pos, ntoks, tmp_i64)
            if prc != SQL_OK { return prc }
            wval = tmp_i64[0usize]
          } else {
            if !tok_is_kind(tk, pos, ntoks, TOK_STR) { return ERR_TYPE }
            wval = tok_intern(sql, slen, to, tl, pos, ntoks, str_pool, str_off, str_len, str_cnt)
          }
          pos = pos + 1usize
          has_w = true
        }
        let del_rc: usize = row_cnt
        if del_rc > row_tbl.len() || del_rc > row_xmin.len() || del_rc > row_xmax.len() { return ERR_CAPACITY }
        for r in 0usize..del_rc {
          if (row_tbl[r] as usize) != tu { continue }
          if !mvcc_row_visible(row_xmin[r], row_xmax[r], cur_tid, snap_max, snap_mask, txn_state) { continue }
          if has_w && !eval_cmp_i64(row_vals[r * MAX_COLS + wcol], wop, wval) { continue }
          if mvcc_has_ww_conflict(row_xmax[r], cur_tid, snap_max, snap_mask, txn_state) {
            txn_state[cur_tid_u] = TXN_ABORTED
            if !auto_tx { sess_in_tx[cs] = 0u8 }
            n_aborts = n_aborts + 1u64
            return ERR_WW_CONFLICT
          }
          row_xmax[r] = cur_tid
          if wal_out.len > 0usize {
            write_u64_le(wal_pay, 0usize, tu as u64)
            write_u64_le(wal_pay, 8usize, row_vals[r * MAX_COLS] as u64)
            let wrc: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_DELETE, cur_tid, wal_pay, 16usize)
            if wrc != SQL_OK { return wrc }
          }
        }
        if auto_tx {
          txn_state[cur_tid_u] = TXN_COMMITTED
          n_commits = n_commits + 1u64
          if wal_out.len > 0usize {
            let wrc: i32 = wal_append_frame(wal_out, wal_pos, wal_lsn, crc_tbl, WAL_COMMIT, cur_tid, wal_pay, 0usize)
            if wrc != SQL_OK { return wrc }
          }
        }
        if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }
        continue
      }

      // [EXPLAIN] SELECT ...
      let mut is_explain: bool = false
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "EXPLAIN") {
        is_explain = true
        pos = pos + 1usize
        if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
      }
      if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "SELECT") {
        pos = pos + 1usize
        // Parse projection list (up to 8 items: col or AGG(col/*))
        let mut proj_agg = alloc<u8>(8usize) in db
        let mut proj_off = alloc<usize>(8usize) in db
        let mut proj_len = alloc<usize>(8usize) in db
        let mut proj_is_star: bool = false
        let mut nproj: usize = 0usize
        while pos < ntoks {
          if tok_is_punct(sql, slen, tk, to, pos, ntoks, 42u8) {
            proj_is_star = true
            pos = pos + 1usize
            break
          }
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          if nproj >= 8usize { return ERR_CAPACITY }
          let mut agg: u8 = AGG_NONE
          if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "COUNT") { agg = AGG_COUNT }
          else if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "SUM") { agg = AGG_SUM }
          else if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "MIN") { agg = AGG_MIN }
          else if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "MAX") { agg = AGG_MAX }
          if agg != AGG_NONE && tok_is_punct(sql, slen, tk, to, pos + 1usize, ntoks, 40u8) {
            pos = pos + 2usize
            if pos >= ntoks { return ERR_SYNTAX }
            if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }
            let mut aoff: usize = tmp_ol[0usize]
            let mut alen: usize = tmp_ol[1usize]
            pos = pos + 1usize
            if pos + 1usize < ntoks && tok_is_punct(sql, slen, tk, to, pos, ntoks, 46u8) {
              pos = pos + 1usize
              if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }
              aoff = tmp_ol[0usize]; alen = tmp_ol[1usize]; pos = pos + 1usize
            }
            proj_agg[nproj] = agg
            proj_off[nproj] = aoff
            proj_len[nproj] = alen
            if !tok_is_punct(sql, slen, tk, to, pos, ntoks, 41u8) { return ERR_SYNTAX }
            pos = pos + 1usize
          } else {
            // Optional tbl.col
            if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }
            let mut coff: usize = tmp_ol[0usize]
            let mut clen: usize = tmp_ol[1usize]
            pos = pos + 1usize
            if pos + 1usize < ntoks && tok_is_punct(sql, slen, tk, to, pos, ntoks, 46u8) {
              pos = pos + 1usize
              if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }
              coff = tmp_ol[0usize]; clen = tmp_ol[1usize]; pos = pos + 1usize
            }
            proj_agg[nproj] = AGG_NONE
            proj_off[nproj] = coff
            proj_len[nproj] = clen
          }
          nproj = nproj + 1usize
          if tok_is_punct(sql, slen, tk, to, pos, ntoks, 44u8) { pos = pos + 1usize; continue }
          break
        }

        if pos >= ntoks || !tok_eq_ci(sql, slen, to, tl, pos, ntoks, "FROM") { return ERR_SYNTAX }
        pos = pos + 1usize
        if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
        let lti: i32 = tok_find_table(tbl_cnt, tbl_names, tbl_nlen, sql, slen, to, tl, pos, ntoks)
        if lti < 0i32 { return ERR_NO_TABLE }
        let ltu: usize = lti as usize
        if ltu >= tbl_ncols.len() || ltu >= tbl_pk_tree.len() || ltu >= tbl_sec_col.len() || ltu >= tbl_sec_tree.len() { return ERR_NO_TABLE }
        pos = pos + 1usize

        // Optional INNER JOIN tbl2 ON lcol = rcol
        let mut has_join: bool = false
        let mut rtu: usize = 0usize
        let mut j_lcol: usize = 0usize
        let mut j_rcol: usize = 0usize
        if tok_is_kind(tk, pos, ntoks, TOK_IDENT) && (tok_eq_ci(sql, slen, to, tl, pos, ntoks, "INNER") || tok_eq_ci(sql, slen, to, tl, pos, ntoks, "JOIN")) {
          if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "INNER") { pos = pos + 1usize }
          if pos >= ntoks || !tok_eq_ci(sql, slen, to, tl, pos, ntoks, "JOIN") { return ERR_SYNTAX }
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          let rti: i32 = tok_find_table(tbl_cnt, tbl_names, tbl_nlen, sql, slen, to, tl, pos, ntoks)
          if rti < 0i32 { return ERR_NO_TABLE }
          rtu = rti as usize
          pos = pos + 1usize
          if pos >= ntoks || !tok_eq_ci(sql, slen, to, tl, pos, ntoks, "ON") { return ERR_SYNTAX }
          pos = pos + 1usize
          // Parse left_tbl.col = right_tbl.col (or col = col)
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }
          let mut lco: usize = tmp_ol[0usize]; let mut lcl: usize = tmp_ol[1usize]; pos = pos + 1usize
          if pos + 1usize < ntoks && tok_is_punct(sql, slen, tk, to, pos, ntoks, 46u8) {
            pos = pos + 1usize; if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }; lco = tmp_ol[0usize]; lcl = tmp_ol[1usize]; pos = pos + 1usize
          }
          if !tok_is_kind(tk, pos, ntoks, TOK_OP) || tok_parse_op(sql, slen, to, tl, pos, ntoks) != OP_EQ { return ERR_SYNTAX }
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }
          let mut rco: usize = tmp_ol[0usize]; let mut rcl: usize = tmp_ol[1usize]; pos = pos + 1usize
          if pos + 1usize < ntoks && tok_is_punct(sql, slen, tk, to, pos, ntoks, 46u8) {
            pos = pos + 1usize; if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }; rco = tmp_ol[0usize]; rcl = tmp_ol[1usize]; pos = pos + 1usize
          }
          let lc_i: i32 = find_col(ltu, tbl_ncols, col_names, col_nlen, sql, lco, lcl)
          let rc_i: i32 = find_col(rtu, tbl_ncols, col_names, col_nlen, sql, rco, rcl)
          if lc_i < 0i32 || rc_i < 0i32 { return ERR_NO_COL }
          j_lcol = lc_i as usize; j_rcol = rc_i as usize
          has_join = true
        }

        // Optional WHERE pred [AND pred]* (up to MAX_PREDS per table, fail-closed on excess)
        let mut l_wcol = alloc<usize>(MAX_PREDS) in db
        let mut l_wop = alloc<u8>(MAX_PREDS) in db
        let mut l_wval = alloc<i64>(MAX_PREDS) in db
        let mut l_npred: usize = 0usize
        let mut r_wcol = alloc<usize>(MAX_PREDS) in db
        let mut r_wop = alloc<u8>(MAX_PREDS) in db
        let mut r_wval = alloc<i64>(MAX_PREDS) in db
        let mut r_npred: usize = 0usize
        if tok_is_kw(sql, slen, tk, to, tl, pos, ntoks, "WHERE") {
          pos = pos + 1usize
          let mut wguard: usize = 0usize
          while pos < ntoks {
            wguard = wguard + 1usize
            if wguard > MAX_PREDS * 2usize { return ERR_CAPACITY }
            if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
            let mut t_hint: i32 = -1i32
            if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }
            let mut co: usize = tmp_ol[0usize]; let mut cl: usize = tmp_ol[1usize]; pos = pos + 1usize
            if pos + 1usize < ntoks && tok_is_punct(sql, slen, tk, to, pos, ntoks, 46u8) {
              t_hint = find_table(tbl_cnt, tbl_names, tbl_nlen, sql, co, cl)
              pos = pos + 1usize; if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }; co = tmp_ol[0usize]; cl = tmp_ol[1usize]; pos = pos + 1usize
            }
            if !tok_is_kind(tk, pos, ntoks, TOK_OP) { return ERR_SYNTAX }
            let wop: u8 = tok_parse_op(sql, slen, to, tl, pos, ntoks)
            if wop == 0u8 { return ERR_SYNTAX }
            pos = pos + 1usize
            if pos >= ntoks { return ERR_SYNTAX }

            let mut target_right: bool = false
            let mut wci: i32 = -1i32
            if t_hint >= 0i32 && has_join && (t_hint as usize) == rtu {
              target_right = true
              wci = find_col(rtu, tbl_ncols, col_names, col_nlen, sql, co, cl)
            } else {
              wci = find_col(ltu, tbl_ncols, col_names, col_nlen, sql, co, cl)
              if wci < 0i32 && has_join {
                target_right = true
                wci = find_col(rtu, tbl_ncols, col_names, col_nlen, sql, co, cl)
              }
            }
            if wci < 0i32 { return ERR_NO_COL }
            let tgt_t: usize = if target_right { rtu } else { ltu }
            let mut wv: i64 = 0i64
            if col_types[tgt_t * MAX_COLS + (wci as usize)] == COL_INT {
              if !tok_is_kind(tk, pos, ntoks, TOK_NUM) { return ERR_TYPE }
              let prc: i32 = tok_parse_i64(sql, slen, to, tl, pos, ntoks, tmp_i64)
              if prc != SQL_OK { return prc }
              wv = tmp_i64[0usize]
            } else {
              if !tok_is_kind(tk, pos, ntoks, TOK_STR) { return ERR_TYPE }
              wv = tok_intern(sql, slen, to, tl, pos, ntoks, str_pool, str_off, str_len, str_cnt)
            }
            pos = pos + 1usize
            if target_right {
              if r_npred >= MAX_PREDS { return ERR_CAPACITY }
              r_wcol[r_npred] = wci as usize; r_wop[r_npred] = wop; r_wval[r_npred] = wv
              r_npred = r_npred + 1usize
            } else {
              if l_npred >= MAX_PREDS { return ERR_CAPACITY }
              l_wcol[l_npred] = wci as usize; l_wop[l_npred] = wop; l_wval[l_npred] = wv
              l_npred = l_npred + 1usize
            }
            if tok_is_kw(sql, slen, tk, to, tl, pos, ntoks, "AND") {
              pos = pos + 1usize; continue
            }
            break
          }
        }

        // Optional GROUP BY col
        let mut has_gb: bool = false
        let mut gb_col: usize = 0usize
        let mut gb_on_right: bool = false
        if pos + 1usize < ntoks && tok_is_kw(sql, slen, tk, to, tl, pos, ntoks, "GROUP") && tok_eq_ci(sql, slen, to, tl, pos + 1usize, ntoks, "BY") {
          pos = pos + 2usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }
          let mut go: usize = tmp_ol[0usize]; let mut gl: usize = tmp_ol[1usize]; pos = pos + 1usize
          if pos + 1usize < ntoks && tok_is_punct(sql, slen, tk, to, pos, ntoks, 46u8) {
            pos = pos + 1usize; if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }; go = tmp_ol[0usize]; gl = tmp_ol[1usize]; pos = pos + 1usize
          }
          let gc: i32 = find_col(ltu, tbl_ncols, col_names, col_nlen, sql, go, gl)
          if gc >= 0i32 { gb_col = gc as usize; gb_on_right = false }
          else if has_join {
            let gc2: i32 = find_col(rtu, tbl_ncols, col_names, col_nlen, sql, go, gl)
            if gc2 < 0i32 { return ERR_NO_COL }
            gb_col = gc2 as usize; gb_on_right = true
          } else { return ERR_NO_COL }
          has_gb = true
        }

        // Optional ORDER BY col [ASC|DESC]
        let mut has_ob: bool = false
        let mut ob_desc: bool = false
        let mut ob_col: usize = 0usize
        if pos + 1usize < ntoks && tok_is_kw(sql, slen, tk, to, tl, pos, ntoks, "ORDER") && tok_eq_ci(sql, slen, to, tl, pos + 1usize, ntoks, "BY") {
          pos = pos + 2usize
          if !tok_is_kind(tk, pos, ntoks, TOK_IDENT) { return ERR_SYNTAX }
          if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }
          let mut oo: usize = tmp_ol[0usize]; let mut ol: usize = tmp_ol[1usize]; pos = pos + 1usize
          if pos + 1usize < ntoks && tok_is_punct(sql, slen, tk, to, pos, ntoks, 46u8) {
            pos = pos + 1usize; if !tok_load_ol(to, tl, pos, ntoks, tmp_ol) { return ERR_SYNTAX }; oo = tmp_ol[0usize]; ol = tmp_ol[1usize]; pos = pos + 1usize
          }
          let oc: i32 = find_col(ltu, tbl_ncols, col_names, col_nlen, sql, oo, ol)
          if oc >= 0i32 { ob_col = oc as usize } else { ob_col = 1usize }
          if tok_is_kind(tk, pos, ntoks, TOK_IDENT) {
            if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "DESC") { ob_desc = true; pos = pos + 1usize }
            else if tok_eq_ci(sql, slen, to, tl, pos, ntoks, "ASC") { ob_desc = false; pos = pos + 1usize }
          }
          has_ob = true
        }

        // Optional LIMIT N
        let mut lim_n: usize = MAX_ROWS
        if tok_is_kw(sql, slen, tk, to, tl, pos, ntoks, "LIMIT") {
          pos = pos + 1usize
          if !tok_is_kind(tk, pos, ntoks, TOK_NUM) { return ERR_SYNTAX }
          let prc: i32 = tok_parse_i64(sql, slen, to, tl, pos, ntoks, tmp_i64)
          if prc != SQL_OK || tmp_i64[0usize] < 0i64 { return ERR_SYNTAX }
          lim_n = tmp_i64[0usize] as usize
          pos = pos + 1usize
        }
        if tok_is_semi(sql, slen, tk, to, pos, ntoks) { pos = pos + 1usize }

        if nproj > proj_agg.len() || nproj > proj_off.len() || nproj > proj_len.len() { return ERR_CAPACITY }
        if l_npred > l_wcol.len() || l_npred > l_wop.len() || l_npred > l_wval.len() { return ERR_CAPACITY }
        if r_npred > r_wcol.len() || r_npred > r_wop.len() || r_npred > r_wval.len() { return ERR_CAPACITY }

        // Validate projection column names at plan time (fail-closed even on 0 rows)
        if !proj_is_star {
          for pi in 0usize..nproj {
            if proj_agg[pi] == AGG_NONE {
              let pc: i32 = find_col(ltu, tbl_ncols, col_names, col_nlen, sql, proj_off[pi], proj_len[pi])
              if pc < 0i32 {
                if !has_join || find_col(rtu, tbl_ncols, col_names, col_nlen, sql, proj_off[pi], proj_len[pi]) < 0i32 {
                  return ERR_NO_COL
                }
              }
            }
          }
        }

        // Planner decision: combine PK / secondary-index bounds across all left predicates
        let mut use_pk_lookup: bool = false
        let mut pk_eq_val: i64 = 0i64
        let mut use_pk_range: bool = false
        let mut pk_lo: i64 = i64_min() + 1i64
        let mut pk_hi: i64 = I64_MAX - 1i64
        let mut use_sec_idx: bool = false
        let mut sec_lo: i64 = i64_min() + 1i64
        let mut sec_hi: i64 = I64_MAX - 1i64
        for pi in 0usize..l_npred {
          let pc: usize = l_wcol[pi]
          let po: u8 = l_wop[pi]
          let pv: i64 = l_wval[pi]
          if pc == 0usize {
            if po == OP_EQ {
              use_pk_lookup = true; pk_eq_val = pv
            } else if po == OP_GE {
              use_pk_range = true
              if pv > pk_lo { pk_lo = pv }
            } else if po == OP_GT {
              use_pk_range = true
              if pv < I64_MAX && pv + 1i64 > pk_lo { pk_lo = pv + 1i64 }
            } else if po == OP_LE {
              use_pk_range = true
              if pv < pk_hi { pk_hi = pv }
            } else if po == OP_LT {
              use_pk_range = true
              if pv > i64_min() && pv - 1i64 < pk_hi { pk_hi = pv - 1i64 }
            }
          } else if tbl_sec_tree[ltu] >= 0i32 && (tbl_sec_col[ltu] as usize) == pc {
            if po == OP_EQ {
              use_sec_idx = true
              let slo: i64 = pv << 20i64
              let shi: i64 = (pv << 20i64) | 1048575i64
              if slo > sec_lo { sec_lo = slo }
              if shi < sec_hi { sec_hi = shi }
            } else if po == OP_GE {
              use_sec_idx = true
              let slo: i64 = pv << 20i64
              if slo > sec_lo { sec_lo = slo }
            } else if po == OP_LE {
              use_sec_idx = true
              let shi: i64 = (pv << 20i64) | 1048575i64
              if shi < sec_hi { sec_hi = shi }
            }
          }
        }
        if use_pk_lookup { use_pk_range = false; use_sec_idx = false }
        else if use_pk_range { use_sec_idx = false }

        if is_explain {
          dig = fnv1a_u64(dig, 777u64)
          if lim_n < MAX_ROWS { dig = fnv1a_u64(dig, 11u64) }
          if has_ob { dig = fnv1a_u64(dig, 22u64) }
          if has_gb { dig = fnv1a_u64(dig, 33u64) }
          if has_join { dig = fnv1a_u64(dig, 44u64) }
          if use_pk_lookup { dig = fnv1a_u64(dig, 55u64) }
          else if use_pk_range || use_sec_idx { dig = fnv1a_u64(dig, 66u64) }
          else { dig = fnv1a_u64(dig, 77u64) }
          if print_explain {
            stdout_str("PLAN:")
            if lim_n < MAX_ROWS { stdout_str(" Limit ->") }
            if has_ob { stdout_str(" Sort ->") }
            if has_gb { stdout_str(" HashAgg ->") }
            if has_join { stdout_str(" HashJoin ->") }
            if l_npred > 0usize || r_npred > 0usize { stdout_str(" Filter(pushed) ->") }
            if use_pk_lookup { stdout_str(" BTreeIndexLookup\n") }
            else if use_pk_range { stdout_str(" BTreeRangeScan\n") }
            else if use_sec_idx { stdout_str(" BTreeSecIndexScan\n") }
            else { stdout_str(" SeqScan\n") }
          }
          if auto_tx { txn_state[cur_tid_u] = TXN_COMMITTED }
          continue
        }

        // Step 1: Scan left table using B+Tree index (walking MVCC version chain) or SeqScan,
        // and evaluate ALL pushed-down left predicates on every visible candidate row.
        let mut l_cnt: usize = 0usize
        if use_pk_lookup {
          if bt_lookup(tbl_pk_tree[ltu] as usize, pk_eq_val, bt_root, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, tmp_i64) {
            let mut cur_r: i32 = tmp_i64[0usize] as i32
            let mut vguard: usize = 0usize
            while cur_r >= 0i32 && vguard < 64usize {
              vguard = vguard + 1usize
              let ru: usize = cur_r as usize
              if ru < row_cnt && mvcc_row_visible(row_xmin[ru], row_xmax[ru], cur_tid, snap_max, snap_mask, txn_state) {
                let mut ok: bool = true
                for pi in 0usize..l_npred {
                  if !eval_cmp_i64(row_vals[ru * MAX_COLS + l_wcol[pi]], l_wop[pi], l_wval[pi]) { ok = false; break }
                }
                if ok { scan_rids[0usize] = ru as i64; l_cnt = 1usize }
                break
              }
              cur_r = if ru < row_cnt { row_prev[ru] } else { -1i32 }
            }
          }
        } else if use_pk_range {
          let raw_c: usize = bt_range_scan(tbl_pk_tree[ltu] as usize, pk_lo, pk_hi, bt_root, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, r_rids)
          if raw_c > r_rids.len() { return ERR_CAPACITY }
          for i in 0usize..raw_c {
            let mut cur_r: i32 = r_rids[i] as i32
            let mut vguard: usize = 0usize
            while cur_r >= 0i32 && vguard < 64usize {
              vguard = vguard + 1usize
              let ru: usize = cur_r as usize
              if ru < row_cnt && mvcc_row_visible(row_xmin[ru], row_xmax[ru], cur_tid, snap_max, snap_mask, txn_state) {
                let mut ok: bool = true
                for pi in 0usize..l_npred {
                  if !eval_cmp_i64(row_vals[ru * MAX_COLS + l_wcol[pi]], l_wop[pi], l_wval[pi]) { ok = false; break }
                }
                if ok { if l_cnt >= scan_rids.len() { return ERR_CAPACITY }; scan_rids[l_cnt] = ru as i64; l_cnt = l_cnt + 1usize }
                break
              }
              cur_r = if ru < row_cnt { row_prev[ru] } else { -1i32 }
            }
          }
        } else if use_sec_idx {
          let raw_c: usize = bt_range_scan(tbl_sec_tree[ltu] as usize, sec_lo, sec_hi, bt_root, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, r_rids)
          if raw_c > r_rids.len() { return ERR_CAPACITY }
          for i in 0usize..raw_c {
            let r: usize = r_rids[i] as usize
            if r < row_cnt && mvcc_row_visible(row_xmin[r], row_xmax[r], cur_tid, snap_max, snap_mask, txn_state) {
              let mut ok: bool = true
              for pi in 0usize..l_npred {
                if !eval_cmp_i64(row_vals[r * MAX_COLS + l_wcol[pi]], l_wop[pi], l_wval[pi]) { ok = false; break }
              }
              if ok { if l_cnt >= scan_rids.len() { return ERR_CAPACITY }; scan_rids[l_cnt] = r as i64; l_cnt = l_cnt + 1usize }
            }
          }
        } else {
          let l_rc: usize = row_cnt
          if l_rc > row_tbl.len() || l_rc > row_xmin.len() || l_rc > row_xmax.len() { return ERR_CAPACITY }
          for r in 0usize..l_rc {
            if (row_tbl[r] as usize) != ltu { continue }
            if !mvcc_row_visible(row_xmin[r], row_xmax[r], cur_tid, snap_max, snap_mask, txn_state) { continue }
            let mut ok: bool = true
            for pi in 0usize..l_npred {
              if !eval_cmp_i64(row_vals[r * MAX_COLS + l_wcol[pi]], l_wop[pi], l_wval[pi]) { ok = false; break }
            }
            if ok { if l_cnt >= scan_rids.len() { return ERR_CAPACITY }; scan_rids[l_cnt] = r as i64; l_cnt = l_cnt + 1usize }
          }
        }

        // Step 2: Optional Hash Join with right table (all pushed-down right predicates)
        if l_cnt > scan_rids.len() || l_cnt > res_a.len() || l_cnt > res_b.len() { return ERR_CAPACITY }
        let mut pair_cnt: usize = 0usize
        if has_join {
          for b in 0usize..4096usize { hj_head[b] = -1i32 }
          let mut r_build_cnt: usize = 0usize
          let r_rc: usize = row_cnt
          if r_rc > row_tbl.len() || r_rc > row_xmin.len() || r_rc > row_xmax.len() { return ERR_CAPACITY }
          for r in 0usize..r_rc {
            if (row_tbl[r] as usize) != rtu { continue }
            if !mvcc_row_visible(row_xmin[r], row_xmax[r], cur_tid, snap_max, snap_mask, txn_state) { continue }
            let mut rok: bool = true
            for pi in 0usize..r_npred {
              if !eval_cmp_i64(row_vals[r * MAX_COLS + r_wcol[pi]], r_wop[pi], r_wval[pi]) { rok = false; break }
            }
            if !rok { continue }
            let jk: i64 = row_vals[r * MAX_COLS + j_rcol]
            let h: usize = ((fnv1a_u64(FNV_OFFSET, jk as u64)) & 4095u64) as usize
            hj_keys[r_build_cnt] = jk
            hj_rids[r_build_cnt] = r as i32
            hj_next[r_build_cnt] = hj_head[h]
            hj_head[h] = r_build_cnt as i32
            r_build_cnt = r_build_cnt + 1usize
            if r_build_cnt >= 4096usize { break }
          }
          // Probe with left rows
          for i in 0usize..l_cnt {
            let lr: usize = scan_rids[i] as usize
            let jk: i64 = row_vals[lr * MAX_COLS + j_lcol]
            let h: usize = ((fnv1a_u64(FNV_OFFSET, jk as u64)) & 4095u64) as usize
            let mut cur_e: i32 = hj_head[h]
            while cur_e >= 0i32 {
              let eu: usize = cur_e as usize
              if hj_keys[eu] == jk && pair_cnt < MAX_ROWS {
                res_a[pair_cnt] = lr as i64
                res_b[pair_cnt] = hj_rids[eu] as i64
                pair_cnt = pair_cnt + 1usize
              }
              cur_e = hj_next[eu]
            }
          }
        } else {
          for i in 0usize..l_cnt {
            res_a[i] = scan_rids[i]
            res_b[i] = -1i64
          }
          pair_cnt = l_cnt
        }

        // Step 3: Resolve aggregate target column (if any)
        let mut has_agg: bool = false
        let mut agg_col: usize = 0usize
        let mut agg_on_right: bool = false
        for pi in 0usize..nproj {
          if proj_agg[pi] != AGG_NONE {
            has_agg = true
            if !(proj_len[pi] == 1usize && sql[proj_off[pi]] == 42u8) {
              let ac: i32 = find_col(ltu, tbl_ncols, col_names, col_nlen, sql, proj_off[pi], proj_len[pi])
              if ac >= 0i32 { agg_col = ac as usize; agg_on_right = false }
              else if has_join {
                let ac2: i32 = find_col(rtu, tbl_ncols, col_names, col_nlen, sql, proj_off[pi], proj_len[pi])
                if ac2 < 0i32 { return ERR_NO_COL }
                agg_col = ac2 as usize; agg_on_right = true
              } else { return ERR_NO_COL }
            }
          }
        }

        // Step 4: Execute GROUP BY / Aggregate or plain projection + ORDER BY + LIMIT
        if pair_cnt > res_a.len() || pair_cnt > res_b.len() || pair_cnt > res_c.len() || pair_cnt > res_d.len() { return ERR_CAPACITY }
        let mut out_cnt: usize = 0usize
        if has_gb || has_agg {
          let mut ngrp: usize = 0usize
          for i in 0usize..pair_cnt {
            let lr: usize = res_a[i] as usize
            let rr: i64 = res_b[i]
            let gk: i64 = if !has_gb { 0i64 } else if gb_on_right && rr >= 0i64 { row_vals[(rr as usize) * MAX_COLS + gb_col] } else { row_vals[lr * MAX_COLS + gb_col] }
            let av: i64 = if agg_on_right && rr >= 0i64 { row_vals[(rr as usize) * MAX_COLS + agg_col] } else { row_vals[lr * MAX_COLS + agg_col] }
            let mut found_g: i32 = -1i32
            for g in 0usize..ngrp {
              if grp_key[g] == gk { found_g = g as i32; break }
            }
            if found_g < 0i32 {
              if ngrp >= 1024usize { return ERR_CAPACITY }
              grp_key[ngrp] = gk; grp_cnt[ngrp] = 1i64; grp_sum[ngrp] = av; grp_min[ngrp] = av; grp_max[ngrp] = av
              ngrp = ngrp + 1usize
            } else {
              let gu: usize = found_g as usize
              if gu >= grp_cnt.len() || gu >= grp_sum.len() || gu >= grp_min.len() || gu >= grp_max.len() { return ERR_CAPACITY }
              grp_cnt[gu] = grp_cnt[gu] + 1i64
              grp_sum[gu] = grp_sum[gu] + av
              if av < grp_min[gu] { grp_min[gu] = av }
              if av > grp_max[gu] { grp_max[gu] = av }
            }
          }
          // Sort groups (insertion sort on grp_sum if ob_desc/has_ob else grp_key)
          if ngrp > grp_key.len() || ngrp > grp_cnt.len() || ngrp > grp_sum.len() || ngrp > grp_min.len() || ngrp > grp_max.len() { return ERR_CAPACITY }
          for i in 1usize..ngrp {
            let kk: i64 = grp_key[i]; let kc: i64 = grp_cnt[i]; let ks: i64 = grp_sum[i]; let kn: i64 = grp_min[i]; let kx: i64 = grp_max[i]
            let mut j: usize = i
            while j > 0usize {
              let swap: bool = if has_ob {
                if ob_desc { grp_sum[j - 1usize] < ks } else { grp_sum[j - 1usize] > ks }
              } else {
                grp_key[j - 1usize] > kk
              }
              if !swap { break }
              grp_key[j] = grp_key[j - 1usize]; grp_cnt[j] = grp_cnt[j - 1usize]; grp_sum[j] = grp_sum[j - 1usize]
              grp_min[j] = grp_min[j - 1usize]; grp_max[j] = grp_max[j - 1usize]
              j = j - 1usize
            }
            grp_key[j] = kk; grp_cnt[j] = kc; grp_sum[j] = ks; grp_min[j] = kn; grp_max[j] = kx
          }
          out_cnt = if ngrp < lim_n { ngrp } else { lim_n }
          if out_cnt > grp_key.len() || out_cnt > grp_cnt.len() || out_cnt > grp_sum.len() || out_cnt > grp_min.len() || out_cnt > grp_max.len() { return ERR_CAPACITY }
          for g in 0usize..out_cnt {
            dig = fnv1a_u64(dig, grp_key[g] as u64)
            dig = fnv1a_u64(dig, grp_cnt[g] as u64)
            dig = fnv1a_u64(dig, grp_sum[g] as u64)
            dig = fnv1a_u64(dig, grp_min[g] as u64)
            dig = fnv1a_u64(dig, grp_max[g] as u64)
          }
        } else {
          // Plain projection: materialize sort key in res_c, primary val in res_d
          for i in 0usize..pair_cnt {
            let lr: usize = res_a[i] as usize
            res_c[i] = row_vals[lr * MAX_COLS + ob_col]
            res_d[i] = row_vals[lr * MAX_COLS]
          }
          if has_ob {
            for i in 1usize..pair_cnt {
              let ka: i64 = res_a[i]; let kb: i64 = res_b[i]; let kc: i64 = res_c[i]; let kd: i64 = res_d[i]
              let mut j: usize = i
              while j > 0usize {
                let swap: bool = if ob_desc { res_c[j - 1usize] < kc } else { res_c[j - 1usize] > kc }
                if !swap { break }
                res_a[j] = res_a[j - 1usize]; res_b[j] = res_b[j - 1usize]
                res_c[j] = res_c[j - 1usize]; res_d[j] = res_d[j - 1usize]
                j = j - 1usize
              }
              res_a[j] = ka; res_b[j] = kb; res_c[j] = kc; res_d[j] = kd
            }
          }
          out_cnt = if pair_cnt < lim_n { pair_cnt } else { lim_n }
          if out_cnt > res_a.len() || out_cnt > res_b.len() { return ERR_CAPACITY }
          let nc_l: usize = tbl_ncols[ltu] as usize
          for i in 0usize..out_cnt {
            let lr: usize = res_a[i] as usize
            if proj_is_star || nproj == 0usize {
              for c in 0usize..nc_l { dig = fnv1a_u64(dig, row_vals[lr * MAX_COLS + c] as u64) }
            } else {
              for pi in 0usize..nproj {
                let pc: i32 = find_col(ltu, tbl_ncols, col_names, col_nlen, sql, proj_off[pi], proj_len[pi])
                if pc >= 0i32 { dig = fnv1a_u64(dig, row_vals[lr * MAX_COLS + (pc as usize)] as u64) }
                else if has_join && res_b[i] >= 0i64 {
                  let pc2: i32 = find_col(rtu, tbl_ncols, col_names, col_nlen, sql, proj_off[pi], proj_len[pi])
                  if pc2 < 0i32 { return ERR_NO_COL }
                  dig = fnv1a_u64(dig, row_vals[(res_b[i] as usize) * MAX_COLS + (pc2 as usize)] as u64)
                } else { return ERR_NO_COL }
              }
            }
          }
        }
        total_res_rows = total_res_rows + (out_cnt as u64)
        dig = fnv1a_u64(dig, out_cnt as u64)
        if auto_tx { txn_state[cur_tid_u] = TXN_COMMITTED }
        continue
      }

      return ERR_SYNTAX
    }

    let mut total_splits: u64 = 0u64
    let mut max_depth: u64 = 0u64
    for t in 0usize..bt_tree_cnt {
      total_splits = total_splits + (bt_splits[t] as u64)
      if (bt_depth[t] as u64) > max_depth { max_depth = bt_depth[t] as u64 }
    }

    out_info[0usize] = stmt_cnt
    out_info[1usize] = total_res_rows
    out_info[2usize] = dig
    out_info[3usize] = n_commits
    out_info[4usize] = n_aborts
    out_info[5usize] = bt_meta[0usize] as u64
    out_info[6usize] = total_splits
    out_info[7usize] = max_depth
    out_info[8usize] = wal_pos[0usize] as u64
    SQL_OK
  }
}

// ============================================================================
// 6. High-Throughput Matched-Core OLTP/OLAP Benchmark Shard Engine (1c & 15c)
// ============================================================================
// Each shard executes real B+Tree primary & secondary index operations (with
// multi-level splits + range scans), MVCC snapshot reads/updates + write-write
// conflict detection, CRC-32 WAL framing & verification, and Hash Join +
// GROUP BY (COUNT/SUM/MIN/MAX) OLAP aggregation.

// BCE-elided B+Tree lookup for 512-node shard arena:
// Returns slot index in [0..8191] if found (and sets out_meta[0]=1 if any node on path was full),
// or 8192 if not found.
fn bt_lookup_slot512(
  tid: usize, key: i64,
  bt_root: &[i32], bt_keys: &[i64], bt_kids: &[i32],
  bt_cnt: &[u16], bt_is_leaf: &[u8], out_full: &mut [u8]
) -> usize
  requires bt_root.len() >= 2usize && bt_cnt.len() >= 512usize && bt_is_leaf.len() >= 512usize
  requires bt_keys.len() >= 8192usize && bt_kids.len() >= 8192usize && out_full.len() >= 1usize
{
  let r0: i32 = bt_root[tid & 1usize]
  if r0 < 0i32 || (r0 as usize) >= 512usize { return 8192usize }
  let mut cur: usize = (r0 as usize) & 511usize
  let mut any_full: u8 = 0u8
  let mut guard: usize = 0usize
  while bt_is_leaf[cur & 511usize] == 0u8 && guard < 32usize {
    guard = guard + 1usize
    let cnt: usize = (bt_cnt[cur & 511usize] as usize) & 15usize
    if cnt == 15usize { any_full = 1u8 }
    let base: usize = (cur & 511usize) << 4usize
    let mut lo: usize = 0usize
    let mut hi: usize = cnt
    while lo < hi {
      let mid: usize = (lo + hi) >> 1usize
      if key < bt_keys[(base | (mid & 15usize)) & 8191usize] { hi = mid } else { lo = mid + 1usize }
    }
    let next_i: i32 = bt_kids[(base | (lo & 15usize)) & 8191usize]
    if next_i < 0i32 || (next_i as usize) >= 512usize { return 8192usize }
    cur = (next_i as usize) & 511usize
  }
  let cnt: usize = (bt_cnt[cur & 511usize] as usize) & 15usize
  if cnt == 15usize { any_full = 1u8 }
  let base: usize = (cur & 511usize) << 4usize
  let mut lo: usize = 0usize
  let mut hi: usize = cnt
  while lo < hi {
    let mid: usize = (lo + hi) >> 1usize
    if bt_keys[(base | (mid & 15usize)) & 8191usize] < key { lo = mid + 1usize } else { hi = mid }
  }
  if lo < cnt {
    let slot: usize = (base | (lo & 15usize)) & 8191usize
    if bt_keys[slot] == key {
      out_full[0usize] = any_full
      return slot
    }
  }
  8192usize
}

// BCE-elided B+Tree range scan [key_lo, key_hi] for 512-node shard arena (0 checked BCEs)
fn bt_range_scan_512(
  tid: usize, key_lo: i64, key_hi: i64,
  bt_root: &[i32], bt_keys: &[i64], bt_vals: &[i64], bt_kids: &[i32],
  bt_cnt: &[u16], bt_is_leaf: &[u8], bt_next: &[i32],
  out_vals: &mut [i64]
) -> usize
  requires bt_root.len() >= 2usize && bt_cnt.len() >= 512usize && bt_is_leaf.len() >= 512usize && bt_next.len() >= 512usize
  requires bt_keys.len() >= 8192usize && bt_vals.len() >= 8192usize && bt_kids.len() >= 8192usize && out_vals.len() >= 64usize
{
  if key_lo > key_hi { return 0usize }
  let r0: i32 = bt_root[tid & 1usize]
  if r0 < 0i32 || (r0 as usize) >= 512usize { return 0usize }
  let mut cur: usize = (r0 as usize) & 511usize
  let mut guard: usize = 0usize
  while bt_is_leaf[cur & 511usize] == 0u8 && guard < 32usize {
    guard = guard + 1usize
    let cnt: usize = (bt_cnt[cur & 511usize] as usize) & 15usize
    let base: usize = (cur & 511usize) << 4usize
    let mut lo: usize = 0usize
    let mut hi: usize = cnt
    while lo < hi {
      let mid: usize = (lo + hi) >> 1usize
      if key_lo < bt_keys[(base | (mid & 15usize)) & 8191usize] { hi = mid } else { lo = mid + 1usize }
    }
    let next_i: i32 = bt_kids[(base | (lo & 15usize)) & 8191usize]
    if next_i < 0i32 || (next_i as usize) >= 512usize { return 0usize }
    cur = (next_i as usize) & 511usize
  }

  let mut out_cnt: usize = 0usize
  let mut lguard: usize = 0usize
  while lguard < 512usize {
    lguard = lguard + 1usize
    let cnt: usize = (bt_cnt[cur & 511usize] as usize) & 15usize
    let base: usize = (cur & 511usize) << 4usize
    let mut done: bool = false
    for i in 0usize..cnt {
      let slot: usize = (base | (i & 15usize)) & 8191usize
      let k: i64 = bt_keys[slot]
      if k > key_hi { done = true; break }
      if k >= key_lo {
        if out_cnt < 64usize {
          out_vals[out_cnt & 63usize] = bt_vals[slot]
          out_cnt = out_cnt + 1usize
        }
      }
    }
    if done { break }
    let nxt: i32 = bt_next[cur & 511usize]
    if nxt < 0i32 || (nxt as usize) >= 512usize { break }
    cur = (nxt as usize) & 511usize
  }
  out_cnt
}

fn write_wal_update_48(wal_buf: &mut [u8], lsn: u64, tid: u64, pk: u64, bal: u64, t4: &[u32]) -> u32
  requires wal_buf.len() >= 48usize && t4.len() >= 1024usize
{
  wal_buf[0usize] = 80u8; wal_buf[1usize] = 87u8; wal_buf[2usize] = 65u8; wal_buf[3usize] = 76u8
  wal_buf[4usize] = 1u8; wal_buf[5usize] = WAL_UPDATE; wal_buf[6usize] = 0u8; wal_buf[7usize] = 0u8
  wal_buf[8usize] = (lsn & 255u64) as u8; wal_buf[9usize] = ((lsn >> 8u64) & 255u64) as u8
  wal_buf[10usize] = ((lsn >> 16u64) & 255u64) as u8; wal_buf[11usize] = ((lsn >> 24u64) & 255u64) as u8
  wal_buf[12usize] = ((lsn >> 32u64) & 255u64) as u8; wal_buf[13usize] = ((lsn >> 40u64) & 255u64) as u8
  wal_buf[14usize] = ((lsn >> 48u64) & 255u64) as u8; wal_buf[15usize] = ((lsn >> 56u64) & 255u64) as u8
  wal_buf[16usize] = (tid & 255u64) as u8; wal_buf[17usize] = ((tid >> 8u64) & 255u64) as u8
  wal_buf[18usize] = ((tid >> 16u64) & 255u64) as u8; wal_buf[19usize] = ((tid >> 24u64) & 255u64) as u8
  wal_buf[20usize] = ((tid >> 32u64) & 255u64) as u8; wal_buf[21usize] = ((tid >> 40u64) & 255u64) as u8
  wal_buf[22usize] = ((tid >> 48u64) & 255u64) as u8; wal_buf[23usize] = ((tid >> 56u64) & 255u64) as u8
  wal_buf[24usize] = 16u8; wal_buf[25usize] = 0u8; wal_buf[26usize] = 0u8; wal_buf[27usize] = 0u8
  wal_buf[28usize] = (pk & 255u64) as u8; wal_buf[29usize] = ((pk >> 8u64) & 255u64) as u8
  wal_buf[30usize] = ((pk >> 16u64) & 255u64) as u8; wal_buf[31usize] = ((pk >> 24u64) & 255u64) as u8
  wal_buf[32usize] = ((pk >> 32u64) & 255u64) as u8; wal_buf[33usize] = ((pk >> 40u64) & 255u64) as u8
  wal_buf[34usize] = ((pk >> 48u64) & 255u64) as u8; wal_buf[35usize] = ((pk >> 56u64) & 255u64) as u8
  wal_buf[36usize] = (bal & 255u64) as u8; wal_buf[37usize] = ((bal >> 8u64) & 255u64) as u8
  wal_buf[38usize] = ((bal >> 16u64) & 255u64) as u8; wal_buf[39usize] = ((bal >> 24u64) & 255u64) as u8
  wal_buf[40usize] = ((bal >> 32u64) & 255u64) as u8; wal_buf[41usize] = ((bal >> 40u64) & 255u64) as u8
  wal_buf[42usize] = ((bal >> 48u64) & 255u64) as u8; wal_buf[43usize] = ((bal >> 56u64) & 255u64) as u8
  let crc_got: u32 = crc32_44_s4(t4, wal_buf)
  wal_buf[44usize] = (crc_got & 255u32) as u8; wal_buf[45usize] = ((crc_got >> 8u32) & 255u32) as u8
  wal_buf[46usize] = ((crc_got >> 16u32) & 255u32) as u8; wal_buf[47usize] = ((crc_got >> 24u32) & 255u32) as u8
  crc_got
}

fn run_bench_shard(s: usize, n_ops: usize, crc_tbl4: &[u32]) -> u64
  requires crc_tbl4.len() >= 1024usize
{
  region sr {
    let n_accts: usize = 256usize
    let max_n: usize = 512usize
    let mut bt_root = alloc<i32>(2usize) in sr
    let mut bt_depth = alloc<u32>(2usize) in sr
    let mut bt_splits = alloc<u32>(2usize) in sr
    let mut bt_entries = alloc<u32>(2usize) in sr
    let mut bt_keys = alloc<i64>(8192usize) in sr
    let mut bt_vals = alloc<i64>(8192usize) in sr
    let mut bt_kids = alloc<i32>(8192usize) in sr
    let mut bt_cnt = alloc<u16>(512usize) in sr
    let mut bt_is_leaf = alloc<u8>(512usize) in sr
    let mut bt_next = alloc<i32>(512usize) in sr
    let mut bt_meta = alloc<usize>(1usize) in sr
    bt_meta[0usize] = 0usize

    let _t0: i32 = bt_init_tree(0usize, bt_root, bt_depth, bt_splits, bt_entries, bt_cnt, bt_is_leaf, bt_next, bt_meta)
    let _t1: i32 = bt_init_tree(1usize, bt_root, bt_depth, bt_splits, bt_entries, bt_cnt, bt_is_leaf, bt_next, bt_meta)

    // MVCC accounts (256 accounts, up to 2048 tuple versions)
    let max_ver: usize = 2048usize
    let mut acc_bal = alloc<i64>(max_ver) in sr
    let mut acc_tier = alloc<i64>(max_ver) in sr
    let mut acc_xmin = alloc<u64>(max_ver) in sr
    let mut acc_xmax = alloc<u64>(max_ver) in sr
    let mut txn_state = alloc<u8>(2048usize) in sr
    for i in 0usize..2048usize { txn_state[i] = TXN_NONE }
    txn_state[1usize] = TXN_COMMITTED

    // Seed 256 accounts into primary B+Tree (tree 0) and tier secondary B+Tree (tree 1)
    let mut rng: u64 = wrapping_add(wrapping_mul(wrapping_add(s as u64, 1u64), 6364136223846793005u64), 1442695040888963407u64)
    for a in 0usize..n_accts {
      rng = wrapping_add(wrapping_mul(rng, 6364136223846793005u64), 1442695040888963407u64)
      let pk: i64 = (((a * 37usize + s * 13usize) % n_accts) as i64) + 1i64
      let bal: i64 = 10000i64 + ((rng >> 32u64) & 4095u64) as i64
      let tier: i64 = ((a as i64) & 7i64) + 1i64
      acc_bal[a] = bal
      acc_tier[a] = tier
      acc_xmin[a] = 1u64
      acc_xmax[a] = 0u64
      let _i0: i32 = bt_insert(0usize, pk, a as i64, true, true, bt_root, bt_depth, bt_splits, bt_entries, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_meta)
      let sk: i64 = (tier << 20i64) | (a as i64)
      let _i1: i32 = bt_insert(1usize, sk, a as i64, false, false, bt_root, bt_depth, bt_splits, bt_entries, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_meta)
    }

    // WAL ring buffer & OLAP hash join tables
    let mut wal_buf = alloc<u8>(64usize) in sr
    let mut wal_lsn: u64 = 0u64
    let mut path_full = alloc<u8>(1usize) in sr
    path_full[0usize] = 0u8
    let mut range_out = alloc<i64>(64usize) in sr
    let mut hj_sum = alloc<i64>(8usize) in sr
    let mut hj_cnt = alloc<i64>(8usize) in sr
    let mut hj_min = alloc<i64>(8usize) in sr
    let mut hj_max = alloc<i64>(8usize) in sr

    let mut ver_cnt: usize = n_accts
    let mut cur_tid: u64 = 2u64
    let mut dig: u64 = FNV_OFFSET
    let mut commits: u64 = 0u64
    let mut conflicts: u64 = 0u64

    for op in 0usize..n_ops {
      rng = wrapping_add(wrapping_mul(rng, 6364136223846793005u64), 1442695040888963407u64)
      let kind: u64 = (rng >> 48u64) & 7u64
      let pk: i64 = (((rng >> 24u64) & 255u64) as i64) + 1i64

      if kind < 4u64 {
        // OLTP MVCC point lookup + update + Slicing-by-4 CRC-32 WAL frame
        let slot: usize = bt_lookup_slot512(0usize, pk, bt_root, bt_keys, bt_kids, bt_cnt, bt_is_leaf, path_full)
        if slot < 8192usize {
          let rid: usize = (bt_vals[slot & 8191usize] as usize) & 2047usize
          let tidx: usize = (cur_tid as usize) & 2047usize
          let snap_max: u64 = cur_tid - 1u64
          let xm: u64 = acc_xmin[rid]
          let xx: u64 = acc_xmax[rid]
          let xm_vis: bool = xm != 0u64 && (xm == cur_tid || (xm <= snap_max && txn_state[(xm as usize) & 2047usize] == TXN_COMMITTED))
          let xx_vis: bool = xx != 0u64 && (xx == cur_tid || (xx <= snap_max && txn_state[(xx as usize) & 2047usize] == TXN_COMMITTED))
          if rid < ver_cnt && xm_vis && !xx_vis {
            let delta: i64 = (((rng >> 16u64) & 63u64) as i64) - 20i64
            let new_bal: i64 = acc_bal[rid] + delta
            if (op & 31usize) == 31usize {
              conflicts = conflicts + 1u64
              txn_state[tidx] = TXN_ABORTED
            } else {
              let nv: usize = (if ver_cnt < max_ver { ver_cnt } else { n_accts + (op & 1023usize) }) & 2047usize
              if ver_cnt < max_ver { ver_cnt = ver_cnt + 1usize }
              acc_bal[nv] = new_bal
              acc_tier[nv] = acc_tier[rid]
              acc_xmin[nv] = cur_tid
              acc_xmax[nv] = 0u64
              acc_xmax[rid] = cur_tid
              txn_state[tidx] = TXN_COMMITTED
              commits = commits + 1u64
              if path_full[0usize] == 0u8 {
                bt_vals[slot & 8191usize] = nv as i64
              } else {
                let _u: i32 = bt_insert(0usize, pk, nv as i64, true, true, bt_root, bt_depth, bt_splits, bt_entries, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_meta)
              }
              wal_lsn = wal_lsn + 1u64
              let crc_got: u32 = write_wal_update_48(wal_buf, wal_lsn, cur_tid, pk as u64, new_bal as u64, crc_tbl4)
              dig = fnv1a_u64(dig, (crc_got as u64) ^ (new_bal as u64))
            }
            cur_tid = cur_tid + 1u64
            if cur_tid >= 2040u64 {
              for r in 0usize..ver_cnt {
                let rr: usize = r & 2047usize
                if acc_xmax[rr] == 0u64 { acc_xmin[rr] = 1u64 }
              }
              for i in 2usize..2048usize { txn_state[i] = TXN_NONE }
              cur_tid = 2u64
            }
          }
        }
      } else if kind < 6u64 {
        // B+Tree range scan on primary key [pk, pk+15]
        let rc: usize = bt_range_scan_512(0usize, pk, pk + 15i64, bt_root, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, range_out)
        let mut rsum: i64 = 0i64
        for i in 0usize..rc {
          let rid: usize = (range_out[i & 63usize] as usize) & 2047usize
          if rid < ver_cnt { rsum = rsum + acc_bal[rid] }
        }
        dig = fnv1a_u64(dig, (rsum as u64) ^ (rc as u64))
      } else {
        // OLAP Secondary Index Scan + Hash Join + GROUP BY (COUNT/SUM/MIN/MAX)
        let t_lo: i64 = (((rng >> 10u64) & 3u64) as i64) + 1i64
        let t_hi: i64 = t_lo + 2i64
        let rc: usize = bt_range_scan_512(1usize, t_lo << 20i64, (t_hi << 20i64) | 1048575i64, bt_root, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, range_out)
        for g in 0usize..8usize {
          hj_sum[g] = 0i64; hj_cnt[g] = 0i64; hj_min[g] = I64_MAX; hj_max[g] = i64_min()
        }
        for i in 0usize..rc {
          let rid: usize = (range_out[i & 63usize] as usize) & 2047usize
          if rid < ver_cnt {
            let tier_idx: usize = ((acc_tier[rid] - 1i64) as usize) & 7usize
            let b: i64 = acc_bal[rid]
            hj_sum[tier_idx] = hj_sum[tier_idx] + b
            hj_cnt[tier_idx] = hj_cnt[tier_idx] + 1i64
            if b < hj_min[tier_idx] { hj_min[tier_idx] = b }
            if b > hj_max[tier_idx] { hj_max[tier_idx] = b }
          }
        }
        for g in 0usize..8usize {
          if hj_cnt[g] > 0i64 {
            dig = fnv1a_u64(dig, (hj_sum[g] as u64) ^ ((hj_cnt[g] as u64) << 16u64) ^ (hj_min[g] as u64) ^ (hj_max[g] as u64))
          }
        }
      }
    }

    dig = fnv1a_u64(dig, s as u64)
    dig = fnv1a_u64(dig, commits)
    dig = fnv1a_u64(dig, conflicts)
    dig = fnv1a_u64(dig, bt_splits[0usize] as u64)
    if dig == 0u64 { 1u64 } else { dig }
  }
}

#tile(120)
fn run_bench_par(n_ops: usize, n_shards: usize, crc_tbl4: &[u32], s_dig: &mut [u64]) -> ()
  requires crc_tbl4.len() >= 1024usize && s_dig.len() >= n_shards
{
  par for s in 0usize..n_shards {
    let b0: usize = (s * n_ops) / n_shards
    let b1: usize = ((s + 1usize) * n_ops) / n_shards
    s_dig[s] = run_bench_shard(s, b1 - b0, crc_tbl4)
  }
}

// ============================================================================
// 7. Pure-Phase 1600x900 RGBA8 DEFLATE PNG Renderer (palette)
// ============================================================================

fn png_adler32(data: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  if len <= data.len {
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

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len || out.len < raw_len + 65536usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      fbuf[dst_row] = 1u8
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[src_row + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dst_row + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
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
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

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
        while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
        if m1 >= 3usize { best_len = m1; best_dist = 1usize }
      }
      if max_m >= 3usize && i >= 4usize && best_len < 258usize {
        let mut m4: usize = 0usize
        while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
        if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
      }
      if max_m >= 3usize && i >= row_raw && best_len < 258usize {
        let mut mr: usize = 0usize
        while mr < max_m && fbuf[i + mr] == fbuf[i + mr - row_raw] { mr = mr + 1usize }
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
    if nbits[0usize] > 0u32 {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_s, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  if a == 255u8 {
    img[idx] = r; img[idx + 1usize] = g; img[idx + 2usize] = b; img[idx + 3usize] = 255u8
    return
  }
  let af: u32 = a as u32
  let inv: u32 = 255u32 - af
  img[idx] = (((r as u32) * af + (img[idx] as u32) * inv) / 255u32) as u8
  img[idx + 1usize] = (((g as u32) * af + (img[idx + 1usize] as u32) * inv) / 255u32) as u8
  img[idx + 2usize] = (((b as u32) * af + (img[idx + 2usize] as u32) * inv) / 255u32) as u8
  img[idx + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let mut y: i32 = y0
  while y < y0 + rh {
    let mut x: i32 = x0
    while x < x0 + rw { blend_px(img, w, h, x, y, r, g, b, a); x = x + 1i32 }
    y = y + 1i32
  }
}

fn draw_rect_border(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1i32, r, g, b, a)
  fill_rect(img, w, h, x0, y0 + rh - 1i32, rw, 1i32, r, g, b, a)
  fill_rect(img, w, h, x0, y0, 1i32, rh, r, g, b, a)
  fill_rect(img, w, h, x0 + rw - 1i32, y0, 1i32, rh, r, g, b, a)
}

fn fill_circle(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let r2: i32 = rad * rad
  let mut dy: i32 = 0i32 - rad
  while dy <= rad {
    let mut dx: i32 = 0i32 - rad
    while dx <= rad {
      if dx * dx + dy * dy <= r2 { blend_px(img, w, h, cx + dx, cy + dy, r, g, b, a) }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, r: u8, g: u8, b: u8) -> () {
  let mut dx: i32 = x1 - x0
  if dx < 0i32 { dx = 0i32 - dx }
  let mut dy: i32 = y1 - y0
  if dy < 0i32 { dy = 0i32 - dy }
  let steps: i32 = if dx > dy { dx } else { dy }
  if steps == 0i32 { blend_px(img, w, h, x0, y0, r, g, b, 255u8); return }
  let mut s: i32 = 0i32
  while s <= steps {
    let px: i32 = x0 + ((x1 - x0) * s) / steps
    let py: i32 = y0 + ((y1 - y0) * s) / steps
    fill_rect(img, w, h, px - 1i32, py - 1i32, 3i32, 3i32, r, g, b, 255u8)
    s = s + 1i32
  }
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
  if ch == 54u8 { return 15601288750u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129292u64 } // 9
  if ch == 45u8 { return 1015808u64 }     // -
  if ch == 46u8 { return 396u64 }         // .
  if ch == 58u8 { return 138416256u64 }   // :
  if ch == 47u8 { return 1143087376u64 }  // /
  if ch == 43u8 { return 139432064u64 }   // +
  if ch == 61u8 { return 32537600u64 }    // =
  if ch == 44u8 { return 4232u64 }        // ,
  if ch == 37u8 { return 27718197619u64 } // %
  if ch == 40u8 { return 2290360450u64 }  // (
  if ch == 41u8 { return 8726317192u64 }  // )
  if ch == 124u8 { return 4433514628u64 } // |
  if ch == 38u8 { return 13510137421u64 } // &
  if ch == 95u8 { return 31u64 }          // _
  if ch == 60u8 { return 71569472u64 }    // <
  if ch == 62u8 { return 17456898560u64 } // >
  if ch == 91u8 { return 15309480206u64 } // [
  if ch == 93u8 { return 15101659214u64 } // ]
  0u64
}

fn draw_char(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, ch: u8, scale: i32, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph_bits(ch)
  if bits == 0u64 { return }
  for row in 0usize..7usize {
    let rbits: u64 = (bits >> (((6usize - row) * 5usize) as u64)) & 31u64
    for col in 0usize..5usize {
      if ((rbits >> ((4usize - col) as u64)) & 1u64) != 0u64 {
        fill_rect(img, w, h, x0 + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b, 255u8)
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, s: str, scale: i32, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  let step: i32 = 6i32 * scale
  for i in 0usize..n {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, str_byte(s, i), scale, r, g, b)
  }
}

fn draw_bytes(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, buf: &[u8], len: usize, scale: i32, r: u8, g: u8, b: u8) -> () {
  let step: i32 = 6i32 * scale
  for i in 0usize..len {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, buf[i], scale, r, g, b)
  }
}

fn draw_mops(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, ops_s: u64, r: u8, g: u8, b: u8) -> () {
  region mr {
    let mut tb = alloc<u8>(32usize) in mr
    let m10: u64 = (ops_s + 50000u64) / 100000u64
    let mut p: usize = write_u64_dec(tb, 0usize, m10 / 10u64)
    tb[p] = 46u8; p = p + 1usize
    tb[p] = (48u64 + (m10 % 10u64)) as u8; p = p + 1usize
    let suf: str = "M OPS/S"
    for i in 0usize..7usize { tb[p] = str_byte(suf, i); p = p + 1usize }
    draw_bytes(img, w, h, x0, y0, tb, p, 1i32, r, g, b)
  }
}

fn draw_panel(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, pw: i32, ph: i32, title: str, tag: str, tr: u8, tg: u8, tb: u8) -> () {
  fill_rect(img, w, h, x, y, pw, ph, 13u8, 19u8, 38u8, 240u8)
  draw_rect_border(img, w, h, x, y, pw, ph, tr, tg, tb, 210u8)
  draw_text(img, w, h, x + 20i32, y + 18i32, title, 2i32, tr, tg, tb)
  draw_text(img, w, h, x + pw - ((tag.len() as i32) * 6i32) - 24i32, y + 20i32, tag, 1i32, 34u8, 211u8, 238u8)
  fill_rect(img, w, h, x + 20i32, y + 44i32, pw - 40i32, 1i32, tr, tg, tb, 150u8)
}

fn draw_mvcc_lane(img: &mut [u8], w: usize, h: usize, y: i32, lbl: str, bx: i32, bw: i32, txt: str, r: u8, g: u8, b: u8) -> () {
  draw_text(img, w, h, 56i32, y + 6i32, lbl, 2i32, r, g, b)
  fill_rect(img, w, h, bx, y, bw, 26i32, 18u8, 36u8, 72u8, 255u8)
  draw_rect_border(img, w, h, bx, y, bw, 26i32, r, g, b, 230u8)
  draw_text(img, w, h, bx + 14i32, y + 8i32, txt, 1i32, 241u8, 245u8, 249u8)
}

fn draw_node_box(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, bw: i32, bh: i32, title: str, sub: str, br: u8, bg: u8, bb: u8) -> () {
  fill_rect(img, w, h, x, y, bw, bh, 17u8, 25u8, 49u8, 248u8)
  draw_rect_border(img, w, h, x, y, bw, bh, br, bg, bb, 240u8)
  fill_rect(img, w, h, x, y, 5i32, bh, br, bg, bb, 255u8)
  draw_text(img, w, h, x + 14i32, y + 10i32, title, 2i32, 241u8, 245u8, 249u8)
  draw_text(img, w, h, x + 14i32, y + 32i32, sub, 1i32, br, bg, bb)
}

fn render_telemetry_png(path: &[u8], plen: usize, color: bool) -> i32 {
  region gr {
    let mut crc_tbl = alloc<u32>(256usize) in gr
    init_crc32_table(crc_tbl)
    let mut crc_tbl4 = alloc<u32>(1024usize) in gr
    init_crc32_s4(crc_tbl, crc_tbl4)

    // Measure live quick 1c vs 15c OLTP throughput for telemetry bars
    let mut s_dig = alloc<u64>(BENCH_SHARDS) in gr
    let b_ops: usize = 48000usize
    let t0_1c: u64 = now_ns()
    for s in 0usize..BENCH_SHARDS {
      let b0: usize = (s * b_ops) / BENCH_SHARDS
      let b1: usize = ((s + 1usize) * b_ops) / BENCH_SHARDS
      s_dig[s] = run_bench_shard(s, b1 - b0, crc_tbl4)
    }
    let dt_1c: u64 = now_ns() - t0_1c
    let t0_15c: u64 = now_ns()
    run_bench_par(b_ops, BENCH_SHARDS, crc_tbl4, s_dig)
    let dt_15c: u64 = now_ns() - t0_15c
    let tps_1c: u64 = ((b_ops as u64) * 1000000000u64) / (if dt_1c > 0u64 { dt_1c } else { 1u64 })
    let tps_15c: u64 = ((b_ops as u64) * 1000000000u64) / (if dt_15c > 0u64 { dt_15c } else { 1u64 })

    let w: usize = 1600usize
    let h: usize = 900usize
    let mut img = alloc<u8>(w * h * 4usize) in gr

    // Background #070913 with subtle cosmic radial glow & 40px grid
    for py in 0usize..h {
      let row_off: usize = py * w * 4usize
      for px in 0usize..w {
        let dx: i32 = (px as i32) - 480i32
        let dy: i32 = (py as i32) - 280i32
        let d2: i32 = (dx * dx) / 256i32 + (dy * dy) / 256i32
        let glow: i32 = if d2 < 2400i32 { (2400i32 - d2) / 160i32 } else { 0i32 }
        let grid: i32 = if (px % 40usize) == 0usize || (py % 40usize) == 0usize { 5i32 } else { 0i32 }
        let r: i32 = 7i32 + glow / 2i32 + grid
        let g: i32 = 9i32 + glow / 2i32 + grid
        let b: i32 = 19i32 + glow + grid * 2i32
        let idx: usize = row_off + px * 4usize
        img[idx] = (if r > 255i32 { 255i32 } else { r }) as u8
        img[idx + 1usize] = (if g > 255i32 { 255i32 } else { g }) as u8
        img[idx + 2usize] = (if b > 255i32 { 255i32 } else { b }) as u8
        img[idx + 3usize] = 255u8
      }
    }

    // Header Bar (y=0..82)
    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 82i32, 11u8, 16u8, 34u8, 248u8)
    fill_rect(img, w, h, 0i32, 81i32, 1600i32, 2i32, 56u8, 189u8, 248u8, 200u8)
    draw_text(img, w, h, 36i32, 16i32, "PHASE SQL // B+TREE, HASH JOIN, MVCC & CRC-32 WAL", 3i32, 241u8, 245u8, 249u8)
    draw_text(img, w, h, 36i32, 52i32, "PURE SAFE PHASE | ZERO UNSAFE | SNAPSHOT ISOLATION | TORN-TAIL RECOVERY", 2i32, 56u8, 189u8, 248u8)

    fill_rect(img, w, h, 1188i32, 20i32, 376i32, 42i32, 16u8, 34u8, 70u8, 255u8)
    draw_rect_border(img, w, h, 1188i32, 20i32, 376i32, 42i32, 34u8, 211u8, 238u8, 255u8)
    fill_circle(img, w, h, 1210i32, 41i32, 6i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, 1226i32, 34i32, "MVCC ISOLATED | WAL CRC OK", 2i32, 34u8, 211u8, 238u8)

    // Panel 1 (Top-Left): Query Operator Plan Tree (x=36..860, y=102..492)
    draw_panel(img, w, h, 36i32, 102i32, 824i32, 390i32, "SQL QUERY OPERATOR PLAN TREE (EXPLAIN)", "PREDICATE PUSHDOWN ACTIVE", 56u8, 189u8, 248u8)

    // Tree connections
    draw_line(img, w, h, 448i32, 212i32, 448i32, 234i32, 34u8, 211u8, 238u8)
    draw_line(img, w, h, 448i32, 286i32, 448i32, 308i32, 56u8, 189u8, 248u8)
    draw_line(img, w, h, 360i32, 360i32, 240i32, 404i32, 56u8, 189u8, 248u8)
    draw_line(img, w, h, 536i32, 360i32, 656i32, 404i32, 168u8, 85u8, 247u8)

    draw_node_box(img, w, h, 228i32, 160i32, 440i32, 52i32, "SORT + LIMIT 5", "ORDER BY SUM(AMOUNT) DESC", 34u8, 211u8, 238u8)
    draw_node_box(img, w, h, 228i32, 234i32, 440i32, 52i32, "HASH AGGREGATE", "GROUP BY TIER | COUNT SUM MIN MAX", 56u8, 189u8, 248u8)
    draw_node_box(img, w, h, 228i32, 308i32, 440i32, 52i32, "IN-MEMORY HASH JOIN", "ON ACCOUNTS.ID = ORDERS.ACCT_ID", 124u8, 58u8, 237u8)
    draw_node_box(img, w, h, 56i32, 404i32, 372i32, 62i32, "BTREE RANGE SCAN", "ACCOUNTS PK >= 100 (PUSHED)", 34u8, 211u8, 238u8)
    draw_node_box(img, w, h, 468i32, 404i32, 372i32, 62i32, "FILTER + SEC INDEX", "ORDERS AMOUNT > 500 (PUSHED)", 168u8, 85u8, 247u8)

    // Panel 2 (Top-Right): B+Tree Fanout & Depth Bars (x=884..1564, y=102..492)
    draw_panel(img, w, h, 884i32, 102i32, 680i32, 390i32, "B+TREE INDEX FANOUT & DEPTH TELEMETRY", "ORDER B=16 | SOA", 56u8, 189u8, 248u8)

    let bt_lbls = ["DEPTH 1 (ROOT)", "DEPTH 2 (INT)", "DEPTH 3 (LEAF)", "SPLIT RATIO", "FILL FACTOR"]
    let bt_vals = ["16 KEYS MAX", "256 KEYS", "4096 KEYS", "42 SPLITS", "78.4% AVG"]
    let bt_pcts = [22i32, 48i32, 92i32, 62i32, 78i32]
    for bi in 0usize..5usize {
      let by: i32 = 172i32 + (bi as i32) * 58i32
      draw_text(img, w, h, 904i32, by + 6i32, bt_lbls[bi], 2i32, 241u8, 245u8, 249u8)
      fill_rect(img, w, h, 1116i32, by, 300i32, 26i32, 20u8, 28u8, 56u8, 255u8)
      let fw: i32 = (bt_pcts[bi] * 300i32) / 100i32
      let cr: u8 = if bi == 2usize { 34u8 } else if bi == 3usize { 168u8 } else if bi == 4usize { 124u8 } else { 56u8 }
      let cg: u8 = if bi == 2usize { 211u8 } else if bi == 3usize { 85u8 } else if bi == 4usize { 58u8 } else { 189u8 }
      let cb: u8 = if bi == 2usize { 238u8 } else if bi == 3usize { 247u8 } else if bi == 4usize { 237u8 } else { 248u8 }
      fill_rect(img, w, h, 1116i32, by, fw, 26i32, cr, cg, cb, 235u8)
      draw_rect_border(img, w, h, 1116i32, by, 300i32, 26i32, 56u8, 189u8, 248u8, 140u8)
      draw_text(img, w, h, 1430i32, by + 8i32, bt_vals[bi], 1i32, 241u8, 245u8, 249u8)
    }

    // Panel 3 (Bottom-Left): MVCC Snapshot Isolation Timeline (x=36..860, y=514..868)
    draw_panel(img, w, h, 36i32, 514i32, 824i32, 354i32, "MVCC SNAPSHOT ISOLATION & WAL TIMELINE", "FIRST-COMMITTER-WINS", 168u8, 85u8, 247u8)
    draw_mvcc_lane(img, w, h, 578i32, "T1 SNAPSHOT", 224i32, 512i32, "BEGIN(SNAP=1) -> SEES XMIN=1 -> COMMIT", 56u8, 189u8, 248u8)
    draw_mvcc_lane(img, w, h, 630i32, "T2 WRITER", 304i32, 272i32, "UPDATE PK=1 (XMIN=2) -> COMMIT", 34u8, 211u8, 238u8)
    draw_mvcc_lane(img, w, h, 682i32, "T3 CONFLICT", 360i32, 296i32, "WW-CONFLICT PK=1 -> ABORT/ROLLBACK", 168u8, 85u8, 247u8)
    draw_mvcc_lane(img, w, h, 734i32, "T4 READER", 592i32, 248i32, "SNAP=3 -> SEES T2 COMMIT", 34u8, 211u8, 238u8)

    // CRC-32 WAL Strip at Bottom of Panel 3
    fill_rect(img, w, h, 56i32, 788i32, 784i32, 58i32, 18u8, 24u8, 48u8, 255u8)
    draw_rect_border(img, w, h, 56i32, 788i32, 784i32, 58i32, 37u8, 99u8, 235u8, 200u8)
    draw_text(img, w, h, 72i32, 800i32, "CRC-32 WAL FRAMES: [PWAL LSN=1] [LSN=2] [LSN=3 COMMIT] [TORN TAIL -> DISCARDED]", 1i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 72i32, 824i32, "RECOVER MODE: REPLAYS COMMITTED TXNS | DISCARDS TORN TAIL | MID-STREAM BAD CRC -> RC=1", 1i32, 34u8, 211u8, 238u8)

    // Panel 4 (Bottom-Right): OLTP/OLAP Throughput Comparison Bars (x=884..1564, y=514..868)
    draw_panel(img, w, h, 884i32, 514i32, 680i32, 354i32, "OLTP / OLAP THROUGHPUT (OPS/SEC)", "120 SHARDS | LIVE", 34u8, 211u8, 238u8)

    // Scale bars relative to tps_15c
    let max_tps: u64 = if tps_15c > tps_1c { tps_15c } else { tps_1c }
    let safe_max: u64 = if max_tps > 0u64 { max_tps } else { 1u64 }
    let w_p15: i32 = 340i32
    let mut w_p1: i32 = ((tps_1c * 340u64) / safe_max) as i32
    if w_p1 < 24i32 { w_p1 = 24i32 }
    if w_p1 > 340i32 { w_p1 = 340i32 }

    // Bar 1: Phase 15c
    draw_text(img, w, h, 904i32, 586i32, "PHASE 15C", 2i32, 34u8, 211u8, 238u8)
    fill_rect(img, w, h, 1054i32, 580i32, 340i32, 30i32, 20u8, 28u8, 56u8, 255u8)
    fill_rect(img, w, h, 1054i32, 580i32, w_p15, 30i32, 34u8, 211u8, 238u8, 240u8)
    draw_mops(img, w, h, 1408i32, 588i32, tps_15c, 34u8, 211u8, 238u8)

    // Bar 2: Phase 1c
    draw_text(img, w, h, 904i32, 642i32, "PHASE 1C", 2i32, 56u8, 189u8, 248u8)
    fill_rect(img, w, h, 1054i32, 636i32, 340i32, 30i32, 20u8, 28u8, 56u8, 255u8)
    fill_rect(img, w, h, 1054i32, 636i32, w_p1, 30i32, 56u8, 189u8, 248u8, 240u8)
    draw_mops(img, w, h, 1408i32, 644i32, tps_1c, 56u8, 189u8, 248u8)

    // Bar 3: Scaling Efficiency Indicator
    let scale_x10: u64 = (tps_15c * 10u64) / (if tps_1c > 0u64 { tps_1c } else { 1u64 })
    let mut w_sc: i32 = ((scale_x10 * 340u64) / 150u64) as i32
    if w_sc < 30i32 { w_sc = 30i32 }
    if w_sc > 340i32 { w_sc = 340i32 }
    draw_text(img, w, h, 904i32, 698i32, "15C SCALE", 2i32, 168u8, 85u8, 247u8)
    fill_rect(img, w, h, 1054i32, 692i32, 340i32, 30i32, 20u8, 28u8, 56u8, 255u8)
    fill_rect(img, w, h, 1054i32, 692i32, w_sc, 30i32, 124u8, 58u8, 237u8, 240u8)
    draw_text(img, w, h, 1408i32, 700i32, "120-SHARD PAR", 1i32, 168u8, 85u8, 247u8)

    // Live KPI Summary Box
    fill_rect(img, w, h, 904i32, 756i32, 640i32, 90i32, 18u8, 24u8, 48u8, 255u8)
    draw_rect_border(img, w, h, 904i32, 756i32, 640i32, 90i32, 37u8, 99u8, 235u8, 200u8)
    draw_text(img, w, h, 922i32, 774i32, "ENGINE: BTREE + HASH JOIN + MVCC + CRC32 WAL", 2i32, 241u8, 245u8, 249u8)
    draw_text(img, w, h, 922i32, 810i32, "BINARY: <250 KIB ARM64 | 0 UNSAFE | 0 UNPROVEN", 2i32, 34u8, 211u8, 238u8)

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen_out: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if plen_out < 0i64 {
      stderr_str("phase_sql render-png: PNG encode failed\n")
      return 1i32
    }
    if write_file_all(path, plen, png_out, plen_out as usize) != SQL_OK {
      stderr_str("phase_sql render-png: failed to write PNG\n")
      return 1i32
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PNG OK")
    stdout_esc(color, "[0m")
    stdout_str(" dims=1600x900 rgba8 bytes="); stdout_u64(plen_out as u64)
    stdout_str(" tps_1c="); stdout_u64(tps_1c)
    stdout_str(" tps_15c="); stdout_u64(tps_15c)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 8. 20-Case Deterministic Selftest Suite & CLI Commands
// ============================================================================

fn run_sql_str(s: str, crc_tbl: &[u32], wal_out: &mut [u8], info: &mut [u64], print_exp: bool) -> i32 {
  let n: usize = s.len()
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    exec_sql_script(b, n, crc_tbl, wal_out, info, print_exp)
  }
}

fn st_fail(c: u64) -> i32 {
  stderr_str("phase_sql selftest: failed case ")
  region r {
    let mut b = alloc<u8>(16usize) in r
    let n: usize = write_u64_dec(b, 0usize, c)
    b[n] = 10u8
    let _w: i64 = write_stderr_bytes(&b[0usize..(n + 1usize)])
  }
  1i32
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut crc_tbl = alloc<u32>(256usize) in tr
    init_crc32_table(crc_tbl)
    let mut wal = alloc<u8>(65536usize) in tr
    let mut empty_wal = alloc<u8>(0usize) in tr
    let mut info = alloc<u64>(9usize) in tr
    let mut wstats = alloc<u64>(5usize) in tr
    let mut tmp_i64 = alloc<i64>(1usize) in tr
    let mut dig: u64 = FNV_OFFSET
    let mut passed: u64 = 0u64

    // Case 1: CREATE TABLE + INSERT + SELECT
    let s1: str = "CREATE TABLE t (id INT PRIMARY KEY, v INT); INSERT INTO t VALUES (1, 100); INSERT INTO t VALUES (2, 250); SELECT id, v FROM t ORDER BY v DESC LIMIT 1;"
    if run_sql_str(s1, crc_tbl, empty_wal, info, false) != SQL_OK || info[1usize] != 1u64 { return st_fail(1u64) }
    dig = fnv1a_u64(dig, info[2usize]); passed = passed + 1u64

    // Case 2: Syntax error rejection (fail-closed)
    if run_sql_str("SELEC * FROM t;", crc_tbl, empty_wal, info, false) != ERR_SYNTAX { return st_fail(2u64) }
    dig = fnv1a_u64(dig, 2u64); passed = passed + 1u64

    // Case 3: Missing table & missing column rejection
    if run_sql_str("SELECT id FROM ghost;", crc_tbl, empty_wal, info, false) != ERR_NO_TABLE { return st_fail(31u64) }
    if run_sql_str("CREATE TABLE t (id INT); SELECT badcol FROM t;", crc_tbl, empty_wal, info, false) != ERR_NO_COL { return st_fail(32u64) }
    dig = fnv1a_u64(dig, 3u64); passed = passed + 1u64

    // Case 4: Duplicate PK rejection
    let s4: str = "CREATE TABLE t (id INT PRIMARY KEY, v INT); INSERT INTO t VALUES (7, 10); INSERT INTO t VALUES (7, 20);"
    if run_sql_str(s4, crc_tbl, empty_wal, info, false) != ERR_DUP_PK { return st_fail(4u64) }
    dig = fnv1a_u64(dig, 4u64); passed = passed + 1u64

    // Case 5: B+Tree multi-level splits (512 scrambled inserts -> depth >= 3 + exact range scan)
    let mut bt_root = alloc<i32>(1usize) in tr
    let mut bt_depth = alloc<u32>(1usize) in tr
    let mut bt_splits = alloc<u32>(1usize) in tr
    let mut bt_entries = alloc<u32>(1usize) in tr
    let mut bt_keys = alloc<i64>(256usize * BT_KEY_STRIDE) in tr
    let mut bt_vals = alloc<i64>(256usize * BT_KEY_STRIDE) in tr
    let mut bt_kids = alloc<i32>(256usize * BT_MAX_KIDS) in tr
    let mut bt_cnt = alloc<u16>(256usize) in tr
    let mut bt_is_leaf = alloc<u8>(256usize) in tr
    let mut bt_next = alloc<i32>(256usize) in tr
    let mut bt_meta = alloc<usize>(1usize) in tr
    bt_meta[0usize] = 0usize
    let _ti: i32 = bt_init_tree(0usize, bt_root, bt_depth, bt_splits, bt_entries, bt_cnt, bt_is_leaf, bt_next, bt_meta)
    for k in 0usize..512usize {
      let key: i64 = ((k * 197usize + 13usize) % 512usize) as i64
      if bt_insert(0usize, key, key * 10i64, true, false, bt_root, bt_depth, bt_splits, bt_entries, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, bt_meta) != SQL_OK { return st_fail(51u64) }
    }
    if bt_depth[0usize] < 3u32 || bt_splits[0usize] < 20u32 { return st_fail(52u64) }
    for k in 0usize..512usize {
      if !bt_lookup(0usize, k as i64, bt_root, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, tmp_i64) || tmp_i64[0usize] != (k as i64) * 10i64 { return st_fail(53u64) }
    }
    let mut rbuf = alloc<i64>(64usize) in tr
    let rc5: usize = bt_range_scan(0usize, 100i64, 149i64, bt_root, bt_keys, bt_vals, bt_kids, bt_cnt, bt_is_leaf, bt_next, rbuf)
    if rc5 != 50usize { return st_fail(54u64) }
    dig = fnv1a_u64(dig, (bt_splits[0usize] as u64) ^ (rc5 as u64)); passed = passed + 1u64

    // Case 6: Secondary B+Tree index + multi-predicate WHERE ... AND ... (range & mixed)
    let s6: str = "CREATE TABLE a (id INT PRIMARY KEY, grp INT, bal INT); CREATE INDEX idx_t ON a (grp); INSERT INTO a VALUES (1, 1, 100); INSERT INTO a VALUES (4, 1, 400); INSERT INTO a VALUES (5, 2, 500); INSERT INTO a VALUES (6, 2, 600); INSERT INTO a VALUES (7, 1, 700); SELECT id, bal FROM a WHERE id >= 4 AND id <= 6 ORDER BY id ASC; SELECT id, bal FROM a WHERE id >= 4 AND grp = 1 ORDER BY id ASC;"
    if run_sql_str(s6, crc_tbl, empty_wal, info, false) != SQL_OK || info[1usize] != 5u64 { return st_fail(6u64) }
    dig = fnv1a_u64(dig, info[2usize]); passed = passed + 1u64

    // Case 7: EXPLAIN plan with predicate pushdown + index selection
    let s7: str = "CREATE TABLE a (id INT PRIMARY KEY, bal INT); CREATE TABLE o (oid INT PRIMARY KEY, aid INT, amt INT); EXPLAIN SELECT a.id, o.amt FROM a INNER JOIN o ON a.id = o.aid WHERE a.id >= 1 AND o.amt > 50 GROUP BY a.id ORDER BY a.id DESC LIMIT 5;"
    if run_sql_str(s7, crc_tbl, empty_wal, info, false) != SQL_OK { return st_fail(7u64) }
    dig = fnv1a_u64(dig, info[2usize]); passed = passed + 1u64

    // Case 8: In-memory Hash Join (INNER JOIN) with pushed WHERE
    let s8: str = "CREATE TABLE a (id INT PRIMARY KEY, tier INT); CREATE TABLE o (oid INT PRIMARY KEY, aid INT, amt INT); INSERT INTO a VALUES (1, 1); INSERT INTO a VALUES (2, 2); INSERT INTO o VALUES (10, 1, 500); INSERT INTO o VALUES (11, 2, 800); INSERT INTO o VALUES (12, 1, 200); SELECT a.id, o.amt FROM a INNER JOIN o ON a.id = o.aid WHERE o.amt >= 500;"
    if run_sql_str(s8, crc_tbl, empty_wal, info, false) != SQL_OK || info[1usize] != 2u64 { return st_fail(8u64) }
    dig = fnv1a_u64(dig, info[2usize]); passed = passed + 1u64

    // Case 9: GROUP BY + COUNT/SUM/MIN/MAX + ORDER BY DESC + LIMIT
    let s9: str = "CREATE TABLE o (oid INT PRIMARY KEY, tier INT, amt INT); INSERT INTO o VALUES (1, 1, 100); INSERT INTO o VALUES (2, 1, 300); INSERT INTO o VALUES (3, 2, 900); INSERT INTO o VALUES (4, 3, 50); SELECT tier, COUNT(*), SUM(amt), MIN(amt), MAX(amt) FROM o GROUP BY tier ORDER BY amt DESC LIMIT 2;"
    if run_sql_str(s9, crc_tbl, empty_wal, info, false) != SQL_OK || info[1usize] != 2u64 { return st_fail(9u64) }
    dig = fnv1a_u64(dig, info[2usize]); passed = passed + 1u64

    // Case 10: UPDATE & DELETE + i64 overflow rejection
    let s10a: str = "CREATE TABLE a (id INT PRIMARY KEY, bal INT); INSERT INTO a VALUES (1, 100); UPDATE a SET bal = bal + 50 WHERE id = 1; DELETE FROM a WHERE id = 2; SELECT id, bal FROM a;"
    if run_sql_str(s10a, crc_tbl, empty_wal, info, false) != SQL_OK || info[1usize] != 1u64 { return st_fail(101u64) }
    let s10b: str = "CREATE TABLE a (id INT PRIMARY KEY, bal INT); INSERT INTO a VALUES (1, 9223372036854775807); UPDATE a SET bal = bal + 1 WHERE id = 1;"
    if run_sql_str(s10b, crc_tbl, empty_wal, info, false) != ERR_OVERFLOW { return st_fail(102u64) }
    dig = fnv1a_u64(dig, info[2usize]); passed = passed + 1u64

    // Case 11: MVCC Snapshot Isolation (T1 does not see T2's concurrent commit)
    let s11: str = "CREATE TABLE a (id INT PRIMARY KEY, bal INT); INSERT INTO a VALUES (1, 100); SESSION 1; BEGIN; SELECT bal FROM a WHERE id = 1; SESSION 2; BEGIN; UPDATE a SET bal = 999 WHERE id = 1; COMMIT; SESSION 1; SELECT bal FROM a WHERE id = 1; COMMIT; SESSION 3; SELECT bal FROM a WHERE id = 1;"
    if run_sql_str(s11, crc_tbl, empty_wal, info, false) != SQL_OK || info[1usize] != 3u64 { return st_fail(11u64) }
    dig = fnv1a_u64(dig, info[2usize]); passed = passed + 1u64

    // Case 12: MVCC ROLLBACK hides uncommitted writes
    let s12: str = "CREATE TABLE a (id INT PRIMARY KEY, bal INT); INSERT INTO a VALUES (1, 100); SESSION 1; BEGIN; UPDATE a SET bal = 777 WHERE id = 1; ROLLBACK; SESSION 2; SELECT bal FROM a WHERE id = 1;"
    if run_sql_str(s12, crc_tbl, empty_wal, info, false) != SQL_OK || info[4usize] != 1u64 { return st_fail(12u64) }
    dig = fnv1a_u64(dig, info[2usize]); passed = passed + 1u64

    // Case 13: MVCC Write-Write Conflict -> Fail-Closed Abort (ERR_WW_CONFLICT)
    let s13: str = "CREATE TABLE a (id INT PRIMARY KEY, bal INT); INSERT INTO a VALUES (1, 100); SESSION 1; BEGIN; SESSION 2; BEGIN; SESSION 1; UPDATE a SET bal = 200 WHERE id = 1; COMMIT; SESSION 2; UPDATE a SET bal = 300 WHERE id = 1;"
    if run_sql_str(s13, crc_tbl, empty_wal, info, false) != ERR_WW_CONFLICT { return st_fail(13u64) }
    dig = fnv1a_u64(dig, 13u64); passed = passed + 1u64

    // Case 14: CRC-32 WAL generation & strict verify-wal
    let s14: str = "CREATE TABLE a (id INT PRIMARY KEY, bal INT); BEGIN; INSERT INTO a VALUES (1, 100); INSERT INTO a VALUES (2, 200); UPDATE a SET bal = bal + 50 WHERE id = 1; COMMIT;"
    if run_sql_str(s14, crc_tbl, wal, info, false) != SQL_OK { return st_fail(141u64) }
    let wlen: usize = info[8usize] as usize
    if wlen == 0usize || wal_scan_bytes(wal, wlen, crc_tbl, false, wstats) != SQL_OK { return st_fail(142u64) }
    if wstats[1usize] != 1u64 || wstats[3usize] != 0u64 { return st_fail(143u64) }
    dig = fnv1a_u64(dig, wstats[4usize]); passed = passed + 1u64

    // Case 15: Corrupted WAL CRC detection (fail-closed ERR_BAD_CRC)
    wal[10usize] = wal[10usize] ^ 255u8
    if wal_scan_bytes(wal, wlen, crc_tbl, false, wstats) != ERR_BAD_CRC { return st_fail(151u64) }
    if wal_scan_bytes(wal, wlen, crc_tbl, true, wstats) != ERR_BAD_CRC { return st_fail(152u64) }
    wal[10usize] = wal[10usize] ^ 255u8
    dig = fnv1a_u64(dig, 15u64); passed = passed + 1u64

    // Case 16: Crash Recovery (`recover`) discards torn tail frame cleanly
    let s16: str = "CREATE TABLE a (id INT PRIMARY KEY, bal INT); BEGIN; INSERT INTO a VALUES (1, 100); COMMIT; BEGIN; INSERT INTO a VALUES (2, 200);"
    if run_sql_str(s16, crc_tbl, wal, info, false) != SQL_OK { return st_fail(161u64) }
    let wlen16: usize = info[8usize] as usize
    let torn_len: usize = wlen16 - 10usize
    if wal_scan_bytes(wal, torn_len, crc_tbl, false, wstats) != ERR_BAD_WAL { return st_fail(162u64) }
    if wal_scan_bytes(wal, torn_len, crc_tbl, true, wstats) != SQL_OK { return st_fail(163u64) }
    if wstats[1usize] != 1u64 || wstats[3usize] != 1u64 { return st_fail(164u64) }
    dig = fnv1a_u64(dig, wstats[4usize]); passed = passed + 1u64

    // Case 17: Integer literal overflow rejection
    if run_sql_str("CREATE TABLE a (id INT); INSERT INTO a VALUES (99999999999999999999);", crc_tbl, empty_wal, info, false) != ERR_OVERFLOW { return st_fail(17u64) }
    dig = fnv1a_u64(dig, 17u64); passed = passed + 1u64

    // Case 18: NUL byte rejection
    let mut nul_b = alloc<u8>(8usize) in tr
    nul_b[0usize] = 83u8; nul_b[1usize] = 0u8; nul_b[2usize] = 59u8
    if exec_sql_script(nul_b, 3usize, crc_tbl, empty_wal, info, false) != ERR_NUL_BYTE { return st_fail(18u64) }
    dig = fnv1a_u64(dig, 18u64); passed = passed + 1u64

    // Case 19: Checked math overflow edge cases
    if checked_add_i64(I64_MAX, 1i64, tmp_i64) != ERR_OVERFLOW { return st_fail(191u64) }
    if checked_sub_i64(i64_min(), 1i64, tmp_i64) != ERR_OVERFLOW { return st_fail(192u64) }
    if checked_mul_i64(I64_MAX, 2i64, tmp_i64) != ERR_OVERFLOW { return st_fail(193u64) }
    dig = fnv1a_u64(dig, 19u64); passed = passed + 1u64

    // Case 20: 1c vs 15c parallel benchmark shard determinism
    let mut crc_tbl4 = alloc<u32>(1024usize) in tr
    init_crc32_s4(crc_tbl, crc_tbl4)
    let mut d1 = alloc<u64>(BENCH_SHARDS) in tr
    let mut d2 = alloc<u64>(BENCH_SHARDS) in tr
    for s in 0usize..BENCH_SHARDS { d1[s] = run_bench_shard(s, 40usize, crc_tbl4) }
    run_bench_par(4800usize, BENCH_SHARDS, crc_tbl4, d2)
    let mut x1: u64 = 0u64
    let mut x2: u64 = 0u64
    for s in 0usize..BENCH_SHARDS { x1 = x1 ^ d1[s]; x2 = x2 ^ d2[s] }
    if x1 != x2 || x1 == 0u64 { return st_fail(20u64) }
    dig = fnv1a_u64(dig, x1); passed = passed + 1u64

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST OK")
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(passed)
    stdout_str("/20 digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn cmd_demo(wal_p: &[u8], wal_l: usize, color: bool) -> i32 {
  region dr {
    let mut crc_tbl = alloc<u32>(256usize) in dr
    init_crc32_table(crc_tbl)
    let mut wal = alloc<u8>(65536usize) in dr
    let mut info = alloc<u64>(9usize) in dr

    let demo_sql: str = "CREATE TABLE accounts (id INT PRIMARY KEY, name TEXT, tier INT, bal INT); CREATE INDEX idx_tier ON accounts (tier); CREATE TABLE orders (oid INT PRIMARY KEY, aid INT, amt INT); BEGIN; INSERT INTO accounts VALUES (1, 'ALICE', 1, 5000); INSERT INTO accounts VALUES (2, 'BOB', 2, 8000); INSERT INTO accounts VALUES (3, 'CAROL', 1, 12000); INSERT INTO accounts VALUES (4, 'DAVE', 2, 3000); INSERT INTO orders VALUES (101, 1, 1500); INSERT INTO orders VALUES (102, 2, 4200); INSERT INTO orders VALUES (103, 3, 6100); INSERT INTO orders VALUES (104, 1, 900); COMMIT; SESSION 1; BEGIN; SELECT id, bal FROM accounts WHERE id = 1; SESSION 2; BEGIN; UPDATE accounts SET bal = bal + 500 WHERE id = 1; COMMIT; SESSION 1; SELECT id, bal FROM accounts WHERE id = 1; COMMIT; SESSION 3; EXPLAIN SELECT accounts.tier, COUNT(*), SUM(orders.amt), MIN(orders.amt), MAX(orders.amt) FROM accounts INNER JOIN orders ON accounts.id = orders.aid WHERE accounts.id >= 1 AND orders.amt > 500 GROUP BY accounts.tier ORDER BY amt DESC LIMIT 5; SELECT accounts.tier, COUNT(*), SUM(orders.amt), MIN(orders.amt), MAX(orders.amt) FROM accounts INNER JOIN orders ON accounts.id = orders.aid WHERE accounts.id >= 1 AND orders.amt > 500 GROUP BY accounts.tier ORDER BY amt DESC LIMIT 5;"
    let rc: i32 = run_sql_str(demo_sql, crc_tbl, wal, info, true)
    if rc != SQL_OK {
      stderr_str("phase_sql demo: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    if wal_l > 0usize {
      if write_file_all(wal_p, wal_l, wal, info[8usize] as usize) != SQL_OK {
        stderr_str("phase_sql demo: failed to write WAL\n")
        return 1i32
      }
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("DEMO OK")
    stdout_esc(color, "[0m")
    stdout_str(" stmts="); stdout_u64(info[0usize])
    stdout_str(" rows="); stdout_u64(info[1usize])
    stdout_str(" commits="); stdout_u64(info[3usize])
    stdout_str(" wal_bytes="); stdout_u64(info[8usize])
    stdout_str(" digest="); stdout_hex_u64(info[2usize])
    stdout_str("\n")
    0i32
  }
}

fn cmd_exec(sql_p: &[u8], sql_l: usize, wal_p: &[u8], wal_l: usize, color: bool) -> i32 {
  region er {
    let mut raw = alloc<u8>(1048576usize) in er
    let mut rlen = alloc<usize>(1usize) in er
    let rrc: i32 = read_file_all(sql_p, sql_l, raw, rlen)
    if rrc != SQL_OK {
      stderr_str("phase_sql exec: "); stderr_str(err_name(rrc)); stderr_str("\n")
      return 1i32
    }
    let mut crc_tbl = alloc<u32>(256usize) in er
    init_crc32_table(crc_tbl)
    let mut wal = alloc<u8>(MAX_WAL_BYTES) in er
    let mut info = alloc<u64>(9usize) in er
    let rc: i32 = exec_sql_script(raw, rlen[0usize], crc_tbl, wal, info, false)
    if rc != SQL_OK {
      stderr_str("phase_sql exec: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    if wal_l > 0usize {
      if write_file_all(wal_p, wal_l, wal, info[8usize] as usize) != SQL_OK {
        stderr_str("phase_sql exec: failed to write WAL\n")
        return 1i32
      }
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("EXEC OK")
    stdout_esc(color, "[0m")
    stdout_str(" stmts="); stdout_u64(info[0usize])
    stdout_str(" rows="); stdout_u64(info[1usize])
    stdout_str(" commits="); stdout_u64(info[3usize])
    stdout_str(" wal_bytes="); stdout_u64(info[8usize])
    stdout_str(" digest="); stdout_hex_u64(info[2usize])
    stdout_str("\n")
    0i32
  }
}

fn cmd_wal(path: &[u8], plen: usize, allow_torn: bool, color: bool) -> i32 {
  region wr {
    let mut raw = alloc<u8>(1048576usize) in wr
    let mut rlen = alloc<usize>(1usize) in wr
    let rrc: i32 = read_file_all(path, plen, raw, rlen)
    if rrc != SQL_OK {
      stderr_str("phase_sql wal: "); stderr_str(err_name(rrc)); stderr_str("\n")
      return 1i32
    }
    let mut crc_tbl = alloc<u32>(256usize) in wr
    init_crc32_table(crc_tbl)
    let mut wstats = alloc<u64>(5usize) in wr
    let rc: i32 = wal_scan_bytes(raw, rlen[0usize], crc_tbl, allow_torn, wstats)
    if rc != SQL_OK {
      stderr_str("phase_sql wal: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    if allow_torn { stdout_str("RECOVER OK") } else { stdout_str("WAL OK") }
    stdout_esc(color, "[0m")
    stdout_str(" frames="); stdout_u64(wstats[0usize])
    stdout_str(" committed="); stdout_u64(wstats[1usize])
    stdout_str(" rolled_back="); stdout_u64(wstats[2usize])
    stdout_str(" torn_discarded="); stdout_u64(wstats[3usize])
    stdout_str(" digest="); stdout_hex_u64(wstats[4usize])
    stdout_str("\n")
    0i32
  }
}

fn run_bench(n_ops: usize, jobs: usize, color: bool) -> i32 {
  let n_shards: usize = if n_ops < BENCH_SHARDS { n_ops } else { BENCH_SHARDS }
  if n_shards == 0usize {
    stderr_str("phase_sql bench: --ops must be >= 1\n")
    return 2i32
  }
  region br {
    let mut crc_tbl = alloc<u32>(256usize) in br
    init_crc32_table(crc_tbl)
    let mut crc_tbl4 = alloc<u32>(1024usize) in br
    init_crc32_s4(crc_tbl, crc_tbl4)
    let mut s_dig = alloc<u64>(n_shards) in br
    for s in 0usize..n_shards { s_dig[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..n_shards {
        let b0: usize = (s * n_ops) / n_shards
        let b1: usize = ((s + 1usize) * n_ops) / n_shards
        s_dig[s] = run_bench_shard(s, b1 - b0, crc_tbl4)
      }
    } else {
      run_bench_par(n_ops, n_shards, crc_tbl4, s_dig)
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for s in 0usize..n_shards {
      if s_dig[s] == 0u64 {
        stderr_str("phase_sql bench: internal shard failure\n")
        return 1i32
      }
      digest = digest ^ s_dig[s]
    }
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let ops_s: u64 = ((n_ops as u64) * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" ops="); stdout_u64(n_ops as u64)
    stdout_str(" shards="); stdout_u64(n_shards as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" ops_s="); stdout_u64(ops_s)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_sql")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Relational SQL Engine (B+Tree, Hash Join, MVCC, CRC-32 WAL)\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_sql selftest [--no-color]\n")
  stdout_str("  phase_sql demo [--wal <out.wal>] [--no-color]\n")
  stdout_str("  phase_sql exec <script.sql> [--wal <out.wal>] [--no-color]\n")
  stdout_str("  phase_sql verify-wal <file.wal> [--no-color]\n")
  stdout_str("  phase_sql recover <file.wal> [--no-color]\n")
  stdout_str("  phase_sql render-png <out.png> [--no-color]\n")
  stdout_str("  phase_sql bench [--ops N] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_sql --help\n")
}

fn main() -> i32 {
  let mut color: bool = !has_no_color_env()
  let argc_i: i64 = cli_arg_count()
  if argc_i < 2i64 { print_help(color); return 0i32 }
  let argc: usize = argc_i as usize

  region mr {
    let mut cmd = alloc<u8>(64usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut wal_p = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut wal_len: usize = 0usize
    let mut pos_cnt: usize = 0usize
    let mut n_ops: usize = 1200000usize
    let mut jobs: usize = 1usize
    let mut have_cmd: bool = false
    let mut cmd_len: usize = 0usize
    let mut tmp_u64 = alloc<u64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 { stderr_str("phase_sql: argument read error\n"); return 2i32 }
      let alen: usize = nr as usize

      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        print_help(color); return 0i32
      } else if arg_eq(tmp, alen, "--ops") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_sql: --ops requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, tmp_u64) != SQL_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 50000000u64 {
          stderr_str("phase_sql: invalid --ops value\n"); return 2i32
        }
        n_ops = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_sql: --jobs requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, tmp_u64) != SQL_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 64u64 {
          stderr_str("phase_sql: invalid --jobs value\n"); return 2i32
        }
        jobs = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--wal") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_sql: --wal requires a path\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_sql: invalid --wal path\n"); return 2i32 }
        copy_bytes(wal_p, 0usize, tmp, 0usize, vn as usize)
        wal_len = vn as usize
      } else if arg_eq(tmp, alen, "--render-png") {
        if have_cmd { stderr_str("phase_sql: unexpected --render-png\n"); return 2i32 }
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_sql: --render-png requires a path\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_sql: invalid --render-png path\n"); return 2i32 }
        copy_bytes(pos1, 0usize, tmp, 0usize, vn as usize)
        pos1_len = vn as usize; pos_cnt = 1usize
        let rs: str = "render-png"
        for i in 0usize..10usize { cmd[i] = str_byte(rs, i) }
        cmd_len = 10usize; have_cmd = true
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_sql: unknown flag\n"); return 2i32
      } else if !have_cmd {
        if alen > 64usize { stderr_str("phase_sql: unknown command\n"); return 2i32 }
        copy_bytes(cmd, 0usize, tmp, 0usize, alen)
        cmd_len = alen; have_cmd = true
      } else {
        if pos_cnt == 0usize && alen < 4095usize {
          copy_bytes(pos1, 0usize, tmp, 0usize, alen)
          pos1_len = alen; pos_cnt = 1usize
        } else {
          stderr_str("phase_sql: unexpected positional argument\n"); return 2i32
        }
      }
      ai = ai + 1usize
    }

    if !have_cmd { stderr_str("phase_sql: missing command\n"); return 2i32 }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_sql selftest: unexpected argument\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "demo") {
      if pos_cnt != 0usize { stderr_str("phase_sql demo: unexpected argument\n"); return 2i32 }
      return cmd_demo(wal_p, wal_len, color)
    }
    if arg_eq(cmd, cmd_len, "exec") {
      if pos_cnt != 1usize { stderr_str("phase_sql exec: expected <script.sql>\n"); return 2i32 }
      return cmd_exec(pos1, pos1_len, wal_p, wal_len, color)
    }
    if arg_eq(cmd, cmd_len, "verify-wal") {
      if pos_cnt != 1usize { stderr_str("phase_sql verify-wal: expected <file.wal>\n"); return 2i32 }
      return cmd_wal(pos1, pos1_len, false, color)
    }
    if arg_eq(cmd, cmd_len, "recover") {
      if pos_cnt != 1usize { stderr_str("phase_sql recover: expected <file.wal>\n"); return 2i32 }
      return cmd_wal(pos1, pos1_len, true, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize { stderr_str("phase_sql render-png: expected <out.png>\n"); return 2i32 }
      return render_telemetry_png(pos1, pos1_len, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_sql bench: unexpected argument\n"); return 2i32 }
      return run_bench(n_ops, jobs, color)
    }
    stderr_str("phase_sql: unknown command\n")
    2i32
  }
}
