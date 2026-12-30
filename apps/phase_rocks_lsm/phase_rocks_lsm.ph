// phase_rocks_lsm.ph - Pure-Phase Zero-Unsafe RocksDB-Style Leveled LSM-Tree Engine
// MemTable (sorted SoA), Castagnoli CRC-32C Write-Ahead Log (WAL) with crash recovery,
// immutable SSTables (.psst) with Kirsch-Mitzenmacher Bloom filters & RocksDB-style
// restart-point prefix-compressed keys, tombstones, multi-level compaction (L0->L1->L2)
// with bottommost tombstone reclamation, MVCC snapshot point lookups + sorted range scans,
// 15-core par for multi-shard batching, and 1600x900 RGBA8 DEFLATE Phase Quantum PNG.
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

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_CRC32C: i32 = -3i32
const ERR_TRUNCATED: i32 = -4i32
const ERR_TRAILING_GARBAGE: i32 = -5i32
const ERR_UNORDERED_KEYS: i32 = -6i32
const ERR_BAD_SEQ: i32 = -7i32
const ERR_CORRUPT_SST: i32 = -8i32
const ERR_CAPACITY: i32 = -9i32
const ERR_BAD_ARG: i32 = -10i32

const KIND_PUT: u8 = 1u8
const KIND_DEL: u8 = 2u8

// WAL: 32-byte record: [0..4] magic_tag (0x004C4157 | kind<<24), [4..12] seq,
// [12..20] key, [20..28] val, [28..32] crc32c over [0..28]
const WAL_REC_BYTES: usize = 32usize
const WAL_MAGIC_MASK: u32 = 0x00FFFFFFu32
const WAL_MAGIC_BASE: u32 = 0x004C4157u32

// SSTable (.psst): Header 48B + Bloom + Prefix-Compressed Data + Restart Index + 8B Footer
const SST_MAGIC: u32 = 0x54535350u32
const SST_VER: u32 = 1u32
const SST_HDR_BYTES: usize = 48usize
const SST_RESTART_INT: usize = 16usize
const BLOOM_PROBES: usize = 7usize

// Engine sizing
const MEM_CAP: usize = 256usize
const MEM_FLUSH: usize = 128usize
const L0_TRIGGER: usize = 4usize
const L1_TRIGGER: usize = 4usize
const L1_SST_MAX: usize = 256usize
const L2_SST_MAX: usize = 512usize
const MAX_SSTS: usize = 64usize
const MAX_SNAPS: usize = 16usize
const MERGE_CAP: usize = 4096usize
const WAL_CAP: usize = 131072usize
const SST_POOL_CAP: usize = 262144usize

const U64_MAX: u64 = 18446744073709551615u64
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// State indices (st: [u64; 16])
const ST_SEQ: usize = 0usize
const ST_MEM_LEN: usize = 1usize
const ST_WAL_LEN: usize = 2usize
const ST_SST_POOL_POS: usize = 3usize
const ST_SST_GEN: usize = 4usize
const ST_FLUSHES: usize = 5usize
const ST_COMP_L01: usize = 6usize
const ST_COMP_L12: usize = 7usize
const ST_TOMB_DROP: usize = 8usize
const ST_BLOOM_CHK: usize = 9usize
const ST_BLOOM_SKIP: usize = 10usize
const ST_PREFIX_RAW: usize = 11usize
const ST_PREFIX_ENC: usize = 12usize
const ST_WAL_ON: usize = 13usize
const ST_ERR: usize = 14usize
const ST_RESERVED: usize = 15usize

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_MAGIC", "ERR_BAD_CRC32C", "ERR_TRUNCATED",
    "ERR_TRAILING_GARBAGE", "ERR_UNORDERED_KEYS", "ERR_BAD_SEQ",
    "ERR_CORRUPT_SST", "ERR_CAPACITY", "ERR_BAD_ARG"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 10i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte/Word, FNV-1a, Formatting & POSIX File I/O Helpers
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
  let mut z: u64 = wrapping_add(x0, 0x9E3779B97F4A7C15u64)
  z = wrapping_mul(z ^ (z >> 30u64), 0xBF58476D1CE4E5B9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94D049BB133111EBu64)
  z ^ (z >> 31u64)
}

fn rd_u32_le(b: &[u8], o: usize) -> u32
  requires b.len() >= o + 4usize
{
  (b[o] as u32) | ((b[o + 1usize] as u32) << 8u32) |
  ((b[o + 2usize] as u32) << 16u32) | ((b[o + 3usize] as u32) << 24u32)
}

fn wr_u32_le(b: &mut [u8], o: usize, v: u32) -> ()
  requires b.len() >= o + 4usize
{
  b[o] = (v & 255u32) as u8
  b[o + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn wr_u32_be(b: &mut [u8], o: usize, v: u32) -> ()
  requires b.len() >= o + 4usize
{
  b[o] = ((v >> 24u32) & 255u32) as u8
  b[o + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 3usize] = (v & 255u32) as u8
}

fn rd_u64_le(b: &[u8], o: usize) -> u64
  requires b.len() >= o + 8usize
{
  let o4: usize = o + 4usize
  let mut lo: u64 = 0u64
  let mut hi: u64 = 0u64
  if b.len >= o + 4usize { lo = rd_u32_le(b, o) as u64 }
  if b.len >= o4 + 4usize { hi = rd_u32_le(b, o4) as u64 }
  lo | (hi << 32u64)
}

fn wr_u64_le(b: &mut [u8], o: usize, v: u64) -> ()
  requires b.len() >= o + 8usize
{
  let o4: usize = o + 4usize
  if b.len >= o + 4usize { wr_u32_le(b, o, (v & 0xFFFFFFFFu64) as u32) }
  if b.len >= o4 + 4usize { wr_u32_le(b, o4, ((v >> 32u64) & 0xFFFFFFFFu64) as u32) }
}

fn key_be_byte(k: u64, idx: usize) -> u8 {
  let sh: u64 = ((7usize - idx) as u64) * 8u64
  ((k >> sh) & 255u64) as u8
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
  for i in 0usize..len {
    if doff + i < dst.len && soff + i < src.len {
      dst[doff + i] = src[soff + i]
    }
  }
}

fn zero_bytes(dst: &mut [u8], off: usize, len: usize) -> () {
  if len == 0usize || off > dst.len || len > dst.len - off { return }
  for i in 0usize..len {
    dst[off + i] = 0u8
  }
}

fn append_str(buf: &mut [u8], pos: usize, s: str) -> usize {
  let sl: usize = s.len()
  let mut p: usize = pos
  for i in 0usize..sl {
    if p < buf.len {
      buf[p] = str_byte(s, i)
      p = p + 1usize
    }
  }
  p
}

fn append_u64_dec(buf: &mut [u8], pos: usize, v0: u64) -> usize {
  let mut p: usize = pos
  if v0 == 0u64 {
    if p < buf.len { buf[p] = 48u8; p = p + 1usize }
    return p
  }
  region tr {
    let mut digs = alloc<u8>(24usize) in tr
    let mut n: usize = 0usize
    let mut v: u64 = v0
    while v > 0u64 && n < 24usize {
      digs[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut k: usize = n
    while k > 0usize {
      k = k - 1usize
      if p < buf.len { buf[p] = digs[k]; p = p + 1usize }
    }
    p
  }
}

fn append_hex_u64(buf: &mut [u8], pos: usize, v: u64) -> usize {
  let hex = [48u8,49u8,50u8,51u8,52u8,53u8,54u8,55u8,56u8,57u8,97u8,98u8,99u8,100u8,101u8,102u8]
  let mut p: usize = pos
  for i in 0usize..16usize {
    let sh: u64 = ((15usize - i) as u64) * 4u64
    let nib: usize = ((v >> sh) & 15u64) as usize
    if p < buf.len { buf[p] = hex[nib]; p = p + 1usize }
  }
  p
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || off + len > buf.len || out.len < 1usize { return false }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > (U64_MAX - d) / 10u64 { return false }
    acc = acc * 10u64 + d
  }
  out[0usize] = acc
  true
}

fn arg_get(idx: usize, dst: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as i64, dst)
  if n <= 0i64 { return 0usize }
  n as usize
}

fn arg_is(idx: usize, s: str) -> bool {
  region ar {
    let mut b = alloc<u8>(256usize) in ar
    let n: i64 = cli_arg_bytes(idx as i64, b)
    if n < 0i64 || (n as usize) != s.len() { return false }
    for i in 0usize..s.len() {
      if b[i] != str_byte(s, i) { return false }
    }
    true
  }
}

fn env_no_color() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region er {
    let mut b = alloc<u8>(256usize) in er
    let mut p: usize = append_str(b, 0usize, "error: ")
    p = append_str(b, p, err_name(code))
    p = append_str(b, p, ": ")
    p = append_str(b, p, detail)
    b[p] = 10u8; p = p + 1usize
    let _ = write_stderr_bytes(&b[0usize..p])
  }
}

fn emit_ansi_line(no_color: bool, ansi_code: str, msg: &[u8], len: usize) -> () {
  region lr {
    let mut b = alloc<u8>(1024usize) in lr
    let mut p: usize = 0usize
    if !no_color {
      b[p] = 27u8; p = p + 1usize
      p = append_str(b, p, ansi_code)
    }
    let lim: usize = if p + len + 16usize <= b.len { len } else { b.len - p - 16usize }
    copy_bytes(b, p, msg, 0usize, lim)
    p = p + lim
    if !no_color {
      b[p] = 27u8; p = p + 1usize
      p = append_str(b, p, "[0m")
    }
    b[p] = 10u8; p = p + 1usize
    let _ = write_stdout_bytes(&b[0usize..p])
  }
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> bool {
  if plen == 0usize || plen >= 1020usize || plen > path.len() || dlen > data.len() { emit_err_msg(ERR_IO, "invalid output path or length"); return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  let mut ok: bool = true
  while off < dlen {
    let n: i64 = write_fd_range(fd, &data[off..dlen], dlen - off)
    if n <= 0i64 { ok = false; break }
    off = off + (n as usize)
  }
  let _ = close_fd(fd)
  ok
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen >= 1020usize || plen > path.len() { emit_err_msg(ERR_IO, "invalid input path"); return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let fsz: i64 = lseek_fd(fd, 0i64, seek_end())
  if fsz < 0i64 || (fsz as usize) > max_len || (fsz as usize) > dst.len() {
    let _ = close_fd(fd)
    return -1i64
  }
  let _ = lseek_fd(fd, 0i64, seek_set())
  let want: usize = fsz as usize
  let mut off: usize = 0usize
  while off < want {
    let n: i64 = read_fd_range(fd, &mut dst[off..want], want - off)
    if n <= 0i64 { let _ = close_fd(fd); return -1i64 }
    off = off + (n as usize)
  }
  let _ = close_fd(fd)
  fsz
}

// ============================================================================
// 3. Castagnoli CRC-32C (Slicing-by-4, 0x82F63B78) & IEEE CRC-32 (PNG)
// ============================================================================

fn crc32c_init_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 1024usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for b in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 0x82F63B78u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
  for t in 1usize..4usize {
    let prev_base: usize = (t - 1usize) * 256usize
    let cur_base: usize = t * 256usize
    for i in 0usize..256usize {
      let prev: u32 = tbl[prev_base + i]
      tbl[cur_base + i] = tbl[(prev & 255u32) as usize] ^ (prev >> 8u32)
    }
  }
}

fn crc32c_step(tbl: &[u32], c0: u32, w0: u32) -> u32
  requires tbl.len() >= 1024usize
{
  let w: u32 = w0 ^ c0
  tbl[768usize + ((w & 255u32) as usize)] ^
  tbl[512usize + (((w >> 8u32) & 255u32) as usize)] ^
  tbl[256usize + (((w >> 16u32) & 255u32) as usize)] ^
  tbl[((w >> 24u32) & 255u32) as usize]
}

fn crc32c_slice(tbl: &[u32], buf: &[u8], off: usize, len: usize) -> u32
  requires tbl.len() >= 1024usize && buf.len() >= off + len
{
  let mut c: u32 = 0xFFFFFFFFu32
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let oi: usize = off + i
    if buf.len >= oi + 4usize {
      c = crc32c_step(tbl, c, rd_u32_le(buf, oi))
    }
    i = i + 4usize
  }
  while i < len {
    c = tbl[((c ^ (buf[off + i] as u32)) & 255u32) as usize] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 0xFFFFFFFFu32
}

fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut c: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    c = c ^ (buf[i] as u32)
    for b in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 0xEDB88320u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
  }
  c ^ 0xFFFFFFFFu32
}

// ============================================================================
// 4. Write-Ahead Log (WAL): Append, Strict Verify & Crash Recovery
// ============================================================================

fn wal_append(crc_tbl: &[u32], wal: &mut [u8], st: &mut [u64], kind: u8, seq: u64, key: u64, val: u64) -> i32
  requires crc_tbl.len() >= 1024usize && st.len() >= 16usize
{
  let pos: usize = st[2usize] as usize
  if pos + WAL_REC_BYTES > wal.len { return ERR_CAPACITY }
  let tag: u32 = WAL_MAGIC_BASE | ((kind as u32) << 24u32)
  let seq_lo: u32 = (seq & 0xFFFFFFFFu64) as u32
  let seq_hi: u32 = ((seq >> 32u64) & 0xFFFFFFFFu64) as u32
  let key_lo: u32 = (key & 0xFFFFFFFFu64) as u32
  let key_hi: u32 = ((key >> 32u64) & 0xFFFFFFFFu64) as u32
  let val_lo: u32 = (val & 0xFFFFFFFFu64) as u32
  let val_hi: u32 = ((val >> 32u64) & 0xFFFFFFFFu64) as u32
  if wal.len >= pos + 4usize { wr_u32_le(wal, pos, tag) }
  if wal.len >= (pos + 4usize) + 4usize { wr_u32_le(wal, pos + 4usize, seq_lo) }
  if wal.len >= (pos + 8usize) + 4usize { wr_u32_le(wal, pos + 8usize, seq_hi) }
  if wal.len >= (pos + 12usize) + 4usize { wr_u32_le(wal, pos + 12usize, key_lo) }
  if wal.len >= (pos + 16usize) + 4usize { wr_u32_le(wal, pos + 16usize, key_hi) }
  if wal.len >= (pos + 20usize) + 4usize { wr_u32_le(wal, pos + 20usize, val_lo) }
  if wal.len >= (pos + 24usize) + 4usize { wr_u32_le(wal, pos + 24usize, val_hi) }
  let mut c: u32 = 0xFFFFFFFFu32
  c = crc32c_step(crc_tbl, c, tag)
  c = crc32c_step(crc_tbl, c, seq_lo)
  c = crc32c_step(crc_tbl, c, seq_hi)
  c = crc32c_step(crc_tbl, c, key_lo)
  c = crc32c_step(crc_tbl, c, key_hi)
  c = crc32c_step(crc_tbl, c, val_lo)
  c = crc32c_step(crc_tbl, c, val_hi)
  if wal.len >= (pos + 28usize) + 4usize { wr_u32_le(wal, pos + 28usize, c ^ 0xFFFFFFFFu32) }
  st[2usize] = (pos + WAL_REC_BYTES) as u64
  OK
}

fn verify_wal_strict(crc_tbl: &[u32], wal: &[u8], flen: usize, out_stats: &mut [u64]) -> i32
  requires crc_tbl.len() >= 1024usize && wal.len() >= flen && out_stats.len() >= 4usize
{
  if flen == 0usize {
    out_stats[0usize] = FNV_OFFSET
    out_stats[1usize] = 0u64
    out_stats[2usize] = 0u64
    out_stats[3usize] = 0u64
    return OK
  }
  if (flen % WAL_REC_BYTES) != 0usize { return ERR_TRUNCATED }
  let nrec: usize = flen / WAL_REC_BYTES
  let mut prev_seq: u64 = 0u64
  let mut h: u64 = FNV_OFFSET
  let mut puts: u64 = 0u64
  let mut dels: u64 = 0u64
  for r in 0usize..nrec {
    let off: usize = r * WAL_REC_BYTES
    if wal.len < off + WAL_REC_BYTES { return ERR_TRUNCATED }
    let tag: u32 = if wal.len >= off + 4usize { rd_u32_le(wal, off) } else { return ERR_TRUNCATED }
    if (tag & WAL_MAGIC_MASK) != WAL_MAGIC_BASE { return ERR_BAD_MAGIC }
    let kind: u8 = ((tag >> 24u32) & 255u32) as u8
    if kind != KIND_PUT && kind != KIND_DEL { return ERR_BAD_MAGIC }
    let off28: usize = off + 28usize
    if wal.len < off28 + 4usize { return ERR_TRUNCATED }
    let expect_crc: u32 = rd_u32_le(wal, off28)
    let got_crc: u32 = if wal.len >= off + 28usize { crc32c_slice(crc_tbl, wal, off, 28usize) } else { return ERR_TRUNCATED }
    if got_crc != expect_crc { return ERR_BAD_CRC32C }
    let off4: usize = off + 4usize
    let off12: usize = off + 12usize
    let off20: usize = off + 20usize
    if wal.len < off4 + 8usize || wal.len < off12 + 8usize || wal.len < off20 + 8usize { return ERR_TRUNCATED }
    let seq: u64 = rd_u64_le(wal, off4)
    let key: u64 = rd_u64_le(wal, off12)
    let val: u64 = rd_u64_le(wal, off20)
    if seq == 0u64 || seq <= prev_seq { return ERR_BAD_SEQ }
    prev_seq = seq
    if kind == KIND_PUT { puts = puts + 1u64 } else { dels = dels + 1u64 }
    h = fnv1a_u64(h, seq)
    h = fnv1a_u64(h, key)
    h = fnv1a_u64(h, val)
    h = fnv1a_u64(h, kind as u64)
  }
  out_stats[0usize] = h
  out_stats[1usize] = nrec as u64
  out_stats[2usize] = prev_seq
  out_stats[3usize] = puts + (dels << 32u64)
  OK
}

// ============================================================================
// 5. MemTable (Sorted SoA by (key ASC, seq DESC))
// ============================================================================

fn entry_less(k1: u64, s1: u64, k2: u64, s2: u64) -> bool {
  if k1 != k2 { return k1 < k2 }
  s1 > s2
}

fn mem_insert(mk: &mut [u64], ms: &mut [u64], mv: &mut [u64], mt: &mut [u8],
              st: &mut [u64], key: u64, seq: u64, val: u64, kind: u8) -> i32
  requires mk.len() >= MEM_CAP && ms.len() >= MEM_CAP && mv.len() >= MEM_CAP &&
           mt.len() >= MEM_CAP && st.len() >= 16usize
{
  let n: usize = st[1usize] as usize
  if n >= MEM_CAP { return ERR_CAPACITY }
  let mut lo: usize = 0usize
  let mut hi: usize = n
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    if mid < MEM_CAP && entry_less(mk[mid], ms[mid], key, seq) {
      lo = mid + 1usize
    } else {
      hi = mid
    }
  }
  let mut j: usize = n
  while j > lo && j < MEM_CAP {
    let prev: usize = j - 1usize
    mk[j] = mk[prev]
    ms[j] = ms[prev]
    mv[j] = mv[prev]
    mt[j] = mt[prev]
    j = prev
  }
  if lo < MEM_CAP {
    mk[lo] = key
    ms[lo] = seq
    mv[lo] = val
    mt[lo] = kind
  }
  st[1usize] = (n + 1usize) as u64
  OK
}

// Returns: 0 = not found, 1 = found PUT (val in out[0]), 2 = found TOMBSTONE
fn mem_get(mk: &[u64], ms: &[u64], mv: &[u64], mt: &[u8], n: usize,
           key: u64, snap_seq: u64, out_val: &mut [u64]) -> u8
  requires mk.len() >= n && ms.len() >= n && mv.len() >= n && mt.len() >= n && out_val.len() >= 1usize
{
  let mut lo: usize = 0usize
  let mut hi: usize = n
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    if mk[mid] < key { lo = mid + 1usize } else { hi = mid }
  }
  let mut i: usize = lo
  while i < n && mk[i] == key {
    if ms[i] <= snap_seq {
      if mt[i] == KIND_PUT {
        out_val[0usize] = mv[i]
        return KIND_PUT
      }
      return KIND_DEL
    }
    i = i + 1usize
  }
  0u8
}

// ============================================================================
// 6. Immutable SSTables (.psst): Bloom Filter, Prefix Compression & Decoding
// ============================================================================

fn bloom_set_key(buf: &mut [u8], bloom_off: usize, bloom_bits: usize, key: u64) -> ()
  requires bloom_bits > 0usize && buf.len() >= bloom_off + (bloom_bits >> 3usize)
{
  let h: u64 = splitmix64(key ^ 0xA5A5A5A55A5A5A5Au64)
  let h1: usize = (h & 0xFFFFFFFFu64) as usize
  let h2: usize = (((h >> 32u64) & 0xFFFFFFFFu64) | 1u64) as usize
  for j in 0usize..BLOOM_PROBES {
    let bit: usize = (h1 + j * h2) % bloom_bits
    let bi: usize = bloom_off + (bit >> 3usize)
    buf[bi] = buf[bi] | ((1u32 << ((bit & 7usize) as u32)) as u8)
  }
}

fn bloom_may_contain(buf: &[u8], bloom_off: usize, bloom_bits: usize, key: u64) -> bool
  requires bloom_bits > 0usize && buf.len() >= bloom_off + (bloom_bits >> 3usize)
{
  let h: u64 = splitmix64(key ^ 0xA5A5A5A55A5A5A5Au64)
  let h1: usize = (h & 0xFFFFFFFFu64) as usize
  let h2: usize = (((h >> 32u64) & 0xFFFFFFFFu64) | 1u64) as usize
  for j in 0usize..BLOOM_PROBES {
    let bit: usize = (h1 + j * h2) % bloom_bits
    let bi: usize = bloom_off + (bit >> 3usize)
    if (buf[bi] & ((1u32 << ((bit & 7usize) as u32)) as u8)) == 0u8 {
      return false
    }
  }
  true
}

fn sst_build_raw(crc_tbl: &[u32], level: u32,
                 ek: &[u64], es: &[u64], ev: &[u64], et: &[u8],
                 start: usize, cnt: usize,
                 dst: &mut [u8], dst_off: usize,
                 out_meta: &mut [usize], st: &mut [u64]) -> i32
  requires crc_tbl.len() >= 1024usize && ek.len() >= start + cnt && es.len() >= start + cnt &&
           ev.len() >= start + cnt && et.len() >= start + cnt && out_meta.len() >= 5usize &&
           st.len() >= 16usize
{
  if cnt == 0usize { return ERR_CORRUPT_SST }
  let mut bloom_bytes: usize = ((cnt * 10usize + 63usize) / 64usize) * 8usize
  if bloom_bytes < 64usize { bloom_bytes = 64usize }
  let bloom_bits: usize = bloom_bytes * 8usize
  let idx_cnt: usize = (cnt + SST_RESTART_INT - 1usize) / SST_RESTART_INT
  // Worst-case size: hdr + bloom + cnt * 26 + idx_cnt * 12 + 8
  let worst: usize = SST_HDR_BYTES + bloom_bytes + cnt * 26usize + idx_cnt * 12usize + 8usize
  if dst_off + worst > dst.len { return ERR_CAPACITY }

  let bloom_off: usize = SST_HDR_BYTES
  let data_off: usize = bloom_off + bloom_bytes
  zero_bytes(dst, dst_off, SST_HDR_BYTES + bloom_bytes)

  for i in 0usize..cnt {
    if bloom_bits > 0usize && dst.len >= dst_off + bloom_off + (bloom_bits >> 3usize) {
      bloom_set_key(dst, dst_off + bloom_off, bloom_bits, ek[start + i])
    }
  }

  region br {
    let mut dpos: usize = dst_off + data_off
    let mut prev_k: u64 = 0u64
    let mut raw_bytes: u64 = 0u64
    let mut enc_bytes: u64 = 0u64
    let mut r_keys = alloc<u64>(idx_cnt) in br
    let mut r_offs = alloc<u32>(idx_cnt) in br
    let mut ri: usize = 0usize

    for i in 0usize..cnt {
      let k: u64 = ek[start + i]
      let sq: u64 = es[start + i]
      let vl: u64 = ev[start + i]
      let kd: u8 = et[start + i]
      let mut shared: usize = 0usize
      if (i & 15usize) == 0usize {
        if ri < idx_cnt {
          r_keys[ri] = k
          r_offs[ri] = (dpos - (dst_off + data_off)) as u32
        }
        ri = ri + 1usize
        shared = 0usize
      } else {
        let diff: u64 = prev_k ^ k
        if diff == 0u64 {
          shared = 8usize
        } else {
          let mut x: u64 = diff
          if (x >> 32u64) == 0u64 { shared = shared + 4usize; x = x << 32u64 }
          if (x >> 48u64) == 0u64 { shared = shared + 2usize; x = x << 16u64 }
          if (x >> 56u64) == 0u64 { shared = shared + 1usize }
        }
      }
      let unshared: usize = 8usize - shared
      if dpos < dst.len { dst[dpos] = (((shared as u32) << 4u32) | (unshared as u32)) as u8 }
      dpos = dpos + 1usize
      for b in shared..8usize {
        if dpos < dst.len { dst[dpos] = key_be_byte(k, b) }
        dpos = dpos + 1usize
      }
      if dpos < dst.len { dst[dpos] = kd }
      dpos = dpos + 1usize
      if dst.len >= dpos + 8usize { wr_u64_le(dst, dpos, sq) }
      dpos = dpos + 8usize
      if kd == KIND_PUT {
        if dst.len >= dpos + 8usize { wr_u64_le(dst, dpos, vl) }
        dpos = dpos + 8usize
      }
      raw_bytes = raw_bytes + 8u64
      enc_bytes = enc_bytes + ((1usize + unshared) as u64)
      prev_k = k
    }
    st[11usize] = st[11usize] + raw_bytes
    st[12usize] = st[12usize] + enc_bytes

    let idx_off: usize = dpos - dst_off
    for r in 0usize..idx_cnt {
      if dst.len >= dpos + 8usize { wr_u64_le(dst, dpos, r_keys[r]) }
      let dpos8: usize = dpos + 8usize
      if dst.len >= dpos8 + 4usize { wr_u32_le(dst, dpos8, r_offs[r]) }
      dpos = dpos + 12usize
    }
    if dst.len >= dpos + 4usize { wr_u32_le(dst, dpos, idx_cnt as u32) }
    dpos = dpos + 4usize

    // Fill 48-byte header
    let first_k: u64 = ek[start]
    let last_k: u64 = ek[start + cnt - 1usize]
    if dst.len >= dst_off + 4usize { wr_u32_le(dst, dst_off, SST_MAGIC) }
    if dst.len >= (dst_off + 4usize) + 4usize { wr_u32_le(dst, dst_off + 4usize, SST_VER) }
    if dst.len >= (dst_off + 8usize) + 4usize { wr_u32_le(dst, dst_off + 8usize, level) }
    if dst.len >= (dst_off + 12usize) + 4usize { wr_u32_le(dst, dst_off + 12usize, cnt as u32) }
    if dst.len >= (dst_off + 16usize) + 8usize { wr_u64_le(dst, dst_off + 16usize, first_k) }
    if dst.len >= (dst_off + 24usize) + 8usize { wr_u64_le(dst, dst_off + 24usize, last_k) }
    if dst.len >= (dst_off + 32usize) + 4usize { wr_u32_le(dst, dst_off + 32usize, bloom_off as u32) }
    if dst.len >= (dst_off + 36usize) + 4usize { wr_u32_le(dst, dst_off + 36usize, bloom_bytes as u32) }
    if dst.len >= (dst_off + 40usize) + 4usize { wr_u32_le(dst, dst_off + 40usize, data_off as u32) }
    if dst.len >= (dst_off + 44usize) + 4usize { wr_u32_le(dst, dst_off + 44usize, idx_off as u32) }

    let body_len: usize = dpos - dst_off
    if dst.len < dst_off + body_len { return ERR_CAPACITY }
    let crc: u32 = crc32c_slice(crc_tbl, dst, dst_off, body_len)
    if dst.len >= dpos + 4usize { wr_u32_le(dst, dpos, crc) }
    dpos = dpos + 4usize

    out_meta[0usize] = dpos - dst_off
    out_meta[1usize] = bloom_off
    out_meta[2usize] = bloom_bits
    out_meta[3usize] = data_off
    out_meta[4usize] = idx_off
    OK
  }
}

fn sst_get(buf: &[u8], base: usize, bloom_off: usize, bloom_bits: usize,
           data_off: usize, idx_off: usize, idx_cnt: usize,
           min_k: u64, max_k: u64, key: u64, snap_seq: u64,
           st: &mut [u64], out_val: &mut [u64]) -> u8
  requires st.len() >= 16usize && out_val.len() >= 1usize
{
  if key < min_k || key > max_k || idx_cnt == 0usize || bloom_bits == 0usize { return 0u8 }
  if buf.len < base + bloom_off + (bloom_bits >> 3usize) { return 0u8 }
  st[9usize] = st[9usize] + 1u64
  if bloom_bits > 0usize && buf.len >= (base + bloom_off) + (bloom_bits >> 3usize) {
    if !bloom_may_contain(buf, base + bloom_off, bloom_bits, key) {
      st[10usize] = st[10usize] + 1u64
      return 0u8
    }
  } else {
    return 0u8
  }
  // Binary search sparse restart index for rightmost restart <= key
  let mut lo: usize = 0usize
  let mut hi: usize = idx_cnt
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    let rk_off: usize = base + idx_off + mid * 12usize
    if buf.len < rk_off + 8usize { return 0u8 }
    let rk: u64 = rd_u64_le(buf, rk_off)
    if rk <= key { lo = mid + 1usize } else { hi = mid }
  }
  let mut r: usize = if lo > 0usize { lo - 1usize } else { 0usize }
  while r > 0usize {
    let rk_prev_off: usize = base + idx_off + (r - 1usize) * 12usize
    if buf.len < rk_prev_off + 8usize { return 0u8 }
    if rd_u64_le(buf, rk_prev_off) != key { break }
    r = r - 1usize
  }
  let rel_off: usize = base + idx_off + r * 12usize + 8usize
  if buf.len < rel_off + 4usize { return 0u8 }
  let rel: usize = rd_u32_le(buf, rel_off) as usize
  let mut pos: usize = base + data_off + rel
  let end_pos: usize = base + idx_off
  if end_pos > buf.len { return 0u8 }
  let mut cur_k: u64 = 0u64

  while pos < end_pos {
    let hdr: u8 = buf[pos]
    pos = pos + 1usize
    let shared: usize = ((hdr >> 4u8) & 15u8) as usize
    let unshared: usize = (hdr & 15u8) as usize
    if shared + unshared != 8usize || pos + unshared + 9usize > end_pos { return 0u8 }
    let mut nk: u64 = if shared == 0usize { 0u64 } else if shared == 8usize { cur_k } else {
      let sh_k: u64 = ((8usize - shared) as u64) * 8u64
      (cur_k >> sh_k) << sh_k
    }
    for b in shared..8usize {
      let sh: u64 = ((7usize - b) as u64) * 8u64
      if pos < buf.len { nk = nk | ((buf[pos] as u64) << sh) }
      pos = pos + 1usize
    }
    cur_k = nk
    let kd: u8 = if pos < buf.len { buf[pos] } else { return 0u8 }
    pos = pos + 1usize
    if buf.len < pos + 8usize { return 0u8 }
    let sq: u64 = rd_u64_le(buf, pos)
    pos = pos + 8usize
    let mut vl: u64 = 0u64
    if kd == KIND_PUT {
      if pos + 8usize > end_pos { return 0u8 }
      vl = rd_u64_le(buf, pos)
      pos = pos + 8usize
    }
    if cur_k > key { return 0u8 }
    if cur_k == key && sq <= snap_seq {
      if kd == KIND_PUT {
        out_val[0usize] = vl
        return KIND_PUT
      }
      return KIND_DEL
    }
  }
  0u8
}

fn sst_decode_all(buf: &[u8], base: usize, data_off: usize, idx_off: usize,
                  mk: &mut [u64], ms: &mut [u64], mv: &mut [u64], mt: &mut [u8],
                  mpos: usize, cap: usize) -> i64
  requires mk.len() >= cap && ms.len() >= cap && mv.len() >= cap && mt.len() >= cap
{
  let mut pos: usize = base + data_off
  let end_pos: usize = base + idx_off
  if end_pos > buf.len { return -1i64 }
  let mut cur_k: u64 = 0u64
  let mut out_n: usize = mpos
  while pos < end_pos && pos < buf.len && out_n < cap {
    let hdr: u8 = buf[pos]
    pos = pos + 1usize
    let shared: usize = ((hdr >> 4u8) & 15u8) as usize
    let unshared: usize = (hdr & 15u8) as usize
    if shared + unshared != 8usize || pos + unshared + 9usize > end_pos { return -1i64 }
    let mut nk: u64 = if shared == 0usize { 0u64 } else if shared == 8usize { cur_k } else {
      let sh_k: u64 = ((8usize - shared) as u64) * 8u64
      (cur_k >> sh_k) << sh_k
    }
    for b in shared..8usize {
      let sh: u64 = ((7usize - b) as u64) * 8u64
      if pos < buf.len { nk = nk | ((buf[pos] as u64) << sh) }
      pos = pos + 1usize
    }
    cur_k = nk
    let kd: u8 = if pos < buf.len { buf[pos] } else { return -1i64 }
    pos = pos + 1usize
    if buf.len < pos + 8usize { return -1i64 }
    let sq: u64 = rd_u64_le(buf, pos)
    pos = pos + 8usize
    let mut vl: u64 = 0u64
    if kd == KIND_PUT {
      if pos + 8usize > end_pos { return -1i64 }
      vl = rd_u64_le(buf, pos)
      pos = pos + 8usize
    }
    mk[out_n] = cur_k
    ms[out_n] = sq
    mv[out_n] = vl
    mt[out_n] = kd
    out_n = out_n + 1usize
  }
  if pos < end_pos { return -1i64 }
  out_n as i64
}

fn verify_sst_strict(crc_tbl: &[u32], buf: &[u8], flen: usize, out_stats: &mut [u64]) -> i32
  requires crc_tbl.len() >= 1024usize && buf.len() >= flen && out_stats.len() >= 5usize
{
  if flen < SST_HDR_BYTES + 8usize || buf.len < SST_HDR_BYTES + 8usize { return ERR_TRUNCATED }
  let flen_m4: usize = flen - 4usize
  let flen_m8: usize = flen - 8usize
  if buf.len < flen_m4 + 4usize || buf.len < flen_m8 + 4usize { return ERR_TRUNCATED }
  let magic: u32 = if buf.len >= 0usize + 4usize { rd_u32_le(buf, 0usize) } else { return ERR_TRUNCATED }
  if magic != SST_MAGIC { return ERR_BAD_MAGIC }
  let ver: u32 = if buf.len >= 4usize + 4usize { rd_u32_le(buf, 4usize) } else { return ERR_TRUNCATED }
  if ver != SST_VER { return ERR_CORRUPT_SST }
  let expect_crc: u32 = rd_u32_le(buf, flen_m4)
  let got_crc: u32 = if buf.len >= 0usize + flen_m4 { crc32c_slice(crc_tbl, buf, 0usize, flen_m4) } else { return ERR_TRUNCATED }
  if got_crc != expect_crc { return ERR_BAD_CRC32C }

  let level: u32 = if buf.len >= 8usize + 4usize { rd_u32_le(buf, 8usize) } else { return ERR_TRUNCATED }
  let cnt: usize = if buf.len >= 12usize + 4usize { rd_u32_le(buf, 12usize) as usize } else { return ERR_TRUNCATED }
  let min_k: u64 = if buf.len >= 16usize + 8usize { rd_u64_le(buf, 16usize) } else { return ERR_TRUNCATED }
  let max_k: u64 = if buf.len >= 24usize + 8usize { rd_u64_le(buf, 24usize) } else { return ERR_TRUNCATED }
  let bloom_off: usize = if buf.len >= 32usize + 4usize { rd_u32_le(buf, 32usize) as usize } else { return ERR_TRUNCATED }
  let bloom_bytes: usize = if buf.len >= 36usize + 4usize { rd_u32_le(buf, 36usize) as usize } else { return ERR_TRUNCATED }
  let data_off: usize = if buf.len >= 40usize + 4usize { rd_u32_le(buf, 40usize) as usize } else { return ERR_TRUNCATED }
  let idx_off: usize = if buf.len >= 44usize + 4usize { rd_u32_le(buf, 44usize) as usize } else { return ERR_TRUNCATED }
  let idx_cnt: usize = rd_u32_le(buf, flen_m8) as usize

  if level > 2u32 || cnt == 0usize { return ERR_CORRUPT_SST }
  if bloom_off != SST_HDR_BYTES || bloom_bytes < 64usize || (bloom_bytes & 7usize) != 0usize {
    return ERR_CORRUPT_SST
  }
  if data_off != bloom_off + bloom_bytes { return ERR_CORRUPT_SST }
  if idx_off < data_off || idx_off + idx_cnt * 12usize + 8usize != flen {
    if idx_off + idx_cnt * 12usize + 8usize > flen { return ERR_TRUNCATED }
    return ERR_TRAILING_GARBAGE
  }
  let want_idx: usize = (cnt + SST_RESTART_INT - 1usize) / SST_RESTART_INT
  if idx_cnt != want_idx { return ERR_CORRUPT_SST }

  let mut pos: usize = data_off
  let mut cur_k: u64 = 0u64
  let mut prev_k: u64 = 0u64
  let mut prev_s: u64 = 0u64
  let mut decoded: usize = 0usize
  let mut h: u64 = FNV_OFFSET
  let bloom_bits: usize = bloom_bytes * 8usize
  if bloom_bits == 0usize || buf.len < bloom_off + (bloom_bits >> 3usize) { return ERR_CORRUPT_SST }

  while pos < idx_off {
    let hdr: u8 = buf[pos]
    pos = pos + 1usize
    let shared: usize = ((hdr >> 4u8) & 15u8) as usize
    let unshared: usize = (hdr & 15u8) as usize
    if shared + unshared != 8usize || pos + unshared + 9usize > idx_off { return ERR_CORRUPT_SST }
    if (decoded % SST_RESTART_INT) == 0usize {
      if shared != 0usize { return ERR_CORRUPT_SST }
      let r: usize = decoded / SST_RESTART_INT
      let rel_off: usize = idx_off + r * 12usize + 8usize
      if buf.len < rel_off + 4usize { return ERR_CORRUPT_SST }
      let rel: usize = rd_u32_le(buf, rel_off) as usize
      if rel != (pos - 1usize - data_off) { return ERR_CORRUPT_SST }
    }
    let mut nk: u64 = 0u64
    for b in 0usize..shared {
      let sh: u64 = ((7usize - b) as u64) * 8u64
      nk = nk | ((key_be_byte(cur_k, b) as u64) << sh)
    }
    for b in shared..8usize {
      let sh: u64 = ((7usize - b) as u64) * 8u64
      nk = nk | ((buf[pos] as u64) << sh)
      pos = pos + 1usize
    }
    cur_k = nk
    let kd: u8 = buf[pos]
    pos = pos + 1usize
    if kd != KIND_PUT && kd != KIND_DEL { return ERR_CORRUPT_SST }
    if buf.len < pos + 8usize { return ERR_CORRUPT_SST }
    let sq: u64 = rd_u64_le(buf, pos)
    pos = pos + 8usize
    let mut vl: u64 = 0u64
    if kd == KIND_PUT {
      if pos + 8usize > idx_off || buf.len < pos + 8usize { return ERR_CORRUPT_SST }
      vl = rd_u64_le(buf, pos)
      pos = pos + 8usize
    }
    if decoded > 0usize {
      if cur_k < prev_k { return ERR_UNORDERED_KEYS }
      if cur_k == prev_k && sq >= prev_s { return ERR_UNORDERED_KEYS }
    } else {
      if cur_k != min_k { return ERR_UNORDERED_KEYS }
    }
    if (decoded % SST_RESTART_INT) == 0usize {
      let r: usize = decoded / SST_RESTART_INT
      let rk_off: usize = idx_off + r * 12usize
      if buf.len < rk_off + 8usize { return ERR_CORRUPT_SST }
      if rd_u64_le(buf, rk_off) != cur_k { return ERR_CORRUPT_SST }
    }
    if bloom_bits > 0usize && buf.len >= bloom_off + (bloom_bits >> 3usize) {
      if !bloom_may_contain(buf, bloom_off, bloom_bits, cur_k) { return ERR_CORRUPT_SST }
    } else {
      return ERR_CORRUPT_SST
    }
    prev_k = cur_k
    prev_s = sq
    decoded = decoded + 1usize
    h = fnv1a_u64(h, cur_k)
    h = fnv1a_u64(h, sq)
    h = fnv1a_u64(h, vl)
    h = fnv1a_u64(h, kd as u64)
  }
  if decoded != cnt || prev_k != max_k { return ERR_CORRUPT_SST }
  out_stats[0usize] = h
  out_stats[1usize] = level as u64
  out_stats[2usize] = cnt as u64
  out_stats[3usize] = min_k
  out_stats[4usize] = max_k
  OK
}

// ============================================================================
// 7. Merge Sort & Multi-Level Compaction (L0 -> L1 -> L2) + Snapshots
// ============================================================================

fn merge_run_pair(sk: &[u64], ss: &[u64], sv: &[u64], st: &[u8],
                  dk: &mut [u64], ds: &mut [u64], dv: &mut [u64], dt: &mut [u8],
                  left: usize, mid: usize, right: usize, n: usize) -> ()
  requires sk.len() >= n && ss.len() >= n && sv.len() >= n && st.len() >= n &&
           dk.len() >= n && ds.len() >= n && dv.len() >= n && dt.len() >= n
{
  let mut a: usize = left
  let mut b: usize = mid
  let mut out: usize = left
  while a < mid && b < right && a < n && b < n && out < n {
    let ka: u64 = sk[a]
    let kb: u64 = sk[b]
    let take_a: bool = if ka != kb { ka < kb } else { ss[a] >= ss[b] }
    if take_a {
      dk[out] = ka; ds[out] = ss[a]; dv[out] = sv[a]; dt[out] = st[a]
      a = a + 1usize
    } else {
      dk[out] = kb; ds[out] = ss[b]; dv[out] = sv[b]; dt[out] = st[b]
      b = b + 1usize
    }
    out = out + 1usize
  }
  while a < mid && a < n && out < n {
    dk[out] = sk[a]; ds[out] = ss[a]; dv[out] = sv[a]; dt[out] = st[a]
    a = a + 1usize; out = out + 1usize
  }
  while b < right && b < n && out < n {
    dk[out] = sk[b]; ds[out] = ss[b]; dv[out] = sv[b]; dt[out] = st[b]
    b = b + 1usize; out = out + 1usize
  }
}

fn sort_entries(mk: &mut [u64], ms: &mut [u64], mv: &mut [u64], mt: &mut [u8], n: usize,
                tk: &mut [u64], ts: &mut [u64], tv: &mut [u64], tt: &mut [u8]) -> ()
  requires mk.len() >= n && ms.len() >= n && mv.len() >= n && mt.len() >= n &&
           tk.len() >= n && ts.len() >= n && tv.len() >= n && tt.len() >= n
{
  if n <= 1usize { return }
  // Natural run detection (each decoded SSTable / MemTable is already sorted!)
  region rr {
    let mut runs = alloc<usize>(129usize) in rr
    let mut nruns: usize = 0usize
    let mut pos: usize = 0usize
    let mut too_many: bool = false
    while pos < n {
      if nruns >= 128usize { too_many = true; break }
      runs[nruns] = pos
      nruns = nruns + 1usize
      pos = pos + 1usize
      while pos < n {
        let prev: usize = pos - 1usize
        if entry_less(mk[pos], ms[pos], mk[prev], ms[prev]) { break }
        pos = pos + 1usize
      }
    }
    if !too_many {
      if nruns <= 1usize { return }
      runs[nruns] = n
      let mut cur_runs: usize = nruns
      let mut in_tmp: bool = false
      while cur_runs > 1usize {
        let mut next_runs: usize = 0usize
        let mut r: usize = 0usize
        while r < cur_runs {
          let left: usize = runs[r]
          if r + 1usize < cur_runs {
            let mid: usize = runs[r + 1usize]
            let right: usize = runs[r + 2usize]
            if !in_tmp {
              merge_run_pair(mk, ms, mv, mt, tk, ts, tv, tt, left, mid, right, n)
            } else {
              merge_run_pair(tk, ts, tv, tt, mk, ms, mv, mt, left, mid, right, n)
            }
            if next_runs < 129usize { runs[next_runs] = left }
            next_runs = next_runs + 1usize
            r = r + 2usize
          } else {
            let right: usize = runs[r + 1usize]
            if !in_tmp {
              for j in left..right {
                if j < n { tk[j] = mk[j]; ts[j] = ms[j]; tv[j] = mv[j]; tt[j] = mt[j] }
              }
            } else {
              for j in left..right {
                if j < n { mk[j] = tk[j]; ms[j] = ts[j]; mv[j] = tv[j]; mt[j] = tt[j] }
              }
            }
            if next_runs < 129usize { runs[next_runs] = left }
            next_runs = next_runs + 1usize
            r = r + 1usize
          }
        }
        if next_runs < 129usize { runs[next_runs] = n }
        cur_runs = next_runs
        in_tmp = !in_tmp
      }
      if in_tmp {
        for j in 0usize..n {
          mk[j] = tk[j]; ms[j] = ts[j]; mv[j] = tv[j]; mt[j] = tt[j]
        }
      }
      return
    }
  }

  // Fallback ping-pong bottom-up merge sort for arbitrary unsorted input
  let mut width: usize = 1usize
  let mut in_tmp: bool = false
  while width < n {
    let mut i: usize = 0usize
    while i < n {
      let mid: usize = if i + width < n { i + width } else { n }
      let right: usize = if i + 2usize * width < n { i + 2usize * width } else { n }
      if !in_tmp {
        merge_run_pair(mk, ms, mv, mt, tk, ts, tv, tt, i, mid, right, n)
      } else {
        merge_run_pair(tk, ts, tv, tt, mk, ms, mv, mt, i, mid, right, n)
      }
      i = i + 2usize * width
    }
    in_tmp = !in_tmp
    width = width * 2usize
  }
  if in_tmp {
    for j in 0usize..n {
      mk[j] = tk[j]; ms[j] = ts[j]; mv[j] = tv[j]; mt[j] = tt[j]
    }
  }
}

fn oldest_snap_seq(snap_active: &[u8], snap_seq: &[u64], cur_seq: u64) -> u64
  requires snap_active.len() >= MAX_SNAPS && snap_seq.len() >= MAX_SNAPS
{
  let mut best: u64 = cur_seq
  for i in 0usize..MAX_SNAPS {
    if snap_active[i] != 0u8 && snap_seq[i] < best {
      best = snap_seq[i]
    }
  }
  best
}

fn snap_open(st: &[u64], snap_active: &mut [u8], snap_seq: &mut [u64]) -> i32
  requires st.len() >= 16usize && snap_active.len() >= MAX_SNAPS && snap_seq.len() >= MAX_SNAPS
{
  for i in 0usize..MAX_SNAPS {
    if snap_active[i] == 0u8 {
      snap_active[i] = 1u8
      snap_seq[i] = st[ST_SEQ]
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

fn alloc_sst_slot(sst_active: &[u8]) -> i32
  requires sst_active.len() >= MAX_SSTS
{
  for i in 0usize..MAX_SSTS {
    if sst_active[i] == 0u8 { return i as i32 }
  }
  -1i32
}

fn gc_sst_pool(sst_pool: &mut [u8], st: &mut [u64],
               sst_active: &[u8], sst_off: &mut [usize], sst_len: &[usize]) -> ()
  requires st.len() >= 16usize && sst_active.len() >= MAX_SSTS &&
           sst_off.len() >= MAX_SSTS && sst_len.len() >= MAX_SSTS
{
  // In-place compaction: process active SSTables in ascending sst_off order so dst <= src always.
  let mut moved_mask: u64 = 0u64
  let mut pos: usize = 0usize
  let hi: usize = if (st[15usize] as usize) <= MAX_SSTS { st[15usize] as usize } else { MAX_SSTS }
  for step in 0usize..hi {
    let mut best_i: usize = MAX_SSTS
    let mut best_off: usize = sst_pool.len + 1usize
    for i in 0usize..hi {
      let bit: u64 = 1u64 << (i as u64)
      if sst_active[i] != 0u8 && (moved_mask & bit) == 0u64 && sst_off[i] < best_off {
        best_off = sst_off[i]
        best_i = i
      }
    }
    if best_i >= MAX_SSTS { break }
    moved_mask = moved_mask | (1u64 << (best_i as u64))
    let ln: usize = sst_len[best_i]
    if best_off > pos && best_off + ln <= sst_pool.len && pos + ln <= sst_pool.len {
      for k in 0usize..ln {
        sst_pool[pos + k] = sst_pool[best_off + k]
      }
    }
    sst_off[best_i] = pos
    pos = pos + ln
  }
  st[3usize] = pos as u64
}

fn add_sst_from_slice(crc_tbl: &[u32], level: u8,
                      ek: &[u64], es: &[u64], ev: &[u64], et: &[u8],
                      start: usize, cnt: usize,
                      sst_pool: &mut [u8], st: &mut [u64],
                      sst_active: &mut [u8], sst_level: &mut [u8], sst_gen: &mut [u64],
                      sst_off: &mut [usize], sst_len: &mut [usize],
                      sst_min_k: &mut [u64], sst_max_k: &mut [u64], sst_cnt: &mut [usize],
                      sst_boff: &mut [usize], sst_bbits: &mut [usize],
                      sst_doff: &mut [usize], sst_ioff: &mut [usize], sst_icnt: &mut [usize]) -> i32
  requires crc_tbl.len() >= 1024usize && st.len() >= 16usize &&
           ek.len() >= start + cnt && es.len() >= start + cnt &&
           ev.len() >= start + cnt && et.len() >= start + cnt &&
           sst_active.len() >= MAX_SSTS && sst_level.len() >= MAX_SSTS &&
           sst_gen.len() >= MAX_SSTS && sst_off.len() >= MAX_SSTS &&
           sst_len.len() >= MAX_SSTS && sst_min_k.len() >= MAX_SSTS &&
           sst_max_k.len() >= MAX_SSTS && sst_cnt.len() >= MAX_SSTS &&
           sst_boff.len() >= MAX_SSTS && sst_bbits.len() >= MAX_SSTS &&
           sst_doff.len() >= MAX_SSTS && sst_ioff.len() >= MAX_SSTS &&
           sst_icnt.len() >= MAX_SSTS
{
  let slot_i: i32 = alloc_sst_slot(sst_active)
  if slot_i < 0i32 { return ERR_CAPACITY }
  let slot: usize = slot_i as usize
  if slot < MAX_SSTS {
    let need_est: usize = SST_HDR_BYTES + cnt * 28usize + 512usize
    if (st[3usize] as usize) + need_est > sst_pool.len {
      gc_sst_pool(sst_pool, st, sst_active, sst_off, sst_len)
    }
    let pos: usize = st[3usize] as usize
    region mr {
      let mut meta = alloc<usize>(5usize) in mr
      let rc: i32 = sst_build_raw(crc_tbl, level as u32, ek, es, ev, et, start, cnt, sst_pool, pos, meta, st)
      if rc != OK { return rc }
      let gen_next: u64 = st[4usize] + 1u64
      st[4usize] = gen_next
      sst_active[slot] = 1u8
      sst_level[slot] = level
      sst_gen[slot] = gen_next
      sst_off[slot] = pos
      sst_len[slot] = meta[0usize]
      sst_min_k[slot] = ek[start]
      sst_max_k[slot] = ek[start + cnt - 1usize]
      sst_cnt[slot] = cnt
      sst_boff[slot] = meta[1usize]
      sst_bbits[slot] = meta[2usize]
      sst_doff[slot] = meta[3usize]
      sst_ioff[slot] = meta[4usize]
      sst_icnt[slot] = (cnt + SST_RESTART_INT - 1usize) / SST_RESTART_INT
      st[3usize] = (pos + meta[0usize]) as u64
      if ((slot + 1usize) as u64) > st[15usize] { st[15usize] = (slot + 1usize) as u64 }
      return OK
    }
  }
  ERR_CAPACITY
}

fn count_level(sst_active: &[u8], sst_level: &[u8], hi: usize, lvl: u8) -> usize
  requires sst_active.len() >= MAX_SSTS && sst_level.len() >= MAX_SSTS
{
  let lim: usize = if hi <= MAX_SSTS { hi } else { MAX_SSTS }
  let mut c: usize = 0usize
  for i in 0usize..lim {
    if sst_active[i] != 0u8 && sst_level[i] == lvl { c = c + 1usize }
  }
  c
}

fn compact_levels(crc_tbl: &[u32], src_lvl: u8, dst_lvl: u8, max_keys: usize, drop_tomb: bool,
                  sst_pool: &mut [u8], st: &mut [u64],
                  snap_active: &[u8], snap_seq: &[u64],
                  sst_active: &mut [u8], sst_level: &mut [u8], sst_gen: &mut [u64],
                  sst_off: &mut [usize], sst_len: &mut [usize],
                  sst_min_k: &mut [u64], sst_max_k: &mut [u64], sst_cnt: &mut [usize],
                  sst_boff: &mut [usize], sst_bbits: &mut [usize],
                  sst_doff: &mut [usize], sst_ioff: &mut [usize], sst_icnt: &mut [usize],
                  mk: &mut [u64], ms: &mut [u64], mv: &mut [u64], mt: &mut [u8],
                  tk: &mut [u64], ts: &mut [u64], tv: &mut [u64], tt: &mut [u8], mcap: usize) -> i32
  requires crc_tbl.len() >= 1024usize && st.len() >= 16usize &&
           snap_active.len() >= MAX_SNAPS && snap_seq.len() >= MAX_SNAPS &&
           sst_active.len() >= MAX_SSTS && sst_level.len() >= MAX_SSTS &&
           sst_gen.len() >= MAX_SSTS && sst_off.len() >= MAX_SSTS &&
           sst_len.len() >= MAX_SSTS && sst_min_k.len() >= MAX_SSTS &&
           sst_max_k.len() >= MAX_SSTS && sst_cnt.len() >= MAX_SSTS &&
           sst_boff.len() >= MAX_SSTS && sst_bbits.len() >= MAX_SSTS &&
           sst_doff.len() >= MAX_SSTS && sst_ioff.len() >= MAX_SSTS &&
           sst_icnt.len() >= MAX_SSTS &&
           mk.len() >= mcap && ms.len() >= mcap && mv.len() >= mcap && mt.len() >= mcap &&
           tk.len() >= mcap && ts.len() >= mcap && tv.len() >= mcap && tt.len() >= mcap
{
  let hi: usize = if (st[15usize] as usize) <= MAX_SSTS { st[15usize] as usize } else { MAX_SSTS }
  let mut lo_k: u64 = U64_MAX
  let mut hi_k: u64 = 0u64
  let mut found_src: bool = false
  for i in 0usize..hi {
    if sst_active[i] != 0u8 && sst_level[i] == src_lvl {
      if !found_src || sst_min_k[i] < lo_k { lo_k = sst_min_k[i] }
      if !found_src || sst_max_k[i] > hi_k { hi_k = sst_max_k[i] }
      found_src = true
    }
  }
  if !found_src { return OK }

  let mut picked_mask: u64 = 0u64
  let mut mlen: usize = 0usize
  for i in 0usize..hi {
    if sst_active[i] != 0u8 {
      if sst_level[i] == src_lvl ||
         (sst_level[i] == dst_lvl && sst_min_k[i] <= hi_k && sst_max_k[i] >= lo_k) {
        picked_mask = picked_mask | (1u64 << (i as u64))
        let next_n: i64 = sst_decode_all(sst_pool, sst_off[i], sst_doff[i], sst_ioff[i],
                                         mk, ms, mv, mt, mlen, mcap)
        if next_n < 0i64 { return ERR_CAPACITY }
        mlen = next_n as usize
      }
    }
  }

  if mlen <= mcap && mk.len >= mlen && ms.len >= mlen && mv.len >= mlen && mt.len >= mlen &&
     tk.len >= mlen && ts.len >= mlen && tv.len >= mlen && tt.len >= mlen {
    sort_entries(mk, ms, mv, mt, mlen, tk, ts, tv, tt)
  }

  // Deduplicate respecting oldest active snapshot
  let min_snap: u64 = oldest_snap_seq(snap_active, snap_seq, st[0usize])
  let mut out_n: usize = 0usize
  let mut i: usize = 0usize
  let mut tomb_dropped: u64 = 0u64
  while i < mlen && i < mcap {
    let cur_k: u64 = mk[i]
    let mut kept_base: bool = false
    while i < mlen && i < mcap && mk[i] == cur_k {
      let sq: u64 = ms[i]
      let kd: u8 = mt[i]
      if sq > min_snap {
        if out_n < mcap {
          tk[out_n] = mk[i]; ts[out_n] = sq; tv[out_n] = mv[i]; tt[out_n] = kd
          out_n = out_n + 1usize
        }
      } else if !kept_base {
        kept_base = true
        if drop_tomb && kd == KIND_DEL {
          tomb_dropped = tomb_dropped + 1u64
        } else if out_n < mcap {
          tk[out_n] = mk[i]; ts[out_n] = sq; tv[out_n] = mv[i]; tt[out_n] = kd
          out_n = out_n + 1usize
        }
      }
      i = i + 1usize
    }
  }
  st[8usize] = st[8usize] + tomb_dropped

  // Deactivate picked SSTables
  for s in 0usize..hi {
    if (picked_mask & (1u64 << (s as u64))) != 0u64 { sst_active[s] = 0u8 }
  }

  // Write sorted non-overlapping output SSTables at dst_lvl
  let mut pos: usize = 0usize
  while pos < out_n {
    let mut chunk: usize = out_n - pos
    if chunk > max_keys { chunk = max_keys }
    // Avoid splitting identical keys across two SSTables
    while pos + chunk < out_n && pos + chunk < mcap && tk[pos + chunk] == tk[pos + chunk - 1usize] {
      chunk = chunk + 1usize
    }
    if pos + chunk > tk.len || pos + chunk > ts.len || pos + chunk > tv.len || pos + chunk > tt.len {
      return ERR_CAPACITY
    }
    let rc: i32 = add_sst_from_slice(
      crc_tbl, dst_lvl, tk, ts, tv, tt, pos, chunk,
      sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_len,
      sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt
    )
    if rc != OK { return rc }
    pos = pos + chunk
  }
  // Tighten sst_hi
  let mut new_hi: usize = 0usize
  let scan_hi: usize = if (st[15usize] as usize) <= MAX_SSTS { st[15usize] as usize } else { MAX_SSTS }
  for s in 0usize..scan_hi {
    if sst_active[s] != 0u8 { new_hi = s + 1usize }
  }
  st[15usize] = new_hi as u64
  if src_lvl == 0u8 { st[6usize] = st[6usize] + 1u64 }
  else { st[7usize] = st[7usize] + 1u64 }
  OK
}

fn lsm_flush_mem(crc_tbl: &[u32],
                 mem_k: &mut [u64], mem_s: &mut [u64], mem_v: &mut [u64], mem_t: &mut [u8],
                 sst_pool: &mut [u8], st: &mut [u64],
                 snap_active: &[u8], snap_seq: &[u64],
                 sst_active: &mut [u8], sst_level: &mut [u8], sst_gen: &mut [u64],
                 sst_off: &mut [usize], sst_len: &mut [usize],
                 sst_min_k: &mut [u64], sst_max_k: &mut [u64], sst_cnt: &mut [usize],
                 sst_boff: &mut [usize], sst_bbits: &mut [usize],
                 sst_doff: &mut [usize], sst_ioff: &mut [usize], sst_icnt: &mut [usize],
                 mk: &mut [u64], ms: &mut [u64], mv: &mut [u64], mt: &mut [u8],
                 tk: &mut [u64], ts: &mut [u64], tv: &mut [u64], tt: &mut [u8], mcap: usize) -> i32
  requires crc_tbl.len() >= 1024usize && st.len() >= 16usize &&
           mem_k.len() >= MEM_CAP && mem_s.len() >= MEM_CAP && mem_v.len() >= MEM_CAP && mem_t.len() >= MEM_CAP &&
           snap_active.len() >= MAX_SNAPS && snap_seq.len() >= MAX_SNAPS &&
           sst_active.len() >= MAX_SSTS && sst_level.len() >= MAX_SSTS &&
           sst_gen.len() >= MAX_SSTS && sst_off.len() >= MAX_SSTS &&
           sst_len.len() >= MAX_SSTS && sst_min_k.len() >= MAX_SSTS &&
           sst_max_k.len() >= MAX_SSTS && sst_cnt.len() >= MAX_SSTS &&
           sst_boff.len() >= MAX_SSTS && sst_bbits.len() >= MAX_SSTS &&
           sst_doff.len() >= MAX_SSTS && sst_ioff.len() >= MAX_SSTS &&
           sst_icnt.len() >= MAX_SSTS &&
           mk.len() >= mcap && ms.len() >= mcap && mv.len() >= mcap && mt.len() >= mcap &&
           tk.len() >= mcap && ts.len() >= mcap && tv.len() >= mcap && tt.len() >= mcap
{
  let n: usize = st[1usize] as usize
  if n == 0usize { return OK }
  if n > mem_k.len || n > mem_s.len || n > mem_v.len || n > mem_t.len { return ERR_CAPACITY }
  let rc: i32 = add_sst_from_slice(
    crc_tbl, 0u8, mem_k, mem_s, mem_v, mem_t, 0usize, n,
    sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_len,
    sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt
  )
  if rc != OK { return rc }
  st[1usize] = 0u64
  st[5usize] = st[5usize] + 1u64

  if count_level(sst_active, sst_level, st[15usize] as usize, 0u8) >= L0_TRIGGER {
    let rc1: i32 = compact_levels(
      crc_tbl, 0u8, 1u8, L1_SST_MAX, false,
      sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len,
      sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, mcap
    )
    if rc1 != OK { return rc1 }
    if count_level(sst_active, sst_level, st[15usize] as usize, 1u8) >= L1_TRIGGER {
      let rc2: i32 = compact_levels(
        crc_tbl, 1u8, 2u8, L2_SST_MAX, true,
        sst_pool, st, snap_active, snap_seq,
        sst_active, sst_level, sst_gen, sst_off, sst_len,
        sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
        mk, ms, mv, mt, tk, ts, tv, tt, mcap
      )
      if rc2 != OK { return rc2 }
    }
  }
  OK
}

fn lsm_write(crc_tbl: &[u32], kind: u8, key: u64, val: u64,
             wal: &mut [u8],
             mem_k: &mut [u64], mem_s: &mut [u64], mem_v: &mut [u64], mem_t: &mut [u8],
             sst_pool: &mut [u8], st: &mut [u64],
             snap_active: &[u8], snap_seq: &[u64],
             sst_active: &mut [u8], sst_level: &mut [u8], sst_gen: &mut [u64],
             sst_off: &mut [usize], sst_len: &mut [usize],
             sst_min_k: &mut [u64], sst_max_k: &mut [u64], sst_cnt: &mut [usize],
             sst_boff: &mut [usize], sst_bbits: &mut [usize],
             sst_doff: &mut [usize], sst_ioff: &mut [usize], sst_icnt: &mut [usize],
             mk: &mut [u64], ms: &mut [u64], mv: &mut [u64], mt: &mut [u8],
             tk: &mut [u64], ts: &mut [u64], tv: &mut [u64], tt: &mut [u8], mcap: usize) -> i32
  requires crc_tbl.len() >= 1024usize && st.len() >= 16usize &&
           mem_k.len() >= MEM_CAP && mem_s.len() >= MEM_CAP && mem_v.len() >= MEM_CAP && mem_t.len() >= MEM_CAP &&
           snap_active.len() >= MAX_SNAPS && snap_seq.len() >= MAX_SNAPS &&
           sst_active.len() >= MAX_SSTS && sst_level.len() >= MAX_SSTS &&
           sst_gen.len() >= MAX_SSTS && sst_off.len() >= MAX_SSTS &&
           sst_len.len() >= MAX_SSTS && sst_min_k.len() >= MAX_SSTS &&
           sst_max_k.len() >= MAX_SSTS && sst_cnt.len() >= MAX_SSTS &&
           sst_boff.len() >= MAX_SSTS && sst_bbits.len() >= MAX_SSTS &&
           sst_doff.len() >= MAX_SSTS && sst_ioff.len() >= MAX_SSTS &&
           sst_icnt.len() >= MAX_SSTS &&
           mk.len() >= mcap && ms.len() >= mcap && mv.len() >= mcap && mt.len() >= mcap &&
           tk.len() >= mcap && ts.len() >= mcap && tv.len() >= mcap && tt.len() >= mcap
{
  let sq: u64 = st[0usize] + 1u64
  st[0usize] = sq
  if st[13usize] != 0u64 {
    let wrc: i32 = wal_append(crc_tbl, wal, st, kind, sq, key, val)
    if wrc != OK { return wrc }
  }
  let mrc: i32 = mem_insert(mem_k, mem_s, mem_v, mem_t, st, key, sq, val, kind)
  if mrc != OK { return mrc }
  if (st[1usize] as usize) >= MEM_FLUSH {
    return lsm_flush_mem(
      crc_tbl, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, mcap
    )
  }
  OK
}

fn lsm_get(mem_k: &[u64], mem_s: &[u64], mem_v: &[u64], mem_t: &[u8],
           sst_pool: &[u8], st: &mut [u64],
           sst_active: &[u8], sst_level: &[u8], sst_gen: &[u64],
           sst_off: &[usize], sst_min_k: &[u64], sst_max_k: &[u64],
           sst_boff: &[usize], sst_bbits: &[usize],
           sst_doff: &[usize], sst_ioff: &[usize], sst_icnt: &[usize],
           key: u64, snap_seq: u64, out_val: &mut [u64]) -> bool
  requires st.len() >= 16usize && out_val.len() >= 1usize &&
           mem_k.len() >= MEM_CAP && mem_s.len() >= MEM_CAP && mem_v.len() >= MEM_CAP && mem_t.len() >= MEM_CAP &&
           sst_active.len() >= MAX_SSTS && sst_level.len() >= MAX_SSTS && sst_gen.len() >= MAX_SSTS &&
           sst_off.len() >= MAX_SSTS && sst_min_k.len() >= MAX_SSTS && sst_max_k.len() >= MAX_SSTS &&
           sst_boff.len() >= MAX_SSTS && sst_bbits.len() >= MAX_SSTS &&
           sst_doff.len() >= MAX_SSTS && sst_ioff.len() >= MAX_SSTS && sst_icnt.len() >= MAX_SSTS
{
  let mlen: usize = st[1usize] as usize
  if mlen > 0usize && mlen <= mem_k.len && mlen <= mem_s.len && mlen <= mem_v.len && mlen <= mem_t.len {
    let mr: u8 = mem_get(mem_k, mem_s, mem_v, mem_t, mlen, key, snap_seq, out_val)
    if mr == KIND_PUT { return true }
    if mr == KIND_DEL { return false }
  }

  // Single pass over active slots [0..sst_hi): collect matching L0 bitmask, L1, and L2 candidates.
  let hi: usize = if (st[15usize] as usize) <= MAX_SSTS { st[15usize] as usize } else { MAX_SSTS }
  let mut l0_mask: u64 = 0u64
  let mut l0_n: usize = 0usize
  let mut l0_last: usize = MAX_SSTS
  let mut l1_hit: usize = MAX_SSTS
  let mut l2_hit: usize = MAX_SSTS
  for i in 0usize..hi {
    if sst_active[i] != 0u8 && key >= sst_min_k[i] && key <= sst_max_k[i] {
      let lv: u8 = sst_level[i]
      if lv == 0u8 {
        l0_mask = l0_mask | (1u64 << (i as u64))
        l0_n = l0_n + 1usize
        l0_last = i
      } else if lv == 1u8 {
        l1_hit = i
      } else {
        l2_hit = i
      }
    }
  }

  // Check matching L0 SSTables newest-first
  if l0_n == 1usize && l0_last < MAX_SSTS {
    let r0: u8 = sst_get(sst_pool, sst_off[l0_last], sst_boff[l0_last], sst_bbits[l0_last],
                         sst_doff[l0_last], sst_ioff[l0_last], sst_icnt[l0_last],
                         sst_min_k[l0_last], sst_max_k[l0_last], key, snap_seq, st, out_val)
    if r0 == KIND_PUT { return true }
    if r0 == KIND_DEL { return false }
  } else if l0_n > 1usize {
    let mut rem: u64 = l0_mask
    for step in 0usize..l0_n {
      let mut best_i: usize = MAX_SSTS
      let mut best_g: u64 = 0u64
      for i in 0usize..hi {
        if i < MAX_SSTS && (rem & (1u64 << (i as u64))) != 0u64 && sst_gen[i] > best_g {
          best_g = sst_gen[i]
          best_i = i
        }
      }
      if best_i < MAX_SSTS {
        rem = rem ^ (1u64 << (best_i as u64))
        let r0: u8 = sst_get(sst_pool, sst_off[best_i], sst_boff[best_i], sst_bbits[best_i],
                             sst_doff[best_i], sst_ioff[best_i], sst_icnt[best_i],
                             sst_min_k[best_i], sst_max_k[best_i], key, snap_seq, st, out_val)
        if r0 == KIND_PUT { return true }
        if r0 == KIND_DEL { return false }
      } else {
        break
      }
    }
  }

  if l1_hit < MAX_SSTS {
    let r1: u8 = sst_get(sst_pool, sst_off[l1_hit], sst_boff[l1_hit], sst_bbits[l1_hit],
                         sst_doff[l1_hit], sst_ioff[l1_hit], sst_icnt[l1_hit],
                         sst_min_k[l1_hit], sst_max_k[l1_hit], key, snap_seq, st, out_val)
    if r1 == KIND_PUT { return true }
    if r1 == KIND_DEL { return false }
  }

  if l2_hit < MAX_SSTS {
    let r2: u8 = sst_get(sst_pool, sst_off[l2_hit], sst_boff[l2_hit], sst_bbits[l2_hit],
                         sst_doff[l2_hit], sst_ioff[l2_hit], sst_icnt[l2_hit],
                         sst_min_k[l2_hit], sst_max_k[l2_hit], key, snap_seq, st, out_val)
    if r2 == KIND_PUT { return true }
    if r2 == KIND_DEL { return false }
  }
  false
}

fn lsm_range_scan(mem_k: &[u64], mem_s: &[u64], mem_v: &[u64], mem_t: &[u8],
                  sst_pool: &[u8], st: &[u64],
                  sst_active: &[u8], sst_off: &[usize], sst_min_k: &[u64], sst_max_k: &[u64],
                  sst_doff: &[usize], sst_ioff: &[usize],
                  mk: &mut [u64], ms: &mut [u64], mv: &mut [u64], mt: &mut [u8],
                  tk: &mut [u64], ts: &mut [u64], tv: &mut [u64], tt: &mut [u8], mcap: usize,
                  lo_k: u64, hi_k: u64, snap_seq: u64, dig_out: &mut [u64]) -> u64
  requires st.len() >= 16usize && dig_out.len() >= 1usize &&
           mem_k.len() >= MEM_CAP && mem_s.len() >= MEM_CAP && mem_v.len() >= MEM_CAP && mem_t.len() >= MEM_CAP &&
           sst_active.len() >= MAX_SSTS && sst_off.len() >= MAX_SSTS &&
           sst_min_k.len() >= MAX_SSTS && sst_max_k.len() >= MAX_SSTS &&
           sst_doff.len() >= MAX_SSTS && sst_ioff.len() >= MAX_SSTS &&
           mk.len() >= mcap && ms.len() >= mcap && mv.len() >= mcap && mt.len() >= mcap &&
           tk.len() >= mcap && ts.len() >= mcap && tv.len() >= mcap && tt.len() >= mcap
{
  let mut n: usize = 0usize
  let mlen: usize = st[1usize] as usize
  let mlim: usize = if mlen <= MEM_CAP { mlen } else { MEM_CAP }
  for i in 0usize..mlim {
    if mem_k[i] >= lo_k && mem_k[i] <= hi_k && mem_s[i] <= snap_seq && n < mcap {
      mk[n] = mem_k[i]; ms[n] = mem_s[i]; mv[n] = mem_v[i]; mt[n] = mem_t[i]
      n = n + 1usize
    }
  }
  let hi: usize = if (st[15usize] as usize) <= MAX_SSTS { st[15usize] as usize } else { MAX_SSTS }
  for s in 0usize..hi {
    if sst_active[s] != 0u8 && sst_min_k[s] <= hi_k && sst_max_k[s] >= lo_k {
      let mut pos: usize = sst_off[s] + sst_doff[s]
      let end_pos: usize = sst_off[s] + sst_ioff[s]
      if end_pos > sst_pool.len { continue }
      let mut cur_k: u64 = 0u64
      while pos < end_pos {
        let hdr: u8 = sst_pool[pos]; pos = pos + 1usize
        let shared: usize = ((hdr >> 4u8) & 15u8) as usize
        let unshared: usize = (hdr & 15u8) as usize
        if shared + unshared != 8usize || pos + unshared + 9usize > end_pos { break }
        let mut nk: u64 = if shared == 0usize { 0u64 } else if shared == 8usize { cur_k } else {
          let sh_k: u64 = ((8usize - shared) as u64) * 8u64
          (cur_k >> sh_k) << sh_k
        }
        for b in shared..8usize {
          let sh: u64 = ((7usize - b) as u64) * 8u64
          if pos < sst_pool.len { nk = nk | ((sst_pool[pos] as u64) << sh) }
          pos = pos + 1usize
        }
        cur_k = nk
        let kd: u8 = if pos < sst_pool.len { sst_pool[pos] } else { break }
        pos = pos + 1usize
        let sq: u64 = if sst_pool.len >= pos + 8usize { rd_u64_le(sst_pool, pos) } else { break }
        pos = pos + 8usize
        let mut vl: u64 = 0u64
        if kd == KIND_PUT {
          if pos + 8usize > end_pos { break }
          vl = if sst_pool.len >= pos + 8usize { rd_u64_le(sst_pool, pos) } else { break }
          pos = pos + 8usize
        }
        if cur_k > hi_k { break }
        if cur_k >= lo_k && sq <= snap_seq && n < mcap {
          mk[n] = cur_k; ms[n] = sq; mv[n] = vl; mt[n] = kd
          n = n + 1usize
        }
      }
    }
  }
  if n <= mcap && mk.len >= n && ms.len >= n && mv.len >= n && mt.len >= n &&
     tk.len >= n && ts.len >= n && tv.len >= n && tt.len >= n {
    sort_entries(mk, ms, mv, mt, n, tk, ts, tv, tt)
  }
  let mut h: u64 = FNV_OFFSET
  let mut cnt: u64 = 0u64
  let mut i: usize = 0usize
  while i < n && i < mcap {
    let k: u64 = mk[i]
    if mt[i] == KIND_PUT {
      h = fnv1a_u64(h, k)
      h = fnv1a_u64(h, mv[i])
      cnt = cnt + 1u64
    }
    while i < n && i < mcap && mk[i] == k { i = i + 1usize }
  }
  dig_out[0usize] = h
  cnt
}

fn lsm_init(st: &mut [u64], snap_active: &mut [u8], sst_active: &mut [u8], wal_on: bool) -> ()
  requires st.len() >= 16usize && snap_active.len() >= MAX_SNAPS && sst_active.len() >= MAX_SSTS
{
  for i in 0usize..16usize { st[i] = 0u64 }
  st[13usize] = if wal_on { 1u64 } else { 0u64 }
  for i in 0usize..MAX_SNAPS { snap_active[i] = 0u8 }
  for i in 0usize..MAX_SSTS { sst_active[i] = 0u8 }
}

// Crash recovery from WAL: replays valid records until EOF or torn tail.
// Returns count of recovered records (and sets st[ST_SEQ]).
fn lsm_recover_wal(crc_tbl: &[u32], wal_src: &[u8], flen: usize,
                   wal_dst: &mut [u8],
                   mem_k: &mut [u64], mem_s: &mut [u64], mem_v: &mut [u64], mem_t: &mut [u8],
                   sst_pool: &mut [u8], st: &mut [u64],
                   snap_active: &mut [u8], snap_seq: &mut [u64],
                   sst_active: &mut [u8], sst_level: &mut [u8], sst_gen: &mut [u64],
                   sst_off: &mut [usize], sst_len: &mut [usize],
                   sst_min_k: &mut [u64], sst_max_k: &mut [u64], sst_cnt: &mut [usize],
                   sst_boff: &mut [usize], sst_bbits: &mut [usize],
                   sst_doff: &mut [usize], sst_ioff: &mut [usize], sst_icnt: &mut [usize],
                   mk: &mut [u64], ms: &mut [u64], mv: &mut [u64], mt: &mut [u8],
                   tk: &mut [u64], ts: &mut [u64], tv: &mut [u64], tt: &mut [u8], mcap: usize) -> u64
  requires crc_tbl.len() >= 1024usize && wal_src.len() >= flen && st.len() >= 16usize &&
           mem_k.len() >= MEM_CAP && mem_s.len() >= MEM_CAP && mem_v.len() >= MEM_CAP && mem_t.len() >= MEM_CAP &&
           snap_active.len() >= MAX_SNAPS && snap_seq.len() >= MAX_SNAPS &&
           sst_active.len() >= MAX_SSTS && sst_level.len() >= MAX_SSTS &&
           sst_gen.len() >= MAX_SSTS && sst_off.len() >= MAX_SSTS &&
           sst_len.len() >= MAX_SSTS && sst_min_k.len() >= MAX_SSTS &&
           sst_max_k.len() >= MAX_SSTS && sst_cnt.len() >= MAX_SSTS &&
           sst_boff.len() >= MAX_SSTS && sst_bbits.len() >= MAX_SSTS &&
           sst_doff.len() >= MAX_SSTS && sst_ioff.len() >= MAX_SSTS &&
           sst_icnt.len() >= MAX_SSTS &&
           mk.len() >= mcap && ms.len() >= mcap && mv.len() >= mcap && mt.len() >= mcap &&
           tk.len() >= mcap && ts.len() >= mcap && tv.len() >= mcap && tt.len() >= mcap
{
  lsm_init(st, snap_active, sst_active, false)
  let mut off: usize = 0usize
  let mut prev_seq: u64 = 0u64
  let mut recovered: u64 = 0u64
  while off + WAL_REC_BYTES <= flen {
    if wal_src.len < off + WAL_REC_BYTES { break }
    let tag: u32 = if wal_src.len >= off + 4usize { rd_u32_le(wal_src, off) } else { break }
    if (tag & WAL_MAGIC_MASK) != WAL_MAGIC_BASE { break }
    let kind: u8 = ((tag >> 24u32) & 255u32) as u8
    if kind != KIND_PUT && kind != KIND_DEL { break }
    let off28: usize = off + 28usize
    let expect_crc: u32 = if wal_src.len >= off28 + 4usize { rd_u32_le(wal_src, off28) } else { break }
    let got_crc: u32 = if wal_src.len >= off + 28usize { crc32c_slice(crc_tbl, wal_src, off, 28usize) } else { break }
    if got_crc != expect_crc { break }
    let off4: usize = off + 4usize
    let off12: usize = off + 12usize
    let off20: usize = off + 20usize
    let sq: u64 = if wal_src.len >= off4 + 8usize { rd_u64_le(wal_src, off4) } else { break }
    let ky: u64 = if wal_src.len >= off12 + 8usize { rd_u64_le(wal_src, off12) } else { break }
    let vl: u64 = if wal_src.len >= off20 + 8usize { rd_u64_le(wal_src, off20) } else { break }
    if sq == 0u64 || sq <= prev_seq { break }
    prev_seq = sq
    st[0usize] = sq - 1u64
    let rc: i32 = lsm_write(
      crc_tbl, kind, ky, vl, wal_dst,
      mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, mcap
    )
    if rc != OK { break }
    recovered = recovered + 1u64
    off = off + WAL_REC_BYTES
  }
  st[13usize] = 1u64
  recovered
}

// ============================================================================
// 8. Demo Workload & 20-Case Selftest (Exact 3-Way Parity)
// ============================================================================

fn run_demo_engine(crc_tbl: &[u32], out_wal: &mut [u8], out_sst: &mut [u8], out_stats: &mut [u64]) -> i32
  requires crc_tbl.len() >= 1024usize && out_wal.len() >= WAL_CAP &&
           out_sst.len() >= 65536usize && out_stats.len() >= 12usize
{
  region dr {
    let mut mem_k = alloc<u64>(MEM_CAP) in dr
    let mut mem_s = alloc<u64>(MEM_CAP) in dr
    let mut mem_v = alloc<u64>(MEM_CAP) in dr
    let mut mem_t = alloc<u8>(MEM_CAP) in dr
    let mut sst_pool = alloc<u8>(SST_POOL_CAP) in dr
    let mut st = alloc<u64>(16usize) in dr
    let mut snap_active = alloc<u8>(MAX_SNAPS) in dr
    let mut snap_seq = alloc<u64>(MAX_SNAPS) in dr
    let mut sst_active = alloc<u8>(MAX_SSTS) in dr
    let mut sst_level = alloc<u8>(MAX_SSTS) in dr
    let mut sst_gen = alloc<u64>(MAX_SSTS) in dr
    let mut sst_off = alloc<usize>(MAX_SSTS) in dr
    let mut sst_len = alloc<usize>(MAX_SSTS) in dr
    let mut sst_min_k = alloc<u64>(MAX_SSTS) in dr
    let mut sst_max_k = alloc<u64>(MAX_SSTS) in dr
    let mut sst_cnt = alloc<usize>(MAX_SSTS) in dr
    let mut sst_boff = alloc<usize>(MAX_SSTS) in dr
    let mut sst_bbits = alloc<usize>(MAX_SSTS) in dr
    let mut sst_doff = alloc<usize>(MAX_SSTS) in dr
    let mut sst_ioff = alloc<usize>(MAX_SSTS) in dr
    let mut sst_icnt = alloc<usize>(MAX_SSTS) in dr
    let mut mk = alloc<u64>(MERGE_CAP) in dr
    let mut ms = alloc<u64>(MERGE_CAP) in dr
    let mut mv = alloc<u64>(MERGE_CAP) in dr
    let mut mt = alloc<u8>(MERGE_CAP) in dr
    let mut tk = alloc<u64>(MERGE_CAP) in dr
    let mut ts = alloc<u64>(MERGE_CAP) in dr
    let mut tv = alloc<u64>(MERGE_CAP) in dr
    let mut tt = alloc<u8>(MERGE_CAP) in dr
    let mut val_out = alloc<u64>(1usize) in dr
    let mut dig_out = alloc<u64>(1usize) in dr

    lsm_init(st, snap_active, sst_active, true)

    // Phase 1: Insert 1,800 clustered + hashed keys (triggers L0->L1->L2 compaction)
    for i in 0usize..1800usize {
      let k: u64 = 0x0001000000000000u64 + ((splitmix64((i as u64) + 101u64) & 0xFFFFu64) << 4u64) + ((i as u64) & 15u64)
      let v: u64 = (i as u64) * 13u64 + 7u64
      let rc: i32 = lsm_write(
        crc_tbl, KIND_PUT, k, v, out_wal,
        mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
        sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
        sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
        mk, ms, mv, mt, tk, ts, tv, tt, MERGE_CAP
      )
      if rc != OK { return rc }
    }

    // Open Snapshot S1 before overwrites and tombstones
    let s1: i32 = snap_open(st, snap_active, snap_seq)
    let s1_seq: u64 = snap_seq[s1 as usize]

    // Phase 2: Overwrite 300 keys + Delete 300 keys (tombstones) + Insert 400 new keys
    for i in 0usize..300usize {
      let k: u64 = 0x0001000000000000u64 + ((splitmix64((i as u64) + 101u64) & 0xFFFFu64) << 4u64) + ((i as u64) & 15u64)
      let rc: i32 = lsm_write(
        crc_tbl, KIND_PUT, k, (i as u64) * 99u64 + 3u64, out_wal,
        mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
        sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
        sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
        mk, ms, mv, mt, tk, ts, tv, tt, MERGE_CAP
      )
      if rc != OK { return rc }
    }
    for i in 300usize..600usize {
      let k: u64 = 0x0001000000000000u64 + ((splitmix64((i as u64) + 101u64) & 0xFFFFu64) << 4u64) + ((i as u64) & 15u64)
      let rc: i32 = lsm_write(
        crc_tbl, KIND_DEL, k, 0u64, out_wal,
        mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
        sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
        sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
        mk, ms, mv, mt, tk, ts, tv, tt, MERGE_CAP
      )
      if rc != OK { return rc }
    }
    for i in 1800usize..2200usize {
      let k: u64 = 0x0001000000000000u64 + ((splitmix64((i as u64) + 101u64) & 0xFFFFu64) << 4u64) + ((i as u64) & 15u64)
      let rc: i32 = lsm_write(
        crc_tbl, KIND_PUT, k, (i as u64) * 17u64 + 5u64, out_wal,
        mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
        sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
        sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
        mk, ms, mv, mt, tk, ts, tv, tt, MERGE_CAP
      )
      if rc != OK { return rc }
    }

    // Verify S1 snapshot reads see pre-overwrite & pre-delete values
    let mut h: u64 = FNV_OFFSET
    for i in 0usize..600usize {
      let k: u64 = 0x0001000000000000u64 + ((splitmix64((i as u64) + 101u64) & 0xFFFFu64) << 4u64) + ((i as u64) & 15u64)
      if lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen,
                 sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
                 k, s1_seq, val_out) {
        h = fnv1a_u64(h, val_out[0usize])
      }
    }

    // Close S1 and force flush + L0->L1 + L1->L2 compaction so tombstones are reclaimed
    snap_close(snap_active, s1)
    let _ = lsm_flush_mem(
      crc_tbl, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, MERGE_CAP
    )
    let _ = compact_levels(
      crc_tbl, 0u8, 1u8, L1_SST_MAX, false, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, MERGE_CAP
    )
    let _ = compact_levels(
      crc_tbl, 1u8, 2u8, L2_SST_MAX, true, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, MERGE_CAP
    )

    // Probe missing keys to exercise Bloom filter skips
    for i in 0usize..256usize {
      let mk_miss: u64 = 0x0001000000000000u64 + ((splitmix64((i as u64) + 999999u64) & 0xFFFFu64) << 4u64) + 15u64
      if lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen,
                 sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
                 mk_miss, st[0usize], val_out) {
        h = fnv1a_u64(h, val_out[0usize])
      }
    }

    // Sorted full range scan
    let sc: u64 = lsm_range_scan(
      mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_off, sst_min_k, sst_max_k,
      sst_doff, sst_ioff, mk, ms, mv, mt, tk, ts, tv, tt, MERGE_CAP, 0u64, U64_MAX, st[0usize], dig_out
    )
    h = fnv1a_u64(h, sc)
    h = fnv1a_u64(h, dig_out[0usize])

    // Export first active L2 SSTable into out_sst
    let mut sst_bytes: usize = 0usize
    for i in 0usize..MAX_SSTS {
      if sst_active[i] != 0u8 && sst_level[i] == 2u8 && sst_len[i] <= out_sst.len {
        copy_bytes(out_sst, 0usize, sst_pool, sst_off[i], sst_len[i])
        sst_bytes = sst_len[i]
        break
      }
    }

    out_stats[0usize] = h
    out_stats[1usize] = st[ST_SEQ]
    out_stats[2usize] = sc
    out_stats[3usize] = st[ST_WAL_LEN]
    out_stats[4usize] = sst_bytes as u64
    out_stats[5usize] = st[ST_FLUSHES]
    out_stats[6usize] = st[ST_COMP_L01]
    out_stats[7usize] = st[ST_COMP_L12]
    out_stats[8usize] = st[ST_TOMB_DROP]
    out_stats[9usize] = st[ST_BLOOM_CHK]
    out_stats[10usize] = st[ST_BLOOM_SKIP]
    out_stats[11usize] = st[ST_PREFIX_RAW] - st[ST_PREFIX_ENC]
    OK
  }
}

fn run_selftest(out_digest: &mut [u64]) -> i32
  requires out_digest.len() >= 1usize
{
  region sr {
    let mut crc_tbl = alloc<u32>(1024usize) in sr
    crc32c_init_table(crc_tbl)
    let mut passed: i32 = 0i32
    let mut h: u64 = FNV_OFFSET

    // 1. Official Castagnoli CRC-32C ("123456789" == 0xE3069283) & IEEE CRC-32 (0xCBF43926)
    let mut tv = alloc<u8>(16usize) in sr
    let _ = append_str(tv, 0usize, "123456789")
    let c32c: u32 = crc32c_slice(crc_tbl, tv, 0usize, 9usize)
    let c32i: u32 = crc32_ieee_slice(tv, 9usize)
    if c32c == 0xE3069283u32 && c32i == 0xCBF43926u32 { passed = passed + 1i32 }
    h = fnv1a_u64(h, (c32c as u64) ^ ((c32i as u64) << 32u64))

    let mut wal = alloc<u8>(WAL_CAP) in sr
    let mut mem_k = alloc<u64>(MEM_CAP) in sr
    let mut mem_s = alloc<u64>(MEM_CAP) in sr
    let mut mem_v = alloc<u64>(MEM_CAP) in sr
    let mut mem_t = alloc<u8>(MEM_CAP) in sr
    let mut sst_pool = alloc<u8>(SST_POOL_CAP) in sr
    let mut st = alloc<u64>(16usize) in sr
    let mut snap_active = alloc<u8>(MAX_SNAPS) in sr
    let mut snap_seq = alloc<u64>(MAX_SNAPS) in sr
    let mut sst_active = alloc<u8>(MAX_SSTS) in sr
    let mut sst_level = alloc<u8>(MAX_SSTS) in sr
    let mut sst_gen = alloc<u64>(MAX_SSTS) in sr
    let mut sst_off = alloc<usize>(MAX_SSTS) in sr
    let mut sst_len = alloc<usize>(MAX_SSTS) in sr
    let mut sst_min_k = alloc<u64>(MAX_SSTS) in sr
    let mut sst_max_k = alloc<u64>(MAX_SSTS) in sr
    let mut sst_cnt = alloc<usize>(MAX_SSTS) in sr
    let mut sst_boff = alloc<usize>(MAX_SSTS) in sr
    let mut sst_bbits = alloc<usize>(MAX_SSTS) in sr
    let mut sst_doff = alloc<usize>(MAX_SSTS) in sr
    let mut sst_ioff = alloc<usize>(MAX_SSTS) in sr
    let mut sst_icnt = alloc<usize>(MAX_SSTS) in sr
    let mut mk = alloc<u64>(MERGE_CAP) in sr
    let mut ms = alloc<u64>(MERGE_CAP) in sr
    let mut mv = alloc<u64>(MERGE_CAP) in sr
    let mut mt = alloc<u8>(MERGE_CAP) in sr
    let mut tk = alloc<u64>(MERGE_CAP) in sr
    let mut ts = alloc<u64>(MERGE_CAP) in sr
    let mut tv2 = alloc<u64>(MERGE_CAP) in sr
    let mut tt = alloc<u8>(MERGE_CAP) in sr
    let mut val_out = alloc<u64>(1usize) in sr
    let mut dig_out = alloc<u64>(1usize) in sr
    let mut wstats = alloc<u64>(4usize) in sr
    let mut sstats = alloc<u64>(5usize) in sr

    // 2. MemTable sorted insert, overwrite & binary search point lookup
    lsm_init(st, snap_active, sst_active, true)
    let _ = lsm_write(crc_tbl, KIND_PUT, 300u64, 30u64, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let _ = lsm_write(crc_tbl, KIND_PUT, 100u64, 10u64, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let _ = lsm_write(crc_tbl, KIND_PUT, 200u64, 20u64, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let _ = lsm_write(crc_tbl, KIND_PUT, 200u64, 22u64, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let ok2a: bool = lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, 200u64, st[0usize], val_out) && val_out[0usize] == 22u64
    let ok2b: bool = lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, 200u64, 3u64, val_out) && val_out[0usize] == 20u64
    if ok2a && ok2b && mem_k[0usize] == 100u64 && mem_k[3usize] == 300u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, 2u64)

    // 3. WAL strict verify + clean crash recovery
    let wlen3: usize = st[2usize] as usize
    let mut wal_copy = alloc<u8>(4096usize) in sr
    copy_bytes(wal_copy, 0usize, wal, 0usize, wlen3)
    if wlen3 <= wal_copy.len {
      let vrc3: i32 = verify_wal_strict(crc_tbl, wal_copy, wlen3, wstats)
      let rec3: u64 = lsm_recover_wal(crc_tbl, wal_copy, wlen3, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
      let ok3: bool = lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, 200u64, st[0usize], val_out) && val_out[0usize] == 22u64
      if vrc3 == OK && rec3 == 4u64 && ok3 { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, wstats[0usize])

    // 4. WAL torn-tail crash recovery (recovers first 3 valid records, stops at torn 4th)
    if wlen3 > 0usize && wlen3 <= wal_copy.len {
      wal_copy[wlen3 - 1usize] = wal_copy[wlen3 - 1usize] ^ 0xFFu8
      let rec4: u64 = lsm_recover_wal(crc_tbl, wal_copy, wlen3, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
      let ok4: bool = lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, 200u64, st[0usize], val_out) && val_out[0usize] == 20u64
      if rec4 == 3u64 && ok4 { passed = passed + 1i32 }
      h = fnv1a_u64(h, rec4)
    }

    // 5..12. Full Demo Engine (prefix compression, Bloom skips, L0->L1->L2 compaction,
    // tombstones + bottommost drop, MVCC snapshot isolation, sorted range scan)
    let mut demo_wal = alloc<u8>(WAL_CAP) in sr
    let mut demo_sst = alloc<u8>(65536usize) in sr
    let mut dstats = alloc<u64>(12usize) in sr
    let drc: i32 = run_demo_engine(crc_tbl, demo_wal, demo_sst, dstats)

    // 5. Prefix-compressed keys saved bytes + strict SSTable verification passes
    let sst_sz: usize = dstats[4usize] as usize
    if sst_sz <= demo_sst.len {
      let vss: i32 = verify_sst_strict(crc_tbl, demo_sst, sst_sz, sstats)
      if drc == OK && dstats[11usize] > 0u64 && vss == OK { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, dstats[11usize])

    // 6. Bloom filter skips missing keys (> 50% skip rate)
    if dstats[9usize] > 0u64 && dstats[10usize] * 2u64 >= dstats[9usize] { passed = passed + 1i32 }
    h = fnv1a_u64(h, dstats[10usize])

    // 7. MemTable -> L0 flushes occurred
    if dstats[5usize] >= 10u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, dstats[5usize])

    // 8. L0 -> L1 compaction occurred
    if dstats[6usize] >= 3u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, dstats[6usize])

    // 9. L1 -> L2 compaction + bottommost tombstone reclamation
    if dstats[7usize] >= 1u64 && dstats[8usize] >= 200u64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, dstats[8usize])

    // 10. Tombstone shadowing + overlapping L0 precedence
    lsm_init(st, snap_active, sst_active, false)
    for i in 0usize..130usize {
      let _ = lsm_write(crc_tbl, KIND_PUT, 1000u64 + (i as u64), (i as u64) + 1u64, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    }
    let _ = lsm_write(crc_tbl, KIND_DEL, 1005u64, 0u64, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let _ = lsm_write(crc_tbl, KIND_PUT, 1006u64, 999u64, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let _ = lsm_flush_mem(crc_tbl, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let f10a: bool = !lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, 1005u64, st[0usize], val_out)
    let f10b: bool = lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, 1006u64, st[0usize], val_out) && val_out[0usize] == 999u64
    if f10a && f10b { passed = passed + 1i32 }
    h = fnv1a_u64(h, 10u64)

    // 11. MVCC snapshot survives compaction & sees pre-delete / pre-overwrite values
    let sn11: i32 = snap_open(st, snap_active, snap_seq)
    let sq11: u64 = snap_seq[sn11 as usize]
    let _ = lsm_write(crc_tbl, KIND_DEL, 1006u64, 0u64, wal, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let _ = lsm_flush_mem(crc_tbl, mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let _ = compact_levels(crc_tbl, 0u8, 1u8, L1_SST_MAX, false, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let _ = compact_levels(crc_tbl, 1u8, 2u8, L2_SST_MAX, true, sst_pool, st, snap_active, snap_seq, sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP)
    let f11a: bool = lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, 1006u64, sq11, val_out) && val_out[0usize] == 999u64
    let f11b: bool = !lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen, sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt, 1006u64, st[0usize], val_out)
    snap_close(snap_active, sn11)
    if f11a && f11b { passed = passed + 1i32 }
    h = fnv1a_u64(h, 11u64)

    // 12. Sorted range-scan snapshot ([1000..1010]: 1005 & 1006 deleted in latest, 1006 visible in sq11)
    let sc12_old: u64 = lsm_range_scan(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_off, sst_min_k, sst_max_k, sst_doff, sst_ioff, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP, 1000u64, 1009u64, sq11, dig_out)
    let d12_old: u64 = dig_out[0usize]
    let sc12_new: u64 = lsm_range_scan(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_off, sst_min_k, sst_max_k, sst_doff, sst_ioff, mk, ms, mv, mt, tk, ts, tv2, tt, MERGE_CAP, 1000u64, 1009u64, st[0usize], dig_out)
    if sc12_old == 9u64 && sc12_new == 8u64 && d12_old != dig_out[0usize] { passed = passed + 1i32 }
    h = fnv1a_u64(h, d12_old ^ dig_out[0usize])

    // 13..20. Fail-Closed Rejections (WAL & SSTable corruption)
    let dwal_len: usize = dstats[3usize] as usize
    // 13. Corrupt WAL CRC-32C -> ERR_BAD_CRC32C
    let wb13: u8 = demo_wal[16usize]
    demo_wal[16usize] = wb13 ^ 0x40u8
    if demo_wal.len >= dwal_len {
      if verify_wal_strict(crc_tbl, demo_wal, dwal_len, wstats) == ERR_BAD_CRC32C { passed = passed + 1i32 }
    }
    demo_wal[16usize] = wb13
    h = fnv1a_u64(h, 13u64)

    // 14. Bad WAL magic -> ERR_BAD_MAGIC
    let wb14: u8 = demo_wal[0usize]
    demo_wal[0usize] = 0xFFu8
    if demo_wal.len >= dwal_len {
      if verify_wal_strict(crc_tbl, demo_wal, dwal_len, wstats) == ERR_BAD_MAGIC { passed = passed + 1i32 }
    }
    demo_wal[0usize] = wb14
    h = fnv1a_u64(h, 14u64)

    // 15. Truncated WAL -> ERR_TRUNCATED
    if dwal_len >= 5usize && demo_wal.len >= dwal_len - 5usize {
      if verify_wal_strict(crc_tbl, demo_wal, dwal_len - 5usize, wstats) == ERR_TRUNCATED { passed = passed + 1i32 }
    }
    h = fnv1a_u64(h, 15u64)

    // 16. Non-monotonic WAL seq with valid CRC -> ERR_BAD_SEQ
    let orig_sq16: u64 = rd_u64_le(demo_wal, 36usize)
    let orig_cr16: u32 = rd_u32_le(demo_wal, 60usize)
    wr_u64_le(demo_wal, 36usize, 1u64)
    wr_u32_le(demo_wal, 60usize, crc32c_slice(crc_tbl, demo_wal, 32usize, 28usize))
    if demo_wal.len >= dwal_len {
      if verify_wal_strict(crc_tbl, demo_wal, dwal_len, wstats) == ERR_BAD_SEQ { passed = passed + 1i32 }
    }
    wr_u64_le(demo_wal, 36usize, orig_sq16)
    wr_u32_le(demo_wal, 60usize, orig_cr16)
    h = fnv1a_u64(h, 16u64)

    // 17. Truncated SSTable -> ERR_TRUNCATED
    if verify_sst_strict(crc_tbl, demo_sst, 20usize, sstats) == ERR_TRUNCATED { passed = passed + 1i32 }
    h = fnv1a_u64(h, 17u64)

    // 18. Corrupt SSTable footer CRC-32C -> ERR_BAD_CRC32C
    let sb18: u8 = demo_sst[50usize]
    demo_sst[50usize] = sb18 ^ 0x80u8
    if demo_sst.len >= sst_sz {
      if verify_sst_strict(crc_tbl, demo_sst, sst_sz, sstats) == ERR_BAD_CRC32C { passed = passed + 1i32 }
    }
    demo_sst[50usize] = sb18
    h = fnv1a_u64(h, 18u64)

    // 19. Bad SSTable magic -> ERR_BAD_MAGIC
    let sb19: u8 = demo_sst[0usize]
    demo_sst[0usize] = 0x00u8
    if demo_sst.len >= sst_sz {
      if verify_sst_strict(crc_tbl, demo_sst, sst_sz, sstats) == ERR_BAD_MAGIC { passed = passed + 1i32 }
    }
    demo_sst[0usize] = sb19
    h = fnv1a_u64(h, 19u64)

    // 20. Out-of-order min_key with recomputed valid CRC-32C -> ERR_UNORDERED_KEYS
    let orig_min20: u64 = rd_u64_le(demo_sst, 16usize)
    let sst_m4: usize = if sst_sz >= 4usize { sst_sz - 4usize } else { 0usize }
    if sst_sz >= 4usize && sst_sz <= demo_sst.len && demo_sst.len >= sst_m4 + 4usize && demo_sst.len >= 0usize + sst_m4 {
      let orig_cr20: u32 = rd_u32_le(demo_sst, sst_m4)
      wr_u64_le(demo_sst, 16usize, orig_min20 + 1u64)
      wr_u32_le(demo_sst, sst_m4, crc32c_slice(crc_tbl, demo_sst, 0usize, sst_m4))
      if verify_sst_strict(crc_tbl, demo_sst, sst_sz, sstats) == ERR_UNORDERED_KEYS { passed = passed + 1i32 }
      wr_u64_le(demo_sst, 16usize, orig_min20)
      wr_u32_le(demo_sst, sst_m4, orig_cr20)
    }
    h = fnv1a_u64(h, dstats[0usize])

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 9. Multi-Shard LSM-Tree Benchmark (1c & 15c par for #tile)
// ============================================================================

fn run_bench_shard_ws(shard_idx: usize, ops_per_shard: usize, crc_tbl: &[u32],
                      wal: &mut [u8],
                      mem_k: &mut [u64], mem_s: &mut [u64], mem_v: &mut [u64], mem_t: &mut [u8],
                      sst_pool: &mut [u8], st: &mut [u64],
                      snap_active: &mut [u8], snap_seq: &mut [u64],
                      sst_active: &mut [u8], sst_level: &mut [u8], sst_gen: &mut [u64],
                      sst_off: &mut [usize], sst_len: &mut [usize],
                      sst_min_k: &mut [u64], sst_max_k: &mut [u64], sst_cnt: &mut [usize],
                      sst_boff: &mut [usize], sst_bbits: &mut [usize],
                      sst_doff: &mut [usize], sst_ioff: &mut [usize], sst_icnt: &mut [usize],
                      mk: &mut [u64], ms: &mut [u64], mv: &mut [u64], mt: &mut [u8],
                      tk: &mut [u64], ts: &mut [u64], tv: &mut [u64], tt: &mut [u8], mcap: usize,
                      val_out: &mut [u64], dig_out: &mut [u64]) -> u64
  requires crc_tbl.len() >= 1024usize && st.len() >= 16usize &&
           mem_k.len() >= MEM_CAP && mem_s.len() >= MEM_CAP && mem_v.len() >= MEM_CAP && mem_t.len() >= MEM_CAP &&
           snap_active.len() >= MAX_SNAPS && snap_seq.len() >= MAX_SNAPS &&
           sst_active.len() >= MAX_SSTS && sst_level.len() >= MAX_SSTS &&
           sst_gen.len() >= MAX_SSTS && sst_off.len() >= MAX_SSTS &&
           sst_len.len() >= MAX_SSTS && sst_min_k.len() >= MAX_SSTS &&
           sst_max_k.len() >= MAX_SSTS && sst_cnt.len() >= MAX_SSTS &&
           sst_boff.len() >= MAX_SSTS && sst_bbits.len() >= MAX_SSTS &&
           sst_doff.len() >= MAX_SSTS && sst_ioff.len() >= MAX_SSTS &&
           sst_icnt.len() >= MAX_SSTS &&
           mk.len() >= mcap && ms.len() >= mcap && mv.len() >= mcap && mt.len() >= mcap &&
           tk.len() >= mcap && ts.len() >= mcap && tv.len() >= mcap && tt.len() >= mcap &&
           val_out.len() >= 1usize && dig_out.len() >= 1usize
{
  let n_base: usize = if ops_per_shard >= 256usize { ops_per_shard } else { 256usize }
  let n_q: usize = n_base / 4usize
  let seed: u64 = ((shard_idx as u64) + 1u64) * 1000003u64
  let prefix: u64 = (((shard_idx as u64) + 1u64) << 40u64)

  lsm_init(st, snap_active, sst_active, true)

  // Phase 1: Base puts (WAL + MemTable + L0->L1->L2 compactions)
  for i in 0usize..n_base {
    let k: u64 = prefix | (splitmix64(seed + (i as u64)) & 0xFFFFFFFFFFu64)
    let _ = lsm_write(
      crc_tbl, KIND_PUT, k, (i as u64) + 1u64, wal,
      mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, mcap
    )
  }

  let s1: i32 = snap_open(st, snap_active, snap_seq)
  let s1_seq: u64 = if s1 >= 0i32 && (s1 as usize) < MAX_SNAPS { snap_seq[s1 as usize] } else { st[0usize] }

  // Phase 2: Overwrites + tombstones + new inserts while S1 is active
  for i in 0usize..n_q {
    let k: u64 = prefix | (splitmix64(seed + (i as u64)) & 0xFFFFFFFFFFu64)
    let _ = lsm_write(
      crc_tbl, KIND_PUT, k, (i as u64) * 7u64 + 2u64, wal,
      mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, mcap
    )
  }
  for i in n_q..(n_q * 2usize) {
    let k: u64 = prefix | (splitmix64(seed + (i as u64)) & 0xFFFFFFFFFFu64)
    let _ = lsm_write(
      crc_tbl, KIND_DEL, k, 0u64, wal,
      mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, mcap
    )
  }
  for i in n_base..(n_base + n_q) {
    let k: u64 = prefix | (splitmix64(seed + (i as u64)) & 0xFFFFFFFFFFu64)
    let _ = lsm_write(
      crc_tbl, KIND_PUT, k, (i as u64) + 3u64, wal,
      mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, mcap
    )
  }

  let mut h: u64 = fnv1a_u64(FNV_OFFSET, shard_idx as u64)
  // Point lookups on S1 snapshot
  for i in 0usize..n_q {
    let k: u64 = prefix | (splitmix64(seed + (i as u64)) & 0xFFFFFFFFFFu64)
    if lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen,
               sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
               k, s1_seq, val_out) {
      h = fnv1a_u64(h, val_out[0usize])
    }
  }
  snap_close(snap_active, s1)

  // Latest point lookups (hits + tombstones + missing Bloom probes)
  let cur_seq: u64 = st[0usize]
  for i in 0usize..n_base {
    let k: u64 = prefix | (splitmix64(seed + (i as u64)) & 0xFFFFFFFFFFu64)
    if lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen,
               sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
               k, cur_seq, val_out) {
      h = fnv1a_u64(h, val_out[0usize])
    }
  }
  for i in 0usize..n_q {
    let mk_miss: u64 = prefix | (splitmix64(seed + 777777u64 + (i as u64)) & 0xFFFFFFFFFFu64)
    if lsm_get(mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_level, sst_gen,
               sst_off, sst_min_k, sst_max_k, sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
               mk_miss, cur_seq, val_out) {
      h = fnv1a_u64(h, val_out[0usize])
    }
  }

  let sc: u64 = lsm_range_scan(
    mem_k, mem_s, mem_v, mem_t, sst_pool, st, sst_active, sst_off, sst_min_k, sst_max_k,
    sst_doff, sst_ioff, mk, ms, mv, mt, tk, ts, tv, tt, mcap, 0u64, U64_MAX, cur_seq, dig_out
  )
  h = fnv1a_u64(h, sc)
  h = fnv1a_u64(h, dig_out[0usize])
  h = fnv1a_u64(h, st[5usize])
  h = fnv1a_u64(h, st[6usize])
  h = fnv1a_u64(h, st[7usize])
  if h == 0u64 { 1u64 } else { h }
}

fn run_bench_shard(shard_idx: usize, ops_per_shard: usize, crc_tbl: &[u32]) -> u64
  requires crc_tbl.len() >= 1024usize
{
  let n_base: usize = if ops_per_shard >= 256usize { ops_per_shard } else { 256usize }
  let n_q: usize = n_base / 4usize
  let total_w: usize = n_base + n_q * 3usize
  let wal_cap: usize = total_w * WAL_REC_BYTES
  let sst_cap: usize = if n_base * 48usize > 65536usize { n_base * 48usize } else { 65536usize }
  let mcap: usize = total_w
  region sr {
    let mut st = alloc<u64>(16usize) in sr
    let mut snap_active = alloc<u8>(MAX_SNAPS) in sr
    let mut snap_seq = alloc<u64>(MAX_SNAPS) in sr
    let mut sst_active = alloc<u8>(MAX_SSTS) in sr
    let mut sst_level = alloc<u8>(MAX_SSTS) in sr
    let mut sst_gen = alloc<u64>(MAX_SSTS) in sr
    let mut sst_off = alloc<usize>(MAX_SSTS) in sr
    let mut sst_len = alloc<usize>(MAX_SSTS) in sr
    let mut sst_min_k = alloc<u64>(MAX_SSTS) in sr
    let mut sst_max_k = alloc<u64>(MAX_SSTS) in sr
    let mut sst_cnt = alloc<usize>(MAX_SSTS) in sr
    let mut sst_boff = alloc<usize>(MAX_SSTS) in sr
    let mut sst_bbits = alloc<usize>(MAX_SSTS) in sr
    let mut sst_doff = alloc<usize>(MAX_SSTS) in sr
    let mut sst_ioff = alloc<usize>(MAX_SSTS) in sr
    let mut sst_icnt = alloc<usize>(MAX_SSTS) in sr
    let mut mem_k = alloc<u64>(MEM_CAP) in sr
    let mut mem_s = alloc<u64>(MEM_CAP) in sr
    let mut mem_v = alloc<u64>(MEM_CAP) in sr
    let mut mem_t = alloc<u8>(MEM_CAP) in sr
    let mut mt = alloc<u8>(mcap) in sr
    let mut tt = alloc<u8>(mcap) in sr
    let mut val_out = alloc<u64>(1usize) in sr
    let mut dig_out = alloc<u64>(1usize) in sr
    let mut wal = alloc<u8>(wal_cap) in sr
    let mut sst_pool = alloc<u8>(sst_cap) in sr
    let mut mk = alloc<u64>(mcap) in sr
    let mut ms = alloc<u64>(mcap) in sr
    let mut mv = alloc<u64>(mcap) in sr
    let mut tk = alloc<u64>(mcap) in sr
    let mut ts = alloc<u64>(mcap) in sr
    let mut tv = alloc<u64>(mcap) in sr
    run_bench_shard_ws(
      shard_idx, ops_per_shard, crc_tbl, wal,
      mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
      sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
      sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
      mk, ms, mv, mt, tk, ts, tv, tt, mcap, val_out, dig_out
    )
  }
}

fn run_bench_seq(n_shards: usize, ops_per_shard: usize, crc_tbl: &[u32], s_dig: &mut [u64]) -> ()
  requires crc_tbl.len() >= 1024usize && s_dig.len() >= n_shards
{
  let n_base: usize = if ops_per_shard >= 256usize { ops_per_shard } else { 256usize }
  let n_q: usize = n_base / 4usize
  let total_w: usize = n_base + n_q * 3usize
  let wal_cap: usize = total_w * WAL_REC_BYTES
  let sst_cap: usize = if n_base * 48usize > 65536usize { n_base * 48usize } else { 65536usize }
  let mcap: usize = total_w
  region sr {
    let mut st = alloc<u64>(16usize) in sr
    let mut snap_active = alloc<u8>(MAX_SNAPS) in sr
    let mut snap_seq = alloc<u64>(MAX_SNAPS) in sr
    let mut sst_active = alloc<u8>(MAX_SSTS) in sr
    let mut sst_level = alloc<u8>(MAX_SSTS) in sr
    let mut sst_gen = alloc<u64>(MAX_SSTS) in sr
    let mut sst_off = alloc<usize>(MAX_SSTS) in sr
    let mut sst_len = alloc<usize>(MAX_SSTS) in sr
    let mut sst_min_k = alloc<u64>(MAX_SSTS) in sr
    let mut sst_max_k = alloc<u64>(MAX_SSTS) in sr
    let mut sst_cnt = alloc<usize>(MAX_SSTS) in sr
    let mut sst_boff = alloc<usize>(MAX_SSTS) in sr
    let mut sst_bbits = alloc<usize>(MAX_SSTS) in sr
    let mut sst_doff = alloc<usize>(MAX_SSTS) in sr
    let mut sst_ioff = alloc<usize>(MAX_SSTS) in sr
    let mut sst_icnt = alloc<usize>(MAX_SSTS) in sr
    let mut mem_k = alloc<u64>(MEM_CAP) in sr
    let mut mem_s = alloc<u64>(MEM_CAP) in sr
    let mut mem_v = alloc<u64>(MEM_CAP) in sr
    let mut mem_t = alloc<u8>(MEM_CAP) in sr
    let mut mt = alloc<u8>(mcap) in sr
    let mut tt = alloc<u8>(mcap) in sr
    let mut val_out = alloc<u64>(1usize) in sr
    let mut dig_out = alloc<u64>(1usize) in sr
    let mut wal = alloc<u8>(wal_cap) in sr
    let mut sst_pool = alloc<u8>(sst_cap) in sr
    let mut mk = alloc<u64>(mcap) in sr
    let mut ms = alloc<u64>(mcap) in sr
    let mut mv = alloc<u64>(mcap) in sr
    let mut tk = alloc<u64>(mcap) in sr
    let mut ts = alloc<u64>(mcap) in sr
    let mut tv = alloc<u64>(mcap) in sr
    for s in 0usize..n_shards {
      s_dig[s] = run_bench_shard_ws(
        s, ops_per_shard, crc_tbl, wal,
        mem_k, mem_s, mem_v, mem_t, sst_pool, st, snap_active, snap_seq,
        sst_active, sst_level, sst_gen, sst_off, sst_len, sst_min_k, sst_max_k, sst_cnt,
        sst_boff, sst_bbits, sst_doff, sst_ioff, sst_icnt,
        mk, ms, mv, mt, tk, ts, tv, tt, mcap, val_out, dig_out
      )
    }
  }
}

#tile(60)
fn run_bench_par(n_shards: usize, ops_per_shard: usize, jobs: usize,
                 crc_tbl: &[u32], s_dig: &mut [u64]) -> ()
  requires s_dig.len() >= n_shards && crc_tbl.len() >= 1024usize
{
  let _ = jobs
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
    let p: usize = pos[0usize]
    if p < out.len {
      out[p] = (acc[0usize] & 255u64) as u8
      pos[0usize] = p + 1usize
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

fn crc32_ieee_range(buf: &[u8], off: usize, len: usize) -> u32 {
  let mut c: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    if off + i < buf.len {
      c = c ^ (buf[off + i] as u32)
      for b in 0usize..8usize {
        if (c & 1u32) != 0u32 {
          c = 0xEDB88320u32 ^ (c >> 1u32)
        } else {
          c = c >> 1u32
        }
      }
    }
  }
  c ^ 0xFFFFFFFFu32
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

    if out.len < 64usize { return -1i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    if out.len >= p + 4usize { wr_u32_be(out, p, 13u32) }; p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    if out.len >= p + 4usize { wr_u32_be(out, p, w as u32) }; p = p + 4usize
    if out.len >= p + 4usize { wr_u32_be(out, p, h as u32) }; p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = crc32_ieee_range(out, ihdr_s, p - ihdr_s)
    if out.len >= p + 4usize { wr_u32_be(out, p, ihdr_crc) }; p = p + 4usize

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
    if out.len < p + 24usize { return -1i64 }
    if out.len >= p + 4usize { wr_u32_be(out, p, adler) }; p = p + 4usize
    if out.len >= idat_len_pos + 4usize { wr_u32_be(out, idat_len_pos, (p - zlib_s) as u32) }
    let idat_crc: u32 = crc32_ieee_range(out, idat_crc_s, p - idat_crc_s)
    if out.len >= p + 4usize { wr_u32_be(out, p, idat_crc) }; p = p + 4usize

    if out.len >= p + 4usize { wr_u32_be(out, p, 0u32) }; p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let iend_crc: u32 = crc32_ieee_range(out, iend_s, 4usize)
    if out.len >= p + 4usize { wr_u32_be(out, p, iend_crc) }; p = p + 4usize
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

fn glyph_row(c: u8, row: usize) -> u8
  requires row < 7usize
{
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
  if ch == 37u8 { let g = [25u8,26u8,2u8,4u8,8u8,11u8,19u8]; return g[row] }
  if ch == 38u8 { let g = [12u8,18u8,20u8,8u8,21u8,18u8,13u8]; return g[row] }
  0u8
}

fn draw_text_bytes(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, sc: usize, col: u32, txt: &[u8], len: usize) -> () {
  for i in 0usize..len {
    let c: u8 = txt[i]
    let cx: usize = x0 + i * 6usize * sc
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(c, row)
      for bit in 0usize..5usize {
        if ((bits >> ((4usize - bit) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, cx + bit * sc, y0 + row * sc, sc, sc, col)
        }
      }
    }
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, sc: usize, col: u32, s: str) -> () {
  for i in 0usize..s.len() {
    let c: u8 = str_byte(s, i)
    let cx: usize = x0 + i * 6usize * sc
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(c, row)
      for bit in 0usize..5usize {
        if ((bits >> ((4usize - bit) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, cx + bit * sc, y0 + row * sc, sc, sc, col)
        }
      }
    }
  }
}

fn render_rocks_lsm_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region gr {
    let mut crc_tbl = alloc<u32>(1024usize) in gr
    crc32c_init_table(crc_tbl)
    let mut dwal = alloc<u8>(WAL_CAP) in gr
    let mut dsst = alloc<u8>(65536usize) in gr
    let mut dstats = alloc<u64>(12usize) in gr
    let _ = run_demo_engine(crc_tbl, dwal, dsst, dstats)

    let mut rgba = alloc<u8>(w * h * 4usize) in gr
    // palette: #070913 bg, #0d1226 card, #2563eb blue, #38bdf8 sky,
    // #7c3aed violet, #a855f7 purple, #22d3ee cyan
    let c_bg: u32 = 0x070913u32
    let c_card: u32 = 0x0E1328u32
    let c_card2: u32 = 0x131A36u32
    let c_blue: u32 = 0x2563EBu32
    let c_sky: u32 = 0x38BDF8u32
    let c_violet: u32 = 0x7C3AEDu32
    let c_purple: u32 = 0xA855F7u32
    let c_cyan: u32 = 0x22D3EEu32
    let c_white: u32 = 0xF1F5F9u32
    let c_muted: u32 = 0x94A3B8u32

    fill_rect(rgba, w, h, 0usize, 0usize, w, h, c_bg)
    // Subtle quantum grid lines
    for gx in 0usize..16usize { fill_rect(rgba, w, h, gx * 100usize, 0usize, 1usize, h, 0x0D142Cu32) }
    for gy in 0usize..9usize { fill_rect(rgba, w, h, 0usize, gy * 100usize, w, 1usize, 0x0D142Cu32) }

    // Top Header Banner
    draw_box(rgba, w, h, 36usize, 24usize, 1528usize, 96usize, 2usize, c_card, c_violet)
    fill_rect(rgba, w, h, 36usize, 24usize, 12usize, 96usize, c_cyan)
    draw_text(rgba, w, h, 68usize, 42usize, 4usize, c_white, "PHASE ROCKS LSM")
    draw_text(rgba, w, h, 68usize, 84usize, 2usize, c_sky, "PURE-PHASE ZERO-UNSAFE ROCKSDB-STYLE LEVELED LSM-TREE STORAGE ENGINE")
    draw_box(rgba, w, h, 1180usize, 42usize, 360usize, 58usize, 2usize, c_card2, c_cyan)
    draw_text(rgba, w, h, 1200usize, 54usize, 2usize, c_cyan, "0 UNSAFE | 0 UNPROVEN")
    draw_text(rgba, w, h, 1200usize, 76usize, 2usize, c_purple, "CRC-32C + BLOOM + L0-L1-L2")

    // Left Panel: Write Path & Leveled Compaction Pipeline
    draw_box(rgba, w, h, 36usize, 140usize, 820usize, 520usize, 2usize, c_card, c_blue)
    draw_text(rgba, w, h, 60usize, 160usize, 3usize, c_cyan, "WRITE PATH & LEVELED COMPACTION")

    // WAL + MemTable boxes
    draw_box(rgba, w, h, 64usize, 210usize, 340usize, 92usize, 2usize, c_card2, c_purple)
    draw_text(rgba, w, h, 82usize, 224usize, 2usize, c_purple, "WAL (CRC-32C 32B/REC)")
    draw_text(rgba, w, h, 82usize, 250usize, 2usize, c_white, "CRASH RECOVERY + STRICT")
    draw_text(rgba, w, h, 82usize, 274usize, 2usize, c_muted, "CASTAGNOLI 0X82F63B78")

    draw_box(rgba, w, h, 476usize, 210usize, 352usize, 92usize, 2usize, c_card2, c_cyan)
    draw_text(rgba, w, h, 494usize, 224usize, 2usize, c_cyan, "MEMTABLE (SORTED SOA)")
    draw_text(rgba, w, h, 494usize, 250usize, 2usize, c_white, "KEY ASC / SEQ DESC MVCC")
    draw_text(rgba, w, h, 494usize, 274usize, 2usize, c_muted, "FLUSH AT 128 ENTRIES")

    draw_arrow_right(rgba, w, h, 408usize, 472usize, 256usize, c_sky)

    // L0 SSTables (Overlapping)
    draw_arrow_down(rgba, w, h, 650usize, 306usize, 344usize, c_cyan)
    draw_box(rgba, w, h, 64usize, 348usize, 764usize, 82usize, 2usize, c_card2, c_sky)
    draw_text(rgba, w, h, 82usize, 362usize, 2usize, c_sky, "L0 IMMUTABLE SSTABLES (OVERLAPPING, NEWEST-FIRST)")
    for b in 0usize..4usize {
      draw_box(rgba, w, h, 82usize + b * 182usize, 388usize, 166usize, 30usize, 2usize, 0x162447u32, c_blue)
      draw_text(rgba, w, h, 96usize + b * 182usize, 396usize, 2usize, c_white, "L0 SST + BF")
    }

    // L1 SSTables (Non-Overlapping)
    draw_arrow_down(rgba, w, h, 446usize, 434usize, 466usize, c_purple)
    draw_box(rgba, w, h, 64usize, 470usize, 764usize, 82usize, 2usize, c_card2, c_violet)
    draw_text(rgba, w, h, 82usize, 484usize, 2usize, c_purple, "L1 LEVELED SSTABLES (NON-OVERLAPPING, KEEP TOMBSTONES)")
    for b in 0usize..4usize {
      draw_box(rgba, w, h, 82usize + b * 182usize, 510usize, 166usize, 30usize, 2usize, 0x1D1B4Bu32, c_violet)
      draw_text(rgba, w, h, 96usize + b * 182usize, 518usize, 2usize, c_white, "L1 PART")
    }

    // L2 SSTables (Bottommost, Tombstone Reclamation)
    draw_arrow_down(rgba, w, h, 446usize, 556usize, 584usize, c_cyan)
    draw_box(rgba, w, h, 64usize, 588usize, 764usize, 56usize, 2usize, c_card2, c_cyan)
    draw_text(rgba, w, h, 82usize, 608usize, 2usize, c_cyan, "L2 BOTTOMMOST SSTABLES (TOMBSTONE RECLAMATION + PREFIX KEYS)")

    // Right Top Panel: SSTable Binary Layout & Bloom Filter
    draw_box(rgba, w, h, 880usize, 140usize, 684usize, 250usize, 2usize, c_card, c_purple)
    draw_text(rgba, w, h, 904usize, 160usize, 3usize, c_purple, "SSTABLE (.PSST) LAYOUT")
    draw_box(rgba, w, h, 904usize, 206usize, 118usize, 68usize, 2usize, c_card2, c_cyan)
    draw_text(rgba, w, h, 916usize, 222usize, 2usize, c_cyan, "HEADER")
    draw_text(rgba, w, h, 924usize, 246usize, 2usize, c_muted, "48B")
    draw_box(rgba, w, h, 1028usize, 206usize, 144usize, 68usize, 2usize, c_card2, c_sky)
    draw_text(rgba, w, h, 1044usize, 222usize, 2usize, c_sky, "BLOOM")
    draw_text(rgba, w, h, 1040usize, 246usize, 2usize, c_muted, "K=7 10B/K")
    draw_box(rgba, w, h, 1178usize, 206usize, 196usize, 68usize, 2usize, c_card2, c_violet)
    draw_text(rgba, w, h, 1192usize, 222usize, 2usize, c_purple, "PREFIX DATA")
    draw_text(rgba, w, h, 1192usize, 246usize, 2usize, c_muted, "RESTART=16")
    draw_box(rgba, w, h, 1380usize, 206usize, 160usize, 68usize, 2usize, c_card2, c_blue)
    draw_text(rgba, w, h, 1392usize, 222usize, 2usize, c_white, "IDX + CRC")
    draw_text(rgba, w, h, 1392usize, 246usize, 2usize, c_muted, "CRC-32C")

    // Bloom Filter Bitset Visualization (deterministic from demo_sst)
    draw_text(rgba, w, h, 904usize, 294usize, 2usize, c_sky, "LIVE L2 BLOOM FILTER BITMAP (FIRST 256 BITS):")
    for bit in 0usize..256usize {
      let by: u8 = dsst[SST_HDR_BYTES + (bit >> 3usize)]
      let on: bool = ((by >> ((bit & 7usize) as u8)) & 1u8) != 0u8
      let bx: usize = 904usize + (bit % 64usize) * 10usize
      let byp: usize = 320usize + (bit / 64usize) * 14usize
      fill_rect(rgba, w, h, bx, byp, 8usize, 10usize, if on { c_cyan } else { 0x1A2240u32 })
    }

    // Right Bottom Panel: Live Demo Telemetry
    draw_box(rgba, w, h, 880usize, 410usize, 684usize, 250usize, 2usize, c_card, c_cyan)
    draw_text(rgba, w, h, 904usize, 430usize, 3usize, c_cyan, "LIVE DEMO TELEMETRY")
    let mut tb = alloc<u8>(128usize) in gr
    let mut p: usize = append_str(tb, 0usize, "SEQ=")
    p = append_u64_dec(tb, p, dstats[1usize])
    p = append_str(tb, p, "  LIVE KEYS=")
    p = append_u64_dec(tb, p, dstats[2usize])
    draw_text_bytes(rgba, w, h, 904usize, 476usize, 2usize, c_white, tb, p)

    p = append_str(tb, 0usize, "FLUSHES=")
    p = append_u64_dec(tb, p, dstats[5usize])
    p = append_str(tb, p, "  L0->L1=")
    p = append_u64_dec(tb, p, dstats[6usize])
    p = append_str(tb, p, "  L1->L2=")
    p = append_u64_dec(tb, p, dstats[7usize])
    draw_text_bytes(rgba, w, h, 904usize, 508usize, 2usize, c_sky, tb, p)

    p = append_str(tb, 0usize, "TOMBSTONES DROPPED=")
    p = append_u64_dec(tb, p, dstats[8usize])
    draw_text_bytes(rgba, w, h, 904usize, 540usize, 2usize, c_purple, tb, p)

    p = append_str(tb, 0usize, "BLOOM SKIPS=")
    p = append_u64_dec(tb, p, dstats[10usize])
    p = append_str(tb, p, "/")
    p = append_u64_dec(tb, p, dstats[9usize])
    draw_text_bytes(rgba, w, h, 904usize, 572usize, 2usize, c_cyan, tb, p)

    p = append_str(tb, 0usize, "PREFIX BYTES SAVED=")
    p = append_u64_dec(tb, p, dstats[11usize])
    p = append_str(tb, p, "  DIGEST=")
    p = append_hex_u64(tb, p, dstats[0usize])
    draw_text_bytes(rgba, w, h, 904usize, 604usize, 2usize, c_white, tb, p)

    // Bottom Bar: Verification & Parity Badges
    draw_box(rgba, w, h, 36usize, 682usize, 1528usize, 192usize, 2usize, c_card, c_violet)
    draw_text(rgba, w, h, 64usize, 704usize, 3usize, c_white, "VERIFICATION, SNAPSHOTS & 3-WAY PARITY")

    draw_box(rgba, w, h, 64usize, 750usize, 354usize, 100usize, 2usize, c_card2, c_cyan)
    draw_text(rgba, w, h, 84usize, 770usize, 2usize, c_cyan, "MVCC SNAPSHOTS")
    draw_text(rgba, w, h, 84usize, 800usize, 2usize, c_white, "POINT GET + RANGE SCAN")
    draw_text(rgba, w, h, 84usize, 824usize, 2usize, c_muted, "ISOLATED ACROSS COMPACT")

    draw_box(rgba, w, h, 438usize, 750usize, 354usize, 100usize, 2usize, c_card2, c_sky)
    draw_text(rgba, w, h, 458usize, 770usize, 2usize, c_sky, "FAIL-CLOSED")
    draw_text(rgba, w, h, 458usize, 800usize, 2usize, c_white, "WAL CRC + SST TRUNCATE")
    draw_text(rgba, w, h, 458usize, 824usize, 2usize, c_muted, "RC=1/2, STDOUT=0B")

    draw_box(rgba, w, h, 812usize, 750usize, 354usize, 100usize, 2usize, c_card2, c_purple)
    draw_text(rgba, w, h, 832usize, 770usize, 2usize, c_purple, "3-WAY EXACT DIGEST")
    draw_text(rgba, w, h, 832usize, 800usize, 2usize, c_white, "PHASE == C++20 == PY3")
    draw_text(rgba, w, h, 832usize, 824usize, 2usize, c_muted, "1C & 15C PAR FOR GCD")

    draw_box(rgba, w, h, 1186usize, 750usize, 354usize, 100usize, 2usize, c_card2, c_blue)
    draw_text(rgba, w, h, 1206usize, 770usize, 2usize, c_cyan, "PHASE QUANTUM NATIVE")
    draw_text(rgba, w, h, 1206usize, 800usize, 2usize, c_white, "ARM64 < 250 KIB STRIP")
    draw_text(rgba, w, h, 1206usize, 824usize, 2usize, c_muted, "LIBSYSTEM.B.DYLIB ONLY")

    let mut png = alloc<u8>(2097152usize) in gr
    let plen_out: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if plen_out <= 0i64 { return false }
    write_file_all(path, plen, png, plen_out as usize)
  }
}

// ============================================================================
// 11. CLI Entrypoint (NO_COLOR, --no-color, Fail-Closed rc=1/2)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region hr {
    let mut b = alloc<u8>(512usize) in hr
    let mut p: usize = append_str(b, 0usize, "phase_rocks_lsm - Pure-Phase RocksDB-Style Leveled LSM-Tree Engine")
    emit_ansi_line(no_color, "[38;2;34;211;238m", b, p)
    p = append_str(b, 0usize, "Usage: phase_rocks_lsm [--no-color] <command> [options]")
    emit_ansi_line(no_color, "[38;2;56;189;248m", b, p)
    p = append_str(b, 0usize, "  selftest                                  Run the 20 built-in tests")
    emit_ansi_line(no_color, "[38;2;168;85;247m", b, p)
    p = append_str(b, 0usize, "  demo [--dump-wal P] [--dump-sst P]        Run demo + optional .pwal/.psst dump")
    emit_ansi_line(no_color, "[38;2;168;85;247m", b, p)
    p = append_str(b, 0usize, "  verify-wal <path>                         Strict fail-closed WAL verifier")
    emit_ansi_line(no_color, "[38;2;168;85;247m", b, p)
    p = append_str(b, 0usize, "  verify-sst <path>                         Strict fail-closed SSTable verifier")
    emit_ansi_line(no_color, "[38;2;168;85;247m", b, p)
    p = append_str(b, 0usize, "  render-png <path>                         Render 1600x900 Phase Quantum PNG")
    emit_ansi_line(no_color, "[38;2;168;85;247m", b, p)
    p = append_str(b, 0usize, "  bench [--shards N] [--ops N] [--jobs N]   Multi-shard 1c/15c LSM benchmark")
    emit_ansi_line(no_color, "[38;2;168;85;247m", b, p)
  }
}

fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count()
    let mut no_color: bool = env_no_color()
    for i in 1usize..n_args {
      if arg_is(i, "--no-color") { no_color = true }
    }
    let mut cmd_idx: usize = 1usize
    while cmd_idx < n_args && arg_is(cmd_idx, "--no-color") {
      cmd_idx = cmd_idx + 1usize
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
        emit_err_msg(ERR_CORRUPT_SST, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 20/20 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "demo") {
      let mut wal_i: usize = 0usize
      let mut sst_i: usize = 0usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump-wal") && i + 1usize < n_args { wal_i = i + 1usize; i = i + 2usize }
        else if arg_is(i, "--dump-sst") && i + 1usize < n_args { sst_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32 }
      }
      let mut crc_tbl = alloc<u32>(1024usize) in mr
      crc32c_init_table(crc_tbl)
      let mut dwal = alloc<u8>(WAL_CAP) in mr
      let mut dsst = alloc<u8>(65536usize) in mr
      let mut dstats = alloc<u64>(12usize) in mr
      let rc: i32 = run_demo_engine(crc_tbl, dwal, dsst, dstats)
      if rc != OK { emit_err_msg(rc, "demo failed"); return 1i32 }
      if wal_i > 0usize {
        let pl: usize = arg_get(wal_i, pbuf)
        if !write_file_all(pbuf, pl, dwal, dstats[3usize] as usize) {
          emit_err_msg(ERR_IO, "cannot write .pwal file"); return 1i32
        }
      }
      if sst_i > 0usize {
        let pl: usize = arg_get(sst_i, pbuf)
        if !write_file_all(pbuf, pl, dsst, dstats[4usize] as usize) {
          emit_err_msg(ERR_IO, "cannot write .psst file"); return 1i32
        }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS seq=")
      p = append_u64_dec(ob, p, dstats[1usize])
      p = append_str(ob, p, " live=")
      p = append_u64_dec(ob, p, dstats[2usize])
      p = append_str(ob, p, " flushes=")
      p = append_u64_dec(ob, p, dstats[5usize])
      p = append_str(ob, p, " comp_l01=")
      p = append_u64_dec(ob, p, dstats[6usize])
      p = append_str(ob, p, " comp_l12=")
      p = append_u64_dec(ob, p, dstats[7usize])
      p = append_str(ob, p, " tomb_drop=")
      p = append_u64_dec(ob, p, dstats[8usize])
      p = append_str(ob, p, " bloom_skip=")
      p = append_u64_dec(ob, p, dstats[10usize])
      p = append_str(ob, p, "/")
      p = append_u64_dec(ob, p, dstats[9usize])
      p = append_str(ob, p, " wal_bytes=")
      p = append_u64_dec(ob, p, dstats[3usize])
      p = append_str(ob, p, " sst_bytes=")
      p = append_u64_dec(ob, p, dstats[4usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, dstats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "verify-wal") {
      let mut path_i: usize = 0usize
      for i in (cmd_idx + 1usize)..n_args {
        if arg_is(i, "--no-color") { continue }
        if path_i == 0usize {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 { emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32 }
          path_i = i
        } else { emit_err_msg(ERR_BAD_ARG, "unexpected argument"); return 2i32 }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_ARG, "missing .pwal path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      let mut raw = alloc<u8>(WAL_CAP) in mr
      let fsz: i64 = read_file_all(pbuf, pl, raw, WAL_CAP)
      if fsz < 0i64 { emit_err_msg(ERR_IO, "cannot read .pwal file"); return 1i32 }
      let mut crc_tbl = alloc<u32>(1024usize) in mr
      crc32c_init_table(crc_tbl)
      let mut wstats = alloc<u64>(4usize) in mr
      let fsz_u: usize = fsz as usize
      if fsz_u > raw.len { emit_err_msg(ERR_IO, "WAL file too large"); return 1i32 }
      let rc: i32 = verify_wal_strict(crc_tbl, raw, fsz_u, wstats)
      if rc != OK { emit_err_msg(rc, "WAL rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-wal OK records=")
      p = append_u64_dec(ob, p, wstats[1usize])
      p = append_str(ob, p, " max_seq=")
      p = append_u64_dec(ob, p, wstats[2usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, wstats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "verify-sst") {
      let mut path_i: usize = 0usize
      for i in (cmd_idx + 1usize)..n_args {
        if arg_is(i, "--no-color") { continue }
        if path_i == 0usize {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 { emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32 }
          path_i = i
        } else { emit_err_msg(ERR_BAD_ARG, "unexpected argument"); return 2i32 }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_ARG, "missing .psst path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      let mut raw = alloc<u8>(SST_POOL_CAP) in mr
      let fsz: i64 = read_file_all(pbuf, pl, raw, SST_POOL_CAP)
      if fsz < 0i64 { emit_err_msg(ERR_IO, "cannot read .psst file"); return 1i32 }
      let mut crc_tbl = alloc<u32>(1024usize) in mr
      crc32c_init_table(crc_tbl)
      let mut sstats = alloc<u64>(5usize) in mr
      let fsz_u: usize = fsz as usize
      if fsz_u > raw.len { emit_err_msg(ERR_IO, "SSTable file too large"); return 1i32 }
      let rc: i32 = verify_sst_strict(crc_tbl, raw, fsz_u, sstats)
      if rc != OK { emit_err_msg(rc, "SSTable rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-sst OK level=")
      p = append_u64_dec(ob, p, sstats[1usize])
      p = append_str(ob, p, " entries=")
      p = append_u64_dec(ob, p, sstats[2usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, sstats[0usize])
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
        } else { emit_err_msg(ERR_BAD_ARG, "unexpected argument"); return 2i32 }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_ARG, "missing PNG path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      if !render_rocks_lsm_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "bench") {
      let mut n_shards: usize = 60usize
      let mut ops_per_shard: usize = 1600usize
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
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] < 256u64 || v[0usize] > 3200u64 {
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
      let mut crc_tbl = alloc<u32>(1024usize) in mr
      crc32c_init_table(crc_tbl)
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        run_bench_seq(n_shards, ops_per_shard, crc_tbl, s_dig)
      } else {
        run_bench_par(n_shards, ops_per_shard, jobs, crc_tbl, s_dig)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      for s in 0usize..n_shards { d = fnv1a_u64(d, s_dig[s]) }
      let el_ns: u64 = t1 - t0
      let total_ops: u64 = (n_shards as u64) * ((ops_per_shard * 2usize + (ops_per_shard / 4usize) * 5usize) as u64)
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
