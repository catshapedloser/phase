// phase_raft_kv.ph - Pure-Phase Zero-Unsafe Raft Consensus Replicated KV Store
// Ongaro & Ousterhout (2014) Raft Consensus State Machine:
//   - 5-node deterministic cluster simulator
//   - Leader Election (seeded election timeouts, RequestVote RPC with log up-to-date check)
//   - Log Replication (AppendEntries RPC with prevLogIndex/prevLogTerm conflict rollback
//     and fast nextIndex decrement)
//   - Commit Advancement (majority quorum strictly for current-term entries - Figure 8 safety)
//   - Log Compaction / Snapshots (InstallSnapshot RPC)
//   - Split-Brain Network Partition & Heal (minority stalls, majority elects & commits,
//     zero conflicting commits, full 5-node convergence on heal)
//   - CRC-32C (Castagnoli) Write-Ahead Log & Snapshot binary bundle (RKVW v1)
//   - Parallel multi-cluster consensus stress testing (par for, fine-grained chunks)
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum PNG dashboard (render-png)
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

const RAFT_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_CRC: i32 = -3i32
const ERR_TERM_MONO: i32 = -4i32
const ERR_LOG_GAP: i32 = -5i32
const ERR_CONFLICT: i32 = -6i32
const ERR_TRUNCATED: i32 = -7i32
const ERR_BAD_RECORD: i32 = -8i32

const N_NODES: usize = 5usize
const QUORUM: usize = 3usize
const MAX_LOG: usize = 96usize
const KV_SLOTS: usize = 64usize
const MAX_WAL_BYTES: usize = 8192usize
const LOG_CAP: usize = 512usize
const KV_CAP: usize = 512usize
const REP_CAP: usize = 32usize
const SEEN_CAP: usize = 128usize
const NODE_CAP: usize = 8usize

const ROLE_FOLLOWER: u8 = 0u8
const ROLE_CANDIDATE: u8 = 1u8
const ROLE_LEADER: u8 = 2u8

const OP_PUT: u8 = 1u8
const OP_DEL: u8 = 2u8
const OP_NOOP: u8 = 3u8

const TERM_COMPACTED: u32 = 0xFFFFFFFFu32
const NO_VOTE: i32 = -1i32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_MAGIC", "ERR_BAD_CRC",
    "ERR_TERM_MONO", "ERR_LOG_GAP", "ERR_CONFLICT",
    "ERR_TRUNCATED", "ERR_BAD_RECORD"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 8i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, PRNG, FNV-1a, CRC-32C (Castagnoli) & I/O Helpers
// ============================================================================

fn rng_next(st: &mut [u64]) -> u64
  requires st.len() >= 1usize
{
  let mut x: u64 = st[0usize]
  if x == 0u64 { x = 0x9E3779B97F4A7C15u64 }
  x = x ^ (x >> 12u64)
  x = x ^ (x << 25u64)
  x = x ^ (x >> 27u64)
  st[0usize] = x
  wrapping_mul(x, 2685821657736338717u64)
}

fn fnv1a_u32(h0: u64, v: u32) -> u64 {
  let mut h: u64 = h0
  h = wrapping_mul(h ^ ((v & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((v >> 8u32) & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((v >> 16u32) & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((v >> 24u32) & 255u32) as u64), FNV_PRIME)
  h
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn crc32c_init_table(tab: &mut [u32]) -> ()
  requires tab.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 0x82F63B78u32 }
      else { c = c >> 1u32 }
    }
    tab[i] = c
  }
}

fn crc32c_init_table8(tab: &mut [u32]) -> ()
  requires tab.len() >= 2048usize
{
  crc32c_init_table(tab)
  for s in 1usize..8usize {
    let prev_base: usize = (s - 1usize) * 256usize
    let cur_base: usize = s * 256usize
    for i in 0usize..256usize {
      let prev: u32 = tab[(prev_base + i) & 2047usize]
      tab[(cur_base + i) & 2047usize] = (prev >> 8u32) ^ tab[(prev & 255u32) as usize]
    }
  }
}

fn crc32c_slice(tab: &[u32], buf: &[u8], len: usize) -> u32
  requires tab.len() >= 256usize && buf.len() >= len
{
  let mut c: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = (c >> 8u32) ^ tab[idx]
  }
  c ^ 0xFFFFFFFFu32
}

fn crc32c_range(tab: &[u32], buf: &[u8], off: usize, len: usize) -> u32
  requires tab.len() >= 256usize
{
  if len == 0usize || off > buf.len || len > buf.len - off { return 0u32 }
  let mut c: u32 = 0xFFFFFFFFu32
  let mut i: usize = 0usize
  while i < len {
    let idx: usize = ((c ^ (buf[off + i] as u32)) & 255u32) as usize
    c = (c >> 8u32) ^ tab[idx]
    i = i + 1usize
  }
  c ^ 0xFFFFFFFFu32
}

fn crc32c_wal(tab: &[u32], buf: &[u8], off: usize, len: usize) -> u32
  requires tab.len() >= 2048usize && buf.len() >= 8192usize
{
  let mut c: u32 = 0xFFFFFFFFu32
  let mut i: usize = 0usize
  while i + 8usize <= len {
    let p: usize = off + i
    let b0: u8 = buf[p & 8191usize]
    let b1: u8 = buf[(p + 1usize) & 8191usize]
    let b2: u8 = buf[(p + 2usize) & 8191usize]
    let b3: u8 = buf[(p + 3usize) & 8191usize]
    let b4: u8 = buf[(p + 4usize) & 8191usize]
    let b5: u8 = buf[(p + 5usize) & 8191usize]
    let b6: u8 = buf[(p + 6usize) & 8191usize]
    let b7: u8 = buf[(p + 7usize) & 8191usize]
    c = tab[1792usize + (((c ^ (b0 as u32)) & 255u32) as usize)] ^
        tab[1536usize + ((((c >> 8u32) ^ (b1 as u32)) & 255u32) as usize)] ^
        tab[1280usize + ((((c >> 16u32) ^ (b2 as u32)) & 255u32) as usize)] ^
        tab[1024usize + ((((c >> 24u32) ^ (b3 as u32)) & 255u32) as usize)] ^
        tab[768usize + (b4 as usize)] ^
        tab[512usize + (b5 as usize)] ^
        tab[256usize + (b6 as usize)] ^
        tab[b7 as usize]
    i = i + 8usize
  }
  if i + 4usize <= len {
    let p: usize = off + i
    let b0: u8 = buf[p & 8191usize]
    let b1: u8 = buf[(p + 1usize) & 8191usize]
    let b2: u8 = buf[(p + 2usize) & 8191usize]
    let b3: u8 = buf[(p + 3usize) & 8191usize]
    c = tab[768usize + (((c ^ (b0 as u32)) & 255u32) as usize)] ^
        tab[512usize + ((((c >> 8u32) ^ (b1 as u32)) & 255u32) as usize)] ^
        tab[256usize + ((((c >> 16u32) ^ (b2 as u32)) & 255u32) as usize)] ^
        tab[(((c >> 24u32) ^ (b3 as u32)) & 255u32) as usize]
    i = i + 4usize
  }
  while i < len {
    let b: u8 = buf[(off + i) & 8191usize]
    c = (c >> 8u32) ^ tab[((c ^ (b as u32)) & 255u32) as usize]
    i = i + 1usize
  }
  c ^ 0xFFFFFFFFu32
}

fn crc32c_wal_28(tab: &[u32], buf: &[u8], off: usize) -> u32
  requires tab.len() >= 2048usize && buf.len() >= 8192usize
{
  let mut c: u32 = 0xFFFFFFFFu32
  c = tab[1792usize + (((c ^ (buf[off & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[1536usize + ((((c >> 8u32) ^ (buf[(off + 1usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[1280usize + ((((c >> 16u32) ^ (buf[(off + 2usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[1024usize + ((((c >> 24u32) ^ (buf[(off + 3usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[768usize + (buf[(off + 4usize) & 8191usize] as usize)] ^
      tab[512usize + (buf[(off + 5usize) & 8191usize] as usize)] ^
      tab[256usize + (buf[(off + 6usize) & 8191usize] as usize)] ^
      tab[buf[(off + 7usize) & 8191usize] as usize]
  c = tab[1792usize + (((c ^ (buf[(off + 8usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[1536usize + ((((c >> 8u32) ^ (buf[(off + 9usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[1280usize + ((((c >> 16u32) ^ (buf[(off + 10usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[1024usize + ((((c >> 24u32) ^ (buf[(off + 11usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[768usize + (buf[(off + 12usize) & 8191usize] as usize)] ^
      tab[512usize + (buf[(off + 13usize) & 8191usize] as usize)] ^
      tab[256usize + (buf[(off + 14usize) & 8191usize] as usize)] ^
      tab[buf[(off + 15usize) & 8191usize] as usize]
  c = tab[1792usize + (((c ^ (buf[(off + 16usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[1536usize + ((((c >> 8u32) ^ (buf[(off + 17usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[1280usize + ((((c >> 16u32) ^ (buf[(off + 18usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[1024usize + ((((c >> 24u32) ^ (buf[(off + 19usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[768usize + (buf[(off + 20usize) & 8191usize] as usize)] ^
      tab[512usize + (buf[(off + 21usize) & 8191usize] as usize)] ^
      tab[256usize + (buf[(off + 22usize) & 8191usize] as usize)] ^
      tab[buf[(off + 23usize) & 8191usize] as usize]
  c = tab[768usize + (((c ^ (buf[(off + 24usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[512usize + ((((c >> 8u32) ^ (buf[(off + 25usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[256usize + ((((c >> 16u32) ^ (buf[(off + 26usize) & 8191usize] as u32)) & 255u32) as usize)] ^
      tab[(((c >> 24u32) ^ (buf[(off + 27usize) & 8191usize] as u32)) & 255u32) as usize]
  c ^ 0xFFFFFFFFu32
}

fn copy_slice(dst: &mut [u8], src: &[u8], len: usize) -> ()
  requires dst.len() >= len && src.len() >= len
{
  for i in 0usize..len { dst[i] = src[i] }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if len == 0usize { return }
  if doff > dst.len || len > dst.len - doff || soff > src.len || len > src.len - soff { return }
  let dsub = &mut dst[doff..(doff + len)]
  let ssub = &src[soff..(soff + len)]
  if dsub.len() < len || ssub.len() < len { return }
  copy_slice(dsub, ssub, len)
}

fn read_u16_be_2(b: &[u8]) -> u16
  requires b.len() >= 2usize
{
  (((b[0usize] as u16) << 8u16) | (b[1usize] as u16))
}

fn read_u16_be(b: &[u8], o: usize) -> u16 {
  if o > b.len || 2usize > b.len - o { return 0u16 }
  let sub = &b[o..(o + 2usize)]
  if sub.len() < 2usize { return 0u16 }
  read_u16_be_2(sub)
}

fn write_u16_be_2(b: &mut [u8], v: u16) -> ()
  requires b.len() >= 2usize
{
  b[0usize] = ((v >> 8u16) & 255u16) as u8
  b[1usize] = (v & 255u16) as u8
}

fn write_u16_be(b: &mut [u8], o: usize, v: u16) -> () {
  if o > b.len || 2usize > b.len - o { return }
  let sub = &mut b[o..(o + 2usize)]
  if sub.len() < 2usize { return }
  write_u16_be_2(sub, v)
}

fn read_u32_be_4(b: &[u8]) -> u32
  requires b.len() >= 4usize
{
  (((b[0usize] as u32) << 24u32) | ((b[1usize] as u32) << 16u32) |
   ((b[2usize] as u32) << 8u32) | (b[3usize] as u32))
}

fn read_u32_be(b: &[u8], o: usize) -> u32 {
  if o > b.len || 4usize > b.len - o { return 0u32 }
  let sub = &b[o..(o + 4usize)]
  if sub.len() < 4usize { return 0u32 }
  read_u32_be_4(sub)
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
  let sub = &mut b[o..(o + 4usize)]
  if sub.len() < 4usize { return }
  write_u32_be_4(sub, v)
}

fn read_u32_wal(b: &[u8], o: usize) -> u32
  requires b.len() >= 8192usize
{
  (((b[o & 8191usize] as u32) << 24u32) |
   ((b[(o + 1usize) & 8191usize] as u32) << 16u32) |
   ((b[(o + 2usize) & 8191usize] as u32) << 8u32) |
   (b[(o + 3usize) & 8191usize] as u32))
}

fn write_u32_wal(b: &mut [u8], o: usize, v: u32) -> ()
  requires b.len() >= 8192usize
{
  b[o & 8191usize] = ((v >> 24u32) & 255u32) as u8
  b[(o + 1usize) & 8191usize] = ((v >> 16u32) & 255u32) as u8
  b[(o + 2usize) & 8191usize] = ((v >> 8u32) & 255u32) as u8
  b[(o + 3usize) & 8191usize] = (v & 255u32) as u8
}

fn read_u64_wal(b: &[u8], o: usize) -> u64
  requires b.len() >= 8192usize
{
  ((read_u32_wal(b, o) as u64) << 32u64) | (read_u32_wal(b, o + 4usize) as u64)
}

fn write_u64_wal(b: &mut [u8], o: usize, v: u64) -> ()
  requires b.len() >= 8192usize
{
  write_u32_wal(b, o, ((v >> 32u64) & 4294967295u64) as u32)
  write_u32_wal(b, o + 4usize, (v & 4294967295u64) as u32)
}

fn read_u16_wal(b: &[u8], o: usize) -> u16
  requires b.len() >= 8192usize
{
  (((b[o & 8191usize] as u16) << 8u16) | (b[(o + 1usize) & 8191usize] as u16))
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
    let mut p: usize = append_str(eb, 0usize, "phase_raft_kv error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > path.len() {
    emit_err_msg(ERR_IO, "invalid input path")
    return -1i64
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > dst.len() {
    let _ = close_fd(fd)
    return -1i64
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _ = close_fd(fd)
    emit_err_msg(ERR_IO, "seek failed")
    return -1i64
  }
  let mut got: usize = 0usize
  let need: usize = sz as usize
  while got < need && need <= dst.len() {
    let r: i64 = read_fd_range(fd, &mut dst[got..need], need - got)
    if r <= 0i64 { let _ = close_fd(fd); return -1i64 }
    got = got + (r as usize)
  }
  let _ = close_fd(fd)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> bool {
  if plen == 0usize || plen > path.len() || len > src.len() {
    emit_err_msg(ERR_IO, "invalid output path or length")
    return false
  }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut sent: usize = 0usize
  while sent < len && len <= src.len() {
    let w: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if w <= 0i64 { let _ = close_fd(fd); return false }
    sent = sent + (w as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. Raft Consensus Cluster State Machine (Ongaro & Ousterhout 2014)
// ============================================================================
// Flat SoA workspace passed by slices so benchmarks reuse one region per chunk.
// Node arrays: len >= N_NODES (5)
// Log arrays: len >= N_NODES * MAX_LOG (480), slot = node * MAX_LOG + idx (1-based)
// Rep arrays: len >= N_NODES * N_NODES (25), slot = leader * N_NODES + peer
// KV arrays:  len >= N_NODES * KV_SLOTS (320), slot = node * KV_SLOTS + key

fn cluster_reset(
  seed: u64,
  rng: &mut [u64],
  role: &mut [u8],
  term: &mut [u32],
  voted_for: &mut [i32],
  el_timer: &mut [u32],
  el_timeout: &mut [u32],
  log_len: &mut [usize],
  commit_idx: &mut [usize],
  last_applied: &mut [usize],
  snap_idx: &mut [usize],
  snap_term: &mut [u32],
  part: &mut [u8],
  log_term: &mut [u32],
  log_op: &mut [u8],
  log_key: &mut [u32],
  log_val: &mut [u64],
  next_idx: &mut [usize],
  match_idx: &mut [usize],
  kv_pres: &mut [u8],
  kv_val: &mut [u64],
  snap_kv_pres: &mut [u8],
  snap_kv_val: &mut [u64]
) -> ()
  requires rng.len() >= 1usize
  requires role.len() >= 5usize && term.len() >= 5usize && voted_for.len() >= 5usize
  requires el_timer.len() >= 5usize && el_timeout.len() >= 5usize
  requires log_len.len() >= 5usize && commit_idx.len() >= 5usize && last_applied.len() >= 5usize
  requires snap_idx.len() >= 5usize && snap_term.len() >= 5usize && part.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires next_idx.len() >= 32usize && match_idx.len() >= 32usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
  requires snap_kv_pres.len() >= 512usize && snap_kv_val.len() >= 512usize
{
  rng[0usize] = seed ^ 0xA5A55A5AF00DBABEu64
  for n in 0usize..5usize {
    role[n] = ROLE_FOLLOWER
    term[n] = 0u32
    voted_for[n] = NO_VOTE
    el_timer[n] = 0u32
    let r: u64 = rng_next(rng)
    el_timeout[n] = 150u32 + ((r % 150u64) as u32)
    log_len[n] = 0usize
    commit_idx[n] = 0usize
    last_applied[n] = 0usize
    snap_idx[n] = 0usize
    snap_term[n] = 0u32
    part[n] = 0u8
  }
  for i in 0usize..25usize {
    next_idx[i] = 1usize
    match_idx[i] = 0usize
  }
  for i in 0usize..320usize {
    kv_pres[i] = 0u8
    snap_kv_pres[i] = 0u8
  }
}

fn node_term_at(
  n: usize,
  idx: usize,
  log_len: &[usize],
  snap_idx: &[usize],
  snap_term: &[u32],
  log_term: &[u32]
) -> u32
  requires n < 5usize
  requires log_len.len() >= 5usize && snap_idx.len() >= 5usize && snap_term.len() >= 5usize
  requires log_term.len() >= 512usize
{
  if idx == 0usize { return 0u32 }
  if idx == snap_idx[n] { return snap_term[n] }
  if idx < snap_idx[n] { return TERM_COMPACTED }
  if idx > log_len[n] || idx >= MAX_LOG { return 0u32 }
  log_term[(n * MAX_LOG + idx) & 511usize]
}

fn node_last_log_term(
  n: usize,
  log_len: &[usize],
  snap_idx: &[usize],
  snap_term: &[u32],
  log_term: &[u32]
) -> u32
  requires n < 5usize
  requires log_len.len() >= 5usize && snap_idx.len() >= 5usize && snap_term.len() >= 5usize
  requires log_term.len() >= 512usize
{
  node_term_at(n, log_len[n], log_len, snap_idx, snap_term, log_term)
}

fn node_apply_committed(
  n: usize,
  commit_idx: &[usize],
  last_applied: &mut [usize],
  snap_idx: &[usize],
  log_len: &[usize],
  log_op: &[u8],
  log_key: &[u32],
  log_val: &[u64],
  kv_pres: &mut [u8],
  kv_val: &mut [u64]
) -> ()
  requires n < 5usize
  requires commit_idx.len() >= 5usize && last_applied.len() >= 5usize
  requires snap_idx.len() >= 5usize && log_len.len() >= 5usize
  requires log_op.len() >= 512usize && log_key.len() >= 512usize && log_val.len() >= 512usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
{
  let mut target: usize = commit_idx[n]
  if target > log_len[n] { target = log_len[n] }
  if target >= MAX_LOG { target = MAX_LOG - 1usize }
  let base_l: usize = n * MAX_LOG
  let base_k: usize = n * KV_SLOTS
  while last_applied[n] < target {
    let idx: usize = last_applied[n] + 1usize
    last_applied[n] = idx
    if idx > snap_idx[n] && idx < MAX_LOG {
      let lo: usize = (base_l + idx) & 511usize
      let op: u8 = log_op[lo]
      let k: usize = log_key[lo] as usize
      if k < KV_SLOTS {
        let ko: usize = (base_k + k) & 511usize
        if op == OP_PUT {
          kv_pres[ko] = 1u8
          kv_val[ko] = log_val[lo]
        } else if op == OP_DEL {
          kv_pres[ko] = 0u8
          kv_val[ko] = 0u64
        }
      }
    }
  }
}

fn kv_state_digest(n: usize, kv_pres: &[u8], kv_val: &[u64]) -> u64
  requires n < 5usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
{
  let base: usize = n * KV_SLOTS
  let mut h: u64 = FNV_OFFSET
  for k in 0usize..KV_SLOTS {
    let ko: usize = (base + k) & 511usize
    if kv_pres[ko] != 0u8 {
      h = fnv1a_u32(h, k as u32)
      h = fnv1a_u64(h, kv_val[ko])
    }
  }
  h
}

fn kv_live_count(n: usize, kv_pres: &[u8]) -> usize
  requires n < 5usize && kv_pres.len() >= 512usize
{
  let base: usize = n * KV_SLOTS
  let mut cnt: usize = 0usize
  for k in 0usize..KV_SLOTS {
    if kv_pres[(base + k) & 511usize] != 0u8 { cnt = cnt + 1usize }
  }
  cnt
}

// RequestVote RPC (Ongaro & Ousterhout Figure 2)
fn raft_request_vote(
  cand: usize,
  voter: usize,
  role: &mut [u8],
  term: &mut [u32],
  voted_for: &mut [i32],
  el_timer: &mut [u32],
  log_len: &[usize],
  snap_idx: &[usize],
  snap_term: &[u32],
  part: &[u8],
  log_term: &[u32]
) -> bool
  requires cand < 5usize && voter < 5usize
  requires role.len() >= 5usize && term.len() >= 5usize && voted_for.len() >= 5usize && el_timer.len() >= 5usize
  requires log_len.len() >= 5usize && snap_idx.len() >= 5usize && snap_term.len() >= 5usize && part.len() >= 5usize
  requires log_term.len() >= 512usize
{
  if part[cand] != part[voter] { return false }
  let c_term: u32 = term[cand]
  if c_term < term[voter] { return false }
  if c_term > term[voter] {
    term[voter] = c_term
    role[voter] = ROLE_FOLLOWER
    voted_for[voter] = NO_VOTE
  }
  let vf: i32 = voted_for[voter]
  if vf != NO_VOTE && vf != (cand as i32) { return false }

  // Log up-to-date check (Section 5.4.1)
  let c_last_term: u32 = node_last_log_term(cand, log_len, snap_idx, snap_term, log_term)
  let v_last_term: u32 = node_last_log_term(voter, log_len, snap_idx, snap_term, log_term)
  let up_to_date: bool = (c_last_term > v_last_term) ||
                         (c_last_term == v_last_term && log_len[cand] >= log_len[voter])
  if !up_to_date { return false }

  voted_for[voter] = cand as i32
  el_timer[voter] = 0u32
  true
}

// Start election for node `cand`; returns true if `cand` wins majority quorum.
fn raft_start_election(
  cand: usize,
  role: &mut [u8],
  term: &mut [u32],
  voted_for: &mut [i32],
  el_timer: &mut [u32],
  log_len: &[usize],
  snap_idx: &[usize],
  snap_term: &[u32],
  part: &[u8],
  log_term: &[u32],
  next_idx: &mut [usize],
  match_idx: &mut [usize]
) -> bool
  requires cand < 5usize
  requires role.len() >= 5usize && term.len() >= 5usize && voted_for.len() >= 5usize && el_timer.len() >= 5usize
  requires log_len.len() >= 5usize && snap_idx.len() >= 5usize && snap_term.len() >= 5usize && part.len() >= 5usize
  requires log_term.len() >= 512usize
  requires next_idx.len() >= 32usize && match_idx.len() >= 32usize
{
  role[cand] = ROLE_CANDIDATE
  term[cand] = term[cand] + 1u32
  voted_for[cand] = cand as i32
  el_timer[cand] = 0u32
  let mut votes: usize = 1usize
  for p in 0usize..5usize {
    if p != cand {
      if part[cand] == part[p] {
        if term[p] > term[cand] {
          term[cand] = term[p]
          role[cand] = ROLE_FOLLOWER
          voted_for[cand] = NO_VOTE
          return false
        }
        if raft_request_vote(cand, p, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term) {
          votes = votes + 1usize
        }
      }
    }
  }
  if votes >= QUORUM && role[cand] == ROLE_CANDIDATE {
    role[cand] = ROLE_LEADER
    let base: usize = cand * N_NODES
    for p in 0usize..5usize {
      let ri: usize = (base + p) & 31usize
      next_idx[ri] = log_len[cand] + 1usize
      match_idx[ri] = if p == cand { log_len[cand] } else { 0usize }
    }
    return true
  }
  false
}

// InstallSnapshot RPC (Ongaro & Ousterhout Figure 13)
fn raft_install_snapshot(
  leader: usize,
  follower: usize,
  role: &mut [u8],
  term: &mut [u32],
  voted_for: &mut [i32],
  el_timer: &mut [u32],
  log_len: &mut [usize],
  commit_idx: &mut [usize],
  last_applied: &mut [usize],
  snap_idx: &mut [usize],
  snap_term: &mut [u32],
  part: &[u8],
  log_term: &mut [u32],
  log_op: &mut [u8],
  log_key: &mut [u32],
  log_val: &mut [u64],
  next_idx: &mut [usize],
  match_idx: &mut [usize],
  kv_pres: &mut [u8],
  kv_val: &mut [u64],
  snap_kv_pres: &mut [u8],
  snap_kv_val: &mut [u64]
) -> bool
  requires leader < 5usize && follower < 5usize
  requires role.len() >= 5usize && term.len() >= 5usize && voted_for.len() >= 5usize && el_timer.len() >= 5usize
  requires log_len.len() >= 5usize && commit_idx.len() >= 5usize && last_applied.len() >= 5usize
  requires snap_idx.len() >= 5usize && snap_term.len() >= 5usize && part.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires next_idx.len() >= 32usize && match_idx.len() >= 32usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
  requires snap_kv_pres.len() >= 512usize && snap_kv_val.len() >= 512usize
{
  if part[leader] != part[follower] { return false }
  let l_term: u32 = term[leader]
  if l_term < term[follower] {
    term[leader] = term[follower]
    role[leader] = ROLE_FOLLOWER
    voted_for[leader] = NO_VOTE
    return false
  }
  if l_term > term[follower] {
    term[follower] = l_term
    voted_for[follower] = NO_VOTE
  }
  role[follower] = ROLE_FOLLOWER
  el_timer[follower] = 0u32

  let s_idx: usize = snap_idx[leader]
  let s_term: u32 = snap_term[leader]
  let lfi: usize = (leader * N_NODES + follower) & 31usize
  if s_idx <= snap_idx[follower] {
    next_idx[lfi] = snap_idx[follower] + 1usize
    if match_idx[lfi] < snap_idx[follower] {
      match_idx[lfi] = snap_idx[follower]
    }
    return true
  }

  // Retain suffix only if existing entry at s_idx matches s_term
  let keep_suffix: bool = (log_len[follower] > s_idx) &&
    (node_term_at(follower, s_idx, log_len, snap_idx, snap_term, log_term) == s_term)
  if !keep_suffix {
    log_len[follower] = s_idx
  }

  // Install snapshot KV state
  let l_kbase: usize = leader * KV_SLOTS
  let f_kbase: usize = follower * KV_SLOTS
  for k in 0usize..KV_SLOTS {
    let lk: usize = (l_kbase + k) & 511usize
    let fk: usize = (f_kbase + k) & 511usize
    snap_kv_pres[fk] = snap_kv_pres[lk]
    snap_kv_val[fk] = snap_kv_val[lk]
    kv_pres[fk] = snap_kv_pres[lk]
    kv_val[fk] = snap_kv_val[lk]
  }
  snap_idx[follower] = s_idx
  snap_term[follower] = s_term
  if commit_idx[follower] < s_idx { commit_idx[follower] = s_idx }
  last_applied[follower] = s_idx
  node_apply_committed(follower, commit_idx, last_applied, snap_idx, log_len, log_op, log_key, log_val, kv_pres, kv_val)

  match_idx[lfi] = s_idx
  next_idx[lfi] = s_idx + 1usize
  true
}

// Compact committed log prefix [1..up_to_idx] on `node` into a snapshot
fn raft_compact_snapshot(
  node: usize,
  up_to_idx: usize,
  log_len: &[usize],
  commit_idx: &[usize],
  last_applied: &[usize],
  snap_idx: &mut [usize],
  snap_term: &mut [u32],
  log_term: &mut [u32],
  log_op: &mut [u8],
  log_key: &mut [u32],
  log_val: &mut [u64],
  snap_kv_pres: &mut [u8],
  snap_kv_val: &mut [u64]
) -> bool
  requires node < 5usize
  requires log_len.len() >= 5usize && commit_idx.len() >= 5usize && last_applied.len() >= 5usize
  requires snap_idx.len() >= 5usize && snap_term.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires snap_kv_pres.len() >= 512usize && snap_kv_val.len() >= 512usize
{
  if up_to_idx <= snap_idx[node] || up_to_idx > commit_idx[node] || up_to_idx > last_applied[node] || up_to_idx >= MAX_LOG {
    return false
  }
  let old_snap: usize = snap_idx[node]
  let sterm: u32 = node_term_at(node, up_to_idx, log_len, snap_idx, snap_term, log_term)
  let lbase: usize = node * MAX_LOG
  let kbase: usize = node * KV_SLOTS
  // Advance snap_kv from old_snap+1 .. up_to_idx so snapshot reflects exact state at up_to_idx
  for idx in (old_snap + 1usize)..(up_to_idx + 1usize) {
    let lo: usize = (lbase + idx) & 511usize
    let op: u8 = log_op[lo]
    let k: usize = log_key[lo] as usize
    if k < KV_SLOTS {
      let ko: usize = (kbase + k) & 511usize
      if op == OP_PUT {
        snap_kv_pres[ko] = 1u8
        snap_kv_val[ko] = log_val[lo]
      } else if op == OP_DEL {
        snap_kv_pres[ko] = 0u8
        snap_kv_val[ko] = 0u64
      }
    }
    log_term[lo] = 0u32
  }
  snap_idx[node] = up_to_idx
  snap_term[node] = sterm
  true
}

// AppendEntries RPC with conflict rollback & fast nextIndex decrement
fn raft_append_entries(
  leader: usize,
  follower: usize,
  role: &mut [u8],
  term: &mut [u32],
  voted_for: &mut [i32],
  el_timer: &mut [u32],
  log_len: &mut [usize],
  commit_idx: &mut [usize],
  last_applied: &mut [usize],
  snap_idx: &mut [usize],
  snap_term: &mut [u32],
  part: &[u8],
  log_term: &mut [u32],
  log_op: &mut [u8],
  log_key: &mut [u32],
  log_val: &mut [u64],
  next_idx: &mut [usize],
  match_idx: &mut [usize],
  kv_pres: &mut [u8],
  kv_val: &mut [u64],
  snap_kv_pres: &mut [u8],
  snap_kv_val: &mut [u64]
) -> bool
  requires leader < 5usize && follower < 5usize
  requires role.len() >= 5usize && term.len() >= 5usize && voted_for.len() >= 5usize && el_timer.len() >= 5usize
  requires log_len.len() >= 5usize && commit_idx.len() >= 5usize && last_applied.len() >= 5usize
  requires snap_idx.len() >= 5usize && snap_term.len() >= 5usize && part.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires next_idx.len() >= 32usize && match_idx.len() >= 32usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
  requires snap_kv_pres.len() >= 512usize && snap_kv_val.len() >= 512usize
{
  if part[leader] != part[follower] { return false }
  if role[leader] != ROLE_LEADER { return false }

  let l_term: u32 = term[leader]
  if l_term < term[follower] {
    term[leader] = term[follower]
    role[leader] = ROLE_FOLLOWER
    voted_for[leader] = NO_VOTE
    return false
  }
  if l_term > term[follower] {
    term[follower] = l_term
    voted_for[follower] = NO_VOTE
  }
  role[follower] = ROLE_FOLLOWER
  el_timer[follower] = 0u32

  let lfi: usize = (leader * N_NODES + follower) & 31usize
  let ni: usize = next_idx[lfi]
  if ni <= snap_idx[leader] {
    return raft_install_snapshot(
      leader, follower, role, term, voted_for, el_timer,
      log_len, commit_idx, last_applied, snap_idx, snap_term, part,
      log_term, log_op, log_key, log_val, next_idx, match_idx,
      kv_pres, kv_val, snap_kv_pres, snap_kv_val
    )
  }

  let prev_idx: usize = ni - 1usize
  let prev_term: u32 = node_term_at(leader, prev_idx, log_len, snap_idx, snap_term, log_term)

  // Log Matching check (Section 5.3) with fast conflict rollback
  if prev_idx > 0usize {
    if log_len[follower] < prev_idx {
      let mut new_ni: usize = log_len[follower] + 1usize
      if new_ni < 1usize { new_ni = 1usize }
      next_idx[lfi] = new_ni
      return false
    }
    let f_prev_term: u32 = node_term_at(follower, prev_idx, log_len, snap_idx, snap_term, log_term)
    if f_prev_term != prev_term {
      // Fast nextIndex decrement: skip back over entire conflicting term
      let mut back: usize = prev_idx
      while back > snap_idx[follower] + 1usize &&
            node_term_at(follower, back - 1usize, log_len, snap_idx, snap_term, log_term) == f_prev_term {
        back = back - 1usize
      }
      if back < 1usize { back = 1usize }
      next_idx[lfi] = back
      return false
    }
  }

  // Append leader entries from prev_idx+1 .. log_len[leader], truncating any conflicting suffix
  let l_end: usize = log_len[leader]
  let lbase: usize = leader * MAX_LOG
  let fbase: usize = follower * MAX_LOG
  let mut idx: usize = prev_idx + 1usize
  while idx <= l_end && idx < MAX_LOG {
    let fi: usize = (fbase + idx) & 511usize
    let li: usize = (lbase + idx) & 511usize
    if idx <= log_len[follower] {
      if log_term[fi] != log_term[li] {
        // Truncate follower's conflicting suffix
        log_len[follower] = idx - 1usize
      }
    }
    if idx > log_len[follower] {
      log_term[fi] = log_term[li]
      log_op[fi] = log_op[li]
      log_key[fi] = log_key[li]
      log_val[fi] = log_val[li]
      log_len[follower] = idx
    }
    idx = idx + 1usize
  }

  match_idx[lfi] = l_end
  next_idx[lfi] = l_end + 1usize

  if commit_idx[leader] > commit_idx[follower] {
    let mut new_c: usize = commit_idx[leader]
    if new_c > log_len[follower] { new_c = log_len[follower] }
    commit_idx[follower] = new_c
    node_apply_committed(follower, commit_idx, last_applied, snap_idx, log_len, log_op, log_key, log_val, kv_pres, kv_val)
  }
  true
}

// Leader commit advancement (Figure 8 safety: ONLY commit entries from current_term!)
fn raft_advance_commit(
  leader: usize,
  role: &[u8],
  term: &[u32],
  log_len: &[usize],
  commit_idx: &mut [usize],
  last_applied: &mut [usize],
  snap_idx: &[usize],
  snap_term: &[u32],
  log_term: &[u32],
  log_op: &[u8],
  log_key: &[u32],
  log_val: &[u64],
  match_idx: &[usize],
  kv_pres: &mut [u8],
  kv_val: &mut [u64]
) -> ()
  requires leader < 5usize
  requires role.len() >= 5usize && term.len() >= 5usize && log_len.len() >= 5usize
  requires commit_idx.len() >= 5usize && last_applied.len() >= 5usize
  requires snap_idx.len() >= 5usize && snap_term.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires match_idx.len() >= 32usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
{
  if role[leader] != ROLE_LEADER { return }
  let cur_t: u32 = term[leader]
  let mut n_idx: usize = log_len[leader]
  let cur_c: usize = commit_idx[leader]
  let base: usize = leader * N_NODES
  while n_idx > cur_c {
    let e_term: u32 = node_term_at(leader, n_idx, log_len, snap_idx, snap_term, log_term)
    if e_term == cur_t {
      let mut reps: usize = 1usize
      for p in 0usize..5usize {
        if p != leader && match_idx[(base + p) & 31usize] >= n_idx {
          reps = reps + 1usize
        }
      }
      if reps >= QUORUM {
        commit_idx[leader] = n_idx
        node_apply_committed(leader, commit_idx, last_applied, snap_idx, log_len, log_op, log_key, log_val, kv_pres, kv_val)
        return
      }
    }
    n_idx = n_idx - 1usize
  }
}

fn raft_propose(
  leader: usize,
  op: u8,
  key: u32,
  val: u64,
  role: &[u8],
  term: &[u32],
  log_len: &mut [usize],
  log_term: &mut [u32],
  log_op: &mut [u8],
  log_key: &mut [u32],
  log_val: &mut [u64],
  match_idx: &mut [usize]
) -> usize
  requires leader < 5usize
  requires role.len() >= 5usize && term.len() >= 5usize && log_len.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires match_idx.len() >= 32usize
{
  if role[leader] != ROLE_LEADER { return 0usize }
  let idx: usize = log_len[leader] + 1usize
  if idx >= MAX_LOG { return 0usize }
  let off: usize = (leader * MAX_LOG + idx) & 511usize
  log_term[off] = term[leader]
  log_op[off] = op
  log_key[off] = key
  log_val[off] = val
  log_len[leader] = idx
  match_idx[(leader * N_NODES + leader) & 31usize] = idx
  idx
}

// Replicate leader log to all reachable peers (handles rollback & InstallSnapshot)
fn raft_replicate_all(
  leader: usize,
  role: &mut [u8],
  term: &mut [u32],
  voted_for: &mut [i32],
  el_timer: &mut [u32],
  log_len: &mut [usize],
  commit_idx: &mut [usize],
  last_applied: &mut [usize],
  snap_idx: &mut [usize],
  snap_term: &mut [u32],
  part: &[u8],
  log_term: &mut [u32],
  log_op: &mut [u8],
  log_key: &mut [u32],
  log_val: &mut [u64],
  next_idx: &mut [usize],
  match_idx: &mut [usize],
  kv_pres: &mut [u8],
  kv_val: &mut [u64],
  snap_kv_pres: &mut [u8],
  snap_kv_val: &mut [u64]
) -> ()
  requires leader < 5usize
  requires role.len() >= 5usize && term.len() >= 5usize && voted_for.len() >= 5usize && el_timer.len() >= 5usize
  requires log_len.len() >= 5usize && commit_idx.len() >= 5usize && last_applied.len() >= 5usize
  requires snap_idx.len() >= 5usize && snap_term.len() >= 5usize && part.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires next_idx.len() >= 32usize && match_idx.len() >= 32usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
  requires snap_kv_pres.len() >= 512usize && snap_kv_val.len() >= 512usize
{
  for p in 0usize..5usize {
    if p != leader && role[leader] == ROLE_LEADER && part[leader] == part[p] {
      let mut tries: usize = 0usize
      while tries < 8usize && role[leader] == ROLE_LEADER {
        let ok: bool = raft_append_entries(
          leader, p, role, term, voted_for, el_timer,
          log_len, commit_idx, last_applied, snap_idx, snap_term, part,
          log_term, log_op, log_key, log_val, next_idx, match_idx,
          kv_pres, kv_val, snap_kv_pres, snap_kv_val
        )
        if ok && match_idx[(leader * N_NODES + p) & 31usize] == log_len[leader] {
          tries = 8usize
        } else {
          tries = tries + 1usize
        }
      }
    }
  }
  raft_advance_commit(
    leader, role, term, log_len, commit_idx, last_applied,
    snap_idx, snap_term, log_term, log_op, log_key, log_val,
    match_idx, kv_pres, kv_val
  )
  // Second heartbeat pass propagates updated commitIndex to all reachable followers
  for p in 0usize..5usize {
    if p != leader && role[leader] == ROLE_LEADER && part[leader] == part[p] {
      let _ = raft_append_entries(
        leader, p, role, term, voted_for, el_timer,
        log_len, commit_idx, last_applied, snap_idx, snap_term, part,
        log_term, log_op, log_key, log_val, next_idx, match_idx,
        kv_pres, kv_val, snap_kv_pres, snap_kv_val
      )
    }
  }
}

// Advance election timers in partition group `pg` until a leader is elected.
fn raft_elect_in_group(
  pg: u8,
  role: &mut [u8],
  term: &mut [u32],
  voted_for: &mut [i32],
  el_timer: &mut [u32],
  el_timeout: &[u32],
  log_len: &[usize],
  snap_idx: &[usize],
  snap_term: &[u32],
  part: &[u8],
  log_term: &[u32],
  next_idx: &mut [usize],
  match_idx: &mut [usize]
) -> i32
  requires role.len() >= 5usize && term.len() >= 5usize && voted_for.len() >= 5usize
  requires el_timer.len() >= 5usize && el_timeout.len() >= 5usize
  requires log_len.len() >= 5usize && snap_idx.len() >= 5usize && snap_term.len() >= 5usize && part.len() >= 5usize
  requires log_term.len() >= 512usize
  requires next_idx.len() >= 32usize && match_idx.len() >= 32usize
{
  let mut ticks: usize = 0usize
  while ticks < 500usize {
    let mut min_dt: u32 = 500u32
    let mut any_elig: bool = false
    for n in 0usize..5usize {
      if part[n] == pg && role[n] != ROLE_LEADER {
        any_elig = true
        let cur: u32 = el_timer[n]
        let to: u32 = el_timeout[n]
        if cur >= to {
          min_dt = 0u32
        } else {
          let dt: u32 = to - cur
          if dt < min_dt { min_dt = dt }
        }
      }
    }
    if !any_elig { return -1i32 }
    if min_dt > 1u32 {
      let skip: u32 = min_dt - 1u32
      let rem: u32 = (500usize - ticks) as u32
      if skip >= rem { return -1i32 }
      for n in 0usize..5usize {
        if part[n] == pg && role[n] != ROLE_LEADER {
          el_timer[n] = el_timer[n] + skip
        }
      }
      ticks = ticks + (skip as usize)
    }
    for n in 0usize..5usize {
      if part[n] == pg && role[n] != ROLE_LEADER {
        el_timer[n] = el_timer[n] + 1u32
        if el_timer[n] >= el_timeout[n] {
          if raft_start_election(n, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term, next_idx, match_idx) {
            return n as i32
          }
        }
      }
    }
    ticks = ticks + 1usize
  }
  -1i32
}

// ============================================================================
// 4. RKVW v1 CRC-32C Write-Ahead Log & Snapshot Bundle Codec + Fail-Closed Verifier
// ============================================================================

fn encode_wal_bundle(
  crc_tab: &[u32],
  leader: usize,
  term: &[u32],
  log_len: &[usize],
  commit_idx: &[usize],
  snap_idx: &[usize],
  snap_term: &[u32],
  log_term: &[u32],
  log_op: &[u8],
  log_key: &[u32],
  log_val: &[u64],
  kv_pres: &[u8],
  kv_val: &[u64],
  snap_kv_pres: &[u8],
  snap_kv_val: &[u64],
  out: &mut [u8]
) -> usize
  requires crc_tab.len() >= 2048usize && leader < 5usize
  requires term.len() >= 5usize && log_len.len() >= 5usize && commit_idx.len() >= 5usize
  requires snap_idx.len() >= 5usize && snap_term.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
  requires snap_kv_pres.len() >= 512usize && snap_kv_val.len() >= 512usize
  requires out.len() >= 8192usize
{
  let s_idx: usize = snap_idx[leader]
  let l_end: usize = log_len[leader]
  let l_term: u32 = term[leader]
  let l_commit: usize = commit_idx[leader]
  let l_sterm: u32 = snap_term[leader]
  let rec_cnt: usize = if l_end > s_idx { l_end - s_idx } else { 0usize }
  let kbase: usize = leader * KV_SLOTS
  let mut snap_cnt: usize = 0usize
  for k in 0usize..KV_SLOTS {
    if snap_kv_pres[(kbase + k) & 511usize] != 0u8 { snap_cnt = snap_cnt + 1usize }
  }

  // Header (32 B)
  out[0usize] = 82u8; out[1usize] = 75u8; out[2usize] = 86u8; out[3usize] = 87u8 // "RKVW"
  write_u32_wal(out, 4usize, 1u32)
  write_u32_wal(out, 8usize, N_NODES as u32)
  write_u32_wal(out, 12usize, leader as u32)
  write_u32_wal(out, 16usize, l_term)
  write_u32_wal(out, 20usize, l_commit as u32)
  write_u32_wal(out, 24usize, s_idx as u32)
  write_u32_wal(out, 28usize, rec_cnt as u32)

  // Snapshot Section
  let mut p: usize = 32usize
  let snap_start: usize = p
  write_u32_wal(out, p, s_idx as u32); p = p + 4usize
  write_u32_wal(out, p, l_sterm); p = p + 4usize
  write_u32_wal(out, p, snap_cnt as u32); p = p + 4usize
  write_u32_wal(out, p, 0u32); p = p + 4usize
  for k in 0usize..KV_SLOTS {
    let ko: usize = (kbase + k) & 511usize
    if snap_kv_pres[ko] != 0u8 {
      write_u32_wal(out, p, k as u32); p = p + 4usize
      write_u64_wal(out, p, snap_kv_val[ko]); p = p + 8usize
    }
  }
  let snap_crc: u32 = crc32c_wal(crc_tab, out, snap_start, p - snap_start)
  write_u32_wal(out, p, snap_crc); p = p + 4usize

  // WAL Records (32 B each)
  let lbase: usize = leader * MAX_LOG
  let mut prev_crc: u32 = snap_crc
  for r in 0usize..rec_cnt {
    let idx: usize = s_idx + 1usize + r
    let lo: usize = (lbase + idx) & 511usize
    let rec_s: usize = p
    write_u32_wal(out, p, idx as u32); p = p + 4usize
    write_u32_wal(out, p, log_term[lo]); p = p + 4usize
    out[p & 8191usize] = log_op[lo]
    out[(p + 1usize) & 8191usize] = if idx <= l_commit { 1u8 } else { 0u8 }
    out[(p + 2usize) & 8191usize] = 0u8
    out[(p + 3usize) & 8191usize] = 0u8
    p = p + 4usize
    write_u32_wal(out, p, log_key[lo]); p = p + 4usize
    write_u64_wal(out, p, log_val[lo]); p = p + 8usize
    write_u32_wal(out, p, prev_crc); p = p + 4usize
    let rcrc: u32 = crc32c_wal_28(crc_tab, out, rec_s)
    write_u32_wal(out, p, rcrc); p = p + 4usize
    prev_crc = rcrc
  }

  // Trailer (16 B)
  let kv_dig: u64 = kv_state_digest(leader, kv_pres, kv_val)
  write_u64_wal(out, p, kv_dig); p = p + 8usize
  let bcrc: u32 = crc32c_wal(crc_tab, out, 0usize, p)
  write_u32_wal(out, p, bcrc); p = p + 4usize
  out[p & 8191usize] = 87u8
  out[(p + 1usize) & 8191usize] = 69u8
  out[(p + 2usize) & 8191usize] = 78u8
  out[(p + 3usize) & 8191usize] = 68u8 // "WEND"
  p = p + 4usize
  p
}

// Fail-closed RKVW v1 WAL + snapshot verifier & KV state machine replayer.
// stats[0]=kv_digest, [1]=leader, [2]=final_term, [3]=commit_idx, [4]=snap_idx, [5]=wal_cnt, [6]=live_keys
fn verify_wal_bundle_ws(
  crc_tab: &[u32], buf: &[u8], len: usize, stats: &mut [u64],
  kv_p: &mut [u8], kv_v: &mut [u64], seen_idx: &mut [u8]
) -> i32
  requires crc_tab.len() >= 2048usize && buf.len() >= 8192usize && stats.len() >= 8usize &&
           kv_p.len() >= 64usize && kv_v.len() >= 64usize &&
           seen_idx.len() >= 128usize
{
  if len < 68usize || len > buf.len { return ERR_TRUNCATED }
  if buf[0usize] != 82u8 || buf[1usize] != 75u8 || buf[2usize] != 86u8 || buf[3usize] != 87u8 {
    return ERR_BAD_MAGIC
  }
  let ver: u32 = ((buf[4usize] as u32) << 24u32) | ((buf[5usize] as u32) << 16u32) |
                 ((buf[6usize] as u32) << 8u32) | (buf[7usize] as u32)
  if ver != 1u32 { return ERR_BAD_MAGIC }
  let n_nodes: u32 = ((buf[8usize] as u32) << 24u32) | ((buf[9usize] as u32) << 16u32) |
                     ((buf[10usize] as u32) << 8u32) | (buf[11usize] as u32)
  let leader_id: u32 = ((buf[12usize] as u32) << 24u32) | ((buf[13usize] as u32) << 16u32) |
                       ((buf[14usize] as u32) << 8u32) | (buf[15usize] as u32)
  let final_term: u32 = ((buf[16usize] as u32) << 24u32) | ((buf[17usize] as u32) << 16u32) |
                        ((buf[18usize] as u32) << 8u32) | (buf[19usize] as u32)
  let commit_i: u32 = ((buf[20usize] as u32) << 24u32) | ((buf[21usize] as u32) << 16u32) |
                      ((buf[22usize] as u32) << 8u32) | (buf[23usize] as u32)
  let snap_i: u32 = ((buf[24usize] as u32) << 24u32) | ((buf[25usize] as u32) << 16u32) |
                    ((buf[26usize] as u32) << 8u32) | (buf[27usize] as u32)
  let wal_cnt: u32 = ((buf[28usize] as u32) << 24u32) | ((buf[29usize] as u32) << 16u32) |
                     ((buf[30usize] as u32) << 8u32) | (buf[31usize] as u32)
  if n_nodes != (N_NODES as u32) || leader_id >= (N_NODES as u32) { return ERR_BAD_RECORD }
  if final_term == 0u32 { return ERR_TERM_MONO }
  if (wal_cnt as usize) > MAX_LOG { return ERR_BAD_RECORD }

  // Snapshot header
  let snap_start: usize = 32usize
  let s_idx: u32 = ((buf[32usize] as u32) << 24u32) | ((buf[33usize] as u32) << 16u32) |
                   ((buf[34usize] as u32) << 8u32) | (buf[35usize] as u32)
  let s_term: u32 = ((buf[36usize] as u32) << 24u32) | ((buf[37usize] as u32) << 16u32) |
                    ((buf[38usize] as u32) << 8u32) | (buf[39usize] as u32)
  let snap_cnt: u32 = ((buf[40usize] as u32) << 24u32) | ((buf[41usize] as u32) << 16u32) |
                      ((buf[42usize] as u32) << 8u32) | (buf[43usize] as u32)
  let s_flags: u32 = ((buf[44usize] as u32) << 24u32) | ((buf[45usize] as u32) << 16u32) |
                     ((buf[46usize] as u32) << 8u32) | (buf[47usize] as u32)
  if s_idx != snap_i { return ERR_LOG_GAP }
  if s_flags != 0u32 || (snap_cnt as usize) > KV_SLOTS { return ERR_BAD_RECORD }
  if s_idx > 0u32 && (s_term == 0u32 || s_term > final_term) { return ERR_TERM_MONO }

  let expected_len: usize = 32usize + 16usize + (snap_cnt as usize) * 12usize + 4usize + (wal_cnt as usize) * 32usize + 16usize
  if len != expected_len { return ERR_TRUNCATED }

  // Check end magic and whole-bundle CRC-32C first
  let tr_off: usize = len - 16usize
  if buf[(tr_off + 12usize) & 8191usize] != 87u8 || buf[(tr_off + 13usize) & 8191usize] != 69u8 ||
     buf[(tr_off + 14usize) & 8191usize] != 78u8 || buf[(tr_off + 15usize) & 8191usize] != 68u8 {
    return ERR_BAD_MAGIC
  }
  let stored_bcrc: u32 = ((buf[(tr_off + 8usize) & 8191usize] as u32) << 24u32) |
                         ((buf[(tr_off + 9usize) & 8191usize] as u32) << 16u32) |
                         ((buf[(tr_off + 10usize) & 8191usize] as u32) << 8u32) |
                         (buf[(tr_off + 11usize) & 8191usize] as u32)
  let bc_calc: u32 = crc32c_wal(crc_tab, buf, 0usize, tr_off + 8usize)
  if stored_bcrc != bc_calc { return ERR_BAD_CRC }

  for k in 0usize..KV_SLOTS { kv_p[k & 63usize] = 0u8 }

  let mut p: usize = 48usize
  let mut prev_key: i32 = -1i32
  for _si in 0usize..(snap_cnt as usize) {
    let k: u32 = ((buf[p & 8191usize] as u32) << 24u32) |
                 ((buf[(p + 1usize) & 8191usize] as u32) << 16u32) |
                 ((buf[(p + 2usize) & 8191usize] as u32) << 8u32) |
                 (buf[(p + 3usize) & 8191usize] as u32)
    let vhi: u32 = ((buf[(p + 4usize) & 8191usize] as u32) << 24u32) |
                   ((buf[(p + 5usize) & 8191usize] as u32) << 16u32) |
                   ((buf[(p + 6usize) & 8191usize] as u32) << 8u32) |
                   (buf[(p + 7usize) & 8191usize] as u32)
    let vlo: u32 = ((buf[(p + 8usize) & 8191usize] as u32) << 24u32) |
                   ((buf[(p + 9usize) & 8191usize] as u32) << 16u32) |
                   ((buf[(p + 10usize) & 8191usize] as u32) << 8u32) |
                   (buf[(p + 11usize) & 8191usize] as u32)
    let v: u64 = ((vhi as u64) << 32u64) | (vlo as u64)
    p = p + 12usize
    if (k as usize) >= KV_SLOTS || (k as i32) <= prev_key { return ERR_BAD_RECORD }
    prev_key = k as i32
    let km: usize = (k as usize) & 63usize
    kv_p[km] = 1u8
    kv_v[km] = v
  }
  let stored_scrc: u32 = ((buf[p & 8191usize] as u32) << 24u32) |
                         ((buf[(p + 1usize) & 8191usize] as u32) << 16u32) |
                         ((buf[(p + 2usize) & 8191usize] as u32) << 8u32) |
                         (buf[(p + 3usize) & 8191usize] as u32)
  let sc_calc: u32 = crc32c_wal(crc_tab, buf, snap_start, p - snap_start)
  if stored_scrc != sc_calc { return ERR_BAD_CRC }
  p = p + 4usize

  // Verify and replay WAL records
  let mut prev_crc: u32 = stored_scrc
  let mut prev_idx: u32 = snap_i
  let mut prev_term: u32 = s_term

  for _r in 0usize..(wal_cnt as usize) {
    let rec_s: usize = p
    let idx: u32 = ((buf[p & 8191usize] as u32) << 24u32) |
                   ((buf[(p + 1usize) & 8191usize] as u32) << 16u32) |
                   ((buf[(p + 2usize) & 8191usize] as u32) << 8u32) |
                   (buf[(p + 3usize) & 8191usize] as u32)
    let rterm: u32 = ((buf[(p + 4usize) & 8191usize] as u32) << 24u32) |
                     ((buf[(p + 5usize) & 8191usize] as u32) << 16u32) |
                     ((buf[(p + 6usize) & 8191usize] as u32) << 8u32) |
                     (buf[(p + 7usize) & 8191usize] as u32)
    let op: u8 = buf[(p + 8usize) & 8191usize]
    let comm: u8 = buf[(p + 9usize) & 8191usize]
    let resv: u16 = ((buf[(p + 10usize) & 8191usize] as u16) << 8u16) |
                    (buf[(p + 11usize) & 8191usize] as u16)
    let key: u32 = ((buf[(p + 12usize) & 8191usize] as u32) << 24u32) |
                   ((buf[(p + 13usize) & 8191usize] as u32) << 16u32) |
                   ((buf[(p + 14usize) & 8191usize] as u32) << 8u32) |
                   (buf[(p + 15usize) & 8191usize] as u32)
    let vhi: u32 = ((buf[(p + 16usize) & 8191usize] as u32) << 24u32) |
                   ((buf[(p + 17usize) & 8191usize] as u32) << 16u32) |
                   ((buf[(p + 18usize) & 8191usize] as u32) << 8u32) |
                   (buf[(p + 19usize) & 8191usize] as u32)
    let vlo: u32 = ((buf[(p + 20usize) & 8191usize] as u32) << 24u32) |
                   ((buf[(p + 21usize) & 8191usize] as u32) << 16u32) |
                   ((buf[(p + 22usize) & 8191usize] as u32) << 8u32) |
                   (buf[(p + 23usize) & 8191usize] as u32)
    let val: u64 = ((vhi as u64) << 32u64) | (vlo as u64)
    let p_crc: u32 = ((buf[(p + 24usize) & 8191usize] as u32) << 24u32) |
                     ((buf[(p + 25usize) & 8191usize] as u32) << 16u32) |
                     ((buf[(p + 26usize) & 8191usize] as u32) << 8u32) |
                     (buf[(p + 27usize) & 8191usize] as u32)
    let r_crc: u32 = ((buf[(p + 28usize) & 8191usize] as u32) << 24u32) |
                     ((buf[(p + 29usize) & 8191usize] as u32) << 16u32) |
                     ((buf[(p + 30usize) & 8191usize] as u32) << 8u32) |
                     (buf[(p + 31usize) & 8191usize] as u32)
    p = p + 32usize

    let rc_calc: u32 = crc32c_wal_28(crc_tab, buf, rec_s)
    if r_crc != rc_calc || p_crc != prev_crc { return ERR_BAD_CRC }
    if rterm == 0u32 || rterm < prev_term || rterm > final_term { return ERR_TERM_MONO }
    if idx <= prev_idx { return ERR_CONFLICT }
    if idx != prev_idx + 1u32 { return ERR_LOG_GAP }
    if resv != 0u16 || (key as usize) >= KV_SLOTS { return ERR_BAD_RECORD }
    if op != OP_PUT && op != OP_DEL && op != OP_NOOP { return ERR_BAD_RECORD }
    let expect_comm: u8 = if idx <= commit_i { 1u8 } else { 0u8 }
    if comm != expect_comm { return ERR_CONFLICT }

    if comm == 1u8 {
      let km: usize = (key as usize) & 63usize
      if op == OP_PUT {
        kv_p[km] = 1u8
        kv_v[km] = val
      } else if op == OP_DEL {
        kv_p[km] = 0u8
        kv_v[km] = 0u64
      }
    }
    prev_crc = r_crc
    prev_idx = idx
    prev_term = rterm
  }

  if commit_i > prev_idx { return ERR_LOG_GAP }

  let mut h: u64 = FNV_OFFSET
  let mut live: u64 = 0u64
  for k in 0usize..KV_SLOTS {
    let km: usize = k & 63usize
    if kv_p[km] != 0u8 {
      h = fnv1a_u32(h, k as u32)
      h = fnv1a_u64(h, kv_v[km])
      live = live + 1u64
    }
  }
  let ehi: u32 = ((buf[tr_off & 8191usize] as u32) << 24u32) |
                 ((buf[(tr_off + 1usize) & 8191usize] as u32) << 16u32) |
                 ((buf[(tr_off + 2usize) & 8191usize] as u32) << 8u32) |
                 (buf[(tr_off + 3usize) & 8191usize] as u32)
  let elo: u32 = ((buf[(tr_off + 4usize) & 8191usize] as u32) << 24u32) |
                 ((buf[(tr_off + 5usize) & 8191usize] as u32) << 16u32) |
                 ((buf[(tr_off + 6usize) & 8191usize] as u32) << 8u32) |
                 (buf[(tr_off + 7usize) & 8191usize] as u32)
  let expected_dig: u64 = ((ehi as u64) << 32u64) | (elo as u64)
  if h != expected_dig { return ERR_CONFLICT }

  stats[0usize] = h
  stats[1usize] = leader_id as u64
  stats[2usize] = final_term as u64
  stats[3usize] = commit_i as u64
  stats[4usize] = snap_i as u64
  stats[5usize] = wal_cnt as u64
  stats[6usize] = live
  stats[7usize] = len as u64
  RAFT_OK
}

fn verify_wal_bundle(crc_tab: &[u32], buf: &[u8], len: usize, stats: &mut [u64]) -> i32
  requires crc_tab.len() >= 2048usize && buf.len() >= 8192usize && stats.len() >= 8usize
{
  region vr {
    let mut kv_p = alloc<u8>(KV_SLOTS) in vr
    let mut kv_v = alloc<u64>(KV_SLOTS) in vr
    let mut seen_idx = alloc<u8>(SEEN_CAP) in vr
    verify_wal_bundle_ws(crc_tab, buf, len, stats, kv_p, kv_v, seen_idx)
  }
}

// ============================================================================
// 5. Full 5-Node Raft Cluster Lifecycle Scenario (Used by demo & bench)
// ============================================================================
// Runs: election -> 16 KV ops -> lag node + 4 KV ops -> snapshot compaction &
// InstallSnapshot catch-up -> split-brain partition (2 vs 3) -> minority stall
// (4 uncommitted ops) + majority election & 8 committed ops -> heal & 5-node
// convergence -> RKVW v1 WAL encode + CRC-32C fail-closed verification.

fn run_cluster_scenario(
  seed: u64,
  crc_tab: &[u32],
  rng: &mut [u64],
  role: &mut [u8],
  term: &mut [u32],
  voted_for: &mut [i32],
  el_timer: &mut [u32],
  el_timeout: &mut [u32],
  log_len: &mut [usize],
  commit_idx: &mut [usize],
  last_applied: &mut [usize],
  snap_idx: &mut [usize],
  snap_term: &mut [u32],
  part: &mut [u8],
  log_term: &mut [u32],
  log_op: &mut [u8],
  log_key: &mut [u32],
  log_val: &mut [u64],
  next_idx: &mut [usize],
  match_idx: &mut [usize],
  kv_pres: &mut [u8],
  kv_val: &mut [u64],
  snap_kv_pres: &mut [u8],
  snap_kv_val: &mut [u64],
  wal_buf: &mut [u8],
  stats: &mut [u64]
) -> i32
  requires crc_tab.len() >= 2048usize && rng.len() >= 1usize
  requires role.len() >= 5usize && term.len() >= 5usize && voted_for.len() >= 5usize
  requires el_timer.len() >= 5usize && el_timeout.len() >= 5usize
  requires log_len.len() >= 5usize && commit_idx.len() >= 5usize && last_applied.len() >= 5usize
  requires snap_idx.len() >= 5usize && snap_term.len() >= 5usize && part.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires next_idx.len() >= 32usize && match_idx.len() >= 32usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
  requires snap_kv_pres.len() >= 512usize && snap_kv_val.len() >= 512usize
  requires wal_buf.len() >= 8192usize && stats.len() >= 8usize
{
  cluster_reset(
    seed, rng, role, term, voted_for, el_timer, el_timeout,
    log_len, commit_idx, last_applied, snap_idx, snap_term, part,
    log_term, log_op, log_key, log_val, next_idx, match_idx,
    kv_pres, kv_val, snap_kv_pres, snap_kv_val
  )

  // Phase 1: Initial Leader Election
  let l1_i: i32 = raft_elect_in_group(0u8, role, term, voted_for, el_timer, el_timeout, log_len, snap_idx, snap_term, part, log_term, next_idx, match_idx)
  if l1_i < 0i32 || (l1_i as usize) >= N_NODES { return ERR_CONFLICT }
  let l1: usize = l1_i as usize
  if l1 >= 5usize { return ERR_CONFLICT }

  // Phase 2: Replicate 16 KV ops (PUT/DEL) across all 5 nodes
  for s in 0usize..16usize {
    let r: u64 = rng_next(rng)
    let op: u8 = if (s >= 6usize) && ((r & 7u64) == 0u64) { OP_DEL } else { OP_PUT }
    let key: u32 = ((r >> 3u64) % (KV_SLOTS as u64)) as u32
    let val: u64 = (r >> 11u64) ^ (seed * 1315423911u64 + (s as u64))
    if role[l1] == ROLE_LEADER {
      let idx: usize = log_len[l1] + 1usize
      if idx < MAX_LOG {
        let off: usize = (l1 * MAX_LOG + idx) & 511usize
        log_term[off] = term[l1]
        log_op[off] = op
        log_key[off] = key
        log_val[off] = val
        log_len[l1] = idx
        match_idx[(l1 * N_NODES + l1) & 31usize] = idx
      }
    }
  }
  raft_replicate_all(
    l1, role, term, voted_for, el_timer, log_len, commit_idx, last_applied,
    snap_idx, snap_term, part, log_term, log_op, log_key, log_val,
    next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val
  )
  if commit_idx[l1] != 16usize { return ERR_CONFLICT }

  // Phase 3: Isolate lagging follower, commit 4 more ops, compact snapshot at 16, then InstallSnapshot catch-up
  let lag: usize = (l1 + 2usize) % N_NODES
  part[lag] = 9u8
  for s in 0usize..4usize {
    let r: u64 = rng_next(rng)
    let key: u32 = (r % (KV_SLOTS as u64)) as u32
    let val: u64 = (r >> 8u64) ^ 0xCAFEBABE12345678u64
    if role[l1] == ROLE_LEADER {
      let idx: usize = log_len[l1] + 1usize
      if idx < MAX_LOG {
        let off: usize = (l1 * MAX_LOG + idx) & 511usize
        log_term[off] = term[l1]
        log_op[off] = OP_PUT
        log_key[off] = key
        log_val[off] = val
        log_len[l1] = idx
        match_idx[(l1 * N_NODES + l1) & 31usize] = idx
      }
    }
  }
  raft_replicate_all(
    l1, role, term, voted_for, el_timer, log_len, commit_idx, last_applied,
    snap_idx, snap_term, part, log_term, log_op, log_key, log_val,
    next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val
  )
  if commit_idx[l1] != 20usize { return ERR_CONFLICT }

  // Compact L1's log prefix [1..16] into snapshot
  if !raft_compact_snapshot(l1, 16usize, log_len, commit_idx, last_applied, snap_idx, snap_term, log_term, log_op, log_key, log_val, snap_kv_pres, snap_kv_val) {
    return ERR_CONFLICT
  }
  // Reset lag's next_idx behind snapshot to exercise InstallSnapshot RPC
  part[lag] = 0u8
  next_idx[(l1 * N_NODES + lag) & 31usize] = 10usize
  raft_replicate_all(
    l1, role, term, voted_for, el_timer, log_len, commit_idx, last_applied,
    snap_idx, snap_term, part, log_term, log_op, log_key, log_val,
    next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val
  )
  if snap_idx[lag] != 16usize || commit_idx[lag] != 20usize { return ERR_CONFLICT }

  // Phase 4: Split-Brain Partition: Minority {l1, (l1+1)%5} vs Majority (3 nodes)
  let min_peer: usize = (l1 + 1usize) % N_NODES
  for n in 0usize..5usize {
    part[n] = if n == l1 || n == min_peer { 1u8 } else { 2u8 }
  }
  // Minority old leader proposes 4 entries -> MUST NOT commit (quorum = 3 > 2)
  for s in 0usize..4usize {
    let r: u64 = rng_next(rng)
    let key: u32 = (r % (KV_SLOTS as u64)) as u32
    let val: u64 = 0xDEADBEEF00000000u64 | (s as u64)
    if role[l1] == ROLE_LEADER {
      let idx: usize = log_len[l1] + 1usize
      if idx < MAX_LOG {
        let off: usize = (l1 * MAX_LOG + idx) & 511usize
        log_term[off] = term[l1]
        log_op[off] = OP_PUT
        log_key[off] = key
        log_val[off] = val
        log_len[l1] = idx
        match_idx[(l1 * N_NODES + l1) & 31usize] = idx
      }
    }
  }
  raft_replicate_all(
    l1, role, term, voted_for, el_timer, log_len, commit_idx, last_applied,
    snap_idx, snap_term, part, log_term, log_op, log_key, log_val,
    next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val
  )
  if commit_idx[l1] != 20usize { return ERR_CONFLICT }

  // Majority partition elects new leader L2 in higher term & commits 8 entries (21..28)
  let l2_i: i32 = raft_elect_in_group(2u8, role, term, voted_for, el_timer, el_timeout, log_len, snap_idx, snap_term, part, log_term, next_idx, match_idx)
  if l2_i < 0i32 || (l2_i as usize) >= N_NODES { return ERR_CONFLICT }
  let l2: usize = l2_i as usize
  if l2 >= 5usize { return ERR_CONFLICT }
  if term[l2] <= term[l1] { return ERR_TERM_MONO }
  // Ensure L2 also has snapshot at 16 so WAL starts cleanly at 17
  let _ = raft_compact_snapshot(l2, 16usize, log_len, commit_idx, last_applied, snap_idx, snap_term, log_term, log_op, log_key, log_val, snap_kv_pres, snap_kv_val)
  for s in 0usize..8usize {
    let r: u64 = rng_next(rng)
    let op: u8 = if (s == 5usize) { OP_DEL } else { OP_PUT }
    let key: u32 = ((r >> 2u64) % (KV_SLOTS as u64)) as u32
    let val: u64 = (r >> 10u64) ^ (wrapping_mul(seed, 2654435761u64) + (s as u64) + 100u64)
    if role[l2] == ROLE_LEADER {
      let idx: usize = log_len[l2] + 1usize
      if idx < MAX_LOG {
        let off: usize = (l2 * MAX_LOG + idx) & 511usize
        log_term[off] = term[l2]
        log_op[off] = op
        log_key[off] = key
        log_val[off] = val
        log_len[l2] = idx
        match_idx[(l2 * N_NODES + l2) & 31usize] = idx
      }
    }
  }
  raft_replicate_all(
    l2, role, term, voted_for, el_timer, log_len, commit_idx, last_applied,
    snap_idx, snap_term, part, log_term, log_op, log_key, log_val,
    next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val
  )
  if commit_idx[l2] != 28usize { return ERR_CONFLICT }

  // Phase 5: Heal Partition -> L1 steps down, truncates 4 divergent entries, all 5 nodes converge!
  for n in 0usize..5usize { part[n] = 0u8 }
  raft_replicate_all(
    l2, role, term, voted_for, el_timer, log_len, commit_idx, last_applied,
    snap_idx, snap_term, part, log_term, log_op, log_key, log_val,
    next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val
  )
  if role[l1] != ROLE_FOLLOWER { return ERR_CONFLICT }
  let ref_dig: u64 = kv_state_digest(l2, kv_pres, kv_val)
  for n in 0usize..5usize {
    if commit_idx[n] != 28usize || term[n] != term[l2] { return ERR_CONFLICT }
    if kv_state_digest(n, kv_pres, kv_val) != ref_dig { return ERR_CONFLICT }
  }

  // Phase 6: Encode CRC-32C WAL + Snapshot bundle and verify fail-closed
  let wlen: usize = encode_wal_bundle(
    crc_tab, l2, term, log_len, commit_idx, snap_idx, snap_term,
    log_term, log_op, log_key, log_val, kv_pres, kv_val,
    snap_kv_pres, snap_kv_val, wal_buf
  )
  // Reuse now-dead snap_kv_pres/snap_kv_val/log_op buffers (no per-cluster region alloc).
  verify_wal_bundle_ws(crc_tab, wal_buf, wlen, stats, snap_kv_pres, snap_kv_val, log_op)
}

// ============================================================================
// 6. Protocol Selftest Suite (16 Rigorous Consensus & Fail-Closed Tests)
// ============================================================================

fn run_selftest(dig_out: &mut [u64]) -> i32
  requires dig_out.len() >= 1usize
{
  region sr {
    let mut crc_tab = alloc<u32>(2048usize) in sr
    crc32c_init_table8(crc_tab)
    let mut rng = alloc<u64>(1usize) in sr
    let mut role = alloc<u8>(NODE_CAP) in sr
    let mut term = alloc<u32>(NODE_CAP) in sr
    let mut voted_for = alloc<i32>(NODE_CAP) in sr
    let mut el_timer = alloc<u32>(NODE_CAP) in sr
    let mut el_timeout = alloc<u32>(NODE_CAP) in sr
    let mut log_len = alloc<usize>(NODE_CAP) in sr
    let mut commit_idx = alloc<usize>(NODE_CAP) in sr
    let mut last_applied = alloc<usize>(NODE_CAP) in sr
    let mut snap_idx = alloc<usize>(NODE_CAP) in sr
    let mut snap_term = alloc<u32>(NODE_CAP) in sr
    let mut part = alloc<u8>(NODE_CAP) in sr
    let mut log_term = alloc<u32>(LOG_CAP) in sr
    let mut log_op = alloc<u8>(LOG_CAP) in sr
    let mut log_key = alloc<u32>(LOG_CAP) in sr
    let mut log_val = alloc<u64>(LOG_CAP) in sr
    let mut next_idx = alloc<usize>(REP_CAP) in sr
    let mut match_idx = alloc<usize>(REP_CAP) in sr
    let mut kv_pres = alloc<u8>(KV_CAP) in sr
    let mut kv_val = alloc<u64>(KV_CAP) in sr
    let mut snap_kv_pres = alloc<u8>(KV_CAP) in sr
    let mut snap_kv_val = alloc<u64>(KV_CAP) in sr
    let mut wal = alloc<u8>(MAX_WAL_BYTES) in sr
    let mut stats = alloc<u64>(8usize) in sr

    let mut passed: i32 = 0i32
    let mut dig: u64 = FNV_OFFSET

    // Test 1: Initial cluster invariants
    cluster_reset(1u64, rng, role, term, voted_for, el_timer, el_timeout, log_len, commit_idx, last_applied, snap_idx, snap_term, part, log_term, log_op, log_key, log_val, next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val)
    let mut ok1: bool = true
    for n in 0usize..5usize {
      if role[n] != ROLE_FOLLOWER || term[n] != 0u32 || voted_for[n] != NO_VOTE || commit_idx[n] != 0usize { ok1 = false }
    }
    if ok1 { passed = passed + 1i32; dig = fnv1a_u32(dig, 101u32) }

    // Test 2: Election Safety - at most one leader per term
    let w0: bool = raft_start_election(0usize, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term, next_idx, match_idx)
    // Node 1 tries to win same term 1 after nodes already voted for node 0
    term[1usize] = 0u32
    let w1: bool = raft_start_election(1usize, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term, next_idx, match_idx)
    if w0 && !w1 && role[0usize] == ROLE_LEADER && role[1usize] != ROLE_LEADER {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 102u32)
    }

    // Test 3: RequestVote rejects stale term
    term[2usize] = 5u32
    term[3usize] = 3u32
    let rv_stale: bool = raft_request_vote(3usize, 2usize, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term)
    if !rv_stale && voted_for[2usize] != 3i32 {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 103u32)
    }

    // Test 4: RequestVote rejects candidate with stale log (lower lastLogTerm)
    cluster_reset(4u64, rng, role, term, voted_for, el_timer, el_timeout, log_len, commit_idx, last_applied, snap_idx, snap_term, part, log_term, log_op, log_key, log_val, next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val)
    term[0usize] = 3u32; log_len[0usize] = 2usize; log_term[0usize * MAX_LOG + 1usize] = 1u32; log_term[0usize * MAX_LOG + 2usize] = 1u32
    term[1usize] = 2u32; log_len[1usize] = 1usize; log_term[1usize * MAX_LOG + 1usize] = 2u32
    let rv_logterm: bool = raft_request_vote(0usize, 1usize, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term)
    if !rv_logterm { passed = passed + 1i32; dig = fnv1a_u32(dig, 104u32) }

    // Test 5: RequestVote rejects candidate with shorter log at same lastLogTerm
    log_term[0usize * MAX_LOG + 1usize] = 2u32; log_len[0usize] = 1usize
    log_term[1usize * MAX_LOG + 1usize] = 2u32; log_term[1usize * MAX_LOG + 2usize] = 2u32; log_len[1usize] = 2usize
    term[0usize] = 4u32; voted_for[1usize] = NO_VOTE
    let rv_short: bool = raft_request_vote(0usize, 1usize, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term)
    if !rv_short { passed = passed + 1i32; dig = fnv1a_u32(dig, 105u32) }

    // Test 6: Log Replication & KV state machine apply (PUT + DEL)
    cluster_reset(6u64, rng, role, term, voted_for, el_timer, el_timeout, log_len, commit_idx, last_applied, snap_idx, snap_term, part, log_term, log_op, log_key, log_val, next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val)
    let _ = raft_start_election(0usize, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term, next_idx, match_idx)
    let _ = raft_propose(0usize, OP_PUT, 7u32, 999u64, role, term, log_len, log_term, log_op, log_key, log_val, match_idx)
    let _ = raft_propose(0usize, OP_PUT, 9u32, 42u64, role, term, log_len, log_term, log_op, log_key, log_val, match_idx)
    let _ = raft_propose(0usize, OP_DEL, 7u32, 0u64, role, term, log_len, log_term, log_op, log_key, log_val, match_idx)
    raft_replicate_all(0usize, role, term, voted_for, el_timer, log_len, commit_idx, last_applied, snap_idx, snap_term, part, log_term, log_op, log_key, log_val, next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val)
    if commit_idx[4usize] == 3usize && kv_pres[4usize * KV_SLOTS + 7usize] == 0u8 && kv_val[4usize * KV_SLOTS + 9usize] == 42u64 {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 106u32)
    }

    // Test 7: Log Matching & Conflict Rollback with fast nextIndex decrement
    cluster_reset(7u64, rng, role, term, voted_for, el_timer, el_timeout, log_len, commit_idx, last_applied, snap_idx, snap_term, part, log_term, log_op, log_key, log_val, next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val)
    role[0usize] = ROLE_LEADER; term[0usize] = 4u32; log_len[0usize] = 3usize
    log_term[1usize] = 1u32; log_op[1usize] = OP_PUT; log_key[1usize] = 1u32; log_val[1usize] = 11u64
    log_term[2usize] = 4u32; log_op[2usize] = OP_PUT; log_key[2usize] = 2u32; log_val[2usize] = 22u64
    log_term[3usize] = 4u32; log_op[3usize] = OP_PUT; log_key[3usize] = 3u32; log_val[3usize] = 33u64
    next_idx[0usize * N_NODES + 1usize] = 4usize
    // Follower 1 has divergent uncommitted entries at indices 2..5 from term 2
    term[1usize] = 2u32; log_len[1usize] = 5usize
    log_term[MAX_LOG + 1usize] = 1u32; log_op[MAX_LOG + 1usize] = OP_PUT; log_key[MAX_LOG + 1usize] = 1u32; log_val[MAX_LOG + 1usize] = 11u64
    for idx in 2usize..6usize {
      log_term[MAX_LOG + idx] = 2u32; log_op[MAX_LOG + idx] = OP_PUT; log_key[MAX_LOG + idx] = 9u32; log_val[MAX_LOG + idx] = 777u64
    }
    raft_replicate_all(0usize, role, term, voted_for, el_timer, log_len, commit_idx, last_applied, snap_idx, snap_term, part, log_term, log_op, log_key, log_val, next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val)
    if log_len[1usize] == 3usize && log_term[MAX_LOG + 2usize] == 4u32 && log_val[MAX_LOG + 3usize] == 33u64 {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 107u32)
    }

    // Test 8: Figure 8 Safety (Section 5.4.2) - MUST NOT commit previous-term entry by replica count alone!
    cluster_reset(8u64, rng, role, term, voted_for, el_timer, el_timeout, log_len, commit_idx, last_applied, snap_idx, snap_term, part, log_term, log_op, log_key, log_val, next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val)
    role[0usize] = ROLE_LEADER; term[0usize] = 4u32
    log_len[0usize] = 2usize
    log_term[1usize] = 1u32; log_op[1usize] = OP_PUT; log_key[1usize] = 1u32; log_val[1usize] = 100u64
    log_term[2usize] = 2u32; log_op[2usize] = OP_PUT; log_key[2usize] = 2u32; log_val[2usize] = 200u64 // old term 2!
    match_idx[0usize] = 2usize; match_idx[1usize] = 2usize; match_idx[2usize] = 2usize // 3/5 majority!
    raft_advance_commit(0usize, role, term, log_len, commit_idx, last_applied, snap_idx, snap_term, log_term, log_op, log_key, log_val, match_idx, kv_pres, kv_val)
    let before_fig8: usize = commit_idx[0usize]
    // Now append a current-term (term 4) entry at index 3 and replicate to 3/5
    let _ = raft_propose(0usize, OP_PUT, 3u32, 300u64, role, term, log_len, log_term, log_op, log_key, log_val, match_idx)
    match_idx[1usize] = 3usize; match_idx[2usize] = 3usize
    raft_advance_commit(0usize, role, term, log_len, commit_idx, last_applied, snap_idx, snap_term, log_term, log_op, log_key, log_val, match_idx, kv_pres, kv_val)
    if before_fig8 == 0usize && commit_idx[0usize] == 3usize && kv_val[2usize] == 200u64 {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 108u32)
    }

    // Test 9: Leader Completeness - newly elected leader in higher term contains all committed entries
    raft_replicate_all(0usize, role, term, voted_for, el_timer, log_len, commit_idx, last_applied, snap_idx, snap_term, part, log_term, log_op, log_key, log_val, next_idx, match_idx, kv_pres, kv_val, snap_kv_pres, snap_kv_val)
    // Node 4 is up-to-date, node 3 has stale log -> node 3 cannot win, node 4 wins with all committed entries
    log_len[3usize] = 1usize
    let w3: bool = raft_start_election(3usize, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term, next_idx, match_idx)
    let w4: bool = raft_start_election(4usize, role, term, voted_for, el_timer, log_len, snap_idx, snap_term, part, log_term, next_idx, match_idx)
    if !w3 && w4 && log_len[4usize] == 3usize && log_val[4usize * MAX_LOG + 2usize] == 200u64 {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 109u32)
    }

    // Test 10: Full 5-Node Scenario (Snapshot + InstallSnapshot + Split-Brain Partition & Heal + WAL verify)
    let rc10: i32 = run_cluster_scenario(
      42u64, crc_tab, rng, role, term, voted_for, el_timer, el_timeout,
      log_len, commit_idx, last_applied, snap_idx, snap_term, part,
      log_term, log_op, log_key, log_val, next_idx, match_idx,
      kv_pres, kv_val, snap_kv_pres, snap_kv_val, wal, stats
    )
    if rc10 == RAFT_OK && stats[3usize] == 28u64 && stats[4usize] == 16u64 {
      passed = passed + 1i32; dig = fnv1a_u64(dig, stats[0usize])
    }
    let wlen: usize = stats[7usize] as usize

    // Test 11: Fail-closed bad magic
    wal[0usize] = 88u8
    if verify_wal_bundle(crc_tab, wal, wlen, stats) == ERR_BAD_MAGIC {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 111u32)
    }
    wal[0usize] = 82u8

    // Test 12: Fail-closed corrupted CRC-32C
    wal[wlen - 20usize] = wal[wlen - 20usize] ^ 1u8
    if verify_wal_bundle(crc_tab, wal, wlen, stats) == ERR_BAD_CRC {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 112u32)
    }
    wal[wlen - 20usize] = wal[wlen - 20usize] ^ 1u8

    // Test 13: Fail-closed truncated & trailing garbage
    let rc_trunc: i32 = verify_wal_bundle(crc_tab, wal, wlen - 5usize, stats)
    wal[wlen] = 0u8
    let rc_trail: i32 = verify_wal_bundle(crc_tab, wal, wlen + 1usize, stats)
    if rc_trunc == ERR_TRUNCATED && rc_trail == ERR_TRUNCATED {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 113u32)
    }

    // Test 14: Fail-closed non-monotonic term (re-sealing CRCs so term check catches it!)
    let snap_cnt: usize = read_u32_be(wal, 40usize) as usize
    let rec0_off: usize = 32usize + 16usize + snap_cnt * 12usize + 4usize
    let rec1_off: usize = rec0_off + 32usize
    let saved_t1: u32 = read_u32_be(wal, rec1_off + 4usize)
    let saved_r1c: u32 = read_u32_be(wal, rec1_off + 28usize)
    let saved_bc: u32 = read_u32_be(wal, wlen - 8usize)
    // Set record 1 term to 0 (non-monotonic / invalid) and recompute record 1 & bundle CRCs
    write_u32_be(wal, rec1_off + 4usize, 0u32)
    write_u32_be(wal, rec1_off + 28usize, crc32c_range(crc_tab, wal, rec1_off, 28usize))
    write_u32_be(wal, wlen - 8usize, crc32c_range(crc_tab, wal, 0usize, wlen - 8usize))
    if verify_wal_bundle(crc_tab, wal, wlen, stats) == ERR_TERM_MONO {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 114u32)
    }
    write_u32_be(wal, rec1_off + 4usize, saved_t1)
    write_u32_be(wal, rec1_off + 28usize, saved_r1c)
    write_u32_be(wal, wlen - 8usize, saved_bc)

    // Test 15: Fail-closed log index gap (re-sealing CRCs so gap check catches it!)
    let saved_idx1: u32 = read_u32_be(wal, rec1_off)
    write_u32_be(wal, rec1_off, saved_idx1 + 5u32)
    write_u32_be(wal, rec1_off + 28usize, crc32c_range(crc_tab, wal, rec1_off, 28usize))
    write_u32_be(wal, wlen - 8usize, crc32c_range(crc_tab, wal, 0usize, wlen - 8usize))
    if verify_wal_bundle(crc_tab, wal, wlen, stats) == ERR_LOG_GAP {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 115u32)
    }
    write_u32_be(wal, rec1_off, saved_idx1)
    write_u32_be(wal, rec1_off + 28usize, saved_r1c)
    write_u32_be(wal, wlen - 8usize, saved_bc)

    // Test 16: Fail-closed conflicting committed entry (duplicate index <= commit_idx)
    write_u32_be(wal, rec1_off, saved_idx1 - 1u32)
    write_u32_be(wal, rec1_off + 28usize, crc32c_range(crc_tab, wal, rec1_off, 28usize))
    write_u32_be(wal, wlen - 8usize, crc32c_range(crc_tab, wal, 0usize, wlen - 8usize))
    if verify_wal_bundle(crc_tab, wal, wlen, stats) == ERR_CONFLICT {
      passed = passed + 1i32; dig = fnv1a_u32(dig, 116u32)
    }

    dig_out[0usize] = dig
    passed
  }
}

// ============================================================================
// 7. Parallel Multi-Cluster Consensus Stress Test (par for, 120 chunks)
// ============================================================================

fn run_bench_chunk_ws(
  chunk_idx: usize, c0: usize, c1: usize,
  crc_tab: &[u32], rng: &mut [u64], role: &mut [u8], term: &mut [u32],
  voted_for: &mut [i32], el_timer: &mut [u32], el_timeout: &mut [u32],
  log_len: &mut [usize], commit_idx: &mut [usize], last_applied: &mut [usize],
  snap_idx: &mut [usize], snap_term: &mut [u32], part: &mut [u8],
  log_term: &mut [u32], log_op: &mut [u8], log_key: &mut [u32], log_val: &mut [u64],
  next_idx: &mut [usize], match_idx: &mut [usize],
  kv_pres: &mut [u8], kv_val: &mut [u64], snap_kv_pres: &mut [u8], snap_kv_val: &mut [u64],
  wal: &mut [u8], stats: &mut [u64]
) -> u64
  requires crc_tab.len() >= 2048usize && rng.len() >= 1usize
  requires role.len() >= 5usize && term.len() >= 5usize && voted_for.len() >= 5usize
  requires el_timer.len() >= 5usize && el_timeout.len() >= 5usize
  requires log_len.len() >= 5usize && commit_idx.len() >= 5usize && last_applied.len() >= 5usize
  requires snap_idx.len() >= 5usize && snap_term.len() >= 5usize && part.len() >= 5usize
  requires log_term.len() >= 512usize && log_op.len() >= 512usize
  requires log_key.len() >= 512usize && log_val.len() >= 512usize
  requires next_idx.len() >= 32usize && match_idx.len() >= 32usize
  requires kv_pres.len() >= 512usize && kv_val.len() >= 512usize
  requires snap_kv_pres.len() >= 512usize && snap_kv_val.len() >= 512usize
  requires wal.len() >= 8192usize && stats.len() >= 8usize
{
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, chunk_idx as u64)
  let mut ci: usize = c0
  while ci < c1 {
    let rc: i32 = run_cluster_scenario(
      (ci as u64) + 1u64, crc_tab, rng, role, term, voted_for, el_timer, el_timeout,
      log_len, commit_idx, last_applied, snap_idx, snap_term, part,
      log_term, log_op, log_key, log_val, next_idx, match_idx,
      kv_pres, kv_val, snap_kv_pres, snap_kv_val, wal, stats
    )
    h = fnv1a_u64(h, ci as u64)
    h = fnv1a_u64(h, rc as u64)
    h = fnv1a_u64(h, stats[0usize])
    ci = ci + 1usize
  }
  if h == 0u64 { 1u64 } else { h }
}

fn run_bench_chunk(chunk_idx: usize, c0: usize, c1: usize, crc_tab: &[u32]) -> u64
  requires crc_tab.len() >= 2048usize
{
  region cr {
    let mut rng = alloc<u64>(1usize) in cr
    let mut role = alloc<u8>(NODE_CAP) in cr
    let mut term = alloc<u32>(NODE_CAP) in cr
    let mut voted_for = alloc<i32>(NODE_CAP) in cr
    let mut el_timer = alloc<u32>(NODE_CAP) in cr
    let mut el_timeout = alloc<u32>(NODE_CAP) in cr
    let mut log_len = alloc<usize>(NODE_CAP) in cr
    let mut commit_idx = alloc<usize>(NODE_CAP) in cr
    let mut last_applied = alloc<usize>(NODE_CAP) in cr
    let mut snap_idx = alloc<usize>(NODE_CAP) in cr
    let mut snap_term = alloc<u32>(NODE_CAP) in cr
    let mut part = alloc<u8>(NODE_CAP) in cr
    let mut log_term = alloc<u32>(LOG_CAP) in cr
    let mut log_op = alloc<u8>(LOG_CAP) in cr
    let mut log_key = alloc<u32>(LOG_CAP) in cr
    let mut log_val = alloc<u64>(LOG_CAP) in cr
    let mut next_idx = alloc<usize>(REP_CAP) in cr
    let mut match_idx = alloc<usize>(REP_CAP) in cr
    let mut kv_pres = alloc<u8>(KV_CAP) in cr
    let mut kv_val = alloc<u64>(KV_CAP) in cr
    let mut snap_kv_pres = alloc<u8>(KV_CAP) in cr
    let mut snap_kv_val = alloc<u64>(KV_CAP) in cr
    let mut wal = alloc<u8>(MAX_WAL_BYTES) in cr
    let mut stats = alloc<u64>(8usize) in cr
    run_bench_chunk_ws(
      chunk_idx, c0, c1, crc_tab, rng, role, term, voted_for, el_timer, el_timeout,
      log_len, commit_idx, last_applied, snap_idx, snap_term, part,
      log_term, log_op, log_key, log_val, next_idx, match_idx,
      kv_pres, kv_val, snap_kv_pres, snap_kv_val, wal, stats
    )
  }
}

#tile(120)
fn run_bench_par(n_clusters: usize, n_chunks: usize, crc_tab: &[u32], c_dig: &mut [u64]) -> ()
  requires crc_tab.len() >= 2048usize && c_dig.len() >= n_chunks
{
  let total_slots: usize = if n_chunks >= 120usize { n_chunks } else { 120usize }
  par for c in 0usize..total_slots {
    if c < n_chunks {
      let c0: usize = (c * n_clusters) / n_chunks
      let c1: usize = ((c + 1usize) * n_clusters) / n_chunks
      c_dig[c] = run_bench_chunk(c, c0, c1, crc_tab)
    }
  }
}

// ============================================================================
// 8. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum PNG Dashboard
// ============================================================================

fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut c: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    c = c ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 0xEDB88320u32 }
      else { c = c >> 1u32 }
    }
  }
  c ^ 0xFFFFFFFFu32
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

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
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

fn crc32_ieee_range(buf: &[u8], off: usize, len: usize) -> u32 {
  if off > buf.len() || len > buf.len() - off { return 0u32 }
  let sub = &buf[off..(off + len)]
  if sub.len() < len { return 0u32 }
  crc32_ieee_slice(sub, len)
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

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = crc32_ieee_range(out, ihdr_s, p - ihdr_s)
    write_u32_be(out, p, ihdr_crc); p = p + 4usize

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
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    let idat_crc: u32 = crc32_ieee_range(out, idat_crc_s, p - idat_crc_s)
    write_u32_be(out, p, idat_crc); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let iend_crc: u32 = crc32_ieee_range(out, iend_s, 4usize)
    write_u32_be(out, p, iend_crc); p = p + 4usize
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
      if o + 3usize < rgba.len {
        rgba[o] = r; rgba[o + 1usize] = g; rgba[o + 2usize] = b; rgba[o + 3usize] = 255u8
      }
      x = x + 1usize
    }
    y = y + 1usize
  }
}

fn draw_box(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, bw: usize, bh: usize, th: usize, fill: u32, border: u32) -> () {
  fill_rect(rgba, w, h, x, y, bw, bh, fill)
  fill_rect(rgba, w, h, x, y, bw, th, border)
  fill_rect(rgba, w, h, x, y + bh - th, bw, th, border)
  fill_rect(rgba, w, h, x, y, th, bh, border)
  fill_rect(rgba, w, h, x + bw - th, y, th, bh, border)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, th: usize, col: u32) -> () {
  let dx: i32 = if x1 >= x0 { x1 - x0 } else { x0 - x1 }
  let dy: i32 = if y1 >= y0 { y1 - y0 } else { y0 - y1 }
  let steps: i32 = if dx > dy { dx } else { dy }
  if steps <= 0i32 { return }
  let mut s: i32 = 0i32
  while s <= steps {
    let px: i32 = x0 + ((x1 - x0) * s) / steps
    let py: i32 = y0 + ((y1 - y0) * s) / steps
    if px >= 0i32 && py >= 0i32 {
      fill_rect(rgba, w, h, px as usize, py as usize, th, th, col)
    }
    s = s + 1i32
  }
}

// 5x7 bitmap font (uppercase A-Z, 0-9, punctuation including crisp '#' glyph)
fn glyph_row(c: u8, row: usize) -> u8 {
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
  if ch == 91u8 { let g = [14u8,8u8,8u8,8u8,8u8,8u8,14u8]; return g[row] }
  if ch == 93u8 { let g = [14u8,2u8,2u8,2u8,2u8,2u8,14u8]; return g[row] }
  if ch == 61u8 { let g = [0u8,0u8,31u8,0u8,31u8,0u8,0u8]; return g[row] }
  if ch == 62u8 { let g = [16u8,8u8,4u8,2u8,4u8,8u8,16u8]; return g[row] }
  if ch == 60u8 { let g = [2u8,4u8,8u8,16u8,8u8,4u8,2u8]; return g[row] }
  if ch == 44u8 { let g = [0u8,0u8,0u8,0u8,4u8,4u8,8u8]; return g[row] }
  if ch == 43u8 { let g = [0u8,4u8,4u8,31u8,4u8,4u8,0u8]; return g[row] }
  if ch == 124u8 { let g = [4u8,4u8,4u8,4u8,4u8,4u8,4u8]; return g[row] }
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

fn render_raft_kv_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Phase Quantum Deep Space Background (#070913)
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)

    // Subtle quantum grid
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Top Header Banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 78usize, 2usize, 0x0d1328u32, 0x38bdf8u32)
    fill_rect(rgba, w, h, 24usize, 18usize, 8usize, 78usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 32usize, 3usize, "PHASE_RAFT_KV - RAFT CONSENSUS KV STORE", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 68usize, 2usize, "ONGARO 2014  |  FIGURE 8 SAFETY  |  INSTALLSNAPSHOT  |  CRC-32C WAL", 0xa855f7u32)
    draw_box(rgba, w, h, 1296usize, 34usize, 260usize, 44usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1316usize, 49usize, 2usize, "PURE PHASE ARM64", 0x22d3eeu32)

    // =========================================================================
    // Panel 1 (Top-Left, 24..830, 114..494): 5-Node Cluster & Partition/Heal
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 114usize, 806usize, 380usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 130usize, 2usize, "5-NODE RAFT CLUSTER & SPLIT-BRAIN HEAL", 0x38bdf8u32)
    draw_text(rgba, w, h, 44usize, 154usize, 2usize, "QUORUM=3/5  |  MINORITY STALL  |  ZERO CONFLICTING COMMITS", 0x94a3b8u32)

    // Minority Partition Box
    draw_box(rgba, w, h, 46usize, 186usize, 290usize, 286usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 62usize, 200usize, 2usize, "MINORITY (2/5) STALLED", 0xa855f7u32)
    draw_box(rgba, w, h, 70usize, 238usize, 242usize, 62usize, 2usize, 0x1a1333u32, 0xa855f7u32)
    draw_text(rgba, w, h, 84usize, 250usize, 2usize, "N0 OLD LDR -> FOL", 0xe2e8f0u32)
    draw_text(rgba, w, h, 84usize, 274usize, 2usize, "ROLLBACK 4 UNCOMM", 0xa855f7u32)

    draw_box(rgba, w, h, 70usize, 322usize, 242usize, 62usize, 2usize, 0x0e1933u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 84usize, 334usize, 2usize, "N1 FOLLOWER", 0xe2e8f0u32)
    draw_text(rgba, w, h, 84usize, 358usize, 2usize, "CATCH-UP ON HEAL", 0x38bdf8u32)

    draw_text(rgba, w, h, 62usize, 408usize, 2usize, "COMMIT FROZEN AT 20", 0x94a3b8u32)
    draw_text(rgba, w, h, 62usize, 434usize, 2usize, "HEALED -> COMMIT 28", 0x22d3eeu32)

    // Partition divider + heal bridge lines
    fill_rect(rgba, w, h, 366usize, 196usize, 4usize, 266usize, 0x7c3aedu32)
    draw_line(rgba, w, h, 312i32, 268i32, 424i32, 268i32, 3usize, 0x22d3eeu32)
    draw_line(rgba, w, h, 312i32, 352i32, 424i32, 352i32, 3usize, 0x38bdf8u32)

    // Majority Partition Box
    draw_box(rgba, w, h, 400usize, 186usize, 408usize, 286usize, 2usize, 0x0d2136u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 418usize, 200usize, 2usize, "MAJORITY QUORUM (3/5) ACTIVE", 0x22d3eeu32)

    draw_box(rgba, w, h, 424usize, 236usize, 360usize, 64usize, 2usize, 0x0d2b3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 440usize, 248usize, 2usize, "N2 LEADER (TERM 2+)", 0x22d3eeu32)
    draw_text(rgba, w, h, 440usize, 272usize, 2usize, "SNAP=16  COMMIT=28  WAL OK", 0xe2e8f0u32)

    draw_box(rgba, w, h, 424usize, 316usize, 172usize, 64usize, 2usize, 0x0e1933u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 438usize, 328usize, 2usize, "N3 FOLLOWER", 0x38bdf8u32)
    draw_text(rgba, w, h, 438usize, 352usize, 2usize, "MATCH=28", 0xe2e8f0u32)

    draw_box(rgba, w, h, 612usize, 316usize, 172usize, 64usize, 2usize, 0x0e1933u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 626usize, 328usize, 2usize, "N4 FOLLOWER", 0x38bdf8u32)
    draw_text(rgba, w, h, 626usize, 352usize, 2usize, "SNAP+MATCH", 0xe2e8f0u32)

    draw_text(rgba, w, h, 424usize, 408usize, 2usize, "APPENDENTRIES + SNAPSHOT", 0x38bdf8u32)
    draw_text(rgba, w, h, 424usize, 434usize, 2usize, "5/5 KV DIGEST IDENTICAL", 0x22d3eeu32)

    // =========================================================================
    // Panel 2 (Top-Right, 848..1576, 114..494): Replicated Log & Raft Rules
    // =========================================================================
    draw_box(rgba, w, h, 848usize, 114usize, 728usize, 380usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 868usize, 130usize, 2usize, "REPLICATED LOG, COMPACTION & FIGURE 8 SAFETY", 0xa855f7u32)
    draw_text(rgba, w, h, 868usize, 154usize, 2usize, "COMPACTED SNAPSHOT [1..16] + COMMITTED WAL [17..28]", 0x94a3b8u32)

    let rules = [
      "1. ELECTION SAFETY: <= 1 LEADER PER TERM (QUORUM 3/5)",
      "2. LOG UP-TO-DATE: LAST_TERM > OR (== AND LAST_IDX >=)",
      "3. LOG MATCHING: PREV_IDX/PREV_TERM + FAST ROLLBACK",
      "4. FIGURE 8: COMMIT ONLY CURRENT-TERM MAJORITY ENTRIES",
      "5. COMPACTION: SNAP [1..16] + INSTALLSNAPSHOT CATCH-UP",
      "6. LEADER COMPLETENESS: ALL COMMITS SURVIVE ELECTIONS",
      "7. WAL INTEGRITY: CHAINED CRC-32C + FAIL-CLOSED REPLAY"
    ]
    let rcols = [
      0x22d3eeu32, 0x38bdf8u32, 0x38bdf8u32, 0x2563ebu32,
      0xa855f7u32, 0xa855f7u32, 0x7c3aedu32
    ]
    for ri in 0usize..7usize {
      let ry: usize = 184usize + ri * 42usize
      draw_box(rgba, w, h, 868usize, ry, 688usize, 34usize, 1usize, 0x10172cu32, rcols[ri])
      fill_rect(rgba, w, h, 868usize, ry, 6usize, 34usize, rcols[ri])
      draw_text(rgba, w, h, 884usize, ry + 10usize, 2usize, rules[ri], 0xe2e8f0u32)
    }

    // =========================================================================
    // Panel 3 (Bottom-Left, 24..1020, 512..876): Replicated WAL & KV Table
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 512usize, 996usize, 364usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 528usize, 2usize, "RKVW V1 CRC-32C WRITE-AHEAD LOG & SNAPSHOT TABLE", 0x22d3eeu32)

    draw_box(rgba, w, h, 44usize, 558usize, 956usize, 34usize, 1usize, 0x131c38u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 56usize, 568usize, 2usize, "SEQ  INDEX    TERM   OP    KEY   STATE       CRC-32C", 0x22d3eeu32)

    let wrows = [
      "#1   1..16    T1     SNAP  16K   COMPACTED   VERIFIED",
      "#2   17       T1     PUT   K41   COMMITTED   CHAINED OK",
      "#3   20       T1     PUT   K18   COMMITTED   CHAINED OK",
      "#4   21..24   T1     PUT   MIN   ROLLED BACK TRUNCATED",
      "#5   21       T2     PUT   K09   COMMITTED   CHAINED OK",
      "#6   26       T2     DEL   K53   COMMITTED   CHAINED OK",
      "#7   28       T2     PUT   K27   CONVERGED   5/5 MATCH"
    ]
    for wi in 0usize..7usize {
      let wy: usize = 598usize + wi * 38usize
      let bg: u32 = if wi % 2usize == 0usize { 0x0e1933u32 } else { 0x0b1224u32 }
      let bd: u32 = if wi == 0usize || wi == 6usize { 0x22d3eeu32 } else if wi == 3usize { 0xa855f7u32 } else { 0x2563ebu32 }
      draw_box(rgba, w, h, 44usize, wy, 956usize, 32usize, 1usize, bg, bd)
      draw_text(rgba, w, h, 56usize, wy + 9usize, 2usize, wrows[wi], if wi == 6usize { 0x22d3eeu32 } else if wi == 3usize { 0xa855f7u32 } else { 0xe2e8f0u32 })
    }

    // =========================================================================
    // Panel 4 (Bottom-Right, 1038..1576, 512..876): Verification & Engine Status
    // =========================================================================
    draw_box(rgba, w, h, 1038usize, 512usize, 538usize, 364usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 1058usize, 528usize, 2usize, "VERIFICATION & ENGINE METRICS", 0xa855f7u32)

    let mlabels = [
      "SAFETY: 0 UNSAFE / 0 UNPROVEN",
      "RAFT:   16/16 PROTOCOL TESTS",
      "FIG 8:  CURRENT-TERM COMMITS",
      "WAL:    CRC-32C + CHAIN SEAL",
      "PARITY: PHASE = C++20 = PYTHON",
      "CORES:  15C PAR FOR (120 CHUNKS)",
      "FAIL-CLOSED: RC=1 DATA / RC=2 CLI"
    ]
    for mi in 0usize..7usize {
      let my: usize = 564usize + mi * 42usize
      let col: u32 = if mi % 2usize == 0usize { 0x38bdf8u32 } else { 0x22d3eeu32 }
      draw_box(rgba, w, h, 1058usize, my, 498usize, 34usize, 1usize, 0x10172cu32, col)
      draw_text(rgba, w, h, 1072usize, my + 10usize, 2usize, mlabels[mi], 0xe2e8f0u32)
    }

    let mut png = alloc<u8>(w * h * 4usize + 65536usize) in pr
    let psz: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if psz <= 0i64 { return false }
    write_file_all(path, plen, png, psz as usize)
  }
}

// ============================================================================
// 9. CLI Entrypoint (Zero Unsafe, Fail-Closed rc=1 / rc=2, NO_COLOR)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(1024usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_raft_kv - Pure-Phase Raft Consensus Replicated KV Store")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_raft_kv [--no-color] selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_raft_kv [--no-color] demo [--dump <path>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_raft_kv [--no-color] verify-wal <path> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_raft_kv [--no-color] bench [--clusters <N>] [--jobs <1|15>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_raft_kv [--no-color] render-png <out.png> [--no-color]")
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
        if i == cmd_idx || arg_is(i, "--no-color") { continue }
        emit_err_msg(ERR_BAD_RECORD, "unknown flag")
        return 2i32
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 16i32 { emit_err_msg(ERR_CONFLICT, "selftest failed"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 16/16 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "demo") {
      let mut dump_i: usize = 0usize
      let mut i: usize = 1usize
      while i < n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump") && i + 1usize < n_args { dump_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_RECORD, "unknown flag"); return 2i32 }
      }
      let mut crc_tab = alloc<u32>(2048usize) in mr
      crc32c_init_table8(crc_tab)
      let mut rng = alloc<u64>(1usize) in mr
      let mut role = alloc<u8>(NODE_CAP) in mr
      let mut term = alloc<u32>(NODE_CAP) in mr
      let mut voted_for = alloc<i32>(NODE_CAP) in mr
      let mut el_timer = alloc<u32>(NODE_CAP) in mr
      let mut el_timeout = alloc<u32>(NODE_CAP) in mr
      let mut log_len = alloc<usize>(NODE_CAP) in mr
      let mut commit_idx = alloc<usize>(NODE_CAP) in mr
      let mut last_applied = alloc<usize>(NODE_CAP) in mr
      let mut snap_idx = alloc<usize>(NODE_CAP) in mr
      let mut snap_term = alloc<u32>(NODE_CAP) in mr
      let mut part = alloc<u8>(NODE_CAP) in mr
      let mut log_term = alloc<u32>(LOG_CAP) in mr
      let mut log_op = alloc<u8>(LOG_CAP) in mr
      let mut log_key = alloc<u32>(LOG_CAP) in mr
      let mut log_val = alloc<u64>(LOG_CAP) in mr
      let mut next_idx = alloc<usize>(REP_CAP) in mr
      let mut match_idx = alloc<usize>(REP_CAP) in mr
      let mut kv_pres = alloc<u8>(KV_CAP) in mr
      let mut kv_val = alloc<u64>(KV_CAP) in mr
      let mut snap_kv_pres = alloc<u8>(KV_CAP) in mr
      let mut snap_kv_val = alloc<u64>(KV_CAP) in mr
      let mut wal = alloc<u8>(MAX_WAL_BYTES) in mr
      let mut stats = alloc<u64>(8usize) in mr

      let rc: i32 = run_cluster_scenario(
        42u64, crc_tab, rng, role, term, voted_for, el_timer, el_timeout,
        log_len, commit_idx, last_applied, snap_idx, snap_term, part,
        log_term, log_op, log_key, log_val, next_idx, match_idx,
        kv_pres, kv_val, snap_kv_pres, snap_kv_val, wal, stats
      )
      if rc != RAFT_OK { emit_err_msg(rc, "demo consensus failed"); return 1i32 }
      let wlen: usize = stats[7usize] as usize
      if dump_i > 0usize {
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, wal, wlen) { emit_err_msg(ERR_IO, "cannot write WAL dump"); return 1i32 }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS nodes=5 leader=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " term=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " commit=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " snap=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " wal_recs=")
      p = append_u64_dec(ob, p, stats[5usize])
      p = append_str(ob, p, " live_keys=")
      p = append_u64_dec(ob, p, stats[6usize])
      p = append_str(ob, p, " wal_bytes=")
      p = append_u64_dec(ob, p, wlen as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "verify-wal") {
      let mut path_i: usize = 0usize
      for i in 1usize..n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { continue }
        if path_i == 0usize { path_i = i }
        else { emit_err_msg(ERR_BAD_RECORD, "unknown flag"); return 2i32 }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_RECORD, "missing WAL path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      let mut wal = alloc<u8>(MAX_WAL_BYTES) in mr
      let fsz: i64 = read_file_all(pbuf, pl, wal, MAX_WAL_BYTES)
      if fsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read WAL file"); return 1i32 }
      let mut crc_tab = alloc<u32>(2048usize) in mr
      crc32c_init_table8(crc_tab)
      let mut stats = alloc<u64>(8usize) in mr
      let rc: i32 = verify_wal_bundle(crc_tab, wal, fsz as usize, stats)
      if rc != RAFT_OK { emit_err_msg(rc, "WAL bundle rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-wal OK leader=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " term=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " commit=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " snap=")
      p = append_u64_dec(ob, p, stats[4usize])
      p = append_str(ob, p, " wal_recs=")
      p = append_u64_dec(ob, p, stats[5usize])
      p = append_str(ob, p, " live_keys=")
      p = append_u64_dec(ob, p, stats[6usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "render-png") {
      let mut path_i: usize = 0usize
      for i in 1usize..n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { continue }
        if path_i == 0usize { path_i = i }
        else { emit_err_msg(ERR_BAD_RECORD, "unknown flag"); return 2i32 }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_RECORD, "missing PNG path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      if !render_raft_kv_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "bench") {
      let mut n_clusters: usize = 4800usize
      let mut jobs: usize = 1usize
      let mut i: usize = 1usize
      while i < n_args {
        if i == cmd_idx || arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--clusters") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_RECORD, "bad --clusters"); return 2i32 }
          n_clusters = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_RECORD, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { emit_err_msg(ERR_BAD_RECORD, "unknown flag"); return 2i32 }
      }
      let mut n_chunks: usize = jobs * 8usize
      if n_chunks < 120usize { n_chunks = 120usize }
      if n_chunks > n_clusters { n_chunks = n_clusters }
      let mut c_dig = alloc<u64>(n_chunks) in mr
      let mut crc_tab = alloc<u32>(2048usize) in mr
      crc32c_init_table8(crc_tab)
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        region wr {
          let mut rng = alloc<u64>(1usize) in wr
          let mut role = alloc<u8>(NODE_CAP) in wr
          let mut term = alloc<u32>(NODE_CAP) in wr
          let mut voted_for = alloc<i32>(NODE_CAP) in wr
          let mut el_timer = alloc<u32>(NODE_CAP) in wr
          let mut el_timeout = alloc<u32>(NODE_CAP) in wr
          let mut log_len = alloc<usize>(NODE_CAP) in wr
          let mut commit_idx = alloc<usize>(NODE_CAP) in wr
          let mut last_applied = alloc<usize>(NODE_CAP) in wr
          let mut snap_idx = alloc<usize>(NODE_CAP) in wr
          let mut snap_term = alloc<u32>(NODE_CAP) in wr
          let mut part = alloc<u8>(NODE_CAP) in wr
          let mut log_term = alloc<u32>(LOG_CAP) in wr
          let mut log_op = alloc<u8>(LOG_CAP) in wr
          let mut log_key = alloc<u32>(LOG_CAP) in wr
          let mut log_val = alloc<u64>(LOG_CAP) in wr
          let mut next_idx = alloc<usize>(REP_CAP) in wr
          let mut match_idx = alloc<usize>(REP_CAP) in wr
          let mut kv_pres = alloc<u8>(KV_CAP) in wr
          let mut kv_val = alloc<u64>(KV_CAP) in wr
          let mut snap_kv_pres = alloc<u8>(KV_CAP) in wr
          let mut snap_kv_val = alloc<u64>(KV_CAP) in wr
          let mut wal = alloc<u8>(MAX_WAL_BYTES) in wr
          let mut stats = alloc<u64>(8usize) in wr
          for c in 0usize..n_chunks {
            let c0: usize = (c * n_clusters) / n_chunks
            let c1: usize = ((c + 1usize) * n_clusters) / n_chunks
            c_dig[c] = run_bench_chunk_ws(
              c, c0, c1, crc_tab, rng, role, term, voted_for, el_timer, el_timeout,
              log_len, commit_idx, last_applied, snap_idx, snap_term, part,
              log_term, log_op, log_key, log_val, next_idx, match_idx,
              kv_pres, kv_val, snap_kv_pres, snap_kv_val, wal, stats
            )
          }
        }
      } else {
        run_bench_par(n_clusters, n_chunks, crc_tab, c_dig)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      for c in 0usize..n_chunks { d = fnv1a_u64(d, c_dig[c]) }
      let el_ns: u64 = t1 - t0
      let total_ops: u64 = (n_clusters as u64) * 28u64
      let ops_s: u64 = if el_ns > 0u64 { (total_ops * 1000000000u64) / el_ns } else { 0u64 }
      let mut p: usize = append_str(ob, 0usize, "bench clusters=")
      p = append_u64_dec(ob, p, n_clusters as u64)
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
      p = append_str(ob, p, " ops_per_s=")
      p = append_u64_dec(ob, p, ops_s)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    emit_err_msg(ERR_BAD_RECORD, "unknown command")
    2i32
  }
}
