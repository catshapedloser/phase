// phase_raft_sim.ph
// Pure-Phase zero-unsafe deterministic Raft consensus simulator, Jepsen fault
// injector, 10,000-seed chaos invariant verifier, and 1600x900 Phase Quantum
// Fault-Timeline RGBA PNG renderer.
use std::proc::proc_exit
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang native ARM64 linker + phase_rt
// runtime + macOS libSystem POSIX syscalls (creat, write, close, getenv,
// strlen) and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{creat_file, write_fd_range, close_fd};

// ============================================================================
// Constants & Limits
// ============================================================================

const MAX_NODES: usize = 9usize
const MAX_LOG: usize = 512usize
const MAX_MSGS: usize = 1024usize
const MAX_BATCH: usize = 8usize
const MAX_OPS: usize = 512usize
const MAX_TERMS: usize = 512usize
const MAX_KEYS: usize = 8usize
const MAX_TRACE_TICKS: usize = 256usize
const MAX_TRACE_RPCS: usize = 512usize

const HEARTBEAT_INTERVAL: i32 = 3i32
const ELECTION_MIN: i32 = 10i32
const ELECTION_SPAN: u64 = 12u64
const SNAP_THRESHOLD: usize = 16usize

const ROLE_FOLLOWER: u8 = 0u8
const ROLE_CANDIDATE: u8 = 1u8
const ROLE_LEADER: u8 = 2u8
const ROLE_CRASHED: u8 = 3u8

const RPC_REQ_VOTE: u8 = 1u8
const RPC_REQ_VOTE_RESP: u8 = 2u8
const RPC_APPEND_ENTRIES: u8 = 3u8
const RPC_APPEND_ENTRIES_RESP: u8 = 4u8
const RPC_INSTALL_SNAP: u8 = 5u8
const RPC_INSTALL_SNAP_RESP: u8 = 6u8

const OP_NOOP: u8 = 0u8
const OP_PUT: u8 = 1u8
const OP_GET: u8 = 2u8
const OP_CAS: u8 = 3u8

const BUG_NONE: u8 = 0u8
const BUG_FIGURE8: u8 = 1u8

const RC_OK: i32 = 0i32
const RC_VIOL_ELECTION_SAFETY: i32 = 1i32
const RC_VIOL_LEADER_APPEND_ONLY: i32 = 2i32
const RC_VIOL_LOG_MATCHING: i32 = 3i32
const RC_VIOL_LEADER_COMPLETENESS: i32 = 4i32
const RC_VIOL_STATE_MACHINE_SAFETY: i32 = 5i32
const RC_VIOL_LINEARIZABILITY: i32 = 6i32
const RC_ERR_CAPACITY: i32 = 7i32

// Fault profiles
const PROF_SYM_PARTITION: usize = 0usize
const PROF_ASYM_PARTITION: usize = 1usize
const PROF_LEADER_ISOLATE: usize = 2usize
const PROF_STORM: usize = 3usize
const PROF_CRASH_RECOVER: usize = 4usize
const PROF_ROLLING_CHAOS: usize = 5usize
const PROF_SNAPSHOT_CHAOS: usize = 6usize
const PROF_TERM_SKEW: usize = 7usize
const PROF_FIGURE8: usize = 8usize
const PROF_CLEAN: usize = 9usize
const PROF_SPLIT_HEAL: usize = 10usize
const PROF_MINORITY_STALL: usize = 11usize
const PROF_MIXED: usize = 99usize

// Trace partition tags
const PART_NONE: u8 = 0u8
const PART_SYM: u8 = 1u8
const PART_ASYM: u8 = 2u8
const PART_LEADER_ISO: u8 = 3u8
const PART_STORM: u8 = 4u8
const PART_CRASH: u8 = 5u8

// Trace RPC status tags
const TR_RPC_DELIVERED: u8 = 0u8
const TR_RPC_DROPPED: u8 = 1u8
const TR_RPC_REORDERED: u8 = 2u8
const TR_RPC_DUP: u8 = 3u8

// Scalar state / stats indices in st[0..32]
const ST_RNG: usize = 0usize
const ST_MSG_HWM: usize = 1usize
const ST_OP_CNT: usize = 2usize
const ST_MAX_COM: usize = 3usize
const ST_MAX_APP: usize = 4usize
const ST_DROP_PCT: usize = 5usize
const ST_DUP_PCT: usize = 6usize
const ST_MAX_DELAY: usize = 7usize
const ST_SNAP_EN: usize = 8usize
const ST_INV_CHK: usize = 9usize
const ST_COMMITS: usize = 10usize
const ST_KV_OPS: usize = 11usize
const ST_ELECTIONS: usize = 12usize
const ST_RPCS: usize = 13usize
const ST_DROPS: usize = 14usize
const ST_DUPS: usize = 15usize
const ST_REORDERS: usize = 16usize
const ST_PARTS: usize = 17usize
const ST_CRASHES: usize = 18usize
const ST_HEALS: usize = 19usize
const ST_SNAPS: usize = 20usize
const ST_VIOL_TICK: usize = 21usize
const ST_VIOL_NODE: usize = 22usize
const ST_VIOL_IDX: usize = 23usize
const ST_VIOL_TERM: usize = 24usize
const ST_PART_ON: usize = 25usize
const ST_PART_DROPS: usize = 26usize
const ST_FAST_BACKUPS: usize = 27usize
const ST_MAX_TERM: usize = 28usize
const ST_DIGEST: usize = 29usize
const ST_REC_EN: usize = 30usize
const ST_PART_TAG: usize = 31usize

// Packed version counters + 1024-bit active message bitmask (inv_ver[256])
const IV_LOG_VER: usize = 0usize
const IV_KV_VER: usize = 9usize
const IV_LSH_VER: usize = 18usize
const IV_LC_SIG: usize = 27usize
const IV_LC_TERM: usize = 36usize
const IV_COM_VER: usize = 45usize
const IV_ACT_CNT: usize = 46usize
const IV_MBITS: usize = 48usize
const IV_LM_SIG: usize = 64usize
const IV_SM_SIG: usize = 145usize
const INV_VER_LEN: usize = 256usize

// Lossless packed 64-bit log entry format:
//   bits  0..15 : term (u16, 0..65535)
//   bits 16..19 : op_kind (0..15)
//   bits 20..23 : key (0..15)
//   bits 24..35 : arg1 (0..4095)
//   bits 36..47 : arg2 (0..4095)
//   bits 48..63 : op_id + 1 (0 = NOOP/-1, 1..65535 = op_id 0..65534)
fn pack_ent(term: u32, op: u8, key: u8, a1: u32, a2: u32, opid: i32) -> u64 {
  let oid_enc: u64 = if opid < 0i32 { 0u64 } else { (opid + 1i32) as u64 }
  ((term as u64) & 65535u64) |
  (((op as u64) & 15u64) << 16u64) |
  (((key as u64) & 15u64) << 20u64) |
  (((a1 as u64) & 4095u64) << 24u64) |
  (((a2 as u64) & 4095u64) << 36u64) |
  ((oid_enc & 65535u64) << 48u64)
}

fn ent_term(e: u64) -> u32 { (e & 65535u64) as u32 }
fn ent_op(e: u64) -> u8 { ((e >> 16u64) & 15u64) as u8 }
fn ent_key(e: u64) -> u8 { ((e >> 20u64) & 15u64) as u8 }
fn ent_arg1(e: u64) -> u32 { ((e >> 24u64) & 4095u64) as u32 }
fn ent_arg2(e: u64) -> u32 { ((e >> 36u64) & 4095u64) as u32 }
fn ent_opid(e: u64) -> i32 {
  let v: u64 = (e >> 48u64) & 65535u64
  if v == 0u64 { -1i32 } else { (v - 1u64) as i32 }
}

// ============================================================================
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), SplitMix64, SHA-256, CRC32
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
    stderr_flush()
  }
}

fn stdout_bytes(buf: &[u8], len: usize) -> () {
  if len > 0usize && len <= buf.len() {
    let _w: i64 = write_stdout_bytes(&buf[0usize..len])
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

fn fmt_u64_into(buf: &mut [u8], pos: usize, v0: u64) -> usize {
  let mut p: usize = pos
  if v0 == 0u64 {
    if p < buf.len() { buf[p] = 48u8; p = p + 1usize }
    return p
  }
  region dr {
    let mut tmp = alloc<u8>(32usize) in dr
    let mut n: usize = 0usize
    let mut v: u64 = v0
    while v > 0u64 && n < 32usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut i: usize = n
    while i > 0usize {
      i = i - 1usize
      if p < buf.len() { buf[p] = tmp[i]; p = p + 1usize }
    }
  }
  p
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = fmt_u64_into(b, 0usize, v)
    stdout_bytes(b, n)
  }
}

fn stderr_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = fmt_u64_into(b, 0usize, v)
    if n > 0usize {
      let _w: i64 = write_stderr_bytes(&b[0usize..n])
      stderr_flush()
    }
  }
}

fn stdout_fixed2(v100: u64) -> () {
  let whole: u64 = v100 / 100u64
  let frac: u64 = v100 % 100u64
  stdout_u64(whole)
  stdout_str(".")
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn emit_kv(lbl: str, v: u64) -> () {
  stdout_str(lbl)
  stdout_u64(v)
}

fn hex_nib(n: u32) -> u8 {
  if n < 10u32 { (48u32 + n) as u8 } else { (87u32 + n) as u8 }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      b[i] = hex_nib(((v >> sh) & 15u64) as u32)
    }
    stdout_bytes(b, 16usize)
  }
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize || plen == path_z.len() || len > data.len() { return -1i32 }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return -1i32 }
  let mut off: usize = 0usize
  while off < len && len <= data.len() {
    let mut chunk: usize = len - off
    if chunk > 1048576usize { chunk = 1048576usize }
    let w: i64 = write_fd_range(fd, &data[off..(off + chunk)], chunk)
    if w <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -2i32
    }
    off = off + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  0i32
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_strict(buf: &[u8], start: usize, end: usize) -> i64 {
  if start >= end || end > buf.len() { return -1i64 }
  let mut acc: u64 = 0u64
  for i in start..end {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if acc > 900000000000000000u64 { return -1i64 }
    acc = acc * 10u64 + d
  }
  acc as i64
}

fn splitmix64(x0: u64) -> u64 {
  let mut x: u64 = wrapping_add(x0, 0x9E3779B97F4A7C15u64)
  x = wrapping_mul(x ^ (x >> 30u64), 0xBF58476D1CE4E5B9u64)
  x = wrapping_mul(x ^ (x >> 27u64), 0x94D049BB133111EBu64)
  x ^ (x >> 31u64)
}

fn rng_next(st: &mut [u64]) -> u64
  requires st.len() >= 32usize
{
  let s: u64 = wrapping_add(st[0usize], 0x9E3779B97F4A7C15u64)
  st[0usize] = s
  let mut z: u64 = s
  z = wrapping_mul(z ^ (z >> 30u64), 0xBF58476D1CE4E5B9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94D049BB133111EBu64)
  z ^ (z >> 31u64)
}

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
  if off > buf.len() || buf.len() - off < 4usize {
    stderr_str("phase_raft_sim: truncated read_u32_be\n")
    proc_exit(1i32)
  }
  ((buf[off] as u32) << 24u32) | ((buf[off + 1usize] as u32) << 16u32) |
  ((buf[off + 2usize] as u32) << 8u32) | (buf[off + 3usize] as u32)
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > buf.len() { return }
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  if off + 7usize >= buf.len() { return }
  for i in 0usize..8usize {
    buf[off + i] = ((v >> ((i * 8usize) as u64)) & 255u64) as u8
  }
}

fn fill_sha256_k(k: &mut [u32]) -> ()
  requires k.len() >= 64usize
{
  k[0usize] = 0x428a2f98u32;  k[1usize] = 0x71374491u32;  k[2usize] = 0xb5c0fbcfu32;  k[3usize] = 0xe9b5dba5u32
  k[4usize] = 0x3956c25bu32;  k[5usize] = 0x59f111f1u32;  k[6usize] = 0x923f82a4u32;  k[7usize] = 0xab1c5ed5u32
  k[8usize] = 0xd807aa98u32;  k[9usize] = 0x12835b01u32;  k[10usize] = 0x243185beu32; k[11usize] = 0x550c7dc3u32
  k[12usize] = 0x72be5d74u32; k[13usize] = 0x80deb1feu32; k[14usize] = 0x9bdc06a7u32; k[15usize] = 0xc19bf174u32
  k[16usize] = 0xe49b69c1u32; k[17usize] = 0xefbe4786u32; k[18usize] = 0x0fc19dc6u32; k[19usize] = 0x240ca1ccu32
  k[20usize] = 0x2de92c6fu32; k[21usize] = 0x4a7484aau32; k[22usize] = 0x5cb0a9dcu32; k[23usize] = 0x76f988dau32
  k[24usize] = 0x983e5152u32; k[25usize] = 0xa831c66du32; k[26usize] = 0xb00327c8u32; k[27usize] = 0xbf597fc7u32
  k[28usize] = 0xc6e00bf3u32; k[29usize] = 0xd5a79147u32; k[30usize] = 0x06ca6351u32; k[31usize] = 0x14292967u32
  k[32usize] = 0x27b70a85u32; k[33usize] = 0x2e1b2138u32; k[34usize] = 0x4d2c6dfcu32; k[35usize] = 0x53380d13u32
  k[36usize] = 0x650a7354u32; k[37usize] = 0x766a0abbu32; k[38usize] = 0x81c2c92eu32; k[39usize] = 0x92722c85u32
  k[40usize] = 0xa2bfe8a1u32; k[41usize] = 0xa81a664bu32; k[42usize] = 0xc24b8b70u32; k[43usize] = 0xc76c51a3u32
  k[44usize] = 0xd192e819u32; k[45usize] = 0xd6990624u32; k[46usize] = 0xf40e3585u32; k[47usize] = 0x106aa070u32
  k[48usize] = 0x19a4c116u32; k[49usize] = 0x1e376c08u32; k[50usize] = 0x2748774cu32; k[51usize] = 0x34b0bcb5u32
  k[52usize] = 0x391c0cb3u32; k[53usize] = 0x4ed8aa4au32; k[54usize] = 0x5b9cca4fu32; k[55usize] = 0x682e6ff3u32
  k[56usize] = 0x748f82eeu32; k[57usize] = 0x78a5636fu32; k[58usize] = 0x84c87814u32; k[59usize] = 0x8cc70208u32
  k[60usize] = 0x90befffau32; k[61usize] = 0xa4506cebu32; k[62usize] = 0xbef9a3f7u32; k[63usize] = 0xc67178f2u32
}

fn sha256_compress(state: &mut [u32], block: &[u8], boff: usize, k: &[u32], w: &mut [u32]) -> ()
  requires state.len() >= 8usize && k.len() >= 64usize && w.len() >= 64usize
{
  for i in 0usize..16usize {
    w[i] = read_u32_be(block, boff + i * 4usize)
  }
  for i in 16usize..64usize {
    let x: u32 = w[i - 15usize]
    let y: u32 = w[i - 2usize]
    let s0: u32 = rotr32(x, 7u32) ^ rotr32(x, 18u32) ^ (x >> 3u32)
    let s1: u32 = rotr32(y, 17u32) ^ rotr32(y, 19u32) ^ (y >> 10u32)
    w[i] = w[i - 16usize] + s0 + w[i - 7usize] + s1
  }
  let mut a: u32 = state[0usize]
  let mut b: u32 = state[1usize]
  let mut c: u32 = state[2usize]
  let mut d: u32 = state[3usize]
  let mut e: u32 = state[4usize]
  let mut f: u32 = state[5usize]
  let mut g: u32 = state[6usize]
  let mut h: u32 = state[7usize]
  for i in 0usize..64usize {
    let s1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
    let ch: u32 = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let t1: u32 = h + s1 + ch + k[i] + w[i]
    let s0: u32 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
    let maj: u32 = (a & b) ^ (a & c) ^ (b & c)
    let t2: u32 = s0 + maj
    h = g; g = f; f = e; e = d + t1
    d = c; c = b; b = a; a = t1 + t2
  }
  state[0usize] = state[0usize] + a
  state[1usize] = state[1usize] + b
  state[2usize] = state[2usize] + c
  state[3usize] = state[3usize] + d
  state[4usize] = state[4usize] + e
  state[5usize] = state[5usize] + f
  state[6usize] = state[6usize] + g
  state[7usize] = state[7usize] + h
}

fn sha256_u64_stream(vals: &[u64], count: usize, hex_out: &mut [u8]) -> ()
  requires hex_out.len() >= 64usize && count <= vals.len()
{
  region sr {
    let mut k = alloc<u32>(64usize) in sr
    let mut w = alloc<u32>(64usize) in sr
    let mut state = alloc<u32>(8usize) in sr
    let mut blk = alloc<u8>(128usize) in sr
    fill_sha256_k(k)
    state[0usize] = 0x6a09e667u32; state[1usize] = 0xbb67ae85u32
    state[2usize] = 0x3c6ef372u32; state[3usize] = 0xa54ff53au32
    state[4usize] = 0x510e527fu32; state[5usize] = 0x9b05688cu32
    state[6usize] = 0x1f83d9abu32; state[7usize] = 0x5be0cd19u32

    let mut idx: usize = 0usize
    while idx + 8usize <= count {
      for j in 0usize..8usize {
        write_u64_le(blk, j * 8usize, vals[idx + j])
      }
      sha256_compress(state, blk, 0usize, k, w)
      idx = idx + 8usize
    }
    let rem_u64: usize = count - idx
    let rem_bytes: usize = rem_u64 * 8usize
    let pad_blocks: usize = if rem_bytes + 9usize <= 64usize { 64usize } else { 128usize }
    for i in 0usize..pad_blocks { blk[i] = 0u8 }
    for j in 0usize..rem_u64 {
      write_u64_le(blk, j * 8usize, vals[idx + j])
    }
    blk[rem_bytes] = 0x80u8
    let bit_len: u64 = (count as u64) * 64u64
    write_u32_be(blk, pad_blocks - 8usize, ((bit_len >> 32u64) & 0xffffffffu64) as u32)
    write_u32_be(blk, pad_blocks - 4usize, (bit_len & 0xffffffffu64) as u32)
    sha256_compress(state, blk, 0usize, k, w)
    if pad_blocks == 128usize {
      sha256_compress(state, blk, 64usize, k, w)
    }
    for i in 0usize..8usize {
      let v: u32 = state[i]
      for j in 0usize..8usize {
        let sh: u32 = ((7usize - j) * 4usize) as u32
        hex_out[i * 8usize + j] = hex_nib((v >> sh) & 15u32)
      }
    }
  }
}

fn crc32_init(tbl: &mut [u32]) -> () {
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

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 0xFFFFFFFFu32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 0xFFFFFFFFu32
}

// ============================================================================
// Section 2: Raft Core State Machine & Network Transport
// ============================================================================

fn log_term_at(u: usize, idx: usize, n_snap_idx: &[usize], n_snap_term: &[u32], log_ent: &[u64]) -> u32
  requires u < 9usize && n_snap_idx.len() >= 9usize && n_snap_term.len() >= 9usize && log_ent.len() >= 4608usize
{
  if idx == 0usize { return 0u32 }
  if idx == n_snap_idx[u] { return n_snap_term[u] }
  if idx < n_snap_idx[u] || idx >= 512usize { return 0u32 }
  ent_term(log_ent[u * 512usize + (idx & 511usize)])
}

fn record_rpc_arc(
  st: &[u64], src: usize, dst: usize, t0: usize, t1: usize, kind: u8, status: u8,
  tr_rpc_cnt: &mut [usize], tr_rpc_u8: &mut [u8], tr_rpc_usize: &mut [usize]
) -> ()
  requires st.len() >= 32usize && tr_rpc_cnt.len() >= 1usize
{
  if st[30usize] == 0u64 { return }
  let c: usize = tr_rpc_cnt[0usize]
  if c >= 512usize { return }
  tr_rpc_u8[c] = src as u8
  tr_rpc_u8[512usize + c] = dst as u8
  tr_rpc_usize[c] = t0
  tr_rpc_usize[512usize + c] = t1
  tr_rpc_u8[1024usize + c] = kind
  tr_rpc_u8[1536usize + c] = status
  tr_rpc_cnt[0usize] = c + 1usize
}

fn ctz64(x0: u64) -> usize {
  let mut x: u64 = x0
  let mut n: usize = 0usize
  if (x & 0xFFFFFFFFu64) == 0u64 { n = n + 32usize; x = x >> 32u64 }
  if (x & 0xFFFFu64) == 0u64 { n = n + 16usize; x = x >> 16u64 }
  if (x & 0xFFu64) == 0u64 { n = n + 8usize; x = x >> 8u64 }
  if (x & 0xFu64) == 0u64 { n = n + 4usize; x = x >> 4u64 }
  if (x & 0x3u64) == 0u64 { n = n + 2usize; x = x >> 2u64 }
  if (x & 0x1u64) == 0u64 { n = n + 1usize }
  n
}

fn alloc_msg_slot(inv_ver: &mut [u64], st: &mut [u64]) -> i32
  requires inv_ver.len() >= 256usize && st.len() >= 32usize
{
  let all_ones: u64 = 0xFFFFFFFFFFFFFFFFu64
  for wi in 0usize..16usize {
    let w: u64 = inv_ver[48usize + wi]
    if w != all_ones {
      let b: usize = ctz64(w ^ all_ones)
      inv_ver[48usize + wi] = w | (1u64 << (b as u64))
      inv_ver[46usize] = inv_ver[46usize] + 1u64
      let slot: usize = (wi << 6usize) + b
      if slot + 1usize > (st[1usize] as usize) {
        st[1usize] = (slot + 1usize) as u64
      }
      return slot as i32
    }
  }
  -1i32
}

fn enqueue_msg(
  nodes: usize, tick: usize, kind: u8, src: usize, dst: usize, term: u32,
  a: usize, b: u32, c: usize, cnt: usize, ent_buf: &[u64], link_blk: &[u8],
  inv_ver: &mut [u64], m_u8: &mut [u8], m_u32: &mut [u32], m_usize: &mut [usize], m_ent: &mut [u64], st: &mut [u64],
  tr_rpc_cnt: &mut [usize], tr_rpc_u8: &mut [u8], tr_rpc_usize: &mut [usize]
) -> i32
  requires nodes <= 9usize && src < 9usize && dst < 9usize && cnt <= 8usize
  requires ent_buf.len() >= 8usize && link_blk.len() >= 81usize && st.len() >= 32usize
  requires inv_ver.len() >= 256usize && m_u8.len() >= 3072usize && m_u32.len() >= 2048usize && m_usize.len() >= 4096usize && m_ent.len() >= 8192usize
  requires tr_rpc_cnt.len() >= 1usize
{
  st[13usize] = st[13usize] + 1u64
  if st[25usize] != 0u64 && link_blk[src * nodes + dst] != 0u8 {
    st[14usize] = st[14usize] + 1u64
    st[26usize] = st[26usize] + 1u64
    if st[30usize] != 0u64 {
      record_rpc_arc(st, src, dst, tick, tick + 1usize, kind, TR_RPC_DROPPED,
        tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
    }
    return RC_OK
  }
  let drop_pct: u64 = st[5usize]
  if drop_pct > 0u64 {
    let r: u64 = rng_next(st) % 100u64
    if r < drop_pct {
      st[14usize] = st[14usize] + 1u64
      if st[30usize] != 0u64 {
        record_rpc_arc(st, src, dst, tick, tick + 1usize, kind, TR_RPC_DROPPED,
          tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
      }
      return RC_OK
    }
  }
  let max_d: u64 = st[7usize]
  let delay: usize = if max_d <= 1u64 {
    1usize
  } else {
    let rv: u64 = rng_next(st)
    if max_d == 2u64 { (1u64 + (rv & 1u64)) as usize }
    else if max_d == 3u64 { (1u64 + (rv % 3u64)) as usize }
    else if max_d == 4u64 { (1u64 + (rv & 3u64)) as usize }
    else if max_d == 5u64 { (1u64 + (rv % 5u64)) as usize }
    else if max_d == 6u64 { (1u64 + (rv % 6u64)) as usize }
    else { (1u64 + (rv % max_d)) as usize }
  }
  let is_reord: bool = delay > 1usize
  if is_reord { st[16usize] = st[16usize] + 1u64 }

  let slot_i: i32 = alloc_msg_slot(inv_ver, st)
  if slot_i < 0i32 { return RC_ERR_CAPACITY }
  let slot: usize = (slot_i as usize) & 1023usize
  m_u8[slot] = kind
  m_u8[1024usize + slot] = src as u8
  m_u8[2048usize + slot] = dst as u8
  m_usize[slot] = tick + delay
  if ((tick + delay) as u64) < inv_ver[226usize] { inv_ver[226usize] = (tick + delay) as u64 }
  m_u32[slot] = term
  m_usize[1024usize + slot] = a
  m_u32[1024usize + slot] = b
  m_usize[2048usize + slot] = c
  m_usize[3072usize + slot] = cnt
  if cnt > 0usize {
    let base: usize = slot * 8usize
    for i in 0usize..cnt { m_ent[base + (i & 7usize)] = ent_buf[i & 7usize] }
  }

  let st_tag: u8 = if is_reord { TR_RPC_REORDERED } else { TR_RPC_DELIVERED }
  if st[30usize] != 0u64 {
    record_rpc_arc(st, src, dst, tick, tick + delay, kind, st_tag,
      tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
  }

  let dup_pct: u64 = st[6usize]
  if dup_pct > 0u64 {
    let rd: u64 = rng_next(st) % 100u64
    if rd < dup_pct {
      let d2: usize = delay + 1usize + ((rng_next(st) % 3u64) as usize)
      let slot2_i: i32 = alloc_msg_slot(inv_ver, st)
      if slot2_i < 0i32 { return RC_ERR_CAPACITY }
      let slot2: usize = (slot2_i as usize) & 1023usize
      m_u8[slot2] = kind
      m_u8[1024usize + slot2] = src as u8
      m_u8[2048usize + slot2] = dst as u8
      m_usize[slot2] = tick + d2
      if ((tick + d2) as u64) < inv_ver[226usize] { inv_ver[226usize] = (tick + d2) as u64 }
      m_u32[slot2] = term
      m_usize[1024usize + slot2] = a
      m_u32[1024usize + slot2] = b
      m_usize[2048usize + slot2] = c
      m_usize[3072usize + slot2] = cnt
      if cnt > 0usize {
        let base2: usize = slot2 * 8usize
        for i in 0usize..cnt { m_ent[base2 + (i & 7usize)] = ent_buf[i & 7usize] }
      }
      st[15usize] = st[15usize] + 1u64
      if st[30usize] != 0u64 {
        record_rpc_arc(st, src, dst, tick, tick + d2, kind, TR_RPC_DUP,
          tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
      }
    }
  }
  RC_OK
}

fn step_down(u: usize, new_term: u32, n_role: &mut [u8], n_term: &mut [u32], n_voted: &mut [i32], n_votes: &mut [u32], st: &mut [u64]) -> ()
  requires u < 9usize && n_role.len() >= 9usize && n_term.len() >= 9usize && n_voted.len() >= 9usize && n_votes.len() >= 9usize && st.len() >= 32usize
{
  n_term[u] = new_term
  if (new_term as u64) > st[28usize] { st[28usize] = new_term as u64 }
  n_role[u] = ROLE_FOLLOWER
  n_voted[u] = -1i32
  n_votes[u] = 0u32
}

fn crash_node(
  u: usize, nodes: usize,
  n_role: &mut [u8], n_votes: &mut [u32], n_commit: &mut [usize], n_applied: &mut [usize],
  n_el_timer: &mut [i32], n_hb_timer: &mut [i32], n_next_idx: &mut [usize], n_match_idx: &mut [usize],
  n_kv: &mut [u32], inv_ver: &mut [u64], st: &mut [u64]
) -> ()
  requires u < 9usize && nodes <= 9usize && n_role.len() >= 9usize && n_votes.len() >= 9usize && n_commit.len() >= 9usize && n_applied.len() >= 9usize && n_el_timer.len() >= 9usize && n_hb_timer.len() >= 9usize && n_next_idx.len() >= 81usize && n_match_idx.len() >= 81usize && n_kv.len() >= 72usize && inv_ver.len() >= 256usize && st.len() >= 32usize
{
  if n_role[u] == ROLE_CRASHED { return }
  n_role[u] = ROLE_CRASHED
  n_votes[u] = 0u32
  n_commit[u] = 0usize
  n_applied[u] = 0usize
  n_el_timer[u] = 0i32
  n_hb_timer[u] = 0i32
  for p in 0usize..nodes {
    n_next_idx[u * 9usize + p] = 1usize
    n_match_idx[u * 9usize + p] = 0usize
  }
  for k in 0usize..8usize { n_kv[u * 8usize + k] = 0u32 }
  inv_ver[9usize + u] = inv_ver[9usize + u] + 1u64
  inv_ver[227usize] = inv_ver[227usize] | 5u64
  st[18usize] = st[18usize] + 1u64
}

fn recover_node(
  u: usize, n_role: &mut [u8], n_commit: &mut [usize], n_applied: &mut [usize],
  n_snap_idx: &[usize], n_snap_kv: &[u32], n_kv: &mut [u32],
  n_el_timer: &mut [i32], inv_ver: &mut [u64], st: &mut [u64]
) -> ()
  requires u < 9usize && n_role.len() >= 9usize && n_commit.len() >= 9usize && n_applied.len() >= 9usize && n_snap_idx.len() >= 9usize && n_snap_kv.len() >= 72usize && n_kv.len() >= 72usize && n_el_timer.len() >= 9usize && inv_ver.len() >= 256usize && st.len() >= 32usize
{
  if n_role[u] != ROLE_CRASHED { return }
  n_role[u] = ROLE_FOLLOWER
  n_commit[u] = n_snap_idx[u]
  n_applied[u] = n_snap_idx[u]
  for k in 0usize..8usize { n_kv[u * 8usize + k] = n_snap_kv[u * 8usize + k] }
  n_el_timer[u] = ELECTION_MIN + ((rng_next(st) % ELECTION_SPAN) as i32)
  inv_ver[9usize + u] = inv_ver[9usize + u] + 1u64
  inv_ver[227usize] = inv_ver[227usize] | 4u64
  inv_ver[228usize] = 1u64
  st[19usize] = st[19usize] + 1u64
}

fn send_peer_replication(
  u: usize, p: usize, nodes: usize, tick: usize,
  n_term: &[u32], n_log_len: &[usize], n_commit: &[usize],
  n_snap_idx: &[usize], n_snap_term: &[u32], n_snap_kv: &[u32], n_next_idx: &[usize],
  log_ent: &[u64], ent_buf: &mut [u64], link_blk: &[u8],
  inv_ver: &mut [u64], m_u8: &mut [u8], m_u32: &mut [u32], m_usize: &mut [usize], m_ent: &mut [u64], st: &mut [u64],
  tr_rpc_cnt: &mut [usize], tr_rpc_u8: &mut [u8], tr_rpc_usize: &mut [usize]
) -> i32
  requires u < 9usize && p < 9usize && nodes <= 9usize && st.len() >= 32usize
  requires n_term.len() >= 9usize && n_log_len.len() >= 9usize && n_commit.len() >= 9usize
  requires n_snap_idx.len() >= 9usize && n_snap_term.len() >= 9usize && n_snap_kv.len() >= 72usize
  requires n_next_idx.len() >= 81usize && log_ent.len() >= 4608usize && ent_buf.len() >= 8usize && link_blk.len() >= 81usize
  requires inv_ver.len() >= 256usize && m_u8.len() >= 3072usize && m_u32.len() >= 2048usize && m_usize.len() >= 4096usize && m_ent.len() >= 8192usize && tr_rpc_cnt.len() >= 1usize
{
  let ni: usize = n_next_idx[u * 9usize + p]
  let si: usize = n_snap_idx[u]
  if ni <= si && si > 0usize {
    for k in 0usize..8usize { ent_buf[k] = n_snap_kv[u * 8usize + k] as u64 }
    return enqueue_msg(nodes, tick, RPC_INSTALL_SNAP, u, p, n_term[u],
      si, n_snap_term[u], 0usize, 8usize, ent_buf, link_blk,
      inv_ver, m_u8, m_u32, m_usize, m_ent, st,
      tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
  }
  let prev_idx: usize = if ni > 0usize { ni - 1usize } else { 0usize }
  let prev_term: u32 = log_term_at(u, prev_idx, n_snap_idx, n_snap_term, log_ent)
  let mut cnt: usize = 0usize
  let ll: usize = n_log_len[u]
  if ni <= ll && ni > 0usize {
    let mut k: usize = ni
    while k <= ll && cnt < 8usize {
      ent_buf[cnt & 7usize] = log_ent[u * 512usize + (k & 511usize)]
      cnt = cnt + 1usize
      k = k + 1usize
    }
  }
  let cnt_safe: usize = if cnt <= 8usize { cnt } else { 8usize }
  if cnt_safe <= 8usize {
    return enqueue_msg(nodes, tick, RPC_APPEND_ENTRIES, u, p, n_term[u],
      prev_idx, prev_term, n_commit[u], cnt_safe, ent_buf, link_blk,
      inv_ver, m_u8, m_u32, m_usize, m_ent, st,
      tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
  }
  RC_OK
}

fn start_election(
  u: usize, nodes: usize, tick: usize,
  n_role: &mut [u8], n_term: &mut [u32], n_voted: &mut [i32], n_votes: &mut [u32],
  n_el_timer: &mut [i32], n_log_len: &[usize], n_snap_idx: &[usize], n_snap_term: &[u32],
  log_ent: &[u64], ent_buf: &[u64], link_blk: &[u8],
  inv_ver: &mut [u64], m_u8: &mut [u8], m_u32: &mut [u32], m_usize: &mut [usize], m_ent: &mut [u64], st: &mut [u64],
  tr_rpc_cnt: &mut [usize], tr_rpc_u8: &mut [u8], tr_rpc_usize: &mut [usize]
) -> i32
  requires u < 9usize && nodes <= 9usize && st.len() >= 32usize
  requires n_role.len() >= 9usize && n_term.len() >= 9usize && n_voted.len() >= 9usize && n_votes.len() >= 9usize
  requires n_el_timer.len() >= 9usize && n_log_len.len() >= 9usize && n_snap_idx.len() >= 9usize && n_snap_term.len() >= 9usize
  requires log_ent.len() >= 4608usize && ent_buf.len() >= 8usize && link_blk.len() >= 81usize
  requires inv_ver.len() >= 256usize && m_u8.len() >= 3072usize && m_u32.len() >= 2048usize && m_usize.len() >= 4096usize && m_ent.len() >= 8192usize && tr_rpc_cnt.len() >= 1usize
{
  let nt: u32 = n_term[u] + 1u32
  if (nt as usize) >= 512usize { return RC_ERR_CAPACITY }
  n_term[u] = nt
  if (nt as u64) > st[28usize] { st[28usize] = nt as u64 }
  n_role[u] = ROLE_CANDIDATE
  n_voted[u] = u as i32
  n_votes[u] = 1u32 << (u as u32)
  n_el_timer[u] = ELECTION_MIN + ((rng_next(st) % ELECTION_SPAN) as i32)
  st[12usize] = st[12usize] + 1u64
  let lli: usize = n_log_len[u]
  let llt: u32 = log_term_at(u, lli, n_snap_idx, n_snap_term, log_ent)
  for p in 0usize..nodes {
    if p != u {
      let rc: i32 = enqueue_msg(nodes, tick, RPC_REQ_VOTE, u, p, nt, lli, llt, 0usize, 0usize, ent_buf, link_blk,
        inv_ver, m_u8, m_u32, m_usize, m_ent, st,
        tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
      if rc != RC_OK { return rc }
    }
  }
  RC_OK
}

fn popcount_u32(v0: u32) -> usize {
  let mut v: u32 = v0 - ((v0 >> 1u32) & 0x55555555u32)
  v = (v & 0x33333333u32) + ((v >> 2u32) & 0x33333333u32)
  ((wrapping_mul((v + (v >> 4u32)) & 0x0F0F0F0Fu32, 0x01010101u32)) >> 24u32) as usize
}

// ============================================================================
// Section 3: RPC Dispatch & Handlers (RequestVote, AppendEntries, Snapshot)
// ============================================================================

fn handle_one_msg(
  slot: usize, nodes: usize, tick: usize,
  n_role: &mut [u8], n_term: &mut [u32], n_voted: &mut [i32], n_votes: &mut [u32],
  n_el_timer: &mut [i32], n_hb_timer: &mut [i32],
  n_log_len: &mut [usize], n_commit: &mut [usize], n_applied: &mut [usize],
  n_snap_idx: &mut [usize], n_snap_term: &mut [u32],
  n_next_idx: &mut [usize], n_match_idx: &mut [usize],
  n_kv: &mut [u32], n_snap_kv: &mut [u32],
  log_ent: &mut [u64], ent_buf: &mut [u64], link_blk: &[u8],
  inv_ver: &mut [u64], m_u8: &mut [u8], m_u32: &mut [u32], m_usize: &mut [usize], m_ent: &mut [u64], st: &mut [u64],
  tr_rpc_cnt: &mut [usize], tr_rpc_u8: &mut [u8], tr_rpc_usize: &mut [usize]
) -> i32
  requires slot < 1024usize && nodes <= 9usize && st.len() >= 32usize
  requires n_role.len() >= 9usize && n_term.len() >= 9usize && n_voted.len() >= 9usize && n_votes.len() >= 9usize
  requires n_el_timer.len() >= 9usize && n_hb_timer.len() >= 9usize && n_log_len.len() >= 9usize && n_commit.len() >= 9usize && n_applied.len() >= 9usize
  requires n_snap_idx.len() >= 9usize && n_snap_term.len() >= 9usize && n_next_idx.len() >= 81usize && n_match_idx.len() >= 81usize
  requires n_kv.len() >= 72usize && n_snap_kv.len() >= 72usize
  requires log_ent.len() >= 4608usize && ent_buf.len() >= 8usize && link_blk.len() >= 81usize
  requires inv_ver.len() >= 256usize && m_u8.len() >= 3072usize && m_u32.len() >= 2048usize && m_usize.len() >= 4096usize && m_ent.len() >= 8192usize && tr_rpc_cnt.len() >= 1usize
{
  let kind: u8 = m_u8[slot]
  let src: usize = m_u8[1024usize + slot] as usize
  let dst: usize = m_u8[2048usize + slot] as usize
  let term: u32 = m_u32[slot]
  let ma: usize = m_usize[1024usize + slot]
  let mb: u32 = m_u32[1024usize + slot]
  let mc: usize = m_usize[2048usize + slot]
  let mcnt: usize = m_usize[3072usize + slot]

  if src >= 9usize || dst >= 9usize || src >= nodes || dst >= nodes || mcnt > 8usize { return RC_ERR_CAPACITY }
  if mcnt > 0usize {
    let base: usize = (slot & 1023usize) * 8usize
    for i in 0usize..mcnt { ent_buf[i & 7usize] = m_ent[base + (i & 7usize)] }
  }
  let s_word: usize = (slot >> 6usize) & 15usize
  let s_bit: u64 = 1u64 << ((slot & 63usize) as u64)
  inv_ver[48usize + s_word] = inv_ver[48usize + s_word] & (s_bit ^ 0xFFFFFFFFFFFFFFFFu64)
  if inv_ver[46usize] > 0u64 { inv_ver[46usize] = inv_ver[46usize] - 1u64 }

  if n_role[dst] == ROLE_CRASHED {
    st[14usize] = st[14usize] + 1u64
    return RC_OK
  }
  if (term as usize) >= 512usize { return RC_ERR_CAPACITY }
  if term > n_term[dst] {
    let was_ldr: bool = n_role[dst] == ROLE_LEADER
    step_down(dst, term, n_role, n_term, n_voted, n_votes, st)
    if was_ldr { inv_ver[227usize] = inv_ver[227usize] | 1u64 }
  }

  if kind == RPC_REQ_VOTE {
    let mut granted: usize = 0usize
    if term >= n_term[dst] {
      let can_vote: bool = n_voted[dst] == -1i32 || n_voted[dst] == (src as i32)
      let my_lli: usize = n_log_len[dst]
      let my_llt: u32 = log_term_at(dst, my_lli, n_snap_idx, n_snap_term, log_ent)
      let up_to_date: bool = (mb > my_llt) || (mb == my_llt && ma >= my_lli)
      if can_vote && up_to_date {
        n_voted[dst] = src as i32
        n_el_timer[dst] = ELECTION_MIN + ((rng_next(st) % ELECTION_SPAN) as i32)
        granted = 1usize
      }
    }
    return enqueue_msg(nodes, tick, RPC_REQ_VOTE_RESP, dst, src, n_term[dst],
      0usize, 0u32, granted, 0usize, ent_buf, link_blk,
      inv_ver, m_u8, m_u32, m_usize, m_ent, st,
      tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
  }

  if kind == RPC_REQ_VOTE_RESP {
    if n_role[dst] == ROLE_CANDIDATE && term == n_term[dst] && mc == 1usize {
      n_votes[dst] = n_votes[dst] | (1u32 << (src as u32))
      let quorum: usize = (nodes / 2usize) + 1usize
      if popcount_u32(n_votes[dst]) >= quorum {
        n_role[dst] = ROLE_LEADER
        n_hb_timer[dst] = HEARTBEAT_INTERVAL
        inv_ver[47usize] = 1u64
        inv_ver[227usize] = inv_ver[227usize] | 1u64
        let ll: usize = n_log_len[dst]
        for p in 0usize..nodes {
          n_next_idx[dst * 9usize + p] = ll + 1usize
          n_match_idx[dst * 9usize + p] = 0usize
        }
        n_match_idx[dst * 9usize + dst] = ll
        for p in 0usize..nodes {
          if p != dst {
            let rc: i32 = send_peer_replication(dst, p, nodes, tick,
              n_term, n_log_len, n_commit, n_snap_idx, n_snap_term, n_snap_kv, n_next_idx,
              log_ent, ent_buf, link_blk,
              inv_ver, m_u8, m_u32, m_usize, m_ent, st,
              tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
            if rc != RC_OK { return rc }
          }
        }
      }
    }
    return RC_OK
  }

  if kind == RPC_APPEND_ENTRIES {
    if term < n_term[dst] {
      return enqueue_msg(nodes, tick, RPC_APPEND_ENTRIES_RESP, dst, src, n_term[dst],
        0usize, 0u32, 0usize, 0usize, ent_buf, link_blk,
        inv_ver, m_u8, m_u32, m_usize, m_ent, st,
        tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
    }
    if n_role[dst] != ROLE_FOLLOWER {
      if n_role[dst] == ROLE_LEADER { inv_ver[227usize] = inv_ver[227usize] | 1u64 }
      n_role[dst] = ROLE_FOLLOWER
    }
    n_el_timer[dst] = ELECTION_MIN + ((rng_next(st) % ELECTION_SPAN) as i32)

    let prev_idx: usize = ma
    let prev_term: u32 = mb
    let leader_commit: usize = mc
    let si: usize = n_snap_idx[dst]
    let ll: usize = n_log_len[dst]

    if prev_idx < si {
      return enqueue_msg(nodes, tick, RPC_APPEND_ENTRIES_RESP, dst, src, n_term[dst],
        si, 0u32, 0usize, 0usize, ent_buf, link_blk,
        inv_ver, m_u8, m_u32, m_usize, m_ent, st,
        tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
    }
    if prev_idx > ll {
      return enqueue_msg(nodes, tick, RPC_APPEND_ENTRIES_RESP, dst, src, n_term[dst],
        ll + 1usize, 0u32, 0usize, 0usize, ent_buf, link_blk,
        inv_ver, m_u8, m_u32, m_usize, m_ent, st,
        tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
    }
    let my_pt: u32 = log_term_at(dst, prev_idx, n_snap_idx, n_snap_term, log_ent)
    if prev_idx > 0usize && my_pt != prev_term {
      let mut ci: usize = prev_idx
      while ci > si + 1usize && ent_term(log_ent[dst * 512usize + ((ci - 1usize) & 511usize)]) == my_pt {
        ci = ci - 1usize
      }
      return enqueue_msg(nodes, tick, RPC_APPEND_ENTRIES_RESP, dst, src, n_term[dst],
        ci, my_pt, 0usize, 0usize, ent_buf, link_blk,
        inv_ver, m_u8, m_u32, m_usize, m_ent, st,
        tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
    }
    let mut cur_ll: usize = ll
    let mut log_dirty: bool = false
    for i in 0usize..mcnt {
      let idx: usize = prev_idx + 1usize + i
      if idx >= 512usize { return RC_ERR_CAPACITY }
      let e_new: u64 = ent_buf[i & 7usize]
      if idx <= cur_ll {
        if idx > si && ent_term(log_ent[dst * 512usize + (idx & 511usize)]) != ent_term(e_new) {
          cur_ll = idx - 1usize
          log_dirty = true
        }
      }
      if idx > cur_ll {
        log_ent[dst * 512usize + (idx & 511usize)] = e_new
        cur_ll = idx
        log_dirty = true
      }
    }
    n_log_len[dst] = cur_ll
    if log_dirty { inv_ver[0usize + dst] = inv_ver[0usize + dst] + 1u64; inv_ver[227usize] = inv_ver[227usize] | 2u64 }
    let last_new: usize = prev_idx + mcnt
    if leader_commit > n_commit[dst] {
      let nc: usize = if leader_commit < last_new { leader_commit } else { last_new }
      if nc > n_commit[dst] { n_commit[dst] = nc; inv_ver[228usize] = 1u64 }
    }
    return enqueue_msg(nodes, tick, RPC_APPEND_ENTRIES_RESP, dst, src, n_term[dst],
      last_new, 0u32, 1usize, 0usize, ent_buf, link_blk,
      inv_ver, m_u8, m_u32, m_usize, m_ent, st,
      tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
  }

  if kind == RPC_APPEND_ENTRIES_RESP {
    if n_role[dst] != ROLE_LEADER || term != n_term[dst] { return RC_OK }
    if mc == 1usize {
      if ma > n_match_idx[dst * 9usize + src] { n_match_idx[dst * 9usize + src] = ma; inv_ver[47usize] = 1u64 }
      if ma + 1usize > n_next_idx[dst * 9usize + src] { n_next_idx[dst * 9usize + src] = ma + 1usize }
    } else {
      st[27usize] = st[27usize] + 1u64
      let mut new_next: usize = ma
      if mb > 0u32 {
        let mut found: usize = 0usize
        let mut k: usize = n_log_len[dst]
        let si: usize = n_snap_idx[dst]
        while k > si {
          if ent_term(log_ent[dst * 512usize + (k & 511usize)]) == mb { found = k; break }
          k = k - 1usize
        }
        new_next = if found > 0usize { found + 1usize } else { ma }
      }
      if new_next < 1usize { new_next = 1usize }
      let cur_match: usize = n_match_idx[dst * 9usize + src]
      if new_next <= cur_match { new_next = cur_match + 1usize }
      n_next_idx[dst * 9usize + src] = new_next
    }
    return RC_OK
  }

  if kind == RPC_INSTALL_SNAP {
    if term < n_term[dst] {
      return enqueue_msg(nodes, tick, RPC_INSTALL_SNAP_RESP, dst, src, n_term[dst],
        n_snap_idx[dst], 0u32, 0usize, 0usize, ent_buf, link_blk,
        inv_ver, m_u8, m_u32, m_usize, m_ent, st,
        tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
    }
    if n_role[dst] != ROLE_FOLLOWER {
      if n_role[dst] == ROLE_LEADER { inv_ver[227usize] = inv_ver[227usize] | 1u64 }
      n_role[dst] = ROLE_FOLLOWER
    }
    n_el_timer[dst] = ELECTION_MIN + ((rng_next(st) % ELECTION_SPAN) as i32)
    let snap_i: usize = ma
    let snap_t: u32 = mb
    if snap_i > n_commit[dst] && snap_i > n_snap_idx[dst] {
      let keep_suffix: bool = (snap_i <= n_log_len[dst]) &&
        (log_term_at(dst, snap_i, n_snap_idx, n_snap_term, log_ent) == snap_t)
      if !keep_suffix { n_log_len[dst] = snap_i }
      let old_si: usize = n_snap_idx[dst]
      for k in (old_si + 1usize)..(snap_i + 1usize) {
        if k < 512usize { log_ent[dst * 512usize + k] = 0u64 }
      }
      n_snap_idx[dst] = snap_i
      n_snap_term[dst] = snap_t
      n_commit[dst] = snap_i
      n_applied[dst] = snap_i
      for k in 0usize..8usize {
        let kv_v: u32 = ent_buf[k] as u32
        n_kv[dst * 8usize + k] = kv_v
        n_snap_kv[dst * 8usize + k] = kv_v
      }
      inv_ver[0usize + dst] = inv_ver[0usize + dst] + 1u64
      inv_ver[9usize + dst] = inv_ver[9usize + dst] + 1u64
      inv_ver[227usize] = inv_ver[227usize] | 6u64
      st[20usize] = st[20usize] + 1u64
    }
    return enqueue_msg(nodes, tick, RPC_INSTALL_SNAP_RESP, dst, src, n_term[dst],
      n_snap_idx[dst], 0u32, 1usize, 0usize, ent_buf, link_blk,
      inv_ver, m_u8, m_u32, m_usize, m_ent, st,
      tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
  }

  if kind == RPC_INSTALL_SNAP_RESP {
    if n_role[dst] == ROLE_LEADER && term == n_term[dst] {
      if ma > n_match_idx[dst * 9usize + src] { n_match_idx[dst * 9usize + src] = ma; inv_ver[47usize] = 1u64 }
      if ma + 1usize > n_next_idx[dst * 9usize + src] { n_next_idx[dst * 9usize + src] = ma + 1usize }
    }
    return RC_OK
  }

  RC_OK
}

// ============================================================================
// Section 4: Jepsen Fault Injector Schedules (12 Profiles)
// ============================================================================

fn clear_links(nodes: usize, link_blk: &mut [u8], st: &mut [u64]) -> ()
  requires nodes <= 9usize && link_blk.len() >= 81usize && st.len() >= 32usize
{
  let mut had: bool = false
  for i in 0usize..(nodes * nodes) {
    if link_blk[i] != 0u8 { had = true }
    link_blk[i] = 0u8
  }
  if had { st[19usize] = st[19usize] + 1u64 }
  st[25usize] = 0u64
  st[31usize] = PART_NONE as u64
}

fn set_sym_partition(nodes: usize, mask_a: u32, link_blk: &mut [u8], st: &mut [u64], tag: u8) -> ()
  requires nodes <= 9usize && link_blk.len() >= 81usize && st.len() >= 32usize
{
  for u in 0usize..nodes {
    let in_a_u: bool = (mask_a & (1u32 << (u as u32))) != 0u32
    for v in 0usize..nodes {
      let in_a_v: bool = (mask_a & (1u32 << (v as u32))) != 0u32
      link_blk[u * nodes + v] = if in_a_u != in_a_v { 1u8 } else { 0u8 }
    }
  }
  st[17usize] = st[17usize] + 1u64
  st[25usize] = 1u64
  st[31usize] = tag as u64
}

fn find_any_leader(nodes: usize, n_role: &[u8]) -> i32
  requires nodes <= 9usize && n_role.len() >= 9usize
{
  for u in 0usize..nodes {
    if n_role[u] == ROLE_LEADER { return u as i32 }
  }
  -1i32
}


fn next_fault_tick(profile: usize, tick: usize) -> usize {
  if profile == PROF_CLEAN { return 999999usize }
  if profile == PROF_SYM_PARTITION {
    if tick <= 28usize { return 28usize }
    if tick <= 66usize { return 66usize }
    if tick <= 104usize { return 104usize }
    if tick <= 138usize { return 138usize }
    return 999999usize
  }
  if profile == PROF_ASYM_PARTITION {
    if tick <= 25usize { return 25usize }
    if tick <= 62usize { return 62usize }
    if tick <= 95usize { return 95usize }
    if tick <= 132usize { return 132usize }
    if tick <= 133usize { return 133usize }
    return 999999usize
  }
  if profile == PROF_LEADER_ISOLATE {
    if tick <= 26usize { return 26usize }
    if tick <= 56usize { return 56usize }
    if tick <= 82usize { return 82usize }
    if tick <= 110usize { return 110usize }
    if tick <= 130usize { return 130usize }
    if tick <= 150usize { return 150usize }
    return 999999usize
  }
  if profile == PROF_STORM {
    if tick <= 20usize { return 20usize }
    if tick <= 70usize { return 70usize }
    if tick <= 100usize { return 100usize }
    if tick <= 145usize { return 145usize }
    return 999999usize
  }
  if profile == PROF_CRASH_RECOVER {
    if tick <= 24usize { return 24usize }
    if tick <= 52usize { return 52usize }
    if tick <= 80usize { return 80usize }
    if tick <= 112usize { return 112usize }
    return 999999usize
  }
  if profile == PROF_ROLLING_CHAOS {
    if tick <= 22usize { return 22usize }
    if tick <= 52usize { return 52usize }
    if tick <= 68usize { return 68usize }
    if tick <= 96usize { return 96usize }
    if tick <= 97usize { return 97usize }
    if tick <= 132usize { return 132usize }
    if tick <= 133usize { return 133usize }
    return 999999usize
  }
  if profile == PROF_SNAPSHOT_CHAOS {
    if tick <= 16usize { return 16usize }
    if tick <= 90usize { return 90usize }
    if tick <= 124usize { return 124usize }
    if tick <= 138usize { return 138usize }
    return 999999usize
  }
  if profile == PROF_TERM_SKEW {
    if tick <= 20usize { return 20usize }
    if tick <= 38usize { return 38usize }
    if tick <= 55usize { return 55usize }
    if tick <= 73usize { return 73usize }
    if tick <= 90usize { return 90usize }
    if tick <= 108usize { return 108usize }
    if tick <= 125usize { return 125usize }
    if tick <= 142usize { return 142usize }
    return 999999usize
  }
  if profile == PROF_FIGURE8 {
    if tick <= 0usize { return 0usize }
    if tick <= 14usize { return 14usize }
    if tick <= 16usize { return 16usize }
    if tick <= 26usize { return 26usize }
    if tick <= 31usize { return 31usize }
    if tick <= 36usize { return 36usize }
    if tick <= 52usize { return 52usize }
    if tick <= 90usize { return 90usize }
    return 999999usize
  }
  if profile == PROF_SPLIT_HEAL {
    if tick <= 22usize { return 22usize }
    if tick <= 64usize { return 64usize }
    return 999999usize
  }
  if profile == PROF_MINORITY_STALL {
    if tick <= 24usize { return 24usize }
    if tick <= 60usize { return 60usize }
    return 999999usize
  }
  tick
}

fn apply_fault_schedule(
  profile: usize, nodes: usize, tick: usize,
  n_role: &mut [u8], n_votes: &mut [u32], n_commit: &mut [usize], n_applied: &mut [usize],
  n_snap_idx: &[usize], n_snap_kv: &[u32], n_kv: &mut [u32],
  n_el_timer: &mut [i32], n_hb_timer: &mut [i32], n_next_idx: &mut [usize], n_match_idx: &mut [usize],
  link_blk: &mut [u8], inv_ver: &mut [u64], st: &mut [u64]
) -> ()
  requires nodes <= 9usize && inv_ver.len() >= 256usize && st.len() >= 32usize && link_blk.len() >= 81usize
  requires n_role.len() >= 9usize && n_votes.len() >= 9usize && n_commit.len() >= 9usize && n_applied.len() >= 9usize
  requires n_snap_idx.len() >= 9usize && n_snap_kv.len() >= 72usize && n_kv.len() >= 72usize
  requires n_el_timer.len() >= 9usize && n_hb_timer.len() >= 9usize && n_next_idx.len() >= 81usize && n_match_idx.len() >= 81usize
{
  if profile == PROF_CLEAN {
    st[5usize] = 0u64; st[6usize] = 0u64; st[7usize] = 1u64
    return
  }

  if profile == PROF_FIGURE8 {
    // Exact Ongaro & Ousterhout Section 5.4.2 Figure 8 replay (5 nodes, 100% seed-independent)
    st[5usize] = 0u64; st[6usize] = 0u64; st[7usize] = 1u64
    if tick == 0usize {
      n_el_timer[0usize] = 1i32
      for u in 1usize..nodes { n_el_timer[u] = 45i32 }
    } else if tick == 14usize {
      // Partition {0, 1} from {2, 3, 4}: 0 appends idx 2 (term 1), replicates only to 1
      set_sym_partition(nodes, 3u32, link_blk, st, PART_SYM)
    } else if tick == 16usize {
      // After in-flight heartbeats from 0 clear, trigger 4 to win Term 2 over {2, 3, 4}
      n_el_timer[4usize] = 2i32
      n_el_timer[2usize] = 35i32
      n_el_timer[3usize] = 35i32
    } else if tick == 26usize {
      // Isolate 4 solo so it appends idx 2 (term 2) locally only
      set_sym_partition(nodes, 16u32, link_blk, st, PART_LEADER_ISO)
    } else if tick == 31usize {
      // Crash 4 (persisting term 2 + idx 2 term 2) and heal {0, 1, 2, 3}
      crash_node(4usize, nodes, n_role, n_votes, n_commit, n_applied,
        n_el_timer, n_hb_timer, n_next_idx, n_match_idx, n_kv, inv_ver, st)
      clear_links(nodes, link_blk, st)
      // Step 0 to Follower & probe Term 2 (2,3 reply term=2 -> advances 0 to term 2)
      n_role[0usize] = ROLE_FOLLOWER
      inv_ver[227usize] = inv_ver[227usize] | 1u64
      n_el_timer[0usize] = 1i32
      n_el_timer[1usize] = 40i32
      n_el_timer[2usize] = 40i32
      n_el_timer[3usize] = 40i32
    } else if tick == 36usize {
      // 0 wins Term 3 election over {0, 1, 2, 3} and replicates idx 2 (term 1) to 2 & 3!
      n_el_timer[0usize] = 1i32
      n_el_timer[1usize] = 40i32
      n_el_timer[2usize] = 40i32
      n_el_timer[3usize] = 40i32
    } else if tick == 52usize {
      // Crash 0, recover 4 -> 4 (lastLogTerm 2 > 1) wins Term 4 over {1, 2, 3, 4}!
      crash_node(0usize, nodes, n_role, n_votes, n_commit, n_applied,
        n_el_timer, n_hb_timer, n_next_idx, n_match_idx, n_kv, inv_ver, st)
      recover_node(4usize, n_role, n_commit, n_applied, n_snap_idx, n_snap_kv, n_kv, n_el_timer, inv_ver, st)
      n_el_timer[4usize] = 2i32
      n_el_timer[1usize] = 40i32
      n_el_timer[2usize] = 40i32
      n_el_timer[3usize] = 40i32
      st[31usize] = PART_CRASH as u64
    } else if tick == 90usize {
      recover_node(0usize, n_role, n_commit, n_applied, n_snap_idx, n_snap_kv, n_kv, n_el_timer, inv_ver, st)
      st[31usize] = PART_NONE as u64
    }
    return
  }

  if profile == PROF_SYM_PARTITION {
    st[5usize] = 6u64; st[6usize] = 4u64; st[7usize] = 3u64
    if tick == 28usize {
      let m: u32 = if nodes == 3usize { 1u32 } else { 3u32 }
      set_sym_partition(nodes, m, link_blk, st, PART_SYM)
    } else if tick == 66usize {
      clear_links(nodes, link_blk, st)
    } else if tick == 104usize {
      let r: usize = (rng_next(st) as usize) % nodes
      let r2: usize = (r + 2usize) % nodes
      let m: u32 = if nodes == 3usize { 1u32 << (r as u32) } else { (1u32 << (r as u32)) | (1u32 << (r2 as u32)) }
      set_sym_partition(nodes, m, link_blk, st, PART_SYM)
    } else if tick == 138usize {
      clear_links(nodes, link_blk, st)
    }
    return
  }

  if profile == PROF_ASYM_PARTITION {
    st[5usize] = 8u64; st[6usize] = 6u64; st[7usize] = 4u64
    if tick == 25usize || tick == 95usize {
      for i in 0usize..(nodes * nodes) { link_blk[i] = 0u8 }
      let a: usize = (rng_next(st) as usize) % nodes
      let b: usize = (a + 1usize) % nodes
      let c: usize = (a + 2usize) % nodes
      link_blk[a * nodes + b] = 1u8
      link_blk[a * nodes + c] = 1u8
      link_blk[c * nodes + a] = 1u8
      if nodes >= 5usize {
        let d: usize = (a + 3usize) % nodes
        link_blk[d * nodes + a] = 1u8
        link_blk[b * nodes + d] = 1u8
      }
      st[17usize] = st[17usize] + 1u64
      st[25usize] = 1u64
      st[31usize] = PART_ASYM as u64
    } else if tick == 62usize || tick == 132usize {
      clear_links(nodes, link_blk, st)
    }
    return
  }

  if profile == PROF_LEADER_ISOLATE {
    st[5usize] = 5u64; st[6usize] = 5u64; st[7usize] = 3u64
    if tick == 26usize || tick == 82usize || tick == 130usize {
      let ldr: i32 = find_any_leader(nodes, n_role)
      let target: usize = if ldr >= 0i32 { ldr as usize } else { (rng_next(st) as usize) % nodes }
      let mut m: u32 = 1u32 << (target as u32)
      if nodes >= 5usize && (tick == 26usize || tick == 130usize) {
        let mate: usize = (target + 1usize) % nodes
        m = m | (1u32 << (mate as u32))
      }
      set_sym_partition(nodes, m, link_blk, st, PART_LEADER_ISO)
    } else if tick == 56usize || tick == 110usize || tick == 150usize {
      clear_links(nodes, link_blk, st)
    }
    return
  }

  if profile == PROF_STORM {
    if (tick >= 20usize && tick < 70usize) || (tick >= 100usize && tick < 145usize) {
      st[5usize] = 22u64; st[6usize] = 14u64; st[7usize] = 6u64
      st[31usize] = PART_STORM as u64
      if tick == 20usize || tick == 100usize { st[17usize] = st[17usize] + 1u64 }
    } else {
      st[5usize] = 2u64; st[6usize] = 2u64; st[7usize] = 2u64
      if tick == 70usize || tick == 145usize { st[19usize] = st[19usize] + 1u64 }
      st[31usize] = PART_NONE as u64
    }
    return
  }

  if profile == PROF_CRASH_RECOVER {
    st[5usize] = 5u64; st[6usize] = 4u64; st[7usize] = 3u64
    if tick == 24usize || tick == 80usize {
      let ldr: i32 = find_any_leader(nodes, n_role)
      let u: usize = if ldr >= 0i32 { ldr as usize } else { (rng_next(st) as usize) % nodes }
      if u < 9usize {
        crash_node(u, nodes, n_role, n_votes, n_commit, n_applied,
          n_el_timer, n_hb_timer, n_next_idx, n_match_idx, n_kv, inv_ver, st)
      }
      if nodes >= 5usize {
        let u2: usize = (u + 2usize) % nodes
        if u2 < 9usize {
          crash_node(u2, nodes, n_role, n_votes, n_commit, n_applied,
            n_el_timer, n_hb_timer, n_next_idx, n_match_idx, n_kv, inv_ver, st)
        }
      }
      st[31usize] = PART_CRASH as u64
    } else if tick == 52usize || tick == 112usize {
      for u in 0usize..nodes {
        if n_role[u] == ROLE_CRASHED {
          recover_node(u, n_role, n_commit, n_applied, n_snap_idx, n_snap_kv, n_kv, n_el_timer, inv_ver, st)
        }
      }
      st[31usize] = PART_NONE as u64
    }
    return
  }

  if profile == PROF_ROLLING_CHAOS {
    st[5usize] = 7u64; st[6usize] = 6u64; st[7usize] = 3u64
    if tick == 22usize {
      let ldr: i32 = find_any_leader(nodes, n_role)
      let t0: usize = if ldr >= 0i32 { ldr as usize } else { 0usize }
      let m: u32 = if nodes >= 5usize { (1u32 << (t0 as u32)) | (1u32 << (((t0 + 1usize) % nodes) as u32)) } else { 1u32 << (t0 as u32) }
      set_sym_partition(nodes, m, link_blk, st, PART_LEADER_ISO)
    } else if tick == 52usize {
      clear_links(nodes, link_blk, st)
    } else if tick == 68usize {
      let ldr: i32 = find_any_leader(nodes, n_role)
      let u: usize = if ldr >= 0i32 { ldr as usize } else { 1usize % nodes }
      if u < 9usize {
        crash_node(u, nodes, n_role, n_votes, n_commit, n_applied,
          n_el_timer, n_hb_timer, n_next_idx, n_match_idx, n_kv, inv_ver, st)
      }
      st[31usize] = PART_CRASH as u64
    } else if tick == 96usize {
      for u in 0usize..nodes {
        if n_role[u] == ROLE_CRASHED {
          recover_node(u, n_role, n_commit, n_applied, n_snap_idx, n_snap_kv, n_kv, n_el_timer, inv_ver, st)
        }
      }
      let a: usize = (rng_next(st) as usize) % nodes
      let b: usize = (a + 1usize) % nodes
      link_blk[a * nodes + b] = 1u8
      link_blk[b * nodes + ((a + 2usize) % nodes)] = 1u8
      st[5usize] = 14u64; st[6usize] = 10u64; st[7usize] = 5u64
      st[17usize] = st[17usize] + 1u64
      st[25usize] = 1u64
      st[31usize] = PART_ASYM as u64
    } else if tick == 132usize {
      clear_links(nodes, link_blk, st)
      st[5usize] = 4u64; st[6usize] = 3u64; st[7usize] = 2u64
    }
    return
  }

  if profile == PROF_SNAPSHOT_CHAOS {
    st[8usize] = 1u64
    st[5usize] = 3u64; st[6usize] = 3u64; st[7usize] = 2u64
    if tick == 16usize {
      set_sym_partition(nodes, 1u32 << ((nodes - 1usize) as u32), link_blk, st, PART_SYM)
    } else if tick == 90usize {
      clear_links(nodes, link_blk, st)
    } else if tick == 124usize {
      if nodes > 0usize && (nodes - 1usize) < 9usize {
        crash_node(nodes - 1usize, nodes, n_role, n_votes, n_commit, n_applied,
          n_el_timer, n_hb_timer, n_next_idx, n_match_idx, n_kv, inv_ver, st)
      }
      st[31usize] = PART_CRASH as u64
    } else if tick == 138usize {
      if nodes > 0usize && (nodes - 1usize) < 9usize {
        recover_node(nodes - 1usize, n_role, n_commit, n_applied, n_snap_idx, n_snap_kv, n_kv, n_el_timer, inv_ver, st)
      }
      st[31usize] = PART_NONE as u64
    }
    return
  }

  if profile == PROF_TERM_SKEW {
    st[5usize] = 10u64; st[6usize] = 8u64; st[7usize] = 4u64
    if tick == 20usize || tick == 55usize || tick == 90usize || tick == 125usize {
      let ldr: i32 = find_any_leader(nodes, n_role)
      let u: usize = if ldr >= 0i32 { ldr as usize } else { (rng_next(st) as usize) % nodes }
      set_sym_partition(nodes, 1u32 << (u as u32), link_blk, st, PART_LEADER_ISO)
    } else if tick == 38usize || tick == 73usize || tick == 108usize || tick == 142usize {
      clear_links(nodes, link_blk, st)
    }
    return
  }

  if profile == PROF_SPLIT_HEAL {
    st[5usize] = 0u64; st[6usize] = 0u64; st[7usize] = 1u64
    if tick == 22usize {
      let ldr: i32 = find_any_leader(nodes, n_role)
      let u: usize = if ldr >= 0i32 { ldr as usize } else { 0usize }
      set_sym_partition(nodes, 1u32 << (u as u32), link_blk, st, PART_LEADER_ISO)
    } else if tick == 64usize {
      clear_links(nodes, link_blk, st)
    }
    return
  }

  if profile == PROF_MINORITY_STALL {
    st[5usize] = 0u64; st[6usize] = 0u64; st[7usize] = 1u64
    if tick == 24usize {
      let maj: usize = (nodes / 2usize) + 1usize
      for u in 0usize..maj {
        crash_node(u, nodes, n_role, n_votes, n_commit, n_applied,
          n_el_timer, n_hb_timer, n_next_idx, n_match_idx, n_kv, inv_ver, st)
      }
      st[31usize] = PART_CRASH as u64
    } else if tick == 60usize {
      for u in 0usize..nodes {
        if n_role[u] == ROLE_CRASHED {
          recover_node(u, n_role, n_commit, n_applied, n_snap_idx, n_snap_kv, n_kv, n_el_timer, inv_ver, st)
        }
      }
      st[31usize] = PART_NONE as u64
    }
    return
  }
}

// ============================================================================
// Section 5: 5-Invariant Raft Safety Checker + Linearizable KV History Checker
// ============================================================================

fn check_tick_invariants(
  nodes: usize, tick: usize,
  n_role: &[u8], n_term: &[u32], n_log_len: &[usize], n_applied: &[usize],
  n_snap_idx: &[usize], n_kv: &[u32],
  n_prev_lterm: &mut [u32], n_prev_llen: &mut [usize], n_prev_lsnap: &mut [usize],
  lsh_ent: &mut [u64], log_ent: &[u64],
  term_ldr: &mut [i32], com_seen: &[u8], com_cterm: &[u32], com_ent: &[u64],
  inv_ver: &mut [u64], st: &mut [u64]
) -> i32
  requires nodes <= 9usize && inv_ver.len() >= 256usize && st.len() >= 32usize
  requires n_role.len() >= 9usize && n_term.len() >= 9usize && n_log_len.len() >= 9usize && n_applied.len() >= 9usize && n_snap_idx.len() >= 9usize
  requires n_kv.len() >= 72usize && n_prev_lterm.len() >= 9usize && n_prev_llen.len() >= 9usize && n_prev_lsnap.len() >= 9usize
  requires lsh_ent.len() >= 4608usize && log_ent.len() >= 4608usize
  requires term_ldr.len() >= 512usize && com_seen.len() >= 512usize && com_cterm.len() >= 512usize && com_ent.len() >= 512usize
{
  let dmask: u64 = inv_ver[227usize]
  inv_ver[227usize] = 0u64
  st[9usize] = st[9usize] + 5u64

  // 1. Election Safety: <= 1 leader per term
  if (dmask & 1u64) != 0u64 {
    for u in 0usize..nodes {
      if n_role[u] == ROLE_LEADER {
        let t: usize = n_term[u] as usize
        if t >= 512usize { return RC_ERR_CAPACITY }
        if term_ldr[t] == -1i32 {
          term_ldr[t] = u as i32
        } else if term_ldr[t] != (u as i32) {
          st[21usize] = tick as u64; st[22usize] = u as u64; st[24usize] = t as u64
          return RC_VIOL_ELECTION_SAFETY
        }
      }
    }
  }

  // 2. Leader Append-Only: a leader never overwrites or deletes its own log entries
  if (dmask & 3u64) != 0u64 {
    for u in 0usize..nodes {
      if n_role[u] == ROLE_LEADER {
        let t: u32 = n_term[u]
        let lv: u64 = inv_ver[0usize + u]
        if n_prev_lterm[u] == t {
          if inv_ver[18usize + u] != lv {
            let ll: usize = n_log_len[u]
            let si: usize = n_snap_idx[u]
            let ubase: usize = u * 512usize
            if ll < n_prev_llen[u] {
              st[21usize] = tick as u64; st[22usize] = u as u64
              st[23usize] = ll as u64; st[24usize] = t as u64
              return RC_VIOL_LEADER_APPEND_ONLY
            }
            let chk_lo: usize = if si > n_prev_lsnap[u] { si + 1usize } else { n_prev_lsnap[u] + 1usize }
            let chk_hi: usize = n_prev_llen[u]
            if chk_lo <= chk_hi {
              for k in chk_lo..(chk_hi + 1usize) {
                if log_ent[ubase + k] != lsh_ent[ubase + k] {
                  st[21usize] = tick as u64; st[22usize] = u as u64
                  st[23usize] = k as u64; st[24usize] = t as u64
                  return RC_VIOL_LEADER_APPEND_ONLY
                }
              }
            }
            let upd_lo: usize = n_prev_llen[u] + 1usize
            if upd_lo <= ll {
              for k in upd_lo..(ll + 1usize) { lsh_ent[ubase + k] = log_ent[ubase + k] }
            }
            n_prev_llen[u] = ll
            n_prev_lsnap[u] = si
            inv_ver[18usize + u] = lv
          }
        } else {
          let ll: usize = n_log_len[u]
          let si: usize = n_snap_idx[u]
          let ubase: usize = u * 512usize
          n_prev_lterm[u] = t
          n_prev_llen[u] = ll
          n_prev_lsnap[u] = si
          if si + 1usize <= ll {
            for k in (si + 1usize)..(ll + 1usize) { lsh_ent[ubase + k] = log_ent[ubase + k] }
          }
          inv_ver[18usize + u] = lv
        }
      } else {
        n_prev_lterm[u] = 0u32; n_prev_llen[u] = 0usize; n_prev_lsnap[u] = 0usize; inv_ver[18usize + u] = 0u64
      }
    }
  }

  // 3. Log Matching: if two logs contain an entry with same index & term, prefix is identical
  if (dmask & 2u64) != 0u64 {
    for i in 0usize..nodes {
      let lvi: u64 = inv_ver[0usize + i] << 32u64
      let li: usize = n_log_len[i]
      let si: usize = n_snap_idx[i]
      let ibase: usize = i * 512usize
      for j in (i + 1usize)..nodes {
        let sig: u64 = lvi | (inv_ver[0usize + j] & 0xFFFFFFFFu64)
        let p_idx: usize = (64usize + i * 9usize + j) & 255usize
        if inv_ver[p_idx] == sig { continue }
        let lj: usize = n_log_len[j]
        let sj: usize = n_snap_idx[j]
        let jbase: usize = j * 512usize
        let hi: usize = if li < lj { li } else { lj }
        let lo: usize = (if si > sj { si } else { sj }) + 1usize
        if hi >= lo {
          let mut k: usize = hi
          while k >= lo {
            let km: usize = k & 511usize
            let ti: u64 = log_ent[ibase + km] & 65535u64
            if ti > 0u64 && ti == (log_ent[jbase + km] & 65535u64) {
              for m in lo..(k + 1usize) {
                let mm: usize = m & 511usize
                if log_ent[ibase + mm] != log_ent[jbase + mm] {
                  st[21usize] = tick as u64; st[22usize] = j as u64
                  st[23usize] = m as u64; st[24usize] = ent_term(log_ent[ibase + mm]) as u64
                  return RC_VIOL_LOG_MATCHING
                }
              }
              break
            }
            if k == lo { break }
            k = k - 1usize
          }
        }
        inv_ver[p_idx] = sig
      }
    }
  }

  // 4. Leader Completeness: entry committed in term T_c must be present in every leader of term >= T_c
  if (dmask & 3u64) != 0u64 {
    let max_c: usize = st[3usize] as usize
    if max_c > 0usize {
      let cv: u64 = inv_ver[45usize] & 0xFFFFFFFFu64
      for u in 0usize..nodes {
        if n_role[u] == ROLE_LEADER {
          let ut: u32 = n_term[u]
          let lcs: u64 = (inv_ver[0usize + u] << 32u64) | cv
          if inv_ver[27usize + u] == lcs && inv_ver[36usize + u] == (ut as u64) { continue }
          let ull: usize = n_log_len[u]
          let usi: usize = n_snap_idx[u]
          let ubase: usize = u * 512usize
          let k_lo: usize = usi + 1usize
          if k_lo <= max_c {
            for k in k_lo..(max_c + 1usize) {
              let km: usize = k & 511usize
              if com_seen[km] != 0u8 && com_cterm[km] <= ut {
                if k > ull || log_ent[ubase + km] != com_ent[km] {
                  st[21usize] = tick as u64; st[22usize] = u as u64
                  st[23usize] = k as u64; st[24usize] = ut as u64
                  return RC_VIOL_LEADER_COMPLETENESS
                }
              }
            }
          }
          inv_ver[27usize + u] = lcs
          inv_ver[36usize + u] = ut as u64
        }
      }
    }
  }

  // 5. State Machine Safety: non-crashed nodes at identical lastApplied have identical KV state
  if (dmask & 4u64) != 0u64 {
    for i in 0usize..nodes {
      if n_role[i] == ROLE_CRASHED { continue }
      let ai: usize = n_applied[i]
      let kvi: u64 = inv_ver[9usize + i] << 32u64
      for j in (i + 1usize)..nodes {
        if n_role[j] == ROLE_CRASHED { continue }
        if n_applied[j] == ai {
          let sms: u64 = kvi | (inv_ver[9usize + j] & 0xFFFFFFFFu64)
          let s_idx: usize = (145usize + i * 9usize + j) & 255usize
          if inv_ver[s_idx] == sms { continue }
          for key in 0usize..8usize {
            if n_kv[i * 8usize + (key & 7usize)] != n_kv[j * 8usize + (key & 7usize)] {
              st[21usize] = tick as u64; st[22usize] = j as u64
              st[23usize] = ai as u64; st[24usize] = key as u64
              return RC_VIOL_STATE_MACHINE_SAFETY
            }
          }
          inv_ver[s_idx] = sms
        }
      }
    }
  }

  RC_OK
}

fn check_linearizable_history(
  app_seen: &[u8], app_ent: &[u64],
  op_kind: &[u8], op_key: &[u8], op_arg1: &[u32], op_arg2: &[u32],
  op_inv: &[usize], op_done: &[u8], op_comp: &[usize], op_cidx: &[usize], op_rok: &[u8], op_rval: &[u32],
  ref_kv: &mut [u32], pmax: &mut [usize], st: &mut [u64]
) -> i32
  requires app_seen.len() >= 512usize && app_ent.len() >= 512usize && ref_kv.len() >= 8usize && pmax.len() >= 256usize && st.len() >= 32usize
  requires op_kind.len() >= 512usize && op_key.len() >= 512usize && op_arg1.len() >= 512usize && op_arg2.len() >= 512usize
  requires op_inv.len() >= 512usize && op_done.len() >= 512usize && op_comp.len() >= 512usize && op_cidx.len() >= 512usize
  requires op_rok.len() >= 512usize && op_rval.len() >= 512usize
{
  st[9usize] = st[9usize] + 1u64
  for k in 0usize..8usize { ref_kv[k] = 0u32 }

  let max_a: usize = st[4usize] as usize
  let op_cnt: usize = st[2usize] as usize
  if max_a >= 512usize || op_cnt > 512usize { return RC_VIOL_LINEARIZABILITY }

  if max_a > 0usize {
    for idx in 1usize..(max_a + 1usize) {
      if app_seen[idx] == 0u8 {
        st[23usize] = idx as u64
        return RC_VIOL_LINEARIZABILITY
      }
      let e: u64 = app_ent[idx]
      let kind: u8 = ent_op(e)
      let key: usize = ent_key(e) as usize
      if key >= 8usize {
        st[23usize] = idx as u64
        return RC_VIOL_LINEARIZABILITY
      }
      let a1: u32 = ent_arg1(e)
      let a2: u32 = ent_arg2(e)
      let mut rok: u8 = 1u8
      let mut rval: u32 = 0u32
      if kind == OP_PUT {
        ref_kv[key] = a1; rval = a1
      } else if kind == OP_GET {
        rval = ref_kv[key]
      } else if kind == OP_CAS {
        if ref_kv[key] == a1 {
          ref_kv[key] = a2; rok = 1u8; rval = a2
        } else {
          rok = 0u8; rval = ref_kv[key]
        }
      }
      let oid_i: i32 = ent_opid(e)
      if oid_i >= 0i32 {
        let oid: usize = oid_i as usize
        if oid >= op_cnt || oid >= 512usize {
          st[23usize] = idx as u64; st[22usize] = oid as u64
          return RC_VIOL_LINEARIZABILITY
        }
        if op_done[oid] == 0u8 || op_cidx[oid] != idx ||
           op_kind[oid] != kind || op_key[oid] != (key as u8) ||
           op_arg1[oid] != a1 || op_arg2[oid] != a2 ||
           op_rok[oid] != rok || op_rval[oid] != rval ||
           op_inv[oid] > op_comp[oid] {
          st[23usize] = idx as u64; st[22usize] = oid as u64
          return RC_VIOL_LINEARIZABILITY
        }
      }
    }
  }

  // O(op_cnt + ticks) exact fast path using monotonic op_inv ordering & prefix max on op_comp
  let mut lin_fast_bad: bool = false
  let mut max_t: usize = 0usize
  let mut can_fast: bool = op_cnt <= 512usize
  if can_fast {
    for a in 0usize..op_cnt {
      if op_done[a] != 0u8 {
        if op_comp[a] >= 256usize || op_inv[a] >= 256usize { can_fast = false; break }
        if op_comp[a] > max_t { max_t = op_comp[a] }
        if op_inv[a] > max_t { max_t = op_inv[a] }
      }
    }
  }
  if can_fast && max_t < 256usize {
    for t in 0usize..(max_t + 1usize) { pmax[t & 255usize] = 0usize }
    for a in 0usize..op_cnt {
      if op_done[a] != 0u8 {
        let tc: usize = op_comp[a] & 255usize
        if op_cidx[a] > pmax[tc] { pmax[tc] = op_cidx[a] }
      }
    }
    for t in 1usize..(max_t + 1usize) {
      let tm: usize = t & 255usize
      let tp: usize = (t - 1usize) & 255usize
      if pmax[tp] > pmax[tm] { pmax[tm] = pmax[tp] }
    }
    for b in 0usize..op_cnt {
      if op_done[b] != 0u8 && op_inv[b] > 0usize {
        if pmax[(op_inv[b] - 1usize) & 255usize] >= op_cidx[b] {
          lin_fast_bad = true
          break
        }
      }
    }
    if !lin_fast_bad { return RC_OK }
  }
  for a in 0usize..op_cnt {
    if op_done[a] == 0u8 { continue }
    let comp_a: usize = op_comp[a]
    let cidx_a: usize = op_cidx[a]
    for b in 0usize..op_cnt {
      if op_done[b] == 0u8 { continue }
      if comp_a < op_inv[b] && cidx_a >= op_cidx[b] {
        st[23usize] = cidx_a as u64; st[22usize] = b as u64
        return RC_VIOL_LINEARIZABILITY
      }
    }
  }

  RC_OK
}

// ============================================================================
// Section 6: Single-Seed Deterministic Simulation Runner
// ============================================================================

fn run_seed(
  seed: u64, profile_in: usize, nodes: usize, ticks: usize, bug_mode: u8, rec_en: u64,
  n_role: &mut [u8], n_term: &mut [u32], n_voted: &mut [i32], n_votes: &mut [u32],
  n_el_timer: &mut [i32], n_hb_timer: &mut [i32],
  n_log_len: &mut [usize], n_commit: &mut [usize], n_applied: &mut [usize],
  n_snap_idx: &mut [usize], n_snap_term: &mut [u32],
  n_next_idx: &mut [usize], n_match_idx: &mut [usize],
  n_kv: &mut [u32], n_snap_kv: &mut [u32],
  n_prev_lterm: &mut [u32], n_prev_llen: &mut [usize], n_prev_lsnap: &mut [usize],
  lsh_ent: &mut [u64], log_ent: &mut [u64], link_blk: &mut [u8],
  inv_ver: &mut [u64], m_u8: &mut [u8], m_u32: &mut [u32], m_usize: &mut [usize], m_ent: &mut [u64], ent_buf: &mut [u64],
  term_ldr: &mut [i32], com_seen: &mut [u8], com_cterm: &mut [u32], com_ent: &mut [u64],
  app_seen: &mut [u8], app_ent: &mut [u64],
  op_kind: &mut [u8], op_key: &mut [u8], op_arg1: &mut [u32], op_arg2: &mut [u32],
  op_inv: &mut [usize], op_done: &mut [u8], op_comp: &mut [usize], op_cidx: &mut [usize],
  op_rok: &mut [u8], op_rval: &mut [u32],
  ref_kv: &mut [u32], st: &mut [u64],
  tr_role: &mut [u8], tr_term: &mut [u32], tr_part: &mut [u8], tr_commit: &mut [usize], tr_snap: &mut [u8],
  tr_rpc_cnt: &mut [usize], tr_rpc_u8: &mut [u8], tr_rpc_usize: &mut [usize]
) -> i32
  requires nodes <= 9usize && st.len() >= 32usize
  requires n_role.len() >= 9usize && n_term.len() >= 9usize && n_voted.len() >= 9usize && n_votes.len() >= 9usize
  requires n_el_timer.len() >= 9usize && n_hb_timer.len() >= 9usize && n_log_len.len() >= 9usize && n_commit.len() >= 9usize && n_applied.len() >= 9usize
  requires n_snap_idx.len() >= 9usize && n_snap_term.len() >= 9usize && n_next_idx.len() >= 81usize && n_match_idx.len() >= 81usize
  requires n_kv.len() >= 72usize && n_snap_kv.len() >= 72usize
  requires n_prev_lterm.len() >= 9usize && n_prev_llen.len() >= 9usize && n_prev_lsnap.len() >= 9usize
  requires lsh_ent.len() >= 4608usize && log_ent.len() >= 4608usize && link_blk.len() >= 81usize
  requires inv_ver.len() >= 256usize && m_u8.len() >= 3072usize && m_u32.len() >= 2048usize && m_usize.len() >= 4096usize && m_ent.len() >= 8192usize && ent_buf.len() >= 8usize
  requires term_ldr.len() >= 512usize && com_seen.len() >= 512usize && com_cterm.len() >= 512usize && com_ent.len() >= 512usize
  requires app_seen.len() >= 512usize && app_ent.len() >= 512usize && ref_kv.len() >= 8usize
  requires op_kind.len() >= 512usize && op_key.len() >= 512usize && op_arg1.len() >= 512usize && op_arg2.len() >= 512usize
  requires op_inv.len() >= 512usize && op_done.len() >= 512usize && op_comp.len() >= 512usize && op_cidx.len() >= 512usize
  requires op_rok.len() >= 512usize && op_rval.len() >= 512usize && tr_rpc_cnt.len() >= 1usize
{
  let profile: usize = if profile_in == PROF_MIXED { (seed % 8u64) as usize } else { profile_in }

  let prev_hwm: usize = st[1usize] as usize
  let prev_max_c: usize = st[3usize] as usize
  let prev_max_a: usize = st[4usize] as usize
  let prev_max_t: usize = st[28usize] as usize
  let prev_ops: usize = st[2usize] as usize

  for i in 0usize..32usize { st[i] = 0u64 }
  st[0usize] = splitmix64(seed ^ (wrapping_mul(profile as u64, 0x517CC1B727220A95u64)) ^ (wrapping_mul(nodes as u64, 0x9E3779B97F4A7C15u64)))
  st[7usize] = 1u64
  st[30usize] = rec_en
  if rec_en != 0u64 { tr_rpc_cnt[0usize] = 0usize }

  // Monotonic per-seed version bump: avoids zeroing 162 pair/leader cache slots every seed
  for u in 0usize..nodes {
    inv_ver[0usize + u] = inv_ver[0usize + u] + 1u64
    inv_ver[9usize + u] = inv_ver[9usize + u] + 1u64
  }
  inv_ver[45usize] = inv_ver[45usize] + 1u64
  inv_ver[46usize] = 0u64
  inv_ver[47usize] = 0u64
  inv_ver[226usize] = 0xFFFFFFFFFFFFFFFFu64
  inv_ver[227usize] = 7u64
  inv_ver[228usize] = 0u64
  let clr_w_raw: usize = if prev_hwm > 0usize { ((prev_hwm + 63usize) >> 6usize) } else { 16usize }
  let clr_w: usize = if clr_w_raw > 16usize { 16usize } else { clr_w_raw }
  for wi in 0usize..clr_w { inv_ver[48usize + wi] = 0u64 }

  let clr_t: usize = if prev_max_t > 0usize && prev_max_t + 2usize <= 512usize { prev_max_t + 2usize } else { 512usize }
  for i in 0usize..clr_t { term_ldr[i] = -1i32 }
  let clr_c: usize = if prev_max_c > 0usize && prev_max_c + 2usize <= 512usize { prev_max_c + 2usize } else { 512usize }
  for i in 0usize..clr_c { com_seen[i] = 0u8 }
  let clr_a: usize = if prev_max_a > 0usize && prev_max_a + 2usize <= 512usize { prev_max_a + 2usize } else { 512usize }
  for i in 0usize..clr_a { app_seen[i] = 0u8 }
  let clr_o: usize = if prev_ops > 0usize && prev_ops <= 512usize { prev_ops } else { 512usize }
  for i in 0usize..clr_o { op_done[i] = 0u8 }
  for i in 0usize..(nodes * nodes) { link_blk[i] = 0u8 }

  for u in 0usize..nodes {
    n_role[u] = ROLE_FOLLOWER
    n_term[u] = 0u32
    n_voted[u] = -1i32
    n_votes[u] = 0u32
    n_el_timer[u] = ELECTION_MIN + ((rng_next(st) % ELECTION_SPAN) as i32)
    n_hb_timer[u] = HEARTBEAT_INTERVAL
    n_log_len[u] = 0usize
    n_commit[u] = 0usize
    n_applied[u] = 0usize
    n_snap_idx[u] = 0usize
    n_snap_term[u] = 0u32
    n_prev_lterm[u] = 0u32
    n_prev_llen[u] = 0usize
    n_prev_lsnap[u] = 0usize
    log_ent[u * 512usize] = 0u64
    for p in 0usize..nodes {
      n_next_idx[u * 9usize + p] = 1usize
      n_match_idx[u * 9usize + p] = 0usize
    }
    for k in 0usize..8usize {
      n_kv[u * 8usize + k] = 0u32
      n_snap_kv[u * 8usize + k] = 0u32
    }
  }

  let quorum: usize = (nodes / 2usize) + 1usize

  // Initialize profile baseline fault parameters once (matches tick 0 of apply_fault_schedule)
  if profile == PROF_SYM_PARTITION { st[5usize] = 6u64; st[6usize] = 4u64; st[7usize] = 3u64 }
  else if profile == PROF_ASYM_PARTITION { st[5usize] = 8u64; st[6usize] = 6u64; st[7usize] = 4u64 }
  else if profile == PROF_LEADER_ISOLATE { st[5usize] = 5u64; st[6usize] = 5u64; st[7usize] = 3u64 }
  else if profile == PROF_STORM { st[5usize] = 2u64; st[6usize] = 2u64; st[7usize] = 2u64; st[31usize] = PART_NONE as u64 }
  else if profile == PROF_CRASH_RECOVER { st[5usize] = 5u64; st[6usize] = 4u64; st[7usize] = 3u64 }
  else if profile == PROF_ROLLING_CHAOS { st[5usize] = 7u64; st[6usize] = 6u64; st[7usize] = 3u64 }
  else if profile == PROF_SNAPSHOT_CHAOS { st[8usize] = 1u64; st[5usize] = 3u64; st[6usize] = 3u64; st[7usize] = 2u64 }
  else if profile == PROF_TERM_SKEW { st[5usize] = 10u64; st[6usize] = 8u64; st[7usize] = 4u64 }
  let snap_en: bool = st[8usize] != 0u64
  let mut next_ft: usize = next_fault_tick(profile, 0usize)

  for tick in 0usize..ticks {
    let snaps_before: u64 = st[20usize]

    if tick == next_ft {
      apply_fault_schedule(profile, nodes, tick,
        n_role, n_votes, n_commit, n_applied, n_snap_idx, n_snap_kv, n_kv,
        n_el_timer, n_hb_timer, n_next_idx, n_match_idx, link_blk, inv_ver, st)
      next_ft = next_fault_tick(profile, tick + 1usize)
    }

    let mut want_op: bool = false
    let mut forced_ldr: i32 = -1i32
    if profile == PROF_FIGURE8 {
      if tick == 6usize { want_op = true; forced_ldr = 0i32 }
      else if tick == 15usize { want_op = true; forced_ldr = 0i32 }
      else if tick == 27usize { want_op = true; forced_ldr = 4i32 }
      else if tick == 68usize { want_op = true; forced_ldr = 4i32 }
    } else if tick >= 8usize && (tick % 3usize) == 2usize {
      want_op = true
    }

    if want_op {
      let mut target: i32 = -1i32
      if forced_ldr >= 0i32 {
        let fu: usize = forced_ldr as usize
        if fu < nodes && n_role[fu] == ROLE_LEADER { target = forced_ldr }
      } else {
        let mut lcnt: usize = 0usize
        let mut ldr0: i32 = -1i32
        let mut ldr1: i32 = -1i32
        for u in 0usize..nodes {
          if n_role[u] == ROLE_LEADER {
            if lcnt == 0usize { ldr0 = u as i32 }
            else if lcnt == 1usize { ldr1 = u as i32 }
            lcnt = lcnt + 1usize
          }
        }
        if lcnt == 1usize {
          target = ldr0
        } else if lcnt == 2usize {
          target = if ((st[2usize] as usize) & 1usize) == 0usize { ldr0 } else { ldr1 }
        } else if lcnt > 2usize {
          let pick: usize = (st[2usize] as usize) % lcnt
          let mut seen: usize = 0usize
          for u in 0usize..nodes {
            if n_role[u] == ROLE_LEADER {
              if seen == pick { target = u as i32; break }
              seen = seen + 1usize
            }
          }
        }
      }
      if target >= 0i32 {
        let u: usize = target as usize
        let oid: usize = st[2usize] as usize
        let nidx: usize = n_log_len[u] + 1usize
        if oid >= 512usize || nidx >= 512usize { return RC_ERR_CAPACITY }
        let r: u64 = rng_next(st)
        let key: u8 = (r % (8usize as u64)) as u8
        let kind_sel: u64 = (r >> 8u64) % 3u64
        let kind: u8 = if kind_sel == 0u64 { OP_PUT } else if kind_sel == 1u64 { OP_GET } else { OP_CAS }
        let mut a1: u32 = ((r >> 16u64) % 64u64 + 1u64) as u32
        let a2: u32 = ((r >> 24u64) % 64u64 + 1u64) as u32
        if kind == OP_CAS && ((r >> 32u64) & 1u64) == 0u64 {
          a1 = n_kv[u * 8usize + ((key as usize) & 7usize)]
        }
        op_kind[oid] = kind; op_key[oid] = key; op_arg1[oid] = a1; op_arg2[oid] = a2
        op_inv[oid] = tick; op_done[oid] = 0u8; op_comp[oid] = 0usize; op_cidx[oid] = 0usize
        op_rok[oid] = 0u8; op_rval[oid] = 0u32
        st[2usize] = (oid + 1usize) as u64

        log_ent[u * 512usize + (nidx & 511usize)] = pack_ent(n_term[u], kind, key, a1, a2, oid as i32)
        n_log_len[u] = nidx
        n_match_idx[u * 9usize + u] = nidx
        inv_ver[0usize + u] = inv_ver[0usize + u] + 1u64
        inv_ver[47usize] = 1u64
        inv_ver[227usize] = inv_ver[227usize] | 2u64
      }
    }

    if inv_ver[46usize] > 0u64 && (tick as u64) >= inv_ver[226usize] {
      inv_ver[226usize] = 0xFFFFFFFFFFFFFFFFu64
      let mut next_d: u64 = 0xFFFFFFFFFFFFFFFFu64
      let hwm: usize = st[1usize] as usize
      let n_words: usize = if hwm > 0usize { ((hwm + 63usize) >> 6usize) } else { 0usize }
      let nw: usize = if n_words > 16usize { 16usize } else { n_words }
      for wi in 0usize..nw {
        let mut w: u64 = inv_ver[48usize + wi]
        while w != 0u64 {
          let b: usize = ctz64(w)
          w = w & (w - 1u64)
          let m: usize = (wi << 6usize) + b
          let md: usize = m_usize[m & 1023usize]
          if md == tick && m < 1024usize {
            let rc: i32 = handle_one_msg(m, nodes, tick,
              n_role, n_term, n_voted, n_votes, n_el_timer, n_hb_timer,
              n_log_len, n_commit, n_applied, n_snap_idx, n_snap_term,
              n_next_idx, n_match_idx, n_kv, n_snap_kv,
              log_ent, ent_buf, link_blk,
              inv_ver, m_u8, m_u32, m_usize, m_ent, st,
              tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
            if rc != RC_OK { return rc }
          } else if (md as u64) < next_d {
            next_d = md as u64
          }
        }
      }
      if next_d < inv_ver[226usize] { inv_ver[226usize] = next_d }
    }

    for u in 0usize..nodes {
      if n_role[u] == ROLE_CRASHED { continue }
      if n_role[u] == ROLE_LEADER {
        n_hb_timer[u] = n_hb_timer[u] - 1i32
        if n_hb_timer[u] <= 0i32 {
          n_hb_timer[u] = HEARTBEAT_INTERVAL
          for p in 0usize..nodes {
            if p != u {
              let rc: i32 = send_peer_replication(u, p, nodes, tick,
                n_term, n_log_len, n_commit, n_snap_idx, n_snap_term, n_snap_kv, n_next_idx,
                log_ent, ent_buf, link_blk,
                inv_ver, m_u8, m_u32, m_usize, m_ent, st,
                tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
              if rc != RC_OK { return rc }
            }
          }
        }
      } else {
        n_el_timer[u] = n_el_timer[u] - 1i32
        if n_el_timer[u] <= 0i32 {
          let rc: i32 = start_election(u, nodes, tick,
            n_role, n_term, n_voted, n_votes, n_el_timer, n_log_len, n_snap_idx, n_snap_term,
            log_ent, ent_buf, link_blk,
            inv_ver, m_u8, m_u32, m_usize, m_ent, st,
            tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
          if rc != RC_OK { return rc }
        }
      }
    }

    let check_commit: bool = inv_ver[47usize] != 0u64
    let mut check_apply: bool = inv_ver[228usize] != 0u64
    inv_ver[47usize] = 0u64
    inv_ver[228usize] = 0u64
    if check_commit || check_apply || snap_en {
    for u in 0usize..nodes {
      if n_role[u] == ROLE_CRASHED { continue }
      if check_commit && n_role[u] == ROLE_LEADER {
        let ll: usize = n_log_len[u]
        n_match_idx[u * 9usize + u] = ll
        let cur_c: usize = n_commit[u]
        if ll > cur_c {
          let mut idx: usize = ll
          while idx > cur_c {
            let mut cnt: usize = 0usize
            for p in 0usize..nodes {
              if n_match_idx[u * 9usize + p] >= idx { cnt = cnt + 1usize }
            }
            if cnt >= quorum {
              let et: u32 = log_term_at(u, idx, n_snap_idx, n_snap_term, log_ent)
              if bug_mode == BUG_FIGURE8 || et == n_term[u] {
                n_commit[u] = idx
                check_apply = true
                let rec_lo: usize = if n_snap_idx[u] > cur_c { n_snap_idx[u] + 1usize } else { cur_c + 1usize }
                if rec_lo <= idx {
                  let mut com_dirty: bool = false
                  for k in rec_lo..(idx + 1usize) {
                    let km: usize = k & 511usize
                    let ev: u64 = log_ent[u * 512usize + km]
                    if com_seen[km] == 0u8 {
                      com_seen[km] = 1u8
                      com_cterm[km] = n_term[u]
                      com_ent[km] = ev
                      com_dirty = true
                      st[10usize] = st[10usize] + 1u64
                      if (k as u64) > st[3usize] { st[3usize] = k as u64 }
                    } else {
                      if n_term[u] < com_cterm[km] { com_cterm[km] = n_term[u]; com_dirty = true }
                      if com_ent[km] != ev {
                        st[21usize] = tick as u64; st[22usize] = u as u64
                        st[23usize] = k as u64; st[24usize] = ent_term(ev) as u64
                        return RC_VIOL_STATE_MACHINE_SAFETY
                      }
                    }
                  }
                  if com_dirty { inv_ver[45usize] = inv_ver[45usize] + 1u64; inv_ver[227usize] = inv_ver[227usize] | 1u64 }
                }
                break
              }
            }
            if idx == cur_c + 1usize { break }
            idx = idx - 1usize
          }
        }
      }

      if check_apply && n_applied[u] < n_commit[u] {
        while n_applied[u] < n_commit[u] {
          let idx: usize = n_applied[u] + 1usize
          n_applied[u] = idx
          if idx <= n_snap_idx[u] { continue }
          let im: usize = idx & 511usize
          let ev: u64 = log_ent[u * 512usize + im]
          if app_seen[im] == 0u8 {
            app_seen[im] = 1u8
            app_ent[im] = ev
            if (idx as u64) > st[4usize] { st[4usize] = idx as u64 }
          } else if app_ent[im] != ev {
            st[21usize] = tick as u64; st[22usize] = u as u64
            st[23usize] = idx as u64; st[24usize] = ent_term(ev) as u64
            return RC_VIOL_STATE_MACHINE_SAFETY
          }

          let eo: u8 = ent_op(ev)
          let ek: usize = ent_key(ev) as usize
          let ea1: u32 = ent_arg1(ev)
          let ea2: u32 = ent_arg2(ev)
          let eoid: i32 = ent_opid(ev)
          let ku: usize = u * 8usize + (ek & 7usize)
          let mut rok: u8 = 1u8
          let mut rval: u32 = 0u32
          if eo == OP_PUT {
            n_kv[ku] = ea1; rval = ea1
          } else if eo == OP_GET {
            rval = n_kv[ku]
          } else if eo == OP_CAS {
            if n_kv[ku] == ea1 {
              n_kv[ku] = ea2; rok = 1u8; rval = ea2
            } else {
              rok = 0u8; rval = n_kv[ku]
            }
          }
          if eoid >= 0i32 {
            let oid: usize = eoid as usize
            if oid < 512usize && op_done[oid] == 0u8 {
              op_done[oid] = 1u8; op_comp[oid] = tick; op_cidx[oid] = idx
              op_rok[oid] = rok; op_rval[oid] = rval
              st[11usize] = st[11usize] + 1u64
            }
          }
        }
        inv_ver[9usize + u] = inv_ver[9usize + u] + 1u64
        inv_ver[227usize] = inv_ver[227usize] | 4u64
      }

      if snap_en && n_applied[u] >= n_snap_idx[u] + SNAP_THRESHOLD {
        let new_si: usize = n_applied[u]
        let new_st: u32 = log_term_at(u, new_si, n_snap_idx, n_snap_term, log_ent)
        let old_si: usize = n_snap_idx[u]
        for k in (old_si + 1usize)..(new_si + 1usize) { log_ent[u * 512usize + k] = 0u64 }
        n_snap_idx[u] = new_si
        n_snap_term[u] = new_st
        for k in 0usize..8usize { n_snap_kv[u * 8usize + k] = n_kv[u * 8usize + k] }
        inv_ver[0usize + u] = inv_ver[0usize + u] + 1u64
        inv_ver[227usize] = inv_ver[227usize] | 2u64
        st[20usize] = st[20usize] + 1u64
      }
    }
    }

    if inv_ver[227usize] != 0u64 {
      let irc: i32 = check_tick_invariants(nodes, tick,
        n_role, n_term, n_log_len, n_applied, n_snap_idx, n_kv,
        n_prev_lterm, n_prev_llen, n_prev_lsnap, lsh_ent, log_ent,
        term_ldr, com_seen, com_cterm, com_ent, inv_ver, st)
      if irc != RC_OK { return irc }
    } else {
      st[9usize] = st[9usize] + 5u64
    }

    if rec_en != 0u64 && tick < 256usize {
      let mut max_c_tick: usize = 0usize
      for u in 0usize..nodes {
        tr_role[tick * 9usize + u] = n_role[u]
        tr_term[tick * 9usize + u] = n_term[u]
        if n_commit[u] > max_c_tick { max_c_tick = n_commit[u] }
      }
      tr_part[tick] = st[31usize] as u8
      tr_commit[tick] = max_c_tick
      tr_snap[tick] = if st[20usize] > snaps_before { 1u8 } else { 0u8 }
    }
  }

  let lrc: i32 = check_linearizable_history(app_seen, app_ent,
    op_kind, op_key, op_arg1, op_arg2, op_inv, op_done, op_comp, op_cidx, op_rok, op_rval, ref_kv, m_usize, st)
  if lrc != RC_OK { return lrc }

  let mut h: u64 = 14695981039346656037u64
  h = splitmix64(h ^ seed ^ ((profile as u64) << 32u64) ^ (nodes as u64))
  h = splitmix64(h ^ st[10usize] ^ (st[11usize] << 16u64) ^ (st[12usize] << 32u64))
  h = splitmix64(h ^ st[13usize] ^ (st[14usize] << 17u64) ^ (st[15usize] << 34u64) ^ (st[16usize] << 48u64))
  h = splitmix64(h ^ st[17usize] ^ (st[18usize] << 16u64) ^ (st[19usize] << 32u64) ^ (st[20usize] << 48u64))
  for k in 0usize..8usize {
    h = splitmix64(h ^ ((ref_kv[k] as u64) + ((k as u64) << 40u64)))
  }
  let max_a: usize = st[4usize] as usize
  if max_a > 0usize {
    for idx in 1usize..(max_a + 1usize) {
      h = splitmix64(h ^ app_ent[idx] ^ (idx as u64))
    }
  }
  st[29usize] = h
  RC_OK
}

// ============================================================================
// Section 7: 1600x900 Phase Quantum Fault-Timeline RGBA8 PNG Renderer
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut end: usize = i + 5552usize
    if end > len { end = len }
    for j in i..end {
      s1 = s1 + (buf[j] as u32)
      s2 = s2 + s1
    }
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
    i = end
  }
  (s2 << 16u32) | s1
}

fn bw_flush(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32]) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut p: usize = pos[0usize]
  let mut a: u64 = acc[0usize]
  let mut nb: u32 = nbits[0usize]
  while nb >= 8u32 {
    if p < out.len() { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u32
    nb = nb - 8u32
  }
  pos[0usize] = p; acc[0usize] = a; nbits[0usize] = nb
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, bits: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + bits
  if nbits[0usize] >= 32u32 { bw_flush(out, pos, acc, nbits) }
}

fn rev_bits_u32(code: u32, bits: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut c: u32 = code
  for _i in 0u32..bits {
    r = (r << 1u32) | (c & 1u32)
    c = c >> 1u32
  }
  r
}

fn bw_put_huff(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, bits: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  bw_put_lsb(out, pos, acc, nbits, rev_bits_u32(code, bits), bits)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_huff(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_huff(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_huff(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_huff(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_dist(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let d: usize = dist - 1usize
  let mut code: u32 = 0u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if d < 4usize { code = d as u32 }
  else if d < 8usize { code = (4usize + ((d - 4usize) >> 1usize)) as u32; extra = ((d - 4usize) & 1usize) as u32; ebits = 1u32 }
  else if d < 16usize { code = (6usize + ((d - 8usize) >> 2usize)) as u32; extra = ((d - 8usize) & 3usize) as u32; ebits = 2u32 }
  else if d < 32usize { code = (8usize + ((d - 16usize) >> 3usize)) as u32; extra = ((d - 16usize) & 7usize) as u32; ebits = 3u32 }
  else if d < 64usize { code = (10usize + ((d - 32usize) >> 4usize)) as u32; extra = ((d - 32usize) & 15usize) as u32; ebits = 4u32 }
  else if d < 128usize { code = (12usize + ((d - 64usize) >> 5usize)) as u32; extra = ((d - 64usize) & 31usize) as u32; ebits = 5u32 }
  else if d < 256usize { code = (14usize + ((d - 128usize) >> 6usize)) as u32; extra = ((d - 128usize) & 63usize) as u32; ebits = 6u32 }
  else if d < 512usize { code = (16usize + ((d - 256usize) >> 7usize)) as u32; extra = ((d - 256usize) & 127usize) as u32; ebits = 7u32 }
  else if d < 1024usize { code = (18usize + ((d - 512usize) >> 8usize)) as u32; extra = ((d - 512usize) & 255usize) as u32; ebits = 8u32 }
  else if d < 2048usize { code = (20usize + ((d - 1024usize) >> 9usize)) as u32; extra = ((d - 1024usize) & 511usize) as u32; ebits = 9u32 }
  else if d < 4096usize { code = (22usize + ((d - 2048usize) >> 10usize)) as u32; extra = ((d - 2048usize) & 1023usize) as u32; ebits = 10u32 }
  else if d < 8192usize { code = (24usize + ((d - 4096usize) >> 11usize)) as u32; extra = ((d - 4096usize) & 2047usize) as u32; ebits = 11u32 }
  else if d < 16384usize { code = (26usize + ((d - 8192usize) >> 12usize)) as u32; extra = ((d - 8192usize) & 4095usize) as u32; ebits = 12u32 }
  else { code = (28usize + ((d - 16384usize) >> 13usize)) as u32; extra = ((d - 16384usize) & 8191usize) as u32; ebits = 13u32 }
  bw_put_huff(out, pos, acc, nbits, code, 5u32)
  if ebits > 0u32 { bw_put_lsb(out, pos, acc, nbits, extra, ebits) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut sym: u32 = 257u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if mlen <= 10usize { sym = (257usize + (mlen - 3usize)) as u32 }
  else if mlen <= 18usize { let d: usize = mlen - 11usize; sym = (265usize + (d >> 1usize)) as u32; extra = (d & 1usize) as u32; ebits = 1u32 }
  else if mlen <= 34usize { let d: usize = mlen - 19usize; sym = (269usize + (d >> 2usize)) as u32; extra = (d & 3usize) as u32; ebits = 2u32 }
  else if mlen <= 66usize { let d: usize = mlen - 35usize; sym = (273usize + (d >> 3usize)) as u32; extra = (d & 7usize) as u32; ebits = 3u32 }
  else if mlen <= 130usize { let d: usize = mlen - 67usize; sym = (277usize + (d >> 4usize)) as u32; extra = (d & 15usize) as u32; ebits = 4u32 }
  else if mlen <= 257usize { let d: usize = mlen - 131usize; sym = (281usize + (d >> 5usize)) as u32; extra = (d & 31usize) as u32; ebits = 5u32 }
  else { sym = 285u32 }
  deflate_emit_lit(out, pos, acc, nbits, sym)
  if ebits > 0u32 { bw_put_lsb(out, pos, acc, nbits, extra, ebits) }
  deflate_emit_dist(out, pos, acc, nbits, dist)
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  (((wrapping_mul(h, 2654435761u32)) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() { return -1i64 }
  if out.len() < raw_len + 65536usize { return -2i64 }

  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
    par for y in 0usize..h {
      let src_row: usize = y * row_bytes
      for x in 0usize..row_raw {
        fbuf[y * row_raw + x] = if x == 0usize {
          1u8
        } else {
          let bx: usize = x - 1usize
          let cur: i32 = rgba[src_row + bx] as i32
          let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
          ((cur - lf) & 255i32) as u8
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)
    if out.len() < 64usize { return -2i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in cr
    let mut acc = alloc<u64>(1usize) in cr
    let mut nbits = alloc<u32>(1usize) in cr
    let mut head = alloc<i32>(32768usize) in cr
    let mut prev = alloc<i32>(32768usize) in cr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32

    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        let hv: usize = lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[hv]
        prev[i & 32767usize] = cand
        head[hv] = i as i32
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 4usize && best_len < 258usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 8usize && best_len < 128usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cpos] == fbuf[i] && fbuf[cpos + 1usize] == fbuf[i + 1usize] && fbuf[cpos + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cpos + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cpos & 32767usize]
          probes = probes + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 16usize { skip_end = i + 16usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let kh: usize = lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize])
          prev[k & 32767usize] = head[kh]
          head[kh] = k as i32
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    bw_flush(out, pos, acc, nbits)
    if nbits[0usize] > 0u32 {
      if pos[0usize] < out.len() { out[pos[0usize]] = (acc[0usize] & 255u64) as u8 }
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    if p + 24usize > out.len() { return -2i64 }
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_start) as u32)
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    p as i64
  }
}

// RGBA8 Canvas Primitives (integer fixed-point alpha 0..256)
fn px_blend(fb: &mut [u8], x: i32, y: i32, r: u8, g: u8, b: u8, a256: u32) -> ()
  requires fb.len() >= 5760000usize
{
  if x < 0i32 || y < 0i32 || x >= 1600i32 || y >= 900i32 { return }
  let off: usize = ((y as usize) * 1600usize + (x as usize)) * 4usize
  if a256 >= 256u32 {
    fb[off] = r; fb[off + 1usize] = g; fb[off + 2usize] = b; fb[off + 3usize] = 255u8
    return
  }
  let inv: u32 = 256u32 - a256
  fb[off] = (((fb[off] as u32) * inv + (r as u32) * a256 + 128u32) >> 8u32) as u8
  fb[off + 1usize] = (((fb[off + 1usize] as u32) * inv + (g as u32) * a256 + 128u32) >> 8u32) as u8
  fb[off + 2usize] = (((fb[off + 2usize] as u32) * inv + (b as u32) * a256 + 128u32) >> 8u32) as u8
  fb[off + 3usize] = 255u8
}

fn draw_rect(fb: &mut [u8], x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a256: u32) -> ()
  requires fb.len() >= 5760000usize
{
  for dy in 0i32..rh {
    for dx in 0i32..rw { px_blend(fb, x0 + dx, y0 + dy, r, g, b, a256) }
  }
}

fn draw_rect_outline(fb: &mut [u8], x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a256: u32) -> ()
  requires fb.len() >= 5760000usize
{
  for dx in 0i32..rw {
    px_blend(fb, x0 + dx, y0, r, g, b, a256)
    px_blend(fb, x0 + dx, y0 + rh - 1i32, r, g, b, a256)
  }
  for dy in 0i32..rh {
    px_blend(fb, x0, y0 + dy, r, g, b, a256)
    px_blend(fb, x0 + rw - 1i32, y0 + dy, r, g, b, a256)
  }
}

fn draw_circle(fb: &mut [u8], cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a256: u32) -> ()
  requires fb.len() >= 5760000usize
{
  let rr: i32 = rad * rad
  for dy in -rad..(rad + 1i32) {
    for dx in -rad..(rad + 1i32) {
      if dx * dx + dy * dy <= rr { px_blend(fb, cx + dx, cy + dy, r, g, b, a256) }
    }
  }
}

fn draw_diamond(fb: &mut [u8], cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a256: u32) -> ()
  requires fb.len() >= 5760000usize
{
  for dy in -rad..(rad + 1i32) {
    let ady: i32 = if dy < 0i32 { 0i32 - dy } else { dy }
    let span: i32 = rad - ady
    for dx in -span..(span + 1i32) { px_blend(fb, cx + dx, cy + dy, r, g, b, a256) }
  }
}

fn draw_line(fb: &mut [u8], x0: i32, y0: i32, x1: i32, y1: i32, thick: i32, r: u8, g: u8, b: u8, a256: u32) -> ()
  requires fb.len() >= 5760000usize
{
  let dx: i32 = x1 - x0
  let dy: i32 = y1 - y0
  let adx: i32 = if dx < 0i32 { 0i32 - dx } else { dx }
  let ady: i32 = if dy < 0i32 { 0i32 - dy } else { dy }
  let steps: i32 = (if adx > ady { adx } else { ady }) + 1i32
  for s in 0i32..(steps + 1i32) {
    let px: i32 = x0 + (dx * s) / steps
    let py: i32 = y0 + (dy * s) / steps
    if thick <= 1i32 { px_blend(fb, px, py, r, g, b, a256) }
    else { draw_circle(fb, px, py, thick / 2i32, r, g, b, a256) }
  }
}

fn draw_quad_arc(
  fb: &mut [u8],
  x0: i32, y0: i32, cx: i32, cy: i32, x1: i32, y1: i32,
  dashed: bool, r: u8, g: u8, b: u8, a256: u32
) -> ()
  requires fb.len() >= 5760000usize
{
  let steps: i32 = 44i32
  let denom: i32 = steps * steps
  for s in 0i32..(steps + 1i32) {
    if dashed && ((s / 3i32) % 2i32) == 1i32 { continue }
    let u: i32 = steps - s
    let px: i32 = (u * u * x0 + 2i32 * u * s * cx + s * s * x1) / denom
    let py: i32 = (u * u * y0 + 2i32 * u * s * cy + s * s * y1) / denom
    px_blend(fb, px, py, r, g, b, a256)
    px_blend(fb, px, py + 1i32, r, g, b, (a256 * 166u32) >> 8u32)
  }
}

fn draw_crown(fb: &mut [u8], cx: i32, cy: i32, r: u8, g: u8, b: u8) -> ()
  requires fb.len() >= 5760000usize
{
  for row in 0i32..10i32 {
    let mut mask: u32 = 0u32
    let mut al: u32 = 256u32
    if row == 0i32 { mask = 32u32 }
    else if row == 1i32 { mask = 112u32 }
    else if row == 2i32 { mask = 1137u32 }
    else if row == 3i32 || row == 4i32 { mask = 1651u32 }
    else if row == 5i32 || row == 6i32 { mask = 1791u32; al = 230u32 }
    else if row >= 7i32 { mask = 2047u32 }
    for col in 0i32..11i32 {
      if ((mask >> ((10i32 - col) as u32)) & 1u32) != 0u32 {
        let is_tip: bool = row == 0i32 || (row == 2i32 && (col == 0i32 || col == 10i32))
        if is_tip {
          px_blend(fb, cx - 5i32 + col, cy - 6i32 + row, 241u8, 245u8, 249u8, if row == 0i32 { 256u32 } else { 243u32 })
        } else {
          px_blend(fb, cx - 5i32 + col, cy - 6i32 + row, r, g, b, al)
        }
      }
    }
  }
}

fn glyph_row(ch: u8, row: usize) -> u8 {
  if row >= 7usize { return 0u8 }
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 124u8 { return 4u8 }
  if c < 33u8 || c > 95u8 { return 0u8 }
  let tbl: str = "44444040000000:O:O:0000000000A248A000000000000000000000000000040000024888484222480000000004>40000000048000>00000000004001248@0>CEEIA>4<4444>>A168@O>A161A>26:BO22O@N11A>68@NAA>O124888>AA>AA>>AA?12<>004004000000000248420>0>00000842480000000000000000>A@@@A>LBAAABLO@@L@@OO@@L@@@>A@GAA>AAAOAAA>44444>72222B<ABDHDBA@@@@@@OAKEAAAAAIECAAA>AAAAA>NAAN@@@>AAAEB=NAANDBA>A@>1A>O444444AAAAAA>AAAAA:4AAAAEKAAA:4:AAAA:4444O1248@O0000000000000000000000000000000000000000O"
  str_byte(tbl, ((c - 33u8) as usize) * 7usize + row) - 48u8
}

fn draw_text_bytes(fb: &mut [u8], x0: i32, y0: i32, buf: &[u8], len: usize, scale: i32, r: u8, g: u8, b: u8, a256: u32) -> ()
  requires fb.len() >= 5760000usize
{
  let step: i32 = 6i32 * scale
  for ci in 0usize..len {
    let bx: i32 = x0 + (ci as i32) * step
    let ch: u8 = buf[ci]
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      if bits == 0u8 { continue }
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          let px: i32 = bx + (col as i32) * scale
          let py: i32 = y0 + (row as i32) * scale
          for dy in 0i32..scale {
            for dx in 0i32..scale { px_blend(fb, px + dx, py + dy, r, g, b, a256) }
          }
        }
      }
    }
  }
}

fn draw_text_mode(fb: &mut [u8], x0: i32, y0: i32, s: str, val: u64, is_u64: bool, scale: i32, r: u8, g: u8, b: u8, a256: u32, bbuf: &mut [u8]) -> ()
  requires fb.len() >= 5760000usize
{
  let mut n: usize = 0usize
  if is_u64 {
    n = fmt_u64_into(bbuf, 0usize, val)
  } else {
    n = s.len()
    if n > bbuf.len() { n = bbuf.len() }
    for i in 0usize..n { bbuf[i] = str_byte(s, i) }
  }
  draw_text_bytes(fb, x0, y0, bbuf, n, scale, r, g, b, a256)
}

fn draw_card(fb: &mut [u8], x: i32, y: i32, cw: i32, ch: i32, br: u8, bg: u8, bb: u8, ba: u32, or_: u8, og: u8, ob: u8, oa: u32) -> ()
  requires fb.len() >= 5760000usize
{
  draw_rect(fb, x, y, cw, ch, br, bg, bb, ba)
  draw_rect_outline(fb, x, y, cw, ch, or_, og, ob, oa)
}

fn draw_kv_u64(fb: &mut [u8], lx: i32, vx: i32, y: i32, lbl: str, val: u64, vr: u8, vg: u8, vb: u8, bbuf: &mut [u8]) -> ()
  requires fb.len() >= 5760000usize
{
  draw_text_mode(fb, lx, y, lbl, 0u64, false, 2i32, 148u8, 163u8, 184u8, 243u32, bbuf)
  draw_text_mode(fb, vx, y, "", val, true, 2i32, vr, vg, vb, 256u32, bbuf)
}

fn draw_tagged_num(
  fb: &mut [u8], x0: i32, y0: i32, tag: str, val: u64, dx_num: i32, scale: i32,
  r0: u8, g0: u8, b0: u8, a0: u32, r1: u8, g1: u8, b1: u8, a1: u32, tbuf: &mut [u8]
) -> ()
  requires fb.len() >= 5760000usize
{
  draw_text_mode(fb, x0, y0, tag, 0u64, false, scale, r0, g0, b0, a0, tbuf)
  draw_text_mode(fb, x0 + dx_num, y0, "", val, true, scale, r1, g1, b1, a1, tbuf)
}

fn render_quantum_timeline_png(
  path_z: &[u8], seed: u64, nodes: usize, ticks_in: usize,
  tr_role: &[u8], tr_term: &[u32], tr_part: &[u8], tr_commit: &[usize], tr_snap: &[u8],
  tr_rpc_cnt: usize, tr_rpc_u8: &[u8], tr_rpc_usize: &[usize],
  tr_st: &[u64], batch_seeds: u64, batch_invs: u64, batch_commits: u64, batch_elections: u64,
  batch_drops: u64, batch_parts: u64, batch_heals: u64, batch_sha: &[u8]
) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  let ticks: usize = if ticks_in > 256usize { 256usize } else { ticks_in }

  region pr {
    let mut fb = alloc<u8>(5760000usize) in pr
    for y in 0usize..h {
      let row_off: usize = y * w * 4usize
      let grad: usize = (y * 6usize) / h
      for x in 0usize..w {
        let p: usize = row_off + x * 4usize
        fb[p] = (7usize + (grad / 2usize)) as u8
        fb[p + 1usize] = (9usize + (grad / 2usize)) as u8
        fb[p + 2usize] = (19usize + grad) as u8
        fb[p + 3usize] = 255u8
      }
    }

    for x in 0usize..w {
      let xi: u32 = x as u32
      let wu: u32 = w as u32
      let r: u8 = (37u32 + (xi * 131u32) / wu) as u8
      let g: u8 = (189u32 - (xi * 50u32) / wu) as u8
      let b: u8 = (235u32 + (xi * 12u32) / wu) as u8
      for y in 0i32..4i32 { px_blend(fb, x as i32, y, r, g, b, 256u32) }
    }

    let mut tbuf = alloc<u8>(128usize) in pr
    let chart_x0: i32 = 166i32
    let chart_w: i32 = 1368i32
    let chart_y0: i32 = 152i32
    let chart_h: i32 = 430i32
    let lane_h: i32 = chart_h / (nodes as i32)

    // Data-driven cards (7 cards: header, badge, panel, 3 bottom cards)
    for ci in 0usize..6usize {
      let mut x: i32 = 36i32; let mut y: i32 = 16i32; let mut cw: i32 = 1528i32; let mut ch: i32 = 72i32
      let mut br: u8 = 12u8; let mut bg: u8 = 17u8; let mut bb: u8 = 36u8; let mut ba: u32 = 243u32
      let mut or_: u8 = 37u8; let mut og: u8 = 99u8; let mut ob: u8 = 235u8; let mut oa: u32 = 128u32
      if ci == 0usize { ba = 241u32; oa = 141u32 }
      else if ci == 1usize { x = 1252i32; y = 26i32; cw = 294i32; ch = 52i32; br = 14u8; bg = 32u8; bb = 60u8; or_ = 34u8; og = 211u8; ob = 238u8; oa = 230u32 }
      else if ci == 2usize { y = 102i32; ch = 550i32; br = 11u8; bg = 15u8; bb = 31u8; oa = 115u32 }
      else if ci == 3usize { y = 666i32; cw = 492i32; ch = 210i32 }
      else if ci == 4usize { x = 546i32; y = 666i32; cw = 508i32; ch = 210i32; or_ = 56u8; og = 189u8; ob = 248u8 }
      else { x = 1072i32; y = 666i32; cw = 492i32; ch = 210i32; or_ = 168u8; og = 85u8; ob = 247u8; oa = 141u32 }
      draw_card(fb, x, y, cw, ch, br, bg, bb, ba, or_, og, ob, oa)
    }

    // Tick gridlines every 20 ticks
    let mut gt: usize = 0usize
    while gt <= ticks {
      let gx: i32 = chart_x0 + (((gt as i32) * chart_w) / (ticks as i32))
      draw_line(fb, gx, chart_y0 - 4i32, gx, chart_y0 + chart_h + 44i32, 1i32, 30u8, 41u8, 74u8, 166u32)
      draw_tagged_num(fb, gx - 10i32, chart_y0 - 18i32, "T", gt as u64, 7i32, 1i32, 148u8, 163u8, 184u8, 218u32, 148u8, 163u8, 184u8, 218u32, tbuf)
      gt = gt + 20usize
    }

    // 1. Partition / Fault Shaded Bands + Non-Overlapping Pills + Teal Heal Edge
    let mut pt: usize = 0usize
    while pt < ticks {
      let ptag: u8 = tr_part[pt]
      if ptag != PART_NONE {
        let pstart: usize = pt
        while pt < ticks && tr_part[pt] == ptag { pt = pt + 1usize }
        let bx0: i32 = chart_x0 + (((pstart as i32) * chart_w) / (ticks as i32))
        let bx1: i32 = chart_x0 + (((pt as i32) * chart_w) / (ticks as i32))
        let bw: i32 = if bx1 > bx0 { bx1 - bx0 } else { 4i32 }
        let is_cr: bool = ptag == PART_CRASH
        let br: u8 = if is_cr { 168u8 } else { 124u8 }
        let bg: u8 = if is_cr { 85u8 } else { 58u8 }
        let la: u32 = if is_cr { 184u32 } else { 200u32 }
        draw_rect(fb, bx0, chart_y0, bw, chart_h, br, bg, 237u8, if is_cr { 36u32 } else { 46u32 })
        for le in 0usize..2usize {
          let lx: i32 = if le == 0usize { bx0 } else { bx0 + bw }
          draw_line(fb, lx, chart_y0, lx, chart_y0 + chart_h, 1i32, if le == 0usize { br } else { 34u8 }, if le == 0usize { bg } else { 211u8 }, if le == 0usize { 247u8 } else { 238u8 }, la)
        }
        draw_diamond(fb, bx0 + bw, chart_y0, 3i32, 34u8, 211u8, 238u8, 243u32)
        let mut pw: i32 = 100i32
        let mut plbl: str = "SYM PARTITION"
        if ptag == PART_LEADER_ISO { pw = 114i32; plbl = "LEADER ISOLATION" }
        else if is_cr { pw = 108i32; plbl = "NODE CRASH-STOP" }
        else if ptag == PART_ASYM { pw = 134i32; plbl = "ASYM PARTITION+STORM" }
        else if ptag == PART_STORM { pw = 116i32; plbl = "DUP/REORDER STORM" }
        draw_card(fb, bx0 + 4i32, 109i32, pw, 15i32, br, bg, 247u8, if is_cr { 97u32 } else { 113u32 }, 168u8, 85u8, 247u8, if is_cr { 236u32 } else { 225u32 })
        draw_text_mode(fb, bx0 + 10i32, 113i32, plbl, 0u64, false, 1i32, 241u8, 245u8, 249u8, 256u32, tbuf)
      } else {
        pt = pt + 1usize
      }
    }

    // 2. Evenly Strided RPC Arcs Across Full Timeline
    let arc_stride: usize = if tr_rpc_cnt > 150usize { tr_rpc_cnt / 150usize } else { 1usize }
    for i in 0usize..tr_rpc_cnt {
      if (i % arc_stride) != 0usize { continue }
      let src: usize = tr_rpc_u8[i] as usize
      let dst: usize = tr_rpc_u8[512usize + i] as usize
      let t0: usize = tr_rpc_usize[i]
      let t1: usize = tr_rpc_usize[512usize + i]
      let stg: u8 = tr_rpc_u8[1536usize + i]
      if src >= nodes || dst >= nodes || t0 >= ticks { continue }
      let t1c: usize = if t1 >= ticks { ticks - 1usize } else { t1 }
      let x0: i32 = chart_x0 + (((t0 as i32) * chart_w) / (ticks as i32))
      let x1: i32 = chart_x0 + (((t1c as i32) * chart_w) / (ticks as i32))
      let y0: i32 = chart_y0 + (src as i32) * lane_h + lane_h / 2i32
      let y1: i32 = chart_y0 + (dst as i32) * lane_h + lane_h / 2i32
      let is_dr: bool = stg == TR_RPC_DROPPED
      let is_rd: bool = stg == TR_RPC_REORDERED || stg == TR_RPC_DUP
      let ex: i32 = if is_dr { x0 + ((x1 - x0) * 65i32) / 100i32 + 10i32 } else { x1 }
      let ey: i32 = if is_dr { y0 + ((y1 - y0) * 55i32) / 100i32 } else { y1 }
      let bx: i32 = if is_dr { 12i32 } else if is_rd { 16i32 } else { 8i32 }
      let by: i32 = if is_dr { 10i32 } else if is_rd { 14i32 } else { 8i32 }
      let ar: u8 = if is_dr { 168u8 } else if is_rd { 34u8 } else { 37u8 }
      let ag: u8 = if is_dr { 85u8 } else if is_rd { 211u8 } else { 99u8 }
      let ab: u8 = if is_dr { 247u8 } else if is_rd { 238u8 } else { 235u8 }
      let aa: u32 = if is_dr { 184u32 } else if is_rd { 113u32 } else { 87u32 }
      draw_quad_arc(fb, x0, y0, (x0 + ex) / 2i32 + bx, (y0 + ey) / 2i32 - by, ex, ey, is_dr, ar, ag, ab, aa)
      if is_dr { draw_diamond(fb, ex, ey, 3i32, 168u8, 85u8, 247u8, 243u32) }
    }

    // 3. Node Swimlanes, Role Bars, Term Transitions & Leader Crowns
    for u in 0usize..nodes {
      let ly: i32 = chart_y0 + (u as i32) * lane_h
      let mid_y: i32 = ly + lane_h / 2i32
      let bar_y: i32 = mid_y - 13i32
      let bar_h: i32 = 26i32
      draw_line(fb, 48i32, ly + lane_h, 1548i32, ly + lane_h, 1i32, 26u8, 35u8, 66u8, 179u32)
      draw_card(fb, 50i32, mid_y - 16i32, 102i32, 32i32, 17u8, 24u8, 49u8, 243u32, 56u8, 189u8, 248u8, 115u32)
      draw_tagged_num(fb, 64i32, mid_y - 7i32, "NODE ", u as u64, 60i32, 2i32, 241u8, 245u8, 249u8, 243u32, 56u8, 189u8, 248u8, 256u32, tbuf)

      let mut prev_role: u8 = 255u8
      let mut prev_term: u32 = 0u32
      for t in 0usize..ticks {
        let role: u8 = tr_role[t * 9usize + u]
        let term: u32 = tr_term[t * 9usize + u]
        let tx0: i32 = chart_x0 + (((t as i32) * chart_w) / (ticks as i32))
        let tx1: i32 = chart_x0 + ((((t + 1usize) as i32) * chart_w) / (ticks as i32))
        let tw: i32 = if tx1 > tx0 { tx1 - tx0 } else { 1i32 }
        if role == ROLE_LEADER {
          draw_rect(fb, tx0, bar_y - 2i32, tw, bar_h + 4i32, 56u8, 189u8, 248u8, 56u32)
        }
        let mut ry: i32 = bar_y + 4i32; let mut rh: i32 = bar_h - 8i32
        let mut rr: u8 = 20u8; let mut rg: u8 = 26u8; let mut rb: u8 = 46u8; let mut ra: u32 = 243u32
        if role == ROLE_LEADER { ry = bar_y; rh = bar_h; rr = 56u8; rg = 189u8; rb = 248u8; ra = 225u32 }
        else if role == ROLE_FOLLOWER { ry = bar_y + 3i32; rh = bar_h - 6i32; rr = 37u8; rg = 99u8; rb = 235u8; ra = 200u32 }
        else if role == ROLE_CANDIDATE { ry = bar_y + 1i32; rh = bar_h - 2i32; rr = 124u8; rg = 58u8; rb = 237u8; ra = 230u32 }
        draw_rect(fb, tx0, ry, tw, rh, rr, rg, rb, ra)
        if role != ROLE_CRASHED {
          let mut tr_: u8 = 34u8; let mut tg_: u8 = 211u8; let mut tb_: u8 = 238u8; let mut th_: i32 = 3i32; let mut ta_: u32 = 256u32
          if role == ROLE_FOLLOWER { tr_ = 56u8; tg_ = 189u8; tb_ = 248u8; th_ = 2i32; ta_ = 115u32 }
          else if role == ROLE_CANDIDATE { tr_ = 168u8; tg_ = 85u8; tb_ = 247u8; th_ = 2i32 }
          draw_rect(fb, tx0, ry, tw, th_, tr_, tg_, tb_, ta_)
        } else {
          if (t % 2usize) == 0usize { draw_line(fb, tx0, ry, tx0 + tw, ry + rh, 1i32, 168u8, 85u8, 247u8, 218u32) }
          draw_line(fb, tx0, ry, tx0 + tw, ry, 1i32, 168u8, 85u8, 247u8, 141u32)
          draw_line(fb, tx0, ry + rh, tx0 + tw, ry + rh, 1i32, 168u8, 85u8, 247u8, 141u32)
        }
        if role == ROLE_LEADER && (prev_role != ROLE_LEADER || prev_term != term) {
          draw_crown(fb, tx0 + 8i32, bar_y - 10i32, 34u8, 211u8, 238u8)
          draw_tagged_num(fb, tx0 + 18i32, bar_y - 14i32, "T", term as u64, 7i32, 1i32, 241u8, 245u8, 249u8, 256u32, 34u8, 211u8, 238u8, 256u32, tbuf)
        }
        prev_role = role
        prev_term = term
      }
    }

    // 4. Commit Rail (y=592..638)
    let rail_y: i32 = 612i32
    draw_card(fb, 50i32, rail_y - 12i32, 102i32, 24i32, 14u8, 32u8, 60u8, 243u32, 34u8, 211u8, 238u8, 166u32)
    draw_line(fb, chart_x0, rail_y, chart_x0 + chart_w, rail_y, 2i32, 30u8, 58u8, 108u8, 230u32)
    let mut last_c: usize = 0usize
    let mut last_lbl_x: i32 = -100i32
    for t in 0usize..ticks {
      let c_now: usize = tr_commit[t]
      let tx: i32 = chart_x0 + (((t as i32) * chart_w) / (ticks as i32))
      if c_now > last_c {
        draw_diamond(fb, tx, rail_y, 5i32, 34u8, 211u8, 238u8, 256u32)
        if tx - last_lbl_x >= 44i32 {
          draw_tagged_num(fb, tx - 8i32, rail_y + 11i32, "#", c_now as u64, 7i32, 1i32, 148u8, 163u8, 184u8, 243u32, 34u8, 211u8, 238u8, 243u32, tbuf)
          last_lbl_x = tx
        }
        last_c = c_now
      }
      if tr_snap[t] != 0u8 { draw_circle(fb, tx, rail_y - 11i32, 4i32, 168u8, 85u8, 247u8, 243u32) }
    }

    // 5. Data-driven Legend Swatches
    for si in 0usize..10usize {
      let sx: i32 = if si < 5usize { 58i32 } else { 276i32 }
      let r_i: usize = if si < 5usize { si } else { si - 5usize }
      let sy: i32 = 718i32 + (r_i as i32) * 28i32
      if si == 0usize { draw_rect(fb, sx, sy, 24i32, 14i32, 56u8, 189u8, 248u8, 236u32) }
      else if si == 1usize { draw_rect(fb, sx, sy, 24i32, 14i32, 37u8, 99u8, 235u8, 230u32) }
      else if si == 2usize { draw_rect(fb, sx, sy, 24i32, 14i32, 124u8, 58u8, 237u8, 236u32) }
      else if si == 3usize {
        draw_card(fb, sx, sy, 24i32, 14i32, 20u8, 26u8, 46u8, 256u32, 168u8, 85u8, 247u8, 230u32)
        draw_line(fb, sx, sy, sx + 24i32, sy + 14i32, 1i32, 168u8, 85u8, 247u8, 230u32)
      } else if si == 4usize { draw_crown(fb, 70i32, 840i32, 34u8, 211u8, 238u8) }
      else if si == 5usize { draw_card(fb, sx, sy, 24i32, 14i32, 124u8, 58u8, 237u8, 97u32, 168u8, 85u8, 247u8, 218u32) }
      else if si == 6usize { draw_line(fb, sx, sy + 7i32, sx + 24i32, sy + 7i32, 2i32, 37u8, 99u8, 235u8, 243u32) }
      else if si == 7usize { draw_line(fb, sx, sy + 7i32, sx + 24i32, sy + 7i32, 2i32, 34u8, 211u8, 238u8, 243u32) }
      else if si == 8usize { draw_diamond(fb, 288i32, 809i32, 5i32, 168u8, 85u8, 247u8, 256u32) }
      else { draw_diamond(fb, 288i32, 839i32, 5i32, 34u8, 211u8, 238u8, 256u32) }
    }

    // 6. All static headers, legend labels, and card labels in ONE draw_text loop!
    for ti in 0usize..20usize {
      let mut tx: i32 = 56i32; let mut ty: i32 = 28i32; let mut sc: i32 = 2i32
      let mut r: u8 = 241u8; let mut g: u8 = 245u8; let mut b: u8 = 249u8; let mut a: u32 = 243u32
      let mut s: str = ""
      if ti == 0usize { sc = 3i32; a = 256u32; s = "PHASE RAFT SIM // JEPSEN FAULT TIMELINE" }
      else if ti == 1usize { ty = 62i32; r = 56u8; g = 189u8; b = 248u8; s = "DETERMINISTIC RAFT CONSENSUS + LINEARIZABLE KV + 6/6 SAFETY INVARIANTS" }
      else if ti == 2usize { tx = 1272i32; ty = 35i32; r = 34u8; g = 211u8; b = 238u8; a = 256u32; s = "INVARIANTS: 6/6 PASS" }
      else if ti == 3usize { tx = 1272i32; ty = 57i32; sc = 1i32; r = 148u8; g = 163u8; b = 184u8; s = "ZERO UNSAFE / 0 UNPROVEN" }
      else if ti == 4usize { tx = 62i32; ty = rail_y - 4i32; sc = 1i32; r = 34u8; g = 211u8; b = 238u8; a = 256u32; s = "COMMITS" }
      else if ti == 5usize { ty = 682i32; r = 56u8; g = 189u8; b = 248u8; a = 256u32; s = "LEGEND // PHASE QUANTUM" }
      else if ti == 6usize { tx = 566i32; ty = 682i32; r = 56u8; g = 189u8; b = 248u8; a = 256u32; s = "HERO TRACE TELEMETRY" }
      else if ti == 7usize { tx = 1092i32; ty = 682i32; r = 168u8; g = 85u8; b = 247u8; a = 256u32; s = "CHAOS SWEEP VERIFIER" }
      else if ti == 8usize { tx = 792i32; ty = 840i32; r = 34u8; g = 211u8; b = 238u8; a = 256u32; s = "VIOLATIONS: 0" }
      else if ti == 9usize { tx = 1092i32; ty = 842i32; sc = 1i32; r = 148u8; g = 163u8; b = 184u8; s = "SHA256:" }
      else {
        let li: usize = ti - 10usize
        tx = if li < 5usize { 92i32 } else { 310i32 }
        let ri: usize = if li < 5usize { li } else { li - 5usize }
        ty = if ri == 4usize { 836i32 } else { 720i32 + (ri as i32) * 28i32 }
        sc = 1i32
        if li == 0usize { s = "LEADER" }
        else if li == 1usize { s = "FOLLOWER" }
        else if li == 2usize { s = "CANDIDATE" }
        else if li == 3usize { s = "CRASH-STOP" }
        else if li == 4usize { s = "TERM ELECTED" }
        else if li == 5usize { s = "PARTITION BAND" }
        else if li == 6usize { s = "RPC DELIVERED" }
        else if li == 7usize { s = "RPC REORDER/DUP" }
        else if li == 8usize { s = "RPC DROPPED" }
        else { s = "KV COMMIT / HEAL" }
      }
      draw_text_mode(fb, tx, ty, s, 0u64, false, sc, r, g, b, a, tbuf)
    }

    // 7. All 16 Hero & Batch KV Telemetry items in ONE loop!
    for ki in 0usize..16usize {
      let mut lx: i32 = 566i32; let mut vx: i32 = 640i32; let mut ky: i32 = 718i32
      let mut vr: u8 = 241u8; let mut vg: u8 = 245u8; let mut vb: u8 = 249u8
      let mut klbl: str = ""
      let mut kval: u64 = 0u64
      if ki == 0usize { klbl = "SEED:"; kval = seed }
      else if ki == 1usize { lx = 792i32; vx = 876i32; klbl = "TICKS:"; kval = ticks as u64 }
      else if ki == 2usize { vx = 676i32; ky = 748i32; vr = 34u8; vg = 211u8; vb = 238u8; klbl = "COMMITS:"; kval = tr_st[10usize] }
      else if ki == 3usize { lx = 792i32; vx = 926i32; ky = 748i32; vr = 56u8; vg = 189u8; vb = 248u8; klbl = "ELECTIONS:"; kval = tr_st[12usize] }
      else if ki == 4usize { ky = 778i32; klbl = "RPCS:"; kval = tr_st[13usize] }
      else if ki == 5usize { lx = 792i32; vx = 876i32; ky = 778i32; vr = 168u8; vg = 85u8; vb = 247u8; klbl = "DROPS:"; kval = tr_st[14usize] }
      else if ki == 6usize { vx = 688i32; ky = 808i32; vr = 34u8; vg = 211u8; vb = 238u8; klbl = "REORDERS:"; kval = tr_st[16usize] }
      else if ki == 7usize { lx = 792i32; vx = 902i32; ky = 808i32; vr = 168u8; vg = 85u8; vb = 247u8; klbl = "CRASHES:"; kval = tr_st[18usize] }
      else if ki == 8usize { vx = 664i32; ky = 840i32; vr = 34u8; vg = 211u8; vb = 238u8; klbl = "CHECKS:"; kval = tr_st[9usize] }
      else if ki == 9usize { lx = 1092i32; vx = 1180i32; vr = 34u8; vg = 211u8; vb = 238u8; klbl = "SEEDS:"; kval = batch_seeds }
      else if ki == 10usize { lx = 1326i32; vx = 1412i32; vr = 168u8; vg = 85u8; vb = 247u8; klbl = "PARTS:"; kval = batch_parts }
      else if ki == 11usize { lx = 1092i32; vx = 1242i32; ky = 748i32; vr = 56u8; vg = 189u8; vb = 248u8; klbl = "INVARIANTS:"; kval = batch_invs }
      else if ki == 12usize { lx = 1092i32; vx = 1202i32; ky = 778i32; vr = 34u8; vg = 211u8; vb = 238u8; klbl = "COMMITS:"; kval = batch_commits }
      else if ki == 13usize { lx = 1326i32; vx = 1412i32; ky = 778i32; vr = 56u8; vg = 189u8; vb = 248u8; klbl = "HEALS:"; kval = batch_heals }
      else if ki == 14usize { lx = 1092i32; vx = 1226i32; ky = 808i32; klbl = "ELECTIONS:"; kval = batch_elections }
      else { lx = 1326i32; vx = 1412i32; ky = 808i32; vr = 168u8; vg = 85u8; vb = 247u8; klbl = "DROPS:"; kval = batch_drops }
      draw_kv_u64(fb, lx, vx, ky, klbl, kval, vr, vg, vb, tbuf)
    }
    draw_text_bytes(fb, 1142i32, 842i32, batch_sha, 32usize, 1i32, 34u8, 211u8, 238u8, 243u32)

    let mut crc_tbl = alloc<u32>(256usize) in pr
    crc32_init(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in pr
    let plen: i64 = encode_png_rgba8(fb, w, h, crc_tbl, png_out)
    if plen <= 0i64 { return -1i32 }
    write_file_all(path_z, png_out, plen as usize)
  }
}

// ============================================================================
// Section 8: Batch Chaos Runner, Selftest, Trace, & Strict CLI
// ============================================================================

fn violation_name(rc: i32) -> str {
  if rc == RC_VIOL_ELECTION_SAFETY { return "ElectionSafety" }
  if rc == RC_VIOL_LEADER_APPEND_ONLY { return "LeaderAppendOnly" }
  if rc == RC_VIOL_LOG_MATCHING { return "LogMatching" }
  if rc == RC_VIOL_LEADER_COMPLETENESS { return "LeaderCompleteness" }
  if rc == RC_VIOL_STATE_MACHINE_SAFETY { return "StateMachineSafety" }
  if rc == RC_VIOL_LINEARIZABILITY { return "Linearizability" }
  if rc == RC_ERR_CAPACITY { return "CapacityExceeded" }
  "UnknownViolation"
}

fn emit_violation_stderr(rc: i32, seed: u64, st: &[u64]) -> () {
  stderr_str("VIOLATION: ")
  stderr_str(violation_name(rc))
  stderr_str(" seed="); stderr_u64(seed)
  stderr_str(" tick="); stderr_u64(st[21usize])
  stderr_str(" node="); stderr_u64(st[22usize])
  stderr_str(" idx="); stderr_u64(st[23usize])
  stderr_str(" term="); stderr_u64(st[24usize])
  stderr_str("\n")
}

fn parse_profile_name(buf: &[u8], len: usize) -> i32 {
  let tbl: str = "sym|asym|leader-iso|storm|crash|rolling|snapshot|term-skew|figure8|clean|split-heal|minority-stall|partition|mixed|"
  let tlen: usize = tbl.len()
  let mut idx: i32 = 0i32
  let mut st: usize = 0usize
  for i in 0usize..tlen {
    if str_byte(tbl, i) == 124u8 {
      let seg: usize = i - st
      if seg == len {
        let mut ok: bool = true
        for k in 0usize..len {
          if buf[k] != str_byte(tbl, st + k) { ok = false; break }
        }
        if ok {
          if idx == 12i32 { return PROF_SYM_PARTITION as i32 }
          if idx == 13i32 { return PROF_MIXED as i32 }
          return idx
        }
      }
      st = i + 1usize
      idx = idx + 1i32
    }
  }
  -1i32
}

fn run_seed_range_worker(
  start_s: usize, end_s: usize, profile: usize, nodes: usize, ticks: usize, bug_mode: u8,
  seed_digests: &mut [u64], agg: &mut [u64], err_out: &mut [i32], err_seed: &mut [u64], err_st: &mut [u64]
) -> ()
  requires agg.len() >= 16usize && err_out.len() >= 1usize && err_seed.len() >= 1usize && err_st.len() >= 32usize
  requires seed_digests.len() >= end_s - start_s
{
  region wr {
    let mut n_role = alloc<u8>(9usize) in wr
    let mut n_term = alloc<u32>(9usize) in wr
    let mut n_voted = alloc<i32>(9usize) in wr
    let mut n_votes = alloc<u32>(9usize) in wr
    let mut n_el_timer = alloc<i32>(9usize) in wr
    let mut n_hb_timer = alloc<i32>(9usize) in wr
    let mut n_log_len = alloc<usize>(9usize) in wr
    let mut n_commit = alloc<usize>(9usize) in wr
    let mut n_applied = alloc<usize>(9usize) in wr
    let mut n_snap_idx = alloc<usize>(9usize) in wr
    let mut n_snap_term = alloc<u32>(9usize) in wr
    let mut n_next_idx = alloc<usize>(81usize) in wr
    let mut n_match_idx = alloc<usize>(81usize) in wr
    let mut n_kv = alloc<u32>(72usize) in wr
    let mut n_snap_kv = alloc<u32>(72usize) in wr
    let mut n_prev_lterm = alloc<u32>(9usize) in wr
    let mut n_prev_llen = alloc<usize>(9usize) in wr
    let mut n_prev_lsnap = alloc<usize>(9usize) in wr
    let mut lsh_ent = alloc<u64>(4608usize) in wr
    let mut log_ent = alloc<u64>(4608usize) in wr
    let mut link_blk = alloc<u8>(81usize) in wr
    let mut inv_ver = alloc<u64>(256usize) in wr
    let mut m_u8 = alloc<u8>(3072usize) in wr
    let mut m_u32 = alloc<u32>(2048usize) in wr
    let mut m_usize = alloc<usize>(4096usize) in wr
    let mut m_ent = alloc<u64>(8192usize) in wr
    let mut ent_buf = alloc<u64>(8usize) in wr
    let mut term_ldr = alloc<i32>(512usize) in wr
    let mut com_seen = alloc<u8>(512usize) in wr
    let mut com_cterm = alloc<u32>(512usize) in wr
    let mut com_ent = alloc<u64>(512usize) in wr
    let mut app_seen = alloc<u8>(512usize) in wr
    let mut app_ent = alloc<u64>(512usize) in wr
    let mut op_kind = alloc<u8>(512usize) in wr
    let mut op_key = alloc<u8>(512usize) in wr
    let mut op_arg1 = alloc<u32>(512usize) in wr
    let mut op_arg2 = alloc<u32>(512usize) in wr
    let mut op_inv = alloc<usize>(512usize) in wr
    let mut op_done = alloc<u8>(512usize) in wr
    let mut op_comp = alloc<usize>(512usize) in wr
    let mut op_cidx = alloc<usize>(512usize) in wr
    let mut op_rok = alloc<u8>(512usize) in wr
    let mut op_rval = alloc<u32>(512usize) in wr
    let mut ref_kv = alloc<u32>(8usize) in wr
    let mut st = alloc<u64>(32usize) in wr
    let mut tr_role = alloc<u8>(1usize) in wr
    let mut tr_term = alloc<u32>(1usize) in wr
    let mut tr_part = alloc<u8>(1usize) in wr
    let mut tr_commit = alloc<usize>(1usize) in wr
    let mut tr_snap = alloc<u8>(1usize) in wr
    let mut tr_rpc_cnt = alloc<usize>(1usize) in wr
    let mut tr_rpc_u8 = alloc<u8>(1usize) in wr
    let mut tr_rpc_usize = alloc<usize>(1usize) in wr

    for i in 0usize..256usize { inv_ver[i] = 0u64 }
    for i in 0usize..32usize { st[i] = 0u64 }
    for i in 0usize..16usize { agg[i] = 0u64 }
    err_out[0usize] = RC_OK

    for s in start_s..end_s {
      if nodes > 9usize { err_out[0usize] = RC_ERR_CAPACITY; return }
      let rc: i32 = run_seed(s as u64, profile, nodes, ticks, bug_mode, 0u64,
        n_role, n_term, n_voted, n_votes, n_el_timer, n_hb_timer,
        n_log_len, n_commit, n_applied, n_snap_idx, n_snap_term,
        n_next_idx, n_match_idx, n_kv, n_snap_kv,
        n_prev_lterm, n_prev_llen, n_prev_lsnap, lsh_ent, log_ent, link_blk,
        inv_ver, m_u8, m_u32, m_usize, m_ent, ent_buf,
        term_ldr, com_seen, com_cterm, com_ent, app_seen, app_ent,
        op_kind, op_key, op_arg1, op_arg2, op_inv, op_done, op_comp, op_cidx, op_rok, op_rval,
        ref_kv, st,
        tr_role, tr_term, tr_part, tr_commit, tr_snap,
        tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)
      if rc != RC_OK {
        err_out[0usize] = rc
        err_seed[0usize] = s as u64
        for k in 0usize..32usize { err_st[k] = st[k] }
        return
      }
      seed_digests[s - start_s] = st[29usize]
      agg[0usize] = agg[0usize] + st[9usize]
      agg[1usize] = agg[1usize] + st[10usize]
      agg[2usize] = agg[2usize] + st[11usize]
      agg[3usize] = agg[3usize] + st[12usize]
      agg[4usize] = agg[4usize] + st[13usize]
      agg[5usize] = agg[5usize] + st[14usize]
      agg[6usize] = agg[6usize] + st[15usize]
      agg[7usize] = agg[7usize] + st[16usize]
      agg[8usize] = agg[8usize] + st[17usize]
      agg[9usize] = agg[9usize] + st[18usize]
      agg[10usize] = agg[10usize] + st[19usize]
      agg[11usize] = agg[11usize] + st[20usize]
      agg[12usize] = agg[12usize] + st[27usize]
    }
  }
}

fn run_single_trace(
  seed: u64, profile: usize, nodes: usize, ticks: usize, bug_mode: u8,
  has_png: bool, png_path_z: &[u8],
  batch_seeds: u64, batch_invs: u64, batch_commits: u64, batch_elections: u64,
  batch_drops: u64, batch_parts: u64, batch_heals: u64, batch_sha: &[u8],
  print_out: bool, color: bool
) -> i32 {
  region tr {
    let mut n_role = alloc<u8>(9usize) in tr
    let mut n_term = alloc<u32>(9usize) in tr
    let mut n_voted = alloc<i32>(9usize) in tr
    let mut n_votes = alloc<u32>(9usize) in tr
    let mut n_el_timer = alloc<i32>(9usize) in tr
    let mut n_hb_timer = alloc<i32>(9usize) in tr
    let mut n_log_len = alloc<usize>(9usize) in tr
    let mut n_commit = alloc<usize>(9usize) in tr
    let mut n_applied = alloc<usize>(9usize) in tr
    let mut n_snap_idx = alloc<usize>(9usize) in tr
    let mut n_snap_term = alloc<u32>(9usize) in tr
    let mut n_next_idx = alloc<usize>(81usize) in tr
    let mut n_match_idx = alloc<usize>(81usize) in tr
    let mut n_kv = alloc<u32>(72usize) in tr
    let mut n_snap_kv = alloc<u32>(72usize) in tr
    let mut n_prev_lterm = alloc<u32>(9usize) in tr
    let mut n_prev_llen = alloc<usize>(9usize) in tr
    let mut n_prev_lsnap = alloc<usize>(9usize) in tr
    let mut lsh_ent = alloc<u64>(4608usize) in tr
    let mut log_ent = alloc<u64>(4608usize) in tr
    let mut link_blk = alloc<u8>(81usize) in tr
    let mut inv_ver = alloc<u64>(256usize) in tr
    let mut m_u8 = alloc<u8>(3072usize) in tr
    let mut m_u32 = alloc<u32>(2048usize) in tr
    let mut m_usize = alloc<usize>(4096usize) in tr
    let mut m_ent = alloc<u64>(8192usize) in tr
    let mut ent_buf = alloc<u64>(8usize) in tr
    let mut term_ldr = alloc<i32>(512usize) in tr
    let mut com_seen = alloc<u8>(512usize) in tr
    let mut com_cterm = alloc<u32>(512usize) in tr
    let mut com_ent = alloc<u64>(512usize) in tr
    let mut app_seen = alloc<u8>(512usize) in tr
    let mut app_ent = alloc<u64>(512usize) in tr
    let mut op_kind = alloc<u8>(512usize) in tr
    let mut op_key = alloc<u8>(512usize) in tr
    let mut op_arg1 = alloc<u32>(512usize) in tr
    let mut op_arg2 = alloc<u32>(512usize) in tr
    let mut op_inv = alloc<usize>(512usize) in tr
    let mut op_done = alloc<u8>(512usize) in tr
    let mut op_comp = alloc<usize>(512usize) in tr
    let mut op_cidx = alloc<usize>(512usize) in tr
    let mut op_rok = alloc<u8>(512usize) in tr
    let mut op_rval = alloc<u32>(512usize) in tr
    let mut ref_kv = alloc<u32>(8usize) in tr
    let mut st = alloc<u64>(32usize) in tr

    let mut tr_role = alloc<u8>(256usize * 9usize) in tr
    let mut tr_term = alloc<u32>(256usize * 9usize) in tr
    let mut tr_part = alloc<u8>(256usize) in tr
    let mut tr_commit = alloc<usize>(256usize) in tr
    let mut tr_snap = alloc<u8>(256usize) in tr
    let mut tr_rpc_cnt = alloc<usize>(1usize) in tr
    let mut tr_rpc_u8 = alloc<u8>(2048usize) in tr
    let mut tr_rpc_usize = alloc<usize>(1024usize) in tr

    for i in 0usize..256usize { inv_ver[i] = 0u64 }
    for i in 0usize..32usize { st[i] = 0u64 }
    let rec_en: u64 = if has_png { 1u64 } else { 0u64 }
    if nodes > 9usize { return 2i32 }
    let rc: i32 = run_seed(seed, profile, nodes, ticks, bug_mode, rec_en,
      n_role, n_term, n_voted, n_votes, n_el_timer, n_hb_timer,
      n_log_len, n_commit, n_applied, n_snap_idx, n_snap_term,
      n_next_idx, n_match_idx, n_kv, n_snap_kv,
      n_prev_lterm, n_prev_llen, n_prev_lsnap, lsh_ent, log_ent, link_blk,
      inv_ver, m_u8, m_u32, m_usize, m_ent, ent_buf,
      term_ldr, com_seen, com_cterm, com_ent, app_seen, app_ent,
      op_kind, op_key, op_arg1, op_arg2, op_inv, op_done, op_comp, op_cidx, op_rok, op_rval,
      ref_kv, st,
      tr_role, tr_term, tr_part, tr_commit, tr_snap,
      tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)

    if rc != RC_OK {
      emit_violation_stderr(rc, seed, st)
      return 1i32
    }

    let mut dig_arr = alloc<u64>(1usize) in tr
    let mut sha_hex = alloc<u8>(64usize) in tr
    dig_arr[0usize] = st[29usize]
    sha256_u64_stream(dig_arr, 1usize, sha_hex)

    if has_png {
      let b_seeds: u64 = if batch_seeds > 1u64 { batch_seeds } else { 1u64 }
      let b_invs: u64 = if batch_seeds > 1u64 { batch_invs } else { st[9usize] }
      let b_com: u64 = if batch_seeds > 1u64 { batch_commits } else { st[10usize] }
      let b_el: u64 = if batch_seeds > 1u64 { batch_elections } else { st[12usize] }
      let b_dr: u64 = if batch_seeds > 1u64 { batch_drops } else { st[14usize] }
      let b_pa: u64 = if batch_seeds > 1u64 { batch_parts } else { st[17usize] }
      let b_he: u64 = if batch_seeds > 1u64 { batch_heals } else { st[19usize] }
      let prc: i32 = if batch_seeds > 1u64 {
        render_quantum_timeline_png(png_path_z, seed, nodes, ticks,
          tr_role, tr_term, tr_part, tr_commit, tr_snap,
          tr_rpc_cnt[0usize], tr_rpc_u8, tr_rpc_usize,
          st, b_seeds, b_invs, b_com, b_el, b_dr, b_pa, b_he, batch_sha)
      } else {
        render_quantum_timeline_png(png_path_z, seed, nodes, ticks,
          tr_role, tr_term, tr_part, tr_commit, tr_snap,
          tr_rpc_cnt[0usize], tr_rpc_u8, tr_rpc_usize,
          st, b_seeds, b_invs, b_com, b_el, b_dr, b_pa, b_he, sha_hex)
      }
      if prc != 0i32 {
        stderr_str("phase_raft_sim: failed to write PNG file\n")
        return 1i32
      }
    }

    if print_out {
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
      stdout_str("PHASE_RAFT_SIM TRACE PASS"); stdout_esc(color, "[0m")
      emit_kv(" seed=", seed)
      emit_kv(" nodes=", nodes as u64)
      emit_kv(" ticks=", ticks as u64)
      emit_kv(" invariants=", st[9usize])
      emit_kv(" commits=", st[10usize])
      emit_kv(" kv_ops=", st[11usize])
      emit_kv(" elections=", st[12usize])
      emit_kv(" rpcs=", st[13usize])
      emit_kv(" drops=", st[14usize])
      emit_kv(" dups=", st[15usize])
      emit_kv(" reorders=", st[16usize])
      emit_kv(" partitions=", st[17usize])
      emit_kv(" crashes=", st[18usize])
      emit_kv(" heals=", st[19usize])
      emit_kv(" snapshots=", st[20usize])
      emit_kv(" fast_backups=", st[27usize])
      stdout_str(" digest="); stdout_hex_u64(st[29usize])
      stdout_str(" sha256="); stdout_bytes(sha_hex, 64usize)
      stdout_str("\n")
    }
    0i32
  }
}

fn run_chaos_batch(
  seeds: usize, profile: usize, nodes: usize, ticks: usize, jobs: usize, bug_mode: u8,
  has_png: bool, png_path_z: &[u8], color: bool
) -> i32 {
  region br {
    let n_chunks: usize = if jobs <= 1usize { 1usize } else { 120usize }
    let max_chunk: usize = (seeds / n_chunks) + 2usize
    let mut chunk_digs = alloc<u64>(n_chunks * max_chunk) in br
    let mut seed_digests = alloc<u64>(seeds) in br
    let mut chunk_agg = alloc<u64>(n_chunks * 16usize) in br
    let mut chunk_err = alloc<i32>(n_chunks) in br
    let mut chunk_err_seed = alloc<u64>(n_chunks) in br
    let mut chunk_err_st = alloc<u64>(n_chunks * 32usize) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut agg = alloc<u64>(16usize) in br
      let mut er = alloc<i32>(1usize) in br
      let mut es = alloc<u64>(1usize) in br
      let mut est = alloc<u64>(32usize) in br
      if seed_digests.len() < seeds { return 1i32 }
      run_seed_range_worker(0usize, seeds, profile, nodes, ticks, bug_mode, seed_digests, agg, er, es, est)
      chunk_err[0usize] = er[0usize]
      chunk_err_seed[0usize] = es[0usize]
      for k in 0usize..16usize { chunk_agg[k] = agg[k] }
      for k in 0usize..32usize { chunk_err_st[k] = est[k] }
    } else {
      #tile(120)
      par for c in 0usize..n_chunks {
        let s: usize = (c * seeds) / n_chunks
        let e: usize = ((c + 1usize) * seeds) / n_chunks
        let cnt: usize = if e >= s { e - s } else { 0usize }
        region cr {
          let mut ldig = alloc<u64>(if cnt > 0usize { cnt } else { 1usize }) in cr
          let mut agg = alloc<u64>(16usize) in cr
          let mut er = alloc<i32>(1usize) in cr
          let mut es = alloc<u64>(1usize) in cr
          let mut est = alloc<u64>(32usize) in cr
          if e < s || ldig.len() < (e - s) {
            er[0usize] = RC_ERR_CAPACITY
          } else {
            run_seed_range_worker(s, e, profile, nodes, ticks, bug_mode, ldig, agg, er, es, est)
          }
          chunk_err[c] = er[0usize]
          chunk_err_seed[c] = es[0usize]
          for k in 0usize..max_chunk {
            chunk_digs[c * max_chunk + k] = if k < cnt { ldig[k] } else { 0u64 }
          }
          for k in 0usize..16usize { chunk_agg[c * 16usize + k] = agg[k] }
          for k in 0usize..32usize { chunk_err_st[c * 32usize + k] = est[k] }
        }
      }
      for c in 0usize..n_chunks {
        let s: usize = (c * seeds) / n_chunks
        let e: usize = ((c + 1usize) * seeds) / n_chunks
        let cnt: usize = e - s
        for k in 0usize..cnt { seed_digests[s + k] = chunk_digs[c * max_chunk + k] }
      }
    }
    let t1: u64 = now_ns()

    for c in 0usize..n_chunks {
      if chunk_err[c] != RC_OK {
        let mut est = alloc<u64>(32usize) in br
        for k in 0usize..32usize { est[k] = chunk_err_st[c * 32usize + k] }
        emit_violation_stderr(chunk_err[c], chunk_err_seed[c], est)
        return 1i32
      }
    }

    let mut tot = alloc<u64>(16usize) in br
    for k in 0usize..16usize { tot[k] = 0u64 }
    for c in 0usize..n_chunks {
      for k in 0usize..16usize { tot[k] = tot[k] + chunk_agg[c * 16usize + k] }
    }

    let mut agg_dig: u64 = 14695981039346656037u64
    for s in 0usize..seeds {
      agg_dig = splitmix64(agg_dig ^ seed_digests[s] ^ (wrapping_mul(s as u64, 0x9E3779B97F4A7C15u64)))
    }
    let mut sha_hex = alloc<u8>(64usize) in br
    sha256_u64_stream(seed_digests, seeds, sha_hex)

    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let sps: u64 = ((seeds as u64) * 1000000000u64) / dt_ns

    if has_png {
      let prc: i32 = run_single_trace(42u64, PROF_ROLLING_CHAOS, 5usize, 180usize, BUG_NONE,
        true, png_path_z,
        seeds as u64, tot[0usize], tot[1usize], tot[3usize], tot[5usize], tot[8usize], tot[10usize], sha_hex,
        false, color)
      if prc != 0i32 { return 1i32 }
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_RAFT_SIM CHAOS PASS"); stdout_esc(color, "[0m")
    emit_kv(" seeds=", seeds as u64)
    emit_kv(" ticks=", ticks as u64)
    emit_kv(" nodes=", nodes as u64)
    emit_kv(" jobs=", jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    emit_kv(" seeds_per_sec=", sps)
    emit_kv(" invariants=", tot[0usize])
    stdout_str(" violations=0")
    emit_kv(" commits=", tot[1usize])
    emit_kv(" kv_ops=", tot[2usize])
    emit_kv(" elections=", tot[3usize])
    emit_kv(" rpcs=", tot[4usize])
    emit_kv(" drops=", tot[5usize])
    emit_kv(" dups=", tot[6usize])
    emit_kv(" reorders=", tot[7usize])
    emit_kv(" partitions=", tot[8usize])
    emit_kv(" crashes=", tot[9usize])
    emit_kv(" heals=", tot[10usize])
    emit_kv(" snapshots=", tot[11usize])
    emit_kv(" fast_backups=", tot[12usize])
    stdout_str(" digest="); stdout_hex_u64(agg_dig)
    stdout_str(" sha256="); stdout_bytes(sha_hex, 64usize)
    stdout_str("\n")
    0i32
  }
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut passed: u64 = 0u64
    let mut failed: u64 = 0u64
    let mut n_role = alloc<u8>(9usize) in sr
    let mut n_term = alloc<u32>(9usize) in sr
    let mut n_voted = alloc<i32>(9usize) in sr
    let mut n_votes = alloc<u32>(9usize) in sr
    let mut n_el_timer = alloc<i32>(9usize) in sr
    let mut n_hb_timer = alloc<i32>(9usize) in sr
    let mut n_log_len = alloc<usize>(9usize) in sr
    let mut n_commit = alloc<usize>(9usize) in sr
    let mut n_applied = alloc<usize>(9usize) in sr
    let mut n_snap_idx = alloc<usize>(9usize) in sr
    let mut n_snap_term = alloc<u32>(9usize) in sr
    let mut n_next_idx = alloc<usize>(81usize) in sr
    let mut n_match_idx = alloc<usize>(81usize) in sr
    let mut n_kv = alloc<u32>(72usize) in sr
    let mut n_snap_kv = alloc<u32>(72usize) in sr
    let mut n_prev_lterm = alloc<u32>(9usize) in sr
    let mut n_prev_llen = alloc<usize>(9usize) in sr
    let mut n_prev_lsnap = alloc<usize>(9usize) in sr
    let mut lsh_ent = alloc<u64>(4608usize) in sr
    let mut log_ent = alloc<u64>(4608usize) in sr
    let mut link_blk = alloc<u8>(81usize) in sr
    let mut inv_ver = alloc<u64>(256usize) in sr
    let mut m_u8 = alloc<u8>(3072usize) in sr
    let mut m_u32 = alloc<u32>(2048usize) in sr
    let mut m_usize = alloc<usize>(4096usize) in sr
    let mut m_ent = alloc<u64>(8192usize) in sr
    let mut ent_buf = alloc<u64>(8usize) in sr
    let mut term_ldr = alloc<i32>(512usize) in sr
    let mut com_seen = alloc<u8>(512usize) in sr
    let mut com_cterm = alloc<u32>(512usize) in sr
    let mut com_ent = alloc<u64>(512usize) in sr
    let mut app_seen = alloc<u8>(512usize) in sr
    let mut app_ent = alloc<u64>(512usize) in sr
    let mut op_kind = alloc<u8>(512usize) in sr
    let mut op_key = alloc<u8>(512usize) in sr
    let mut op_arg1 = alloc<u32>(512usize) in sr
    let mut op_arg2 = alloc<u32>(512usize) in sr
    let mut op_inv = alloc<usize>(512usize) in sr
    let mut op_done = alloc<u8>(512usize) in sr
    let mut op_comp = alloc<usize>(512usize) in sr
    let mut op_cidx = alloc<usize>(512usize) in sr
    let mut op_rok = alloc<u8>(512usize) in sr
    let mut op_rval = alloc<u32>(512usize) in sr
    let mut ref_kv = alloc<u32>(8usize) in sr
    let mut st = alloc<u64>(32usize) in sr
    let mut tr_role = alloc<u8>(1usize) in sr
    let mut tr_term = alloc<u32>(1usize) in sr
    let mut tr_part = alloc<u8>(1usize) in sr
    let mut tr_commit = alloc<usize>(1usize) in sr
    let mut tr_snap = alloc<u8>(1usize) in sr
    let mut tr_rpc_cnt = alloc<usize>(1usize) in sr
    let mut tr_rpc_u8 = alloc<u8>(1usize) in sr
    let mut tr_rpc_usize = alloc<usize>(1usize) in sr
    for i in 0usize..256usize { inv_ver[i] = 0u64 }
    for i in 0usize..32usize { st[i] = 0u64 }

    let mut selftest_dig: u64 = 14695981039346656037u64
    let mut f8_rc: i32 = RC_OK
    let mut f8_ok: bool = true
    let mut prev_dig: u64 = 0u64
    let mut prev_rc: i32 = RC_OK

    // Unified loop over all 24 simulation tests (35 total run_seed calls from ONE callsite!)
    // step  0..11 : 12 fault profiles (order matches original selftest_dig)
    // step 12..15 : 4 Figure 8 negative control seeds
    // step 16..18 : cluster sizes N=3, 7, 9
    // step 19..34 : 8 mixed seeds x 2 deterministic repeatability runs
    for step in 0usize..35usize {
      let mut s_seed: u64 = 0u64
      let mut s_prof: usize = PROF_CLEAN
      let mut s_nodes: usize = 5usize
      let mut s_ticks: usize = 180usize
      let mut s_bug: u8 = BUG_NONE
      if step < 12usize {
        s_seed = 100u64 + (step as u64)
        s_prof = if step == 0usize { PROF_CLEAN }
          else if step == 1usize { PROF_SYM_PARTITION }
          else if step == 2usize { PROF_ASYM_PARTITION }
          else if step == 3usize { PROF_LEADER_ISOLATE }
          else if step == 4usize { PROF_STORM }
          else if step == 5usize { PROF_CRASH_RECOVER }
          else if step == 6usize { PROF_ROLLING_CHAOS }
          else if step == 7usize { PROF_SNAPSHOT_CHAOS }
          else if step == 8usize { PROF_TERM_SKEW }
          else if step == 9usize { PROF_FIGURE8 }
          else if step == 10usize { PROF_SPLIT_HEAL }
          else { PROF_MINORITY_STALL }
      } else if step < 16usize {
        s_seed = 42u64 + ((step - 12usize) as u64) * 17u64
        s_prof = PROF_FIGURE8
        s_bug = BUG_FIGURE8
      } else if step < 19usize {
        let ni: usize = step - 16usize
        s_seed = 777u64 + (ni as u64)
        s_prof = PROF_ROLLING_CHAOS
        s_nodes = if ni == 0usize { 3usize } else if ni == 1usize { 7usize } else { 9usize }
        s_ticks = 160usize
      } else {
        let si: usize = (step - 19usize) / 2usize
        s_seed = si as u64
        s_prof = PROF_MIXED
        s_ticks = 160usize
      }

      if s_nodes > 9usize { return 2i32 }
      let rc: i32 = run_seed(s_seed, s_prof, s_nodes, s_ticks, s_bug, 0u64,
        n_role, n_term, n_voted, n_votes, n_el_timer, n_hb_timer,
        n_log_len, n_commit, n_applied, n_snap_idx, n_snap_term,
        n_next_idx, n_match_idx, n_kv, n_snap_kv,
        n_prev_lterm, n_prev_llen, n_prev_lsnap, lsh_ent, log_ent, link_blk,
        inv_ver, m_u8, m_u32, m_usize, m_ent, ent_buf,
        term_ldr, com_seen, com_cterm, com_ent, app_seen, app_ent,
        op_kind, op_key, op_arg1, op_arg2, op_inv, op_done, op_comp, op_cidx, op_rok, op_rval,
        ref_kv, st, tr_role, tr_term, tr_part, tr_commit, tr_snap,
        tr_rpc_cnt, tr_rpc_u8, tr_rpc_usize)

      if step < 12usize {
        let mut ok: bool = (rc == RC_OK) && (st[10usize] > 0u64) && (st[12usize] > 0u64)
        if s_prof == PROF_SNAPSHOT_CHAOS { ok = ok && (st[20usize] > 0u64) }
        if s_prof == PROF_CRASH_RECOVER { ok = ok && (st[18usize] > 0u64) && (st[19usize] > 0u64) }
        if s_prof == PROF_STORM { ok = ok && (st[14usize] > 0u64) && (st[15usize] > 0u64) && (st[16usize] > 0u64) }
        if ok { passed = passed + 1u64; selftest_dig = splitmix64(selftest_dig ^ st[29usize]) }
        else { failed = failed + 1u64; stderr_str("SELFTEST FAIL profile="); stderr_u64(step as u64); stderr_str(" rc="); stderr_u64(rc as u64); stderr_str("\n") }
      } else if step < 16usize {
        if step == 12usize { f8_rc = rc }
        if rc != RC_VIOL_LEADER_COMPLETENESS && rc != RC_VIOL_STATE_MACHINE_SAFETY { f8_ok = false }
        if step == 15usize {
          if f8_ok { passed = passed + 1u64; selftest_dig = splitmix64(selftest_dig ^ ((f8_rc as u64) << 24u64)) }
          else { failed = failed + 1u64; stderr_str("SELFTEST FAIL figure8_negative_control rc="); stderr_u64(f8_rc as u64); stderr_str("\n") }
        }
      } else if step < 19usize {
        if rc == RC_OK && st[10usize] > 0u64 { passed = passed + 1u64; selftest_dig = splitmix64(selftest_dig ^ st[29usize]) }
        else { failed = failed + 1u64; stderr_str("SELFTEST FAIL cluster_size="); stderr_u64(s_nodes as u64); stderr_str("\n") }
      } else if ((step - 19usize) % 2usize) == 0usize {
        prev_rc = rc
        prev_dig = st[29usize]
      } else {
        let si: usize = (step - 19usize) / 2usize
        if prev_rc == RC_OK && rc == RC_OK && prev_dig == st[29usize] {
          passed = passed + 1u64; selftest_dig = splitmix64(selftest_dig ^ prev_dig)
        } else {
          failed = failed + 1u64; stderr_str("SELFTEST FAIL determinism seed="); stderr_u64(si as u64); stderr_str("\n")
        }
      }
    }

    // Test 25: Linearizability negative control
    st[4usize] = 1u64; st[2usize] = 1u64
    app_seen[1usize] = 1u8
    app_ent[1usize] = pack_ent(1u32, OP_PUT, 0u8, 42u32, 0u32, 0i32)
    op_kind[0usize] = OP_PUT; op_key[0usize] = 0u8; op_arg1[0usize] = 42u32; op_arg2[0usize] = 0u32
    op_inv[0usize] = 1usize; op_done[0usize] = 1u8; op_comp[0usize] = 2usize; op_cidx[0usize] = 1usize
    op_rok[0usize] = 1u8; op_rval[0usize] = 99u32
    let lin_bad: i32 = check_linearizable_history(app_seen, app_ent,
      op_kind, op_key, op_arg1, op_arg2, op_inv, op_done, op_comp, op_cidx, op_rok, op_rval, ref_kv, m_usize, st)
    if lin_bad == RC_VIOL_LINEARIZABILITY {
      passed = passed + 1u64
    } else {
      failed = failed + 1u64
      stderr_str("SELFTEST FAIL linearizability_negative_control\n")
    }

    if failed > 0u64 {
      stderr_str("PHASE_RAFT_SIM SELFTEST FAILED passed="); stderr_u64(passed)
      stderr_str(" failed="); stderr_u64(failed); stderr_str("\n")
      return 1i32
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PHASE_RAFT_SIM SELFTEST PASS"); stdout_esc(color, "[0m")
    emit_kv(" passed=", passed)
    stdout_str(" failed=0 figure8_caught="); stdout_str(violation_name(f8_rc))
    stdout_str(" digest="); stdout_hex_u64(selftest_dig)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_raft_sim"); stdout_esc(color, "[0m")
  stdout_str(" - Deterministic Raft Simulator, Jepsen Fault Injector & Phase Quantum PNG Renderer\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_raft_sim selftest [--no-color]\n")
  stdout_str("  phase_raft_sim trace [--seed S] [--ticks T] [--nodes N] [--profile P] [--inject-bug none|figure8] [--render-png PATH] [--no-color]\n")
  stdout_str("  phase_raft_sim chaos [--seeds N] [--ticks T] [--nodes K] [--jobs J] [--profile P] [--inject-bug none|figure8] [--render-png PATH] [--no-color]\n")
  stdout_str("  phase_raft_sim bench [--seeds N] [--ticks T] [--nodes K] [--jobs J] [--profile P] [--no-color]\n")
  stdout_str("  phase_raft_sim render --out PATH [--seed S] [--ticks T] [--seeds N] [--no-color]\n")
  stdout_str("Profiles: mixed, sym, asym, leader-iso, storm, crash, rolling, snapshot, term-skew, figure8, clean, split-heal, minority-stall\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count()
  let mut color: bool = !has_no_color_env()
  let mut want_help: bool = false
  let mut seed: u64 = 42u64
  let mut seeds: usize = 10000usize
  let mut ticks: usize = 160usize
  let mut ticks_set: bool = false
  let mut nodes: usize = 5usize
  let mut jobs: usize = 1usize
  let mut profile: usize = PROF_MIXED
  let mut profile_set: bool = false
  let mut bug_mode: u8 = BUG_NONE
  let mut has_png: bool = false

  region mr {
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut png_path = alloc<u8>(4096usize) in mr
    png_path[0usize] = 0u8

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if rn < 0i64 { 0usize } else { rn as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--seed") {
        if ai + 1usize >= argc { stderr_str("phase_raft_sim: --seed requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 0i64 { stderr_str("phase_raft_sim: invalid --seed\n"); return 1i32 }
        seed = pv as u64
      } else if arg_eq(tmp, n, "--seeds") {
        if ai + 1usize >= argc { stderr_str("phase_raft_sim: --seeds requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv <= 0i64 || pv > 1000000i64 { stderr_str("phase_raft_sim: invalid --seeds (must be 1..1000000)\n"); return 1i32 }
        seeds = pv as usize
      } else if arg_eq(tmp, n, "--ticks") {
        if ai + 1usize >= argc { stderr_str("phase_raft_sim: --ticks requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv <= 0i64 || pv > 1200i64 { stderr_str("phase_raft_sim: invalid --ticks (must be 1..1200)\n"); return 1i32 }
        ticks = pv as usize
        ticks_set = true
      } else if arg_eq(tmp, n, "--nodes") {
        if ai + 1usize >= argc { stderr_str("phase_raft_sim: --nodes requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 3i64 || pv > (9usize as i64) { stderr_str("phase_raft_sim: invalid --nodes (must be 3..9)\n"); return 1i32 }
        if (pv % 2i64) == 0i64 { stderr_str("phase_raft_sim: invalid --nodes (must be odd: 3, 5, 7, or 9)\n"); return 2i32 }
        nodes = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_raft_sim: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
          if pv <= 0i64 || pv > 64i64 { stderr_str("phase_raft_sim: invalid --jobs (must be 1..64)\n"); return 1i32 }
          jobs = pv as usize
        }
      } else if arg_eq(tmp, n, "--profile") {
        if ai + 1usize >= argc { stderr_str("phase_raft_sim: --profile requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pr: i32 = parse_profile_name(tmp, vnu)
        if pr < 0i32 { stderr_str("phase_raft_sim: unknown --profile\n"); return 1i32 }
        profile = pr as usize
        profile_set = true
      } else if arg_eq(tmp, n, "--inject-bug") {
        if ai + 1usize >= argc { stderr_str("phase_raft_sim: --inject-bug requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "none") { bug_mode = BUG_NONE }
        else if arg_eq(tmp, vnu, "figure8") { bug_mode = BUG_FIGURE8 }
        else { stderr_str("phase_raft_sim: unknown --inject-bug (expected none or figure8)\n"); return 1i32 }
      } else if arg_eq(tmp, n, "--render-png") || arg_eq(tmp, n, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_raft_sim: --render-png requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if vnu == 0usize || vnu >= 4095usize { stderr_str("phase_raft_sim: invalid PNG path\n"); return 1i32 }
        for k in 0usize..vnu { png_path[k] = tmp[k] }
        png_path[vnu] = 0u8
        has_png = true
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_raft_sim: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n >= 63usize { stderr_str("phase_raft_sim: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else {
        stderr_str("phase_raft_sim: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      if has_png && cmd_len == 0usize && !want_help {
        let use_t: usize = if ticks_set { ticks } else { 180usize }
        let use_p: usize = if profile_set { profile } else { PROF_ROLLING_CHAOS }
        let mut dummy_sha = alloc<u8>(64usize) in mr
        for k in 0usize..64usize { dummy_sha[k] = 48u8 }
        return run_single_trace(seed, use_p, nodes, use_t, bug_mode, true, png_path,
          1u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, dummy_sha, true, color)
      }
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") { return run_selftest(color) }

    if arg_eq(cmd, cmd_len, "trace") {
      let use_t: usize = if ticks_set { ticks } else { 180usize }
      let mut use_p: usize = PROF_ROLLING_CHAOS
      if profile_set {
        use_p = profile
      } else {
        if bug_mode == BUG_FIGURE8 {
          use_p = PROF_FIGURE8
        }
      }
      let mut dummy_sha = alloc<u8>(64usize) in mr
      for k in 0usize..64usize { dummy_sha[k] = 48u8 }
      return run_single_trace(seed, use_p, nodes, use_t, bug_mode, has_png, png_path,
        1u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, dummy_sha, true, color)
    }

    if arg_eq(cmd, cmd_len, "chaos") || arg_eq(cmd, cmd_len, "bench") {
      return run_chaos_batch(seeds, profile, nodes, ticks, jobs, bug_mode, has_png, png_path, color)
    }

    if arg_eq(cmd, cmd_len, "render") {
      if !has_png {
        stderr_str("phase_raft_sim: render requires --out <path.png> or --render-png <path.png>\n")
        return 2i32
      }
      return run_chaos_batch(seeds, PROF_MIXED, 5usize, ticks, 15usize, BUG_NONE, true, png_path, color)
    }

    stderr_str("phase_raft_sim: unknown command (try --help)\n")
    2i32
  }
}
