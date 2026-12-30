use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// phase_cdcl_sat.ph - Pure-Phase Zero-Unsafe MiniSat/CaDiCaL-Style CDCL SAT Solver
// DIMACS CNF Parser & Serializer, Two-Watched-Literal (2WL) BCP with Blocker Literals,
// 1-UIP Conflict Analysis, Recursive Clause Minimization, Non-Chronological Backjumping,
// Phase Saving, VSIDS Max-Heap with Fixed-Point Geometric Decay, Luby Restart Schedule,
// Independent DRAT/RUP Proof Emitter & Verifier, Exact SAT Model Verifier,
// Parallel Multi-Instance Portfolio Solving (par for 15c), and
// 1600x900 RGBA8 DEFLATE Phase Quantum Implication Graph & VSIDS Dashboard PNG.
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

const SAT_OK: i32 = 0i32
const RES_SAT: i32 = 10i32
const RES_UNSAT: i32 = 20i32
const RES_UNKNOWN: i32 = 0i32

const ERR_IO: i32 = -1i32
const ERR_DIMACS_HDR: i32 = -2i32
const ERR_VAR_OOB: i32 = -3i32
const ERR_NO_ZERO: i32 = -4i32
const ERR_BAD_PROOF: i32 = -5i32
const ERR_BAD_MODEL: i32 = -6i32
const ERR_CAPACITY: i32 = -7i32
const ERR_BAD_CLI: i32 = -8i32

const NONE32: u32 = 4294967295u32
const VAL_UNDEF: u8 = 0u8
const VAL_TRUE: u8 = 1u8
const VAL_FALSE: u8 = 2u8

const MAX_VARS: usize = 2048usize
const MAX_CLAUSES: usize = 32768usize
const MAX_ARENA: usize = 262144usize
const MAX_PROOF_LITS: usize = 131072usize
const MAX_PROOF_STEPS: usize = 16384usize
const MAX_IO_BYTES: usize = 2097152usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_DIMACS_HDR", "ERR_VAR_OOB",
    "ERR_NO_ZERO", "ERR_BAD_PROOF", "ERR_BAD_MODEL", "ERR_CAPACITY", "ERR_BAD_CLI"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 8i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, Formatting, FNV-1a, CRC-32 & POSIX I/O Helpers
// ============================================================================

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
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
  let dsub: &mut [u8] = &mut dst[doff..(doff + len)]
  let ssub: &[u8] = &src[soff..(soff + len)]
  if dsub.len() >= len && ssub.len() >= len {
    copy_slice(dsub, ssub, len)
  }
}

fn write_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o { return }
  b[o] = ((v >> 24u32) & 255u32) as u8
  b[o + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 3usize] = (v & 255u32) as u8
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

fn append_i64_dec(buf: &mut [u8], pos: usize, v: i64) -> usize {
  let mut p: usize = pos
  if v < 0i64 {
    if p < buf.len { buf[p] = 45u8; p = p + 1usize }
    return append_u64_dec(buf, p, (0i64 - v) as u64)
  }
  append_u64_dec(buf, p, v as u64)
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
  if len == 0usize || off > buf.len || len > buf.len - off || out.len < 1usize { return false }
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
    let _w: i64 = write_stdout_bytes(&ob[0usize..p])
  }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region _r {
    let mut eb = alloc<u8>(256usize) in _r
    let mut p: usize = append_str(eb, 0usize, "phase_cdcl_sat error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > path.len() { emit_err_msg(ERR_IO, "invalid path length"); return -1i64 }
  let mh: i32 = open_ro(&path[0usize..plen])
  if mh < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(mh, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || (st_f[4usize] as usize) > max_len || (st_f[4usize] as usize) > dst.len() {
    let _ = close_fd(mh)
    return -1i64
  }
  let need: usize = st_f[4usize] as usize
  let mut got: usize = 0usize
  while got < need {
    let r: i64 = read_fd_range(mh, &mut dst[got..need], need - got)
    if r <= 0i64 { let _ = close_fd(mh); return -1i64 }
    got = got + (r as usize)
  }
  let _ = close_fd(mh)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> bool {
  plen > 0usize && plen <= path.len() && len <= src.len() && write_bytes(bytes_to_str(path, plen), &src[0usize..len]) >= 0i64
}

fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut crc: u32 = 4294967295u32
  for i in 0usize..len {
    crc = crc ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      if (crc & 1u32) != 0u32 {
        crc = (crc >> 1u32) ^ 3988292384u32
      } else {
        crc = crc >> 1u32
      }
    }
  }
  crc ^ 4294967295u32
}

// ============================================================================
// 3. DIMACS CNF Parser & Serializer (Strict Fail-Closed)
// ============================================================================

fn is_ws(c: u8) -> bool {
  c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8
}

fn dimacs_lit_from_int(x: i64) -> u32 {
  if x > 0i64 {
    (((x - 1i64) as u32) << 1u32)
  } else {
    ((((0i64 - x) - 1i64) as u32) << 1u32) | 1u32
  }
}

fn dimacs_int_from_lit(lit: u32) -> i64 {
  let v: i64 = ((lit >> 1u32) as i64) + 1i64
  if (lit & 1u32) != 0u32 { 0i64 - v } else { v }
}

// Parses a signed 64-bit integer token at pos, advancing pos[0].
// Returns false on malformed token.
fn scan_i64_token(buf: &[u8], blen: usize, pos: &mut [usize], out: &mut [i64]) -> bool {
  let mut p: usize = pos[0usize]
  if p >= blen { return false }
  let mut neg: bool = false
  if buf[p] == 45u8 {
    neg = true
    p = p + 1usize
  }
  if p >= blen || buf[p] < 48u8 || buf[p] > 57u8 { return false }
  let mut acc: u64 = 0u64
  while p < blen && buf[p] >= 48u8 && buf[p] <= 57u8 {
    if acc > 1000000000u64 { return false }
    acc = acc * 10u64 + ((buf[p] - 48u8) as u64)
    p = p + 1usize
  }
  if p < blen && !is_ws(buf[p]) { return false }
  pos[0usize] = p
  if neg {
    if acc == 0u64 { return false }
    out[0usize] = 0i64 - (acc as i64)
  } else {
    out[0usize] = acc as i64
  }
  true
}

// Strict DIMACS CNF parser:
// meta[0] = n_vars, meta[1] = n_clauses, meta[2] = arena_len
fn parse_dimacs_cnf(
  buf: &[u8], blen: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize]
) -> i32 {
  region _pr {
    let mut pos = alloc<usize>(1usize) in _pr
    let mut tok = alloc<i64>(1usize) in _pr
    pos[0usize] = 0usize
    let mut got_hdr: bool = false
    let mut n_vars: usize = 0usize
    let mut decl_clauses: usize = 0usize

    // Scan comments and `p cnf V C` header
    while pos[0usize] < blen {
      while pos[0usize] < blen && is_ws(buf[pos[0usize]]) { pos[0usize] = pos[0usize] + 1usize }
      if pos[0usize] >= blen { break }
      let c: u8 = buf[pos[0usize]]
      if c == 99u8 {
        // comment line 'c'
        while pos[0usize] < blen && buf[pos[0usize]] != 10u8 { pos[0usize] = pos[0usize] + 1usize }
      } else if c == 112u8 {
        // 'p' header
        if got_hdr { return ERR_DIMACS_HDR }
        pos[0usize] = pos[0usize] + 1usize
        while pos[0usize] < blen && (buf[pos[0usize]] == 32u8 || buf[pos[0usize]] == 9u8) {
          pos[0usize] = pos[0usize] + 1usize
        }
        if pos[0usize] + 3usize > blen { return ERR_DIMACS_HDR }
        if buf[pos[0usize]] != 99u8 || buf[pos[0usize] + 1usize] != 110u8 || buf[pos[0usize] + 2usize] != 102u8 {
          return ERR_DIMACS_HDR
        }
        pos[0usize] = pos[0usize] + 3usize
        if pos[0usize] >= blen || !is_ws(buf[pos[0usize]]) { return ERR_DIMACS_HDR }
        while pos[0usize] < blen && (buf[pos[0usize]] == 32u8 || buf[pos[0usize]] == 9u8) {
          pos[0usize] = pos[0usize] + 1usize
        }
        if !scan_i64_token(buf, blen, pos, tok) || tok[0usize] <= 0i64 { return ERR_DIMACS_HDR }
        n_vars = tok[0usize] as usize
        while pos[0usize] < blen && (buf[pos[0usize]] == 32u8 || buf[pos[0usize]] == 9u8) {
          pos[0usize] = pos[0usize] + 1usize
        }
        if !scan_i64_token(buf, blen, pos, tok) || tok[0usize] < 0i64 { return ERR_DIMACS_HDR }
        decl_clauses = tok[0usize] as usize
        if n_vars > MAX_VARS || decl_clauses > MAX_CLAUSES { return ERR_CAPACITY }
        got_hdr = true
        break
      } else {
        return ERR_DIMACS_HDR
      }
    }
    if !got_hdr { return ERR_DIMACS_HDR }

    // Parse clauses strictly
    let mut n_clauses: usize = 0usize
    let mut arena_len: usize = 0usize
    let mut cur_start: usize = 0usize
    let mut in_clause: bool = false

    while pos[0usize] < blen {
      while pos[0usize] < blen && is_ws(buf[pos[0usize]]) { pos[0usize] = pos[0usize] + 1usize }
      if pos[0usize] >= blen { break }
      let c: u8 = buf[pos[0usize]]
      if c == 99u8 {
        if in_clause { return ERR_NO_ZERO }
        while pos[0usize] < blen && buf[pos[0usize]] != 10u8 { pos[0usize] = pos[0usize] + 1usize }
        continue
      }
      if c == 37u8 {
        // '%' DIMACS EOF marker (only valid outside an unterminated clause)
        if in_clause { return ERR_NO_ZERO }
        break
      }
      if !scan_i64_token(buf, blen, pos, tok) { return ERR_DIMACS_HDR }
      let v: i64 = tok[0usize]
      if v == 0i64 {
        if n_clauses >= MAX_CLAUSES || n_clauses >= cl_off.len { return ERR_CAPACITY }
        cl_off[n_clauses] = cur_start as u32
        cl_len[n_clauses] = (arena_len - cur_start) as u32
        n_clauses = n_clauses + 1usize
        cur_start = arena_len
        in_clause = false
      } else {
        let av: i64 = if v < 0i64 { 0i64 - v } else { v }
        if av < 1i64 || (av as usize) > n_vars { return ERR_VAR_OOB }
        if arena_len >= MAX_ARENA || arena_len >= cl_lits.len { return ERR_CAPACITY }
        cl_lits[arena_len] = dimacs_lit_from_int(v)
        arena_len = arena_len + 1usize
        in_clause = true
      }
    }
    if in_clause { return ERR_NO_ZERO }
    if n_clauses != decl_clauses { return ERR_DIMACS_HDR }

    meta[0usize] = n_vars
    meta[1usize] = n_clauses
    meta[2usize] = arena_len
    SAT_OK
  }
}

fn serialize_dimacs_cnf(
  n_vars: usize, n_clauses: usize,
  cl_off: &[u32], cl_len: &[u32], cl_lits: &[u32],
  out: &mut [u8]
) -> usize {
  let mut p: usize = append_str(out, 0usize, "c phase_cdcl_sat DIMACS CNF\np cnf ")
  p = append_u64_dec(out, p, n_vars as u64)
  p = append_str(out, p, " ")
  p = append_u64_dec(out, p, n_clauses as u64)
  p = append_str(out, p, "\n")
  for ci in 0usize..n_clauses {
    let off: usize = cl_off[ci] as usize
    let ln: usize = cl_len[ci] as usize
    for j in 0usize..ln {
      p = append_i64_dec(out, p, dimacs_int_from_lit(cl_lits[off + j]))
      p = append_str(out, p, " ")
    }
    p = append_str(out, p, "0\n")
  }
  p
}

// ============================================================================
// 4. Luby Sequence & VSIDS Binary Max-Heap (Fixed-Point Deterministic)
// ============================================================================

fn luby_seq(i_in: u32) -> u32 {
  let mut i: u32 = if i_in > 0u32 { i_in - 1u32 } else { 0u32 }
  let mut size: u32 = 1u32
  let mut seq: u32 = 0u32
  while size < i + 1u32 {
    seq = seq + 1u32
    size = 2u32 * size + 1u32
  }
  while size - 1u32 != i {
    size = (size - 1u32) >> 1u32
    seq = seq - 1u32
    if i >= size { i = i - size }
  }
  1u32 << seq
}

fn vsids_higher(ws_u64: &[u64], a: u32, b: u32) -> bool
  requires ws_u64.len() >= 2048usize
{
  let aa: u64 = ws_u64[(a as usize) & 2047usize]
  let ab: u64 = ws_u64[(b as usize) & 2047usize]
  if aa != ab { return aa > ab }
  a < b
}

fn heap_sift_up(ws_u32: &mut [u32], ws_u64: &[u64], idx_in: usize) -> ()
  requires ws_u32.len() >= 65536usize && ws_u64.len() >= 2048usize
{
  let mut idx: usize = idx_in & 2047usize
  let v: u32 = ws_u32[(32768usize + idx) & 65535usize]
  let va: u64 = ws_u64[(v as usize) & 2047usize]
  while idx > 0usize {
    let parent: usize = (idx - 1usize) >> 1usize
    let pv: u32 = ws_u32[(32768usize + parent) & 65535usize]
    let pa: u64 = ws_u64[(pv as usize) & 2047usize]
    if va < pa || (va == pa && v >= pv) { break }
    ws_u32[(32768usize + idx) & 65535usize] = pv
    ws_u32[(34816usize + ((pv as usize) & 2047usize)) & 65535usize] = idx as u32
    idx = parent
  }
  ws_u32[(32768usize + idx) & 65535usize] = v
  ws_u32[(34816usize + ((v as usize) & 2047usize)) & 65535usize] = idx as u32
}

fn heap_sift_down(ws_u32: &mut [u32], ws_u64: &[u64], hsz: usize, idx_in: usize) -> ()
  requires ws_u32.len() >= 65536usize && ws_u64.len() >= 2048usize
{
  let mut idx: usize = idx_in & 2047usize
  let v: u32 = ws_u32[(32768usize + idx) & 65535usize]
  while true {
    let l: usize = (idx << 1usize) + 1usize
    if l >= hsz { break }
    let r: usize = l + 1usize
    let mut best: usize = l
    if r < hsz && vsids_higher(ws_u64, ws_u32[(32768usize + (r & 2047usize)) & 65535usize], ws_u32[(32768usize + (l & 2047usize)) & 65535usize]) { best = r }
    let bv: u32 = ws_u32[(32768usize + (best & 2047usize)) & 65535usize]
    if !vsids_higher(ws_u64, bv, v) { break }
    ws_u32[(32768usize + idx) & 65535usize] = bv
    ws_u32[(34816usize + ((bv as usize) & 2047usize)) & 65535usize] = idx as u32
    idx = best
  }
  ws_u32[(32768usize + idx) & 65535usize] = v
  ws_u32[(34816usize + ((v as usize) & 2047usize)) & 65535usize] = idx as u32
}

fn heap_insert(ws_u32: &mut [u32], ws_u64: &[u64], hsz: usize, v: u32) -> usize
  requires ws_u32.len() >= 65536usize && ws_u64.len() >= 2048usize
{
  let vu: usize = (v as usize) & 2047usize
  if ws_u32[(34816usize + vu) & 65535usize] != NONE32 { return hsz }
  let idx: usize = hsz & 2047usize
  ws_u32[(32768usize + idx) & 65535usize] = v
  ws_u32[(34816usize + vu) & 65535usize] = idx as u32
  heap_sift_up(ws_u32, ws_u64, idx)
  hsz + 1usize
}

// ============================================================================
// 5. Core MiniSat/CaDiCaL-Style CDCL SAT Solver
// ============================================================================
// stats_out[0] = result (RES_SAT=10, RES_UNSAT=20, RES_UNKNOWN=0)
// stats_out[1] = propagations
// stats_out[2] = conflicts
// stats_out[3] = decisions
// stats_out[4] = learnt_clauses
// stats_out[5] = restarts
// stats_out[6] = minimized_lits
// stats_out[7] = proof_steps (0 if SAT or proof disabled)
// stats_out[8] = proof_lits_len

fn lit_eval(val: &[u8], lit: u32) -> u8 {
  let vv: u8 = val[(lit >> 1u32) as usize]
  if vv == VAL_UNDEF { return VAL_UNDEF }
  vv ^ (((lit & 1u32) as u8) * 3u8)
}

fn attach_pair(ws_u32: &mut [u32], cid: usize, l0: u32, l1: u32, is_bin: bool) -> ()
  requires ws_u32.len() >= 65536usize
{
  let bflag: u32 = if is_bin { 4096u32 } else { 0u32 }
  let wn0: u32 = (cid as u32) << 1u32
  let wn1: u32 = wn0 | 1u32
  let h0: usize = (24576usize + ((l0 ^ 1u32) as usize)) & 65535usize
  let wi0: usize = (8192usize + ((wn0 as usize) << 1usize)) & 65535usize
  ws_u32[wi0] = ws_u32[h0]
  ws_u32[(wi0 | 1usize) & 65535usize] = l1 | bflag
  ws_u32[h0] = wn0
  let h1: usize = (24576usize + ((l1 ^ 1u32) as usize)) & 65535usize
  let wi1: usize = (8192usize + ((wn1 as usize) << 1usize)) & 65535usize
  ws_u32[wi1] = ws_u32[h1]
  ws_u32[(wi1 | 1usize) & 65535usize] = l0 | bflag
  ws_u32[h1] = wn1
}

fn backjump_to(
  ws_u32: &mut [u32], ws_u8: &mut [u8], ws_u64: &[u64],
  trail_sz_in: usize, target_sz: usize, hsz_in: usize
) -> usize
  requires ws_u32.len() >= 65536usize && ws_u8.len() >= 16384usize && ws_u64.len() >= 2048usize
{
  let mut trail_sz: usize = trail_sz_in
  let mut hsz: usize = hsz_in
  while trail_sz > target_sz {
    trail_sz = trail_sz - 1usize
    let u: u32 = ws_u32[(36864usize + trail_sz) & 65535usize]
    let uv: usize = ((u >> 1u32) as usize) & 2047usize
    ws_u8[(4096usize + uv) & 16383usize] = if (u & 1u32) == 0u32 { 1u8 } else { 0u8 }
    ws_u8[(u as usize) & 4095usize] = VAL_UNDEF
    ws_u8[((u ^ 1u32) as usize) & 4095usize] = VAL_UNDEF
    ws_u32[((28672usize + (uv << 1usize)) | 1usize) & 65535usize] = NONE32
    hsz = heap_insert(ws_u32, ws_u64, hsz, uv as u32)
  }
  hsz
}

fn cdcl_solve_ws(
  n_vars: usize, orig_clauses: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  model_out: &mut [u8],
  record_proof: bool,
  proof_off: &mut [u32], proof_len: &mut [u32], proof_lits: &mut [u32],
  stats_out: &mut [u64],
  act_out: &mut [u64],
  ws_u32: &mut [u32], ws_lits: &mut [u32], ws_u8: &mut [u8], ws_u64: &mut [u64]
) -> i32
  requires ws_u32.len() >= 65536usize && ws_lits.len() >= 32768usize && ws_u8.len() >= 16384usize && ws_u64.len() >= 2048usize && stats_out.len() >= 9usize
{
  if n_vars == 0usize || n_vars > MAX_VARS || orig_clauses > 4096usize || stats_out.len() < 9usize {
    return ERR_CAPACITY
  }
  let n_lits: usize = n_vars * 2usize
  for l in 0usize..n_lits {
    ws_u32[(24576usize + l) & 65535usize] = NONE32
    ws_u8[l & 4095usize] = VAL_UNDEF
  }

  for v in 0usize..n_vars {
    ws_u8[(4096usize + v) & 16383usize] = 0u8
    ws_u8[(6144usize + v) & 16383usize] = 0u8
    let lri: usize = (28672usize + (v << 1usize)) & 65535usize
    ws_u32[lri] = 0u32
    ws_u32[(lri | 1usize) & 65535usize] = NONE32
    ws_u64[v & 2047usize] = 0u64
    ws_u32[(32768usize + v) & 65535usize] = v as u32
    ws_u32[(34816usize + v) & 65535usize] = v as u32
  }
  let mut hsz: usize = n_vars

  let mut trail_sz: usize = 0usize
  let mut qhead: usize = 0usize
  let mut dlevel: u32 = 0u32

  let mut n_clauses: usize = 0usize
  let mut arena_len: usize = 0usize
  let mut p_steps: usize = 0usize
  let mut p_lits_len: usize = 0usize

  let mut propagations: u64 = 0u64
  let mut conflicts: u64 = 0u64
  let mut decisions: u64 = 0u64
  let mut learnt_cnt: u64 = 0u64
  let mut restarts: u64 = 0u64
  let mut minimized_lits: u64 = 0u64
  let mut var_inc: u64 = 1000000000u64

  let mut unsat_at_root: bool = false

  // Ingest original clauses (deduplicate literals, drop tautologies, enqueue units)
  for ci in 0usize..orig_clauses {
    if unsat_at_root { break }
    let o: usize = orig_off[ci] as usize
    let ln: usize = orig_len[ci] as usize
    let mut tlen: usize = 0usize
    let mut is_taut: bool = false
    for j in 0usize..ln {
      let lit: u32 = orig_lits[o + j]
      let mut dup: bool = false
      for k in 0usize..tlen {
        let tk: u32 = ws_u32[(47104usize + k) & 65535usize]
        if tk == lit { dup = true; break }
        if tk == (lit ^ 1u32) { is_taut = true; break }
      }
      if is_taut { break }
      if !dup {
        ws_u32[(47104usize + tlen) & 65535usize] = lit
        tlen = tlen + 1usize
      }
    }
    if is_taut { continue }
    if tlen == 0usize {
      unsat_at_root = true
      break
    }
    if tlen == 1usize {
      let u: u32 = ws_u32[47104usize]
      let uev: u8 = ws_u8[(u as usize) & 4095usize]
      if uev == VAL_FALSE {
        unsat_at_root = true
        break
      } else if uev == VAL_UNDEF {
        ws_u8[(u as usize) & 4095usize] = VAL_TRUE
        ws_u8[((u ^ 1u32) as usize) & 4095usize] = VAL_FALSE
        let uv: usize = ((u >> 1u32) as usize) & 2047usize
        let lri: usize = (28672usize + (uv << 1usize)) & 65535usize
        ws_u32[lri] = 0u32
        ws_u32[(lri | 1usize) & 65535usize] = NONE32
        ws_u32[(36864usize + trail_sz) & 65535usize] = u
        trail_sz = trail_sz + 1usize
      }
    } else {
      if n_clauses >= 4096usize || arena_len + tlen > 32768usize { return ERR_CAPACITY }
      let cid: usize = n_clauses
      let cl_i: usize = (cid << 1usize) & 65535usize
      ws_u32[cl_i] = arena_len as u32
      ws_u32[(cl_i | 1usize) & 65535usize] = tlen as u32
      for k in 0usize..tlen {
        ws_lits[(arena_len + k) & 32767usize] = ws_u32[(47104usize + k) & 65535usize]
      }
      arena_len = arena_len + tlen
      n_clauses = n_clauses + 1usize
      let l0: u32 = ws_u32[47104usize]
      let l1: u32 = ws_u32[47105usize]
      attach_pair(ws_u32, cid, l0, l1, tlen == 2usize)
    }
  }

  let mut result: i32 = RES_UNKNOWN
  let mut luby_idx: u32 = 1u32
  let mut confl_since_restart: u32 = 0u32
  let mut restart_limit: u32 = luby_seq(1u32) * 64u32

  if unsat_at_root {
    if record_proof && p_steps < MAX_PROOF_STEPS {
      proof_off[p_steps] = p_lits_len as u32
      proof_len[p_steps] = 0u32
      p_steps = p_steps + 1usize
    }
    result = RES_UNSAT
  }

  // Main CDCL loop
  while result == RES_UNKNOWN {
    // 1. Two-Watched-Literal BCP (lit_val at ws_u8[0..4096], binary fast-path, 0 hot BCEs)
    let mut confl_cid: u32 = NONE32
    while qhead < trail_sz && confl_cid == NONE32 {
      let p_lit: u32 = ws_u32[(36864usize + qhead) & 65535usize]
      qhead = qhead + 1usize
      propagations = propagations + 1u64

      let p_head_idx: usize = (24576usize + (p_lit as usize)) & 65535usize
      let false_lit: u32 = p_lit ^ 1u32
      let mut prev_wn: u32 = NONE32
      let mut wn: u32 = ws_u32[p_head_idx]
      while wn != NONE32 {
        let wi: usize = (8192usize + ((wn as usize) << 1usize)) & 65535usize
        let next_wn: u32 = ws_u32[wi]
        let blk_raw: u32 = ws_u32[(wi | 1usize) & 65535usize]
        let blk: u32 = blk_raw & 4095u32
        let bvv: u8 = ws_u8[(blk as usize) & 4095usize]
        if bvv == VAL_TRUE {
          prev_wn = wn
          wn = next_wn
          continue
        }
        let cid: usize = (wn >> 1u32) as usize
        if blk_raw >= 4096u32 {
          prev_wn = wn
          wn = next_wn
          if bvv == VAL_FALSE {
            confl_cid = cid as u32
            qhead = trail_sz
            break
          } else {
            ws_u8[(blk as usize) & 4095usize] = VAL_TRUE
            ws_u8[((blk ^ 1u32) as usize) & 4095usize] = VAL_FALSE
            let fv: usize = ((blk >> 1u32) as usize) & 2047usize
            let lri: usize = (28672usize + (fv << 1usize)) & 65535usize
            ws_u32[lri] = dlevel
            ws_u32[(lri | 1usize) & 65535usize] = cid as u32
            ws_u32[(36864usize + trail_sz) & 65535usize] = blk
            trail_sz = trail_sz + 1usize
            continue
          }
        }
        let cl_i: usize = (cid << 1usize) & 65535usize
        let off: usize = ws_u32[cl_i] as usize
        let ln: usize = ws_u32[(cl_i | 1usize) & 65535usize] as usize
        let o0: usize = off & 32767usize
        let o1: usize = (off + 1usize) & 32767usize
        if ws_lits[o0] == false_lit {
          ws_lits[o0] = ws_lits[o1]
          ws_lits[o1] = false_lit
        }
        let first: u32 = ws_lits[o0]
        let mut fev: u8 = bvv
        if first != blk {
          ws_u32[(wi | 1usize) & 65535usize] = first
          fev = ws_u8[(first as usize) & 4095usize]
          if fev == VAL_TRUE {
            prev_wn = wn
            wn = next_wn
            continue
          }
        }
        let mut found_k: usize = 0usize
        let mut k: usize = 2usize
        while k < ln {
          let kl: u32 = ws_lits[(off + k) & 32767usize]
          if ws_u8[(kl as usize) & 4095usize] != VAL_FALSE {
            found_k = k
            break
          }
          k = k + 1usize
        }
        if found_k >= 2usize {
          let ok: usize = (off + found_k) & 32767usize
          let new_lit: u32 = ws_lits[ok]
          ws_lits[o1] = new_lit
          ws_lits[ok] = false_lit
          if prev_wn == NONE32 {
            ws_u32[p_head_idx] = next_wn
          } else {
            ws_u32[(8192usize + ((prev_wn as usize) << 1usize)) & 65535usize] = next_wn
          }
          let nlist: usize = (24576usize + ((new_lit ^ 1u32) as usize)) & 65535usize
          ws_u32[wi] = ws_u32[nlist]
          ws_u32[nlist] = wn
          wn = next_wn
        } else {
          prev_wn = wn
          wn = next_wn
          if fev == VAL_FALSE {
            confl_cid = cid as u32
            qhead = trail_sz
            break
          } else {
            ws_u8[(first as usize) & 4095usize] = VAL_TRUE
            ws_u8[((first ^ 1u32) as usize) & 4095usize] = VAL_FALSE
            let fv: usize = ((first >> 1u32) as usize) & 2047usize
            let lri: usize = (28672usize + (fv << 1usize)) & 65535usize
            ws_u32[lri] = dlevel
            ws_u32[(lri | 1usize) & 65535usize] = cid as u32
            ws_u32[(36864usize + trail_sz) & 65535usize] = first
            trail_sz = trail_sz + 1usize
          }
        }
      }
    }

    if confl_cid != NONE32 {
      conflicts = conflicts + 1u64
      confl_since_restart = confl_since_restart + 1u32
      if dlevel == 0u32 {
        if record_proof && p_steps < MAX_PROOF_STEPS {
          proof_off[p_steps] = p_lits_len as u32
          proof_len[p_steps] = 0u32
          p_steps = p_steps + 1usize
        }
        result = RES_UNSAT
        break
      }

      let mut learnt_sz: usize = 1usize
      let mut tc_sz: usize = 0usize
      let mut path_c: u32 = 0u32
      let mut p_cur: u32 = NONE32
      let mut c_cur: u32 = confl_cid
      let mut t_idx: usize = trail_sz - 1usize

      while true {
        let cl_i: usize = ((c_cur as usize) << 1usize) & 65535usize
        let off: usize = ws_u32[cl_i] as usize
        let ln: usize = ws_u32[(cl_i | 1usize) & 65535usize] as usize
        for j in 0usize..ln {
          let q: u32 = ws_lits[(off + j) & 32767usize]
          if q == p_cur { continue }
          let qv: usize = ((q >> 1u32) as usize) & 2047usize
          if ws_u8[(6144usize + qv) & 16383usize] == 0u8 {
            let q_lv: u32 = ws_u32[(28672usize + (qv << 1usize)) & 65535usize]
            if q_lv > 0u32 {
              ws_u8[(6144usize + qv) & 16383usize] = 1u8
              ws_u32[(43008usize + tc_sz) & 65535usize] = qv as u32
              tc_sz = tc_sz + 1usize
              let na: u64 = ws_u64[qv & 2047usize] + var_inc
              ws_u64[qv & 2047usize] = na
              if na > 4503599627370496u64 {
                for rv in 0usize..n_vars { ws_u64[rv & 2047usize] = ws_u64[rv & 2047usize] >> 20u64 }
                var_inc = var_inc >> 20u64
                if var_inc < 1000u64 { var_inc = 1000u64 }
              }
              let hp: u32 = ws_u32[(34816usize + qv) & 65535usize]
              if hp != NONE32 {
                heap_sift_up(ws_u32, ws_u64, hp as usize)
              }
              if q_lv >= dlevel {
                path_c = path_c + 1u32
              } else {
                ws_u32[(40960usize + learnt_sz) & 65535usize] = q
                learnt_sz = learnt_sz + 1usize
              }
            }
          }
        }
        while ws_u8[(6144usize + (((ws_u32[(36864usize + t_idx) & 65535usize]) >> 1u32) as usize)) & 16383usize] == 0u8 {
          t_idx = t_idx - 1usize
        }
        p_cur = ws_u32[(36864usize + t_idx) & 65535usize]
        let pv: usize = ((p_cur >> 1u32) as usize) & 2047usize
        c_cur = ws_u32[((28672usize + (pv << 1usize)) | 1usize) & 65535usize]
        ws_u8[(6144usize + pv) & 16383usize] = 0u8
        path_c = path_c - 1u32
        if path_c == 0u32 { break }
        t_idx = t_idx - 1usize
      }
      ws_u32[40960usize] = p_cur ^ 1u32

      let mut abs_lvls: u64 = 0u64
      for i in 1usize..learnt_sz {
        let lv: u32 = ws_u32[(28672usize + ((((ws_u32[(40960usize + i) & 65535usize]) >> 1u32) as usize) << 1usize)) & 65535usize]
        abs_lvls = abs_lvls | (1u64 << ((lv & 63u32) as u64))
      }
      let mut out_j: usize = 1usize
      for i in 1usize..learnt_sz {
        let q: u32 = ws_u32[(40960usize + i) & 65535usize]
        let qv: usize = ((q >> 1u32) as usize) & 2047usize
        if ws_u32[((28672usize + (qv << 1usize)) | 1usize) & 65535usize] == NONE32 {
          ws_u32[(40960usize + out_j) & 65535usize] = q
          out_j = out_j + 1usize
        } else {
          let saved_tc: usize = tc_sz
          let mut rtop: usize = 1usize
          ws_u32[45056usize] = q
          let mut redundant: bool = true
          while rtop > 0usize && redundant {
            rtop = rtop - 1usize
            let rl: u32 = ws_u32[(45056usize + rtop) & 65535usize]
            let rcid: u32 = ws_u32[((28672usize + ((((rl >> 1u32) as usize) & 2047usize) << 1usize)) | 1usize) & 65535usize]
            let rcl_i: usize = ((rcid as usize) << 1usize) & 65535usize
            let roff: usize = ws_u32[rcl_i] as usize
            let rln: usize = ws_u32[(rcl_i | 1usize) & 65535usize] as usize
            for k in 0usize..rln {
              let dep: u32 = ws_lits[(roff + k) & 32767usize]
              if dep == (rl ^ 1u32) { continue }
              let dv: usize = ((dep >> 1u32) as usize) & 2047usize
              let dlri: usize = (28672usize + (dv << 1usize)) & 65535usize
              let dlv: u32 = ws_u32[dlri]
              if ws_u8[(6144usize + dv) & 16383usize] == 0u8 && dlv > 0u32 {
                if ws_u32[(dlri | 1usize) & 65535usize] != NONE32 && (abs_lvls & (1u64 << ((dlv & 63u32) as u64))) != 0u64 {
                  ws_u8[(6144usize + dv) & 16383usize] = 1u8
                  ws_u32[(43008usize + tc_sz) & 65535usize] = dv as u32
                  tc_sz = tc_sz + 1usize
                  ws_u32[(45056usize + rtop) & 65535usize] = dep
                  rtop = rtop + 1usize
                } else {
                  redundant = false
                  break
                }
              }
            }
          }
          if !redundant {
            while tc_sz > saved_tc {
              tc_sz = tc_sz - 1usize
              ws_u8[(6144usize + (ws_u32[(43008usize + tc_sz) & 65535usize] as usize)) & 16383usize] = 0u8
            }
            ws_u32[(40960usize + out_j) & 65535usize] = q
            out_j = out_j + 1usize
          } else {
            minimized_lits = minimized_lits + 1u64
          }
        }
      }
      learnt_sz = out_j
      for i in 0usize..tc_sz {
        ws_u8[(6144usize + (ws_u32[(43008usize + i) & 65535usize] as usize)) & 16383usize] = 0u8
      }

      var_inc = (var_inc * 1053u64) / 1000u64
      if var_inc > 4503599627370496u64 {
        for rv in 0usize..n_vars { ws_u64[rv & 2047usize] = ws_u64[rv & 2047usize] >> 20u64 }
        var_inc = var_inc >> 20u64
        if var_inc < 1000u64 { var_inc = 1000u64 }
      }

      let mut bt_level: u32 = 0u32
      if learnt_sz > 1usize {
        let mut max_i: usize = 1usize
        let mut max_lv: u32 = ws_u32[(28672usize + ((((ws_u32[40961usize]) >> 1u32) as usize) << 1usize)) & 65535usize]
        for i in 2usize..learnt_sz {
          let lv: u32 = ws_u32[(28672usize + ((((ws_u32[(40960usize + i) & 65535usize]) >> 1u32) as usize) << 1usize)) & 65535usize]
          if lv > max_lv { max_lv = lv; max_i = i }
        }
        let tmp_l: u32 = ws_u32[40961usize]
        let mi_idx: usize = (40960usize + max_i) & 65535usize
        ws_u32[40961usize] = ws_u32[mi_idx]
        ws_u32[mi_idx] = tmp_l
        bt_level = max_lv
      }

      if record_proof {
        if p_steps >= proof_off.len || p_lits_len + learnt_sz > proof_lits.len {
          return ERR_CAPACITY
        }
        proof_off[p_steps] = p_lits_len as u32
        proof_len[p_steps] = learnt_sz as u32
        for i in 0usize..learnt_sz { proof_lits[p_lits_len + i] = ws_u32[(40960usize + i) & 65535usize] }
        p_lits_len = p_lits_len + learnt_sz
        p_steps = p_steps + 1usize
      }

      if dlevel > bt_level {
        let target_sz: usize = ws_u32[(38912usize + (bt_level as usize)) & 65535usize] as usize
        hsz = backjump_to(ws_u32, ws_u8, ws_u64, trail_sz, target_sz, hsz)
        trail_sz = target_sz
        qhead = target_sz
        dlevel = bt_level
      }

      learnt_cnt = learnt_cnt + 1u64
      let uip_lit: u32 = ws_u32[40960usize]
      let uip_v: usize = ((uip_lit >> 1u32) as usize) & 2047usize
      if learnt_sz == 1usize {
        ws_u8[(uip_lit as usize) & 4095usize] = VAL_TRUE
        ws_u8[((uip_lit ^ 1u32) as usize) & 4095usize] = VAL_FALSE
        let lri: usize = (28672usize + (uip_v << 1usize)) & 65535usize
        ws_u32[lri] = 0u32
        ws_u32[(lri | 1usize) & 65535usize] = NONE32
        ws_u32[(36864usize + trail_sz) & 65535usize] = uip_lit
        trail_sz = trail_sz + 1usize
      } else {
        if n_clauses >= 4096usize || arena_len + learnt_sz > 32768usize {
          return ERR_CAPACITY
        }
        let cid: usize = n_clauses
        let cl_i: usize = (cid << 1usize) & 65535usize
        ws_u32[cl_i] = arena_len as u32
        ws_u32[(cl_i | 1usize) & 65535usize] = learnt_sz as u32
        for i in 0usize..learnt_sz {
          ws_lits[(arena_len + i) & 32767usize] = ws_u32[(40960usize + i) & 65535usize]
        }
        arena_len = arena_len + learnt_sz
        n_clauses = n_clauses + 1usize
        let l0: u32 = ws_u32[40960usize]
        let l1: u32 = ws_u32[40961usize]
        attach_pair(ws_u32, cid, l0, l1, learnt_sz == 2usize)

        ws_u8[(uip_lit as usize) & 4095usize] = VAL_TRUE
        ws_u8[((uip_lit ^ 1u32) as usize) & 4095usize] = VAL_FALSE
        let lri: usize = (28672usize + (uip_v << 1usize)) & 65535usize
        ws_u32[lri] = bt_level
        ws_u32[(lri | 1usize) & 65535usize] = cid as u32
        ws_u32[(36864usize + trail_sz) & 65535usize] = uip_lit
        trail_sz = trail_sz + 1usize
      }
    } else {
      if confl_since_restart >= restart_limit {
        restarts = restarts + 1u64
        confl_since_restart = 0u32
        luby_idx = luby_idx + 1u32
        restart_limit = luby_seq(luby_idx) * 64u32
        if dlevel > 0u32 {
          let target_sz: usize = ws_u32[38912usize] as usize
          hsz = backjump_to(ws_u32, ws_u8, ws_u64, trail_sz, target_sz, hsz)
          trail_sz = target_sz
          qhead = target_sz
          dlevel = 0u32
        }
      }

      let mut next_v: u32 = NONE32
      while hsz > 0usize {
        let top: u32 = ws_u32[32768usize]
        ws_u32[(34816usize + ((top as usize) & 2047usize)) & 65535usize] = NONE32
        hsz = hsz - 1usize
        if hsz > 0usize {
          let last: u32 = ws_u32[(32768usize + hsz) & 65535usize]
          ws_u32[32768usize] = last
          ws_u32[(34816usize + ((last as usize) & 2047usize)) & 65535usize] = 0u32
          heap_sift_down(ws_u32, ws_u64, hsz, 0usize)
        }
        if ws_u8[((top << 1u32) as usize) & 4095usize] == VAL_UNDEF {
          next_v = top
          break
        }
      }
      if next_v == NONE32 {
        result = RES_SAT
        for v in 0usize..n_vars {
          model_out[v] = ws_u8[(v << 1usize) & 4095usize]
        }
        break
      }
      decisions = decisions + 1u64
      ws_u32[(38912usize + (dlevel as usize)) & 65535usize] = trail_sz as u32
      dlevel = dlevel + 1u32
      let nvu: usize = (next_v as usize) & 2047usize
      let dec_lit: u32 = if ws_u8[(4096usize + nvu) & 16383usize] != 0u8 { next_v << 1u32 } else { (next_v << 1u32) | 1u32 }
      ws_u8[(dec_lit as usize) & 4095usize] = VAL_TRUE
      ws_u8[((dec_lit ^ 1u32) as usize) & 4095usize] = VAL_FALSE
      let lri: usize = (28672usize + (nvu << 1usize)) & 65535usize
      ws_u32[lri] = dlevel
      ws_u32[(lri | 1usize) & 65535usize] = NONE32
      ws_u32[(36864usize + trail_sz) & 65535usize] = dec_lit
      trail_sz = trail_sz + 1usize
    }
  }

  stats_out[0usize] = result as u64
  stats_out[1usize] = propagations
  stats_out[2usize] = conflicts
  stats_out[3usize] = decisions
  stats_out[4usize] = learnt_cnt
  stats_out[5usize] = restarts
  stats_out[6usize] = minimized_lits
  stats_out[7usize] = p_steps as u64
  stats_out[8usize] = p_lits_len as u64
  let acopy: usize = if act_out.len < n_vars { act_out.len } else { n_vars }
  for v in 0usize..acopy { act_out[v] = ws_u64[v & 2047usize] }
  SAT_OK
}

fn cdcl_solve(
  n_vars: usize, orig_clauses: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  model_out: &mut [u8],
  record_proof: bool,
  proof_off: &mut [u32], proof_len: &mut [u32], proof_lits: &mut [u32],
  stats_out: &mut [u64],
  act_out: &mut [u64]
) -> i32 {
  if n_vars == 0usize || n_vars > MAX_VARS || orig_clauses > 4096usize || stats_out.len() < 9usize {
    return ERR_CAPACITY
  }
  region sr {
    let mut ws_u32 = alloc<u32>(65536usize) in sr
    let mut ws_lits = alloc<u32>(32768usize) in sr
    let mut ws_u8 = alloc<u8>(16384usize) in sr
    let mut ws_u64 = alloc<u64>(2048usize) in sr
    cdcl_solve_ws(
      n_vars, orig_clauses, orig_off, orig_len, orig_lits, model_out,
      record_proof, proof_off, proof_len, proof_lits, stats_out, act_out,
      ws_u32, ws_lits, ws_u8, ws_u64
    )
  }
}

// ============================================================================
// 6. DRAT Proof Serializer, Parser & Independent RUP Proof Checker
// ============================================================================

fn serialize_drat_proof(
  p_steps: usize,
  proof_off: &[u32], proof_len: &[u32], proof_lits: &[u32],
  out: &mut [u8]
) -> usize {
  let mut p: usize = 0usize
  for si in 0usize..p_steps {
    let off: usize = proof_off[si] as usize
    let ln: usize = proof_len[si] as usize
    for j in 0usize..ln {
      p = append_i64_dec(out, p, dimacs_int_from_lit(proof_lits[off + j]))
      p = append_str(out, p, " ")
    }
    p = append_str(out, p, "0\n")
  }
  p
}

// Strict DRAT parser: supports addition steps and 'd' deletion steps.
// p_is_del[si] = 1 for deletion, 0 for addition.
// meta[0] = n_steps, meta[1] = lits_len
fn parse_drat_proof(
  buf: &[u8], blen: usize, n_vars: usize,
  p_off: &mut [u32], p_len: &mut [u32], p_is_del: &mut [u8], p_lits: &mut [u32],
  meta: &mut [usize]
) -> i32 {
  region _dr {
    let mut pos = alloc<usize>(1usize) in _dr
    let mut tok = alloc<i64>(1usize) in _dr
    pos[0usize] = 0usize
    let mut n_steps: usize = 0usize
    let mut lits_len: usize = 0usize

    while pos[0usize] < blen {
      while pos[0usize] < blen && is_ws(buf[pos[0usize]]) { pos[0usize] = pos[0usize] + 1usize }
      if pos[0usize] >= blen { break }
      let mut is_del: u8 = 0u8
      if buf[pos[0usize]] == 100u8 {
        // 'd' deletion step
        is_del = 1u8
        pos[0usize] = pos[0usize] + 1usize
        if pos[0usize] >= blen || !is_ws(buf[pos[0usize]]) { return ERR_BAD_PROOF }
      } else if buf[pos[0usize]] == 99u8 {
        // 'c' comment line
        while pos[0usize] < blen && buf[pos[0usize]] != 10u8 { pos[0usize] = pos[0usize] + 1usize }
        continue
      }
      let cur_start: usize = lits_len
      let mut closed: bool = false
      while pos[0usize] < blen {
        while pos[0usize] < blen && is_ws(buf[pos[0usize]]) { pos[0usize] = pos[0usize] + 1usize }
        if pos[0usize] >= blen { break }
        if !scan_i64_token(buf, blen, pos, tok) { return ERR_BAD_PROOF }
        let v: i64 = tok[0usize]
        if v == 0i64 {
          if n_steps >= MAX_PROOF_STEPS || n_steps >= p_off.len { return ERR_CAPACITY }
          p_off[n_steps] = cur_start as u32
          p_len[n_steps] = (lits_len - cur_start) as u32
          p_is_del[n_steps] = is_del
          n_steps = n_steps + 1usize
          closed = true
          break
        } else {
          let av: i64 = if v < 0i64 { 0i64 - v } else { v }
          if av < 1i64 || (av as usize) > n_vars { return ERR_VAR_OOB }
          if lits_len >= MAX_PROOF_LITS || lits_len >= p_lits.len { return ERR_CAPACITY }
          p_lits[lits_len] = dimacs_lit_from_int(v)
          lits_len = lits_len + 1usize
        }
      }
      if !closed { return ERR_NO_ZERO }
    }
    if n_steps == 0usize { return ERR_BAD_PROOF }
    meta[0usize] = n_steps
    meta[1usize] = lits_len
    SAT_OK
  }
}

// Independent RUP (Reverse Unit Propagation) Proof Verifier
// Checks every DRAT addition step by assuming its negation and deriving a
// unit-propagation conflict from active clauses, ending in the empty clause.
fn rup_bcp(
  ws_u32: &mut [u32], ws_lits: &mut [u32], ws_u8: &mut [u8],
  tq: &mut [usize], check_del: bool
) -> bool
  requires ws_u32.len() >= 65536usize && ws_lits.len() >= 32768usize && ws_u8.len() >= 16384usize && tq.len() >= 2usize
{
  let mut qhead: usize = tq[0usize]
  let mut trail_sz: usize = tq[1usize]
  let mut conflict: bool = false
  while qhead < trail_sz && !conflict {
    let p_lit: u32 = ws_u32[(36864usize + qhead) & 65535usize]
    qhead = qhead + 1usize
    let p_head_idx: usize = (24576usize + (p_lit as usize)) & 65535usize
    let false_lit: u32 = p_lit ^ 1u32
    let mut prev_wn: u32 = NONE32
    let mut wn: u32 = ws_u32[p_head_idx]
    while wn != NONE32 {
      let wi: usize = (8192usize + ((wn as usize) << 1usize)) & 65535usize
      let next_wn: u32 = ws_u32[wi]
      let blk_raw: u32 = ws_u32[(wi | 1usize) & 65535usize]
      let cid: usize = (wn >> 1u32) as usize
      if check_del && ws_u8[(8192usize + cid) & 16383usize] == 0u8 { prev_wn = wn; wn = next_wn; continue }
      let blk: u32 = blk_raw & 4095u32
      let bvv: u8 = ws_u8[(blk as usize) & 4095usize]
      if bvv == VAL_TRUE {
        prev_wn = wn; wn = next_wn; continue
      }
      if blk_raw >= 4096u32 {
        prev_wn = wn
        wn = next_wn
        if bvv == VAL_FALSE {
          conflict = true
          break
        } else {
          ws_u8[(blk as usize) & 4095usize] = VAL_TRUE
          ws_u8[((blk ^ 1u32) as usize) & 4095usize] = VAL_FALSE
          ws_u32[(36864usize + trail_sz) & 65535usize] = blk
          trail_sz = trail_sz + 1usize
          continue
        }
      }
      let cl_i: usize = (cid << 1usize) & 65535usize
      let off: usize = ws_u32[cl_i] as usize
      let ln: usize = ws_u32[(cl_i | 1usize) & 65535usize] as usize
      let o0: usize = off & 32767usize
      let o1: usize = (off + 1usize) & 32767usize
      if ws_lits[o0] == false_lit {
        ws_lits[o0] = ws_lits[o1]
        ws_lits[o1] = false_lit
      }
      let first: u32 = ws_lits[o0]
      let mut fev: u8 = bvv
      if first != blk {
        ws_u32[(wi | 1usize) & 65535usize] = first
        fev = ws_u8[(first as usize) & 4095usize]
        if fev == VAL_TRUE { prev_wn = wn; wn = next_wn; continue }
      }
      let mut found_k: usize = 0usize
      let mut k: usize = 2usize
      while k < ln {
        let kl: u32 = ws_lits[(off + k) & 32767usize]
        if ws_u8[(kl as usize) & 4095usize] != VAL_FALSE {
          found_k = k; break
        }
        k = k + 1usize
      }
      if found_k >= 2usize {
        let ok: usize = (off + found_k) & 32767usize
        let new_lit: u32 = ws_lits[ok]
        ws_lits[o1] = new_lit
        ws_lits[ok] = false_lit
        if prev_wn == NONE32 { ws_u32[p_head_idx] = next_wn } else { ws_u32[(8192usize + ((prev_wn as usize) << 1usize)) & 65535usize] = next_wn }
        let nlist: usize = (24576usize + ((new_lit ^ 1u32) as usize)) & 65535usize
        ws_u32[wi] = ws_u32[nlist]
        ws_u32[nlist] = wn
        wn = next_wn
      } else {
        prev_wn = wn
        wn = next_wn
        if fev == VAL_FALSE {
          conflict = true
          break
        } else {
          ws_u8[(first as usize) & 4095usize] = VAL_TRUE
          ws_u8[((first ^ 1u32) as usize) & 4095usize] = VAL_FALSE
          ws_u32[(36864usize + trail_sz) & 65535usize] = first
          trail_sz = trail_sz + 1usize
        }
      }
    }
  }
  tq[0usize] = qhead
  tq[1usize] = trail_sz
  conflict
}

fn swap_lit_pairs(m: u64) -> u64 {
  ((m & 6148914691236517205u64) << 1u64) | ((m & 12297829382473034410u64) >> 1u64)
}

fn ctz64(x: u64) -> usize {
  let mut v: u64 = x
  let mut n: usize = 0usize
  if (v & 4294967295u64) == 0u64 { n = n + 32usize; v = v >> 32u64 }
  if (v & 65535u64) == 0u64 { n = n + 16usize; v = v >> 16u64 }
  if (v & 255u64) == 0u64 { n = n + 8usize; v = v >> 8u64 }
  if (v & 15u64) == 0u64 { n = n + 4usize; v = v >> 4u64 }
  if (v & 3u64) == 0u64 { n = n + 2usize; v = v >> 2u64 }
  if (v & 1u64) == 0u64 { n = n + 1usize }
  n
}

// Exact bit-parallel RUP verifier for any formula with n_vars <= 32 (<= 64 literals).
// Returns SAT_OK / ERR_BAD_PROOF, or 1 to fall back to general 2WL verifier (deletions or >1984 nb clauses).
fn rup_bcp_bit64(ws_u64: &[u64], n_nb: usize, tf_out: &mut [u64]) -> bool
  requires ws_u64.len() >= 2048usize && tf_out.len() >= 2usize
{
  let mut t_mask: u64 = tf_out[0usize]
  let mut f_mask: u64 = tf_out[1usize]
  let mut done: u64 = 0u64
  while true {
    let mut pend: u64 = t_mask & (done ^ 18446744073709551615u64)
    while pend != 0u64 {
      let lsb: u64 = pend & (0u64 - pend)
      let p_lit: usize = ctz64(lsb)
      pend = pend ^ lsb
      done = done | lsb
      let imp: u64 = ws_u64[p_lit & 63usize]
      if (imp & f_mask) != 0u64 { return true }
      let add_t: u64 = imp & (t_mask ^ 18446744073709551615u64)
      if add_t != 0u64 {
        t_mask = t_mask | add_t
        f_mask = f_mask | swap_lit_pairs(add_t)
        pend = pend | add_t
      }
    }
    let mut added_nb: bool = false
    let mut ci: usize = n_nb
    while ci > 0usize {
      ci = ci - 1usize
      let cm: u64 = ws_u64[(64usize + ci) & 2047usize]
      if (cm & t_mask) == 0u64 {
        let rem: u64 = cm & (f_mask ^ 18446744073709551615u64)
        if rem == 0u64 { return true }
        if (rem & (rem - 1u64)) == 0u64 {
          t_mask = t_mask | rem
          f_mask = f_mask | swap_lit_pairs(rem)
          added_nb = true
        }
      }
    }
    if !added_nb { break }
  }
  tf_out[0usize] = t_mask
  tf_out[1usize] = f_mask
  false
}

fn verify_rup_proof_bit64(
  n_vars: usize, orig_clauses: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  p_steps: usize,
  p_off: &[u32], p_len: &[u32], p_is_del: &[u8], p_lits: &[u32],
  ws_u64: &mut [u64]
) -> i32
  requires ws_u64.len() >= 2048usize
{
  if n_vars == 0usize || n_vars > 32usize || p_steps == 0usize { return 1i32 }
  for si in 0usize..p_steps {
    if p_is_del[si] != 0u8 { return 1i32 }
  }
  let n_lits: usize = n_vars * 2usize
  for l in 0usize..n_lits { ws_u64[l & 63usize] = 0u64 }
  let mut t_mask: u64 = 0u64
  let mut f_mask: u64 = 0u64
  let mut n_nb: usize = 0usize
  let mut root_conflict: bool = false

  for ci in 0usize..orig_clauses {
    let o: usize = orig_off[ci] as usize
    let ln: usize = orig_len[ci] as usize
    let mut cm: u64 = 0u64
    let mut is_taut: bool = false
    for j in 0usize..ln {
      let lit: u32 = orig_lits[o + j]
      let bit: u64 = 1u64 << ((lit & 63u32) as u64)
      let nbit: u64 = 1u64 << (((lit ^ 1u32) & 63u32) as u64)
      if (cm & nbit) != 0u64 { is_taut = true; break }
      cm = cm | bit
    }
    if is_taut { continue }
    if cm == 0u64 {
      root_conflict = true
    } else if (cm & (cm - 1u64)) == 0u64 {
      if (cm & f_mask) != 0u64 { root_conflict = true }
      else {
        t_mask = t_mask | cm
        f_mask = f_mask | swap_lit_pairs(cm)
      }
    } else {
      let c2: u64 = cm & (cm - 1u64)
      if (c2 & (c2 - 1u64)) == 0u64 {
        let l0_bit: u64 = cm & (0u64 - cm)
        let l1_bit: u64 = c2
        let l0: usize = ctz64(l0_bit)
        let l1: usize = ctz64(l1_bit)
        ws_u64[(l0 ^ 1usize) & 63usize] = ws_u64[(l0 ^ 1usize) & 63usize] | l1_bit
        ws_u64[(l1 ^ 1usize) & 63usize] = ws_u64[(l1 ^ 1usize) & 63usize] | l0_bit
      } else {
        if n_nb >= 1984usize { return 1i32 }
        ws_u64[(64usize + n_nb) & 2047usize] = cm
        n_nb = n_nb + 1usize
      }
    }
  }

  region br {
    let mut tf = alloc<u64>(2usize) in br
    if !root_conflict {
      tf[0usize] = t_mask
      tf[1usize] = f_mask
      root_conflict = rup_bcp_bit64(ws_u64, n_nb, tf)
      t_mask = tf[0usize]
      f_mask = tf[1usize]
    }
    let mut derived_empty: bool = false
    for si in 0usize..p_steps {
      let po: usize = p_off[si] as usize
      let pln: usize = p_len[si] as usize
      if pln == 0usize {
        if root_conflict { derived_empty = true; break }
        return ERR_BAD_PROOF
      }
      if !root_conflict {
        let mut cm: u64 = 0u64
        for j in 0usize..pln {
          cm = cm | (1u64 << ((p_lits[po + j] & 63u32) as u64))
        }
        let neg_cm: u64 = swap_lit_pairs(cm)
        let mut rup_ok: bool = (neg_cm & f_mask) != 0u64
        if !rup_ok {
          tf[0usize] = t_mask | neg_cm
          tf[1usize] = f_mask | cm
          rup_ok = rup_bcp_bit64(ws_u64, n_nb, tf)
        }
        if !rup_ok { return ERR_BAD_PROOF }

        if (cm & (cm - 1u64)) == 0u64 {
          if (cm & f_mask) != 0u64 {
            root_conflict = true
          } else if (cm & t_mask) == 0u64 {
            t_mask = t_mask | cm
            f_mask = f_mask | neg_cm
            tf[0usize] = t_mask
            tf[1usize] = f_mask
            root_conflict = rup_bcp_bit64(ws_u64, n_nb, tf)
            t_mask = tf[0usize]
            f_mask = tf[1usize]
          }
        } else {
          let c2: u64 = cm & (cm - 1u64)
          if (c2 & (c2 - 1u64)) == 0u64 {
            let l0_bit: u64 = cm & (0u64 - cm)
            let l1_bit: u64 = c2
            let l0: usize = ctz64(l0_bit)
            let l1: usize = ctz64(l1_bit)
            ws_u64[(l0 ^ 1usize) & 63usize] = ws_u64[(l0 ^ 1usize) & 63usize] | l1_bit
            ws_u64[(l1 ^ 1usize) & 63usize] = ws_u64[(l1 ^ 1usize) & 63usize] | l0_bit
          } else {
            if n_nb >= 1984usize { return 1i32 }
            ws_u64[(64usize + n_nb) & 2047usize] = cm
            n_nb = n_nb + 1usize
          }
        }
      }
    }
    if !derived_empty { return ERR_BAD_PROOF }
    SAT_OK
  }
}

fn verify_rup_proof_ws(
  n_vars: usize, orig_clauses: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  p_steps: usize,
  p_off: &[u32], p_len: &[u32], p_is_del: &[u8], p_lits: &[u32],
  ws_u32: &mut [u32], ws_lits: &mut [u32], ws_u8: &mut [u8], tq: &mut [usize]
) -> i32
  requires ws_u32.len() >= 65536usize && ws_lits.len() >= 32768usize && ws_u8.len() >= 16384usize && tq.len() >= 2usize
{
  if n_vars == 0usize || n_vars > MAX_VARS || p_steps == 0usize { return ERR_BAD_PROOF }
  let need_c: usize = orig_clauses + p_steps + 4usize
  if need_c > 4096usize { return ERR_CAPACITY }
  let n_lits: usize = n_vars * 2usize
  for l in 0usize..n_lits {
    ws_u32[(24576usize + l) & 65535usize] = NONE32
    ws_u8[l & 4095usize] = VAL_UNDEF
  }
  let mut trail_sz: usize = 0usize
  let mut n_clauses: usize = 0usize
  let mut arena_len: usize = 0usize
  let mut root_conflict: bool = false

  for ci in 0usize..orig_clauses {
    let o: usize = orig_off[ci] as usize
    let ln: usize = orig_len[ci] as usize
    let mut tlen: usize = 0usize
    let mut is_taut: bool = false
    for j in 0usize..ln {
      let lit: u32 = orig_lits[o + j]
      let mut dup: bool = false
      for k in 0usize..tlen {
        let tk: u32 = ws_u32[(47104usize + k) & 65535usize]
        if tk == lit { dup = true; break }
        if tk == (lit ^ 1u32) { is_taut = true; break }
      }
      if is_taut { break }
      if !dup { ws_u32[(47104usize + tlen) & 65535usize] = lit; tlen = tlen + 1usize }
    }
    if is_taut { continue }
    if tlen == 0usize {
      root_conflict = true
    } else if tlen == 1usize {
      let u: u32 = ws_u32[47104usize]
      let uev: u8 = ws_u8[(u as usize) & 4095usize]
      if uev == VAL_FALSE { root_conflict = true }
      else if uev == VAL_UNDEF {
        ws_u8[(u as usize) & 4095usize] = VAL_TRUE
        ws_u8[((u ^ 1u32) as usize) & 4095usize] = VAL_FALSE
        ws_u32[(36864usize + trail_sz) & 65535usize] = u
        trail_sz = trail_sz + 1usize
      }
    } else {
      if arena_len + tlen > 32768usize { return ERR_CAPACITY }
      let cid: usize = n_clauses
      let cl_i: usize = (cid << 1usize) & 65535usize
      ws_u32[cl_i] = arena_len as u32
      ws_u32[(cl_i | 1usize) & 65535usize] = tlen as u32
      ws_u8[(8192usize + cid) & 16383usize] = 1u8
      for k in 0usize..tlen { ws_lits[(arena_len + k) & 32767usize] = ws_u32[(47104usize + k) & 65535usize] }
      arena_len = arena_len + tlen
      n_clauses = n_clauses + 1usize
      let l0: u32 = ws_u32[47104usize]
      let l1: u32 = ws_u32[47105usize]
      attach_pair(ws_u32, cid, l0, l1, tlen == 2usize)
    }
  }

  if !root_conflict {
    tq[0usize] = 0usize
    tq[1usize] = trail_sz
    root_conflict = rup_bcp(ws_u32, ws_lits, ws_u8, tq, false)
    trail_sz = tq[1usize]
  }

  let mut any_del: bool = false
  let mut derived_empty: bool = false
  for si in 0usize..p_steps {
    let po: usize = p_off[si] as usize
    let pln: usize = p_len[si] as usize
    if p_is_del[si] != 0u8 {
      any_del = true
      for ci in 0usize..n_clauses {
        let cl_i: usize = (ci << 1usize) & 65535usize
        if ws_u8[(8192usize + ci) & 16383usize] == 0u8 || (ws_u32[(cl_i | 1usize) & 65535usize] as usize) != pln { continue }
        let co: usize = ws_u32[cl_i] as usize
        let mut all_match: bool = true
        for j in 0usize..pln {
          let target: u32 = p_lits[po + j]
          let mut found: bool = false
          for k in 0usize..pln {
            if ws_lits[(co + k) & 32767usize] == target { found = true; break }
          }
          if !found { all_match = false; break }
        }
        if all_match { ws_u8[(8192usize + ci) & 16383usize] = 0u8; break }
      }
      continue
    }

    if pln == 0usize {
      if root_conflict { derived_empty = true; break }
      return ERR_BAD_PROOF
    }

    if !root_conflict {
      let saved_trail: usize = trail_sz
      let mut rup_ok: bool = false
      for j in 0usize..pln {
        let neg_lit: u32 = p_lits[po + j] ^ 1u32
        let nev: u8 = ws_u8[(neg_lit as usize) & 4095usize]
        if nev == VAL_FALSE {
          rup_ok = true
          break
        } else if nev == VAL_UNDEF {
          ws_u8[(neg_lit as usize) & 4095usize] = VAL_TRUE
          ws_u8[((neg_lit ^ 1u32) as usize) & 4095usize] = VAL_FALSE
          ws_u32[(36864usize + trail_sz) & 65535usize] = neg_lit
          trail_sz = trail_sz + 1usize
        }
      }
      if !rup_ok {
        tq[0usize] = saved_trail
        tq[1usize] = trail_sz
        rup_ok = rup_bcp(ws_u32, ws_lits, ws_u8, tq, any_del)
        trail_sz = tq[1usize]
      }
      while trail_sz > saved_trail {
        trail_sz = trail_sz - 1usize
        let u: u32 = ws_u32[(36864usize + trail_sz) & 65535usize]
        ws_u8[(u as usize) & 4095usize] = VAL_UNDEF
        ws_u8[((u ^ 1u32) as usize) & 4095usize] = VAL_UNDEF
      }
      if !rup_ok { return ERR_BAD_PROOF }

      if pln == 1usize {
        let u: u32 = p_lits[po]
        let uev: u8 = ws_u8[(u as usize) & 4095usize]
        if uev == VAL_FALSE {
          root_conflict = true
        } else if uev == VAL_UNDEF {
          ws_u8[(u as usize) & 4095usize] = VAL_TRUE
          ws_u8[((u ^ 1u32) as usize) & 4095usize] = VAL_FALSE
          ws_u32[(36864usize + trail_sz) & 65535usize] = u
          tq[0usize] = trail_sz
          trail_sz = trail_sz + 1usize
          tq[1usize] = trail_sz
          root_conflict = rup_bcp(ws_u32, ws_lits, ws_u8, tq, any_del)
          trail_sz = tq[1usize]
        }
      } else {
        if arena_len + pln > 32768usize { return ERR_CAPACITY }
        let cid: usize = n_clauses
        let cl_i: usize = (cid << 1usize) & 65535usize
        ws_u32[cl_i] = arena_len as u32
        ws_u32[(cl_i | 1usize) & 65535usize] = pln as u32
        ws_u8[(8192usize + cid) & 16383usize] = 1u8
        for k in 0usize..pln { ws_lits[(arena_len + k) & 32767usize] = p_lits[po + k] }
        arena_len = arena_len + pln
        n_clauses = n_clauses + 1usize
        let l0: u32 = p_lits[po]
        let l1: u32 = p_lits[po + 1usize]
        attach_pair(ws_u32, cid, l0, l1, pln == 2usize)
      }
    }
  }

  if !derived_empty { return ERR_BAD_PROOF }
  SAT_OK
}

fn verify_rup_proof(
  n_vars: usize, orig_clauses: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  p_steps: usize,
  p_off: &[u32], p_len: &[u32], p_is_del: &[u8], p_lits: &[u32]
) -> i32 {
  if n_vars == 0usize || n_vars > MAX_VARS || p_steps == 0usize { return ERR_BAD_PROOF }
  region vr {
    let mut ws_u32 = alloc<u32>(65536usize) in vr
    let mut ws_lits = alloc<u32>(32768usize) in vr
    let mut ws_u8 = alloc<u8>(16384usize) in vr
    let mut tq = alloc<usize>(2usize) in vr
    verify_rup_proof_ws(
      n_vars, orig_clauses, orig_off, orig_len, orig_lits,
      p_steps, p_off, p_len, p_is_del, p_lits,
      ws_u32, ws_lits, ws_u8, tq
    )
  }
}

// ============================================================================
// 7. Exact SAT Model Verifier & Serializer
// ============================================================================

fn verify_model_array(
  n_vars: usize, n_clauses: usize,
  cl_off: &[u32], cl_len: &[u32], cl_lits: &[u32],
  model: &[u8]
) -> i32 {
  if model.len < n_vars { return ERR_BAD_MODEL }
  for v in 0usize..n_vars {
    if model[v] != VAL_TRUE && model[v] != VAL_FALSE { return ERR_BAD_MODEL }
  }
  for ci in 0usize..n_clauses {
    let off: usize = cl_off[ci] as usize
    let ln: usize = cl_len[ci] as usize
    let mut sat: bool = false
    for j in 0usize..ln {
      if lit_eval(model, cl_lits[off + j]) == VAL_TRUE {
        sat = true
        break
      }
    }
    if !sat { return ERR_BAD_MODEL }
  }
  SAT_OK
}

fn parse_and_verify_model_text(
  buf: &[u8], blen: usize,
  n_vars: usize, n_clauses: usize,
  cl_off: &[u32], cl_len: &[u32], cl_lits: &[u32]
) -> i32 {
  region _mr {
    let mut model = alloc<u8>(n_vars) in _mr
    for v in 0usize..n_vars { model[v] = VAL_UNDEF }
    let mut pos = alloc<usize>(1usize) in _mr
    let mut tok = alloc<i64>(1usize) in _mr
    pos[0usize] = 0usize
    let mut got_zero: bool = false

    while pos[0usize] < blen {
      while pos[0usize] < blen && is_ws(buf[pos[0usize]]) { pos[0usize] = pos[0usize] + 1usize }
      if pos[0usize] >= blen { break }
      let c: u8 = buf[pos[0usize]]
      if c == 99u8 || c == 115u8 {
        while pos[0usize] < blen && buf[pos[0usize]] != 10u8 { pos[0usize] = pos[0usize] + 1usize }
        continue
      }
      if c == 118u8 {
        pos[0usize] = pos[0usize] + 1usize
        if pos[0usize] < blen && !is_ws(buf[pos[0usize]]) { return ERR_BAD_MODEL }
        continue
      }
      if !scan_i64_token(buf, blen, pos, tok) { return ERR_BAD_MODEL }
      let x: i64 = tok[0usize]
      if x == 0i64 {
        got_zero = true
        break
      }
      let ax: i64 = if x < 0i64 { 0i64 - x } else { x }
      if ax < 1i64 || (ax as usize) > n_vars { return ERR_VAR_OOB }
      let v: usize = (ax - 1i64) as usize
      let nv: u8 = if x > 0i64 { VAL_TRUE } else { VAL_FALSE }
      if model[v] != VAL_UNDEF && model[v] != nv { return ERR_BAD_MODEL }
      model[v] = nv
    }
    if !got_zero { return ERR_NO_ZERO }
    verify_model_array(n_vars, n_clauses, cl_off, cl_len, cl_lits, model)
  }
}

fn serialize_model(n_vars: usize, model: &[u8], out: &mut [u8]) -> usize {
  let mut p: usize = append_str(out, 0usize, "s SATISFIABLE\nv ")
  for v in 0usize..n_vars {
    let val_i: i64 = if model[v] == VAL_TRUE { (v as i64) + 1i64 } else { 0i64 - ((v as i64) + 1i64) }
    p = append_i64_dec(out, p, val_i)
    p = append_str(out, p, " ")
  }
  p = append_str(out, p, "0\n")
  p
}

// ============================================================================
// 8. Structured & Phase-Transition SAT Instance Generators
// ============================================================================

fn add_clause2(
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  nc: &mut [usize], al: &mut [usize], l0: u32, l1: u32
) -> () {
  let c: usize = nc[0usize]
  let a: usize = al[0usize]
  cl_off[c] = a as u32
  cl_len[c] = 2u32
  cl_lits[a] = l0
  cl_lits[a + 1usize] = l1
  nc[0usize] = c + 1usize
  al[0usize] = a + 2usize
}

// Pigeonhole Principle PHP(pigeons, holes): UNSAT when pigeons > holes
fn gen_php(
  pigeons: usize, holes: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize]
) -> () {
  region _gr {
    let mut nc = alloc<usize>(1usize) in _gr; nc[0usize] = 0usize
    let mut al = alloc<usize>(1usize) in _gr; al[0usize] = 0usize
    // At-least-one hole per pigeon
    for i in 0usize..pigeons {
      let c: usize = nc[0usize]
      let a: usize = al[0usize]
      cl_off[c] = a as u32
      cl_len[c] = holes as u32
      for j in 0usize..holes {
        let v: u32 = (i * holes + j) as u32
        cl_lits[a + j] = v << 1u32
      }
      nc[0usize] = c + 1usize
      al[0usize] = a + holes
    }
    // At-most-one pigeon per hole
    for j in 0usize..holes {
      for i1 in 0usize..pigeons {
        let mut i2: usize = i1 + 1usize
        while i2 < pigeons {
          let v1: u32 = (i1 * holes + j) as u32
          let v2: u32 = (i2 * holes + j) as u32
          add_clause2(cl_off, cl_len, cl_lits, nc, al, (v1 << 1u32) | 1u32, (v2 << 1u32) | 1u32)
          i2 = i2 + 1usize
        }
      }
    }
    meta[0usize] = pigeons * holes
    meta[1usize] = nc[0usize]
    meta[2usize] = al[0usize]
  }
}

// N-Queens CNF: SAT for N >= 4
fn gen_nqueens(
  n: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize]
) -> () {
  region _gr {
    let mut nc = alloc<usize>(1usize) in _gr; nc[0usize] = 0usize
    let mut al = alloc<usize>(1usize) in _gr; al[0usize] = 0usize
    // At-least-one queen per row
    for r in 0usize..n {
      let c: usize = nc[0usize]
      let a: usize = al[0usize]
      cl_off[c] = a as u32
      cl_len[c] = n as u32
      for col in 0usize..n {
        cl_lits[a + col] = ((r * n + col) as u32) << 1u32
      }
      nc[0usize] = c + 1usize
      al[0usize] = a + n
    }
    // At-most-one per row
    for r in 0usize..n {
      for c1 in 0usize..n {
        let mut c2: usize = c1 + 1usize
        while c2 < n {
          add_clause2(cl_off, cl_len, cl_lits, nc, al, (((r * n + c1) as u32) << 1u32) | 1u32, (((r * n + c2) as u32) << 1u32) | 1u32)
          c2 = c2 + 1usize
        }
      }
    }
    // At-most-one per column
    for col in 0usize..n {
      for r1 in 0usize..n {
        let mut r2: usize = r1 + 1usize
        while r2 < n {
          add_clause2(cl_off, cl_len, cl_lits, nc, al, (((r1 * n + col) as u32) << 1u32) | 1u32, (((r2 * n + col) as u32) << 1u32) | 1u32)
          r2 = r2 + 1usize
        }
      }
    }
    // At-most-one per diagonal
    for r1 in 0usize..n {
      for c1 in 0usize..n {
        let mut r2: usize = r1 + 1usize
        while r2 < n {
          let dr: usize = r2 - r1
          if c1 + dr < n {
            let c2: usize = c1 + dr
            add_clause2(cl_off, cl_len, cl_lits, nc, al, (((r1 * n + c1) as u32) << 1u32) | 1u32, (((r2 * n + c2) as u32) << 1u32) | 1u32)
          }
          if c1 >= dr {
            let c2: usize = c1 - dr
            add_clause2(cl_off, cl_len, cl_lits, nc, al, (((r1 * n + c1) as u32) << 1u32) | 1u32, (((r2 * n + c2) as u32) << 1u32) | 1u32)
          }
          r2 = r2 + 1usize
        }
      }
    }
    meta[0usize] = n * n
    meta[1usize] = nc[0usize]
    meta[2usize] = al[0usize]
  }
}

// Petersen graph (10 vertices, 15 edges) K-coloring: SAT for K=3, UNSAT for K=2
fn gen_petersen_color(
  k_colors: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize]
) -> () {
  let eu = [0usize,1usize,2usize,3usize,4usize, 5usize,5usize,6usize,6usize,7usize, 0usize,1usize,2usize,3usize,4usize]
  let ev = [1usize,2usize,3usize,4usize,0usize, 7usize,8usize,8usize,9usize,9usize, 5usize,6usize,7usize,8usize,9usize]
  let nv: usize = 10usize
  region _gr {
    let mut nc = alloc<usize>(1usize) in _gr; nc[0usize] = 0usize
    let mut al = alloc<usize>(1usize) in _gr; al[0usize] = 0usize
    for v in 0usize..nv {
      let c: usize = nc[0usize]
      let a: usize = al[0usize]
      cl_off[c] = a as u32
      cl_len[c] = k_colors as u32
      for col in 0usize..k_colors {
        cl_lits[a + col] = ((v * k_colors + col) as u32) << 1u32
      }
      nc[0usize] = c + 1usize
      al[0usize] = a + k_colors
      for c1 in 0usize..k_colors {
        let mut c2: usize = c1 + 1usize
        while c2 < k_colors {
          add_clause2(cl_off, cl_len, cl_lits, nc, al, (((v * k_colors + c1) as u32) << 1u32) | 1u32, (((v * k_colors + c2) as u32) << 1u32) | 1u32)
          c2 = c2 + 1usize
        }
      }
    }
    for e in 0usize..15usize {
      let u: usize = eu[e]
      let v: usize = ev[e]
      for col in 0usize..k_colors {
        add_clause2(cl_off, cl_len, cl_lits, nc, al, (((u * k_colors + col) as u32) << 1u32) | 1u32, (((v * k_colors + col) as u32) << 1u32) | 1u32)
      }
    }
    meta[0usize] = nv * k_colors
    meta[1usize] = nc[0usize]
    meta[2usize] = al[0usize]
  }
}

// Deterministic xorshift64* random 3-SAT generator (phase transition m/n ~ 4.26)
fn rng_next(st: &mut [u64]) -> u64 {
  let mut x: u64 = st[0usize]
  x = x ^ (x >> 12u64)
  x = x ^ (x << 25u64)
  x = x ^ (x >> 27u64)
  st[0usize] = x
  wrapping_mul(x, 2685821657736338717u64)
}

fn gen_rand_3sat(
  n_vars: usize, n_clauses: usize, seed: u64,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize]
) -> () {
  region _gr {
    let mut st = alloc<u64>(1usize) in _gr
    st[0usize] = if seed == 0u64 { 1u64 } else { seed }
    let mut al: usize = 0usize
    for ci in 0usize..n_clauses {
      let v0: usize = (rng_next(st) % (n_vars as u64)) as usize
      let mut v1: usize = (rng_next(st) % (n_vars as u64)) as usize
      while v1 == v0 { v1 = (v1 + 1usize) % n_vars }
      let mut v2: usize = (rng_next(st) % (n_vars as u64)) as usize
      while v2 == v0 || v2 == v1 { v2 = (v2 + 1usize) % n_vars }
      let s0: u32 = (rng_next(st) & 1u64) as u32
      let s1: u32 = (rng_next(st) & 1u64) as u32
      let s2: u32 = (rng_next(st) & 1u64) as u32
      cl_off[ci] = al as u32
      cl_len[ci] = 3u32
      cl_lits[al] = ((v0 as u32) << 1u32) | s0
      cl_lits[al + 1usize] = ((v1 as u32) << 1u32) | s1
      cl_lits[al + 2usize] = ((v2 as u32) << 1u32) | s2
      al = al + 3usize
    }
    meta[0usize] = n_vars
    meta[1usize] = n_clauses
    meta[2usize] = al
  }
}

// ============================================================================
// 9. 16-Case Self-Test Suite (Exact 3-Way Parity + Fail-Closed Checks)
// ============================================================================

fn run_selftest(out_digest: &mut [u64]) -> i32 {
  region sr {
    let mut cl_off = alloc<u32>(4096usize) in sr
    let mut cl_len = alloc<u32>(4096usize) in sr
    let mut cl_lits = alloc<u32>(32768usize) in sr
    let mut meta = alloc<usize>(3usize) in sr
    let mut model = alloc<u8>(MAX_VARS) in sr
    let mut p_off = alloc<u32>(MAX_PROOF_STEPS) in sr
    let mut p_len = alloc<u32>(MAX_PROOF_STEPS) in sr
    let mut p_del = alloc<u8>(MAX_PROOF_STEPS) in sr
    let mut p_lits = alloc<u32>(MAX_PROOF_LITS) in sr
    let mut stats = alloc<u64>(9usize) in sr
    let mut act = alloc<u64>(64usize) in sr
    let mut txt = alloc<u8>(65536usize) in sr
    let mut ptxt = alloc<u8>(131072usize) in sr
    let mut pmeta = alloc<usize>(2usize) in sr

    let mut passed: i32 = 0i32
    let mut mask: u64 = 0u64
    let mut h: u64 = FNV_OFFSET

    // 1. PHP(4,3) UNSAT + DRAT/RUP proof verification
    gen_php(4usize, 3usize, cl_off, cl_len, cl_lits, meta)
    let rc1: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, true, p_off, p_len, p_lits, stats, act)
    for i in 0usize..(stats[7usize] as usize) { p_del[i] = 0u8 }
    let vr1: i32 = verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, stats[7usize] as usize, p_off, p_len, p_del, p_lits)
    if rc1 == SAT_OK && stats[0usize] == (RES_UNSAT as u64) && vr1 == SAT_OK { passed = passed + 1i32; mask = mask | 1u64 }
    h = fnv1a_u64(h, stats[0usize]); h = fnv1a_u64(h, stats[2usize]); h = fnv1a_u64(h, stats[7usize])

    // 2. PHP(5,4) UNSAT + DIMACS roundtrip + DRAT text roundtrip + RUP verify
    gen_php(5usize, 4usize, cl_off, cl_len, cl_lits, meta)
    let cnf_len: usize = serialize_dimacs_cnf(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, txt)
    let prc2: i32 = parse_dimacs_cnf(txt, cnf_len, cl_off, cl_len, cl_lits, meta)
    let rc2: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, true, p_off, p_len, p_lits, stats, act)
    let drat_len: usize = serialize_drat_proof(stats[7usize] as usize, p_off, p_len, p_lits, ptxt)
    let drc2: i32 = parse_drat_proof(ptxt, drat_len, meta[0usize], p_off, p_len, p_del, p_lits, pmeta)
    let vr2: i32 = verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, pmeta[0usize], p_off, p_len, p_del, p_lits)
    if prc2 == SAT_OK && rc2 == SAT_OK && stats[0usize] == (RES_UNSAT as u64) && drc2 == SAT_OK && vr2 == SAT_OK {
      passed = passed + 1i32; mask = mask | 2u64
    }
    h = fnv1a_u64(h, cnf_len as u64); h = fnv1a_u64(h, drat_len as u64); h = fnv1a_u64(h, stats[2usize])

    // 3. PHP(6,5) UNSAT + RUP proof verification
    gen_php(6usize, 5usize, cl_off, cl_len, cl_lits, meta)
    let rc3: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, true, p_off, p_len, p_lits, stats, act)
    for i in 0usize..(stats[7usize] as usize) { p_del[i] = 0u8 }
    let vr3: i32 = verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, stats[7usize] as usize, p_off, p_len, p_del, p_lits)
    if rc3 == SAT_OK && stats[0usize] == (RES_UNSAT as u64) && vr3 == SAT_OK && stats[2usize] > 10u64 {
      passed = passed + 1i32; mask = mask | 4u64
    }
    h = fnv1a_u64(h, stats[1usize]); h = fnv1a_u64(h, stats[2usize]); h = fnv1a_u64(h, stats[6usize])

    // 4. 4-Queens SAT + exact model verification
    gen_nqueens(4usize, cl_off, cl_len, cl_lits, meta)
    let rc4: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, false, p_off, p_len, p_lits, stats, act)
    let mv4: i32 = verify_model_array(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model)
    if rc4 == SAT_OK && stats[0usize] == (RES_SAT as u64) && mv4 == SAT_OK { passed = passed + 1i32; mask = mask | 8u64 }
    let nv4: usize = meta[0usize]
    if model.len() >= nv4 { h = fnv1a_slice(h, model, nv4) }

    // 5. 8-Queens SAT + model text roundtrip verification
    gen_nqueens(8usize, cl_off, cl_len, cl_lits, meta)
    let rc5: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, false, p_off, p_len, p_lits, stats, act)
    let mlen5: usize = serialize_model(meta[0usize], model, txt)
    let mv5: i32 = parse_and_verify_model_text(txt, mlen5, meta[0usize], meta[1usize], cl_off, cl_len, cl_lits)
    if rc5 == SAT_OK && stats[0usize] == (RES_SAT as u64) && mv5 == SAT_OK { passed = passed + 1i32; mask = mask | 16u64 }
    let nv5: usize = meta[0usize]
    if model.len() >= nv5 { h = fnv1a_slice(h, model, nv5) }

    // 6. 12-Queens SAT + exact model verification
    gen_nqueens(12usize, cl_off, cl_len, cl_lits, meta)
    let rc6: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, false, p_off, p_len, p_lits, stats, act)
    let mv6: i32 = verify_model_array(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model)
    if rc6 == SAT_OK && stats[0usize] == (RES_SAT as u64) && mv6 == SAT_OK { passed = passed + 1i32; mask = mask | 32u64 }
    let nv6: usize = meta[0usize]
    if model.len() >= nv6 { h = fnv1a_slice(h, model, nv6) }

    // 7. Petersen Graph 3-Coloring SAT + model verification
    gen_petersen_color(3usize, cl_off, cl_len, cl_lits, meta)
    let rc7: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, false, p_off, p_len, p_lits, stats, act)
    let mv7: i32 = verify_model_array(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model)
    if rc7 == SAT_OK && stats[0usize] == (RES_SAT as u64) && mv7 == SAT_OK { passed = passed + 1i32; mask = mask | 64u64 }
    let nv7: usize = meta[0usize]
    if model.len() >= nv7 { h = fnv1a_slice(h, model, nv7) }

    // 8. Petersen Graph 2-Coloring UNSAT + RUP proof verification
    gen_petersen_color(2usize, cl_off, cl_len, cl_lits, meta)
    let rc8: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, true, p_off, p_len, p_lits, stats, act)
    for i in 0usize..(stats[7usize] as usize) { p_del[i] = 0u8 }
    let vr8: i32 = verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, stats[7usize] as usize, p_off, p_len, p_del, p_lits)
    if rc8 == SAT_OK && stats[0usize] == (RES_UNSAT as u64) && vr8 == SAT_OK { passed = passed + 1i32; mask = mask | 128u64 }
    h = fnv1a_u64(h, stats[2usize]); h = fnv1a_u64(h, stats[7usize])

    // 9. Random 3-SAT Phase Transition Batch (20 instances at n=45, m=192): every SAT verified & every UNSAT RUP-verified
    let mut pt_ok: bool = true
    let mut pt_sat: u64 = 0u64
    let mut pt_unsat: u64 = 0u64
    for s in 0usize..20usize {
      gen_rand_3sat(45usize, 192usize, 7001u64 + (s as u64) * 97u64, cl_off, cl_len, cl_lits, meta)
      let rc: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, true, p_off, p_len, p_lits, stats, act)
      if rc != SAT_OK { pt_ok = false; break }
      if stats[0usize] == (RES_SAT as u64) {
        if verify_model_array(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model) != SAT_OK { pt_ok = false; break }
        pt_sat = pt_sat + 1u64
      } else if stats[0usize] == (RES_UNSAT as u64) {
        for i in 0usize..(stats[7usize] as usize) { p_del[i] = 0u8 }
        if verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, stats[7usize] as usize, p_off, p_len, p_del, p_lits) != SAT_OK {
          pt_ok = false; break
        }
        pt_unsat = pt_unsat + 1u64
      } else {
        pt_ok = false; break
      }
      h = fnv1a_u64(h, stats[0usize]); h = fnv1a_u64(h, stats[2usize])
    }
    if pt_ok && pt_sat > 0u64 && pt_unsat > 0u64 { passed = passed + 1i32; mask = mask | 256u64 }

    // 10. Luby sequence exact check (1,1,2,1,1,2,4,1,1,2,1,1,2,4,8)
    let luby_exp = [1u32,1u32,2u32,1u32,1u32,2u32,4u32,1u32,1u32,2u32,1u32,1u32,2u32,4u32,8u32]
    let mut lok: bool = true
    for i in 0usize..15usize {
      if luby_seq((i + 1usize) as u32) != luby_exp[i] { lok = false }
    }
    if lok { passed = passed + 1i32; mask = mask | 512u64 }
    h = fnv1a_u64(h, 10u64)

    // 11. Invalid DIMACS header -> ERR_DIMACS_HDR
    let b11: usize = append_str(txt, 0usize, "p sat 3 2\n1 2 0\n-1 3 0\n")
    if parse_dimacs_cnf(txt, b11, cl_off, cl_len, cl_lits, meta) == ERR_DIMACS_HDR { passed = passed + 1i32; mask = mask | 1024u64 }
    h = fnv1a_u64(h, 11u64)

    // 12. Out-of-bounds variable -> ERR_VAR_OOB
    let b12: usize = append_str(txt, 0usize, "p cnf 3 1\n1 4 0\n")
    if parse_dimacs_cnf(txt, b12, cl_off, cl_len, cl_lits, meta) == ERR_VAR_OOB { passed = passed + 1i32; mask = mask | 2048u64 }
    h = fnv1a_u64(h, 12u64)

    // 13. Missing trailing 0 -> ERR_NO_ZERO
    let b13: usize = append_str(txt, 0usize, "p cnf 3 2\n1 2 0\n-2 3\n")
    if parse_dimacs_cnf(txt, b13, cl_off, cl_len, cl_lits, meta) == ERR_NO_ZERO { passed = passed + 1i32; mask = mask | 4096u64 }
    h = fnv1a_u64(h, 13u64)

    // 14. Bad DRAT proof step (non-RUP forged clause) -> ERR_BAD_PROOF
    gen_php(4usize, 3usize, cl_off, cl_len, cl_lits, meta)
    let bad_drat: usize = append_str(ptxt, 0usize, "1 0\n0\n")
    let dp14: i32 = parse_drat_proof(ptxt, bad_drat, meta[0usize], p_off, p_len, p_del, p_lits, pmeta)
    let vr14: i32 = verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, pmeta[0usize], p_off, p_len, p_del, p_lits)
    if dp14 == SAT_OK && vr14 == ERR_BAD_PROOF { passed = passed + 1i32; mask = mask | 8192u64 }
    h = fnv1a_u64(h, 14u64)

    // 15. Forged SAT model (violates clause) -> ERR_BAD_MODEL
    gen_nqueens(4usize, cl_off, cl_len, cl_lits, meta)
    for v in 0usize..meta[0usize] { model[v] = VAL_FALSE }
    if verify_model_array(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model) == ERR_BAD_MODEL {
      passed = passed + 1i32; mask = mask | 16384u64
    }
    h = fnv1a_u64(h, 15u64)

    // 16. DRAT proof missing empty clause terminator -> ERR_BAD_PROOF
    let no_empty: usize = append_str(ptxt, 0usize, "1 2 3 0\n")
    let dp16: i32 = parse_drat_proof(ptxt, no_empty, 12usize, p_off, p_len, p_del, p_lits, pmeta)
    gen_php(4usize, 3usize, cl_off, cl_len, cl_lits, meta)
    let vr16: i32 = verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, pmeta[0usize], p_off, p_len, p_del, p_lits)
    if dp16 == SAT_OK && vr16 == ERR_BAD_PROOF { passed = passed + 1i32; mask = mask | 32768u64 }
    h = fnv1a_u64(h, 16u64)

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 10. Parallel Multi-Instance Portfolio Benchmark (par for 15c)
// ============================================================================

fn run_bench_shard_ws(
  shard_idx: usize, i0: usize, i1: usize,
  res_out: &mut [u64],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], model: &mut [u8],
  p_off: &mut [u32], p_len: &mut [u32], p_del: &mut [u8], p_lits: &mut [u32],
  stats: &mut [u64], act: &mut [u64],
  ws_u32: &mut [u32], ws_lits: &mut [u32], ws_u8: &mut [u8], ws_u64: &mut [u64], r_tq: &mut [usize]
) -> ()
  requires ws_u32.len() >= 65536usize && ws_lits.len() >= 32768usize && ws_u8.len() >= 16384usize && ws_u64.len() >= 2048usize && r_tq.len() >= 2usize && meta.len() >= 3usize && stats.len() >= 9usize && res_out.len() >= 5usize
{
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, shard_idx as u64)
  let mut s_cnt: u64 = 0u64
  let mut u_cnt: u64 = 0u64
  let mut props: u64 = 0u64
  let mut confl: u64 = 0u64

  let mut idx: usize = i0
  while idx < i1 {
    let kind: usize = idx % 6usize
    if kind == 0usize {
      gen_php(6usize, 5usize, cl_off, cl_len, cl_lits, meta)
    } else if kind == 1usize {
      gen_nqueens(10usize, cl_off, cl_len, cl_lits, meta)
    } else if kind == 2usize {
      gen_rand_3sat(50usize, 213usize, 10001u64 + (idx as u64) * 131u64, cl_off, cl_len, cl_lits, meta)
    } else if kind == 3usize {
      gen_rand_3sat(54usize, 230usize, 20003u64 + (idx as u64) * 137u64, cl_off, cl_len, cl_lits, meta)
    } else if kind == 4usize {
      if (idx / 6usize) % 2usize == 0usize {
        gen_petersen_color(3usize, cl_off, cl_len, cl_lits, meta)
      } else {
        gen_petersen_color(2usize, cl_off, cl_len, cl_lits, meta)
      }
    } else {
      gen_rand_3sat(58usize, 247usize, 30011u64 + (idx as u64) * 149u64, cl_off, cl_len, cl_lits, meta)
    }

    let do_proof: bool = kind == 0usize || kind == 4usize
    let rc: i32 = cdcl_solve_ws(
      meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model,
      do_proof, p_off, p_len, p_lits, stats, act,
      ws_u32, ws_lits, ws_u8, ws_u64
    )
    let mut vrc: i32 = SAT_OK
    if rc == SAT_OK && stats[0usize] == (RES_SAT as u64) {
      s_cnt = s_cnt + 1u64
      vrc = verify_model_array(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model)
    } else if rc == SAT_OK && stats[0usize] == (RES_UNSAT as u64) {
      u_cnt = u_cnt + 1u64
      if do_proof {
        for k in 0usize..(stats[7usize] as usize) { p_del[k] = 0u8 }
        if meta[0usize] <= 32usize {
          vrc = verify_rup_proof_bit64(
            meta[0usize], meta[1usize], cl_off, cl_len, cl_lits,
            stats[7usize] as usize, p_off, p_len, p_del, p_lits,
            ws_u64
          )
          if vrc == 1i32 {
            vrc = verify_rup_proof_ws(
              meta[0usize], meta[1usize], cl_off, cl_len, cl_lits,
              stats[7usize] as usize, p_off, p_len, p_del, p_lits,
              ws_u32, ws_lits, ws_u8, r_tq
            )
          }
        } else {
          vrc = verify_rup_proof_ws(
            meta[0usize], meta[1usize], cl_off, cl_len, cl_lits,
            stats[7usize] as usize, p_off, p_len, p_del, p_lits,
            ws_u32, ws_lits, ws_u8, r_tq
          )
        }
      }
    } else {
      vrc = ERR_BAD_PROOF
    }
    props = props + stats[1usize]
    confl = confl + stats[2usize]
    h = fnv1a_u64(h, idx as u64)
    h = fnv1a_u64(h, stats[0usize])
    h = fnv1a_u64(h, stats[1usize])
    h = fnv1a_u64(h, stats[2usize])
    h = fnv1a_u64(h, vrc as u64)
    idx = idx + 1usize
  }

  res_out[0usize] = if h == 0u64 { 1u64 } else { h }
  res_out[1usize] = s_cnt
  res_out[2usize] = u_cnt
  res_out[3usize] = props
  res_out[4usize] = confl
}

#tile(60)
fn run_bench_par(
  n_inst: usize, n_shards: usize,
  s_dig: &mut [u64], s_sat: &mut [u64], s_unsat: &mut [u64],
  s_props: &mut [u64], s_confl: &mut [u64]
) -> ()
  requires s_dig.len() >= n_shards && s_sat.len() >= n_shards && s_unsat.len() >= n_shards && s_props.len() >= n_shards && s_confl.len() >= n_shards
{
  let total_slots: usize = if n_shards >= 64usize { n_shards } else { 64usize }
  par for s in 0usize..total_slots {
    if s < n_shards {
      region pr {
        let mut r = alloc<u64>(5usize) in pr
        let mut cl_off = alloc<u32>(2048usize) in pr
        let mut cl_len = alloc<u32>(2048usize) in pr
        let mut cl_lits = alloc<u32>(8192usize) in pr
        let mut meta = alloc<usize>(3usize) in pr
        let mut model = alloc<u8>(128usize) in pr
        let mut p_off = alloc<u32>(1024usize) in pr
        let mut p_len = alloc<u32>(1024usize) in pr
        let mut p_del = alloc<u8>(1024usize) in pr
        let mut p_lits = alloc<u32>(8192usize) in pr
        let mut stats = alloc<u64>(9usize) in pr
        let mut act = alloc<u64>(1usize) in pr
        let mut ws_u32 = alloc<u32>(65536usize) in pr
        let mut ws_lits = alloc<u32>(32768usize) in pr
        let mut ws_u8 = alloc<u8>(16384usize) in pr
        let mut ws_u64 = alloc<u64>(2048usize) in pr
        let mut r_tq = alloc<usize>(2usize) in pr

        let i0: usize = (s * n_inst) / n_shards
        let i1: usize = ((s + 1usize) * n_inst) / n_shards
        run_bench_shard_ws(
          s, i0, i1, r,
          cl_off, cl_len, cl_lits, meta, model, p_off, p_len, p_del, p_lits, stats, act,
          ws_u32, ws_lits, ws_u8, ws_u64, r_tq
        )
        s_dig[s] = r[0usize]
        s_sat[s] = r[1usize]
        s_unsat[s] = r[2usize]
        s_props[s] = r[3usize]
        s_confl[s] = r[4usize]
      }
    }
  }
}

// ============================================================================
// 11. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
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
  let mut li: u32 = 28u32
  let mut base: usize = 258usize
  let mut eb: u32 = 0u32
  if mlen < 11usize {
    li = (mlen - 3usize) as u32
    base = mlen
  } else {
    if mlen < 258usize {
      li = 8u32
      base = 11usize
      eb = 1u32
      while eb < 5u32 && base + (4usize << (eb as usize)) <= mlen {
        base = base + (4usize << (eb as usize))
        li = li + 4u32
        eb = eb + 1u32
      }
      let off: usize = (mlen - base) >> (eb as usize)
      li = li + (off as u32)
      base = base + (off << (eb as usize))
    }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + li)
  if eb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - base) as u32, eb) }

  let mut di: u32 = 0u32
  let mut dbase: usize = dist
  let mut deb: u32 = 0u32
  if dist <= 4usize {
    di = (dist - 1usize) as u32
  } else {
    di = 4u32
    dbase = 5usize
    deb = 1u32
    while deb < 13u32 && dbase + (2usize << (deb as usize)) <= dist {
      dbase = dbase + (2usize << (deb as usize))
      di = di + 2u32
      deb = deb + 1u32
    }
    let off: usize = (dist - dbase) >> (deb as usize)
    di = di + (off as u32)
    dbase = dbase + (off << (deb as usize))
  }
  bw_put_msb(out, pos, acc, nbits, di, 5u32)
  if deb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dbase) as u32, deb) }
}

fn crc32_ieee_range(buf: &[u8], start: usize, len: usize) -> u32 {
  if start > buf.len() || len > buf.len() - start { return 0u32 }
  let s: &[u8] = &buf[start..(start + len)]
  if s.len() >= len { crc32_ieee_slice(s, len) } else { 0u32 }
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

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, x1: i64, y1: i64, thick: usize, col: u32) -> () {
  let dx: i64 = x1 - x0
  let dy: i64 = y1 - y0
  let adx: i64 = if dx < 0i64 { 0i64 - dx } else { dx }
  let ady: i64 = if dy < 0i64 { 0i64 - dy } else { dy }
  let steps: i64 = if adx > ady { adx } else { ady }
  if steps == 0i64 { return }
  let mut i: i64 = 0i64
  while i <= steps {
    let x: i64 = x0 + (dx * i) / steps
    let y: i64 = y0 + (dy * i) / steps
    if x >= 0i64 && y >= 0i64 {
      fill_rect(rgba, w, h, x as usize, y as usize, thick, thick, col)
    }
    i = i + 1i64
  }
}

fn draw_arrow_right(rgba: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, y: usize, col: u32) -> () {
  if x1 <= x0 + 6usize { return }
  fill_rect(rgba, w, h, x0, y - 1usize, x1 - x0 - 4usize, 3usize, col)
  fill_rect(rgba, w, h, x1 - 6usize, y - 5usize, 2usize, 11usize, col)
  fill_rect(rgba, w, h, x1 - 4usize, y - 3usize, 2usize, 7usize, col)
  fill_rect(rgba, w, h, x1 - 2usize, y - 1usize, 2usize, 3usize, col)
}

fn glyph_row(c: u8, row: usize) -> u8 {
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  let keys: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_:=./()><,+|~&@#"
  let mut idx: usize = 0usize
  let mut found: bool = false
  while idx < 53usize {
    if str_byte(keys, idx) == ch { found = true; break }
    idx = idx + 1usize
  }
  if !found || row >= 7usize { return 0u8 }
  let g = [
    14u8,17u8,17u8,31u8,17u8,17u8,17u8,
    30u8,17u8,17u8,30u8,17u8,17u8,30u8,
    14u8,17u8,16u8,16u8,16u8,17u8,14u8,
    28u8,18u8,17u8,17u8,17u8,18u8,28u8,
    31u8,16u8,16u8,30u8,16u8,16u8,31u8,
    31u8,16u8,16u8,30u8,16u8,16u8,16u8,
    14u8,17u8,16u8,23u8,17u8,17u8,14u8,
    17u8,17u8,17u8,31u8,17u8,17u8,17u8,
    14u8,4u8,4u8,4u8,4u8,4u8,14u8,
    7u8,2u8,2u8,2u8,18u8,18u8,12u8,
    17u8,18u8,20u8,24u8,20u8,18u8,17u8,
    16u8,16u8,16u8,16u8,16u8,16u8,31u8,
    17u8,27u8,21u8,21u8,17u8,17u8,17u8,
    17u8,25u8,21u8,19u8,17u8,17u8,17u8,
    14u8,17u8,17u8,17u8,17u8,17u8,14u8,
    30u8,17u8,17u8,30u8,16u8,16u8,16u8,
    14u8,17u8,17u8,17u8,21u8,18u8,13u8,
    30u8,17u8,17u8,30u8,20u8,18u8,17u8,
    15u8,16u8,16u8,14u8,1u8,1u8,30u8,
    31u8,4u8,4u8,4u8,4u8,4u8,4u8,
    17u8,17u8,17u8,17u8,17u8,17u8,14u8,
    17u8,17u8,17u8,17u8,17u8,10u8,4u8,
    17u8,17u8,17u8,21u8,21u8,27u8,17u8,
    17u8,17u8,10u8,4u8,10u8,17u8,17u8,
    17u8,17u8,10u8,4u8,4u8,4u8,4u8,
    31u8,1u8,2u8,4u8,8u8,16u8,31u8,
    14u8,17u8,19u8,21u8,25u8,17u8,14u8,
    4u8,12u8,4u8,4u8,4u8,4u8,14u8,
    14u8,17u8,1u8,6u8,8u8,16u8,31u8,
    30u8,1u8,1u8,14u8,1u8,1u8,30u8,
    2u8,6u8,10u8,18u8,31u8,2u8,2u8,
    31u8,16u8,30u8,1u8,1u8,17u8,14u8,
    14u8,16u8,30u8,17u8,17u8,17u8,14u8,
    31u8,1u8,2u8,4u8,8u8,8u8,8u8,
    14u8,17u8,17u8,14u8,17u8,17u8,14u8,
    14u8,17u8,17u8,15u8,1u8,1u8,14u8,
    0u8,0u8,0u8,31u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,31u8,
    0u8,4u8,4u8,0u8,4u8,4u8,0u8,
    0u8,0u8,31u8,0u8,31u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,12u8,12u8,
    1u8,2u8,2u8,4u8,8u8,8u8,16u8,
    2u8,4u8,8u8,8u8,8u8,4u8,2u8,
    8u8,4u8,2u8,2u8,2u8,4u8,8u8,
    16u8,8u8,4u8,2u8,4u8,8u8,16u8,
    2u8,4u8,8u8,16u8,8u8,4u8,2u8,
    0u8,0u8,0u8,0u8,4u8,4u8,8u8,
    0u8,4u8,4u8,31u8,4u8,4u8,0u8,
    4u8,4u8,4u8,4u8,4u8,4u8,4u8,
    0u8,0u8,10u8,21u8,0u8,0u8,0u8,
    12u8,18u8,20u8,8u8,21u8,18u8,13u8,
    14u8,17u8,23u8,21u8,23u8,16u8,14u8,
    10u8,10u8,31u8,10u8,31u8,10u8,10u8
  ]
  g[idx * 7usize + row]
}

fn draw_text_buf(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: &[u8], slen: usize, col: u32) -> () {
  let mut x: usize = x0
  for i in 0usize..slen {
    let c: u8 = s[i]
    for r in 0usize..7usize {
      let bits: u8 = glyph_row(c, r)
      for b in 0usize..5usize {
        if ((bits >> ((4usize - b) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, x + b * scale, y0 + r * scale, scale, scale, col)
        }
      }
    }
    x = x + 6usize * scale
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, col: u32) -> () {
  let n: usize = s.len()
  let mut x: usize = x0
  for i in 0usize..n {
    let c: u8 = str_byte(s, i)
    for r in 0usize..7usize {
      let bits: u8 = glyph_row(c, r)
      for b in 0usize..5usize {
        if ((bits >> ((4usize - b) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, x + b * scale, y0 + r * scale, scale, scale, col)
        }
      }
    }
    x = x + 6usize * scale
  }
}

fn render_cdcl_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    // Run live PHP(6,5) CDCL solve to populate real VSIDS activities & stats
    let mut cl_off = alloc<u32>(1024usize) in pr
    let mut cl_len = alloc<u32>(1024usize) in pr
    let mut cl_lits = alloc<u32>(8192usize) in pr
    let mut meta = alloc<usize>(3usize) in pr
    let mut model = alloc<u8>(64usize) in pr
    let mut p_off = alloc<u32>(MAX_PROOF_STEPS) in pr
    let mut p_len = alloc<u32>(MAX_PROOF_STEPS) in pr
    let mut p_lits = alloc<u32>(MAX_PROOF_LITS) in pr
    let mut stats = alloc<u64>(9usize) in pr
    let mut act = alloc<u64>(32usize) in pr
    gen_php(6usize, 5usize, cl_off, cl_len, cl_lits, meta)
    let _rc: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, true, p_off, p_len, p_lits, stats, act)

    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Deep Phase Quantum background (#070913)
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)

    // Subtle grid lines
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Panel/banner background boxes
    let bx_a = [24usize,1296usize,24usize,44usize,900usize,24usize,44usize,900usize]
    let by_a = [18usize,34usize,112usize,444usize,112usize,556usize,688usize,556usize]
    let bw_a = [1552usize,260usize,856usize,816usize,676usize,856usize,816usize,676usize]
    let bh_a = [76usize,44usize,424usize,74usize,424usize,324usize,174usize,324usize]
    let bf_a = [0x0d1328u32,0x161233u32,0x0c1122u32,0x091020u32,0x0c1122u32,0x0c1122u32,0x091020u32,0x0c1122u32]
    let br_a = [0x38bdf8u32,0x7c3aedu32,0x2563ebu32,0x22d3eeu32,0x7c3aedu32,0x22d3eeu32,0x2563ebu32,0xa855f7u32]
    for bi in 0usize..8usize {
      draw_box(rgba, w, h, bx_a[bi], by_a[bi], bw_a[bi], bh_a[bi], 2usize, bf_a[bi], br_a[bi])
    }
    fill_rect(rgba, w, h, 24usize, 18usize, 8usize, 76usize, 0x22d3eeu32)

    // Panel/banner labels
    let tx_a = [48usize,48usize,1316usize,44usize,44usize,558usize,418usize,774usize,60usize,60usize,920usize,920usize,936usize,44usize,60usize,60usize,920usize]
    let ty_a = [30usize,66usize,49usize,128usize,160usize,160usize,310usize,310usize,458usize,488usize,128usize,154usize,484usize,572usize,702usize,840usize,572usize]
    let ts_a = [3usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize,2usize]
    let tc_a = [0x38bdf8u32,0xa855f7u32,0x22d3eeu32,0x38bdf8u32,0x38bdf8u32,0xa855f7u32,0xe2e8f0u32,0xe2e8f0u32,0x22d3eeu32,0x94a3b8u32,0xa855f7u32,0x94a3b8u32,0x38bdf8u32,0x22d3eeu32,0x38bdf8u32,0x94a3b8u32,0xa855f7u32]
    let tt_a = [
      "PHASE_CDCL_SAT - 2WL / 1-UIP / DRAT PROOF ENGINE",
      "2-WATCHED LITERALS  |  1-UIP + MINIMIZATION  |  VSIDS + LUBY  |  VERIFIED RUP",
      "PURE PHASE ARM64",
      "IMPLICATION GRAPH & 1-UIP CONFLICT CUT (REASON vs CONFLICT SIDE)",
      "REASON SIDE (DL 1..3)",
      "CONFLICT SIDE (1-UIP CUT)",
      "1-UIP",
      "K=0",
      "1-UIP LEARNED CLAUSE: (~X6 v ~X4 v X5)  -> BACKJUMP TO DL 2",
      "RECURSIVE MINIMIZATION REMOVES REDUNDANT SUB-REASON LITERALS",
      "LIVE VSIDS ACTIVITY DISTRIBUTION (PHP 6,5 SOLVE)",
      "FIXED-POINT DECAY 1.053X | PHASE SAVING | BINARY HEAP",
      "VARS X1..X24  (CYAN=HOTTEST VSIDS HEAP TOP)",
      "CDCL SOLVER PIPELINE & LUBY RESTART SCHEDULE",
      "LUBY RESTART BUDGETS (BASE=64): 64, 64, 128, 64, 64, 128, 256, 512",
      "15-CORE PAR FOR PORTFOLIO SOLVING | DETERMINISTIC 6-MODE DIGEST",
      "FAIL-CLOSED MATRIX (RC=1, STDOUT=0 B)"
    ]
    for ti in 0usize..17usize {
      draw_text(rgba, w, h, tx_a[ti], ty_a[ti], ts_a[ti], tt_a[ti], tc_a[ti])
    }

    // Dashed vertical 1-UIP cut line at x=540
    for dy in 0usize..18usize {
      fill_rect(rgba, w, h, 538usize, 162usize + dy * 16usize, 4usize, 10usize, 0xa855f7u32)
    }

    // Edges (drawn behind nodes)
    let lx0 = [164i64,164i64,164i64,380i64,380i64,514i64,514i64,380i64,694i64,694i64]
    let ly0 = [224i64,304i64,384i64,224i64,304i64,304i64,304i64,224i64,234i64,366i64]
    let lx1 = [270i64,270i64,396i64,396i64,396i64,584i64,584i64,584i64,744i64,744i64]
    let ly1 = [224i64,304i64,304i64,304i64,304i64,234i64,366i64,234i64,304i64,304i64]
    let lt  = [3usize,3usize,3usize,3usize,3usize,3usize,3usize,2usize,3usize,3usize]
    let lc  = [0x2563ebu32,0x2563ebu32,0x7c3aedu32,0x38bdf8u32,0x38bdf8u32,0x22d3eeu32,0x22d3eeu32,0x7c3aedu32,0xa855f7u32,0xa855f7u32]
    for ei in 0usize..10usize {
      draw_line(rgba, w, h, lx0[ei], ly0[ei], lx1[ei], ly1[ei], lt[ei], lc[ei])
    }

    // Graph nodes (Decision, Implied, 1-UIP, Conflict-side, Conflict K)
    let nx = [48usize,48usize,48usize,266usize,266usize,396usize,582usize,582usize,742usize]
    let ny = [198usize,278usize,358usize,198usize,278usize,274usize,208usize,340usize,274usize]
    let nw = [118usize,118usize,118usize,116usize,116usize,122usize,114usize,114usize,118usize]
    let nh = [50usize,50usize,50usize,50usize,50usize,60usize,50usize,50usize,60usize]
    let nbw = [2usize,2usize,2usize,2usize,2usize,3usize,2usize,2usize,3usize]
    let nf = [0x101e3au32,0x101e3au32,0x181538u32,0x101e3au32,0x101e3au32,0x0d2b3eu32,0x24133du32,0x24133du32,0x32124cu32]
    let nbr = [0x2563ebu32,0x2563ebu32,0x7c3aedu32,0x38bdf8u32,0x38bdf8u32,0x22d3eeu32,0xa855f7u32,0xa855f7u32,0xa855f7u32]
    let nt = ["X1=T @1","X2=F @2","X3=T @3","X4=T @1","X5=F @2","X6=T @3","X7=T @3","X7=F @3","CONFLICT"]
    let ntc = [0xe2e8f0u32,0xe2e8f0u32,0xe2e8f0u32,0x38bdf8u32,0x38bdf8u32,0x22d3eeu32,0xe2e8f0u32,0xe2e8f0u32,0xa855f7u32]
    let ntx = [60usize,60usize,60usize,278usize,278usize,412usize,594usize,594usize,756usize]
    let nty = [215usize,295usize,375usize,215usize,295usize,286usize,225usize,357usize,286usize]
    for ni in 0usize..9usize {
      draw_box(rgba, w, h, nx[ni], ny[ni], nw[ni], nh[ni], nbw[ni], nf[ni], nbr[ni])
      draw_text(rgba, w, h, ntx[ni], nty[ni], 2usize, nt[ni], ntc[ni])
    }

    // Live VSIDS activity chart (Panel 2)
    let mut max_act: u64 = 1u64
    for v in 0usize..24usize {
      if act[v] > max_act { max_act = act[v] }
    }
    let chart_x: usize = 930usize
    let chart_y: usize = 468usize
    let chart_h: usize = 260usize
    fill_rect(rgba, w, h, chart_x, chart_y, 620usize, 2usize, 0x38bdf8u32)
    fill_rect(rgba, w, h, chart_x, chart_y - chart_h, 2usize, chart_h, 0x38bdf8u32)

    for v in 0usize..24usize {
      let bh: usize = ((act[v] * ((chart_h - 12usize) as u64)) / max_act) as usize
      let bar_h: usize = if bh < 6usize { 6usize } else { bh }
      let bx: usize = chart_x + 12usize + v * 25usize
      let by: usize = chart_y - bar_h
      let bcol: u32 = if bh > 170usize { 0x22d3eeu32 } else if bh > 100usize { 0x38bdf8u32 } else { 0x7c3aedu32 }
      fill_rect(rgba, w, h, bx, by, 18usize, bar_h, bcol)
      fill_rect(rgba, w, h, bx, by, 18usize, 3usize, 0xe2e8f0u32)
    }

    let mut sbuf = alloc<u8>(128usize) in pr
    let mut sp: usize = append_str(sbuf, 0usize, "PHP(6,5) UNSAT: CONFL=")
    sp = append_u64_dec(sbuf, sp, stats[2usize])
    sp = append_str(sbuf, sp, " PROPS=")
    sp = append_u64_dec(sbuf, sp, stats[1usize])
    sp = append_str(sbuf, sp, " DRAT=")
    sp = append_u64_dec(sbuf, sp, stats[7usize])
    draw_text_buf(rgba, w, h, 936usize, 508usize, 2usize, sbuf, sp, 0x22d3eeu32)

    // Pipeline boxes (Panel 3)
    let px = [44usize,252usize,466usize,680usize]
    let pw = [174usize,180usize,180usize,180usize]
    let pf = [0x101e3au32,0x0e2a3eu32,0x181538u32,0x24133du32]
    let pbr = [0x38bdf8u32,0x22d3eeu32,0x7c3aedu32,0xa855f7u32]
    let pt1 = ["DIMACS CNF","2WL + BLOCKER","1-UIP + MIN","DRAT -> RUP"]
    let pt2 = ["STRICT PARSE","FAST UNIT BCP","BACKJUMP","PROOF CHECK"]
    let ptc = [0x38bdf8u32,0x22d3eeu32,0xa855f7u32,0x22d3eeu32]
    for pi in 0usize..4usize {
      draw_box(rgba, w, h, px[pi], 608usize, pw[pi], 60usize, 2usize, pf[pi], pbr[pi])
      draw_text(rgba, w, h, px[pi] + 12usize, 620usize, 2usize, pt1[pi], ptc[pi])
      draw_text(rgba, w, h, px[pi] + 12usize, 644usize, 2usize, pt2[pi], 0xe2e8f0u32)
      if pi < 3usize {
        draw_arrow_right(rgba, w, h, px[pi] + pw[pi], px[pi] + pw[pi] + 32usize, 638usize, pbr[pi])
      }
    }

    // Luby restart bar chart (steps 1..15)
    let luby_vals = [1usize,1usize,2usize,1usize,1usize,2usize,4usize,1usize,1usize,2usize,1usize,1usize,2usize,4usize,8usize]
    for li in 0usize..15usize {
      let lv: usize = luby_vals[li]
      let lh: usize = lv * 12usize
      let lx: usize = 66usize + li * 51usize
      let ly: usize = 834usize - lh
      let lcol: u32 = if lv >= 8usize { 0x22d3eeu32 } else if lv >= 4usize { 0xa855f7u32 } else if lv >= 2usize { 0x38bdf8u32 } else { 0x2563ebu32 }
      fill_rect(rgba, w, h, lx, ly, 36usize, lh, lcol)
      fill_rect(rgba, w, h, lx, ly, 36usize, 3usize, 0xe2e8f0u32)
    }

    // fail-closed matrix (Panel 4)

    let gates = [
      "1. BAD DIMACS HDR   -> ERR_DIMACS_HDR",
      "2. VAR OUT-OF-BOUND -> ERR_VAR_OOB",
      "3. MISSING TRAILING -> ERR_NO_ZERO",
      "4. FORGED DRAT STEP -> ERR_BAD_PROOF",
      "5. FORGED SAT MODEL -> ERR_BAD_MODEL",
      "6. MISSING FILE/IO  -> ERR_IO",
      "7. BAD CLI FLAGS    -> RC=2 (STDERR ONLY)"
    ]
    for gi in 0usize..7usize {
      let gy: usize = 612usize + gi * 36usize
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
// 12. CLI Entrypoint (Zero Unsafe, Fail-Closed rc=1 / rc=2, NO_COLOR)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(1024usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_cdcl_sat - Pure-Phase CDCL SAT Solver & DRAT/RUP Verifier")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:\n  selftest [--no-color]\n  demo [--dump-cnf <p>] [--dump-proof <p>] [--no-color]\n  solve <cnf> [--proof <drat>] [--model <out>] [--no-color]\n  verify-proof <cnf> <drat> [--no-color]\n  verify-model <cnf> <model> [--no-color]\n  bench [--instances <N>] [--jobs <1|15>] [--no-color]\n  render-png <out.png> [--no-color]")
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
    let mut pbuf2 = alloc<u8>(1024usize) in mr
    let mut v = alloc<u64>(1usize) in mr

    if arg_is(1usize, "selftest") {
      for i in 2usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 16i32 {
        emit_err_msg(ERR_BAD_PROOF, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 16/16 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "demo") {
      let mut dump_cnf_i: usize = 0usize
      let mut dump_prf_i: usize = 0usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump-cnf") && i + 1usize < n_args { dump_cnf_i = i + 1usize; i = i + 2usize }
        else if arg_is(i, "--dump-proof") && i + 1usize < n_args { dump_prf_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
      }
      let mut cl_off = alloc<u32>(1024usize) in mr
      let mut cl_len = alloc<u32>(1024usize) in mr
      let mut cl_lits = alloc<u32>(8192usize) in mr
      let mut meta = alloc<usize>(3usize) in mr
      let mut model = alloc<u8>(64usize) in mr
      let mut p_off = alloc<u32>(MAX_PROOF_STEPS) in mr
      let mut p_len = alloc<u32>(MAX_PROOF_STEPS) in mr
      let mut p_del = alloc<u8>(MAX_PROOF_STEPS) in mr
      let mut p_lits = alloc<u32>(MAX_PROOF_LITS) in mr
      let mut stats = alloc<u64>(9usize) in mr
      let mut act = alloc<u64>(1usize) in mr
      let mut txt = alloc<u8>(65536usize) in mr
      let mut ptxt = alloc<u8>(131072usize) in mr

      gen_php(5usize, 4usize, cl_off, cl_len, cl_lits, meta)
      let cnf_len: usize = serialize_dimacs_cnf(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, txt)
      let rc: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, true, p_off, p_len, p_lits, stats, act)
      if rc != SAT_OK || stats[0usize] != (RES_UNSAT as u64) { emit_err_msg(ERR_BAD_PROOF, "demo solve failed"); return 1i32 }
      for k in 0usize..(stats[7usize] as usize) { p_del[k] = 0u8 }
      let vrc: i32 = verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, stats[7usize] as usize, p_off, p_len, p_del, p_lits)
      if vrc != SAT_OK { emit_err_msg(vrc, "demo RUP verify failed"); return 1i32 }
      let prf_len: usize = serialize_drat_proof(stats[7usize] as usize, p_off, p_len, p_lits, ptxt)

      if dump_cnf_i > 0usize {
        let pl: usize = arg_get(dump_cnf_i, pbuf)
        if !write_file_all(pbuf, pl, txt, cnf_len) { emit_err_msg(ERR_IO, "cannot write CNF"); return 1i32 }
      }
      if dump_prf_i > 0usize {
        let pl: usize = arg_get(dump_prf_i, pbuf)
        if !write_file_all(pbuf, pl, ptxt, prf_len) { emit_err_msg(ERR_IO, "cannot write DRAT"); return 1i32 }
      }
      let mut dh: u64 = if txt.len() >= cnf_len { fnv1a_slice(FNV_OFFSET, txt, cnf_len) } else { FNV_OFFSET }
      if ptxt.len() >= prf_len { dh = fnv1a_slice(dh, ptxt, prf_len) }
      let mut p: usize = append_str(ob, 0usize, "demo PASS php5x4=UNSAT rup=OK conflicts=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " props=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " drat_steps=")
      p = append_u64_dec(ob, p, stats[7usize])
      p = append_str(ob, p, " cnf_bytes=")
      p = append_u64_dec(ob, p, cnf_len as u64)
      p = append_str(ob, p, " drat_bytes=")
      p = append_u64_dec(ob, p, prf_len as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, dh)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "solve") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_CLI, "missing CNF path"); return 2i32 }
      let mut proof_i: usize = 0usize
      let mut model_i: usize = 0usize
      let mut i: usize = 3usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--proof") && i + 1usize < n_args { proof_i = i + 1usize; i = i + 2usize }
        else if arg_is(i, "--model") && i + 1usize < n_args { model_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      let mut raw = alloc<u8>(MAX_IO_BYTES) in mr
      let rsz: i64 = read_file_all(pbuf, pl, raw, MAX_IO_BYTES)
      if rsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read CNF"); return 1i32 }

      let mut cl_off = alloc<u32>(MAX_CLAUSES) in mr
      let mut cl_len = alloc<u32>(MAX_CLAUSES) in mr
      let mut cl_lits = alloc<u32>(MAX_ARENA) in mr
      let mut meta = alloc<usize>(3usize) in mr
      let prc: i32 = parse_dimacs_cnf(raw, rsz as usize, cl_off, cl_len, cl_lits, meta)
      if prc != SAT_OK { emit_err_msg(prc, "invalid DIMACS CNF"); return 1i32 }

      let mut model = alloc<u8>(MAX_VARS) in mr
      let mut p_off = alloc<u32>(MAX_PROOF_STEPS) in mr
      let mut p_len = alloc<u32>(MAX_PROOF_STEPS) in mr
      let mut p_del = alloc<u8>(MAX_PROOF_STEPS) in mr
      let mut p_lits = alloc<u32>(MAX_PROOF_LITS) in mr
      let mut stats = alloc<u64>(9usize) in mr
      let mut act = alloc<u64>(1usize) in mr

      let rc: i32 = cdcl_solve(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model, proof_i > 0usize, p_off, p_len, p_lits, stats, act)
      if rc != SAT_OK { emit_err_msg(rc, "solve failed"); return 1i32 }

      if stats[0usize] == (RES_SAT as u64) {
        let mrc: i32 = verify_model_array(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, model)
        if mrc != SAT_OK { emit_err_msg(mrc, "internal model check failed"); return 1i32 }
        if model_i > 0usize {
          let mut mtxt = alloc<u8>(65536usize) in mr
          let mlen: usize = serialize_model(meta[0usize], model, mtxt)
          let ml: usize = arg_get(model_i, pbuf2)
          if !write_file_all(pbuf2, ml, mtxt, mlen) { emit_err_msg(ERR_IO, "cannot write model"); return 1i32 }
        }
        let mut p: usize = append_str(ob, 0usize, "solve SAT vars=")
        p = append_u64_dec(ob, p, meta[0usize] as u64)
        p = append_str(ob, p, " clauses=")
        p = append_u64_dec(ob, p, meta[1usize] as u64)
        p = append_str(ob, p, " props=")
        p = append_u64_dec(ob, p, stats[1usize])
        p = append_str(ob, p, " conflicts=")
        p = append_u64_dec(ob, p, stats[2usize])
        emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
        return 0i32
      } else {
        if proof_i > 0usize {
          for k in 0usize..(stats[7usize] as usize) { p_del[k] = 0u8 }
          let vrc: i32 = verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, stats[7usize] as usize, p_off, p_len, p_del, p_lits)
          if vrc != SAT_OK { emit_err_msg(vrc, "internal RUP check failed"); return 1i32 }
          let mut ptxt = alloc<u8>(MAX_IO_BYTES) in mr
          let plen_out: usize = serialize_drat_proof(stats[7usize] as usize, p_off, p_len, p_lits, ptxt)
          let ml: usize = arg_get(proof_i, pbuf2)
          if !write_file_all(pbuf2, ml, ptxt, plen_out) { emit_err_msg(ERR_IO, "cannot write DRAT"); return 1i32 }
        }
        let mut p: usize = append_str(ob, 0usize, "solve UNSAT vars=")
        p = append_u64_dec(ob, p, meta[0usize] as u64)
        p = append_str(ob, p, " clauses=")
        p = append_u64_dec(ob, p, meta[1usize] as u64)
        p = append_str(ob, p, " props=")
        p = append_u64_dec(ob, p, stats[1usize])
        p = append_str(ob, p, " conflicts=")
        p = append_u64_dec(ob, p, stats[2usize])
        emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
        return 0i32
      }
    }

    if arg_is(1usize, "verify-proof") {
      if n_args < 4usize { emit_err_msg(ERR_BAD_CLI, "missing CNF or DRAT path"); return 2i32 }
      for i in 4usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
      }
      let pl1: usize = arg_get(2usize, pbuf)
      let pl2: usize = arg_get(3usize, pbuf2)
      let mut raw_cnf = alloc<u8>(MAX_IO_BYTES) in mr
      let mut raw_drat = alloc<u8>(MAX_IO_BYTES) in mr
      let sz1: i64 = read_file_all(pbuf, pl1, raw_cnf, MAX_IO_BYTES)
      if sz1 <= 0i64 { emit_err_msg(ERR_IO, "cannot read CNF"); return 1i32 }
      let sz2: i64 = read_file_all(pbuf2, pl2, raw_drat, MAX_IO_BYTES)
      if sz2 <= 0i64 { emit_err_msg(ERR_IO, "cannot read DRAT"); return 1i32 }

      let mut cl_off = alloc<u32>(MAX_CLAUSES) in mr
      let mut cl_len = alloc<u32>(MAX_CLAUSES) in mr
      let mut cl_lits = alloc<u32>(MAX_ARENA) in mr
      let mut meta = alloc<usize>(3usize) in mr
      let prc: i32 = parse_dimacs_cnf(raw_cnf, sz1 as usize, cl_off, cl_len, cl_lits, meta)
      if prc != SAT_OK { emit_err_msg(prc, "invalid DIMACS CNF"); return 1i32 }

      let mut p_off = alloc<u32>(MAX_PROOF_STEPS) in mr
      let mut p_len = alloc<u32>(MAX_PROOF_STEPS) in mr
      let mut p_del = alloc<u8>(MAX_PROOF_STEPS) in mr
      let mut p_lits = alloc<u32>(MAX_PROOF_LITS) in mr
      let mut pmeta = alloc<usize>(2usize) in mr
      let drc: i32 = parse_drat_proof(raw_drat, sz2 as usize, meta[0usize], p_off, p_len, p_del, p_lits, pmeta)
      if drc != SAT_OK { emit_err_msg(drc, "invalid DRAT proof"); return 1i32 }

      let vrc: i32 = verify_rup_proof(meta[0usize], meta[1usize], cl_off, cl_len, cl_lits, pmeta[0usize], p_off, p_len, p_del, p_lits)
      if vrc != SAT_OK { emit_err_msg(vrc, "RUP proof rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-proof OK vars=")
      p = append_u64_dec(ob, p, meta[0usize] as u64)
      p = append_str(ob, p, " clauses=")
      p = append_u64_dec(ob, p, meta[1usize] as u64)
      p = append_str(ob, p, " steps=")
      p = append_u64_dec(ob, p, pmeta[0usize] as u64)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "verify-model") {
      if n_args < 4usize { emit_err_msg(ERR_BAD_CLI, "missing CNF or model path"); return 2i32 }
      for i in 4usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
      }
      let pl1: usize = arg_get(2usize, pbuf)
      let pl2: usize = arg_get(3usize, pbuf2)
      let mut raw_cnf = alloc<u8>(MAX_IO_BYTES) in mr
      let mut raw_mod = alloc<u8>(MAX_IO_BYTES) in mr
      let sz1: i64 = read_file_all(pbuf, pl1, raw_cnf, MAX_IO_BYTES)
      if sz1 <= 0i64 { emit_err_msg(ERR_IO, "cannot read CNF"); return 1i32 }
      let sz2: i64 = read_file_all(pbuf2, pl2, raw_mod, MAX_IO_BYTES)
      if sz2 <= 0i64 { emit_err_msg(ERR_IO, "cannot read model"); return 1i32 }

      let mut cl_off = alloc<u32>(MAX_CLAUSES) in mr
      let mut cl_len = alloc<u32>(MAX_CLAUSES) in mr
      let mut cl_lits = alloc<u32>(MAX_ARENA) in mr
      let mut meta = alloc<usize>(3usize) in mr
      let prc: i32 = parse_dimacs_cnf(raw_cnf, sz1 as usize, cl_off, cl_len, cl_lits, meta)
      if prc != SAT_OK { emit_err_msg(prc, "invalid DIMACS CNF"); return 1i32 }

      let mrc: i32 = parse_and_verify_model_text(raw_mod, sz2 as usize, meta[0usize], meta[1usize], cl_off, cl_len, cl_lits)
      if mrc != SAT_OK { emit_err_msg(mrc, "model rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-model OK vars=")
      p = append_u64_dec(ob, p, meta[0usize] as u64)
      p = append_str(ob, p, " clauses=")
      p = append_u64_dec(ob, p, meta[1usize] as u64)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "render-png") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_CLI, "missing PNG path"); return 2i32 }
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      if !render_cdcl_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "bench") {
      let mut n_inst: usize = 360usize
      let mut jobs: usize = 1usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--instances") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_CLI, "bad --instances"); return 2i32 }
          n_inst = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_CLI, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
      }
      let n_shards: usize = 60usize
      let mut s_dig = alloc<u64>(n_shards) in mr
      let mut s_sat = alloc<u64>(n_shards) in mr
      let mut s_unsat = alloc<u64>(n_shards) in mr
      let mut s_props = alloc<u64>(n_shards) in mr
      let mut s_confl = alloc<u64>(n_shards) in mr

      let t0: u64 = now_ns()
      if jobs <= 1usize {
        region sr {
          let mut r = alloc<u64>(5usize) in sr
          let mut cl_off = alloc<u32>(2048usize) in sr
          let mut cl_len = alloc<u32>(2048usize) in sr
          let mut cl_lits = alloc<u32>(8192usize) in sr
          let mut meta = alloc<usize>(3usize) in sr
          let mut model = alloc<u8>(128usize) in sr
          let mut p_off = alloc<u32>(1024usize) in sr
          let mut p_len = alloc<u32>(1024usize) in sr
          let mut p_del = alloc<u8>(1024usize) in sr
          let mut p_lits = alloc<u32>(8192usize) in sr
          let mut stats = alloc<u64>(9usize) in sr
          let mut act = alloc<u64>(1usize) in sr
          let mut ws_u32 = alloc<u32>(65536usize) in sr
          let mut ws_lits = alloc<u32>(32768usize) in sr
          let mut ws_u8 = alloc<u8>(16384usize) in sr
          let mut ws_u64 = alloc<u64>(2048usize) in sr
          let mut r_tq = alloc<usize>(2usize) in sr
          for s in 0usize..n_shards {
            let i0: usize = (s * n_inst) / n_shards
            let i1: usize = ((s + 1usize) * n_inst) / n_shards
            run_bench_shard_ws(
              s, i0, i1, r,
              cl_off, cl_len, cl_lits, meta, model, p_off, p_len, p_del, p_lits, stats, act,
              ws_u32, ws_lits, ws_u8, ws_u64, r_tq
            )
            s_dig[s] = r[0usize]
            s_sat[s] = r[1usize]
            s_unsat[s] = r[2usize]
            s_props[s] = r[3usize]
            s_confl[s] = r[4usize]
          }
        }
      } else {
        run_bench_par(n_inst, n_shards, s_dig, s_sat, s_unsat, s_props, s_confl)
      }
      let t1: u64 = now_ns()

      let mut d: u64 = FNV_OFFSET
      let mut tot_sat: u64 = 0u64
      let mut tot_unsat: u64 = 0u64
      let mut tot_props: u64 = 0u64
      let mut tot_confl: u64 = 0u64
      for s in 0usize..n_shards {
        d = fnv1a_u64(d, s_dig[s])
        tot_sat = tot_sat + s_sat[s]
        tot_unsat = tot_unsat + s_unsat[s]
        tot_props = tot_props + s_props[s]
        tot_confl = tot_confl + s_confl[s]
      }
      let el_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
      let mut p: usize = append_str(ob, 0usize, "bench instances=")
      p = append_u64_dec(ob, p, n_inst as u64)
      p = append_str(ob, p, " sat=")
      p = append_u64_dec(ob, p, tot_sat)
      p = append_str(ob, p, " unsat=")
      p = append_u64_dec(ob, p, tot_unsat)
      p = append_str(ob, p, " props=")
      p = append_u64_dec(ob, p, tot_props)
      p = append_str(ob, p, " conflicts=")
      p = append_u64_dec(ob, p, tot_confl)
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

    emit_err_msg(ERR_BAD_CLI, "unknown command")
    2i32
  }
}
