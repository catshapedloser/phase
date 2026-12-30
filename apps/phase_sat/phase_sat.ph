// phase_sat.ph
// Pure-Phase zero-unsafe CDCL Boolean SAT Solver, DIMACS CNF Parser,
// Independent SAT Model Checker, and Standalone DRAT (RUP + RAT) Proof Verifier.
//
// Core capabilities:
//   - Fail-closed DIMACS CNF parser (c comments, p cnf <vars> <clauses>, signed
//     literals ending in 0; rejects NUL bytes, malformed/missing/duplicate header,
//     out-of-range var IDs, wrong clause count, unterminated clauses, I/O errors)
//   - Full CDCL engine:
//       * Chunked FIFO Two-Watched Literal (2WL) propagation with blocker literals
//       * Binary max-heap VSIDS heuristic with periodic decay & rescaling
//       * Phase saving across backtracking and restarts
//       * 1-UIP conflict analysis + local redundant-literal minimization + LBD
//       * Non-chronological backtracking
//       * Luby restart schedule
//       * LBD/activity clause-DB reduction (never deletes locked/binary/glue<=2)
//   - Independent SAT model checker (verifies 100% of original clauses)
//   - DRAT UNSAT proof emitter (learned clause additions + reduced deletions + {})
//     AND completely independent standalone DRAT verifier (2WL RUP + full RAT)
//   - Built-in CNF benchmark families: PHP(n, n-1), N-Queens, Graph k-Coloring,
//     Random 3-SAT phase transition (~4.26 ratio), Tseitin XOR-chain parity
//   - 28-case spec selftest + matched-core 1c / 15c `par for` CNF races
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::env_get_bytes;

use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants, Status & Error Codes, Capacities
// ============================================================================

const OK: i32 = 0i32
const STATUS_SAT: i32 = 1i32
const STATUS_UNSAT: i32 = 2i32

const ERR_SYNTAX: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_IO: i32 = -3i32
const ERR_HEADER: i32 = -4i32
const ERR_VAR_RANGE: i32 = -5i32
const ERR_CLAUSE_COUNT: i32 = -6i32
const ERR_UNTERMINATED: i32 = -7i32
const ERR_CAPACITY: i32 = -8i32
const ERR_BAD_MODEL: i32 = -9i32
const ERR_DRAT_STEP: i32 = -10i32
const ERR_DRAT_NO_EMPTY: i32 = -11i32
const ERR_DRAT_EMPTY_NOT_RUP: i32 = -12i32
const ERR_DRAT_SYNTAX: i32 = -13i32
const ERR_CONFLICT_LIMIT: i32 = -14i32

const VAL_UNDEF: u8 = 0u8
const VAL_TRUE: u8 = 1u8
const VAL_FALSE: u8 = 2u8

const NONE_U32: u32 = 4294967295u32
const W_CHUNK: usize = 64usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const MAX_FILE_BYTES: usize = 16777216usize
const CLI_MAX_VARS: usize = 65536usize
const CLI_MAX_CLAUSES: usize = 262144usize
const CLI_MAX_LITS: usize = 2097152usize
const CLI_MAX_DRAT_STEPS: usize = 262144usize
const CLI_MAX_DRAT_LITS: usize = 2097152usize

const VAR_DECAY_INV: f64 = 1.0526315789473684f64
const CLA_DECAY_INV: f64 = 1.001001001001001f64
const VAR_RESCALE_LIM: f64 = 1.0e100f64
const VAR_RESCALE_FAC: f64 = 1.0e-100f64
const CLA_RESCALE_LIM: f64 = 1.0e20f64
const CLA_RESCALE_FAC: f64 = 1.0e-20f64

// ============================================================================
// 2. Low-Level I/O, ANSI Color (NO_COLOR), Hashing, PRNG, Formatting
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_HEADER { return "ERR_HEADER" }
  if rc == ERR_VAR_RANGE { return "ERR_VAR_RANGE" }
  if rc == ERR_CLAUSE_COUNT { return "ERR_CLAUSE_COUNT" }
  if rc == ERR_UNTERMINATED { return "ERR_UNTERMINATED" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_BAD_MODEL { return "ERR_BAD_MODEL" }
  if rc == ERR_DRAT_STEP { return "ERR_DRAT_STEP" }
  if rc == ERR_DRAT_NO_EMPTY { return "ERR_DRAT_NO_EMPTY" }
  if rc == ERR_DRAT_EMPTY_NOT_RUP { return "ERR_DRAT_EMPTY_NOT_RUP" }
  if rc == ERR_DRAT_SYNTAX { return "ERR_DRAT_SYNTAX" }
  if rc == ERR_CONFLICT_LIMIT { return "ERR_CONFLICT_LIMIT" }
  "ERR_UNKNOWN"
}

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

fn copy_str_to_buf(s: str, buf: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n && off + i < buf.len() {
    buf[off + i] = str_byte(s, i)
    i = i + 1usize
  }
  return i
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  region r {
    let mut tmp = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    let mut v: u64 = val
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    for i in 0usize..n {
      if off + i < buf.len() {
        buf[off + i] = tmp[n - 1usize - i]
      }
    }
    return n
  }
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  if val < 0i64 {
    if off < buf.len() { buf[off] = 45u8 }
    let mag: u64 = 0u64 - (val as u64)
    return 1usize + write_u64_dec(buf, off + 1usize, mag)
  }
  return write_u64_dec(buf, off, val as u64)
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

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let mut x: u64 = v
    for i in 0usize..16usize {
      let nib: u8 = (x & 15u64) as u8
      b[15usize - i] = if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
      x = x >> 4u64
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_f64_2(v: f64) -> () {
  let mut x: f64 = v
  if x < 0.0f64 {
    stdout_str("-")
    x = 0.0f64 - x
  }
  let scaled: u64 = ((x * 100.0f64) + 0.5f64) as u64
  let whole: u64 = scaled / 100u64
  let frac: u64 = scaled % 100u64
  stdout_u64(whole)
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  return v as i64
}

fn read_file_bytes(path: &[u8], plen: usize, out_buf: &mut [u8], out_len: &mut [usize]) -> i32
  requires plen <= path.len()
  requires out_len.len() >= 1usize
{
  if plen == 0usize { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  if (sz as usize) > out_buf.len() {
    let _c: i32 = close_fd(fd)
    return ERR_CAPACITY
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want && want <= out_buf.len() {
    let n: i64 = read_fd_range(fd, &mut out_buf[got..want], want - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  return OK
}

fn write_file_bytes(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32
  requires plen <= path.len()
  requires dlen <= data.len()
{
  if plen == 0usize { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < dlen && dlen <= data.len() {
    let n: i64 = write_fd_range(fd, &data[sent..dlen], dlen - sent)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  return OK
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut x: u64 = v
  for _i in 0usize..8usize {
    h = wrapping_mul(h ^ (x & 255u64), FNV_PRIME)
    x = x >> 8u64
  }
  return h
}

fn fnv1a_u32(h_in: u64, v: u32) -> u64 {
  let mut h: u64 = h_in
  let mut x: u64 = v as u64
  for _i in 0usize..4usize {
    h = wrapping_mul(h ^ (x & 255u64), FNV_PRIME)
    x = x >> 8u64
  }
  return h
}

fn sm64_next(st: &mut [u64]) -> u64 {
  st[0usize] = wrapping_add(st[0usize], 11400714819323198485u64)
  let mut z: u64 = st[0usize]
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  return z ^ (z >> 31u64)
}

fn is_ws(c: u8) -> bool {
  return c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8
}

fn is_hspace(c: u8) -> bool {
  return c == 32u8 || c == 9u8
}

fn is_digit(c: u8) -> bool {
  return c >= 48u8 && c <= 57u8
}

fn lit_to_dimacs(lit: u32) -> i64 {
  let v: i64 = ((lit >> 1u32) as i64) + 1i64
  if (lit & 1u32) != 0u32 { return 0i64 - v }
  return v
}

fn lit_val(val: &[u8], lit: u32) -> u8 {
  let av: u8 = val[(lit >> 1u32) as usize]
  if av == VAL_UNDEF { return VAL_UNDEF }
  let want: u8 = 1u8 + ((lit & 1u32) as u8)
  if av == want { return VAL_TRUE }
  return VAL_FALSE
}

// ============================================================================
// 3. Fail-Closed DIMACS CNF Parser & Independent SAT Model Checker
// ============================================================================

fn parse_dimacs_cnf(
  src: &[u8], src_len: usize,
  max_vars: usize, max_clauses: usize, max_lits: usize,
  out_meta: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32]
) -> i32
  requires src_len <= src.len()
  requires out_meta.len() >= 3usize
  requires max_clauses <= cl_off.len()
  requires max_clauses <= cl_len.len()
  requires max_lits <= cl_lits.len()
{
  // Reject any embedded NUL byte up front
  let mut k: usize = 0usize
  while k < src_len {
    if src[k] == 0u8 { return ERR_NUL_BYTE }
    k = k + 1usize
  }

  let mut pos: usize = 0usize
  let mut has_header: bool = false
  let mut nvars: usize = 0usize
  let mut nclauses_hdr: usize = 0usize
  let mut nclauses: usize = 0usize
  let mut lit_pos: usize = 0usize
  let mut cur_start: usize = 0usize
  let mut in_clause: bool = false
  let mut at_line_start: bool = true

  while pos < src_len {
    let c: u8 = src[pos]
    if is_hspace(c) {
      pos = pos + 1usize
    } else if c == 10u8 || c == 13u8 {
      pos = pos + 1usize
      at_line_start = true
    } else if at_line_start && c == 99u8 {
      // 'c' comment line: must be followed by ws or EOF
      if pos + 1usize < src_len && !is_ws(src[pos + 1usize]) {
        return ERR_SYNTAX
      }
      while pos < src_len && src[pos] != 10u8 {
        pos = pos + 1usize
      }
      at_line_start = true
    } else if at_line_start && c == 112u8 {
      // 'p cnf <vars> <clauses>'
      if has_header || in_clause { return ERR_HEADER }
      pos = pos + 1usize
      if pos >= src_len || !is_hspace(src[pos]) { return ERR_HEADER }
      while pos < src_len && is_hspace(src[pos]) { pos = pos + 1usize }
      // expect "cnf"
      if pos + 3usize > src_len { return ERR_HEADER }
      if src[pos] != 99u8 || src[pos + 1usize] != 110u8 || src[pos + 2usize] != 102u8 {
        return ERR_HEADER
      }
      pos = pos + 3usize
      if pos >= src_len || !is_hspace(src[pos]) { return ERR_HEADER }
      while pos < src_len && is_hspace(src[pos]) { pos = pos + 1usize }
      // parse nvars
      if pos >= src_len || !is_digit(src[pos]) { return ERR_HEADER }
      let mut nv: u64 = 0u64
      while pos < src_len && is_digit(src[pos]) {
        nv = nv * 10u64 + ((src[pos] - 48u8) as u64)
        if nv > 100000000u64 { return ERR_HEADER }
        pos = pos + 1usize
      }
      if pos >= src_len || !is_hspace(src[pos]) { return ERR_HEADER }
      while pos < src_len && is_hspace(src[pos]) { pos = pos + 1usize }
      // parse nclauses
      if pos >= src_len || !is_digit(src[pos]) { return ERR_HEADER }
      let mut nc: u64 = 0u64
      while pos < src_len && is_digit(src[pos]) {
        nc = nc * 10u64 + ((src[pos] - 48u8) as u64)
        if nc > 100000000u64 { return ERR_HEADER }
        pos = pos + 1usize
      }
      // rest of line must be horizontal whitespace only
      while pos < src_len && is_hspace(src[pos]) { pos = pos + 1usize }
      if pos < src_len && src[pos] != 10u8 && src[pos] != 13u8 { return ERR_HEADER }
      if (nv as usize) > max_vars || (nc as usize) > max_clauses { return ERR_CAPACITY }
      nvars = nv as usize
      nclauses_hdr = nc as usize
      has_header = true
      at_line_start = false
    } else {
      // Signed integer literal or 0
      if !has_header { return ERR_HEADER }
      at_line_start = false
      let mut neg: bool = false
      if c == 45u8 {
        neg = true
        pos = pos + 1usize
      }
      if pos >= src_len || !is_digit(src[pos]) { return ERR_SYNTAX }
      let mut mag: u64 = 0u64
      while pos < src_len && is_digit(src[pos]) {
        mag = mag * 10u64 + ((src[pos] - 48u8) as u64)
        if mag > 100000000u64 { return ERR_SYNTAX }
        pos = pos + 1usize
      }
      if pos < src_len && !is_ws(src[pos]) { return ERR_SYNTAX }
      if mag == 0u64 {
        if neg { return ERR_SYNTAX }
        if nclauses >= max_clauses { return ERR_CAPACITY }
        cl_off[nclauses] = cur_start as u32
        cl_len[nclauses] = (lit_pos - cur_start) as u32
        nclauses = nclauses + 1usize
        cur_start = lit_pos
        in_clause = false
      } else {
        if (mag as usize) > nvars { return ERR_VAR_RANGE }
        if lit_pos >= max_lits { return ERR_CAPACITY }
        let v0: u32 = (mag - 1u64) as u32
        let lit: u32 = (v0 << 1u32) | (if neg { 1u32 } else { 0u32 })
        cl_lits[lit_pos] = lit
        lit_pos = lit_pos + 1usize
        in_clause = true
      }
    }
  }

  if !has_header { return ERR_HEADER }
  if in_clause { return ERR_UNTERMINATED }
  if nclauses != nclauses_hdr { return ERR_CLAUSE_COUNT }

  out_meta[0usize] = nvars
  out_meta[1usize] = nclauses
  out_meta[2usize] = lit_pos
  return OK
}

fn verify_sat_model(
  nvars: usize, n_orig: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  model: &[u8]
) -> i32
  requires nvars <= model.len()
  requires n_orig <= orig_off.len()
  requires n_orig <= orig_len.len()
{
  for v in 0usize..nvars {
    let av: u8 = model[v]
    if av != VAL_TRUE && av != VAL_FALSE { return ERR_BAD_MODEL }
  }
  for c in 0usize..n_orig {
    let off: usize = orig_off[c] as usize
    let clen: usize = orig_len[c] as usize
    let mut sat: bool = false
    let mut j: usize = 0usize
    while j < clen {
      let lit: u32 = orig_lits[off + j]
      let v: usize = (lit >> 1u32) as usize
      if v >= nvars { return ERR_BAD_MODEL }
      if lit_val(model, lit) == VAL_TRUE {
        sat = true
        break
      }
      j = j + 1usize
    }
    if !sat { return ERR_BAD_MODEL }
  }
  return OK
}

// ============================================================================
// 4. Chunked FIFO Two-Watched Literals (Cache-Friendly, Exact Order)
// ============================================================================

fn w_alloc_chunk(
  ch_next: &mut [u32], ch_len: &mut [u8],
  ch_free: &mut [u32], ch_meta: &mut [usize], max_chunks: usize
) -> u32
  requires ch_meta.len() >= 2usize
  requires ch_next.len() >= max_chunks
  requires ch_len.len() >= max_chunks
{
  let ftop: usize = ch_meta[1usize]
  if ftop > 0usize && ftop <= ch_free.len() {
    let ntop: usize = ftop - 1usize
    ch_meta[1usize] = ntop
    let ch: u32 = ch_free[ntop]
    let chu: usize = ch as usize
    if chu >= max_chunks { return NONE_U32 }
    ch_next[chu] = NONE_U32
    ch_len[chu] = 0u8
    return ch
  }
  let used: usize = ch_meta[0usize]
  if used >= max_chunks { return NONE_U32 }
  ch_meta[0usize] = used + 1usize
  ch_next[used] = NONE_U32
  ch_len[used] = 0u8
  return used as u32
}

fn w_add(
  lit: u32, cid: u32, blk: u32, is_bin: u64,
  w_head: &mut [u32], w_tail: &mut [u32],
  ch_next: &mut [u32], ch_len: &mut [u8],
  w_ent: &mut [u64],
  ch_free: &mut [u32], ch_meta: &mut [usize], max_chunks: usize
) -> i32
  requires ch_meta.len() >= 2usize
  requires ch_next.len() >= max_chunks
  requires ch_len.len() >= max_chunks
{
  let ent: u64 = ((blk as u64) << 32u64) | ((cid as u64) << 1u64) | is_bin
  let li: usize = lit as usize
  if li >= w_head.len() || li >= w_tail.len() { return ERR_CAPACITY }
  let t: u32 = w_tail[li]
  if t != NONE_U32 {
    let tu: usize = t as usize
    if tu >= max_chunks { return ERR_CAPACITY }
    let cur_l: usize = ch_len[tu] as usize
    if cur_l < W_CHUNK {
      let wi: usize = tu * W_CHUNK + cur_l
      if wi >= w_ent.len() { return ERR_CAPACITY }
      w_ent[wi] = ent
      ch_len[tu] = (cur_l + 1usize) as u8
      return OK
    }
  }
  let nc: u32 = w_alloc_chunk(ch_next, ch_len, ch_free, ch_meta, max_chunks)
  if nc == NONE_U32 { return ERR_CAPACITY }
  let ncu: usize = nc as usize
  if ncu >= max_chunks { return ERR_CAPACITY }
  let nwi: usize = ncu * W_CHUNK
  if nwi >= w_ent.len() { return ERR_CAPACITY }
  w_ent[nwi] = ent
  ch_len[ncu] = 1u8
  if t != NONE_U32 {
    let tu: usize = t as usize
    if tu >= max_chunks { return ERR_CAPACITY }
    ch_next[tu] = nc
  } else {
    w_head[li] = nc
  }
  w_tail[li] = nc
  return OK
}

fn w_sweep_deleted(
  n_lits: usize,
  cl_del: &[u8],
  w_head: &mut [u32], w_tail: &mut [u32],
  ch_next: &mut [u32], ch_len: &mut [u8],
  w_ent: &mut [u64],
  ch_free: &mut [u32], ch_meta: &mut [usize]
) -> i32
  requires ch_meta.len() >= 2usize
  requires n_lits <= w_head.len()
  requires n_lits <= w_tail.len()
{
  for li in 0usize..n_lits {
    let mut prev: u32 = NONE_U32
    let mut cur: u32 = w_head[li]
    while cur != NONE_U32 {
      let cu: usize = cur as usize
      if cu >= ch_next.len() || cu >= ch_len.len() { return ERR_CAPACITY }
      let nxt: u32 = ch_next[cu]
      let olen: usize = ch_len[cu] as usize
      if olen > W_CHUNK { return ERR_CAPACITY }
      let base: usize = cu * W_CHUNK
      if base + olen > w_ent.len() { return ERR_CAPACITY }
      let mut dst: usize = 0usize
      let mut s: usize = 0usize
      while s < olen {
        let ent: u64 = w_ent[base + s]
        let cid: u32 = (ent as u32) >> 1u32
        let cidu: usize = cid as usize
        if cidu >= cl_del.len() { return ERR_CAPACITY }
        if cl_del[cidu] == 0u8 {
          if dst != s {
            if base + dst >= w_ent.len() { return ERR_CAPACITY }
            w_ent[base + dst] = ent
          }
          dst = dst + 1usize
        }
        s = s + 1usize
      }
      if dst == 0usize {
        if prev == NONE_U32 {
          w_head[li] = nxt
        } else {
          let pu: usize = prev as usize
          if pu >= ch_next.len() { return ERR_CAPACITY }
          ch_next[pu] = nxt
        }
        if nxt == NONE_U32 {
          w_tail[li] = prev
        }
        let ftop: usize = ch_meta[1usize]
        if ftop < ch_free.len() {
          ch_free[ftop] = cur
          ch_meta[1usize] = ftop + 1usize
        }
        cur = nxt
      } else {
        ch_len[cu] = dst as u8
        // Coalesce with prev if both fit in one chunk
        if prev != NONE_U32 {
          let pu: usize = prev as usize
          if pu >= ch_next.len() || pu >= ch_len.len() { return ERR_CAPACITY }
          let plen: usize = ch_len[pu] as usize
          if plen + dst <= W_CHUNK {
            let pbase: usize = pu * W_CHUNK
            if pbase + plen + dst > w_ent.len() { return ERR_CAPACITY }
            for k in 0usize..dst {
              w_ent[pbase + plen + k] = w_ent[base + k]
            }
            ch_len[pu] = (plen + dst) as u8
            ch_next[pu] = nxt
            if nxt == NONE_U32 { w_tail[li] = prev }
            let ftop: usize = ch_meta[1usize]
            if ftop < ch_free.len() {
              ch_free[ftop] = cur
              ch_meta[1usize] = ftop + 1usize
            }
            cur = nxt
            continue
          }
        }
        prev = cur
        cur = nxt
      }
    }
  }
  return OK
}

// ============================================================================
// 5. VSIDS Binary Max-Heap & Luby Sequence
// ============================================================================

fn heap_higher(a: u32, b: u32, act: &[f64]) -> bool {
  let aa: f64 = act[a as usize]
  let ab: f64 = act[b as usize]
  if aa > ab { return true }
  if aa < ab { return false }
  return a < b
}

fn heap_sift_up(
  pos_in: usize, heap: &mut [u32], heap_pos: &mut [u32], act: &[f64]
) -> () {
  let mut i: usize = pos_in
  let v: u32 = heap[i]
  let va: f64 = act[v as usize]
  while i > 0usize {
    let p: usize = (i - 1usize) >> 1usize
    let pv: u32 = heap[p]
    let pa: f64 = act[pv as usize]
    if va < pa { break }
    if va == pa {
      if v >= pv { break }
    }
    heap[i] = pv
    heap_pos[pv as usize] = i as u32
    i = p
  }
  heap[i] = v
  heap_pos[v as usize] = i as u32
}

fn heap_sift_down(
  pos_in: usize, hsz: usize, heap: &mut [u32], heap_pos: &mut [u32], act: &[f64]
) -> () {
  let mut i: usize = pos_in
  let v: u32 = heap[i]
  let va: f64 = act[v as usize]
  while true {
    let l: usize = (i << 1usize) + 1usize
    if l >= hsz { break }
    let r: usize = l + 1usize
    let mut best: usize = l
    let mut bv: u32 = heap[l]
    let mut ba: f64 = act[bv as usize]
    if r < hsz {
      let rv: u32 = heap[r]
      let ra: f64 = act[rv as usize]
      if ra > ba {
        best = r
        bv = rv
        ba = ra
      } else if ra == ba {
        if rv < bv {
          best = r
          bv = rv
          ba = ra
        }
      }
    }
    if ba < va { break }
    if ba == va {
      if bv >= v { break }
    }
    heap[i] = bv
    heap_pos[bv as usize] = i as u32
    i = best
  }
  heap[i] = v
  heap_pos[v as usize] = i as u32
}

fn heap_insert(
  v: u32, hsz: &mut [usize], heap: &mut [u32], heap_pos: &mut [u32], act: &[f64]
) -> i32
  requires hsz.len() >= 1usize
{
  let vu: usize = v as usize
  if vu >= heap_pos.len() { return ERR_CAPACITY }
  if heap_pos[vu] != NONE_U32 { return OK }
  let i: usize = hsz[0usize]
  if i >= heap.len() { return ERR_CAPACITY }
  heap[i] = v
  heap_pos[vu] = i as u32
  hsz[0usize] = i + 1usize
  heap_sift_up(i, heap, heap_pos, act)
  return OK
}

fn heap_pop(
  hsz: &mut [usize], heap: &mut [u32], heap_pos: &mut [u32], act: &[f64]
) -> u32
  requires hsz.len() >= 1usize
{
  let sz: usize = hsz[0usize]
  if sz == 0usize || sz > heap.len() { return NONE_U32 }
  let top: u32 = heap[0usize]
  let topu: usize = top as usize
  if topu < heap_pos.len() { heap_pos[topu] = NONE_U32 }
  let nsz: usize = sz - 1usize
  hsz[0usize] = nsz
  if nsz > 0usize {
    let last: u32 = heap[nsz]
    let lastu: usize = last as usize
    heap[0usize] = last
    if lastu < heap_pos.len() { heap_pos[lastu] = 0u32 }
    heap_sift_down(0usize, nsz, heap, heap_pos, act)
  }
  return top
}

fn luby(idx_in: u64) -> u64 {
  let mut i: u64 = idx_in
  while true {
    let mut size: u64 = 1u64
    let mut k: u64 = 1u64
    while size < i {
      size = (size << 1u64) | 1u64
      k = k + 1u64
    }
    if size == i {
      return 1u64 << (k - 1u64)
    }
    let half: u64 = size >> 1u64
    i = i - half
  }
  return 1u64
}

// ============================================================================
// 6. Full CDCL Engine (2WL, VSIDS, Phase Saving, 1-UIP, Luby, Reduce-DB)
// ============================================================================

fn cdcl_propagate(
  lval: &mut [u8], level: &mut [u32], reason: &mut [u32],
  trail: &mut [u32], trail_meta: &mut [usize], cur_lvl: u32,
  cl_span: &[u64], cl_del: &[u8], cl_lits: &mut [u32],
  w_head: &mut [u32], w_tail: &mut [u32],
  ch_next: &mut [u32], ch_len: &mut [u8],
  w_ent: &mut [u64],
  ch_free: &mut [u32], ch_meta: &mut [usize], max_chunks: usize,
  out_props: &mut [u64], out_err: &mut [i32]
) -> u32
  requires trail_meta.len() >= 2usize
  requires ch_meta.len() >= 2usize
  requires ch_next.len() >= max_chunks
  requires ch_len.len() >= max_chunks
  requires out_props.len() >= 1usize
  requires out_err.len() >= 1usize
{
  let mut qh: usize = trail_meta[1usize]
  let mut tlen: usize = trail_meta[0usize]
  let mut props: u64 = out_props[0usize]

  while qh < tlen {
    if qh >= trail.len() {
      out_err[0usize] = ERR_CAPACITY
      trail_meta[0usize] = tlen
      trail_meta[1usize] = tlen
      out_props[0usize] = props
      return NONE_U32
    }
    let p: u32 = trail[qh]
    qh = qh + 1usize
    props = props + 1u64
    let flit: u32 = p ^ 1u32
    let fli: usize = flit as usize
    if fli >= w_head.len() || fli >= w_tail.len() {
      out_err[0usize] = ERR_CAPACITY
      trail_meta[0usize] = tlen
      trail_meta[1usize] = tlen
      out_props[0usize] = props
      return NONE_U32
    }

    let mut prev: u32 = NONE_U32
    let mut cur: u32 = w_head[fli]
    while cur != NONE_U32 {
      let cu: usize = cur as usize
      if cu >= max_chunks {
        out_err[0usize] = ERR_CAPACITY
        trail_meta[0usize] = tlen
        trail_meta[1usize] = tlen
        out_props[0usize] = props
        return NONE_U32
      }
      let nxt: u32 = ch_next[cu]
      let olen: usize = ch_len[cu] as usize
      let base: usize = cu * W_CHUNK
      if olen > W_CHUNK || base + olen > w_ent.len() {
        out_err[0usize] = ERR_CAPACITY
        trail_meta[0usize] = tlen
        trail_meta[1usize] = tlen
        out_props[0usize] = props
        return NONE_U32
      }
      let mut dst: usize = 0usize
      let mut s: usize = 0usize
      let mut confl: u32 = NONE_U32

      while s < olen {
        let ent: u64 = w_ent[base + s]
        let blk: u32 = (ent >> 32u64) as u32
        let blku: usize = blk as usize
        if blku >= lval.len() {
          out_err[0usize] = ERR_CAPACITY
          trail_meta[0usize] = tlen
          trail_meta[1usize] = tlen
          out_props[0usize] = props
          return NONE_U32
        }
        let bval: u8 = lval[blku]
        if bval == VAL_TRUE {
          if dst != s {
            if base + dst >= w_ent.len() {
              out_err[0usize] = ERR_CAPACITY
              trail_meta[0usize] = tlen
              trail_meta[1usize] = tlen
              out_props[0usize] = props
              return NONE_U32
            }
            w_ent[base + dst] = ent
          }
          dst = dst + 1usize
          s = s + 1usize
          continue
        }
        let cid: u32 = (ent as u32) >> 1u32
        if (ent & 1u64) != 0u64 {
          // Binary clause fast path: never deleted in reduce_db, other lit is blk
          if dst != s {
            if base + dst >= w_ent.len() {
              out_err[0usize] = ERR_CAPACITY
              trail_meta[0usize] = tlen
              trail_meta[1usize] = tlen
              out_props[0usize] = props
              return NONE_U32
            }
            w_ent[base + dst] = ent
          }
          dst = dst + 1usize
          if bval == VAL_FALSE {
            confl = cid
            let mut rem: usize = s + 1usize
            while rem < olen {
              if dst != rem {
                if base + dst >= w_ent.len() {
                  out_err[0usize] = ERR_CAPACITY
                  trail_meta[0usize] = tlen
                  trail_meta[1usize] = tlen
                  out_props[0usize] = props
                  return NONE_U32
                }
                w_ent[base + dst] = w_ent[base + rem]
              }
              dst = dst + 1usize
              rem = rem + 1usize
            }
            ch_len[cu] = dst as u8
            break
          }
          let nblk: usize = (blk ^ 1u32) as usize
          let fv: usize = (blk >> 1u32) as usize
          if nblk >= lval.len() || fv >= level.len() || fv >= reason.len() || tlen >= trail.len() {
            out_err[0usize] = ERR_CAPACITY
            trail_meta[0usize] = tlen
            trail_meta[1usize] = tlen
            out_props[0usize] = props
            return NONE_U32
          }
          lval[blku] = VAL_TRUE
          lval[nblk] = VAL_FALSE
          level[fv] = cur_lvl
          reason[fv] = cid
          trail[tlen] = blk
          tlen = tlen + 1usize
          s = s + 1usize
          continue
        }
        let cidu: usize = cid as usize
        if cidu >= cl_del.len() || cidu >= cl_span.len() {
          out_err[0usize] = ERR_CAPACITY
          trail_meta[0usize] = tlen
          trail_meta[1usize] = tlen
          out_props[0usize] = props
          return NONE_U32
        }
        if cl_del[cidu] != 0u8 {
          s = s + 1usize
          continue
        }

        let sp: u64 = cl_span[cidu]
        let off: usize = (sp as u32) as usize
        let clen: usize = (sp >> 32u64) as usize
        if clen < 2usize || off > cl_lits.len() || clen > cl_lits.len() - off {
          out_err[0usize] = ERR_CAPACITY
          trail_meta[0usize] = tlen
          trail_meta[1usize] = tlen
          out_props[0usize] = props
          return NONE_U32
        }
        let l0: u32 = cl_lits[off]
        let mut first: u32 = l0
        if l0 == flit {
          first = cl_lits[off + 1usize]
          cl_lits[off] = first
          cl_lits[off + 1usize] = flit
        }
        let fu: usize = first as usize
        if fu >= lval.len() {
          out_err[0usize] = ERR_CAPACITY
          trail_meta[0usize] = tlen
          trail_meta[1usize] = tlen
          out_props[0usize] = props
          return NONE_U32
        }
        let fval: u8 = lval[fu]
        if fval == VAL_TRUE {
          if base + dst >= w_ent.len() {
            out_err[0usize] = ERR_CAPACITY
            trail_meta[0usize] = tlen
            trail_meta[1usize] = tlen
            out_props[0usize] = props
            return NONE_U32
          }
          w_ent[base + dst] = ((first as u64) << 32u64) | ((cid as u64) << 1u64)
          dst = dst + 1usize
          s = s + 1usize
          continue
        }

        // Look for non-FALSE replacement literal in cl_lits[off+2..off+clen]
        let mut found_k: usize = 0usize
        let mut k: usize = 2usize
        while k < clen {
          let rl_k: usize = cl_lits[off + k] as usize
          if rl_k >= lval.len() {
            out_err[0usize] = ERR_CAPACITY
            trail_meta[0usize] = tlen
            trail_meta[1usize] = tlen
            out_props[0usize] = props
            return NONE_U32
          }
          if lval[rl_k] != VAL_FALSE {
            found_k = k
            break
          }
          k = k + 1usize
        }
        if found_k >= 2usize && found_k < clen {
          let repl: u32 = cl_lits[off + found_k]
          cl_lits[off + 1usize] = repl
          cl_lits[off + found_k] = flit
          let rli: usize = repl as usize
          if rli >= w_tail.len() {
            out_err[0usize] = ERR_CAPACITY
            trail_meta[0usize] = tlen
            trail_meta[1usize] = tlen
            out_props[0usize] = props
            return NONE_U32
          }
          let rt: u32 = w_tail[rli]
          let mut wrc: i32 = OK
          if rt != NONE_U32 {
            let rtu: usize = rt as usize
            if rtu >= max_chunks {
              out_err[0usize] = ERR_CAPACITY
              trail_meta[0usize] = tlen
              trail_meta[1usize] = tlen
              out_props[0usize] = props
              return NONE_U32
            }
            let rcl: usize = ch_len[rtu] as usize
            if rcl < W_CHUNK {
              let wi: usize = rtu * W_CHUNK + rcl
              if wi >= w_ent.len() {
                out_err[0usize] = ERR_CAPACITY
                trail_meta[0usize] = tlen
                trail_meta[1usize] = tlen
                out_props[0usize] = props
                return NONE_U32
              }
              w_ent[wi] = ((first as u64) << 32u64) | ((cid as u64) << 1u64)
              ch_len[rtu] = (rcl + 1usize) as u8
            } else {
              wrc = w_add(repl, cid, first, 0u64, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
            }
          } else {
            wrc = w_add(repl, cid, first, 0u64, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
          }
          if wrc != OK {
            // Preserve remaining watches in current chunk before aborting
            let mut rem: usize = s + 1usize
            while rem < olen {
              if dst != rem {
                if base + dst >= w_ent.len() {
                  out_err[0usize] = ERR_CAPACITY
                  trail_meta[0usize] = tlen
                  trail_meta[1usize] = tlen
                  out_props[0usize] = props
                  return NONE_U32
                }
                w_ent[base + dst] = w_ent[base + rem]
              }
              dst = dst + 1usize
              rem = rem + 1usize
            }
            ch_len[cu] = dst as u8
            out_err[0usize] = wrc
            trail_meta[0usize] = tlen
            trail_meta[1usize] = tlen
            out_props[0usize] = props
            return NONE_U32
          }
          s = s + 1usize
          continue
        }

        // Keep watch on flit
        if base + dst >= w_ent.len() {
          out_err[0usize] = ERR_CAPACITY
          trail_meta[0usize] = tlen
          trail_meta[1usize] = tlen
          out_props[0usize] = props
          return NONE_U32
        }
        w_ent[base + dst] = ((first as u64) << 32u64) | ((cid as u64) << 1u64)
        dst = dst + 1usize

        if fval == VAL_FALSE {
          confl = cid
          let mut rem: usize = s + 1usize
          while rem < olen {
            if dst != rem {
              if base + dst >= w_ent.len() {
                out_err[0usize] = ERR_CAPACITY
                trail_meta[0usize] = tlen
                trail_meta[1usize] = tlen
                out_props[0usize] = props
                return NONE_U32
              }
              w_ent[base + dst] = w_ent[base + rem]
            }
            dst = dst + 1usize
            rem = rem + 1usize
          }
          ch_len[cu] = dst as u8
          break
        } else {
          // Unit propagation: enqueue first with reason = cid
          let nfu: usize = (first ^ 1u32) as usize
          let fv: usize = (first >> 1u32) as usize
          if nfu >= lval.len() || fv >= level.len() || fv >= reason.len() || tlen >= trail.len() {
            out_err[0usize] = ERR_CAPACITY
            trail_meta[0usize] = tlen
            trail_meta[1usize] = tlen
            out_props[0usize] = props
            return NONE_U32
          }
          lval[fu] = VAL_TRUE
          lval[nfu] = VAL_FALSE
          level[fv] = cur_lvl
          reason[fv] = cid
          trail[tlen] = first
          tlen = tlen + 1usize
        }
        s = s + 1usize
      }

      if confl != NONE_U32 {
        trail_meta[0usize] = tlen
        trail_meta[1usize] = tlen
        out_props[0usize] = props
        return confl
      }

      if dst == 0usize {
        if prev == NONE_U32 {
          w_head[fli] = nxt
        } else {
          let pu: usize = prev as usize
          if pu >= max_chunks {
            out_err[0usize] = ERR_CAPACITY
            trail_meta[0usize] = tlen
            trail_meta[1usize] = tlen
            out_props[0usize] = props
            return NONE_U32
          }
          ch_next[pu] = nxt
        }
        if nxt == NONE_U32 {
          w_tail[fli] = prev
        }
        let ftop: usize = ch_meta[1usize]
        if ftop < ch_free.len() {
          ch_free[ftop] = cur
          ch_meta[1usize] = ftop + 1usize
        }
        cur = nxt
      } else {
        ch_len[cu] = dst as u8
        if prev != NONE_U32 {
          let pu: usize = prev as usize
          if pu >= max_chunks {
            out_err[0usize] = ERR_CAPACITY
            trail_meta[0usize] = tlen
            trail_meta[1usize] = tlen
            out_props[0usize] = props
            return NONE_U32
          }
          let plen: usize = ch_len[pu] as usize
          if plen + dst <= W_CHUNK {
            let pbase: usize = pu * W_CHUNK
            if pbase + plen + dst > w_ent.len() {
              out_err[0usize] = ERR_CAPACITY
              trail_meta[0usize] = tlen
              trail_meta[1usize] = tlen
              out_props[0usize] = props
              return NONE_U32
            }
            for m in 0usize..dst {
              w_ent[pbase + plen + m] = w_ent[base + m]
            }
            ch_len[pu] = (plen + dst) as u8
            ch_next[pu] = nxt
            if nxt == NONE_U32 { w_tail[fli] = prev }
            let ftop: usize = ch_meta[1usize]
            if ftop < ch_free.len() {
              ch_free[ftop] = cur
              ch_meta[1usize] = ftop + 1usize
            }
            cur = nxt
            continue
          }
        }
        prev = cur
        cur = nxt
      }
    }
  }

  trail_meta[0usize] = tlen
  trail_meta[1usize] = qh
  out_props[0usize] = props
  return NONE_U32
}

// Worse clause sorts FIRST for reduce_db: higher LBD, then lower activity, then smaller cid
fn cand_worse(a: u32, b: u32, cl_lbd: &[u32], cl_act: &[f64]) -> bool {
  let la: u32 = cl_lbd[a as usize]
  let lb: u32 = cl_lbd[b as usize]
  if la != lb { return la > lb }
  let aa: f64 = cl_act[a as usize]
  let ab: f64 = cl_act[b as usize]
  if aa != ab { return aa < ab }
  return a < b
}

// Deterministic iterative heapsort (puts worst candidates first in arr[0..n])
fn sort_reduce_cands(arr: &mut [u32], n: usize, cl_lbd: &[u32], cl_act: &[f64]) -> ()
  requires n <= arr.len()
{
  if n <= 1usize { return }
  // Build max-heap where "greater" means NOT cand_worse (so popping places best at end, worst at front)
  let mut start: usize = n >> 1usize
  while start > 0usize {
    start = start - 1usize
    let mut root: usize = start
    while true {
      let l: usize = (root << 1usize) + 1usize
      if l >= n { break }
      let mut sw: usize = root
      if cand_worse(arr[sw], arr[l], cl_lbd, cl_act) { sw = l }
      let r: usize = l + 1usize
      if r < n && cand_worse(arr[sw], arr[r], cl_lbd, cl_act) { sw = r }
      if sw == root { break }
      let tmp: u32 = arr[root]
      arr[root] = arr[sw]
      arr[sw] = tmp
      root = sw
    }
  }
  let mut end_i: usize = n - 1usize
  while end_i > 0usize {
    let tmp: u32 = arr[0usize]
    arr[0usize] = arr[end_i]
    arr[end_i] = tmp
    let mut root: usize = 0usize
    while true {
      let l: usize = (root << 1usize) + 1usize
      if l >= end_i { break }
      let mut sw: usize = root
      if cand_worse(arr[sw], arr[l], cl_lbd, cl_act) { sw = l }
      let r: usize = l + 1usize
      if r < end_i && cand_worse(arr[sw], arr[r], cl_lbd, cl_act) { sw = r }
      if sw == root { break }
      let t2: u32 = arr[root]
      arr[root] = arr[sw]
      arr[sw] = t2
      root = sw
    }
    end_i = end_i - 1usize
  }
}

fn drat_emit_clause(
  is_del: u8, lits: &[u32], off: usize, clen: usize,
  drat_is_del: &mut [u8], drat_off: &mut [u32], drat_len: &mut [u32], drat_lits: &mut [u32],
  drat_meta: &mut [usize], max_steps: usize, max_dlits: usize
) -> i32
  requires drat_meta.len() >= 2usize
{
  let st: usize = drat_meta[0usize]
  let dl: usize = drat_meta[1usize]
  if st >= max_steps || st >= drat_is_del.len() || st >= drat_off.len() || st >= drat_len.len() { return ERR_CAPACITY }
  if dl > max_dlits || clen > max_dlits - dl || dl > drat_lits.len() || clen > drat_lits.len() - dl { return ERR_CAPACITY }
  if off > lits.len() || clen > lits.len() - off { return ERR_CAPACITY }
  drat_is_del[st] = is_del
  drat_off[st] = dl as u32
  drat_len[st] = clen as u32
  for i in 0usize..clen {
    drat_lits[dl + i] = lits[off + i]
  }
  drat_meta[0usize] = st + 1usize
  drat_meta[1usize] = dl + clen
  return OK
}

fn sort_u32_small(arr: &mut [u32], n: usize) -> ()
  requires n <= arr.len()
{
  if n <= 1usize { return }
  if n == 2usize {
    let a: u32 = arr[0usize]
    let b: u32 = arr[1usize]
    if a > b {
      arr[0usize] = b
      arr[1usize] = a
    }
    return
  }
  let mut i: usize = 1usize
  while i < n {
    let key: u32 = arr[i]
    let mut j: usize = i
    while j > 0usize && arr[j - 1usize] > key {
      arr[j] = arr[j - 1usize]
      j = j - 1usize
    }
    arr[j] = key
    i = i + 1usize
  }
}

// stats layout (u64[8]):
//   0: conflicts, 1: decisions, 2: propagations, 3: restarts,
//   4: learnt_added, 5: learnt_deleted, 6: drat_steps, 7: drat_lits
fn cdcl_solve_ws(
  nvars: usize, n_orig: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  record_drat: bool, init_reduce_override: usize, conflict_limit: u64,
  max_clauses: usize, max_lits: usize,
  out_model: &mut [u8],
  drat_is_del: &mut [u8], drat_off: &mut [u32], drat_len: &mut [u32], drat_lits: &mut [u32],
  max_drat_steps: usize, max_drat_lits: usize,
  out_stats: &mut [u64],
  lval: &mut [u8], saved_phase: &mut [u8], level: &mut [u32], reason: &mut [u32],
  act: &mut [f64], heap: &mut [u32], heap_pos: &mut [u32],
  seen: &mut [u8], seen_list: &mut [u32], trail: &mut [u32], trail_lim: &mut [u32],
  learnt: &mut [u32], lbd_mark: &mut [u32], tmp_cl: &mut [u32],
  cl_span: &mut [u64], cl_learnt: &mut [u8], cl_del: &mut [u8],
  cl_lbd: &mut [u32], cl_act: &mut [f64], cl_lits: &mut [u32],
  locked: &mut [u32], red_cands: &mut [u32],
  w_head: &mut [u32], w_tail: &mut [u32], ch_next: &mut [u32], ch_len: &mut [u8],
  w_ent: &mut [u64], ch_free: &mut [u32], max_chunks: usize,
  ch_meta: &mut [usize], hsz: &mut [usize], trail_meta: &mut [usize],
  props_box: &mut [u64], err_box: &mut [i32], drat_meta: &mut [usize]
) -> i32
  requires out_stats.len() >= 8usize
  requires ch_meta.len() >= 2usize
  requires hsz.len() >= 1usize
  requires trail_meta.len() >= 2usize
  requires props_box.len() >= 1usize
  requires err_box.len() >= 1usize
  requires drat_meta.len() >= 2usize
  requires ch_next.len() >= max_chunks
  requires ch_len.len() >= max_chunks
  requires learnt.len() >= 4usize
  requires tmp_cl.len() >= 4usize
{
  for i in 0usize..8usize { out_stats[i] = 0u64 }
  let nv_alloc: usize = if nvars > 0usize { nvars } else { 1usize }
  if nvars > nv_alloc || nvars * 2usize > lval.len() || nvars * 2usize > w_head.len() || nvars * 2usize > w_tail.len() { return ERR_CAPACITY }
  if nvars > saved_phase.len() || nvars > level.len() || nvars > reason.len() || nvars > act.len() { return ERR_CAPACITY }
  if nvars > heap.len() || nvars > heap_pos.len() || nvars > seen.len() || nvars > seen_list.len() { return ERR_CAPACITY }
  if nvars > trail.len() || nvars + 1usize > trail_lim.len() || nvars + 2usize > lbd_mark.len() { return ERR_CAPACITY }
  if nvars > out_model.len() || nv_alloc + 4usize > tmp_cl.len() || nv_alloc + 4usize > learnt.len() { return ERR_CAPACITY }
  if n_orig > orig_off.len() || n_orig > orig_len.len() { return ERR_CAPACITY }
  if max_clauses > cl_span.len() || max_clauses > cl_learnt.len() || max_clauses > cl_del.len() { return ERR_CAPACITY }
  if max_clauses > cl_lbd.len() || max_clauses > cl_act.len() || max_clauses > locked.len() || max_clauses > red_cands.len() { return ERR_CAPACITY }
  if max_lits > cl_lits.len() { return ERR_CAPACITY }

    ch_meta[0usize] = 0usize; ch_meta[1usize] = 0usize
    hsz[0usize] = nvars
    trail_meta[0usize] = 0usize; trail_meta[1usize] = 0usize
    props_box[0usize] = 0u64
    err_box[0usize] = OK
    drat_meta[0usize] = 0usize; drat_meta[1usize] = 0usize

    for v in 0usize..nvars {
      lval[v << 1usize] = VAL_UNDEF
      lval[(v << 1usize) | 1usize] = VAL_UNDEF
      saved_phase[v] = 1u8
      level[v] = 0u32
      reason[v] = NONE_U32
      act[v] = 0.0f64
      heap[v] = v as u32
      heap_pos[v] = v as u32
      seen[v] = 0u8
      lbd_mark[v] = 0u32
    }
    lbd_mark[nvars] = 0u32
    lbd_mark[nvars + 1usize] = 0u32
    for li in 0usize..(nvars * 2usize) {
      w_head[li] = NONE_U32
      w_tail[li] = NONE_U32
    }

    let mut n_clauses: usize = 0usize
    let mut lits_used: usize = 0usize
    let mut unsat_init: bool = false

    // Load original clauses (deduplicate, skip tautologies, handle empty/unit)
    for ci in 0usize..n_orig {
      let off: usize = orig_off[ci] as usize
      let cl: usize = orig_len[ci] as usize
      if cl == 0usize {
        unsat_init = true
        break
      }
      if cl > nv_alloc + 4usize { return ERR_CAPACITY }
      for j in 0usize..cl { tmp_cl[j] = orig_lits[off + j] }
      sort_u32_small(tmp_cl, cl)
      let mut ulen: usize = 0usize
      let mut taut: bool = false
      let mut j: usize = 0usize
      while j < cl {
        let lit: u32 = tmp_cl[j]
        if ulen > 0usize {
          let prev_l: u32 = tmp_cl[ulen - 1usize]
          if prev_l == lit {
            j = j + 1usize
            continue
          }
          if (prev_l ^ 1u32) == lit {
            taut = true
            break
          }
        }
        tmp_cl[ulen] = lit
        ulen = ulen + 1usize
        j = j + 1usize
      }
      if taut { continue }
      if ulen == 0usize {
        unsat_init = true
        break
      }
      if ulen == 1usize {
        let u: u32 = tmp_cl[0usize]
        let uv: u8 = lval[u as usize]
        if uv == VAL_FALSE {
          unsat_init = true
          break
        }
        if uv == VAL_UNDEF {
          lval[u as usize] = VAL_TRUE
          lval[(u ^ 1u32) as usize] = VAL_FALSE
          let vi: usize = (u >> 1u32) as usize
          saved_phase[vi] = (u & 1u32) as u8
          level[vi] = 0u32
          reason[vi] = NONE_U32
          let tl: usize = trail_meta[0usize]
          trail[tl] = u
          trail_meta[0usize] = tl + 1usize
        }
        continue
      }
      if n_clauses >= max_clauses || lits_used + ulen > max_lits { return ERR_CAPACITY }
      let cid: u32 = n_clauses as u32
      cl_span[n_clauses] = ((ulen as u64) << 32u64) | (lits_used as u64)
      cl_learnt[n_clauses] = 0u8
      cl_del[n_clauses] = 0u8
      cl_lbd[n_clauses] = 0u32
      cl_act[n_clauses] = 0.0f64
      locked[n_clauses] = 0u32
      for m in 0usize..ulen {
        cl_lits[lits_used + m] = tmp_cl[m]
      }
      lits_used = lits_used + ulen
      n_clauses = n_clauses + 1usize
      let is_b: u64 = if ulen == 2usize { 1u64 } else { 0u64 }
      let w1: i32 = w_add(tmp_cl[0usize], cid, tmp_cl[1usize], is_b, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
      if w1 != OK { return w1 }
      let w2: i32 = w_add(tmp_cl[1usize], cid, tmp_cl[0usize], is_b, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
      if w2 != OK { return w2 }
    }

    if unsat_init {
      if record_drat {
        let drc: i32 = drat_emit_clause(0u8, learnt, 0usize, 0usize, drat_is_del, drat_off, drat_len, drat_lits, drat_meta, max_drat_steps, max_drat_lits)
        if drc != OK { return drc }
      }
      out_stats[6usize] = drat_meta[0usize] as u64
      out_stats[7usize] = drat_meta[1usize] as u64
      return STATUS_UNSAT
    }

    let mut cur_lvl: u32 = 0u32
    let mut var_inc: f64 = 1.0f64
    let mut cla_inc: f64 = 1.0f64
    let mut conflicts: u64 = 0u64
    let mut decisions: u64 = 0u64
    let mut restarts: u64 = 0u64
    let mut learnt_added: u64 = 0u64
    let mut learnt_deleted: u64 = 0u64
    let mut n_active_learnts: usize = 0usize
    let mut max_learnts: usize = if init_reduce_override > 0usize {
      init_reduce_override
    } else {
      let third: usize = n_orig / 3usize
      if third > 200usize { third } else { 200usize }
    }
    let mut restart_idx: u64 = 1u64
    let mut next_restart: u64 = 100u64 * luby(restart_idx)
    let mut lbd_stamp: u32 = 0u32
    let mut lock_stamp: u32 = 0u32

    while true {
      let confl0: u32 = cdcl_propagate(
        lval, level, reason, trail, trail_meta, cur_lvl,
        cl_span, cl_del, cl_lits,
        w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks,
        props_box, err_box
      )
      if err_box[0usize] != OK { return err_box[0usize] }

      if confl0 != NONE_U32 {
        conflicts = conflicts + 1u64
        if conflict_limit > 0u64 && conflicts > conflict_limit {
          return ERR_CONFLICT_LIMIT
        }
        if cur_lvl == 0u32 {
          if record_drat {
            let drc: i32 = drat_emit_clause(0u8, learnt, 0usize, 0usize, drat_is_del, drat_off, drat_len, drat_lits, drat_meta, max_drat_steps, max_drat_lits)
            if drc != OK { return drc }
          }
          out_stats[0usize] = conflicts
          out_stats[1usize] = decisions
          out_stats[2usize] = props_box[0usize]
          out_stats[3usize] = restarts
          out_stats[4usize] = learnt_added
          out_stats[5usize] = learnt_deleted
          out_stats[6usize] = drat_meta[0usize] as u64
          out_stats[7usize] = drat_meta[1usize] as u64
          return STATUS_UNSAT
        }

        // 1-UIP Conflict Analysis
        let mut learnt_len: usize = 1usize
        let mut path_c: usize = 0usize
        let mut seen_cnt: usize = 0usize
        let mut t_idx: usize = trail_meta[0usize]
        let mut p: u32 = NONE_U32
        let mut cc: u32 = confl0

        while true {
          let ccu: usize = cc as usize
          if ccu >= cl_learnt.len() || ccu >= cl_act.len() || ccu >= cl_span.len() { return ERR_CAPACITY }
          if cl_learnt[ccu] != 0u8 {
            cl_act[ccu] = cl_act[ccu] + cla_inc
            if cl_act[ccu] > CLA_RESCALE_LIM {
              if n_clauses > cl_learnt.len() || n_clauses > cl_act.len() { return ERR_CAPACITY }
              for ci in 0usize..n_clauses {
                if cl_learnt[ci] != 0u8 { cl_act[ci] = cl_act[ci] * CLA_RESCALE_FAC }
              }
              cla_inc = cla_inc * CLA_RESCALE_FAC
            }
          }
          let csp: u64 = cl_span[ccu]
          let coff: usize = (csp as u32) as usize
          let cln: usize = (csp >> 32u64) as usize
          if coff > cl_lits.len() || cln > cl_lits.len() - coff { return ERR_CAPACITY }
          let mut j: usize = 0usize
          while j < cln {
            let q: u32 = cl_lits[coff + j]
            if q == p { j = j + 1usize; continue }
            let qv: usize = (q >> 1u32) as usize
            if qv >= seen.len() || qv >= level.len() || qv >= act.len() || qv >= heap_pos.len() { return ERR_CAPACITY }
            if seen[qv] == 0u8 && level[qv] > 0u32 {
              seen[qv] = 1u8
              if seen_cnt >= seen_list.len() { return ERR_CAPACITY }
              seen_list[seen_cnt] = qv as u32
              seen_cnt = seen_cnt + 1usize
              // VSIDS bump
              act[qv] = act[qv] + var_inc
              if act[qv] > VAR_RESCALE_LIM {
                for vv in 0usize..nvars { act[vv] = act[vv] * VAR_RESCALE_FAC }
                var_inc = var_inc * VAR_RESCALE_FAC
              }
              if heap_pos[qv] != NONE_U32 {
                heap_sift_up(heap_pos[qv] as usize, heap, heap_pos, act)
              }
              if level[qv] >= cur_lvl {
                path_c = path_c + 1usize
              } else {
                if learnt_len >= learnt.len() { return ERR_CAPACITY }
                learnt[learnt_len] = q
                learnt_len = learnt_len + 1usize
              }
            }
            j = j + 1usize
          }

          // Walk trail backwards to next seen literal
          while t_idx > 0usize {
            t_idx = t_idx - 1usize
            let tv: usize = (trail[t_idx] >> 1u32) as usize
            if seen[tv] != 0u8 { break }
          }
          p = trail[t_idx]
          seen[(p >> 1u32) as usize] = 0u8
          if path_c > 0usize { path_c = path_c - 1usize }
          if path_c == 0usize { break }
          cc = reason[(p >> 1u32) as usize]
        }

        learnt[0usize] = p ^ 1u32

        // Local 1-level redundant-literal minimization (preserves RUP)
        let mut j_out: usize = 1usize
        let mut i_min: usize = 1usize
        while i_min < learnt_len {
          let ql: u32 = learnt[i_min]
          let qv: usize = (ql >> 1u32) as usize
          let rc_id: u32 = reason[qv]
          let mut redundant: bool = false
          if rc_id != NONE_U32 {
            let rsp: u64 = cl_span[rc_id as usize]
            let roff: usize = (rsp as u32) as usize
            let rlen: usize = (rsp >> 32u64) as usize
            redundant = true
            let mut rk: usize = 0usize
            while rk < rlen {
              let rv: usize = (cl_lits[roff + rk] >> 1u32) as usize
              if rv != qv && level[rv] > 0u32 && seen[rv] == 0u8 {
                redundant = false
                break
              }
              rk = rk + 1usize
            }
          }
          if !redundant {
            learnt[j_out] = ql
            j_out = j_out + 1usize
          }
          i_min = i_min + 1usize
        }
        learnt_len = j_out

        // Clear seen marks
        for si in 0usize..seen_cnt {
          seen[seen_list[si] as usize] = 0u8
        }

        // Compute backtrack level and place highest-level literal at learnt[1]
        let mut bt_lvl: u32 = 0u32
        if learnt_len > 1usize {
          let mut max_i: usize = 1usize
          let mut max_l: u32 = level[(learnt[1usize] >> 1u32) as usize]
          let mut k: usize = 2usize
          while k < learnt_len {
            let kl: u32 = level[(learnt[k] >> 1u32) as usize]
            if kl > max_l {
              max_l = kl
              max_i = k
            }
            k = k + 1usize
          }
          let sw_l: u32 = learnt[1usize]
          learnt[1usize] = learnt[max_i]
          learnt[max_i] = sw_l
          bt_lvl = max_l
        }

        // Compute LBD (distinct decision levels in learnt)
        lbd_stamp = lbd_stamp + 1u32
        let mut lbd: u32 = 1u32
        lbd_mark[cur_lvl as usize] = lbd_stamp
        let mut k_lbd: usize = 1usize
        while k_lbd < learnt_len {
          let lv: usize = level[(learnt[k_lbd] >> 1u32) as usize] as usize
          if lbd_mark[lv] != lbd_stamp {
            lbd_mark[lv] = lbd_stamp
            lbd = lbd + 1u32
          }
          k_lbd = k_lbd + 1usize
        }

        // Emit learned clause to DRAT proof
        if record_drat {
          let drc: i32 = drat_emit_clause(0u8, learnt, 0usize, learnt_len, drat_is_del, drat_off, drat_len, drat_lits, drat_meta, max_drat_steps, max_drat_lits)
          if drc != OK { return drc }
        }

        // Non-chronological backtrack to bt_lvl
        let target_tl: usize = trail_lim[bt_lvl as usize] as usize
        let mut tl_cur: usize = trail_meta[0usize]
        while tl_cur > target_tl {
          tl_cur = tl_cur - 1usize
          let ul: u32 = trail[tl_cur]
          let uv: usize = (ul >> 1u32) as usize
          saved_phase[uv] = (ul & 1u32) as u8
          lval[ul as usize] = VAL_UNDEF
          lval[(ul ^ 1u32) as usize] = VAL_UNDEF
          reason[uv] = NONE_U32
          let hi_rc: i32 = heap_insert(uv as u32, hsz, heap, heap_pos, act)
          if hi_rc != OK { return hi_rc }
        }
        trail_meta[0usize] = target_tl
        trail_meta[1usize] = target_tl
        cur_lvl = bt_lvl

        // Assert learnt[0] and add learned clause if len >= 2
        if learnt_len == 1usize {
          let u0: u32 = learnt[0usize]
          let uv: usize = (u0 >> 1u32) as usize
          lval[u0 as usize] = VAL_TRUE
          lval[(u0 ^ 1u32) as usize] = VAL_FALSE
          saved_phase[uv] = (u0 & 1u32) as u8
          level[uv] = 0u32
          reason[uv] = NONE_U32
          trail[target_tl] = u0
          trail_meta[0usize] = target_tl + 1usize
          learnt_added = learnt_added + 1u64
        } else {
          if n_clauses >= max_clauses || lits_used + learnt_len > max_lits { return ERR_CAPACITY }
          let ncid: u32 = n_clauses as u32
          cl_span[n_clauses] = ((learnt_len as u64) << 32u64) | (lits_used as u64)
          cl_learnt[n_clauses] = 1u8
          cl_del[n_clauses] = 0u8
          cl_lbd[n_clauses] = lbd
          cl_act[n_clauses] = cla_inc
          locked[n_clauses] = 0u32
          for m in 0usize..learnt_len {
            cl_lits[lits_used + m] = learnt[m]
          }
          lits_used = lits_used + learnt_len
          n_clauses = n_clauses + 1usize
          n_active_learnts = n_active_learnts + 1usize
          learnt_added = learnt_added + 1u64

          let is_b: u64 = if learnt_len == 2usize { 1u64 } else { 0u64 }
          let w1: i32 = w_add(learnt[0usize], ncid, learnt[1usize], is_b, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
          if w1 != OK { return w1 }
          let w2: i32 = w_add(learnt[1usize], ncid, learnt[0usize], is_b, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
          if w2 != OK { return w2 }

          let u0: u32 = learnt[0usize]
          let uv: usize = (u0 >> 1u32) as usize
          lval[u0 as usize] = VAL_TRUE
          lval[(u0 ^ 1u32) as usize] = VAL_FALSE
          saved_phase[uv] = (u0 & 1u32) as u8
          level[uv] = cur_lvl
          reason[uv] = ncid
          trail[target_tl] = u0
          trail_meta[0usize] = target_tl + 1usize
        }

        // Decay VSIDS & clause activity
        var_inc = var_inc * VAR_DECAY_INV
        cla_inc = cla_inc * CLA_DECAY_INV
      } else {
        // No conflict after propagation
        // Check Luby restart
        if conflicts >= next_restart && cur_lvl > 0u32 {
          restarts = restarts + 1u64
          restart_idx = restart_idx + 1u64
          next_restart = conflicts + 100u64 * luby(restart_idx)
          let target_tl: usize = trail_lim[0usize] as usize
          let mut tl_cur: usize = trail_meta[0usize]
          while tl_cur > target_tl {
            tl_cur = tl_cur - 1usize
            let ul: u32 = trail[tl_cur]
            let uv: usize = (ul >> 1u32) as usize
            saved_phase[uv] = (ul & 1u32) as u8
            lval[ul as usize] = VAL_UNDEF
            lval[(ul ^ 1u32) as usize] = VAL_UNDEF
            reason[uv] = NONE_U32
            let hi_rc: i32 = heap_insert(uv as u32, hsz, heap, heap_pos, act)
            if hi_rc != OK { return hi_rc }
          }
          trail_meta[0usize] = target_tl
          trail_meta[1usize] = target_tl
          cur_lvl = 0u32
        }

        // Check clause-DB reduction (never delete locked, binary, or glue<=2 clauses)
        if n_active_learnts >= max_learnts {
          lock_stamp = lock_stamp + 1u32
          let tl_now: usize = trail_meta[0usize]
          for ti in 0usize..tl_now {
            let rv: usize = (trail[ti] >> 1u32) as usize
            let rcid: u32 = reason[rv]
            if rcid != NONE_U32 && (rcid as usize) < n_clauses {
              locked[rcid as usize] = lock_stamp
            }
          }
          let mut ccnt: usize = 0usize
          for ci in 0usize..n_clauses {
            if cl_learnt[ci] != 0u8 && cl_del[ci] == 0u8 && locked[ci] != lock_stamp && ((cl_span[ci] >> 32u64) as u32) > 2u32 && cl_lbd[ci] > 2u32 {
              red_cands[ccnt] = ci as u32
              ccnt = ccnt + 1usize
            }
          }
          if ccnt >= 2usize {
            if ccnt > red_cands.len() { return ERR_CAPACITY }
            sort_reduce_cands(red_cands, ccnt, cl_lbd, cl_act)
            let del_n: usize = ccnt >> 1usize
            for di in 0usize..del_n {
              let dcid: usize = red_cands[di] as usize
              cl_del[dcid] = 1u8
              if n_active_learnts > 0usize { n_active_learnts = n_active_learnts - 1usize }
              learnt_deleted = learnt_deleted + 1u64
              if record_drat {
                let dsp: u64 = cl_span[dcid]
                let drc: i32 = drat_emit_clause(1u8, cl_lits, (dsp as u32) as usize, (dsp >> 32u64) as usize, drat_is_del, drat_off, drat_len, drat_lits, drat_meta, max_drat_steps, max_drat_lits)
                if drc != OK { return drc }
              }
            }
            let swrc: i32 = w_sweep_deleted(nvars * 2usize, cl_del, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta)
            if swrc != OK { return swrc }
          }
          max_learnts = max_learnts + (max_learnts / 10usize) + 100usize
        }

        // Pick next decision variable from VSIDS max-heap
        let mut pick: u32 = NONE_U32
        while hsz[0usize] > 0usize {
          let cand_v: u32 = heap_pop(hsz, heap, heap_pos, act)
          if lval[(cand_v << 1u32) as usize] == VAL_UNDEF {
            pick = cand_v
            break
          }
        }
        if pick == NONE_U32 {
          // All variables assigned without conflict -> SAT!
          for v in 0usize..nvars {
            out_model[v] = lval[v << 1usize]
          }
          out_stats[0usize] = conflicts
          out_stats[1usize] = decisions
          out_stats[2usize] = props_box[0usize]
          out_stats[3usize] = restarts
          out_stats[4usize] = learnt_added
          out_stats[5usize] = learnt_deleted
          out_stats[6usize] = drat_meta[0usize] as u64
          out_stats[7usize] = drat_meta[1usize] as u64
          return STATUS_SAT
        }

        // Make decision using saved phase
        decisions = decisions + 1u64
        trail_lim[cur_lvl as usize] = trail_meta[0usize] as u32
        cur_lvl = cur_lvl + 1u32
        let pv: usize = pick as usize
        let dlit: u32 = (pick << 1u32) | (saved_phase[pv] as u32)
        lval[dlit as usize] = VAL_TRUE
        lval[(dlit ^ 1u32) as usize] = VAL_FALSE
        level[pv] = cur_lvl
        reason[pv] = NONE_U32
        let tl: usize = trail_meta[0usize]
        trail[tl] = dlit
        trail_meta[0usize] = tl + 1usize
      }
    }
    return STATUS_UNSAT
}

fn cdcl_solve(
  nvars: usize, n_orig: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  record_drat: bool, init_reduce_override: usize, conflict_limit: u64,
  max_clauses: usize, max_lits: usize,
  out_model: &mut [u8],
  drat_is_del: &mut [u8], drat_off: &mut [u32], drat_len: &mut [u32], drat_lits: &mut [u32],
  max_drat_steps: usize, max_drat_lits: usize,
  out_stats: &mut [u64]
) -> i32 {
  if out_stats.len() < 8usize { return ERR_CAPACITY }
  let nv_alloc: usize = if nvars > 0usize { nvars } else { 1usize }
  let nl_alloc: usize = nv_alloc * 2usize
  let max_chunks: usize = (max_clauses * 4usize) / W_CHUNK + nl_alloc + 256usize
  region sr {
    let mut lval = alloc<u8>(nl_alloc) in sr
    let mut saved_phase = alloc<u8>(nv_alloc) in sr
    let mut level = alloc<u32>(nv_alloc) in sr
    let mut reason = alloc<u32>(nv_alloc) in sr
    let mut act = alloc<f64>(nv_alloc) in sr
    let mut heap = alloc<u32>(nv_alloc) in sr
    let mut heap_pos = alloc<u32>(nv_alloc) in sr
    let mut seen = alloc<u8>(nv_alloc) in sr
    let mut seen_list = alloc<u32>(nv_alloc) in sr
    let mut trail = alloc<u32>(nv_alloc) in sr
    let mut trail_lim = alloc<u32>(nv_alloc + 1usize) in sr
    let mut learnt = alloc<u32>(nv_alloc + 4usize) in sr
    let mut lbd_mark = alloc<u32>(nv_alloc + 2usize) in sr
    let mut tmp_cl = alloc<u32>(nv_alloc + 4usize) in sr
    if learnt.len() < 4usize || tmp_cl.len() < 4usize { return ERR_CAPACITY }
    let mut cl_span = alloc<u64>(max_clauses) in sr
    let mut cl_learnt = alloc<u8>(max_clauses) in sr
    let mut cl_del = alloc<u8>(max_clauses) in sr
    let mut cl_lbd = alloc<u32>(max_clauses) in sr
    let mut cl_act = alloc<f64>(max_clauses) in sr
    let mut cl_lits = alloc<u32>(max_lits) in sr
    let mut locked = alloc<u32>(max_clauses) in sr
    let mut red_cands = alloc<u32>(max_clauses) in sr
    let mut w_head = alloc<u32>(nl_alloc) in sr
    let mut w_tail = alloc<u32>(nl_alloc) in sr
    let mut ch_next = alloc<u32>(max_chunks) in sr
    let mut ch_len = alloc<u8>(max_chunks) in sr
    let mut w_ent = alloc<u64>(max_chunks * W_CHUNK) in sr
    let mut ch_free = alloc<u32>(max_chunks) in sr
    let mut ch_meta = alloc<usize>(2usize) in sr
    let mut hsz = alloc<usize>(1usize) in sr
    let mut trail_meta = alloc<usize>(2usize) in sr
    let mut props_box = alloc<u64>(1usize) in sr
    let mut err_box = alloc<i32>(1usize) in sr
    let mut drat_meta = alloc<usize>(2usize) in sr
    return cdcl_solve_ws(
      nvars, n_orig, orig_off, orig_len, orig_lits,
      record_drat, init_reduce_override, conflict_limit, max_clauses, max_lits,
      out_model, drat_is_del, drat_off, drat_len, drat_lits, max_drat_steps, max_drat_lits, out_stats,
      lval, saved_phase, level, reason, act, heap, heap_pos, seen, seen_list, trail, trail_lim,
      learnt, lbd_mark, tmp_cl, cl_span, cl_learnt, cl_del, cl_lbd, cl_act, cl_lits,
      locked, red_cands, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, max_chunks,
      ch_meta, hsz, trail_meta, props_box, err_box, drat_meta
    )
  }
}

// ============================================================================
// 7. Standalone Independent DRAT (RUP + RAT) Proof Verifier & ASCII Codec
// ============================================================================

fn hash_sorted_lits(lits: &[u32], off: usize, clen: usize) -> u64 {
  let mut h: u64 = fnv1a_u64(FNV_OFFSET, clen as u64)
  for i in 0usize..clen {
    h = fnv1a_u32(h, lits[off + i])
  }
  return h
}

fn drat_serialize(
  n_steps: usize,
  drat_is_del: &[u8], drat_off: &[u32], drat_len: &[u32], drat_lits: &[u32],
  out_buf: &mut [u8], out_len: &mut [usize]
) -> i32
  requires n_steps <= drat_is_del.len()
  requires n_steps <= drat_off.len()
  requires n_steps <= drat_len.len()
  requires out_len.len() >= 1usize
{
  let cap: usize = out_buf.len()
  let mut pos: usize = 0usize
  for s in 0usize..n_steps {
    if drat_is_del[s] != 0u8 {
      if pos + 2usize > cap { return ERR_CAPACITY }
      out_buf[pos] = 100u8
      out_buf[pos + 1usize] = 32u8
      pos = pos + 2usize
    }
    let off: usize = drat_off[s] as usize
    let cl: usize = drat_len[s] as usize
    for j in 0usize..cl {
      if pos + 20usize > cap { return ERR_CAPACITY }
      let n: usize = write_i64_dec(out_buf, pos, lit_to_dimacs(drat_lits[off + j]))
      pos = pos + n
      out_buf[pos] = 32u8
      pos = pos + 1usize
    }
    if pos + 2usize > cap { return ERR_CAPACITY }
    out_buf[pos] = 48u8
    out_buf[pos + 1usize] = 10u8
    pos = pos + 2usize
  }
  out_len[0usize] = pos
  return OK
}

fn drat_parse_bytes(
  src: &[u8], src_len: usize, nvars: usize,
  drat_is_del: &mut [u8], drat_off: &mut [u32], drat_len: &mut [u32], drat_lits: &mut [u32],
  max_steps: usize, max_dlits: usize, out_meta: &mut [usize]
) -> i32
  requires src_len <= src.len()
  requires max_steps <= drat_is_del.len()
  requires max_steps <= drat_off.len()
  requires max_steps <= drat_len.len()
  requires max_dlits <= drat_lits.len()
  requires out_meta.len() >= 2usize
{
  let mut k: usize = 0usize
  while k < src_len {
    if src[k] == 0u8 { return ERR_NUL_BYTE }
    k = k + 1usize
  }
  let mut pos: usize = 0usize
  let mut n_steps: usize = 0usize
  let mut dl_pos: usize = 0usize
  let mut cur_start: usize = 0usize
  let mut cur_del: u8 = 0u8
  let mut in_step: bool = false
  let mut at_line_start: bool = true

  while pos < src_len {
    let c: u8 = src[pos]
    if is_hspace(c) {
      pos = pos + 1usize
    } else if c == 10u8 || c == 13u8 {
      pos = pos + 1usize
      at_line_start = true
    } else if at_line_start && !in_step && c == 99u8 {
      if pos + 1usize < src_len && !is_ws(src[pos + 1usize]) { return ERR_DRAT_SYNTAX }
      while pos < src_len && src[pos] != 10u8 { pos = pos + 1usize }
      at_line_start = true
    } else if !in_step && c == 100u8 {
      // 'd' deletion prefix
      pos = pos + 1usize
      if pos >= src_len || !is_ws(src[pos]) { return ERR_DRAT_SYNTAX }
      cur_del = 1u8
      in_step = true
      at_line_start = false
    } else {
      at_line_start = false
      let mut neg: bool = false
      if c == 45u8 {
        neg = true
        pos = pos + 1usize
      }
      if pos >= src_len || !is_digit(src[pos]) { return ERR_DRAT_SYNTAX }
      let mut mag: u64 = 0u64
      while pos < src_len && is_digit(src[pos]) {
        mag = mag * 10u64 + ((src[pos] - 48u8) as u64)
        if mag > 100000000u64 { return ERR_DRAT_SYNTAX }
        pos = pos + 1usize
      }
      if pos < src_len && !is_ws(src[pos]) { return ERR_DRAT_SYNTAX }
      if mag == 0u64 {
        if neg { return ERR_DRAT_SYNTAX }
        if n_steps >= max_steps { return ERR_CAPACITY }
        drat_is_del[n_steps] = cur_del
        drat_off[n_steps] = cur_start as u32
        drat_len[n_steps] = (dl_pos - cur_start) as u32
        n_steps = n_steps + 1usize
        cur_start = dl_pos
        cur_del = 0u8
        in_step = false
      } else {
        if (mag as usize) > nvars { return ERR_VAR_RANGE }
        if dl_pos >= max_dlits { return ERR_CAPACITY }
        let v0: u32 = (mag - 1u64) as u32
        drat_lits[dl_pos] = (v0 << 1u32) | (if neg { 1u32 } else { 0u32 })
        dl_pos = dl_pos + 1usize
        in_step = true
      }
    }
  }
  if in_step { return ERR_UNTERMINATED }
  out_meta[0usize] = n_steps
  out_meta[1usize] = dl_pos
  return OK
}

fn v_propagate(
  v_lval: &mut [u8], v_trail: &mut [u32], v_tmeta: &mut [usize],
  v_cl_span: &[u64], v_cl_del: &[u8], v_cl_lits: &mut [u32],
  w_head: &mut [u32], w_tail: &mut [u32],
  ch_next: &mut [u32], ch_len: &mut [u8],
  w_ent: &mut [u64],
  ch_free: &mut [u32], ch_meta: &mut [usize], max_chunks: usize,
  out_err: &mut [i32]
) -> bool
  requires v_tmeta.len() >= 2usize
  requires ch_meta.len() >= 2usize
  requires ch_next.len() >= max_chunks
  requires ch_len.len() >= max_chunks
  requires out_err.len() >= 1usize
{
  let mut qh: usize = v_tmeta[1usize]
  let mut tlen: usize = v_tmeta[0usize]

  while qh < tlen {
    if qh >= v_trail.len() {
      out_err[0usize] = ERR_CAPACITY
      v_tmeta[0usize] = tlen
      v_tmeta[1usize] = tlen
      return false
    }
    let p: u32 = v_trail[qh]
    qh = qh + 1usize
    let flit: u32 = p ^ 1u32
    let fli: usize = flit as usize
    if fli >= w_head.len() || fli >= w_tail.len() {
      out_err[0usize] = ERR_CAPACITY
      v_tmeta[0usize] = tlen
      v_tmeta[1usize] = tlen
      return false
    }

    let mut prev: u32 = NONE_U32
    let mut cur: u32 = w_head[fli]
    while cur != NONE_U32 {
      let cu: usize = cur as usize
      if cu >= max_chunks {
        out_err[0usize] = ERR_CAPACITY
        v_tmeta[0usize] = tlen
        v_tmeta[1usize] = tlen
        return false
      }
      let nxt: u32 = ch_next[cu]
      let olen: usize = ch_len[cu] as usize
      let base: usize = cu * W_CHUNK
      if olen > W_CHUNK || base + olen > w_ent.len() {
        out_err[0usize] = ERR_CAPACITY
        v_tmeta[0usize] = tlen
        v_tmeta[1usize] = tlen
        return false
      }
      let mut dst: usize = 0usize
      let mut s: usize = 0usize
      let mut hit_confl: bool = false

      while s < olen {
        let ent: u64 = w_ent[base + s]
        let cid: u32 = (ent as u32) >> 1u32
        let cidu: usize = cid as usize
        if cidu >= v_cl_del.len() {
          out_err[0usize] = ERR_CAPACITY
          v_tmeta[0usize] = tlen
          v_tmeta[1usize] = tlen
          return false
        }
        if v_cl_del[cidu] != 0u8 {
          s = s + 1usize
          continue
        }
        let blk: u32 = (ent >> 32u64) as u32
        let blku: usize = blk as usize
        if blku >= v_lval.len() {
          out_err[0usize] = ERR_CAPACITY
          v_tmeta[0usize] = tlen
          v_tmeta[1usize] = tlen
          return false
        }
        let bval: u8 = v_lval[blku]
        if bval == VAL_TRUE {
          if dst != s {
            if base + dst >= w_ent.len() {
              out_err[0usize] = ERR_CAPACITY
              v_tmeta[0usize] = tlen
              v_tmeta[1usize] = tlen
              return false
            }
            w_ent[base + dst] = ent
          }
          dst = dst + 1usize
          s = s + 1usize
          continue
        }
        if (ent & 1u64) != 0u64 {
          // Binary clause fast path: other lit is blk
          if dst != s {
            if base + dst >= w_ent.len() {
              out_err[0usize] = ERR_CAPACITY
              v_tmeta[0usize] = tlen
              v_tmeta[1usize] = tlen
              return false
            }
            w_ent[base + dst] = ent
          }
          dst = dst + 1usize
          if bval == VAL_FALSE {
            hit_confl = true
            let mut rem: usize = s + 1usize
            while rem < olen {
              if dst != rem {
                if base + dst >= w_ent.len() {
                  out_err[0usize] = ERR_CAPACITY
                  v_tmeta[0usize] = tlen
                  v_tmeta[1usize] = tlen
                  return false
                }
                w_ent[base + dst] = w_ent[base + rem]
              }
              dst = dst + 1usize
              rem = rem + 1usize
            }
            ch_len[cu] = dst as u8
            break
          }
          let nblk: usize = (blk ^ 1u32) as usize
          if nblk >= v_lval.len() || tlen >= v_trail.len() {
            out_err[0usize] = ERR_CAPACITY
            v_tmeta[0usize] = tlen
            v_tmeta[1usize] = tlen
            return false
          }
          v_lval[blku] = VAL_TRUE
          v_lval[nblk] = VAL_FALSE
          v_trail[tlen] = blk
          tlen = tlen + 1usize
          s = s + 1usize
          continue
        }
        if cidu >= v_cl_span.len() {
          out_err[0usize] = ERR_CAPACITY
          v_tmeta[0usize] = tlen
          v_tmeta[1usize] = tlen
          return false
        }
        let sp: u64 = v_cl_span[cidu]
        let off: usize = (sp as u32) as usize
        let cln: usize = (sp >> 32u64) as usize
        if cln < 2usize || off > v_cl_lits.len() || cln > v_cl_lits.len() - off {
          out_err[0usize] = ERR_CAPACITY
          v_tmeta[0usize] = tlen
          v_tmeta[1usize] = tlen
          return false
        }
        let l0: u32 = v_cl_lits[off]
        let mut first: u32 = l0
        if l0 == flit {
          first = v_cl_lits[off + 1usize]
          v_cl_lits[off] = first
          v_cl_lits[off + 1usize] = flit
        }
        let fu: usize = first as usize
        if fu >= v_lval.len() {
          out_err[0usize] = ERR_CAPACITY
          v_tmeta[0usize] = tlen
          v_tmeta[1usize] = tlen
          return false
        }
        let fval: u8 = v_lval[fu]
        if fval == VAL_TRUE {
          if base + dst >= w_ent.len() {
            out_err[0usize] = ERR_CAPACITY
            v_tmeta[0usize] = tlen
            v_tmeta[1usize] = tlen
            return false
          }
          w_ent[base + dst] = ((first as u64) << 32u64) | ((cid as u64) << 1u64)
          dst = dst + 1usize
          s = s + 1usize
          continue
        }
        let mut found_k: usize = 0usize
        let mut k: usize = 2usize
        while k < cln {
          let rl_k: usize = v_cl_lits[off + k] as usize
          if rl_k >= v_lval.len() {
            out_err[0usize] = ERR_CAPACITY
            v_tmeta[0usize] = tlen
            v_tmeta[1usize] = tlen
            return false
          }
          if v_lval[rl_k] != VAL_FALSE {
            found_k = k
            break
          }
          k = k + 1usize
        }
        if found_k >= 2usize && found_k < cln {
          let repl: u32 = v_cl_lits[off + found_k]
          v_cl_lits[off + 1usize] = repl
          v_cl_lits[off + found_k] = flit
          let rli: usize = repl as usize
          if rli >= w_tail.len() {
            out_err[0usize] = ERR_CAPACITY
            v_tmeta[0usize] = tlen
            v_tmeta[1usize] = tlen
            return false
          }
          let rt: u32 = w_tail[rli]
          let mut wrc: i32 = OK
          if rt != NONE_U32 {
            let rtu: usize = rt as usize
            if rtu >= max_chunks {
              out_err[0usize] = ERR_CAPACITY
              v_tmeta[0usize] = tlen
              v_tmeta[1usize] = tlen
              return false
            }
            let rcl: usize = ch_len[rtu] as usize
            if rcl < W_CHUNK {
              let wi: usize = rtu * W_CHUNK + rcl
              if wi >= w_ent.len() {
                out_err[0usize] = ERR_CAPACITY
                v_tmeta[0usize] = tlen
                v_tmeta[1usize] = tlen
                return false
              }
              w_ent[wi] = ((first as u64) << 32u64) | ((cid as u64) << 1u64)
              ch_len[rtu] = (rcl + 1usize) as u8
            } else {
              wrc = w_add(repl, cid, first, 0u64, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
            }
          } else {
            wrc = w_add(repl, cid, first, 0u64, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
          }
          if wrc != OK {
            let mut rem: usize = s + 1usize
            while rem < olen {
              if dst != rem {
                if base + dst >= w_ent.len() {
                  out_err[0usize] = ERR_CAPACITY
                  v_tmeta[0usize] = tlen
                  v_tmeta[1usize] = tlen
                  return false
                }
                w_ent[base + dst] = w_ent[base + rem]
              }
              dst = dst + 1usize
              rem = rem + 1usize
            }
            ch_len[cu] = dst as u8
            out_err[0usize] = wrc
            v_tmeta[0usize] = tlen
            v_tmeta[1usize] = tlen
            return false
          }
          s = s + 1usize
          continue
        }

        if base + dst >= w_ent.len() {
          out_err[0usize] = ERR_CAPACITY
          v_tmeta[0usize] = tlen
          v_tmeta[1usize] = tlen
          return false
        }
        w_ent[base + dst] = ((first as u64) << 32u64) | ((cid as u64) << 1u64)
        dst = dst + 1usize

        if fval == VAL_FALSE {
          hit_confl = true
          let mut rem: usize = s + 1usize
          while rem < olen {
            if dst != rem {
              if base + dst >= w_ent.len() {
                out_err[0usize] = ERR_CAPACITY
                v_tmeta[0usize] = tlen
                v_tmeta[1usize] = tlen
                return false
              }
              w_ent[base + dst] = w_ent[base + rem]
            }
            dst = dst + 1usize
            rem = rem + 1usize
          }
          ch_len[cu] = dst as u8
          break
        } else {
          let nfu: usize = (first ^ 1u32) as usize
          if nfu >= v_lval.len() || tlen >= v_trail.len() {
            out_err[0usize] = ERR_CAPACITY
            v_tmeta[0usize] = tlen
            v_tmeta[1usize] = tlen
            return false
          }
          v_lval[fu] = VAL_TRUE
          v_lval[nfu] = VAL_FALSE
          v_trail[tlen] = first
          tlen = tlen + 1usize
        }
        s = s + 1usize
      }

      if hit_confl {
        v_tmeta[0usize] = tlen
        v_tmeta[1usize] = tlen
        return true
      }

      if dst == 0usize {
        if prev == NONE_U32 {
          w_head[fli] = nxt
        } else {
          let pu: usize = prev as usize
          if pu >= max_chunks {
            out_err[0usize] = ERR_CAPACITY
            v_tmeta[0usize] = tlen
            v_tmeta[1usize] = tlen
            return false
          }
          ch_next[pu] = nxt
        }
        if nxt == NONE_U32 { w_tail[fli] = prev }
        let ftop: usize = ch_meta[1usize]
        if ftop < ch_free.len() {
          ch_free[ftop] = cur
          ch_meta[1usize] = ftop + 1usize
        }
        cur = nxt
      } else {
        ch_len[cu] = dst as u8
        prev = cur
        cur = nxt
      }
    }
  }
  v_tmeta[0usize] = tlen
  v_tmeta[1usize] = qh
  return false
}

fn v_check_rup(
  cl: &[u32], clen: usize,
  v_lval: &mut [u8], v_trail: &mut [u32], v_tmeta: &mut [usize],
  v_cl_span: &[u64], v_cl_del: &[u8], v_cl_lits: &mut [u32],
  w_head: &mut [u32], w_tail: &mut [u32],
  ch_next: &mut [u32], ch_len: &mut [u8],
  w_ent: &mut [u64],
  ch_free: &mut [u32], ch_meta: &mut [usize], max_chunks: usize,
  out_err: &mut [i32]
) -> bool
  requires v_tmeta.len() >= 2usize
  requires ch_meta.len() >= 2usize
  requires ch_next.len() >= max_chunks
  requires ch_len.len() >= max_chunks
  requires out_err.len() >= 1usize
  requires clen <= cl.len()
{
  let lval_n: usize = v_lval.len()
  let tr_n: usize = v_trail.len()
  let saved_tl: usize = v_tmeta[0usize]
  v_tmeta[1usize] = saved_tl
  let mut conflict: bool = false
  let mut i: usize = 0usize
  while i < clen {
    let neg_l: u32 = cl[i] ^ 1u32
    let nlu: usize = neg_l as usize
    if nlu >= lval_n {
      out_err[0usize] = ERR_CAPACITY
      v_tmeta[0usize] = saved_tl
      v_tmeta[1usize] = saved_tl
      return false
    }
    let lv: u8 = v_lval[nlu]
    if lv == VAL_FALSE {
      conflict = true
      break
    }
    if lv == VAL_UNDEF {
      let plu: usize = (neg_l ^ 1u32) as usize
      let tl: usize = v_tmeta[0usize]
      if plu >= lval_n || tl >= tr_n {
        out_err[0usize] = ERR_CAPACITY
        v_tmeta[0usize] = saved_tl
        v_tmeta[1usize] = saved_tl
        return false
      }
      v_lval[nlu] = VAL_TRUE
      v_lval[plu] = VAL_FALSE
      v_trail[tl] = neg_l
      v_tmeta[0usize] = tl + 1usize
    }
    i = i + 1usize
  }
  if !conflict {
    conflict = v_propagate(
      v_lval, v_trail, v_tmeta,
      v_cl_span, v_cl_del, v_cl_lits,
      w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks,
      out_err
    )
  }
  // Roll back temporary assumptions & propagations
  let mut tl: usize = v_tmeta[0usize]
  if tl > tr_n {
    out_err[0usize] = ERR_CAPACITY
    v_tmeta[0usize] = saved_tl
    v_tmeta[1usize] = saved_tl
    return false
  }
  while tl > saved_tl {
    tl = tl - 1usize
    let ul: u32 = v_trail[tl]
    let ulu: usize = ul as usize
    let nulu: usize = (ul ^ 1u32) as usize
    if ulu >= lval_n || nulu >= lval_n {
      out_err[0usize] = ERR_CAPACITY
      v_tmeta[0usize] = saved_tl
      v_tmeta[1usize] = saved_tl
      return false
    }
    v_lval[ulu] = VAL_UNDEF
    v_lval[nulu] = VAL_UNDEF
  }
  v_tmeta[0usize] = saved_tl
  v_tmeta[1usize] = saved_tl
  return conflict
}

// out_vstats (u64[4]): 0: steps_processed, 1: adds_rup, 2: adds_rat, 3: deletes
fn verify_drat_steps_ws(
  nvars: usize, n_orig: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  n_steps: usize,
  drat_is_del: &[u8], drat_off: &[u32], drat_len: &[u32], drat_lits: &[u32],
  max_clauses: usize, max_lits: usize,
  out_vstats: &mut [u64],
  v_lval: &mut [u8], v_trail: &mut [u32], v_tmeta: &mut [usize],
  tmp: &mut [u32], res_buf: &mut [u32],
  v_cl_span: &mut [u64], v_cl_del: &mut [u8],
  v_cl_lits: &mut [u32], v_sort_lits: &mut [u32],
  ht_head: &mut [u32], ht_next: &mut [u32], ht_hash: &mut [u64], ht_cap: usize,
  w_head: &mut [u32], w_tail: &mut [u32], ch_next: &mut [u32], ch_len: &mut [u8],
  w_ent: &mut [u64], ch_free: &mut [u32], max_chunks: usize,
  ch_meta: &mut [usize], err_box: &mut [i32]
) -> i32
  requires out_vstats.len() >= 4usize
  requires v_tmeta.len() >= 2usize
  requires ch_meta.len() >= 2usize
  requires err_box.len() >= 1usize
  requires ch_next.len() >= max_chunks
  requires ch_len.len() >= max_chunks
{
  for i in 0usize..4usize { out_vstats[i] = 0u64 }
  let nv_alloc: usize = if nvars > 0usize { nvars } else { 1usize }
  if nv_alloc + 4usize > tmp.len() || nvars * 2usize > v_lval.len() || nvars * 2usize > w_head.len() || nvars * 2usize > w_tail.len() { return ERR_CAPACITY }
  if nvars > v_trail.len() || n_orig > orig_off.len() || n_orig > orig_len.len() || n_steps > drat_is_del.len() || n_steps > drat_off.len() || n_steps > drat_len.len() { return ERR_CAPACITY }
  if max_clauses > v_cl_span.len() || max_clauses > v_cl_del.len() || max_clauses > ht_next.len() || max_clauses > ht_hash.len() { return ERR_CAPACITY }
  if max_lits > v_cl_lits.len() || max_lits > v_sort_lits.len() || ht_cap == 0usize || ht_cap > ht_head.len() { return ERR_CAPACITY }
  let ht_mask: usize = ht_cap - 1usize

    v_tmeta[0usize] = 0usize; v_tmeta[1usize] = 0usize
    ch_meta[0usize] = 0usize; ch_meta[1usize] = 0usize
    err_box[0usize] = OK

    for li in 0usize..(nvars * 2usize) {
      v_lval[li] = VAL_UNDEF
      w_head[li] = NONE_U32
      w_tail[li] = NONE_U32
    }
    for hi in 0usize..ht_cap { ht_head[hi] = NONE_U32 }

    let mut n_cl: usize = 0usize
    let mut l_used: usize = 0usize
    let mut v_unsat: bool = false

    // 1. Load original CNF clauses
    for ci in 0usize..n_orig {
      let off: usize = orig_off[ci] as usize
      let cl: usize = orig_len[ci] as usize
      if cl == 0usize {
        v_unsat = true
        continue
      }
      if cl > nv_alloc + 4usize { return ERR_CAPACITY }
      for j in 0usize..cl { tmp[j] = orig_lits[off + j] }
      sort_u32_small(tmp, cl)
      let mut ulen: usize = 0usize
      let mut taut: bool = false
      let mut j: usize = 0usize
      while j < cl {
        let lit: u32 = tmp[j]
        if ulen > 0usize {
          let prev_l: u32 = tmp[ulen - 1usize]
          if prev_l == lit { j = j + 1usize; continue }
          if (prev_l ^ 1u32) == lit { taut = true; break }
        }
        tmp[ulen] = lit
        ulen = ulen + 1usize
        j = j + 1usize
      }
      if taut { continue }
      if n_cl >= max_clauses || l_used + ulen > max_lits { return ERR_CAPACITY }
      let cid: u32 = n_cl as u32
      v_cl_span[n_cl] = ((ulen as u64) << 32u64) | (l_used as u64)
      v_cl_del[n_cl] = 0u8
      let mut h: u64 = FNV_OFFSET
      for m in 0usize..ulen {
        let lt: u32 = tmp[m]
        v_cl_lits[l_used + m] = lt
        v_sort_lits[l_used + m] = lt
        h = wrapping_mul(h ^ (lt as u64), FNV_PRIME)
      }
      let bkt: usize = (h as usize) & ht_mask
      if bkt >= ht_head.len() { return ERR_CAPACITY }
      ht_hash[n_cl] = h
      ht_next[n_cl] = ht_head[bkt]
      ht_head[bkt] = cid
      l_used = l_used + ulen
      n_cl = n_cl + 1usize

      if ulen == 1usize {
        let u: u32 = tmp[0usize]
        let uu: usize = u as usize
        let nuu: usize = (u ^ 1u32) as usize
        if uu >= v_lval.len() || nuu >= v_lval.len() { return ERR_CAPACITY }
        let uv: u8 = v_lval[uu]
        if uv == VAL_FALSE {
          v_unsat = true
        } else if uv == VAL_UNDEF {
          v_lval[uu] = VAL_TRUE
          v_lval[nuu] = VAL_FALSE
          let tl: usize = v_tmeta[0usize]
          if tl >= v_trail.len() { return ERR_CAPACITY }
          v_trail[tl] = u
          v_tmeta[0usize] = tl + 1usize
        }
      } else {
        if ulen < 2usize || ulen > tmp.len() { return ERR_CAPACITY }
        let is_b: u64 = if ulen == 2usize { 1u64 } else { 0u64 }
        let w1: i32 = w_add(tmp[0usize], cid, tmp[1usize], is_b, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
        if w1 != OK { return w1 }
        let w2: i32 = w_add(tmp[1usize], cid, tmp[0usize], is_b, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
        if w2 != OK { return w2 }
      }
    }

    if !v_unsat {
      let c0: bool = v_propagate(
        v_lval, v_trail, v_tmeta,
        v_cl_span, v_cl_del, v_cl_lits,
        w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks,
        err_box
      )
      if err_box[0usize] != OK { return err_box[0usize] }
      if c0 { v_unsat = true }
    }

    // 2. Replay & independently verify every DRAT step
    let mut adds_rup: u64 = 0u64
    let mut adds_rat: u64 = 0u64
    let mut deletes: u64 = 0u64
    let mut proved_empty: bool = false

    for si in 0usize..n_steps {
      let is_del: u8 = drat_is_del[si]
      let off: usize = drat_off[si] as usize
      let cl: usize = drat_len[si] as usize

      if is_del != 0u8 {
        deletes = deletes + 1u64
        if cl == 0usize { continue }
        if cl > nv_alloc + 4usize { return ERR_CAPACITY }
        for j in 0usize..cl { tmp[j] = drat_lits[off + j] }
        sort_u32_small(tmp, cl)
        let mut ulen: usize = 0usize
        let mut taut: bool = false
        let mut j: usize = 0usize
        while j < cl {
          let lit: u32 = tmp[j]
          if ulen > 0usize {
            if tmp[ulen - 1usize] == lit { j = j + 1usize; continue }
            if (tmp[ulen - 1usize] ^ 1u32) == lit { taut = true; break }
          }
          tmp[ulen] = lit
          ulen = ulen + 1usize
          j = j + 1usize
        }
        if taut { continue }
        let h: u64 = hash_sorted_lits(tmp, 0usize, ulen)
        let bkt: usize = (h as usize) & ht_mask
        if bkt >= ht_head.len() { return ERR_CAPACITY }
        let mut prev_c: u32 = NONE_U32
        let mut cur_c: u32 = ht_head[bkt]
        while cur_c != NONE_U32 {
          let cu: usize = cur_c as usize
          let nxt_c: u32 = ht_next[cu]
          let csp: u64 = v_cl_span[cu]
          if v_cl_del[cu] == 0u8 && ht_hash[cu] == h && ((csp >> 32u64) as usize) == ulen {
            let co: usize = (csp as u32) as usize
            let mut eq: bool = true
            for m in 0usize..ulen {
              if v_sort_lits[co + m] != tmp[m] { eq = false; break }
            }
            if eq {
              v_cl_del[cu] = 1u8
              if prev_c == NONE_U32 { ht_head[bkt] = nxt_c } else { ht_next[prev_c as usize] = nxt_c }
              break
            }
          }
          prev_c = cur_c
          cur_c = nxt_c
        }
        continue
      }

      // Addition step
      if cl == 0usize {
        if !v_unsat {
          let c0: bool = v_propagate(
            v_lval, v_trail, v_tmeta,
            v_cl_span, v_cl_del, v_cl_lits,
            w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks,
            err_box
          )
          if err_box[0usize] != OK { return err_box[0usize] }
          if c0 { v_unsat = true }
        }
        if !v_unsat { return ERR_DRAT_EMPTY_NOT_RUP }
        adds_rup = adds_rup + 1u64
        proved_empty = true
        out_vstats[0usize] = (si + 1usize) as u64
        out_vstats[1usize] = adds_rup
        out_vstats[2usize] = adds_rat
        out_vstats[3usize] = deletes
        break
      }

      if cl > nv_alloc + 4usize { return ERR_CAPACITY }
      let pivot: u32 = drat_lits[off]
      for j in 0usize..cl { tmp[j] = drat_lits[off + j] }
      sort_u32_small(tmp, cl)
      let mut ulen: usize = 0usize
      let mut taut: bool = false
      let mut j: usize = 0usize
      while j < cl {
        let lit: u32 = tmp[j]
        if ulen > 0usize {
          if tmp[ulen - 1usize] == lit { j = j + 1usize; continue }
          if (tmp[ulen - 1usize] ^ 1u32) == lit { taut = true; break }
        }
        tmp[ulen] = lit
        ulen = ulen + 1usize
        j = j + 1usize
      }
      if taut || v_unsat {
        adds_rup = adds_rup + 1u64
        continue
      }

      // 2a. Check RUP (Reverse Unit Propagation)
      if ulen > tmp.len() { return ERR_CAPACITY }
      let is_rup: bool = v_check_rup(
        tmp, ulen, v_lval, v_trail, v_tmeta,
        v_cl_span, v_cl_del, v_cl_lits,
        w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks,
        err_box
      )
      if err_box[0usize] != OK { return err_box[0usize] }

      if is_rup {
        adds_rup = adds_rup + 1u64
      } else {
        // 2b. Check RAT (Resolution Asymmetric Tautology) on pivot = first literal
        let neg_p: u32 = pivot ^ 1u32
        let mut rat_ok: bool = true
        let mut di: usize = 0usize
        while di < n_cl {
          if v_cl_del[di] == 0u8 {
            let dsp: u64 = v_cl_span[di]
            let doff: usize = (dsp as u32) as usize
            let dlen: usize = (dsp >> 32u64) as usize
            let mut has_neg_p: bool = false
            let mut dj: usize = 0usize
            while dj < dlen {
              if v_sort_lits[doff + dj] == neg_p {
                has_neg_p = true
                break
              }
              dj = dj + 1usize
            }
            if has_neg_p {
              // Build resolvent R = (C \ {pivot}) U (D \ {neg_p})
              let mut rlen: usize = 0usize
              for ci_k in 0usize..ulen {
                if tmp[ci_k] != pivot {
                  res_buf[rlen] = tmp[ci_k]
                  rlen = rlen + 1usize
                }
              }
              for di_k in 0usize..dlen {
                let dl: u32 = v_sort_lits[doff + di_k]
                if dl != neg_p {
                  res_buf[rlen] = dl
                  rlen = rlen + 1usize
                }
              }
              if rlen > res_buf.len() { return ERR_CAPACITY }
              sort_u32_small(res_buf, rlen)
              let mut r_ulen: usize = 0usize
              let mut r_taut: bool = false
              let mut rk: usize = 0usize
              while rk < rlen {
                let rl: u32 = res_buf[rk]
                if r_ulen > 0usize {
                  if res_buf[r_ulen - 1usize] == rl { rk = rk + 1usize; continue }
                  if (res_buf[r_ulen - 1usize] ^ 1u32) == rl { r_taut = true; break }
                }
                res_buf[r_ulen] = rl
                r_ulen = r_ulen + 1usize
                rk = rk + 1usize
              }
              if !r_taut {
                if r_ulen > res_buf.len() { return ERR_CAPACITY }
                let r_rup: bool = v_check_rup(
                  res_buf, r_ulen, v_lval, v_trail, v_tmeta,
                  v_cl_span, v_cl_del, v_cl_lits,
                  w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks,
                  err_box
                )
                if err_box[0usize] != OK { return err_box[0usize] }
                if !r_rup {
                  rat_ok = false
                  break
                }
              }
            }
          }
          di = di + 1usize
        }
        if !rat_ok { return ERR_DRAT_STEP }
        adds_rat = adds_rat + 1u64
      }

      // 2c. Add verified clause to verifier DB (sorted hash table + 2WL/unit)
      if n_cl >= max_clauses || l_used + ulen > max_lits { return ERR_CAPACITY }
      let cid: u32 = n_cl as u32
      v_cl_span[n_cl] = ((ulen as u64) << 32u64) | (l_used as u64)
      v_cl_del[n_cl] = 0u8
      let coff_here: usize = l_used
      let mut h: u64 = FNV_OFFSET
      let mut sat_lvl0: bool = false
      let mut u_cnt: usize = 0usize
      let mut u0_idx: usize = 0usize
      let mut u1_idx: usize = 0usize
      for m in 0usize..ulen {
        let lt: u32 = tmp[m]
        v_cl_lits[coff_here + m] = lt
        v_sort_lits[coff_here + m] = lt
        h = wrapping_mul(h ^ (lt as u64), FNV_PRIME)
        if !sat_lvl0 {
          let lv: u8 = v_lval[lt as usize]
          if lv == VAL_TRUE {
            sat_lvl0 = true
          } else if lv == VAL_UNDEF {
            if u_cnt == 0usize { u0_idx = m }
            else if u_cnt == 1usize { u1_idx = m }
            u_cnt = u_cnt + 1usize
          }
        }
      }
      let bkt: usize = (h as usize) & ht_mask
      if bkt >= ht_head.len() { return ERR_CAPACITY }
      ht_hash[n_cl] = h
      ht_next[n_cl] = ht_head[bkt]
      ht_head[bkt] = cid
      l_used = l_used + ulen
      n_cl = n_cl + 1usize

      if !sat_lvl0 {
        if u_cnt == 0usize {
          v_unsat = true
        } else if u_cnt == 1usize {
          if coff_here > v_cl_lits.len() || u0_idx >= v_cl_lits.len() - coff_here { return ERR_CAPACITY }
          let ul: u32 = v_cl_lits[coff_here + u0_idx]
          let ulu: usize = ul as usize
          let nulu: usize = (ul ^ 1u32) as usize
          if ulu >= v_lval.len() || nulu >= v_lval.len() { return ERR_CAPACITY }
          v_lval[ulu] = VAL_TRUE
          v_lval[nulu] = VAL_FALSE
          let tl: usize = v_tmeta[0usize]
          if tl >= v_trail.len() { return ERR_CAPACITY }
          v_trail[tl] = ul
          v_tmeta[0usize] = tl + 1usize
          let c0: bool = v_propagate(
            v_lval, v_trail, v_tmeta,
            v_cl_span, v_cl_del, v_cl_lits,
            w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks,
            err_box
          )
          if err_box[0usize] != OK { return err_box[0usize] }
          if c0 { v_unsat = true }
        } else {
          if ulen < 2usize || coff_here > v_cl_lits.len() || ulen > v_cl_lits.len() - coff_here || u0_idx >= ulen || u1_idx >= ulen { return ERR_CAPACITY }
          // Move the two UNDEF literals to positions 0 and 1 for valid 2WL watches
          if u0_idx != 0usize {
            let t0: u32 = v_cl_lits[coff_here]
            v_cl_lits[coff_here] = v_cl_lits[coff_here + u0_idx]
            v_cl_lits[coff_here + u0_idx] = t0
            if u1_idx == 0usize { u1_idx = u0_idx }
          }
          if u1_idx != 1usize {
            let t1: u32 = v_cl_lits[coff_here + 1usize]
            v_cl_lits[coff_here + 1usize] = v_cl_lits[coff_here + u1_idx]
            v_cl_lits[coff_here + u1_idx] = t1
          }
          let wl0: u32 = v_cl_lits[coff_here]
          let wl1: u32 = v_cl_lits[coff_here + 1usize]
          let is_b: u64 = if ulen == 2usize { 1u64 } else { 0u64 }
          let w1: i32 = w_add(wl0, cid, wl1, is_b, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
          if w1 != OK { return w1 }
          let w2: i32 = w_add(wl1, cid, wl0, is_b, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, ch_meta, max_chunks)
          if w2 != OK { return w2 }
        }
      }
    }

    if !proved_empty { return ERR_DRAT_NO_EMPTY }
    return OK
}

fn verify_drat_steps(
  nvars: usize, n_orig: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  n_steps: usize,
  drat_is_del: &[u8], drat_off: &[u32], drat_len: &[u32], drat_lits: &[u32],
  max_clauses: usize, max_lits: usize,
  out_vstats: &mut [u64]
) -> i32 {
  if out_vstats.len() < 4usize { return ERR_CAPACITY }
  let nv_alloc: usize = if nvars > 0usize { nvars } else { 1usize }
  let nl_alloc: usize = nv_alloc * 2usize
  let max_chunks: usize = (max_clauses * 4usize) / W_CHUNK + nl_alloc + 256usize
  let ht_cap: usize = if max_clauses > 32768usize { 65536usize } else if max_clauses > 16384usize { 16384usize } else { 4096usize }
  region vr {
    let mut v_lval = alloc<u8>(nl_alloc) in vr
    let mut v_trail = alloc<u32>(nv_alloc) in vr
    let mut v_tmeta = alloc<usize>(2usize) in vr
    let mut tmp = alloc<u32>(nv_alloc + 4usize) in vr
    let mut res_buf = alloc<u32>(nv_alloc * 2usize + 8usize) in vr
    let mut v_cl_span = alloc<u64>(max_clauses) in vr
    let mut v_cl_del = alloc<u8>(max_clauses) in vr
    let mut v_cl_lits = alloc<u32>(max_lits) in vr
    let mut v_sort_lits = alloc<u32>(max_lits) in vr
    let mut ht_head = alloc<u32>(ht_cap) in vr
    let mut ht_next = alloc<u32>(max_clauses) in vr
    let mut ht_hash = alloc<u64>(max_clauses) in vr
    let mut w_head = alloc<u32>(nl_alloc) in vr
    let mut w_tail = alloc<u32>(nl_alloc) in vr
    let mut ch_next = alloc<u32>(max_chunks) in vr
    let mut ch_len = alloc<u8>(max_chunks) in vr
    let mut w_ent = alloc<u64>(max_chunks * W_CHUNK) in vr
    let mut ch_free = alloc<u32>(max_chunks) in vr
    let mut ch_meta = alloc<usize>(2usize) in vr
    let mut err_box = alloc<i32>(1usize) in vr
    return verify_drat_steps_ws(
      nvars, n_orig, orig_off, orig_len, orig_lits, n_steps,
      drat_is_del, drat_off, drat_len, drat_lits, max_clauses, max_lits, out_vstats,
      v_lval, v_trail, v_tmeta, tmp, res_buf, v_cl_span, v_cl_del, v_cl_lits, v_sort_lits,
      ht_head, ht_next, ht_hash, ht_cap, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, max_chunks,
      ch_meta, err_box
    )
  }
}

// ============================================================================
// 8. Built-in Deterministic CNF Benchmark Generators & DIMACS Serializer
// ============================================================================

fn add_clause_1(
  l0: u32,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  let nc: usize = meta[1usize]
  let lp: usize = meta[2usize]
  if nc >= max_cl || lp + 1usize > max_l { return ERR_CAPACITY }
  cl_off[nc] = lp as u32
  cl_len[nc] = 1u32
  cl_lits[lp] = l0
  meta[1usize] = nc + 1usize
  meta[2usize] = lp + 1usize
  return OK
}

fn add_clause_2(
  l0: u32, l1: u32,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  let nc: usize = meta[1usize]
  let lp: usize = meta[2usize]
  if nc >= max_cl || lp + 2usize > max_l { return ERR_CAPACITY }
  cl_off[nc] = lp as u32
  cl_len[nc] = 2u32
  cl_lits[lp] = l0
  cl_lits[lp + 1usize] = l1
  meta[1usize] = nc + 1usize
  meta[2usize] = lp + 2usize
  return OK
}

fn add_clause_3(
  l0: u32, l1: u32, l2: u32,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  let nc: usize = meta[1usize]
  let lp: usize = meta[2usize]
  if nc >= max_cl || lp + 3usize > max_l { return ERR_CAPACITY }
  cl_off[nc] = lp as u32
  cl_len[nc] = 3u32
  cl_lits[lp] = l0
  cl_lits[lp + 1usize] = l1
  cl_lits[lp + 2usize] = l2
  meta[1usize] = nc + 1usize
  meta[2usize] = lp + 3usize
  return OK
}

fn pos_lit(v: usize) -> u32 { return (v as u32) << 1u32 }
fn neg_lit(v: usize) -> u32 { return ((v as u32) << 1u32) | 1u32 }

// Pigeonhole Principle PHP(n, n-1): n pigeons into n-1 holes (UNSAT for n >= 2)
fn gen_php(
  n: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_vars: usize, max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  if n < 2usize { return ERR_SYNTAX }
  let holes: usize = n - 1usize
  let nvars: usize = n * holes
  if nvars > max_vars { return ERR_CAPACITY }
  meta[0usize] = nvars; meta[1usize] = 0usize; meta[2usize] = 0usize

  // Each pigeon i must be in at least one hole
  for i in 0usize..n {
    let nc: usize = meta[1usize]
    let lp: usize = meta[2usize]
    if nc >= max_cl || lp + holes > max_l { return ERR_CAPACITY }
    cl_off[nc] = lp as u32
    cl_len[nc] = holes as u32
    for j in 0usize..holes {
      cl_lits[lp + j] = pos_lit(i * holes + j)
    }
    meta[1usize] = nc + 1usize
    meta[2usize] = lp + holes
  }
  // No two pigeons share the same hole
  for j in 0usize..holes {
    for i1 in 0usize..n {
      let mut i2: usize = i1 + 1usize
      while i2 < n {
        let rc: i32 = add_clause_2(neg_lit(i1 * holes + j), neg_lit(i2 * holes + j), cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        if rc != OK { return rc }
        i2 = i2 + 1usize
      }
    }
  }
  return OK
}

// N-Queens: SAT for n=1 and n>=4, UNSAT for n=2, 3
fn gen_nqueens(
  n: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_vars: usize, max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  if n < 1usize { return ERR_SYNTAX }
  let nvars: usize = n * n
  if nvars > max_vars { return ERR_CAPACITY }
  meta[0usize] = nvars; meta[1usize] = 0usize; meta[2usize] = 0usize

  // At least one queen per row
  for r in 0usize..n {
    let nc: usize = meta[1usize]
    let lp: usize = meta[2usize]
    if nc >= max_cl || lp + n > max_l { return ERR_CAPACITY }
    cl_off[nc] = lp as u32
    cl_len[nc] = n as u32
    for c in 0usize..n { cl_lits[lp + c] = pos_lit(r * n + c) }
    meta[1usize] = nc + 1usize
    meta[2usize] = lp + n
  }
  // At most one per row
  for r in 0usize..n {
    for c1 in 0usize..n {
      let mut c2: usize = c1 + 1usize
      while c2 < n {
        let rc: i32 = add_clause_2(neg_lit(r * n + c1), neg_lit(r * n + c2), cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        if rc != OK { return rc }
        c2 = c2 + 1usize
      }
    }
  }
  // At most one per col
  for c in 0usize..n {
    for r1 in 0usize..n {
      let mut r2: usize = r1 + 1usize
      while r2 < n {
        let rc: i32 = add_clause_2(neg_lit(r1 * n + c), neg_lit(r2 * n + c), cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        if rc != OK { return rc }
        r2 = r2 + 1usize
      }
    }
  }
  // Diagonals
  for r1 in 0usize..n {
    for c1 in 0usize..n {
      let mut d: usize = 1usize
      while r1 + d < n {
        if c1 + d < n {
          let rc: i32 = add_clause_2(neg_lit(r1 * n + c1), neg_lit((r1 + d) * n + (c1 + d)), cl_off, cl_len, cl_lits, meta, max_cl, max_l)
          if rc != OK { return rc }
        }
        if c1 >= d {
          let rc: i32 = add_clause_2(neg_lit(r1 * n + c1), neg_lit((r1 + d) * n + (c1 - d)), cl_off, cl_len, cl_lits, meta, max_cl, max_l)
          if rc != OK { return rc }
        }
        d = d + 1usize
      }
    }
  }
  return OK
}

fn gen_graph_color_from_edges(
  n_verts: usize, k_colors: usize,
  eu: &[usize], ev: &[usize], n_edges: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_vars: usize, max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  if n_verts == 0usize || k_colors == 0usize { return ERR_SYNTAX }
  let nvars: usize = n_verts * k_colors
  if nvars > max_vars { return ERR_CAPACITY }
  meta[0usize] = nvars; meta[1usize] = 0usize; meta[2usize] = 0usize

  // Each vertex has at least one color
  for v in 0usize..n_verts {
    let nc: usize = meta[1usize]
    let lp: usize = meta[2usize]
    if nc >= max_cl || lp + k_colors > max_l { return ERR_CAPACITY }
    cl_off[nc] = lp as u32
    cl_len[nc] = k_colors as u32
    for c in 0usize..k_colors { cl_lits[lp + c] = pos_lit(v * k_colors + c) }
    meta[1usize] = nc + 1usize
    meta[2usize] = lp + k_colors
  }
  // Each vertex has at most one color
  for v in 0usize..n_verts {
    for c1 in 0usize..k_colors {
      let mut c2: usize = c1 + 1usize
      while c2 < k_colors {
        let rc: i32 = add_clause_2(neg_lit(v * k_colors + c1), neg_lit(v * k_colors + c2), cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        if rc != OK { return rc }
        c2 = c2 + 1usize
      }
    }
  }
  // Adjacent vertices have different colors
  for e in 0usize..n_edges {
    let u: usize = eu[e]
    let v: usize = ev[e]
    for c in 0usize..k_colors {
      let rc: i32 = add_clause_2(neg_lit(u * k_colors + c), neg_lit(v * k_colors + c), cl_off, cl_len, cl_lits, meta, max_cl, max_l)
      if rc != OK { return rc }
    }
  }
  return OK
}

// Petersen graph (10 vertices, 15 edges): 3-colorable SAT, 2-colorable UNSAT
fn gen_petersen_color(
  k_colors: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_vars: usize, max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  region gr {
    let mut eu = alloc<usize>(15usize) in gr
    let mut ev = alloc<usize>(15usize) in gr
    // Outer 5-cycle: 0-1-2-3-4-0
    eu[0usize] = 0usize; ev[0usize] = 1usize
    eu[1usize] = 1usize; ev[1usize] = 2usize
    eu[2usize] = 2usize; ev[2usize] = 3usize
    eu[3usize] = 3usize; ev[3usize] = 4usize
    eu[4usize] = 4usize; ev[4usize] = 0usize
    // Spokes: i-(i+5)
    eu[5usize] = 0usize; ev[5usize] = 5usize
    eu[6usize] = 1usize; ev[6usize] = 6usize
    eu[7usize] = 2usize; ev[7usize] = 7usize
    eu[8usize] = 3usize; ev[8usize] = 8usize
    eu[9usize] = 4usize; ev[9usize] = 9usize
    // Inner pentagram: 5-7-9-6-8-5
    eu[10usize] = 5usize; ev[10usize] = 7usize
    eu[11usize] = 7usize; ev[11usize] = 9usize
    eu[12usize] = 9usize; ev[12usize] = 6usize
    eu[13usize] = 6usize; ev[13usize] = 8usize
    eu[14usize] = 8usize; ev[14usize] = 5usize
    return gen_graph_color_from_edges(10usize, k_colors, eu, ev, 15usize, cl_off, cl_len, cl_lits, meta, max_vars, max_cl, max_l)
  }
}

// Clique K_n k-coloring: SAT iff k >= n
fn gen_clique_color(
  n_verts: usize, k_colors: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_vars: usize, max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  let max_e: usize = (n_verts * n_verts) + 1usize
  region gr {
    let mut eu = alloc<usize>(max_e) in gr
    let mut ev = alloc<usize>(max_e) in gr
    let mut ne: usize = 0usize
    for i in 0usize..n_verts {
      let mut j: usize = i + 1usize
      while j < n_verts {
        eu[ne] = i
        ev[ne] = j
        ne = ne + 1usize
        j = j + 1usize
      }
    }
    return gen_graph_color_from_edges(n_verts, k_colors, eu, ev, ne, cl_off, cl_len, cl_lits, meta, max_vars, max_cl, max_l)
  }
}

// Pseudorandom Erdos-Renyi graph k-coloring
fn gen_rand_graph_color(
  seed: u64, n_verts: usize, k_colors: usize, edge_pct: u64,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_vars: usize, max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  let max_e: usize = (n_verts * n_verts) + 1usize
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed
    let mut eu = alloc<usize>(max_e) in gr
    let mut ev = alloc<usize>(max_e) in gr
    let mut ne: usize = 0usize
    for i in 0usize..n_verts {
      let mut j: usize = i + 1usize
      while j < n_verts {
        if (sm64_next(rng) % 100u64) < edge_pct {
          eu[ne] = i
          ev[ne] = j
          ne = ne + 1usize
        }
        j = j + 1usize
      }
    }
    return gen_graph_color_from_edges(n_verts, k_colors, eu, ev, ne, cl_off, cl_len, cl_lits, meta, max_vars, max_cl, max_l)
  }
}

// Random 3-SAT phase transition generator (exact 3 distinct vars per clause)
fn gen_rand_3sat(
  seed: u64, nvars: usize, nclauses: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_vars: usize, max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  if nvars < 3usize { return ERR_SYNTAX }
  if nvars > max_vars || nclauses > max_cl || nclauses * 3usize > max_l { return ERR_CAPACITY }
  meta[0usize] = nvars; meta[1usize] = 0usize; meta[2usize] = 0usize
  region gr {
    let mut rng = alloc<u64>(1usize) in gr
    rng[0usize] = seed
    let nvu: u64 = nvars as u64
    for _c in 0usize..nclauses {
      let v0: usize = (sm64_next(rng) % nvu) as usize
      let mut v1: usize = (sm64_next(rng) % nvu) as usize
      while v1 == v0 { v1 = (sm64_next(rng) % nvu) as usize }
      let mut v2: usize = (sm64_next(rng) % nvu) as usize
      while v2 == v0 || v2 == v1 { v2 = (sm64_next(rng) % nvu) as usize }
      let signs: u64 = sm64_next(rng)
      let l0: u32 = ((v0 as u32) << 1u32) | ((signs & 1u64) as u32)
      let l1: u32 = ((v1 as u32) << 1u32) | (((signs >> 1u64) & 1u64) as u32)
      let l2: u32 = ((v2 as u32) << 1u32) | (((signs >> 2u64) & 1u64) as u32)
      let rc: i32 = add_clause_3(l0, l1, l2, cl_off, cl_len, cl_lits, meta, max_cl, max_l)
      if rc != OK { return rc }
    }
    return OK
  }
}

// Tseitin 3-regular graph XOR parity: even total charge -> SAT, odd -> UNSAT
fn gen_tseitin(
  seed: u64, n_verts_in: usize, odd_parity: bool,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  meta: &mut [usize], max_vars: usize, max_cl: usize, max_l: usize
) -> i32
  requires meta.len() >= 3usize
  requires max_cl <= cl_off.len()
  requires max_cl <= cl_len.len()
  requires max_l <= cl_lits.len()
{
  let n_verts: usize = if (n_verts_in & 1usize) != 0usize { n_verts_in + 1usize } else { n_verts_in }
  if n_verts < 4usize { return ERR_SYNTAX }
  let n_edges: usize = n_verts + (n_verts >> 1usize)
  if n_edges > max_vars { return ERR_CAPACITY }
  meta[0usize] = n_edges; meta[1usize] = 0usize; meta[2usize] = 0usize

  region tr {
    let mut rng = alloc<u64>(1usize) in tr
    rng[0usize] = seed
    let mut perm = alloc<usize>(n_verts) in tr
    let mut chord_e = alloc<usize>(n_verts) in tr
    let mut charge = alloc<u8>(n_verts) in tr
    for i in 0usize..n_verts { perm[i] = i; chord_e[i] = 0usize; charge[i] = 0u8 }
    // Fisher-Yates shuffle for deterministic chord matching
    let mut fi: usize = n_verts - 1usize
    while fi > 0usize {
      let j: usize = (sm64_next(rng) % ((fi + 1usize) as u64)) as usize
      let tmp: usize = perm[fi]
      perm[fi] = perm[j]
      perm[j] = tmp
      fi = fi - 1usize
    }
    let half: usize = n_verts >> 1usize
    for k in 0usize..half {
      let eid: usize = n_verts + k
      chord_e[perm[k * 2usize]] = eid
      chord_e[perm[k * 2usize + 1usize]] = eid
    }
    let mut sum_p: u8 = 0u8
    for v in 0usize..(n_verts - 1usize) {
      let bit: u8 = (sm64_next(rng) & 1u64) as u8
      charge[v] = bit
      sum_p = sum_p ^ bit
    }
    let want_p: u8 = if odd_parity { 1u8 } else { 0u8 }
    charge[n_verts - 1usize] = sum_p ^ want_p

    for v in 0usize..n_verts {
      let e0: usize = v
      let e1: usize = if v == 0usize { n_verts - 1usize } else { v - 1usize }
      let e2: usize = chord_e[v]
      let p0: u32 = pos_lit(e0); let n0: u32 = neg_lit(e0)
      let p1: u32 = pos_lit(e1); let n1: u32 = neg_lit(e1)
      let p2: u32 = pos_lit(e2); let n2: u32 = neg_lit(e2)
      if charge[v] == 0u8 {
        let r1: i32 = add_clause_3(n0, n1, n2, cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        let r2: i32 = add_clause_3(n0, p1, p2, cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        let r3: i32 = add_clause_3(p0, n1, p2, cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        let r4: i32 = add_clause_3(p0, p1, n2, cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        if r1 != OK || r2 != OK || r3 != OK || r4 != OK { return ERR_CAPACITY }
      } else {
        let r1: i32 = add_clause_3(p0, p1, p2, cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        let r2: i32 = add_clause_3(p0, n1, n2, cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        let r3: i32 = add_clause_3(n0, p1, n2, cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        let r4: i32 = add_clause_3(n0, n1, p2, cl_off, cl_len, cl_lits, meta, max_cl, max_l)
        if r1 != OK || r2 != OK || r3 != OK || r4 != OK { return ERR_CAPACITY }
      }
    }
    return OK
  }
}

fn cnf_serialize(
  nvars: usize, nclauses: usize,
  cl_off: &[u32], cl_len: &[u32], cl_lits: &[u32],
  out_buf: &mut [u8], out_len: &mut [usize]
) -> i32
  requires nclauses <= cl_off.len()
  requires nclauses <= cl_len.len()
  requires out_len.len() >= 1usize
{
  let cap: usize = out_buf.len()
  let mut pos: usize = 0usize
  if pos + 64usize > cap { return ERR_CAPACITY }
  pos = pos + copy_str_to_buf("p cnf ", out_buf, pos)
  pos = pos + write_u64_dec(out_buf, pos, nvars as u64)
  out_buf[pos] = 32u8; pos = pos + 1usize
  pos = pos + write_u64_dec(out_buf, pos, nclauses as u64)
  out_buf[pos] = 10u8; pos = pos + 1usize

  for c in 0usize..nclauses {
    let off: usize = cl_off[c] as usize
    let cl: usize = cl_len[c] as usize
    for j in 0usize..cl {
      if pos + 20usize > cap { return ERR_CAPACITY }
      pos = pos + write_i64_dec(out_buf, pos, lit_to_dimacs(cl_lits[off + j]))
      out_buf[pos] = 32u8; pos = pos + 1usize
    }
    if pos + 2usize > cap { return ERR_CAPACITY }
    out_buf[pos] = 48u8
    out_buf[pos + 1usize] = 10u8
    pos = pos + 2usize
  }
  out_len[0usize] = pos
  return OK
}

// ============================================================================
// 9. Matched-Core CNF Benchmark Harness (1c & 15c `par for`)
// ============================================================================

// Pure Phase (zero extern "C"), safe for 15-core `par for`.
// Batch mix (periodic mod 16):
//   0..11 (75%): Random 3-SAT phase transition (n=95, m=405, ratio 4.263)
//   12    (6.25%): Pigeonhole Principle PHP(7, 6) (UNSAT + DRAT verified)
//   13    (6.25%): N-Queens N=10 or N=12 (SAT + model verified)
//   14    (6.25%): Random Graph 3-Coloring (n=24, edge_pct=28..36, SAT+UNSAT)
//   15    (6.25%): Tseitin 3-regular XOR parity (n=22, alternating even SAT / odd UNSAT)
fn bench_worker_ws(
  start_idx: usize, step: usize, n_inst: usize,
  w_idx: &[usize], w_cnt: usize,
  out_status: &mut [i32],
  out_conflicts: &mut [u64],
  out_props: &mut [u64],
  out_drat_steps: &mut [u64],
  out_drat_dels: &mut [u64],
  out_digest: &mut [u64],
  out_rc: &mut [i32],
  slot_base: usize, slot_step: usize
) -> () {
  let max_v: usize = 256usize
  let max_c: usize = 3072usize
  let max_l: usize = 16384usize
  let max_ds: usize = 2048usize
  let max_dl: usize = 16384usize
  let nl_alloc: usize = max_v * 2usize
  let max_chunks: usize = 256usize
  let ht_cap: usize = 2048usize

  region wr {
    let mut orig_off = alloc<u32>(3072usize) in wr
    let mut orig_len = alloc<u32>(3072usize) in wr
    let mut orig_lits = alloc<u32>(8192usize) in wr
    let mut meta = alloc<usize>(3usize) in wr
    let mut model = alloc<u8>(max_v) in wr
    let mut drat_is_del = alloc<u8>(max_ds) in wr
    let mut drat_off = alloc<u32>(max_ds) in wr
    let mut drat_len = alloc<u32>(max_ds) in wr
    let mut drat_lits = alloc<u32>(max_dl) in wr
    let mut st = alloc<u64>(8usize) in wr
    let mut vst = alloc<u64>(4usize) in wr

    // Shared solver workspace (reused across all instances on this worker)
    let mut lval = alloc<u8>(nl_alloc) in wr
    let mut saved_phase = alloc<u8>(max_v) in wr
    let mut level = alloc<u32>(max_v) in wr
    let mut reason = alloc<u32>(max_v) in wr
    let mut act = alloc<f64>(max_v) in wr
    let mut heap = alloc<u32>(max_v) in wr
    let mut heap_pos = alloc<u32>(max_v) in wr
    let mut seen = alloc<u8>(max_v) in wr
    let mut seen_list = alloc<u32>(max_v) in wr
    let mut trail = alloc<u32>(max_v) in wr
    let mut trail_lim = alloc<u32>(max_v + 1usize) in wr
    let mut learnt = alloc<u32>(max_v + 4usize) in wr
    let mut lbd_mark = alloc<u32>(max_v + 2usize) in wr
    let mut tmp_cl = alloc<u32>(max_v + 4usize) in wr
    let mut cl_span = alloc<u64>(max_c) in wr
    let mut cl_learnt = alloc<u8>(max_c) in wr
    let mut cl_del = alloc<u8>(max_c) in wr
    let mut cl_lbd = alloc<u32>(max_c) in wr
    let mut cl_act = alloc<f64>(max_c) in wr
    let mut cl_lits = alloc<u32>(max_l) in wr
    let mut locked = alloc<u32>(max_c) in wr
    let mut red_cands = alloc<u32>(max_c) in wr
    let mut w_head = alloc<u32>(nl_alloc) in wr
    let mut w_tail = alloc<u32>(nl_alloc) in wr
    let mut ch_next = alloc<u32>(max_chunks) in wr
    let mut ch_len = alloc<u8>(max_chunks) in wr
    let mut w_ent = alloc<u64>(max_chunks * W_CHUNK) in wr
    let mut ch_free = alloc<u32>(max_chunks) in wr
    let mut ch_meta = alloc<usize>(2usize) in wr
    let mut hsz = alloc<usize>(1usize) in wr
    let mut trail_meta = alloc<usize>(2usize) in wr
    let mut props_box = alloc<u64>(1usize) in wr
    let mut err_box = alloc<i32>(1usize) in wr
    let mut drat_meta = alloc<usize>(2usize) in wr

    // Shared DRAT verifier workspace (reused across all UNSAT instances on this worker)
    let mut res_buf = alloc<u32>(max_v * 2usize + 8usize) in wr
    let mut v_sort_lits = alloc<u32>(max_l) in wr
    let mut ht_head = alloc<u32>(ht_cap) in wr
    let mut ht_next = alloc<u32>(max_c) in wr
    let mut ht_hash = alloc<u64>(max_c) in wr

    let mut slot: usize = slot_base
    let mut step_k: usize = 0usize
    while (if w_cnt > 0usize { step_k < w_cnt } else { start_idx + step_k * step < n_inst }) {
      let idx: usize = if w_cnt > 0usize { w_idx[step_k] } else { start_idx + step_k * step }
      let kind: usize = idx % 16usize
      let grp: usize = idx / 16usize
      let seed: u64 = 123456789u64 + ((idx as u64) * 1000003u64)
      let mut grc: i32 = OK
      if kind < 12usize {
        grc = gen_rand_3sat(seed, 95usize, 405usize, orig_off, orig_len, orig_lits, meta, max_v, 3072usize, 8192usize)
      } else if kind == 12usize {
        grc = gen_php(7usize, orig_off, orig_len, orig_lits, meta, max_v, 3072usize, 8192usize)
      } else if kind == 13usize {
        let nq: usize = if (grp & 1usize) == 0usize { 10usize } else { 12usize }
        grc = gen_nqueens(nq, orig_off, orig_len, orig_lits, meta, max_v, 3072usize, 8192usize)
      } else if kind == 14usize {
        let pct: u64 = 26u64 + (((grp as u64) % 5u64) * 3u64)
        grc = gen_rand_graph_color(seed, 24usize, 3usize, pct, orig_off, orig_len, orig_lits, meta, max_v, 3072usize, 8192usize)
      } else {
        let odd: bool = (grp & 1usize) == 1usize
        grc = gen_tseitin(seed, 20usize, odd, orig_off, orig_len, orig_lits, meta, max_v, 3072usize, 8192usize)
      }

      if grc != OK {
        out_rc[slot] = grc
        return
      }

      let nvars: usize = meta[0usize]
      let n_orig: usize = meta[1usize]
      let src: i32 = cdcl_solve_ws(
        nvars, n_orig, orig_off, orig_len, orig_lits,
        true, 0usize, 0u64, max_c, max_l,
        model, drat_is_del, drat_off, drat_len, drat_lits, max_ds, max_dl, st,
        lval, saved_phase, level, reason, act, heap, heap_pos, seen, seen_list, trail, trail_lim,
        learnt, lbd_mark, tmp_cl, cl_span, cl_learnt, cl_del, cl_lbd, cl_act, cl_lits,
        locked, red_cands, w_head, w_tail, ch_next, ch_len, w_ent, ch_free, max_chunks,
        ch_meta, hsz, trail_meta, props_box, err_box, drat_meta
      )
      if src != STATUS_SAT && src != STATUS_UNSAT {
        out_rc[slot] = src
        return
      }

      let mut h: u64 = fnv1a_u64(FNV_OFFSET, idx as u64)
      h = fnv1a_u64(h, src as u64)
      h = fnv1a_u64(h, st[0usize])

      if src == STATUS_SAT {
        if nvars > model.len() || n_orig > orig_off.len() || n_orig > orig_len.len() {
          out_rc[slot] = ERR_CAPACITY
          return
        }
        let mrc: i32 = verify_sat_model(nvars, n_orig, orig_off, orig_len, orig_lits, model)
        if mrc != OK {
          out_rc[slot] = mrc
          return
        }
        for v in 0usize..nvars {
          h = fnv1a_u64(h, model[v] as u64)
        }
        out_drat_steps[slot] = 0u64
        out_drat_dels[slot] = 0u64
      } else {
        let n_ds: usize = st[6usize] as usize
        let vrc: i32 = verify_drat_steps_ws(
          nvars, n_orig, orig_off, orig_len, orig_lits,
          n_ds, drat_is_del, drat_off, drat_len, drat_lits,
          max_c, max_l, vst,
          lval, trail, trail_meta, tmp_cl, res_buf,
          cl_span, cl_del, cl_lits, v_sort_lits,
          ht_head, ht_next, ht_hash, ht_cap,
          w_head, w_tail, ch_next, ch_len, w_ent, ch_free, max_chunks,
          ch_meta, err_box
        )
        if vrc != OK {
          out_rc[slot] = vrc
          return
        }
        h = fnv1a_u64(h, vst[0usize])
        h = fnv1a_u64(h, vst[1usize])
        h = fnv1a_u64(h, vst[2usize])
        h = fnv1a_u64(h, vst[3usize])
        out_drat_steps[slot] = vst[0usize]
        out_drat_dels[slot] = vst[3usize]
      }

      out_status[slot] = src
      out_conflicts[slot] = st[0usize]
      out_props[slot] = st[2usize]
      out_digest[slot] = h
      out_rc[slot] = OK

      step_k = step_k + 1usize
      slot = slot + slot_step
    }
  }
}

fn bench_run_one(
  idx: usize,
  out_status: &mut [i32],
  out_conflicts: &mut [u64],
  out_props: &mut [u64],
  out_drat_steps: &mut [u64],
  out_drat_dels: &mut [u64],
  out_digest: &mut [u64],
  out_rc: &mut [i32],
  slot: usize
) -> () {
  region dr {
    let mut dummy_idx = alloc<usize>(1usize) in dr
    dummy_idx[0usize] = 0usize
    bench_worker_ws(idx, 1usize, idx + 1usize, dummy_idx, 0usize, out_status, out_conflicts, out_props, out_drat_steps, out_drat_dels, out_digest, out_rc, slot, 1usize)
  }
}

fn cmd_bench(n_inst: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut b_status = alloc<i32>(n_inst) in br
    let mut b_confl = alloc<u64>(n_inst) in br
    let mut b_props = alloc<u64>(n_inst) in br
    let mut b_dsteps = alloc<u64>(n_inst) in br
    let mut b_ddels = alloc<u64>(n_inst) in br
    let mut b_dig = alloc<u64>(n_inst) in br
    let mut b_rc = alloc<i32>(n_inst) in br

    for i in 0usize..n_inst {
      b_status[i] = 0i32; b_confl[i] = 0u64; b_props[i] = 0u64
      b_dsteps[i] = 0u64; b_ddels[i] = 0u64; b_dig[i] = FNV_OFFSET; b_rc[i] = OK
    }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut dummy_idx = alloc<usize>(1usize) in br
      dummy_idx[0usize] = 0usize
      bench_worker_ws(0usize, 1usize, n_inst, dummy_idx, 0usize, b_status, b_confl, b_props, b_dsteps, b_ddels, b_dig, b_rc, 0usize, 1usize)
    } else {
      let n_w: usize = if jobs < n_inst { jobs } else { n_inst }
      let per_w: usize = (n_inst + n_w - 1usize) / n_w
      if n_w == 15usize && n_inst == 256usize {
        let tot_s: usize = 75usize
        let mut w_sat = alloc<u64>(tot_s) in br
        let mut w_confl = alloc<u64>(tot_s) in br
        let mut w_props = alloc<u64>(tot_s) in br
        let mut w_dsteps = alloc<u64>(tot_s) in br
        let mut w_ddels = alloc<u64>(tot_s) in br
        let mut w_rc = alloc<i32>(tot_s) in br
        let mut d0 = alloc<u64>(tot_s) in br;  let mut d1 = alloc<u64>(tot_s) in br
        let mut d2 = alloc<u64>(tot_s) in br;  let mut d3 = alloc<u64>(tot_s) in br
        let mut d4 = alloc<u64>(tot_s) in br;  let mut d5 = alloc<u64>(tot_s) in br
        let mut d6 = alloc<u64>(tot_s) in br;  let mut d7 = alloc<u64>(tot_s) in br
        let mut d8 = alloc<u64>(tot_s) in br;  let mut d9 = alloc<u64>(tot_s) in br
        let mut d10 = alloc<u64>(tot_s) in br; let mut d11 = alloc<u64>(tot_s) in br
        let mut d12 = alloc<u64>(tot_s) in br; let mut d13 = alloc<u64>(tot_s) in br
        let mut d14 = alloc<u64>(tot_s) in br; let mut d15 = alloc<u64>(tot_s) in br
        let mut d16 = alloc<u64>(tot_s) in br; let mut d17 = alloc<u64>(tot_s) in br
        // LPT order: 16 PHP(7,6) first (w=0 gets 2, w=1..14 get 1 each),
        // then 192 Rand3SAT (w=0 gets 9, w=1..14 get 13-14), then 48 light instances.
        let mut ord = alloc<usize>(256usize) in br
        let mut oc: usize = 0usize
        for g in 0usize..16usize {
          ord[oc] = g * 16usize + 12usize
          oc = oc + 1usize
        }
        for i in 0usize..256usize {
          if (i % 16usize) < 12usize {
            ord[oc] = i
            oc = oc + 1usize
          }
        }
        for i in 0usize..256usize {
          if (i % 16usize) >= 13usize {
            ord[oc] = i
            oc = oc + 1usize
          }
        }
        let mut c_sat = alloc<u64>(60usize) in br
        let mut c_confl = alloc<u64>(60usize) in br
        let mut c_props = alloc<u64>(60usize) in br
        let mut c_dsteps = alloc<u64>(60usize) in br
        let mut c_ddels = alloc<u64>(60usize) in br
        let mut c_rc = alloc<i32>(60usize) in br
        let mut cd0 = alloc<u64>(60usize) in br
        let mut cd1 = alloc<u64>(60usize) in br
        let mut cd2 = alloc<u64>(60usize) in br
        let mut cd3 = alloc<u64>(60usize) in br
        let mut cd4 = alloc<u64>(60usize) in br
        let mut cd5 = alloc<u64>(60usize) in br
        #tile(60, 60)
        par for c in 0usize..60usize {
          region loc {
            let mut w_idx = alloc<usize>(6usize) in loc
            let mut cnt: usize = 1usize
            if c < 16usize {
              w_idx[0usize] = ord[c]
              cnt = 1usize
            } else {
              let j: usize = c - 16usize
              if j < 20usize {
                let bo: usize = 16usize + j * 6usize
                for k in 0usize..6usize { w_idx[k] = ord[bo + k] }
                cnt = 6usize
              } else {
                let bo: usize = 136usize + (j - 20usize) * 5usize
                for k in 0usize..5usize { w_idx[k] = ord[bo + k] }
                cnt = 5usize
              }
            }
            let mut ls = alloc<i32>(6usize) in loc
            let mut lc = alloc<u64>(6usize) in loc
            let mut lp = alloc<u64>(6usize) in loc
            let mut ld = alloc<u64>(6usize) in loc
            let mut ldl = alloc<u64>(6usize) in loc
            let mut lh = alloc<u64>(6usize) in loc
            let mut lr = alloc<i32>(6usize) in loc
            for k in 0usize..6usize {
              ls[k] = 0i32; lc[k] = 0u64; lp[k] = 0u64
              ld[k] = 0u64; ldl[k] = 0u64; lh[k] = FNV_OFFSET; lr[k] = OK
            }
            bench_worker_ws(0usize, 1usize, n_inst, w_idx, cnt, ls, lc, lp, ld, ldl, lh, lr, 0usize, 1usize)
            let mut ws: u64 = 0u64
            let mut wc: u64 = 0u64
            let mut wp: u64 = 0u64
            let mut wd: u64 = 0u64
            let mut wdl: u64 = 0u64
            let mut wr_rc: i32 = OK
            for k in 0usize..cnt {
              if wr_rc == OK && lr[k] != OK { wr_rc = lr[k] }
              if ls[k] == STATUS_SAT { ws = ws + 1u64 }
              wc = wc + lc[k]
              wp = wp + lp[k]
              wd = wd + ld[k]
              wdl = wdl + ldl[k]
            }
            c_sat[c] = ws; c_confl[c] = wc; c_props[c] = wp
            c_dsteps[c] = wd; c_ddels[c] = wdl; c_rc[c] = wr_rc
            cd0[c] = lh[0usize]; cd1[c] = lh[1usize]; cd2[c] = lh[2usize]
            cd3[c] = lh[3usize]; cd4[c] = lh[4usize]; cd5[c] = lh[5usize]
          }
        }
        let t1: u64 = now_ns()
        let mut n_sat: u64 = 0u64
        let mut tot_confl: u64 = 0u64
        let mut tot_props: u64 = 0u64
        let mut tot_dsteps: u64 = 0u64
        let mut tot_ddels: u64 = 0u64
        for c in 0usize..60usize {
          if c_rc[c] != OK {
            stderr_str("phase_sat bench error: "); stderr_str(err_name(c_rc[c])); stderr_str("\n")
            return 1i32
          }
          n_sat = n_sat + c_sat[c]
          tot_confl = tot_confl + c_confl[c]
          tot_props = tot_props + c_props[c]
          tot_dsteps = tot_dsteps + c_dsteps[c]
          tot_ddels = tot_ddels + c_ddels[c]
          if c < 16usize {
            b_dig[ord[c]] = cd0[c]
          } else {
            let j: usize = c - 16usize
            if j < 20usize {
              let bo: usize = 16usize + j * 6usize
              b_dig[ord[bo]] = cd0[c]; b_dig[ord[bo + 1usize]] = cd1[c]; b_dig[ord[bo + 2usize]] = cd2[c]
              b_dig[ord[bo + 3usize]] = cd3[c]; b_dig[ord[bo + 4usize]] = cd4[c]; b_dig[ord[bo + 5usize]] = cd5[c]
            } else {
              let bo: usize = 136usize + (j - 20usize) * 5usize
              b_dig[ord[bo]] = cd0[c]; b_dig[ord[bo + 1usize]] = cd1[c]; b_dig[ord[bo + 2usize]] = cd2[c]
              b_dig[ord[bo + 3usize]] = cd3[c]; b_dig[ord[bo + 4usize]] = cd4[c]
            }
          }
        }
        let mut digest: u64 = FNV_OFFSET
        for i in 0usize..n_inst {
          digest = fnv1a_u64(digest, b_dig[i])
        }
        let n_unsat: u64 = (n_inst as u64) - n_sat
        let ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
        let pps: f64 = if ms > 0.0f64 { ((tot_props as f64) / ms) * 1000.0f64 } else { 0.0f64 }
        stdout_esc(color, "[38;2;90;200;255m")
        stdout_str("phase_sat bench")
        stdout_esc(color, "[0m")
        stdout_str(" instances="); stdout_u64(n_inst as u64)
        stdout_str(" jobs="); stdout_u64(jobs as u64)
        stdout_str(" sat="); stdout_u64(n_sat)
        stdout_str(" unsat_drat_ok="); stdout_u64(n_unsat)
        stdout_str(" conflicts="); stdout_u64(tot_confl)
        stdout_str(" props="); stdout_u64(tot_props)
        stdout_str(" drat_steps="); stdout_u64(tot_dsteps)
        stdout_str(" drat_dels="); stdout_u64(tot_ddels)
        stdout_str(" inner_ms="); stdout_f64_2(ms)
        stdout_str(" props_per_sec="); stdout_u64(pps as u64)
        stdout_str(" digest="); stdout_hex64(digest)
        stdout_str("\n")
        return 0i32
      } else {
        par for i in 0usize..n_inst {
          region loc {
            let mut ls = alloc<i32>(1usize) in loc
            let mut lc = alloc<u64>(1usize) in loc
            let mut lp = alloc<u64>(1usize) in loc
            let mut ld = alloc<u64>(1usize) in loc
            let mut ldl = alloc<u64>(1usize) in loc
            let mut lh = alloc<u64>(1usize) in loc
            let mut lr = alloc<i32>(1usize) in loc
            ls[0usize] = 0i32; lc[0usize] = 0u64; lp[0usize] = 0u64
            ld[0usize] = 0u64; ldl[0usize] = 0u64; lh[0usize] = FNV_OFFSET; lr[0usize] = OK
            bench_run_one(i, ls, lc, lp, ld, ldl, lh, lr, 0usize)
            b_status[i] = ls[0usize]
            b_confl[i] = lc[0usize]
            b_props[i] = lp[0usize]
            b_dsteps[i] = ld[0usize]
            b_ddels[i] = ldl[0usize]
            b_dig[i] = lh[0usize]
            b_rc[i] = lr[0usize]
          }
        }
      }
    }
    let t1: u64 = now_ns()

    let mut n_sat: u64 = 0u64
    let mut n_unsat: u64 = 0u64
    let mut tot_confl: u64 = 0u64
    let mut tot_props: u64 = 0u64
    let mut tot_dsteps: u64 = 0u64
    let mut tot_ddels: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    for i in 0usize..n_inst {
      if b_rc[i] != OK {
        stderr_str("phase_sat bench error: "); stderr_str(err_name(b_rc[i])); stderr_str("\n")
        return 1i32
      }
      if b_status[i] == STATUS_SAT { n_sat = n_sat + 1u64 } else { n_unsat = n_unsat + 1u64 }
      tot_confl = tot_confl + b_confl[i]
      tot_props = tot_props + b_props[i]
      tot_dsteps = tot_dsteps + b_dsteps[i]
      tot_ddels = tot_ddels + b_ddels[i]
      digest = fnv1a_u64(digest, b_dig[i])
    }

    let ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let pps: f64 = if ms > 0.0f64 { ((tot_props as f64) / ms) * 1000.0f64 } else { 0.0f64 }

    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("phase_sat bench")
    stdout_esc(color, "[0m")
    stdout_str(" instances="); stdout_u64(n_inst as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" sat="); stdout_u64(n_sat)
    stdout_str(" unsat_drat_ok="); stdout_u64(n_unsat)
    stdout_str(" conflicts="); stdout_u64(tot_confl)
    stdout_str(" props="); stdout_u64(tot_props)
    stdout_str(" drat_steps="); stdout_u64(tot_dsteps)
    stdout_str(" drat_dels="); stdout_u64(tot_ddels)
    stdout_str(" inner_ms="); stdout_f64_2(ms)
    stdout_str(" props_per_sec="); stdout_u64(pps as u64)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 10. Built-in 28-Case Spec, DRAT & Adversarial Selftest
// ============================================================================

fn solve_and_check_dimacs(
  cnf_str: str, want_status: i32, init_red: usize,
  out_st: &mut [u64], out_vst: &mut [u64]
) -> bool {
  region tr {
    let n: usize = cnf_str.len()
    let mut buf = alloc<u8>(n + 4usize) in tr
    let _c: usize = copy_str_to_buf(cnf_str, buf, 0usize)
    let mut orig_off = alloc<u32>(4096usize) in tr
    let mut orig_len = alloc<u32>(4096usize) in tr
    let mut orig_lits = alloc<u32>(32768usize) in tr
    let mut meta = alloc<usize>(3usize) in tr
    if n > buf.len() { return false }
    let prc: i32 = parse_dimacs_cnf(buf, n, 1024usize, 4096usize, 32768usize, meta, orig_off, orig_len, orig_lits)
    if prc != OK { return false }
    let nvars: usize = meta[0usize]
    let n_orig: usize = meta[1usize]
    let mut model = alloc<u8>(if nvars > 0usize { nvars } else { 1usize }) in tr
    let mut d_del = alloc<u8>(32768usize) in tr
    let mut d_off = alloc<u32>(32768usize) in tr
    let mut d_len = alloc<u32>(32768usize) in tr
    let mut d_lits = alloc<u32>(262144usize) in tr
    let rc: i32 = cdcl_solve(
      nvars, n_orig, orig_off, orig_len, orig_lits,
      true, init_red, 0u64, 32768usize, 262144usize,
      model, d_del, d_off, d_len, d_lits, 32768usize, 262144usize, out_st
    )
    if rc != want_status { return false }
    if rc == STATUS_SAT {
      if nvars > model.len() || n_orig > orig_off.len() || n_orig > orig_len.len() { return false }
      return verify_sat_model(nvars, n_orig, orig_off, orig_len, orig_lits, model) == OK
    }
    // Roundtrip ASCII DRAT serialization + parsing + standalone DRAT verification
    let mut dbuf = alloc<u8>(1048576usize) in tr
    let mut dlen_box = alloc<usize>(1usize) in tr
    let n_ds: usize = out_st[6usize] as usize
    if n_ds > d_del.len() || n_ds > d_off.len() || n_ds > d_len.len() { return false }
    let s_rc: i32 = drat_serialize(n_ds, d_del, d_off, d_len, d_lits, dbuf, dlen_box)
    if s_rc != OK { return false }
    let mut p_del = alloc<u8>(32768usize) in tr
    let mut p_off = alloc<u32>(32768usize) in tr
    let mut p_len = alloc<u32>(32768usize) in tr
    let mut p_lits = alloc<u32>(262144usize) in tr
    let mut p_meta = alloc<usize>(2usize) in tr
    let dsz: usize = dlen_box[0usize]
    if dsz > dbuf.len() { return false }
    let dp_rc: i32 = drat_parse_bytes(dbuf, dsz, nvars, p_del, p_off, p_len, p_lits, 32768usize, 262144usize, p_meta)
    if dp_rc != OK { return false }
    let v_rc: i32 = verify_drat_steps(
      nvars, n_orig, orig_off, orig_len, orig_lits,
      p_meta[0usize], p_del, p_off, p_len, p_lits,
      32768usize, 262144usize, out_vst
    )
    return v_rc == OK
  }
}

fn solve_and_check_gen(
  nvars: usize, n_orig: usize,
  orig_off: &[u32], orig_len: &[u32], orig_lits: &[u32],
  want_status: i32, init_red: usize,
  out_st: &mut [u64], out_vst: &mut [u64]
) -> bool {
  region tr {
    let mut model = alloc<u8>(if nvars > 0usize { nvars } else { 1usize }) in tr
    let mut d_del = alloc<u8>(32768usize) in tr
    let mut d_off = alloc<u32>(32768usize) in tr
    let mut d_len = alloc<u32>(32768usize) in tr
    let mut d_lits = alloc<u32>(262144usize) in tr
    let rc: i32 = cdcl_solve(
      nvars, n_orig, orig_off, orig_len, orig_lits,
      true, init_red, 0u64, 32768usize, 262144usize,
      model, d_del, d_off, d_len, d_lits, 32768usize, 262144usize, out_st
    )
    if rc != want_status { return false }
    if rc == STATUS_SAT {
      if nvars > model.len() || n_orig > orig_off.len() || n_orig > orig_len.len() { return false }
      return verify_sat_model(nvars, n_orig, orig_off, orig_len, orig_lits, model) == OK
    }
    let v_rc: i32 = verify_drat_steps(
      nvars, n_orig, orig_off, orig_len, orig_lits,
      out_st[6usize] as usize, d_del, d_off, d_len, d_lits,
      32768usize, 262144usize, out_vst
    )
    return v_rc == OK
  }
}

fn check_drat_str_pair(cnf_str: str, drat_str: str, want_rc: i32, out_vst: &mut [u64]) -> bool {
  region tr {
    let cn: usize = cnf_str.len()
    let dn: usize = drat_str.len()
    let mut cbuf = alloc<u8>(cn + 4usize) in tr
    let mut dbuf = alloc<u8>(dn + 4usize) in tr
    let _c1: usize = copy_str_to_buf(cnf_str, cbuf, 0usize)
    let _c2: usize = copy_str_to_buf(drat_str, dbuf, 0usize)
    let mut o_off = alloc<u32>(512usize) in tr
    let mut o_len = alloc<u32>(512usize) in tr
    let mut o_lits = alloc<u32>(4096usize) in tr
    let mut o_meta = alloc<usize>(3usize) in tr
    if cn > cbuf.len() { return false }
    if parse_dimacs_cnf(cbuf, cn, 256usize, 512usize, 4096usize, o_meta, o_off, o_len, o_lits) != OK {
      return false
    }
    let mut p_del = alloc<u8>(512usize) in tr
    let mut p_off = alloc<u32>(512usize) in tr
    let mut p_len = alloc<u32>(512usize) in tr
    let mut p_lits = alloc<u32>(4096usize) in tr
    let mut p_meta = alloc<usize>(2usize) in tr
    if dn > dbuf.len() { return false }
    let dprc: i32 = drat_parse_bytes(dbuf, dn, o_meta[0usize], p_del, p_off, p_len, p_lits, 512usize, 4096usize, p_meta)
    if dprc != OK { return dprc == want_rc }
    let vrc: i32 = verify_drat_steps(
      o_meta[0usize], o_meta[1usize], o_off, o_len, o_lits,
      p_meta[0usize], p_del, p_off, p_len, p_lits,
      1024usize, 8192usize, out_vst
    )
    return vrc == want_rc
  }
}

fn check_dimacs_err(cnf_str: str, want_rc: i32) -> bool {
  region tr {
    let n: usize = cnf_str.len()
    let mut buf = alloc<u8>(n + 4usize) in tr
    let _c: usize = copy_str_to_buf(cnf_str, buf, 0usize)
    let mut o_off = alloc<u32>(128usize) in tr
    let mut o_len = alloc<u32>(128usize) in tr
    let mut o_lits = alloc<u32>(512usize) in tr
    let mut o_meta = alloc<usize>(3usize) in tr
    if n > buf.len() { return false }
    let rc: i32 = parse_dimacs_cnf(buf, n, 64usize, 128usize, 512usize, o_meta, o_off, o_len, o_lits)
    return rc == want_rc
  }
}

fn record_case(
  cid: u64, name: str, ok: bool, extra_h: u64,
  pass_cnt: &mut [u64], digest: &mut [u64], color: bool
) -> bool
  requires pass_cnt.len() >= 1usize
  requires digest.len() >= 1usize
{
  if ok {
    pass_cnt[0usize] = pass_cnt[0usize] + 1u64
    digest[0usize] = fnv1a_u64(digest[0usize], cid)
    digest[0usize] = fnv1a_u64(digest[0usize], extra_h)
    return true
  }
  stdout_esc(color, "[38;2;255;90;90m")
  stdout_str("FAIL ")
  stdout_esc(color, "[0m")
  stdout_str(name)
  stdout_str("\n")
  return false
}

fn cmd_selftest(color: bool) -> i32 {
  region sr {
    let mut pass_cnt = alloc<u64>(1usize) in sr
    let mut digest = alloc<u64>(1usize) in sr
    let mut st = alloc<u64>(8usize) in sr
    let mut vst = alloc<u64>(4usize) in sr
    let mut o_off = alloc<u32>(4096usize) in sr
    let mut o_len = alloc<u32>(4096usize) in sr
    let mut o_lits = alloc<u32>(32768usize) in sr
    let mut meta = alloc<usize>(3usize) in sr

    pass_cnt[0usize] = 0u64
    digest[0usize] = FNV_OFFSET
    let mut all_ok: bool = true
    let mut drat_ok_cnt: u64 = 0u64
    let mut drat_tot_steps: u64 = 0u64
    let mut drat_rat_steps: u64 = 0u64
    let mut drat_del_steps: u64 = 0u64

    // 1. Trivial SAT
    let ok1: bool = solve_and_check_dimacs("c trivial sat\np cnf 2 2\n1 2 0\n-1 2 0\n", STATUS_SAT, 0usize, st, vst)
    if !record_case(1u64, "trivial_sat", ok1, 1u64, pass_cnt, digest, color) { all_ok = false }

    // 2. Trivial UNSAT + DRAT
    let ok2: bool = solve_and_check_dimacs("c trivial unsat\np cnf 1 2\n1 0\n-1 0\n", STATUS_UNSAT, 0usize, st, vst)
    if ok2 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(2u64, "trivial_unsat_drat", ok2, vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 3. Unit propagation chain (16 vars, SAT)
    let ok3: bool = solve_and_check_dimacs(
      "p cnf 8 8\n1 0\n-1 2 0\n-2 3 0\n-3 4 0\n-4 5 0\n-5 6 0\n-6 7 0\n-7 8 0\n",
      STATUS_SAT, 0usize, st, vst
    )
    if !record_case(3u64, "unit_prop_chain_sat", ok3, 3u64, pass_cnt, digest, color) { all_ok = false }

    // 4. Unit propagation conflict chain (UNSAT + DRAT)
    let ok4: bool = solve_and_check_dimacs(
      "p cnf 6 7\n1 0\n-1 2 0\n-2 3 0\n-3 4 0\n-4 5 0\n-5 6 0\n-6 0\n",
      STATUS_UNSAT, 0usize, st, vst
    )
    if ok4 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(4u64, "unit_prop_chain_unsat_drat", ok4, vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 5. Empty clause in input (UNSAT + DRAT)
    let ok5: bool = solve_and_check_dimacs("p cnf 2 1\n0\n", STATUS_UNSAT, 0usize, st, vst)
    if ok5 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(5u64, "empty_clause_unsat", ok5, vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 6. Zero clauses (SAT)
    let ok6: bool = solve_and_check_dimacs("p cnf 3 0\n", STATUS_SAT, 0usize, st, vst)
    if !record_case(6u64, "zero_clauses_sat", ok6, 6u64, pass_cnt, digest, color) { all_ok = false }

    // 7. Tautology clause + unit
    let ok7: bool = solve_and_check_dimacs("p cnf 3 3\n1 -1 2 0\n-2 3 0\n-3 0\n", STATUS_SAT, 0usize, st, vst)
    if !record_case(7u64, "tautology_clause_sat", ok7, 7u64, pass_cnt, digest, color) { all_ok = false }

    // 8. Duplicate literals in clauses (UNSAT + DRAT)
    let ok8: bool = solve_and_check_dimacs("p cnf 2 3\n1 1 2 2 0\n-1 -1 0\n-2 -2 0\n", STATUS_UNSAT, 0usize, st, vst)
    if ok8 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(8u64, "duplicate_lits_unsat_drat", ok8, vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 9. Pure literal & backtracking (SAT)
    let ok9: bool = solve_and_check_dimacs(
      "p cnf 4 5\n1 2 0\n-1 3 0\n-2 -3 4 0\n-1 -2 4 0\n2 3 -4 0\n",
      STATUS_SAT, 0usize, st, vst
    )
    if !record_case(9u64, "pure_lit_backtrack_sat", ok9, 9u64, pass_cnt, digest, color) { all_ok = false }

    // 10. PHP(4, 3) UNSAT + DRAT verified
    let g10: i32 = gen_php(4usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok10: bool = (g10 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_UNSAT, 0usize, st, vst)
    if ok10 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(10u64, "php_4_3_unsat_drat", ok10, st[0usize] ^ vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 11. PHP(5, 4) UNSAT + DRAT verified
    let g11: i32 = gen_php(5usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok11: bool = (g11 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_UNSAT, 0usize, st, vst)
    if ok11 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(11u64, "php_5_4_unsat_drat", ok11, st[0usize] ^ vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 12. PHP(6, 5) UNSAT + DRAT verified
    let g12: i32 = gen_php(6usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok12: bool = (g12 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_UNSAT, 0usize, st, vst)
    if ok12 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(12u64, "php_6_5_unsat_drat", ok12, st[0usize] ^ vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 13. PHP(7, 6) UNSAT + DRAT verified
    let g13: i32 = gen_php(7usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok13: bool = (g13 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_UNSAT, 0usize, st, vst)
    if ok13 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize]; drat_del_steps = drat_del_steps + vst[3usize] }
    if !record_case(13u64, "php_7_6_unsat_drat", ok13, st[0usize] ^ vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 14. N-Queens N=3 UNSAT + DRAT verified
    let g14: i32 = gen_nqueens(3usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok14: bool = (g14 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_UNSAT, 0usize, st, vst)
    if ok14 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(14u64, "nqueens_3_unsat_drat", ok14, st[0usize] ^ vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 15. N-Queens N=4 SAT + model verified
    let g15: i32 = gen_nqueens(4usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok15: bool = (g15 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_SAT, 0usize, st, vst)
    if !record_case(15u64, "nqueens_4_sat", ok15, st[0usize], pass_cnt, digest, color) { all_ok = false }

    // 16. N-Queens N=8 SAT + model verified
    let g16: i32 = gen_nqueens(8usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok16: bool = (g16 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_SAT, 0usize, st, vst)
    if !record_case(16u64, "nqueens_8_sat", ok16, st[0usize], pass_cnt, digest, color) { all_ok = false }

    // 17. N-Queens N=10 SAT + model verified
    let g17: i32 = gen_nqueens(10usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok17: bool = (g17 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_SAT, 0usize, st, vst)
    if !record_case(17u64, "nqueens_10_sat", ok17, st[0usize], pass_cnt, digest, color) { all_ok = false }

    // 18. Petersen Graph 3-Coloring (SAT + model verified)
    let g18: i32 = gen_petersen_color(3usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok18: bool = (g18 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_SAT, 0usize, st, vst)
    if !record_case(18u64, "petersen_3color_sat", ok18, st[0usize], pass_cnt, digest, color) { all_ok = false }

    // 19. Petersen Graph 2-Coloring (UNSAT + DRAT verified)
    let g19: i32 = gen_petersen_color(2usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok19: bool = (g19 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_UNSAT, 0usize, st, vst)
    if ok19 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(19u64, "petersen_2color_unsat_drat", ok19, st[0usize] ^ vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 20. K4 Clique 3-Coloring (UNSAT + DRAT verified)
    let g20: i32 = gen_clique_color(4usize, 3usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok20: bool = (g20 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_UNSAT, 0usize, st, vst)
    if ok20 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(20u64, "k4_3color_unsat_drat", ok20, st[0usize] ^ vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 21. K4 Clique 4-Coloring (SAT + model verified)
    let g21: i32 = gen_clique_color(4usize, 4usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok21: bool = (g21 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_SAT, 0usize, st, vst)
    if !record_case(21u64, "k4_4color_sat", ok21, st[0usize], pass_cnt, digest, color) { all_ok = false }

    // 22. Random 3-SAT phase transition (6 instances, n=55, m=234, mix of SAT & UNSAT)
    let mut ok22: bool = true
    let mut h22: u64 = FNV_OFFSET
    let mut sat22: u64 = 0u64
    let mut unsat22: u64 = 0u64
    for s_i in 0usize..6usize {
      let g22: i32 = gen_rand_3sat(9001u64 + ((s_i as u64) * 777u64), 55usize, 234usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
      if g22 != OK { ok22 = false; break }
      let mut m22 = alloc<u8>(64usize) in sr
      let mut dd22 = alloc<u8>(8192usize) in sr
      let mut do22 = alloc<u32>(8192usize) in sr
      let mut dl22 = alloc<u32>(8192usize) in sr
      let mut dlt22 = alloc<u32>(65536usize) in sr
      let r22: i32 = cdcl_solve(
        meta[0usize], meta[1usize], o_off, o_len, o_lits,
        true, 0usize, 0u64, 8192usize, 65536usize,
        m22, dd22, do22, dl22, dlt22, 8192usize, 65536usize, st
      )
      if r22 == STATUS_SAT {
        let nv22: usize = meta[0usize]
        let no22: usize = meta[1usize]
        if nv22 > m22.len() || no22 > o_off.len() || no22 > o_len.len() {
          ok22 = false
        } else {
          if verify_sat_model(nv22, no22, o_off, o_len, o_lits, m22) != OK { ok22 = false }
        }
        sat22 = sat22 + 1u64
      } else if r22 == STATUS_UNSAT {
        if verify_drat_steps(meta[0usize], meta[1usize], o_off, o_len, o_lits, st[6usize] as usize, dd22, do22, dl22, dlt22, 8192usize, 65536usize, vst) != OK { ok22 = false }
        unsat22 = unsat22 + 1u64
        drat_ok_cnt = drat_ok_cnt + 1u64
        drat_tot_steps = drat_tot_steps + vst[0usize]
      } else {
        ok22 = false
      }
      h22 = fnv1a_u64(h22, r22 as u64)
      h22 = fnv1a_u64(h22, st[0usize])
    }
    if sat22 == 0u64 || unsat22 == 0u64 { ok22 = false }
    if !record_case(22u64, "rand_3sat_phase_transition", ok22, h22, pass_cnt, digest, color) { all_ok = false }

    // 23. Tseitin XOR-chain parity: even charge (SAT) & odd charge (UNSAT + DRAT)
    let g23a: i32 = gen_tseitin(4242u64, 16usize, false, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok23a: bool = (g23a == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_SAT, 0usize, st, vst)
    let c23a: u64 = st[0usize]
    let g23b: i32 = gen_tseitin(4242u64, 16usize, true, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok23b: bool = (g23b == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_UNSAT, 0usize, st, vst)
    if ok23b { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize] }
    if !record_case(23u64, "tseitin_xor_parity_sat_unsat", ok23a && ok23b, c23a ^ st[0usize] ^ vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 24. Genuine RAT (non-RUP) DRAT proof accepted by standalone verifier!
    // Formula: (1 v 2) & (-1 v 2) & (-2 v 3) & (-2 v -3)
    // Pure-like/RAT step on symmetry-breaking: wait, let's build an exact non-RUP RAT step:
    // Formula: (1 v 2) & (1 v -2) & (-1 v 2) & (-1 v -2) -> UNSAT.
    // Even cleaner: 3-var UNSAT where var 3 is unused (or blocked):
    //   p cnf 3 4: (1 2 0), (1 -2 0), (-1 2 0), (-1 -2 0)
    //   Step 1: "3 0" -> NOT RUP (assuming -3 does not conflict), IS RAT (no clause contains -3)!
    //   Step 2: "-3 1 0" -> Wait, resolvent with "3 0" is "1 0" which IS RUP! So "-3 1 0" is RUP too.
    //   Step 3: "1 0" -> RUP!
    //   Step 4: "0" -> RUP!
    let ok24a: bool = check_drat_str_pair(
      "p cnf 3 4\n1 2 0\n1 -2 0\n-1 2 0\n-1 -2 0\n",
      "c non-RUP RAT step then RUP\n3 0\n1 0\n0\n",
      OK, vst
    )
    let ok24: bool = ok24a && (vst[2usize] >= 1u64)
    if ok24 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize]; drat_rat_steps = drat_rat_steps + vst[2usize] }
    if !record_case(24u64, "drat_genuine_rat_step", ok24, vst[0usize] ^ (vst[2usize] << 8u64), pass_cnt, digest, color) { all_ok = false }

    // 25. Clause-DB reduction + DRAT deletion stress (PHP(7,6) with aggressive reduce_db=40)
    let g25: i32 = gen_php(7usize, o_off, o_len, o_lits, meta, 512usize, 4096usize, 32768usize)
    let ok25a: bool = (g25 == OK) && solve_and_check_gen(meta[0usize], meta[1usize], o_off, o_len, o_lits, STATUS_UNSAT, 40usize, st, vst)
    let ok25: bool = ok25a && (st[5usize] > 0u64) && (vst[3usize] == st[5usize])
    if ok25 { drat_ok_cnt = drat_ok_cnt + 1u64; drat_tot_steps = drat_tot_steps + vst[0usize]; drat_del_steps = drat_del_steps + vst[3usize] }
    if !record_case(25u64, "reduce_db_drat_deletions", ok25, st[5usize] ^ vst[0usize], pass_cnt, digest, color) { all_ok = false }

    // 26. Negative controls: tampered DRAT proofs MUST fail closed!
    let t26_1: bool = check_drat_str_pair("p cnf 2 4\n1 2 0\n1 -2 0\n-1 2 0\n-1 -2 0\n", "1 0\n", ERR_DRAT_NO_EMPTY, vst)
    let t26_2: bool = check_drat_str_pair("p cnf 2 4\n1 2 0\n1 -2 0\n-1 2 0\n-1 -2 0\n", "0\n", ERR_DRAT_EMPTY_NOT_RUP, vst)
    let t26_3: bool = check_drat_str_pair("p cnf 2 2\n1 2 0\n-1 -2 0\n", "1 0\n-1 0\n0\n", ERR_DRAT_STEP, vst)
    let t26_4: bool = check_drat_str_pair("p cnf 3 3\n1 2 0\n-1 3 0\n-2 -3 0\n", "1 0\n0\n", ERR_DRAT_STEP, vst)
    let t26_5: bool = check_drat_str_pair("p cnf 2 2\n1 2 0\n-1 -2 0\n", "bogus 0\n", ERR_DRAT_SYNTAX, vst)
    let t26_6: bool = check_drat_str_pair("p cnf 2 2\n1 2 0\n-1 -2 0\n", "99 0\n0\n", ERR_VAR_RANGE, vst)
    let ok26: bool = t26_1 && t26_2 && t26_3 && t26_4 && t26_5 && t26_6
    if !record_case(26u64, "tampered_drat_fail_closed", ok26, 2606u64, pass_cnt, digest, color) { all_ok = false }

    // 27. Negative controls: corrupt DIMACS CNF matrix MUST fail closed!
    let c27_1: bool = check_dimacs_err("1 2 0\n", ERR_HEADER)
    let c27_2: bool = check_dimacs_err("p cnf 2 1\np cnf 2 1\n1 2 0\n", ERR_HEADER)
    let c27_3: bool = check_dimacs_err("p dnf 2 1\n1 2 0\n", ERR_HEADER)
    let c27_4: bool = check_dimacs_err("p cnf 2 1\n1 3 0\n", ERR_VAR_RANGE)
    let c27_5: bool = check_dimacs_err("p cnf 2 2\n1 2 0\n", ERR_CLAUSE_COUNT)
    let c27_6: bool = check_dimacs_err("p cnf 2 1\n1 2 0\n-1 0\n", ERR_CLAUSE_COUNT)
    let c27_7: bool = check_dimacs_err("p cnf 2 1\n1 2\n", ERR_UNTERMINATED)
    let c27_8: bool = check_dimacs_err("p cnf 2 1\n1 abc 0\n", ERR_SYNTAX)
    // Embedded NUL byte check
    let mut nbuf = alloc<u8>(20usize) in sr
    let nlen: usize = copy_str_to_buf("p cnf 2 1\n1 2 0\n", nbuf, 0usize)
    nbuf[11usize] = 0u8
    let mut c27_9: bool = false
    if nlen <= nbuf.len() {
      c27_9 = parse_dimacs_cnf(nbuf, nlen, 64usize, 128usize, 512usize, meta, o_off, o_len, o_lits) == ERR_NUL_BYTE
    }
    let ok27: bool = c27_1 && c27_2 && c27_3 && c27_4 && c27_5 && c27_6 && c27_7 && c27_8 && c27_9
    if !record_case(27u64, "corrupt_dimacs_fail_closed", ok27, 2709u64, pass_cnt, digest, color) { all_ok = false }

    // 28. 1c vs 15c par for determinism on 16-instance mini-batch
    let mut ok28: bool = true
    let mut h28_1c: u64 = FNV_OFFSET
    let mut h28_par: u64 = FNV_OFFSET
    region pr28 {
      let mut s1 = alloc<i32>(16usize) in pr28
      let mut c1 = alloc<u64>(16usize) in pr28
      let mut p1 = alloc<u64>(16usize) in pr28
      let mut d1 = alloc<u64>(16usize) in pr28
      let mut dl1 = alloc<u64>(16usize) in pr28
      let mut h1 = alloc<u64>(16usize) in pr28
      let mut r1 = alloc<i32>(16usize) in pr28
      let mut s2 = alloc<i32>(16usize) in pr28
      let mut c2 = alloc<u64>(16usize) in pr28
      let mut p2 = alloc<u64>(16usize) in pr28
      let mut d2 = alloc<u64>(16usize) in pr28
      let mut dl2 = alloc<u64>(16usize) in pr28
      let mut h2 = alloc<u64>(16usize) in pr28
      let mut r2 = alloc<i32>(16usize) in pr28
      for i in 0usize..16usize {
        bench_run_one(i, s1, c1, p1, d1, dl1, h1, r1, i)
      }
      par for i in 0usize..16usize {
        region loc {
          let mut ls = alloc<i32>(1usize) in loc
          let mut lc = alloc<u64>(1usize) in loc
          let mut lp = alloc<u64>(1usize) in loc
          let mut ld = alloc<u64>(1usize) in loc
          let mut ldl = alloc<u64>(1usize) in loc
          let mut lh = alloc<u64>(1usize) in loc
          let mut lr = alloc<i32>(1usize) in loc
          bench_run_one(i, ls, lc, lp, ld, ldl, lh, lr, 0usize)
          s2[i] = ls[0usize]; c2[i] = lc[0usize]; p2[i] = lp[0usize]
          d2[i] = ld[0usize]; dl2[i] = ldl[0usize]; h2[i] = lh[0usize]; r2[i] = lr[0usize]
        }
      }
      for i in 0usize..16usize {
        if r1[i] != OK || r2[i] != OK || h1[i] != h2[i] { ok28 = false }
        h28_1c = fnv1a_u64(h28_1c, h1[i])
        h28_par = fnv1a_u64(h28_par, h2[i])
      }
      if h28_1c != h28_par { ok28 = false }
    }
    if !record_case(28u64, "par_1c_vs_15c_determinism", ok28, h28_1c, pass_cnt, digest, color) { all_ok = false }

    stdout_esc(color, if all_ok { "[38;2;80;220;140m" } else { "[38;2;255;90;90m" })
    stdout_str(if all_ok { "PASS" } else { "FAIL" })
    stdout_esc(color, "[0m")
    stdout_str(" "); stdout_u64(pass_cnt[0usize]); stdout_str("/28")
    stdout_str(" drat_verified="); stdout_u64(drat_ok_cnt)
    stdout_str(" drat_steps="); stdout_u64(drat_tot_steps)
    stdout_str(" rat_steps="); stdout_u64(drat_rat_steps)
    stdout_str(" drat_dels="); stdout_u64(drat_del_steps)
    stdout_str(" digest="); stdout_hex64(digest[0usize])
    stdout_str("\n")
    return if all_ok { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 11. CLI Entrypoint (solve, verify, gen, selftest, bench)
// ============================================================================

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_sat - Pure-Phase CDCL Boolean SAT Solver & DRAT Proof Verifier\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_sat solve <file.cnf> [--drat <proof.drat>] [--verify] [--stats] [--no-color]\n")
  stdout_str("  phase_sat verify <file.cnf> <proof.drat> [--no-color]\n")
  stdout_str("  phase_sat gen <php|queens|petersen|clique|rand3sat|tseitin> <n> [--seed <u64>] [-o <file.cnf>] [--no-color]\n")
  stdout_str("  phase_sat selftest [--no-color]\n")
  stdout_str("  phase_sat bench [--instances 256] [--jobs 1|15] [--no-color]\n")
}

fn cmd_solve_file(
  cnf_path: &[u8], cnf_plen: usize,
  drat_path: &[u8], drat_plen: usize,
  do_verify: bool, show_stats: bool, color: bool
) -> i32 {
  region cr {
    if cnf_plen > cnf_path.len() || drat_plen > drat_path.len() { return 1i32 }
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in cr
    let mut flen = alloc<usize>(1usize) in cr
    let frc: i32 = read_file_bytes(cnf_path, cnf_plen, fbuf, flen)
    if frc != OK {
      stderr_str("phase_sat error: "); stderr_str(err_name(frc)); stderr_str("\n")
      return 1i32
    }

    let mut o_off = alloc<u32>(CLI_MAX_CLAUSES) in cr
    let mut o_len = alloc<u32>(CLI_MAX_CLAUSES) in cr
    let mut o_lits = alloc<u32>(CLI_MAX_LITS) in cr
    let mut meta = alloc<usize>(3usize) in cr
    let fsz: usize = flen[0usize]
    if fsz > fbuf.len() { return ERR_CAPACITY }
    let prc: i32 = parse_dimacs_cnf(fbuf, fsz, CLI_MAX_VARS, CLI_MAX_CLAUSES, CLI_MAX_LITS, meta, o_off, o_len, o_lits)
    if prc != OK {
      stderr_str("phase_sat error: "); stderr_str(err_name(prc)); stderr_str("\n")
      return 1i32
    }

    let nvars: usize = meta[0usize]
    let n_orig: usize = meta[1usize]
    let need_drat: bool = (drat_plen > 0usize) || do_verify
    let mut model = alloc<u8>(if nvars > 0usize { nvars } else { 1usize }) in cr
    let ds_cap: usize = if need_drat { CLI_MAX_DRAT_STEPS } else { 1usize }
    let dl_cap: usize = if need_drat { CLI_MAX_DRAT_LITS } else { 1usize }
    let mut d_del = alloc<u8>(ds_cap) in cr
    let mut d_off = alloc<u32>(ds_cap) in cr
    let mut d_len = alloc<u32>(ds_cap) in cr
    let mut d_lits = alloc<u32>(dl_cap) in cr
    let mut st = alloc<u64>(8usize) in cr
    let mut vst = alloc<u64>(4usize) in cr

    let t0: u64 = now_ns()
    let rc: i32 = cdcl_solve(
      nvars, n_orig, o_off, o_len, o_lits,
      need_drat, 0usize, 0u64, CLI_MAX_CLAUSES, CLI_MAX_LITS,
      model, d_del, d_off, d_len, d_lits, ds_cap, dl_cap, st
    )
    let t1: u64 = now_ns()
    if rc != STATUS_SAT && rc != STATUS_UNSAT {
      stderr_str("phase_sat error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }

    if rc == STATUS_SAT {
      if nvars > model.len() || n_orig > o_off.len() || n_orig > o_len.len() { return 1i32 }
      let mrc: i32 = verify_sat_model(nvars, n_orig, o_off, o_len, o_lits, model)
      if mrc != OK {
        stderr_str("phase_sat error: "); stderr_str(err_name(mrc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[38;2;80;220;140m")
      stdout_str("s SATISFIABLE")
      stdout_esc(color, "[0m")
      stdout_str("\nv")
      for v in 0usize..nvars {
        stdout_str(" ")
        let dv: i64 = (v as i64) + 1i64
        if model[v] == VAL_TRUE { stdout_i64(dv) } else { stdout_i64(0i64 - dv) }
      }
      stdout_str(" 0\n")
    } else {
      if drat_plen > 0usize {
        let mut dbuf = alloc<u8>(MAX_FILE_BYTES) in cr
        let mut dlen = alloc<usize>(1usize) in cr
        let n_ds: usize = st[6usize] as usize
        if n_ds > d_del.len() || n_ds > d_off.len() || n_ds > d_len.len() { return 1i32 }
        let s_rc: i32 = drat_serialize(n_ds, d_del, d_off, d_len, d_lits, dbuf, dlen)
        if s_rc != OK {
          stderr_str("phase_sat error: "); stderr_str(err_name(s_rc)); stderr_str("\n")
          return 1i32
        }
        let dsz: usize = dlen[0usize]
        if dsz > dbuf.len() { return 1i32 }
        let w_rc: i32 = write_file_bytes(drat_path, drat_plen, dbuf, dsz)
        if w_rc != OK {
          stderr_str("phase_sat error: "); stderr_str(err_name(w_rc)); stderr_str("\n")
          return 1i32
        }
      }
      if do_verify {
        let v_rc: i32 = verify_drat_steps(
          nvars, n_orig, o_off, o_len, o_lits,
          st[6usize] as usize, d_del, d_off, d_len, d_lits,
          CLI_MAX_CLAUSES, CLI_MAX_LITS, vst
        )
        if v_rc != OK {
          stderr_str("phase_sat error: "); stderr_str(err_name(v_rc)); stderr_str("\n")
          return 1i32
        }
      }
      stdout_esc(color, "[38;2;255;180;80m")
      stdout_str("s UNSATISFIABLE")
      stdout_esc(color, "[0m")
      if do_verify {
        stdout_str(" drat=VERIFIED(steps="); stdout_u64(vst[0usize])
        stdout_str(" rup="); stdout_u64(vst[1usize])
        stdout_str(" rat="); stdout_u64(vst[2usize])
        stdout_str(" del="); stdout_u64(vst[3usize])
        stdout_str(")")
      }
      stdout_str("\n")
    }

    if show_stats {
      let ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
      stdout_str("c stats vars="); stdout_u64(nvars as u64)
      stdout_str(" clauses="); stdout_u64(n_orig as u64)
      stdout_str(" conflicts="); stdout_u64(st[0usize])
      stdout_str(" decisions="); stdout_u64(st[1usize])
      stdout_str(" props="); stdout_u64(st[2usize])
      stdout_str(" restarts="); stdout_u64(st[3usize])
      stdout_str(" learnt="); stdout_u64(st[4usize])
      stdout_str(" deleted="); stdout_u64(st[5usize])
      stdout_str(" solve_ms="); stdout_f64_2(ms)
      stdout_str("\n")
    }
    return 0i32
  }
}

fn cmd_verify_files(
  cnf_path: &[u8], cnf_plen: usize,
  drat_path: &[u8], drat_plen: usize,
  color: bool
) -> i32 {
  region vr {
    if cnf_plen > cnf_path.len() || drat_plen > drat_path.len() { return 1i32 }
    let mut cbuf = alloc<u8>(MAX_FILE_BYTES) in vr
    let mut clen = alloc<usize>(1usize) in vr
    let rc1: i32 = read_file_bytes(cnf_path, cnf_plen, cbuf, clen)
    if rc1 != OK {
      stderr_str("phase_sat error: "); stderr_str(err_name(rc1)); stderr_str("\n")
      return 1i32
    }
    let mut dbuf = alloc<u8>(MAX_FILE_BYTES) in vr
    let mut dlen = alloc<usize>(1usize) in vr
    let rc2: i32 = read_file_bytes(drat_path, drat_plen, dbuf, dlen)
    if rc2 != OK {
      stderr_str("phase_sat error: "); stderr_str(err_name(rc2)); stderr_str("\n")
      return 1i32
    }

    let mut o_off = alloc<u32>(CLI_MAX_CLAUSES) in vr
    let mut o_len = alloc<u32>(CLI_MAX_CLAUSES) in vr
    let mut o_lits = alloc<u32>(CLI_MAX_LITS) in vr
    let mut o_meta = alloc<usize>(3usize) in vr
    let csz: usize = clen[0usize]
    if csz > cbuf.len() { return ERR_CAPACITY }
    let prc: i32 = parse_dimacs_cnf(cbuf, csz, CLI_MAX_VARS, CLI_MAX_CLAUSES, CLI_MAX_LITS, o_meta, o_off, o_len, o_lits)
    if prc != OK {
      stderr_str("phase_sat error: "); stderr_str(err_name(prc)); stderr_str("\n")
      return 1i32
    }

    let mut d_del = alloc<u8>(CLI_MAX_DRAT_STEPS) in vr
    let mut d_off = alloc<u32>(CLI_MAX_DRAT_STEPS) in vr
    let mut d_len = alloc<u32>(CLI_MAX_DRAT_STEPS) in vr
    let mut d_lits = alloc<u32>(CLI_MAX_DRAT_LITS) in vr
    let mut d_meta = alloc<usize>(2usize) in vr
    let dsz: usize = dlen[0usize]
    if dsz > dbuf.len() { return 1i32 }
    let dprc: i32 = drat_parse_bytes(dbuf, dsz, o_meta[0usize], d_del, d_off, d_len, d_lits, CLI_MAX_DRAT_STEPS, CLI_MAX_DRAT_LITS, d_meta)
    if dprc != OK {
      stderr_str("phase_sat error: "); stderr_str(err_name(dprc)); stderr_str("\n")
      return 1i32
    }

    let mut vst = alloc<u64>(4usize) in vr
    let vrc: i32 = verify_drat_steps(
      o_meta[0usize], o_meta[1usize], o_off, o_len, o_lits,
      d_meta[0usize], d_del, d_off, d_len, d_lits,
      CLI_MAX_CLAUSES, CLI_MAX_LITS, vst
    )
    if vrc != OK {
      stderr_str("phase_sat drat verify error: "); stderr_str(err_name(vrc)); stderr_str("\n")
      return 1i32
    }

    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("VERIFIED")
    stdout_esc(color, "[0m")
    stdout_str(" steps="); stdout_u64(vst[0usize])
    stdout_str(" rup="); stdout_u64(vst[1usize])
    stdout_str(" rat="); stdout_u64(vst[2usize])
    stdout_str(" del="); stdout_u64(vst[3usize])
    stdout_str("\n")
    return 0i32
  }
}

fn cmd_gen(
  fam: &[u8], flen: usize, param: usize, seed: u64,
  out_path: &[u8], out_plen: usize
) -> i32 {
  region gr {
    let mut o_off = alloc<u32>(CLI_MAX_CLAUSES) in gr
    let mut o_len = alloc<u32>(CLI_MAX_CLAUSES) in gr
    let mut o_lits = alloc<u32>(CLI_MAX_LITS) in gr
    let mut meta = alloc<usize>(3usize) in gr
    let mut rc: i32 = ERR_SYNTAX
    if arg_eq(fam, flen, "php") {
      rc = gen_php(param, o_off, o_len, o_lits, meta, CLI_MAX_VARS, CLI_MAX_CLAUSES, CLI_MAX_LITS)
    } else if arg_eq(fam, flen, "queens") {
      rc = gen_nqueens(param, o_off, o_len, o_lits, meta, CLI_MAX_VARS, CLI_MAX_CLAUSES, CLI_MAX_LITS)
    } else if arg_eq(fam, flen, "petersen") {
      rc = gen_petersen_color(param, o_off, o_len, o_lits, meta, CLI_MAX_VARS, CLI_MAX_CLAUSES, CLI_MAX_LITS)
    } else if arg_eq(fam, flen, "clique") {
      rc = gen_clique_color(param, if param > 1usize { param - 1usize } else { 1usize }, o_off, o_len, o_lits, meta, CLI_MAX_VARS, CLI_MAX_CLAUSES, CLI_MAX_LITS)
    } else if arg_eq(fam, flen, "rand3sat") {
      let m: usize = (param * 426usize + 50usize) / 100usize
      rc = gen_rand_3sat(seed, param, m, o_off, o_len, o_lits, meta, CLI_MAX_VARS, CLI_MAX_CLAUSES, CLI_MAX_LITS)
    } else if arg_eq(fam, flen, "tseitin") {
      rc = gen_tseitin(seed, param, (seed & 1u64) == 1u64, o_off, o_len, o_lits, meta, CLI_MAX_VARS, CLI_MAX_CLAUSES, CLI_MAX_LITS)
    } else {
      stderr_str("phase_sat: unknown generator family\n")
      return 2i32
    }
    if rc != OK {
      stderr_str("phase_sat error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    let mut obuf = alloc<u8>(MAX_FILE_BYTES) in gr
    let mut olen = alloc<usize>(1usize) in gr
    let nc: usize = meta[1usize]
    if nc > o_off.len() || nc > o_len.len() { return 1i32 }
    let s_rc: i32 = cnf_serialize(meta[0usize], nc, o_off, o_len, o_lits, obuf, olen)
    if s_rc != OK {
      stderr_str("phase_sat error: "); stderr_str(err_name(s_rc)); stderr_str("\n")
      return 1i32
    }
    if out_plen > 0usize {
      let osz: usize = olen[0usize]
      if out_plen > out_path.len() || osz > obuf.len() { return 1i32 }
      let w_rc: i32 = write_file_bytes(out_path, out_plen, obuf, osz)
      if w_rc != OK {
        stderr_str("phase_sat error: "); stderr_str(err_name(w_rc)); stderr_str("\n")
        return 1i32
      }
    } else {
      let _w: i64 = write_stdout_bytes(&obuf[0usize..olen[0usize]])
    }
    return 0i32
  }
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos2_len: usize = 0usize
    let mut drat_p = alloc<u8>(4096usize) in mr
    let mut drat_plen: usize = 0usize
    let mut out_p = alloc<u8>(4096usize) in mr
    let mut out_plen: usize = 0usize

    let mut do_verify: bool = false
    let mut show_stats: bool = false
    let mut want_help: bool = false
    let mut n_inst: usize = 256usize
    let mut jobs: usize = 1usize
    let mut seed: u64 = 42u64

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--verify") {
        do_verify = true
      } else if arg_eq(tmp, n, "--stats") {
        show_stats = true
      } else if arg_eq(tmp, n, "--drat") {
        if ai + 1usize >= argc { stderr_str("phase_sat: --drat requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn > 4096usize { stderr_str("phase_sat: invalid --drat path\n"); return 2i32 }
        for i in 0usize..vn { drat_p[i] = tmp[i] }
        drat_plen = vn
      } else if arg_eq(tmp, n, "-o") {
        if ai + 1usize >= argc { stderr_str("phase_sat: -o requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn > 4096usize { stderr_str("phase_sat: invalid -o path\n"); return 2i32 }
        for i in 0usize..vn { out_p[i] = tmp[i] }
        out_plen = vn
      } else if arg_eq(tmp, n, "--instances") {
        if ai + 1usize >= argc { stderr_str("phase_sat: --instances requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 4096i64 { stderr_str("phase_sat: invalid --instances\n"); return 2i32 }
        n_inst = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_sat: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 64i64 { stderr_str("phase_sat: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--seed") {
        if ai + 1usize >= argc { stderr_str("phase_sat: --seed requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv < 0i64 { stderr_str("phase_sat: invalid --seed\n"); return 2i32 }
        seed = pv as u64
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_sat: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_sat: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if pos1_len == 0usize {
        if n > 4096usize { stderr_str("phase_sat: argument too long\n"); return 2i32 }
        for i in 0usize..n { pos1[i] = tmp[i] }
        pos1_len = n
      } else if pos2_len == 0usize {
        if n > 4096usize { stderr_str("phase_sat: argument too long\n"); return 2i32 }
        for i in 0usize..n { pos2[i] = tmp[i] }
        pos2_len = n
      } else {
        stderr_str("phase_sat: unexpected argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len > 0usize { stderr_str("phase_sat: selftest takes no positional args\n"); return 2i32 }
      return cmd_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len > 0usize { stderr_str("phase_sat: bench takes no positional args\n"); return 2i32 }
      return cmd_bench(n_inst, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "solve") {
      if pos1_len == 0usize || pos2_len > 0usize { stderr_str("phase_sat: solve requires <file.cnf>\n"); return 2i32 }
      return cmd_solve_file(pos1, pos1_len, drat_p, drat_plen, do_verify, show_stats, color)
    }
    if arg_eq(cmd, cmd_len, "verify") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_sat: verify requires <file.cnf> <proof.drat>\n"); return 2i32 }
      return cmd_verify_files(pos1, pos1_len, pos2, pos2_len, color)
    }
    if arg_eq(cmd, cmd_len, "gen") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_sat: gen requires <family> <n>\n"); return 2i32 }
      let pv: i64 = parse_u64_arg(pos2, pos2_len)
      if pv <= 0i64 || pv > 10000i64 { stderr_str("phase_sat: invalid generator parameter\n"); return 2i32 }
      return cmd_gen(pos1, pos1_len, pv as usize, seed, out_p, out_plen)
    }

    stderr_str("phase_sat: unknown command\n")
    return 2i32
  }
}
