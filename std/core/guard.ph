// std/core/guard.ph: Shared places, views, interval overlap algebra, CFG helpers,
// and JSON finding formatting for the pure-Phase Safety Guard.
// Zero unsafe, zero extern "C", zero raw pointers.

pub const G_APART: i32 = 0i32
pub const G_MAYBE: i32 = 1i32
pub const G_SURE: i32 = 2i32

pub const FC_BORROW_ALIAS: i32 = 1i32
pub const FC_USE_AFTER_MOVE: i32 = 2i32
pub const FC_USE_AFTER_FREE: i32 = 3i32
pub const FC_REGION_ESCAPE: i32 = 4i32
pub const FC_NOT_PROVEN: i32 = 5i32
pub const FC_LIN_OPEN: i32 = 6i32
pub const FC_NOT_SURE: i32 = 7i32
pub const FC_BROKEN_REQUIRES: i32 = 8i32
pub const FC_PROVEN: i32 = 9i32
pub const FC_LIN_STOP: i32 = 10i32

pub const PK_FIELD: i64 = 0i64
pub const PK_INDEX: i64 = 1i64
pub const PK_RANGE: i64 = 2i64

// Maximum capacities per function analysis (fail-closed if exceeded).
pub const G_MAX_LINES: usize = 8192usize
pub const G_MAX_BLOCKS: usize = 1024usize
pub const G_MAX_VALS: usize = 4096usize
pub const G_MAX_VIEWS: usize = 4096usize
pub const G_MAX_PATH_WORDS: usize = 32768usize
pub const G_MAX_REGS: usize = 128usize
pub const G_MAX_FINDINGS: usize = 256usize
pub const G_VIEWS_PER_VAL: usize = 4usize

pub fn g_code_str(code: i32) -> str {
  if code == FC_BORROW_ALIAS { return "E_BORROW_ALIAS" }
  if code == FC_USE_AFTER_MOVE { return "E_USE_AFTER_MOVE" }
  if code == FC_USE_AFTER_FREE { return "E_USE_AFTER_FREE" }
  if code == FC_REGION_ESCAPE { return "E_REGION_ESCAPE" }
  if code == FC_NOT_PROVEN { return "E_NOT_PROVEN" }
  if code == FC_LIN_OPEN { return "E_LIN_OPEN" }
  if code == FC_NOT_SURE { return "NOT_SURE" }
  if code == FC_BROKEN_REQUIRES { return "E_BROKEN_REQUIRES" }
  if code == FC_PROVEN { return "PROVEN" }
  if code == FC_LIN_STOP { return "E_LIN_STOP" }
  "E_UNKNOWN"
}

pub fn g_is_ws(b: u8) -> bool { b == 32u8 || b == 9u8 || b == 13u8 }
pub fn g_is_digit(b: u8) -> bool { b >= 48u8 && b <= 57u8 }
pub fn g_is_id_char(b: u8) -> bool {
  (b >= 97u8 && b <= 122u8) || (b >= 65u8 && b <= 90u8) || (b >= 48u8 && b <= 57u8) || b == 95u8
}

pub fn g_skip_ws(src: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && g_is_ws(src[p]) { p = p + 1usize }
  p
}

pub fn g_trim_end(src: &[u8], off: usize, end: usize) -> usize {
  let mut e: usize = end
  while e > off && g_is_ws(src[e - 1usize]) { e = e - 1usize }
  e
}

pub fn g_starts_with(src: &[u8], off: usize, end: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if off + n > end { return false }
  let mut i: usize = 0usize
  while i < n {
    if src[off + i] != str_byte(lit, i) { return false }
    i = i + 1usize
  }
  true
}

pub fn g_eq_str(src: &[u8], off: usize, end: usize, lit: str) -> bool {
  if end < off { return false }
  if end - off != lit.len() { return false }
  g_starts_with(src, off, end, lit)
}

pub fn g_eq_range(src: &[u8], a0: usize, a1: usize, b0: usize, b1: usize) -> bool {
  if a1 < a0 || b1 < b0 { return false }
  let n: usize = a1 - a0
  if n != b1 - b0 { return false }
  let mut i: usize = 0usize
  while i < n {
    if src[a0 + i] != src[b0 + i] { return false }
    i = i + 1usize
  }
  true
}

pub fn g_find_byte(src: &[u8], off: usize, end: usize, needle: u8) -> usize {
  let mut p: usize = off
  while p < end {
    if src[p] == needle { return p }
    p = p + 1usize
  }
  end
}

pub fn g_find_str(src: &[u8], off: usize, end: usize, lit: str) -> usize {
  let n: usize = lit.len()
  if n == 0usize || off + n > end { return end }
  let mut p: usize = off
  while p + n <= end {
    if g_starts_with(src, p, end, lit) { return p }
    p = p + 1usize
  }
  end
}

pub fn g_contains_str(src: &[u8], off: usize, end: usize, lit: str) -> bool {
  g_find_str(src, off, end, lit) < end
}

pub fn g_hash_range(src: &[u8], off: usize, end: usize) -> i64 {
  let mut h: u64 = 14695981039346656037u64
  let mut p: usize = off
  while p < end {
    h = (h ^ (src[p] as u64)) * 1099511628211u64
    p = p + 1usize
  }
  // Keep positive 60-bit hash for simple >= 0 sentinel checks.
  (h & 1152921504606846975u64) as i64
}

pub fn g_parse_uint_at(src: &[u8], off: usize, end: usize) -> i64 {
  if off >= end || !g_is_digit(src[off]) { return -1i64 }
  let mut p: usize = off
  let mut v: i64 = 0i64
  while p < end && g_is_digit(src[p]) {
    let d: i64 = (src[p] - 48u8) as i64
    if v > 900000000000000000i64 { return -1i64 }
    v = v * 10i64 + d
    p = p + 1usize
  }
  v
}

pub fn g_parse_signed_at(src: &[u8], off: usize, end: usize) -> i64 {
  if off >= end { return 0i64 }
  let mut p: usize = off
  let mut neg: bool = false
  if src[p] == 45u8 { neg = true; p = p + 1usize }
  if p >= end || !g_is_digit(src[p]) { return 0i64 }
  let mut v: i64 = 0i64
  while p < end && g_is_digit(src[p]) {
    let d: i64 = (src[p] - 48u8) as i64
    if v < 90000000000000000i64 {
      v = v * 10i64 + d
    }
    p = p + 1usize
  }
  if neg { 0i64 - v } else { v }
}

// Parse optional trailing `@line:col [name]` provenance tag (from steps-where).
// Returns source line > 0 if present, otherwise fallback_line.
pub fn g_parse_src_line(src: &[u8], off: usize, end: usize, fallback_line: usize) -> usize {
  let mut p: usize = end
  let mut q_open: bool = false
  while p > off {
    p = p - 1usize
    if src[p] == 34u8 { q_open = !q_open }
    if !q_open && src[p] == 64u8 {
      if p == off || g_is_ws(src[p - 1usize]) {
        let ln: i64 = g_parse_uint_at(src, p + 1usize, end)
        if ln > 0i64 {
          let mut dp: usize = p + 1usize
          while dp < end && g_is_digit(src[dp]) { dp = dp + 1usize }
          if dp < end && src[dp] == 58u8 {
            return ln as usize
          }
        }
      }
    }
  }
  fallback_line
}

// Parse trailing `@line:col name` name slice into out_bounds[0..2]; returns true if found.
pub fn g_parse_src_name(src: &[u8], off: usize, end: usize, out_bounds: &mut [usize]) -> bool {
  let mut p: usize = end
  let mut q_open: bool = false
  while p > off {
    p = p - 1usize
    if src[p] == 34u8 { q_open = !q_open }
    if !q_open && src[p] == 64u8 && (p == off || g_is_ws(src[p - 1usize])) {
      let mut dp: usize = p + 1usize
      while dp < end && g_is_digit(src[dp]) { dp = dp + 1usize }
      if dp < end && src[dp] == 58u8 {
        dp = dp + 1usize
        while dp < end && g_is_digit(src[dp]) { dp = dp + 1usize }
        dp = g_skip_ws(src, dp, end)
        let ne: usize = g_trim_end(src, dp, end)
        if dp < ne && out_bounds.len >= 2usize {
          out_bounds[0usize] = dp
          out_bounds[1usize] = ne
          return true
        }
      }
    }
  }
  false
}

// Parse trailing `[lo..=hi]` interval fact if present. Returns true if concrete lo/hi extracted.
pub fn g_parse_fact(src: &[u8], off: usize, end: usize, out_lo: &mut [i64], out_hi: &mut [i64]) -> bool {
  let mut e: usize = g_trim_end(src, off, end)
  if e == 0usize || src[e - 1usize] != 93u8 { return false }
  let mut p: usize = e - 1usize
  while p > off && src[p] != 91u8 { p = p - 1usize }
  if src[p] != 91u8 { return false }
  let dots: usize = g_find_str(src, p + 1usize, e - 1usize, "..=")
  if dots >= e - 1usize { return false }
  let lo_s: usize = p + 1usize
  let hi_s: usize = dots + 3usize
  let lo_e: usize = dots
  let hi_e: usize = e - 1usize
  let mut lo_ok: bool = false
  let mut hi_ok: bool = false
  let mut lv: i64 = -1i64
  let mut hv: i64 = -1i64
  if lo_s < lo_e && (g_is_digit(src[lo_s]) || src[lo_s] == 45u8) {
    lv = g_parse_signed_at(src, lo_s, lo_e)
    lo_ok = true
  }
  if hi_s < hi_e && (g_is_digit(src[hi_s]) || src[hi_s] == 45u8) {
    hv = g_parse_signed_at(src, hi_s, hi_e)
    hi_ok = true
  }
  if !lo_ok && !hi_ok { return false }
  if out_lo.len >= 1usize { out_lo[0usize] = if lo_ok { lv } else { -1i64 } }
  if out_hi.len >= 1usize { out_hi[0usize] = if hi_ok { hv } else { -1i64 } }
  true
}

// Collect all `%N` value IDs in src[off..end] (skipping inside double quotes).
pub fn g_collect_vals(src: &[u8], off: usize, end: usize, out_vals: &mut [i64]) -> usize {
  let mut n: usize = 0usize
  let mut p: usize = off
  let mut in_q: bool = false
  while p < end {
    let b: u8 = src[p]
    if b == 92u8 && in_q && p + 1usize < end {
      p = p + 2usize
      continue
    }
    if b == 34u8 {
      in_q = !in_q
      p = p + 1usize
      continue
    }
    if !in_q && b == 37u8 && p + 1usize < end && g_is_digit(src[p + 1usize]) {
      let id: i64 = g_parse_uint_at(src, p + 1usize, end)
      if id >= 0i64 && n < out_vals.len {
        out_vals[n] = id
        n = n + 1usize
      }
      p = p + 1usize
      while p < end && g_is_digit(src[p]) { p = p + 1usize }
      continue
    }
    p = p + 1usize
  }
  n
}

// Parse region ID `rN` starting at off; returns N >= 0 or -1.
pub fn g_parse_reg_id(src: &[u8], off: usize, end: usize) -> i64 {
  if off + 1usize < end && src[off] == 114u8 && g_is_digit(src[off + 1usize]) {
    return g_parse_uint_at(src, off + 1usize, end)
  }
  -1i64
}

// Collect all `bbN` block IDs in src[off..end].
pub fn g_collect_blocks(src: &[u8], off: usize, end: usize, out_bbs: &mut [i64]) -> usize {
  let mut n: usize = 0usize
  let mut p: usize = off
  while p + 2usize < end {
    if src[p] == 98u8 && src[p + 1u8 as usize] == 98u8 && g_is_digit(src[p + 2usize]) {
      if p == off || !g_is_id_char(src[p - 1usize]) {
        let id: i64 = g_parse_uint_at(src, p + 2usize, end)
        if id >= 0i64 && n < out_bbs.len {
          out_bbs[n] = id
          n = n + 1usize
        }
        p = p + 2usize
        while p < end && g_is_digit(src[p]) { p = p + 1usize }
        continue
      }
    }
    p = p + 1usize
  }
  n
}

// First whitespace-delimited word end starting at off.
pub fn g_word_end(src: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && !g_is_ws(src[p]) && src[p] != 40u8 && src[p] != 44u8 {
    p = p + 1usize
  }
  p
}

// Check if type slice src[off..end] holds a view (reference, raw ptr, or struct containing one).
pub fn g_ty_holds_view(
  src: &[u8], off: usize, end: usize,
  sv_off: &[usize], sv_len: &[usize], sv_cnt: usize
) -> bool {
  let mut p: usize = off
  while p < end {
    if src[p] == 38u8 || src[p] == 42u8 { return true }
    p = p + 1usize
  }
  let mut k: usize = 0usize
  while k < sv_cnt {
    let so: usize = sv_off[k]
    let sl: usize = sv_len[k]
    if sl > 0usize && off + sl <= end {
      let mut q: usize = off
      while q + sl <= end {
        if g_eq_range(src, q, q + sl, so, so + sl) {
          let prev_ok: bool = q == off || !g_is_id_char(src[q - 1usize])
          let next_ok: bool = q + sl == end || !g_is_id_char(src[q + sl])
          if prev_ok && next_ok { return true }
        }
        q = q + 1usize
      }
    }
    k = k + 1usize
  }
  false
}

pub fn g_ty_is_tensor(src: &[u8], off: usize, end: usize) -> bool {
  g_contains_str(src, off, end, "tensor<")
}

pub fn g_ty_is_ref(src: &[u8], off: usize, end: usize) -> bool {
  let p: usize = g_skip_ws(src, off, end)
  p < end && src[p] == 38u8
}

// Path pool entry = 5 i64 words: [kind, lo, hi, id_lo, id_hi].
// kind: 0 = field (lo=hi=hash), 1 = index (lo, hi=lo+1 or -1), 2 = range [lo..hi).
pub fn g_path_push(
  pool: &mut [i64], pool_len: &mut [usize],
  kind: i64, lo: i64, hi: i64, id_lo: i64, id_hi: i64
) -> bool {
  let n: usize = pool_len[0usize]
  if n + 5usize > pool.len { return false }
  pool[n] = kind
  pool[n + 1usize] = lo
  pool[n + 2usize] = hi
  pool[n + 3usize] = id_lo
  pool[n + 4usize] = id_hi
  pool_len[0usize] = n + 5usize
  true
}

pub fn g_path_clone_extend(
  pool: &mut [i64], pool_len: &mut [usize],
  from_w: usize, n_segs: usize,
  kind: i64, lo: i64, hi: i64, id_lo: i64, id_hi: i64
) -> i64 {
  let start: usize = pool_len[0usize]
  let copy_w: usize = n_segs * 5usize
  if start + copy_w + 5usize > pool.len || from_w + copy_w > pool.len { return -1i64 }
  let mut q: usize = 0usize
  while q < copy_w {
    pool[start + q] = pool[from_w + q]
    q = q + 1usize
  }
  pool[start + copy_w] = kind
  pool[start + copy_w + 1usize] = lo
  pool[start + copy_w + 2usize] = hi
  pool[start + copy_w + 3usize] = id_lo
  pool[start + copy_w + 4usize] = id_hi
  pool_len[0usize] = start + copy_w + 5usize
  start as i64
}

// Interval & path overlap algebra returning G_APART (0), G_MAYBE (1), or G_SURE (2).
pub fn g_paths_overlap(
  pool: &[i64],
  a_off: usize, a_n: usize,
  b_off: usize, b_n: usize
) -> i32 {
  let mut k: usize = 0usize
  let mut sure: bool = true
  while k < a_n && k < b_n {
    let p: usize = a_off + k * 5usize
    let q: usize = b_off + k * 5usize
    if p + 4usize >= pool.len || q + 4usize >= pool.len { return G_MAYBE }
    let pk: i64 = pool[p]
    let qk: i64 = pool[q]
    if pk == PK_FIELD || qk == PK_FIELD {
      if pk == PK_FIELD && qk == PK_FIELD {
        if pool[p + 1usize] != pool[q + 1usize] { return G_APART }
      } else {
        sure = false
      }
    } else {
      let a_lo: i64 = pool[p + 1usize]
      let a_hi: i64 = pool[p + 2usize]
      let a_id_lo: i64 = pool[p + 3usize]
      let a_id_hi: i64 = pool[p + 4usize]
      let b_lo: i64 = pool[q + 1usize]
      let b_hi: i64 = pool[q + 2usize]
      let b_id_lo: i64 = pool[q + 3usize]
      let b_id_hi: i64 = pool[q + 4usize]

      // Disjoint concrete half-open intervals [a_lo..a_hi) and [b_lo..b_hi).
      if a_hi >= 0i64 && b_lo >= 0i64 && a_hi <= b_lo { return G_APART }
      if b_hi >= 0i64 && a_lo >= 0i64 && b_hi <= a_lo { return G_APART }

      // Disjoint symbolic adjacent slices [x..k) and [k..y).
      if pk == PK_RANGE && qk == PK_RANGE {
        if a_id_hi >= 0i64 && b_id_lo >= 0i64 && a_id_hi == b_id_lo { return G_APART }
        if b_id_hi >= 0i64 && a_id_lo >= 0i64 && b_id_hi == a_id_lo { return G_APART }
      }

      // If either bound is unknown, overlap is only sure when symbolic IDs match.
      if a_lo < 0i64 || a_hi < 0i64 || b_lo < 0i64 || b_hi < 0i64 {
        let sym_same: bool = (a_id_lo >= 0i64 && a_id_lo == b_id_lo && a_id_hi >= 0i64 && a_id_hi == b_id_hi)
        if !sym_same { sure = false }
      } else {
        // Concrete overlap proven: max(a_lo, b_lo) < min(a_hi, b_hi).
        let max_lo: i64 = if a_lo > b_lo { a_lo } else { b_lo }
        let min_hi: i64 = if a_hi < b_hi { a_hi } else { b_hi }
        if max_lo >= min_hi { return G_APART }
      }
    }
    k = k + 1usize
  }
  if sure { G_SURE } else { G_MAYBE }
}

// True iff view `anc` is an ancestor of view `v` (i.e. `v` hangs from `anc`).
pub fn g_is_ancestor(vpar: &[i64], anc: i64, v: i64) -> bool {
  let mut x: i64 = v
  let mut steps: usize = 0usize
  while x >= 0i64 && (x as usize) < vpar.len && steps < 256usize {
    if x == anc { return true }
    x = vpar[x as usize]
    steps = steps + 1usize
  }
  false
}

// Emit one JSON line to stdout:
// {"code":"...","line":12,"name":"x","sure":1,"fix":"..."}
fn g_buf_byte(out: &mut [u8], pos: &mut [usize], b: u8) {
  let p: usize = pos[0usize]
  if p < out.len {
    out[p] = b
    pos[0usize] = p + 1usize
  }
}

fn g_buf_str(out: &mut [u8], pos: &mut [usize], s: str) {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    g_buf_byte(out, pos, str_byte(s, i))
    i = i + 1usize
  }
}

fn g_buf_json_escaped(out: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, end: usize) {
  let mut p: usize = off
  while p < end {
    let b: u8 = src[p]
    if b == 34u8 || b == 92u8 {
      g_buf_byte(out, pos, 92u8)
      g_buf_byte(out, pos, b)
    } else if b == 10u8 {
      g_buf_byte(out, pos, 92u8)
      g_buf_byte(out, pos, 110u8)
    } else if b == 13u8 {
      g_buf_byte(out, pos, 92u8)
      g_buf_byte(out, pos, 114u8)
    } else if b == 9u8 {
      g_buf_byte(out, pos, 92u8)
      g_buf_byte(out, pos, 116u8)
    } else if b >= 32u8 && b <= 126u8 {
      g_buf_byte(out, pos, b)
    }
    p = p + 1usize
  }
}

fn g_buf_usize(out: &mut [u8], pos: &mut [usize], v: usize) {
  let mut tmp: [u8; 24] = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
  let mut n: usize = v
  let mut k: usize = 0usize
  if n == 0usize { tmp[0usize] = 48u8; k = 1usize }
  while n > 0usize && k < 24usize {
    tmp[k] = (48usize + (n % 10usize)) as u8
    n = n / 10usize
    k = k + 1usize
  }
  while k > 0usize {
    k = k - 1usize
    g_buf_byte(out, pos, tmp[k])
  }
}

pub fn g_emit_finding_bytes(
  code: i32, line: usize,
  src: &[u8], name_off: usize, name_end: usize,
  sure: i32, fix_buf: &[u8], fix_len: usize
) {
  region h {
    let mut out: &mut [u8] = alloc<u8>(1024usize) in h
    let mut pos: &mut [usize] = alloc<usize>(1usize) in h
    pos[0usize] = 0usize
    g_buf_str(out, pos, "{\"code\":\"")
    g_buf_str(out, pos, g_code_str(code))
    g_buf_str(out, pos, "\",\"line\":")
    g_buf_usize(out, pos, line)
    g_buf_str(out, pos, ",\"name\":\"")
    g_buf_json_escaped(out, pos, src, name_off, name_end)
    g_buf_str(out, pos, "\",\"sure\":")
    g_buf_usize(out, pos, if sure != 0i32 { 1usize } else { 0usize })
    g_buf_str(out, pos, ",\"fix\":\"")
    g_buf_json_escaped(out, pos, fix_buf, 0usize, fix_len)
    g_buf_str(out, pos, "\"}\n")
    let n: usize = pos[0usize]
    let mut exact: &mut [u8] = alloc<u8>(n) in h
    let mut i: usize = 0usize
    while i < n { exact[i] = out[i]; i = i + 1usize }
    let _w: i64 = write_stdout_bytes(exact)
  }
}

pub fn g_emit_finding(
  code: i32, line: usize,
  src: &[u8], name_off: usize, name_end: usize,
  sure: i32, fix: str
) {
  region h {
    let mut out: &mut [u8] = alloc<u8>(1024usize) in h
    let mut pos: &mut [usize] = alloc<usize>(1usize) in h
    pos[0usize] = 0usize
    g_buf_str(out, pos, "{\"code\":\"")
    g_buf_str(out, pos, g_code_str(code))
    g_buf_str(out, pos, "\",\"line\":")
    g_buf_usize(out, pos, line)
    g_buf_str(out, pos, ",\"name\":\"")
    g_buf_json_escaped(out, pos, src, name_off, name_end)
    g_buf_str(out, pos, "\",\"sure\":")
    g_buf_usize(out, pos, if sure > 0i32 { 1usize } else { 0usize })
    g_buf_str(out, pos, ",\"fix\":\"")
    g_buf_str(out, pos, fix)
    g_buf_str(out, pos, "\"}\n")
    let n: usize = pos[0usize]
    let mut exact: &mut [u8] = alloc<u8>(n) in h
    let mut i: usize = 0usize
    while i < n {
      exact[i] = out[i]
      i = i + 1usize
    }
    let _w: i64 = write_stdout_bytes(exact)
  }
}

pub fn g_record_finding(
  f_code: &mut [i32], f_line: &mut [usize], f_hash: &mut [i64], f_cnt: &mut [usize],
  code: i32, line: usize,
  src: &[u8], name_off: usize, name_end: usize,
  sure: i32, fix: str
) {
  let nh: i64 = g_hash_range(src, name_off, name_end)
  let cnt: usize = f_cnt[0usize]
  let mut k: usize = 0usize
  while k < cnt {
    if f_code[k] == code && f_line[k] == line && f_hash[k] == nh { return }
    k = k + 1usize
  }
  if cnt < f_code.len {
    f_code[cnt] = code
    f_line[cnt] = line
    f_hash[cnt] = nh
    f_cnt[0usize] = cnt + 1usize
  }
  g_emit_finding(code, line, src, name_off, name_end, sure, fix)
}
