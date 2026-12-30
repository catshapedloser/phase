// std/core/steps.ph: Pure safe Phase reader/writer for `phasec emit-mir` step lists.
// Rules 1 and 5, steps 4 and 8.
// Zero unsafe blocks. Plain numeric tables (functions, blocks, steps, types, texts).
// Preserves trailing `:line tag` notes and `mark ...` lines verbatim.
// Stops with exact 1-based line number on any cut-off or invalid input.

pub const ST_OK: i32 = 0i32
pub const ST_ERR_HEADER: i32 = 1i32
pub const ST_ERR_SYNTAX: i32 = 2i32
pub const ST_ERR_UNCLOSED_STR: i32 = 3i32
pub const ST_ERR_UNCLOSED_BRACE: i32 = 4i32
pub const ST_ERR_UNKNOWN_OP: i32 = 5i32
pub const ST_ERR_BAD_INT: i32 = 6i32
pub const ST_ERR_BAD_TYPE: i32 = 7i32
pub const ST_ERR_CAPACITY: i32 = 8i32
pub const ST_ERR_TRUNCATED: i32 = 9i32
pub const ST_ERR_EXTRA_CLOSE: i32 = 10i32

// Type kinds
pub const TY_UNIT: i32 = 0i32
pub const TY_BOOL: i32 = 1i32
pub const TY_INT: i32 = 2i32
pub const TY_UINT: i32 = 3i32
pub const TY_FLOAT: i32 = 4i32
pub const TY_CHAR: i32 = 5i32
pub const TY_STR: i32 = 6i32
pub const TY_PTR: i32 = 7i32
pub const TY_MUT_PTR: i32 = 8i32
pub const TY_SLICE: i32 = 9i32
pub const TY_MUT_SLICE: i32 = 10i32
pub const TY_ARRAY: i32 = 11i32
pub const TY_TENSOR: i32 = 12i32
pub const TY_TUPLE: i32 = 13i32
pub const TY_STRUCT: i32 = 14i32
pub const TY_NEVER: i32 = 15i32
pub const TY_OTHER: i32 = 16i32

// Step kinds
pub const SK_MODULE_OPEN: i32 = 1i32
pub const SK_STRUCT_OPEN: i32 = 2i32
pub const SK_STRUCT_FIELD: i32 = 3i32
pub const SK_EXTERN_FN: i32 = 4i32
pub const SK_FN_ATTR: i32 = 5i32
pub const SK_FN_SIG: i32 = 6i32
pub const SK_FN_CONTRACT: i32 = 7i32
pub const SK_FN_OPEN: i32 = 8i32
pub const SK_BLOCK_HDR: i32 = 9i32
pub const SK_CLOSE_BRACE: i32 = 10i32
pub const SK_CONST_UNIT: i32 = 11i32
pub const SK_CONST_BOOL: i32 = 12i32
pub const SK_CONST_INT: i32 = 13i32
pub const SK_CONST_UINT: i32 = 14i32
pub const SK_CONST_FLOAT: i32 = 15i32
pub const SK_CONST_CHAR: i32 = 16i32
pub const SK_CONST_STR: i32 = 17i32
pub const SK_COPY: i32 = 18i32
pub const SK_PHI: i32 = 19i32
pub const SK_SELECT: i32 = 20i32
pub const SK_BINOP: i32 = 21i32
pub const SK_UNOP: i32 = 22i32
pub const SK_CAST: i32 = 23i32
pub const SK_SLOT_ALLOC: i32 = 24i32
pub const SK_LOAD: i32 = 25i32
pub const SK_STORE: i32 = 26i32
pub const SK_MAKE_AGG: i32 = 27i32
pub const SK_FIELD_GET: i32 = 28i32
pub const SK_FIELD_ADDR: i32 = 29i32
pub const SK_INDEX_GET: i32 = 30i32
pub const SK_INDEX_SET: i32 = 31i32
pub const SK_INDEX_ADDR: i32 = 32i32
pub const SK_SLICE_VIEW: i32 = 33i32
pub const SK_REGION_ENTER: i32 = 34i32
pub const SK_REGION_EXIT: i32 = 35i32
pub const SK_REGION_ALLOC: i32 = 36i32
pub const SK_CALL: i32 = 37i32
pub const SK_INTRINSIC: i32 = 38i32
pub const SK_ASSERT: i32 = 39i32
pub const SK_ASSUME_FACT: i32 = 40i32
pub const SK_PAR_FOR: i32 = 41i32
pub const SK_DROP: i32 = 42i32
pub const SK_MARK: i32 = 43i32
pub const SK_GOTO: i32 = 44i32
pub const SK_BRANCH: i32 = 45i32
pub const SK_RETURN: i32 = 46i32
pub const SK_TRAP: i32 = 47i32
pub const SK_UNREACHABLE: i32 = 48i32
pub const SK_BLANK: i32 = 49i32

// counts slots:
// 0: text_len, 1: type_count, 2: fn_count, 3: block_count, 4: step_count,
// 5: struct_count, 6: extern_count, 7: err_line, 8: err_code,
// 9: mod_name_off, 10: mod_name_len, 11: mark_count, 12: note_count

pub fn steps_err_msg(code: i32) -> str {
  if code == ST_OK { return "ok" }
  if code == ST_ERR_HEADER { return "expected mir_module header" }
  if code == ST_ERR_SYNTAX { return "invalid syntax" }
  if code == ST_ERR_UNCLOSED_STR { return "unclosed string or char literal" }
  if code == ST_ERR_UNCLOSED_BRACE { return "unclosed brace" }
  if code == ST_ERR_UNKNOWN_OP { return "unknown step opcode" }
  if code == ST_ERR_BAD_INT { return "invalid integer literal" }
  if code == ST_ERR_BAD_TYPE { return "invalid type" }
  if code == ST_ERR_CAPACITY { return "table capacity exceeded" }
  if code == ST_ERR_TRUNCATED { return "unexpected end of input" }
  if code == ST_ERR_EXTRA_CLOSE { return "unexpected closing brace" }
  "parse error"
}

fn st_is_digit(b: u8) -> bool { b >= 48u8 && b <= 57u8 }

fn st_is_ws(b: u8) -> bool { b == 32u8 || b == 9u8 }

fn st_starts_with(src: &[u8], off: usize, end: usize, s: str) -> bool {
  let n: usize = s.len()
  if off + n > end { return false }
  let mut i: usize = 0usize
  while i < n {
    if src[off + i] != str_byte(s, i) { return false }
    i += 1usize
  }
  true
}

fn st_starts_word(src: &[u8], off: usize, end: usize, s: str) -> bool {
  if !st_starts_with(src, off, end, s) { return false }
  let n: usize = s.len()
  if off + n == end { return true }
  let c: u8 = src[off + n]
  c == 32u8 || c == 9u8 || c == 40u8 || c == 44u8 || c == 58u8 || c == 123u8 || c == 125u8 || c == 46u8
}

fn st_eq_str(src: &[u8], off: usize, end: usize, s: str) -> bool {
  let n: usize = s.len()
  if end - off != n { return false }
  st_starts_with(src, off, end, s)
}

fn st_skip_ws(src: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && st_is_ws(src[p]) { p += 1usize }
  p
}

fn st_parse_u64_range(src: &[u8], off: usize, end: usize, out_val: &mut [u64]) -> bool {
  if off >= end { return false }
  let mut p: usize = off
  let mut acc: u64 = 0u64
  while p < end {
    let b: u8 = src[p]
    if !st_is_digit(b) { return false }
    let d: u64 = (b - 48u8) as u64
    if acc > (18446744073709551615u64 - d) / 10u64 { return false }
    acc = acc * 10u64 + d
    p += 1usize
  }
  out_val[0usize] = acc
  true
}

fn st_parse_i64_range(src: &[u8], off: usize, end: usize, out_val: &mut [i64]) -> bool {
  if off >= end { return false }
  let mut p: usize = off
  let mut neg: bool = false
  if src[p] == 45u8 {
    neg = true
    p += 1usize
    if p >= end { return false }
  }
  let mut acc: u64 = 0u64
  let limit: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  while p < end {
    let b: u8 = src[p]
    if !st_is_digit(b) { return false }
    let d: u64 = (b - 48u8) as u64
    if acc > (limit - d) / 10u64 { return false }
    acc = acc * 10u64 + d
    p += 1usize
  }
  if neg {
    if acc == 9223372036854775808u64 {
      out_val[0usize] = (-9223372036854775807i64) - 1i64
    } else {
      out_val[0usize] = 0i64 - (acc as i64)
    }
  } else {
    out_val[0usize] = acc as i64
  }
  true
}

// Validate a quoted string starting at src[off] == quote, return index after closing quote or end+1 on error.
fn st_scan_quoted(src: &[u8], off: usize, end: usize, quote: u8) -> usize {
  let mut p: usize = off + 1usize
  while p < end {
    let b: u8 = src[p]
    if b == 92u8 {
      p += 1usize
      if p >= end { return end + 1usize }
      p += 1usize
    } else if b == quote {
      return p + 1usize
    } else {
      p += 1usize
    }
  }
  end + 1usize
}

// Append bytes src[off..end] to text_buf; return start offset or -1 on capacity.
fn st_push_text(
  src: &[u8], off: usize, end: usize,
  text_buf: &mut [u8], counts: &mut [usize]
) -> i32 {
  let n: usize = end - off
  let cur: usize = counts[0usize]
  if cur + n > text_buf.len { return -1i32 }
  let mut i: usize = 0usize
  while i < n {
    text_buf[cur + i] = src[off + i]
    i += 1usize
  }
  counts[0usize] = cur + n
  cur as i32
}

// Add type entry to types table.
fn st_intern_type(
  src: &[u8], off: usize, end: usize,
  text_buf: &mut [u8],
  type_kind: &mut [i32], type_a: &mut [i32], type_b: &mut [i32], type_c: &mut [i32],
  counts: &mut [usize]
) -> i32 {
  let a: usize = st_skip_ws(src, off, end)
  let mut b: usize = end
  while b > a && st_is_ws(src[b - 1usize]) { b -= 1usize }
  if a >= b { return -1i32 }

  let mut tk: i32 = TY_OTHER
  let mut bits: i32 = 0i32
  let mut tmp: [u64; 1] = [0u64]

  if st_eq_str(src, a, b, "()") { tk = TY_UNIT }
  else if st_eq_str(src, a, b, "bool") { tk = TY_BOOL }
  else if st_eq_str(src, a, b, "char") { tk = TY_CHAR }
  else if st_eq_str(src, a, b, "str") { tk = TY_STR }
  else if st_eq_str(src, a, b, "!") { tk = TY_NEVER }
  else if src[a] == 105u8 && st_parse_u64_range(src, a + 1usize, b, &mut tmp) {
    tk = TY_INT; bits = tmp[0usize] as i32
  } else if src[a] == 117u8 && st_parse_u64_range(src, a + 1usize, b, &mut tmp) {
    tk = TY_UINT; bits = tmp[0usize] as i32
  } else if src[a] == 102u8 && st_parse_u64_range(src, a + 1usize, b, &mut tmp) {
    tk = TY_FLOAT; bits = tmp[0usize] as i32
  } else if st_starts_with(src, a, b, "*mut ") { tk = TY_MUT_PTR }
  else if src[a] == 42u8 { tk = TY_PTR }
  else if st_starts_with(src, a, b, "&mut [") { tk = TY_MUT_SLICE }
  else if st_starts_with(src, a, b, "&[") { tk = TY_SLICE }
  else if src[a] == 91u8 { tk = TY_ARRAY }
  else if st_starts_with(src, a, b, "tensor<") { tk = TY_TENSOR }
  else if src[a] == 40u8 { tk = TY_TUPLE }
  else if st_starts_with(src, a, b, "struct ") { tk = TY_STRUCT }

  let idx: usize = counts[1usize]
  if idx >= type_kind.len { return -1i32 }
  let toff: i32 = st_push_text(src, a, b, text_buf, counts)
  if toff < 0i32 { return -1i32 }
  type_kind[idx] = tk
  type_a[idx] = bits
  type_b[idx] = toff
  type_c[idx] = (b - a) as i32
  counts[1usize] = idx + 1usize
  idx as i32
}

// Split optional trailing `:line tag` note outside quotes.
// Returns end offset of main content; sets out_note[0..1] to (note_off, note_len) or (-1, 0).
fn st_split_note(src: &[u8], off: usize, end: usize, out_note: &mut [i32]) -> usize {
  out_note[0usize] = -1i32
  out_note[1usize] = 0i32
  let mut p: usize = off
  let mut in_str: bool = false
  let mut in_chr: bool = false
  let mut last_note: usize = end
  while p < end {
    let c: u8 = src[p]
    if in_str {
      if c == 92u8 { p += 1usize }
      else if c == 34u8 { in_str = false }
    } else if in_chr {
      if c == 92u8 { p += 1usize }
      else if c == 39u8 { in_chr = false }
    } else if c == 34u8 {
      in_str = true
    } else if c == 39u8 {
      in_chr = true
    } else if c == 58u8 && p > off && src[p - 1usize] == 32u8 && p + 1usize < end && st_is_digit(src[p + 1usize]) {
      // Check trailing `:123` or `:123 tag`
      let mut q: usize = p + 1usize
      while q < end && st_is_digit(src[q]) { q += 1usize }
      if q == end || src[q] == 32u8 {
        last_note = p
      }
    }
    p += 1usize
  }
  if last_note < end {
    let mut main_end: usize = last_note
    while main_end > off && src[main_end - 1usize] == 32u8 { main_end -= 1usize }
    out_note[0usize] = last_note as i32
    out_note[1usize] = (end - last_note) as i32
    return main_end
  }
  end
}

// Validate quotes across a line segment.
fn st_check_quotes(src: &[u8], off: usize, end: usize) -> bool {
  let mut p: usize = off
  while p < end {
    let c: u8 = src[p]
    if c == 34u8 || c == 39u8 {
      let nx: usize = st_scan_quoted(src, p, end, c)
      if nx > end { return false }
      p = nx
    } else {
      p += 1usize
    }
  }
  true
}

fn st_classify_rhs(src: &[u8], off: usize, end: usize) -> i32 {
  if st_starts_word(src, off, end, "const") {
    let p: usize = st_skip_ws(src, off + 5usize, end)
    if st_starts_word(src, p, end, "unit") { return SK_CONST_UNIT }
    if st_starts_word(src, p, end, "true") || st_starts_word(src, p, end, "false") { return SK_CONST_BOOL }
    if st_starts_word(src, p, end, "int") { return SK_CONST_INT }
    if st_starts_word(src, p, end, "uint") { return SK_CONST_UINT }
    if st_starts_word(src, p, end, "float") { return SK_CONST_FLOAT }
    if st_starts_word(src, p, end, "char") { return SK_CONST_CHAR }
    if st_starts_word(src, p, end, "str") { return SK_CONST_STR }
    return SK_UNKNOWN_OR_ERR()
  }
  if st_starts_word(src, off, end, "copy") { return SK_COPY }
  if st_starts_word(src, off, end, "phi") { return SK_PHI }
  if st_starts_word(src, off, end, "select") { return SK_SELECT }
  if st_starts_word(src, off, end, "binop") { return SK_BINOP }
  if st_starts_word(src, off, end, "unop") { return SK_UNOP }
  if st_starts_word(src, off, end, "cast") { return SK_CAST }
  if st_starts_word(src, off, end, "slot_alloc") { return SK_SLOT_ALLOC }
  if st_starts_word(src, off, end, "load") { return SK_LOAD }
  if st_starts_word(src, off, end, "store") { return SK_STORE }
  if st_starts_word(src, off, end, "make_agg") { return SK_MAKE_AGG }
  if st_starts_word(src, off, end, "field_get") { return SK_FIELD_GET }
  if st_starts_word(src, off, end, "field_addr") { return SK_FIELD_ADDR }
  if st_starts_word(src, off, end, "index_get") { return SK_INDEX_GET }
  if st_starts_word(src, off, end, "index_set") { return SK_INDEX_SET }
  if st_starts_word(src, off, end, "index_addr") { return SK_INDEX_ADDR }
  if st_starts_word(src, off, end, "slice_view") { return SK_SLICE_VIEW }
  if st_starts_word(src, off, end, "region_enter") { return SK_REGION_ENTER }
  if st_starts_word(src, off, end, "region_exit") { return SK_REGION_EXIT }
  if st_starts_word(src, off, end, "region_alloc") { return SK_REGION_ALLOC }
  if st_starts_word(src, off, end, "call") { return SK_CALL }
  if st_starts_word(src, off, end, "intrinsic") { return SK_INTRINSIC }
  if st_starts_word(src, off, end, "assert") { return SK_ASSERT }
  if st_starts_word(src, off, end, "assume_fact") { return SK_ASSUME_FACT }
  if st_starts_word(src, off, end, "par_for") { return SK_PAR_FOR }
  if st_starts_word(src, off, end, "drop") { return SK_DROP }
  if st_starts_word(src, off, end, "mark") { return SK_MARK }
  0i32
}

fn SK_UNKNOWN_OR_ERR() -> i32 { 0i32 }

fn st_set_err(counts: &mut [usize], line: usize, code: i32) -> i32 {
  counts[7usize] = line
  counts[8usize] = code as usize
  code
}

pub fn parse_steps(
  src: &[u8],
  text_buf: &mut [u8],
  type_kind: &mut [i32], type_a: &mut [i32], type_b: &mut [i32], type_c: &mut [i32],
  step_kind: &mut [i32], step_dest: &mut [i32], step_type: &mut [i32],
  step_fn: &mut [i32], step_block: &mut [i32],
  step_a: &mut [i32], step_b: &mut [i32],
  step_c: &mut [i32], step_d: &mut [i32],
  step_i64: &mut [i64], step_u64: &mut [u64],
  step_flags: &mut [i32],
  counts: &mut [usize]
) -> i32 {
  let mut ci: usize = 0usize
  while ci < 14usize && ci < counts.len {
    counts[ci] = 0usize
    ci += 1usize
  }
  if src.len == 0usize { return st_set_err(counts, 1usize, ST_ERR_TRUNCATED) }

  let mut pos: usize = 0usize
  let mut line_no: usize = 0usize
  let mut depth: i32 = 0i32
  let mut saw_header: bool = false
  let mut cur_fn: i32 = -1i32
  let mut cur_block: i32 = -1i32
  let mut in_struct: bool = false
  let mut note_pair: [i32; 2] = [-1i32, 0i32]
  let mut tmp_i: [i64; 1] = [0i64]
  let mut tmp_u: [u64; 1] = [0u64]

  while pos < src.len {
    line_no += 1usize
    let ls: usize = pos
    let mut le: usize = pos
    let mut has_nl: bool = false
    while le < src.len && src[le] != 10u8 { le += 1usize }
    if le < src.len {
      has_nl = true
      pos = le + 1usize
    } else {
      pos = le
    }
    let trimmed_s: usize = st_skip_ws(src, ls, le)
    let indent: i32 = (trimmed_s - ls) as i32
    let mut flag_nl: i32 = indent
    if has_nl { flag_nl = flag_nl | 0x10000i32 }

    // Blank line
    if trimmed_s == le {
      let si: usize = counts[4usize]
      if si >= step_kind.len { return st_set_err(counts, line_no, ST_ERR_CAPACITY) }
      step_kind[si] = SK_BLANK
      step_dest[si] = -1i32; step_type[si] = -1i32
      step_fn[si] = cur_fn; step_block[si] = cur_block
      step_a[si] = 0i32; step_b[si] = 0i32
      step_c[si] = -1i32; step_d[si] = 0i32
      step_i64[si] = 0i64; step_u64[si] = 0u64
      step_flags[si] = flag_nl
      counts[4usize] = si + 1usize
      continue
    }

    if !st_check_quotes(src, trimmed_s, le) {
      return st_set_err(counts, line_no, ST_ERR_UNCLOSED_STR)
    }

    let main_end: usize = st_split_note(src, trimmed_s, le, &mut note_pair)
    let mut note_off: i32 = -1i32
    let mut note_len: i32 = 0i32
    if note_pair[0usize] >= 0i32 {
      note_off = st_push_text(src, note_pair[0usize] as usize, (note_pair[0usize] + note_pair[1usize]) as usize, text_buf, counts)
      if note_off < 0i32 { return st_set_err(counts, line_no, ST_ERR_CAPACITY) }
      note_len = note_pair[1usize]
      counts[12usize] += 1usize
    }

    let mut sk: i32 = 0i32
    let mut dest: i32 = -1i32
    let mut ty_idx: i32 = -1i32
    let mut val_i64: i64 = 0i64
    let mut val_u64: u64 = 0u64

    if !saw_header {
      if !st_starts_with(src, trimmed_s, main_end, "mir_module \"") {
        return st_set_err(counts, line_no, ST_ERR_HEADER)
      }
      let q_end: usize = st_scan_quoted(src, trimmed_s + 11usize, main_end, 34u8)
      if q_end > main_end { return st_set_err(counts, line_no, ST_ERR_UNCLOSED_STR) }
      let m_off: i32 = st_push_text(src, trimmed_s + 12usize, q_end - 1usize, text_buf, counts)
      if m_off < 0i32 { return st_set_err(counts, line_no, ST_ERR_CAPACITY) }
      counts[9usize] = m_off as usize
      counts[10usize] = q_end - 1usize - (trimmed_s + 12usize)
      let after_q: usize = st_skip_ws(src, q_end, main_end)
      if after_q >= main_end || src[after_q] != 123u8 {
        return st_set_err(counts, line_no, ST_ERR_HEADER)
      }
      saw_header = true
      depth = 1i32
      sk = SK_MODULE_OPEN
    } else if st_eq_str(src, trimmed_s, main_end, "}") {
      if depth <= 0i32 { return st_set_err(counts, line_no, ST_ERR_EXTRA_CLOSE) }
      depth -= 1i32
      if depth == 1i32 {
        in_struct = false
        cur_block = -1i32
      }
      sk = SK_CLOSE_BRACE
    } else if st_eq_str(src, trimmed_s, main_end, "{") {
      depth += 1i32
      sk = SK_FN_OPEN
    } else if st_starts_word(src, trimmed_s, main_end, "mark") {
      sk = SK_MARK
      counts[11usize] += 1usize
    } else if depth == 1i32 && st_starts_word(src, trimmed_s, main_end, "struct") {
      depth += 1i32
      in_struct = true
      counts[5usize] += 1usize
      sk = SK_STRUCT_OPEN
    } else if depth == 1i32 && st_starts_with(src, trimmed_s, main_end, "extern fn ") {
      counts[6usize] += 1usize
      sk = SK_EXTERN_FN
    } else if depth == 1i32 && st_starts_word(src, trimmed_s, main_end, "fn") {
      cur_fn = counts[2usize] as i32
      counts[2usize] += 1usize
      cur_block = -1i32
      sk = SK_FN_SIG
    } else if depth == 1i32 && (st_starts_with(src, trimmed_s, main_end, "requires") || st_starts_with(src, trimmed_s, main_end, "ensures") || st_starts_with(src, trimmed_s, main_end, "invariant") || st_starts_with(src, trimmed_s, main_end, "decreases")) {
      sk = SK_FN_CONTRACT
    } else if depth == 1i32 && src[trimmed_s] == 35u8 {
      sk = SK_FN_ATTR
    } else if depth == 1i32 && st_starts_with(src, trimmed_s, main_end, "no_alias") {
      sk = SK_FN_CONTRACT
    } else if depth == 2i32 && in_struct {
      sk = SK_STRUCT_FIELD
    } else if depth == 2i32 && st_starts_with(src, trimmed_s, main_end, "bb") {
      let mut bp: usize = trimmed_s + 2usize
      while bp < main_end && st_is_digit(src[bp]) { bp += 1usize }
      if bp == trimmed_s + 2usize || bp >= main_end || src[bp] != 58u8 {
        return st_set_err(counts, line_no, ST_ERR_SYNTAX)
      }
      cur_block = counts[3usize] as i32
      counts[3usize] += 1usize
      sk = SK_BLOCK_HDR
    } else if depth == 2i32 {
      if src[trimmed_s] == 37u8 {
        // `%id: <type> = <rhs>`
        let mut dp: usize = trimmed_s + 1usize
        while dp < main_end && st_is_digit(src[dp]) { dp += 1usize }
        if dp == trimmed_s + 1usize || !st_parse_u64_range(src, trimmed_s + 1usize, dp, &mut tmp_u) {
          return st_set_err(counts, line_no, ST_ERR_BAD_INT)
        }
        dest = tmp_u[0usize] as i32
        let cp: usize = st_skip_ws(src, dp, main_end)
        if cp >= main_end || src[cp] != 58u8 { return st_set_err(counts, line_no, ST_ERR_SYNTAX) }
        // Find `=` separating type and rhs
        let mut eqp: usize = cp + 1usize
        while eqp < main_end && src[eqp] != 61u8 { eqp += 1usize }
        if eqp >= main_end { return st_set_err(counts, line_no, ST_ERR_SYNTAX) }
        ty_idx = st_intern_type(src, cp + 1usize, eqp, text_buf, type_kind, type_a, type_b, type_c, counts)
        if ty_idx < 0i32 { return st_set_err(counts, line_no, ST_ERR_BAD_TYPE) }
        let rhs: usize = st_skip_ws(src, eqp + 1usize, main_end)
        sk = st_classify_rhs(src, rhs, main_end)
        if sk == 0i32 { return st_set_err(counts, line_no, ST_ERR_UNKNOWN_OP) }
        if sk == SK_CONST_INT {
          let np: usize = st_skip_ws(src, rhs + 9usize, main_end)
          let mut ne: usize = np
          while ne < main_end && src[ne] != 32u8 { ne += 1usize }
          if !st_parse_i64_range(src, np, ne, &mut tmp_i) {
            return st_set_err(counts, line_no, ST_ERR_BAD_INT)
          }
          val_i64 = tmp_i[0usize]
        } else if sk == SK_CONST_UINT {
          let np: usize = st_skip_ws(src, rhs + 10usize, main_end)
          let mut ne: usize = np
          while ne < main_end && src[ne] != 32u8 { ne += 1usize }
          if !st_parse_u64_range(src, np, ne, &mut tmp_u) {
            return st_set_err(counts, line_no, ST_ERR_BAD_INT)
          }
          val_u64 = tmp_u[0usize]
        }
      } else if st_starts_word(src, trimmed_s, main_end, "goto") {
        sk = SK_GOTO
      } else if st_starts_word(src, trimmed_s, main_end, "branch") {
        sk = SK_BRANCH
      } else if st_starts_word(src, trimmed_s, main_end, "return") {
        sk = SK_RETURN
      } else if st_starts_word(src, trimmed_s, main_end, "trap") {
        sk = SK_TRAP
      } else if st_starts_word(src, trimmed_s, main_end, "unreachable") {
        sk = SK_UNREACHABLE
      } else {
        sk = st_classify_rhs(src, trimmed_s, main_end)
        if sk == 0i32 { return st_set_err(counts, line_no, ST_ERR_UNKNOWN_OP) }
      }
    } else {
      return st_set_err(counts, line_no, ST_ERR_SYNTAX)
    }

    // Store raw line content (exact bytes between ls and le) for byte-identical write_steps
    let l_off: i32 = st_push_text(src, ls, le, text_buf, counts)
    if l_off < 0i32 { return st_set_err(counts, line_no, ST_ERR_CAPACITY) }

    let si: usize = counts[4usize]
    if si >= step_kind.len { return st_set_err(counts, line_no, ST_ERR_CAPACITY) }
    step_kind[si] = sk
    step_dest[si] = dest
    step_type[si] = ty_idx
    step_fn[si] = cur_fn
    step_block[si] = cur_block
    step_a[si] = l_off
    step_b[si] = (le - ls) as i32
    step_c[si] = note_off
    step_d[si] = note_len
    step_i64[si] = val_i64
    step_u64[si] = val_u64
    step_flags[si] = flag_nl
    counts[4usize] = si + 1usize
  }

  if !saw_header { return st_set_err(counts, line_no, ST_ERR_HEADER) }
  if depth != 0i32 { return st_set_err(counts, line_no, ST_ERR_UNCLOSED_BRACE) }
  ST_OK
}

pub fn write_steps(
  text_buf: &[u8],
  step_a: &[i32], step_b: &[i32], step_flags: &[i32],
  step_count: usize,
  out_buf: &mut [u8]
) -> i64 {
  let mut p: usize = 0usize
  let mut i: usize = 0usize
  while i < step_count {
    let off: usize = step_a[i] as usize
    let len: usize = step_b[i] as usize
    if p + len > out_buf.len { return -1i64 }
    let mut j: usize = 0usize
    while j < len {
      out_buf[p + j] = text_buf[off + j]
      j += 1usize
    }
    p += len
    if (step_flags[i] & 0x10000i32) != 0i32 {
      if p + 1usize > out_buf.len { return -1i64 }
      out_buf[p] = 10u8
      p += 1usize
    }
    i += 1usize
  }
  p as i64
}
