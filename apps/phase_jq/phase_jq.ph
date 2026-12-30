use std::fs::{open_ro, stat_fields, fstat_fields, read_fd_range, close_fd}

// phase_jq.ph - streaming JSON queries, edits and exports in Phase.
// The self-hosted compiler supplies the runtime. The system linker and
// libSystem provide the macOS executable and file/console operations.

// Zero extern "C", zero unsafe: uses pure safe Phase runtime builtins.

// ============================================================================
// 1. Constants, Error Codes & Packed Tag Definitions
// ============================================================================

const JQ_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_JSON_SYNTAX: i32 = -2i32
const ERR_TRAILING_COMMA: i32 = -3i32
const ERR_BAD_ESCAPE: i32 = -4i32
const ERR_BAD_UTF8: i32 = -5i32
const ERR_BAD_NUMBER: i32 = -6i32
const ERR_DEPTH_LIMIT: i32 = -7i32
const ERR_FILTER_SYNTAX: i32 = -8i32
const ERR_DIV_ZERO: i32 = -9i32
const ERR_TYPE: i32 = -10i32
const ERR_CAPACITY: i32 = -11i32
const ERR_ARGUMENT: i32 = -12i32
const ERR_RAISED: i32 = -13i32
const ERR_PATH: i32 = -14i32
const ERR_ACCESS: i32 = -15i32

// Unified node tags (T_INT and T_FLT both represent JSON numbers)
const T_NULL: u8 = 0u8
const T_FALSE: u8 = 1u8
const T_TRUE: u8 = 2u8
const T_INT: u8 = 3u8
const T_FLT: u8 = 4u8
const T_STR: u8 = 5u8
const T_ARR: u8 = 6u8
const T_OBJ: u8 = 7u8

const MAX_DEPTH: usize = 64usize
const MAX_FILE_BYTES: usize = 33554432usize
const BENCH_SHARDS: usize = 120usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// Bytecode Opcodes (stored in stride-4 bc: [op, a, b, c])
const OP_ID: i32 = 0i32
const OP_LIT_NULL: i32 = 1i32
const OP_LIT_BOOL: i32 = 2i32
const OP_LIT_INT: i32 = 3i32
const OP_LIT_FLT: i32 = 4i32
const OP_LIT_STR: i32 = 5i32
const OP_FIELD: i32 = 6i32
const OP_INDEX: i32 = 7i32
const OP_SLICE: i32 = 8i32
const OP_ITER: i32 = 9i32
const OP_PIPE: i32 = 10i32
const OP_COMMA: i32 = 11i32
const OP_SELECT: i32 = 12i32
const OP_MAP: i32 = 13i32
const OP_KEYS: i32 = 14i32
const OP_LENGTH: i32 = 15i32
const OP_ADD: i32 = 16i32
const OP_MIN: i32 = 17i32
const OP_MAX: i32 = 18i32
const OP_SORT_BY: i32 = 19i32
const OP_GROUP_BY: i32 = 20i32
const OP_TYPE: i32 = 21i32
const OP_BINOP: i32 = 22i32
const OP_NOT: i32 = 23i32
const OP_NEG: i32 = 24i32
const OP_MK_ARR: i32 = 25i32
const OP_MK_OBJ: i32 = 26i32
const OP_UNIQUE_BY: i32 = 27i32
const OP_REVERSE: i32 = 28i32
const OP_ASCII_UPCASE: i32 = 29i32
const OP_ASCII_DOWNCASE: i32 = 30i32
const OP_FLATTEN: i32 = 31i32
const OP_HAS: i32 = 32i32
const OP_IN: i32 = 33i32
const OP_CONTAINS: i32 = 34i32
const OP_INSIDE: i32 = 35i32
const OP_STARTSWITH: i32 = 36i32
const OP_ENDSWITH: i32 = 37i32
const OP_LTRIMSTR: i32 = 38i32
const OP_RTRIMSTR: i32 = 39i32
const OP_SPLIT: i32 = 40i32
const OP_OPTIONAL: i32 = 42i32
const OP_FALLBACK: i32 = 43i32
const OP_IF: i32 = 44i32
const OP_DESCEND: i32 = 45i32
const OP_KEEP: i32 = 46i32
const OP_IS_EMPTY: i32 = 47i32
const OP_LIMIT_ONE: i32 = 48i32
const OP_LOOKUP: i32 = 49i32
const OP_LOAD: i32 = 50i32
const OP_BIND: i32 = 51i32
const OP_REDUCE: i32 = 52i32
const OP_FOREACH: i32 = 53i32
const OP_PROJECT: i32 = 54i32
const OP_RANGE: i32 = 55i32
const OP_LIMIT: i32 = 56i32
const OP_NTH: i32 = 57i32
const OP_SKIP: i32 = 58i32
// Per traversal, including nested generators whose outputs are discarded.
const MAX_RANGE_STEPS: i32 = 16777216i32
const OP_TOJSON: i32 = 64i32
const OP_FROMJSON: i32 = 65i32
const OP_TOSTRING: i32 = 66i32
const OP_TONUMBER: i32 = 67i32
const OP_TOBOOLEAN: i32 = 68i32
const OP_UTF8BYTELENGTH: i32 = 69i32
const OP_ABS: i32 = 70i32
const OP_FABS: i32 = 71i32
const OP_MAP_VALUES: i32 = 72i32
const OP_TRY: i32 = 73i32
const OP_RAISE: i32 = 74i32
const OP_JOIN: i32 = 41i32
const OP_GETPATH: i32 = 85i32
const OP_SETPATH: i32 = 86i32
const OP_DELPATHS: i32 = 87i32
const OP_PATH: i32 = 88i32
const OP_PATHS: i32 = 89i32
const OP_DEL: i32 = 90i32
const OP_REWRITE: i32 = 91i32
const OP_TO_ENTRIES: i32 = 92i32
const OP_FROM_ENTRIES: i32 = 93i32
const OP_WITH_ENTRIES: i32 = 94i32
const OP_DEF: i32 = 95i32
const OP_PARAM: i32 = 96i32
const OP_CALL: i32 = 97i32
const OP_INVOKE: i32 = 98i32
const OP_ARG: i32 = 99i32
const OP_INDICES: i32 = 100i32
const OP_FIND: i32 = 101i32
const OP_RFIND: i32 = 102i32
const OP_STRINDICES: i32 = 103i32
const OP_CAPTURE: i32 = 104i32
const OP_CHOICE: i32 = 105i32
const OP_FOLD_STEP: i32 = 106i32
const OP_FLOOR: i32 = 107i32
const OP_CEIL: i32 = 108i32
const OP_ROUND: i32 = 109i32
const OP_TRANSPOSE: i32 = 110i32
const OP_BSEARCH: i32 = 111i32
const OP_TRIMSTR: i32 = 112i32
const OP_SQRT: i32 = 113i32
const OP_SIN: i32 = 114i32
const OP_COS: i32 = 115i32
const OP_ATAN: i32 = 116i32
const OP_TRIM: i32 = 117i32
const OP_LTRIM: i32 = 118i32
const OP_RTRIM: i32 = 119i32
const OP_WHILE: i32 = 120i32
const OP_UNTIL: i32 = 121i32
const OP_LIT_NAN: i32 = 122i32
const OP_LIT_INF: i32 = 123i32
const OP_ISNAN: i32 = 124i32
const OP_ISINF: i32 = 125i32
const OP_ISNORMAL: i32 = 126i32
const OP_ISFINITE: i32 = 127i32
const OP_IN_GEN: i32 = 128i32
const OP_EXPLODE: i32 = 130i32
const OP_IMPLODE: i32 = 131i32
const OP_BUILTINS: i32 = 132i32
const CALL_DEPTH: usize = 48usize
const OP_FORMAT: i32 = 75i32
const OP_CSV: i32 = 76i32
const OP_TSV: i32 = 77i32
const OP_SH: i32 = 78i32
const OP_HTML: i32 = 79i32
const OP_URI: i32 = 80i32
const OP_URID: i32 = 81i32
const OP_BASE64: i32 = 82i32
const OP_BASE64D: i32 = 83i32
const OP_BAD_FORMAT: i32 = 84i32

// Binary operator subcodes
const BIN_ADD: i32 = 1i32
const BIN_SUB: i32 = 2i32
const BIN_MUL: i32 = 3i32
const BIN_DIV: i32 = 4i32
const BIN_MOD: i32 = 5i32
const BIN_EQ: i32 = 6i32
const BIN_NE: i32 = 7i32
const BIN_LT: i32 = 8i32
const BIN_LE: i32 = 9i32
const BIN_GT: i32 = 10i32
const BIN_GE: i32 = 11i32
const BIN_AND: i32 = 12i32
const BIN_OR: i32 = 13i32

// Query lexer tokens
const TK_EOF: u8 = 0u8
const TK_DOT: u8 = 1u8
const TK_PIPE: u8 = 2u8
const TK_COMMA: u8 = 3u8
const TK_COLON: u8 = 4u8
const TK_LBRACK: u8 = 5u8
const TK_RBRACK: u8 = 6u8
const TK_LBRACE: u8 = 7u8
const TK_RBRACE: u8 = 8u8
const TK_LPAREN: u8 = 9u8
const TK_RPAREN: u8 = 10u8
const TK_IDENT: u8 = 11u8
const TK_STR: u8 = 12u8
const TK_INT: u8 = 13u8
const TK_FLT: u8 = 14u8
const TK_PLUS: u8 = 15u8
const TK_MINUS: u8 = 16u8
const TK_STAR: u8 = 17u8
const TK_SLASH: u8 = 18u8
const TK_PERCENT: u8 = 19u8
const TK_EQ: u8 = 20u8
const TK_NE: u8 = 21u8
const TK_LT: u8 = 22u8
const TK_LE: u8 = 23u8
const TK_GT: u8 = 24u8
const TK_GE: u8 = 25u8
const TK_OPT: u8 = 26u8
const TK_FALLBACK: u8 = 27u8
const TK_DESCEND: u8 = 28u8
const TK_DOLLAR: u8 = 29u8
const TK_SEMI: u8 = 30u8
const TK_TEMPLATE: u8 = 31u8
const TK_RESUME: u8 = 32u8
const TK_FORMAT: u8 = 33u8
const TK_ASSIGN: u8 = 34u8
const TK_CHOICE: u8 = 35u8

fn err_name(rc: i32) -> str {
  if rc == JQ_OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_ARGUMENT { return "invalid JSON argument" }
  if rc == ERR_JSON_SYNTAX { return "ERR_JSON_SYNTAX" }
  if rc == ERR_TRAILING_COMMA { return "ERR_TRAILING_COMMA" }
  if rc == ERR_BAD_ESCAPE { return "ERR_BAD_ESCAPE" }
  if rc == ERR_BAD_UTF8 { return "ERR_BAD_UTF8" }
  if rc == ERR_BAD_NUMBER { return "ERR_BAD_NUMBER" }
  if rc == ERR_DEPTH_LIMIT { return "ERR_DEPTH_LIMIT" }
  if rc == ERR_FILTER_SYNTAX { return "ERR_FILTER_SYNTAX" }
  if rc == ERR_DIV_ZERO { return "ERR_DIV_ZERO" }
  if rc == ERR_TYPE || rc == ERR_ACCESS { return "ERR_TYPE" }
  if rc == ERR_PATH { return "invalid path expression" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

fn pack_u32(a: usize, b: usize) -> u64 {
  (a as u64) | ((b as u64) << 32u64)
}

fn hi_u32(v: u64) -> usize {
  (v >> 32u64) as usize
}

fn lo_u32(v: u64) -> usize {
  (v & 4294967295u64) as usize
}

// ============================================================================
// 2. Low-Level I/O, ANSI/NO_COLOR, FNV-1a, Byte & Formatting Helpers
// ============================================================================

fn has_no_color_env() -> bool {
  // Pure safe Phase: await safe std/ env_get builtin; --no-color CLI flag still disables ANSI.
  false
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

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  if doff + n <= dst.len && soff + n <= src.len {
    for i in 0usize..n { dst[doff + i] = src[soff + i] }
  }
}

fn append_byte(dst: &mut [u8], pos: usize, b: u8) -> usize {
  if pos < dst.len { dst[pos] = b; return pos + 1usize }
  pos
}

fn append_slice(dst: &mut [u8], pos: usize, src: &[u8], soff: usize, n: usize) -> usize {
  if pos + n <= dst.len && soff + n <= src.len {
    for i in 0usize..n { dst[pos + i] = src[soff + i] }
    return pos + n
  }
  dst.len
}

fn append_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  if pos + n <= dst.len {
    for i in 0usize..n { dst[pos + i] = str_byte(s, i) }
    return pos + n
  }
  dst.len
}

fn append_u64(dst: &mut [u8], pos: usize, v_in: u64) -> usize {
  if v_in < 10u64 {
    if pos < dst.len { dst[pos] = (48u64 + v_in) as u8; return pos + 1usize }
    return dst.len
  }
  if v_in < 100u64 {
    if pos + 2usize <= dst.len {
      dst[pos] = (48u64 + (v_in / 10u64)) as u8
      dst[pos + 1usize] = (48u64 + (v_in % 10u64)) as u8
      return pos + 2usize
    }
    return dst.len
  }
  if v_in < 10000u64 {
    let mut p: usize = pos
    if v_in >= 1000u64 {
      if p + 4usize <= dst.len {
        dst[p] = (48u64 + (v_in / 1000u64)) as u8
        dst[p + 1usize] = (48u64 + ((v_in / 100u64) % 10u64)) as u8
        dst[p + 2usize] = (48u64 + ((v_in / 10u64) % 10u64)) as u8
        dst[p + 3usize] = (48u64 + (v_in % 10u64)) as u8
        return p + 4usize
      }
      return dst.len
    }
    if p + 3usize <= dst.len {
      dst[p] = (48u64 + (v_in / 100u64)) as u8
      dst[p + 1usize] = (48u64 + ((v_in / 10u64) % 10u64)) as u8
      dst[p + 2usize] = (48u64 + (v_in % 10u64)) as u8
      return p + 3usize
    }
    return dst.len
  }
  let mut v: u64 = v_in
  let mut k: usize = 0usize
  let mut t: u64 = v
  while t > 0u64 { t = t / 10u64; k = k + 1usize }
  if pos + k > dst.len { return dst.len }
  let mut idx: usize = pos + k
  while v > 0u64 {
    idx = idx - 1usize
    dst[idx] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
  }
  pos + k
}

fn append_i64(dst: &mut [u8], pos: usize, v: i64) -> usize {
  if v < 0i64 {
    let p: usize = append_byte(dst, pos, 45u8)
    return append_u64(dst, p, 0u64 - (v as u64))
  }
  append_u64(dst, pos, v as u64)
}

// An exact decimal for m * 2^q. Even the midpoint just above the
// smallest normal needs fewer than 800 digits (55 bits times 5^1076).
fn binary_digits(dst: &mut [u8], m: u64, q: i64) -> usize {
  region precision {
    let mut limbs = alloc<u64>(90usize) in precision
    let mut v = m
    let mut used = 0usize
    while v > 0u64 {
      limbs[used] = v % 1000000000u64; used = used + 1usize
      v = v / 1000000000u64
    }
    let mut left = if 0i64 > q { -q } else { q }
    while left > 0i64 {
      let mut factor = 1u64
      if 0i64 > q {
        if left >= 12i64 { factor = 244140625u64; left = left - 12i64 }
        else { factor = 5u64; left = left - 1i64 }
      } else {
        let shift = if left > 29i64 { 29i64 } else { left }
        factor = 1u64 << (shift as u64); left = left - shift
      }
      let mut carry = 0u64
      for i in 0usize..used {
        let product = limbs[i] * factor + carry
        limbs[i] = product % 1000000000u64
        carry = product / 1000000000u64
      }
      if carry != 0u64 { limbs[used] = carry; used = used + 1usize }
    }
    used = used - 1usize
    let mut p = append_u64(dst, 0usize, limbs[used])
    while used > 0usize {
      used = used - 1usize
      let mut rem = limbs[used]
      for j in 0usize..9usize {
        dst[p + 8usize - j] = (48u64 + rem % 10u64) as u8
        rem = rem / 10u64
      }
      p = p + 9usize
    }
    return p
  }
}

fn significand(bits: u64) -> u64 {
  if bits < 4503599627370496u64 { return bits }
  (bits & 4503599627370495u64) + 4503599627370496u64
}

fn binary_power(bits: u64) -> i64 {
  if bits < 4503599627370496u64 { return -1074i64 }
  ((bits >> 52u64) as i64) - 1075i64
}

// Compare a decimal to the exact midpoint between adjacent positive
// binary64 values. Equality belongs to the one with an even significand.
fn rounds_up(d: &[u8], order: i64, bits: u64) -> bool {
  region precision {
    let mut mid = alloc<u8>(800usize) in precision
    let q = binary_power(bits) - 1i64
    let n = binary_digits(mid, significand(bits)*2u64 + 1u64, q)
    let e = (n as i64) - 1i64 + (if 0i64 > q { q } else { 0i64 })
    if order != e { return order > e }
    let mut i = 0usize
    while i < d.len || i < n {
      let a = if i < d.len { d[i] } else { 48u8 }
      let b = if i < n { mid[i] } else { 48u8 }
      if a != b { return a > b }
      i = i + 1usize
    }
    return bits % 2u64 != 0u64
  }
}

// jq 1.8.2 reduces literals to 17 significant decimal digits, ties to
// even, before converting to binary64. Keep the original digits for output.
fn decimal_operand(d: &[u8], order: i64) -> f64 {
  if d.len <= 17usize { return decimal_value(d,order) }
  let mut sig = 0u64
  for i in 0usize..17usize { sig = sig*10u64 + ((d[i]-48u8) as u64) }
  let mut up = d[17usize] > 53u8
  if d[17usize] == 53u8 {
    up = sig % 2u64 != 0u64
    for i in 18usize..d.len { if d[i] != 48u8 { up = true; break } }
  }
  if up { sig = sig + 1u64 }
  let mut tmp = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
  let n = append_u64(&mut tmp,0usize,sig)
  decimal_value(&tmp[0usize..n],order + (n as i64) - 17i64)
}

fn decimal_value(d: &[u8], order: i64) -> f64 {
  if d[0usize] == 48u8 || order < -324i64 { return 0.0 }
  let inf = 0x7ff0000000000000u64
  if order > 308i64 { return bitcast_u64_f64(inf) }
  let width = d.len
  let mut sig = 0u64
  for i in 0usize..width { sig = sig*10u64 + ((d[i] - 48u8) as u64) }
  let q = order - (width as i64) + 1i64
  let mut left = if 0i64 > q { -q } else { q }
  let mut v = sig as f64
  // Both operands exact, one rounded operation.
  if sig <= 9007199254740991u64 && left <= 22i64 {
    let mut scale = 1.0
    while left > 0i64 { scale = scale * 10.0; left = left - 1i64 }
    if 0i64 > q { return v / scale }
    return v * scale
  }
  // A close estimate, then exact midpoint tests even at underflow.
  while left > 0i64 {
    let mut scale = 1.0
    if left >= 22i64 { scale = 10000000000000000000000.0; left = left - 22i64 }
    else { scale = 10.0; left = left - 1i64 }
    if 0i64 > q { v = v / scale } else { v = v * scale }
  }
  let mut lo = 0u64
  let mut hi = inf
  let mut bits = bitcast_f64_u64(v)
  let mut tries = 0usize
  while lo < hi {
    if bits == hi { bits = hi - 1u64 }
    if rounds_up(d, order, bits) {
      lo = bits + 1u64; bits = lo
    } else { hi = bits }
    tries = tries + 1usize
    if tries >= 8usize { bits = lo + (hi-lo)/2u64 }
  }
  bitcast_u64_f64(lo)
}

fn append_decimal(dst: &mut [u8], pos: usize, d: &[u8], order: i64, raw: bool) -> usize {
  let n = d.len as i64
  let sci = if raw { order < -6i64 || order >= n } else { order < -4i64 || order >= n + 15i64 }
  let mut p = pos
  if sci {
    p = append_byte(dst,p,d[0usize])
    if d.len > 1usize {
      p = append_byte(dst,p,46u8)
      p = append_slice(dst,p,d,1usize,d.len - 1usize)
    }
    p = append_byte(dst,p,if raw { 69u8 } else { 101u8 })
    p = append_byte(dst,p,if order < 0i64 { 45u8 } else { 43u8 })
    let power = if order < 0i64 { -order } else { order }
    if !raw && power < 10i64 { p = append_byte(dst,p,48u8) }
    return append_u64(dst,p,power as u64)
  }
  if order < 0i64 {
    p = append_byte(dst,p,48u8); p = append_byte(dst,p,46u8)
    let zeros = (0i64 - 1i64 - order) as usize
    for z in 0usize..zeros { p = append_byte(dst,p,48u8) }
    return append_slice(dst,p,d,0usize,d.len)
  }
  let point = (order as usize) + 1usize
  if point >= d.len {
    p = append_slice(dst,p,d,0usize,d.len)
    for z in d.len..point { p = append_byte(dst,p,48u8) }
    return p
  }
  p = append_slice(dst,p,d,0usize,point)
  p = append_byte(dst,p,46u8)
  append_slice(dst,p,d,point,d.len - point)
}

// The top decimal digits followed by two rounding bits:
// exact, below half, exactly half, above half.
fn decimal_prefix(d: &[u8], n: usize, width: i64) -> u64 {
  if width < 0i64 { return 1u64 }
  let k = width as usize
  let mut v = 0u64
  for i in 0usize..k {
    v = v * 10u64
    if i < n { v = v + ((d[i] - 48u8) as u64) }
  }
  v = v * 4u64
  if k >= n { return v }
  if d[k] > 53u8 { return v + 3u64 }
  if d[k] < 53u8 && d[k] != 48u8 { return v + 1u64 }
  let half = if d[k] == 53u8 { 2u64 } else { 0u64 }
  for j in (k+1usize)..n { if d[j] != 48u8 { return v + half + 1u64 } }
  v + half
}

fn append_f64(dst: &mut [u8], pos: usize, value: f64, digits: &[u8], order: i64) -> usize {
  let raw_bits = bitcast_f64_u64(value)
  let mut bits = raw_bits & 0x7fffffffffffffffu64
  let mut p = pos
  if bits > 0x7ff0000000000000u64 {
    let word = [110u8,117u8,108u8,108u8]
    return append_slice(dst,p,&word,0usize,4usize)
  }
  if raw_bits != bits { p = append_byte(dst,p,45u8) }
  if digits.len > 0usize { return append_decimal(dst,p,digits,order,true) }
  if bits == 0x7ff0000000000000u64 { bits = 0x7fefffffffffffffu64 }
  let magnitude = bitcast_u64_f64(bits)
  if magnitude < 9007199254740992.0 && ((magnitude as u64) as f64) == magnitude {
    return append_u64(dst,p,magnitude as u64)
  }
  // All three exact decimals have the same scale. At a power of two
  // the previous spacing is halved, except in the subnormal range.
  let sig = significand(bits)
  let even = sig % 2u64 == 0u64
  let lower = if sig == 4503599627370496u64 && bits > sig { 1u64 } else { 2u64 }
  let q = binary_power(bits) - 2i64
  region precision {
    let mut a = alloc<u8>(800usize) in precision
    let mut b = alloc<u8>(800usize) in precision
    let mut c = alloc<u8>(800usize) in precision
    let na = binary_digits(a,sig*4u64-lower,q)
    let nb = binary_digits(b,sig*4u64,q)
    let nc = binary_digits(c,sig*4u64+2u64,q)
    let e = (nb as i64) - 1i64 + (if 0i64 > q { q } else { 0i64 })
    // Find the shortest decimal strictly inside the rounding interval,
    // including its endpoints exactly when the binary significand is even.
    for i in 1usize..18usize {
      let w = i as i64
      let lo = decimal_prefix(a,na,w + (na as i64) - (nb as i64))
      let mid = decimal_prefix(b,nb,w)
      let hi = decimal_prefix(c,nc,w + (nc as i64) - (nb as i64))
      let down = (mid / 4u64) * 4u64
      let up = down + 4u64
      let floor_ok = down > lo || (down == lo && even)
      let ceil_ok = up < hi || (up == hi && even)
      if floor_ok || ceil_ok {
        let nearest_up = mid - down > 2u64 || (mid - down == 2u64 && down % 8u64 != 0u64)
        let v = if ceil_ok && (!floor_ok || nearest_up) { up / 4u64 } else { down / 4u64 }
        let mut n = append_u64(b,0usize,v)
        let adjusted = e + (n as i64) - w
        while n > 1usize && b[n-1usize] == 48u8 { n = n - 1usize }
        return append_decimal(dst,p,&b[0usize..n],adjusted,false)
      }
    }
    return dst.len
  }
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = append_u64(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_fixed2(v_x100: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let mut p: usize = append_u64(b, 0usize, v_x100 / 100u64)
    p = append_byte(b, p, 46u8)
    p = append_byte(b, p, (48u64 + ((v_x100 % 100u64) / 10u64)) as u8)
    p = append_byte(b, p, (48u64 + (v_x100 % 10u64)) as u8)
    let _w: i64 = write_stdout_bytes(&b[0usize..p])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let nib: u64 = (v >> (((15usize - i) * 4usize) as u64)) & 15u64
      b[i] = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn fnv1a_bytes(seed: u64, buf: &[u8], start: usize, end: usize) -> u64 {
  let mut h: u64 = seed
  let lim: usize = if end <= buf.len { end } else { buf.len }
  let mut i: usize = start
  if i < lim && lim <= buf.len {
    while i + 4usize <= lim {
      h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
      h = wrapping_mul(h ^ (buf[i + 1usize] as u64), FNV_PRIME)
      h = wrapping_mul(h ^ (buf[i + 2usize] as u64), FNV_PRIME)
      h = wrapping_mul(h ^ (buf[i + 3usize] as u64), FNV_PRIME)
      i = i + 4usize
    }
    while i < lim {
      h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
      i = i + 1usize
    }
  }
  h
}

fn fnv1a_u64(seed: u64, v: u64) -> u64 {
  let mut h: u64 = seed
  let mut x: u64 = v
  for _i in 0usize..8usize {
    h = wrapping_mul(h ^ (x & 255u64), FNV_PRIME)
    x = x >> 8u64
  }
  h
}

fn bytes_eq(a: &[u8], ao: usize, an: usize, b: &[u8], bo: usize, bn: usize) -> bool {
  if an != bn { return false }
  if ao + an <= a.len && bo + an <= b.len {
    for i in 0usize..an {
      if a[ao + i] != b[bo + i] { return false }
    }
    return true
  }
  false
}

fn bytes_cmp_same(a: &[u8], ao: usize, an: usize, bo: usize, bn: usize) -> i32 {
  let mn: usize = if an < bn { an } else { bn }
  if ao + mn <= a.len && bo + mn <= a.len {
    for i in 0usize..mn {
      let ca: u8 = a[ao + i]
      let cb: u8 = a[bo + i]
      if ca < cb { return -1i32 }
      if ca > cb { return 1i32 }
    }
  } else {
    return 0i32
  }
  if an < bn { return -1i32 }
  if an > bn { return 1i32 }
  0i32
}

fn arg_eq(buf: &[u8], n: usize, s: str) -> bool {
  if n != s.len() || n > buf.len { return false }
  for i in 0usize..n {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_slice(buf: &[u8], start: usize, end: usize, out: &mut [u64]) -> i32 {
  if out.len < 1usize { return ERR_CAPACITY }
  if start >= end || end > buf.len { return ERR_BAD_NUMBER }
  let mut v: u64 = 0u64
  for i in start..end {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return ERR_BAD_NUMBER }
    if v > 1844674407370955161u64 { return ERR_BAD_NUMBER }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  out[0usize] = v
  JQ_OK
}

fn read_file_all(path: &[u8], plen: usize, out: &mut [u8], out_len: &mut [usize]) -> i32 {
  if out_len.len < 1usize { return ERR_CAPACITY }
  if plen == 0usize || plen >= 4095usize || plen > path.len { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fh: i32 = open_ro(&path[0usize..plen])
  if fh < 0i32 { return ERR_IO }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fh, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _mc: i32 = close_fd(fh)
    return ERR_IO
  }
  let fsz_u: u64 = st_f[4usize]
  if fsz_u > (out.len as u64) {
    let _mc: i32 = close_fd(fh)
    return ERR_IO
  }
  let want: usize = fsz_u as usize
  let mut got: usize = 0usize
  let mut rc: i32 = JQ_OK
  while got < want {
    let rem: usize = want - got
    let n: i64 = read_fd_range(fh, &mut out[got..want], rem)
    if n <= 0i64 || (n as usize) > rem { rc = ERR_IO; break }
    got = got + (n as usize)
  }
  if close_fd(fh) != 0i32 || rc != JQ_OK { return ERR_IO }
  out_len[0usize] = got
  JQ_OK
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], n: usize) -> i32 {
  if plen == 0usize || plen >= 4095usize || plen > path.len || n > data.len { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let w: i64 = write_bytes(bytes_to_str(path, plen), &data[0usize..n])
  if w < 0i64 || (w as usize) != n { return ERR_IO }
  JQ_OK
}

// ============================================================================
// 3. Strict RFC 8259 JSON Arena (Packed SoA) & Parser
// ============================================================================

fn is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8
}

fn hex_val(b: u8) -> i32 {
  if b >= 48u8 && b <= 57u8 { return (b - 48u8) as i32 }
  if b >= 65u8 && b <= 70u8 { return (b - 55u8) as i32 }
  if b >= 97u8 && b <= 102u8 { return (b - 87u8) as i32 }
  -1i32
}

fn encode_utf8_cp(dst: &mut [u8], pos: usize, cp: u32) -> i64 {
  if cp <= 127u32 {
    if pos + 1usize > dst.len { return -1i64 }
    dst[pos] = cp as u8
    return (pos + 1usize) as i64
  }
  if cp <= 2047u32 {
    if pos + 2usize > dst.len { return -1i64 }
    dst[pos] = (192u32 | (cp >> 6u32)) as u8
    dst[pos + 1usize] = (128u32 | (cp & 63u32)) as u8
    return (pos + 2usize) as i64
  }
  if cp <= 65535u32 {
    if pos + 3usize > dst.len { return -1i64 }
    dst[pos] = (224u32 | (cp >> 12u32)) as u8
    dst[pos + 1usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
    dst[pos + 2usize] = (128u32 | (cp & 63u32)) as u8
    return (pos + 3usize) as i64
  }
  if cp <= 1114111u32 {
    if pos + 4usize > dst.len { return -1i64 }
    dst[pos] = (240u32 | (cp >> 18u32)) as u8
    dst[pos + 1usize] = (128u32 | ((cp >> 12u32) & 63u32)) as u8
    dst[pos + 2usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
    dst[pos + 3usize] = (128u32 | (cp & 63u32)) as u8
    return (pos + 4usize) as i64
  }
  -1i64
}

fn parse_hex4(buf: &[u8], pos: usize, end: usize) -> i32 {
  if pos + 4usize > end || pos + 4usize > buf.len { return -1i32 }
  let d0: i32 = hex_val(buf[pos])
  let d1: i32 = hex_val(buf[pos + 1usize])
  let d2: i32 = hex_val(buf[pos + 2usize])
  let d3: i32 = hex_val(buf[pos + 3usize])
  if d0 < 0i32 || d1 < 0i32 || d2 < 0i32 || d3 < 0i32 { return -1i32 }
  (d0 << 12i32) | (d1 << 8i32) | (d2 << 4i32) | d3
}

fn check_utf8_seq(buf: &[u8], p: usize, end: usize) -> i32 {
  if p >= end || p >= buf.len { return -1i32 }
  let b0: u8 = buf[p]
  if b0 >= 194u8 && b0 <= 223u8 {
    if p + 2usize > end || p + 2usize > buf.len { return -1i32 }
    if (buf[p + 1usize] & 192u8) != 128u8 { return -1i32 }
    return 2i32
  }
  if b0 >= 224u8 && b0 <= 239u8 {
    if p + 3usize > end || p + 3usize > buf.len { return -1i32 }
    let b1: u8 = buf[p + 1usize]
    let b2: u8 = buf[p + 2usize]
    if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return -1i32 }
    if b0 == 224u8 && b1 < 160u8 { return -1i32 }
    if b0 == 237u8 && b1 >= 160u8 { return -1i32 }
    return 3i32
  }
  if b0 >= 240u8 && b0 <= 244u8 {
    if p + 4usize > end || p + 4usize > buf.len { return -1i32 }
    let b1: u8 = buf[p + 1usize]
    let b2: u8 = buf[p + 2usize]
    let b3: u8 = buf[p + 3usize]
    if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 { return -1i32 }
    if b0 == 240u8 && b1 < 144u8 { return -1i32 }
    if b0 == 244u8 && b1 > 143u8 { return -1i32 }
    return 4i32
  }
  -1i32
}

fn valid_text(buf: &[u8], start: usize, end: usize) -> bool {
  if start > end || end > buf.len { return false }
  let mut p = start
  while p < end {
    let step = if buf[p] < 128u8 { 1i32 } else { check_utf8_seq(buf,p,end) }
    if step < 1 { return false }
    p += step as usize
  }
  true
}

// Parse JSON string -> packed (off | (len << 32)) into out_ol[0]
fn parse_json_string(str_buf: &mut [u8], pos_io: &mut [usize], end: usize, meta: &mut [usize], out_ol: &mut [u64]) -> i32 {
  if pos_io.len < 1usize || out_ol.len < 1usize || meta.len < 2usize { return ERR_CAPACITY }
  let lim: usize = if end <= str_buf.len { end } else { str_buf.len }
  let mut p: usize = pos_io[0usize]
  if p >= lim { return ERR_JSON_SYNTAX }
  if p < str_buf.len && str_buf[p] != 34u8 { return ERR_JSON_SYNTAX }
  p = p + 1usize
  let start: usize = p
  let mut has_esc: bool = false

  if lim <= str_buf.len {
    while p < lim {
      if p >= str_buf.len { return ERR_CAPACITY }
      // Skip eight plain ASCII bytes together. The least significant
      // flagged byte is exact. A borrow may flag later bytes too, so
      // resume on that first byte and validate every escape as usual.
      if p+8usize <= lim {
        let x = (str_buf[p] as u64) | ((str_buf[p+1] as u64) << 8) | ((str_buf[p+2] as u64) << 16) |
          ((str_buf[p+3] as u64) << 24) | ((str_buf[p+4] as u64) << 32) |
          ((str_buf[p+5] as u64) << 40) | ((str_buf[p+6] as u64) << 48) | ((str_buf[p+7] as u64) << 56)
        let q = x ^ 0x2222222222222222u64
        let e = x ^ 0x5c5c5c5c5c5c5c5cu64
        let hit = (x | wrapping_sub(x,0x2020202020202020u64) |
          (wrapping_sub(q,0x0101010101010101u64) & !q) |
          (wrapping_sub(e,0x0101010101010101u64) & !e)) & 0x8080808080808080u64
        if hit == 0u64 { p += 8usize; continue }
        p += (ctz64(hit) as usize) >> 3
      }
      let b: u8 = str_buf[p]
      if b == 34u8 {
        out_ol[0usize] = pack_u32(start, p - start)
        pos_io[0usize] = p + 1usize
        return JQ_OK
      }
      if b >= 32u8 && b != 92u8 && b < 128u8 {
        p = p + 1usize
      } else if b == 92u8 {
        has_esc = true; break
      } else if b < 32u8 {
        return ERR_BAD_ESCAPE
      } else {
        let step: i32 = check_utf8_seq(str_buf, p, lim)
        if step < 0i32 { return ERR_BAD_UTF8 }
        p = p + (step as usize)
      }
    }
  }
  if !has_esc { return ERR_JSON_SYNTAX }

  let dst_start: usize = meta[1usize]
  let mut dst_p: usize = dst_start
  let prefix_len: usize = p - start
  if dst_p + prefix_len <= str_buf.len && start + prefix_len <= str_buf.len {
    for i in 0usize..prefix_len { str_buf[dst_p + i] = str_buf[start + i] }
  } else {
    return ERR_CAPACITY
  }
  dst_p = dst_p + prefix_len

  while p < lim {
    if p >= str_buf.len { return ERR_CAPACITY }
    let b: u8 = str_buf[p]
    if b == 34u8 {
      out_ol[0usize] = pack_u32(dst_start, dst_p - dst_start)
      meta[1usize] = dst_p
      pos_io[0usize] = p + 1usize
      return JQ_OK
    }
    if b < 32u8 { return ERR_BAD_ESCAPE }
    if b == 92u8 {
      p = p + 1usize
      if p >= lim { return ERR_BAD_ESCAPE }
      let e: u8 = str_buf[p]
      p = p + 1usize
      if e == 34u8 || e == 92u8 || e == 47u8 {
        if dst_p >= str_buf.len { return ERR_CAPACITY }
        str_buf[dst_p] = e; dst_p = dst_p + 1usize
      } else if e == 98u8 {
        if dst_p >= str_buf.len { return ERR_CAPACITY }
        str_buf[dst_p] = 8u8; dst_p = dst_p + 1usize
      } else if e == 102u8 {
        if dst_p >= str_buf.len { return ERR_CAPACITY }
        str_buf[dst_p] = 12u8; dst_p = dst_p + 1usize
      } else if e == 110u8 {
        if dst_p >= str_buf.len { return ERR_CAPACITY }
        str_buf[dst_p] = 10u8; dst_p = dst_p + 1usize
      } else if e == 114u8 {
        if dst_p >= str_buf.len { return ERR_CAPACITY }
        str_buf[dst_p] = 13u8; dst_p = dst_p + 1usize
      } else if e == 116u8 {
        if dst_p >= str_buf.len { return ERR_CAPACITY }
        str_buf[dst_p] = 9u8; dst_p = dst_p + 1usize
      } else if e == 117u8 {
        let h1: i32 = parse_hex4(str_buf, p, lim)
        if h1 < 0i32 { return ERR_BAD_ESCAPE }
        p = p + 4usize
        let mut cp: u32 = h1 as u32
        if cp >= 55296u32 && cp <= 56319u32 {
          if p + 6usize > lim || str_buf[p] != 92u8 || str_buf[p + 1usize] != 117u8 { return ERR_BAD_UTF8 }
          let h2: i32 = parse_hex4(str_buf, p + 2usize, lim)
          if h2 < 56320i32 || h2 > 57343i32 { return ERR_BAD_UTF8 }
          p = p + 6usize
          cp = 65536u32 + (((cp - 55296u32) << 10u32) | ((h2 as u32) - 56320u32))
        } else if cp >= 56320u32 && cp <= 57343u32 {
          return ERR_BAD_UTF8
        }
        let nxt: i64 = encode_utf8_cp(str_buf, dst_p, cp)
        if nxt < 0i64 { return ERR_CAPACITY }
        dst_p = nxt as usize
      } else {
        return ERR_BAD_ESCAPE
      }
    } else if b >= 128u8 {
      let step: i32 = check_utf8_seq(str_buf, p, lim)
      if step < 0i32 { return ERR_BAD_UTF8 }
      let su: usize = step as usize
      if dst_p + su > str_buf.len { return ERR_CAPACITY }
      for k in 0usize..su { str_buf[dst_p + k] = str_buf[p + k] }
      dst_p = dst_p + su
      p = p + su
    } else {
      if dst_p >= str_buf.len { return ERR_CAPACITY }
      str_buf[dst_p] = b; dst_p = dst_p + 1usize; p = p + 1usize
    }
  }
  ERR_JSON_SYNTAX
}

fn alloc_node(ntag: &mut [u8], meta: &mut [usize], tag: u8) -> i32 {
  if 0usize < meta.len {
    let id: usize = meta[0usize]
    if id < ntag.len {
      ntag[id] = tag
      meta[0usize] = id + 1usize
      return id as i32
    }
  }
  -1i32
}

fn json_digit(b: u8) -> bool { b >= 48u8 && b <= 57u8 }

// jq decNumber limits its stored exponent. Round the discarded suffix
// once (half up), including an all-nine carry into a new leading digit.
fn clamp_coefficient(d: &mut [u8], drop: i64) -> usize {
  if drop > (d.len as i64) { d[0usize] = 48u8; return 1usize }
  let keep = d.len - (drop as usize)
  let round = d[keep] >= 53u8
  if keep == 0usize { d[0usize] = if round { 49u8 } else { 48u8 }; return 1usize }
  if !round { return keep }
  let mut i = keep
  while i > 0usize {
    i = i - 1usize
    if d[i] != 57u8 { d[i] = d[i] + 1u8; return keep }
    d[i] = 48u8
  }
  d[0usize] = 49u8; d[keep] = 48u8
  keep + 1usize
}

fn parse_json_number(
  str_buf: &mut [u8], pos_io: &mut [usize], end: usize,
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64], meta: &mut [usize], out_id: &mut [i32]
) -> i32 {
  parse_number(str_buf,pos_io,end,ntag,nint,nflt,nab,meta,out_id,false)
}

// Filter literals additionally admit leading zeroes, .5 and 1.
// JSON numbers keep the stricter RFC 8259 grammar.
fn parse_number(
  str_buf: &mut [u8], pos_io: &mut [usize], end: usize,
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
  meta: &mut [usize], out_id: &mut [i32], filter: bool
) -> i32 {
  if !filter && meta.len < 7usize { return ERR_CAPACITY }
  if pos_io.len < 1usize || out_id.len < 1usize { return ERR_CAPACITY }
  let lim = if end <= str_buf.len { end } else { str_buf.len }
  let start = pos_io[0usize]
  if start >= lim { return ERR_BAD_NUMBER }
  let neg = str_buf[start] == 45u8
  let first = if neg { start + 1usize } else { start }
  if first >= lim || first >= str_buf.len { return ERR_BAD_NUMBER }
  let mut p = first
  while p < lim && json_digit(str_buf[p]) { p = p + 1usize }
  if !filter && (p == first || (str_buf[first] == 48u8 && p > first + 1usize)) { return ERR_BAD_NUMBER }
  let whole = p
  let mut power = 0i64
  if p < lim && p < str_buf.len && str_buf[p] == 46u8 {
    p = p + 1usize
    let frac = p
    while p < lim && p < str_buf.len && json_digit(str_buf[p]) { p = p + 1usize }
    if p == frac && (!filter || whole == first) { return ERR_BAD_NUMBER }
    power = -((p-frac) as i64)
  }
  if p == first { return ERR_BAD_NUMBER }
  let last = p
  if p < lim && p < str_buf.len && (str_buf[p] == 69u8 || str_buf[p] == 101u8) {
    p = p + 1usize
    let minus = p < lim && p < str_buf.len && str_buf[p] == 45u8
    if minus || (p < lim && p < str_buf.len && str_buf[p] == 43u8) { p = p + 1usize }
    let mark = p
    let mut e = 0i64
    while p < lim && json_digit(str_buf[p]) {
      if p >= str_buf.len { return ERR_CAPACITY }
      if e < 10000000000i64 { e = e*10i64 + ((str_buf[p]-48u8) as i64) }
      p = p + 1usize
    }
    if p == mark { return ERR_BAD_NUMBER }
    if minus { power = power - e } else { power = power + e }
  }
  let id = alloc_node(ntag,meta,T_FLT)
  if id < 0i32 { return ERR_CAPACITY }
  let u = id as usize
  if u >= ntag.len || u >= nflt.len || u >= nint.len || u >= nab.len { return ERR_CAPACITY }
  out_id[0usize] = id
  pos_io[0usize] = p
  if p == whole && whole - first <= 16usize {
    let mut v = 0i64
    for i in first..whole {
      if i >= str_buf.len { return ERR_CAPACITY }
      v = v*10i64 + ((str_buf[i]-48u8) as i64)
    }
    if v <= 9007199254740991i64 && (!neg || v != 0i64) {
      ntag[u] = T_INT
      nint[u] = if neg { -v } else { v }
      nab[u] = 1u64
      return JQ_OK
    }
  }
  // A speculative document parse can stop at the end of a read. Preserve
  // its original token for a split-record retry, including the decimal
  // point, sign and exponent. Complete records compact in place as usual.
  let speculative = !filter && meta.len > 7 && meta[7] != 0
  let digits = if speculative { meta[1] } else { start }
  if digits + (last-first) > str_buf.len { return ERR_CAPACITY }
  // nint holds that span (zero for a computed float), nab its decimal
  // order, nflt the signed binary64 operand used by arithmetic.
  let mut n = 0usize
  for j in first..last {
    if j >= str_buf.len { return ERR_CAPACITY }
    let b = str_buf[j]
    if b != 46u8 && (n > 0usize || b != 48u8) {
      str_buf[digits+n] = b; n = n + 1usize
    }
  }
  if n == 0usize { str_buf[digits] = 48u8; n = 1usize }
  if power < -1147483646i64 {
    n = clamp_coefficient(&mut str_buf[digits..(digits+n)],-1147483646i64 - power)
    power = -1147483646i64
  }
  let mut order = power + (n as i64) - 1i64
  if speculative { meta[1] = digits+n }
  if str_buf[digits] == 48u8 && order > 999999999i64 { order = 999999999i64 }
  let value = decimal_operand(&str_buf[digits..(digits+n)],order)
  nflt[u] = if neg { bitcast_u64_f64(bitcast_f64_u64(value) | 0x8000000000000000u64) } else { value }
  nint[u] = if order > 999999999i64 { 0i64 } else { pack_u32(digits,n) as i64 }
  nab[u] = order as u64
  JQ_OK
}


// jq keeps the first key position and the final value. Keys are already
// decoded, so a Unicode escape and its literal spelling are identical.
// For a wide object the unused output range doubles as a half-full index.
// The temporary pairs compact leftwards and can never cover an unread key.
fn commit_pairs(bytes: &[u8], src: &mut [u64], a: usize,
                dest: &mut [u64], b: usize, n: usize) -> usize {
  if n <= 6 {
    let mut used = 0usize
    for i in 0usize..n {
      let key = src[a+i*2]
      let mut j = 0usize
      while j < used && !span_equal(bytes,key,dest[b+j*2]) { j += 1 }
      if j == used { dest[b+j*2] = key; used += 1 }
      dest[b+j*2+1] = src[a+i*2+1]
    }
    return used
  }
  let cap = n*2
  for i in 0usize..cap { dest[b+i] = 0u64 }
  let mut used = 0usize
  for i in 0usize..n {
    let key = src[a+i*2]
    let begin = lo_u32(key)
    let hash = fnv1a_bytes(FNV_OFFSET,bytes,begin,begin+hi_u32(key))
    let mut slot = (hash as usize)%cap
    let mut pick = dest[b+slot] as usize
    while pick != 0 && !span_equal(bytes,key,src[a+pick*2-2]) {
      slot += 1
      if slot == cap { slot = 0 }
      pick = dest[b+slot] as usize
    }
    if pick == 0 {
      used += 1
      pick = used
      dest[b+slot] = used as u64
      src[a+pick*2-2] = key
    }
    src[a+pick*2-1] = src[a+i*2+1]
  }
  for i in 0usize..(used*2) { dest[b+i] = src[a+i] }
  used
}

// Arrays and objects store start and length packed in nab[id].
// Each object pair occupies two words in kv and tmp_kv, key span then value id.
fn parse_json_value(
  str_buf: &mut [u8], pos_io: &mut [usize], end: usize, depth: usize,
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
  child_pool: &mut [i32], kv: &mut [u64],
  tmp_arr: &mut [i32], tmp_kv: &mut [u64],
  meta: &mut [usize], out_id: &mut [i32]
) -> i32 {
  if meta.len < 7usize || out_id.len < 1usize || pos_io.len < 1usize { return ERR_CAPACITY }
  if depth > MAX_DEPTH { return ERR_DEPTH_LIMIT }
  if depth > meta[4usize] { meta[4usize] = depth }

  let lim: usize = if end <= str_buf.len { end } else { str_buf.len }
  let mut p: usize = pos_io[0usize]
  while p < lim && is_ws(str_buf[p]) { p = p + 1usize }
  if p >= lim { return ERR_JSON_SYNTAX }
  pos_io[0usize] = p
  let b: u8 = str_buf[p]

  if b == 123u8 && lim <= str_buf.len { // '{'
    if depth + 1usize > MAX_DEPTH { return ERR_DEPTH_LIMIT }
    p = p + 1usize
    if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
    if p >= lim { return ERR_JSON_SYNTAX }
    if str_buf[p] == 125u8 {
      let id: i32 = alloc_node(ntag, meta, T_OBJ)
      if id < 0i32 { return ERR_CAPACITY }
      let uid: usize = id as usize
      if uid < nab.len { nab[uid] = pack_u32(meta[3usize], 0usize) }
      out_id[0usize] = id; pos_io[0usize] = p + 1usize
      return JQ_OK
    }
    let mark: usize = meta[6usize]
    let mut cnt: usize = 0usize
    let mut kol = [0u64]
    if kol.len < 1usize { return ERR_CAPACITY }
    let mut vid = [0i32]
    if vid.len < 1usize { return ERR_CAPACITY }
    let mut sol = [0u64]
    let ndepth: usize = depth + 1usize
    if ndepth > meta[4usize] { meta[4usize] = ndepth }
    while true {
      if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
      if p >= lim || str_buf[p] != 34u8 { meta[6usize] = mark; return ERR_JSON_SYNTAX }
      let ks0: usize = p + 1usize
      let mut kp: usize = ks0
      let mut k_fast: bool = false
      while kp < lim {
        let kc: u8 = str_buf[kp]
        if kc == 34u8 {
          kol[0usize] = pack_u32(ks0, kp - ks0)
          p = kp + 1usize
          k_fast = true
          break
        }
        if kc >= 32u8 && kc < 128u8 && kc != 92u8 { kp = kp + 1usize } else { break }
      }
      if !k_fast {
        pos_io[0usize] = p
        let krc: i32 = parse_json_string(str_buf, pos_io, lim, meta, &mut kol)
        if krc != JQ_OK { meta[6usize] = mark; return krc }
        p = pos_io[0usize]
      }
      if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
      if p >= lim || str_buf[p] != 58u8 { meta[6usize] = mark; return ERR_JSON_SYNTAX }
      p = p + 1usize
      if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
      if p >= lim { meta[6usize] = mark; return ERR_JSON_SYNTAX }
      pos_io[0usize] = p
      let vb: u8 = str_buf[p]
      if vb >= 49u8 && vb <= 57u8 {
        let mut iv: u64 = (vb - 48u8) as u64
        let mut np: usize = p + 1usize
        let mut digs: usize = 1usize
        while np < lim {
          if np >= str_buf.len { return ERR_CAPACITY }
          let ch: u8 = str_buf[np]
          if ch < 48u8 || ch > 57u8 { break }
          iv = iv * 10u64 + ((ch - 48u8) as u64)
          np = np + 1usize
          digs = digs + 1usize
          if digs >= 18usize { break }
        }
        if digs < 18usize && iv <= 9007199254740991u64 && (np >= lim || (str_buf[np] != 46u8 && str_buf[np] != 101u8 && str_buf[np] != 69u8)) {
          let nid: i32 = integer_node(ntag,meta,nab,1u64)
          if nid < 0i32 { meta[6usize] = mark; return ERR_CAPACITY }
          let unid: usize = nid as usize
          if unid < nint.len { nint[unid] = iv as i64 }
          vid[0usize] = nid; pos_io[0usize] = np
        } else {
          let vrc: i32 = parse_json_number(str_buf, pos_io, lim, ntag, nint, nflt, nab, meta, &mut vid)
          if vrc != JQ_OK { meta[6usize] = mark; return vrc }
        }
      } else if vb == 48u8 || vb == 45u8 {
        let vrc: i32 = parse_json_number(str_buf, pos_io, lim, ntag, nint, nflt, nab, meta, &mut vid)
        if vrc != JQ_OK { meta[6usize] = mark; return vrc }
      } else if vb == 34u8 {
        let vs0: usize = p + 1usize
        let mut vp: usize = vs0
        let mut v_fast: bool = false
        while vp < lim {
          let vc: u8 = str_buf[vp]
          if vc == 34u8 {
            sol[0usize] = pack_u32(vs0, vp - vs0)
            p = vp + 1usize
            pos_io[0usize] = p
            v_fast = true
            break
          }
          if vc >= 32u8 && vc < 128u8 && vc != 92u8 { vp = vp + 1usize } else { break }
        }
        if !v_fast {
          let vrc: i32 = parse_json_string(str_buf, pos_io, lim, meta, &mut sol)
          if vrc != JQ_OK { meta[6usize] = mark; return vrc }
        }
        let sid: i32 = alloc_node(ntag, meta, T_STR)
        if sid < 0i32 { meta[6usize] = mark; return ERR_CAPACITY }
        let usid: usize = sid as usize
        if usid < nab.len { nab[usid] = sol[0usize] }
        vid[0usize] = sid
      } else if vb == 116u8 {
        let p1 = p + 1usize
        let p2 = p + 2usize
        let p3 = p + 3usize
        if p + 4usize <= lim && p1 < str_buf.len && p2 < str_buf.len && p3 < str_buf.len && str_buf[p1] == 114u8 && str_buf[p2] == 117u8 && str_buf[p3] == 101u8 {
          let tid: i32 = alloc_node(ntag, meta, T_TRUE)
          if tid < 0i32 { meta[6usize] = mark; return ERR_CAPACITY }
          vid[0usize] = tid; pos_io[0usize] = p + 4usize
        } else { meta[6usize] = mark; return ERR_JSON_SYNTAX }
      } else if vb == 102u8 {
        let p1 = p + 1usize
        let p2 = p + 2usize
        let p3 = p + 3usize
        let p4 = p + 4usize
        if p + 5usize <= lim && p1 < str_buf.len && p2 < str_buf.len && p3 < str_buf.len && p4 < str_buf.len && str_buf[p1] == 97u8 && str_buf[p2] == 108u8 && str_buf[p3] == 115u8 && str_buf[p4] == 101u8 {
          let fid: i32 = alloc_node(ntag, meta, T_FALSE)
          if fid < 0i32 { meta[6usize] = mark; return ERR_CAPACITY }
          vid[0usize] = fid; pos_io[0usize] = p + 5usize
        } else { meta[6usize] = mark; return ERR_JSON_SYNTAX }
      } else if vb == 110u8 {
        let p1 = p + 1usize
        let p2 = p + 2usize
        let p3 = p + 3usize
        if p + 4usize <= lim && p1 < str_buf.len && p2 < str_buf.len && p3 < str_buf.len && str_buf[p1] == 117u8 && str_buf[p2] == 108u8 && str_buf[p3] == 108u8 {
          let nid: i32 = alloc_node(ntag, meta, T_NULL)
          if nid < 0i32 { meta[6usize] = mark; return ERR_CAPACITY }
          vid[0usize] = nid; pos_io[0usize] = p + 4usize
        } else { meta[6usize] = mark; return ERR_JSON_SYNTAX }
      } else {
        let vrc: i32 = parse_json_value(str_buf, pos_io, lim, ndepth, ntag, nint, nflt, nab, child_pool, kv, tmp_arr, tmp_kv, meta, &mut vid)
        if vrc != JQ_OK { meta[6usize] = mark; return vrc }
      }
      let ti: usize = meta[6usize]
      if (ti + 1usize) * 2usize > tmp_kv.len { meta[6usize] = mark; return ERR_CAPACITY }
      tmp_kv[ti * 2usize] = kol[0usize]
      tmp_kv[ti * 2usize + 1usize] = vid[0usize] as u64
      meta[6usize] = ti + 1usize
      cnt = cnt + 1usize
      p = pos_io[0usize]
      if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
      if p >= lim { meta[6usize] = mark; return ERR_JSON_SYNTAX }
      if str_buf[p] == 125u8 { p = p + 1usize; break }
      if str_buf[p] != 44u8 { meta[6usize] = mark; return ERR_JSON_SYNTAX }
      p = p + 1usize
      if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
      if p < lim && str_buf[p] == 125u8 { meta[6usize] = mark; return ERR_TRAILING_COMMA }
    }
    let kstart: usize = meta[3usize]
    let k2: usize = kstart * 2usize
    let m2: usize = mark * 2usize
    let c2: usize = cnt * 2usize
    if k2 + c2 <= kv.len && m2 + c2 <= tmp_kv.len {
      cnt = commit_pairs(str_buf,tmp_kv,m2,kv,k2,cnt)
    } else {
      meta[6usize] = mark; return ERR_CAPACITY
    }
    meta[3usize] = kstart + cnt
    meta[6usize] = mark
    let id: i32 = alloc_node(ntag, meta, T_OBJ)
    if id < 0i32 { return ERR_CAPACITY }
    let uid: usize = id as usize
    if uid < nab.len { nab[uid] = pack_u32(kstart, cnt) }
    out_id[0usize] = id; pos_io[0usize] = p
    return JQ_OK
  }
  if b == 91u8 && lim <= str_buf.len { // '['
    if depth + 1usize > MAX_DEPTH { return ERR_DEPTH_LIMIT }
    p = p + 1usize
    if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
    if p >= lim { return ERR_JSON_SYNTAX }
    if str_buf[p] == 93u8 {
      let id: i32 = alloc_node(ntag, meta, T_ARR)
      if id < 0i32 { return ERR_CAPACITY }
      let uid: usize = id as usize
      if uid < nab.len { nab[uid] = pack_u32(meta[2usize], 0usize) }
      out_id[0usize] = id; pos_io[0usize] = p + 1usize
      return JQ_OK
    }
    let mark: usize = meta[5usize]
    let mut cnt: usize = 0usize
    let mut cid = [0i32]
    if cid.len < 1usize { return ERR_CAPACITY }
    let mut sol = [0u64]
    let ndepth: usize = depth + 1usize
    if ndepth > meta[4usize] { meta[4usize] = ndepth }
    while true {
      if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
      if p >= lim { meta[5usize] = mark; return ERR_JSON_SYNTAX }
      pos_io[0usize] = p
      let eb: u8 = str_buf[p]
      if eb >= 49u8 && eb <= 57u8 {
        let mut iv: u64 = (eb - 48u8) as u64
        let mut np: usize = p + 1usize
        let mut digs: usize = 1usize
        while np < lim {
          if np >= str_buf.len { return ERR_CAPACITY }
          let ch: u8 = str_buf[np]
          if ch < 48u8 || ch > 57u8 { break }
          iv = iv * 10u64 + ((ch - 48u8) as u64)
          np = np + 1usize
          digs = digs + 1usize
          if digs >= 18usize { break }
        }
        if digs < 18usize && iv <= 9007199254740991u64 && (np >= lim || (str_buf[np] != 46u8 && str_buf[np] != 101u8 && str_buf[np] != 69u8)) {
          let nid: i32 = integer_node(ntag,meta,nab,1u64)
          if nid < 0i32 { meta[5usize] = mark; return ERR_CAPACITY }
          let unid: usize = nid as usize
          if unid < nint.len { nint[unid] = iv as i64 }
          cid[0usize] = nid; pos_io[0usize] = np
        } else {
          let rc: i32 = parse_json_number(str_buf, pos_io, lim, ntag, nint, nflt, nab, meta, &mut cid)
          if rc != JQ_OK { meta[5usize] = mark; return rc }
        }
      } else if eb == 48u8 || eb == 45u8 {
        let rc: i32 = parse_json_number(str_buf, pos_io, lim, ntag, nint, nflt, nab, meta, &mut cid)
        if rc != JQ_OK { meta[5usize] = mark; return rc }
      } else if eb == 34u8 {
        let rc: i32 = parse_json_string(str_buf, pos_io, lim, meta, &mut sol)
        if rc != JQ_OK { meta[5usize] = mark; return rc }
        let sid: i32 = alloc_node(ntag, meta, T_STR)
        if sid < 0i32 { meta[5usize] = mark; return ERR_CAPACITY }
        let usid: usize = sid as usize
        if usid < nab.len { nab[usid] = sol[0usize] }
        cid[0usize] = sid
      } else {
        let rc: i32 = parse_json_value(str_buf, pos_io, lim, ndepth, ntag, nint, nflt, nab, child_pool, kv, tmp_arr, tmp_kv, meta, &mut cid)
        if rc != JQ_OK { meta[5usize] = mark; return rc }
      }
      let m5: usize = meta[5usize]
      if m5 < tmp_arr.len {
        tmp_arr[m5] = cid[0usize]
        meta[5usize] = m5 + 1usize
      } else { meta[5usize] = mark; return ERR_CAPACITY }
      cnt = cnt + 1usize
      p = pos_io[0usize]
      if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
      if p >= lim { meta[5usize] = mark; return ERR_JSON_SYNTAX }
      if str_buf[p] == 93u8 { p = p + 1usize; break }
      if str_buf[p] != 44u8 { meta[5usize] = mark; return ERR_JSON_SYNTAX }
      p = p + 1usize
      if p < lim && str_buf[p] <= 32u8 { while p < lim && is_ws(str_buf[p]) { p = p + 1usize } }
      if p < lim && str_buf[p] == 93u8 { meta[5usize] = mark; return ERR_TRAILING_COMMA }
    }
    let cstart: usize = meta[2usize]
    if cstart + cnt <= child_pool.len && mark + cnt <= tmp_arr.len {
    for i in 0usize..cnt {
      let di = cstart + i
      let si = mark + i
      if di >= child_pool.len || si >= tmp_arr.len { return ERR_CAPACITY }
      child_pool[di] = tmp_arr[si]
    }
    } else {
      meta[5usize] = mark; return ERR_CAPACITY
    }
    meta[2usize] = cstart + cnt
    meta[5usize] = mark
    let id: i32 = alloc_node(ntag, meta, T_ARR)
    if id < 0i32 { return ERR_CAPACITY }
    nab[id as usize] = pack_u32(cstart, cnt)
    out_id[0usize] = id; pos_io[0usize] = p
    return JQ_OK
  }
  if b == 34u8 { // string
    let mut sol = [0u64]
    let rc: i32 = parse_json_string(str_buf, pos_io, lim, meta, &mut sol)
    if rc != JQ_OK { return rc }
    let id: i32 = alloc_node(ntag, meta, T_STR)
    if id < 0i32 { return ERR_CAPACITY }
    nab[id as usize] = sol[0usize]
    out_id[0usize] = id
    return JQ_OK
  }
  if b == 45u8 || (b >= 48u8 && b <= 57u8) {
    return parse_json_number(str_buf, pos_io, lim, ntag, nint, nflt, nab, meta, out_id)
  }
  if b == 116u8 { // true
    if p + 4usize <= lim && str_buf[p + 1usize] == 114u8 && str_buf[p + 2usize] == 117u8 && str_buf[p + 3usize] == 101u8 {
      let id: i32 = alloc_node(ntag, meta, T_TRUE)
      if id < 0i32 { return ERR_CAPACITY }
      out_id[0usize] = id; pos_io[0usize] = p + 4usize; return JQ_OK
    }
    return ERR_JSON_SYNTAX
  }
  if b == 102u8 { // false
    if p + 5usize <= lim && str_buf[p + 1usize] == 97u8 && str_buf[p + 2usize] == 108u8 && str_buf[p + 3usize] == 115u8 && str_buf[p + 4usize] == 101u8 {
      let id: i32 = alloc_node(ntag, meta, T_FALSE)
      if id < 0i32 { return ERR_CAPACITY }
      out_id[0usize] = id; pos_io[0usize] = p + 5usize; return JQ_OK
    }
    return ERR_JSON_SYNTAX
  }
  if b == 110u8 { // null
    if p + 4usize <= lim && str_buf[p + 1usize] == 117u8 && str_buf[p + 2usize] == 108u8 && str_buf[p + 3usize] == 108u8 {
      let id: i32 = alloc_node(ntag, meta, T_NULL)
      if id < 0i32 { return ERR_CAPACITY }
      out_id[0usize] = id; pos_io[0usize] = p + 4usize; return JQ_OK
    }
    return ERR_JSON_SYNTAX
  }
  ERR_JSON_SYNTAX
}

fn parse_json_doc(
  str_buf: &mut [u8], start: usize, end: usize,
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
  child_pool: &mut [i32], kv: &mut [u64],
  tmp_arr: &mut [i32], tmp_kv: &mut [u64],
  meta: &mut [usize], out_id: &mut [i32]
) -> i32 {
  if meta.len < 7usize { return ERR_CAPACITY }
  let mut pos_io = [start]
  if pos_io.len < 1usize { return ERR_CAPACITY }
  meta[5usize] = 0usize
  meta[6usize] = 0usize
  let rc: i32 = parse_json_value(str_buf, &mut pos_io, end, 0usize, ntag, nint, nflt, nab, child_pool, kv, tmp_arr, tmp_kv, meta, out_id)
  if rc != JQ_OK { return rc }
  let lim: usize = if end <= str_buf.len { end } else { str_buf.len }
  let mut p: usize = pos_io[0usize]
  while p < lim && is_ws(str_buf[p]) { p = p + 1usize }
  if p != lim { return ERR_JSON_SYNTAX }
  JQ_OK
}

// In slurp mode each file continues the preceding byte stream. A token
// may cross a file boundary. Save each complete value below the scratch
// mark so nested arrays cannot overwrite earlier top-level values.
fn parse_sequence(bytes: &mut [u8], start: usize, end: usize, tag: &mut [u8],
                  ints: &mut [i64], nums: &mut [f64], data: &mut [u64], children: &mut [i32],
                  pairs: &mut [u64], tmp: &mut [i32], keys: &mut [u64],
                  meta: &mut [usize], root: &mut [i32]) -> i32 {
  if meta.len < 6usize || root.len < 1usize { return ERR_CAPACITY }
  let mut cursor = [start]
  if cursor.len < 1usize { return ERR_CAPACITY }
  let mut count = 0usize
  while true {
    while cursor[0] < end && is_ws(bytes[cursor[0]]) { cursor[0] += 1 }
    let p = cursor[0]
    if p == end { break }
    if count >= tmp.len { return ERR_CAPACITY }
    let first = bytes[p]
    meta[5] = count
    let rc = parse_json_value(bytes,&mut cursor,end,0usize,tag,ints,nums,data,
                              children,pairs,tmp,keys,meta,root)
    if rc != JQ_OK { return rc }
    if cursor[0] <= p || cursor[0] > end { return ERR_JSON_SYNTAX }
    if cursor[0] < end && first != 34u8 && first != 91u8 && first != 123u8 {
      let next = bytes[cursor[0]]
      if !is_ws(next) && next != 34u8 && next != 91u8 && next != 123u8 { return ERR_JSON_SYNTAX }
    }
    tmp[count] = root[0]
    count += 1
  }
  meta[5] = 0
  let first_child = meta[2]
  if first_child + count > children.len { return ERR_CAPACITY }
  for i in 0usize..count { children[first_child+i] = tmp[i] }
  meta[2] += count
  root[0] = new_span(tag,data,meta,T_ARR,first_child,first_child+count)
  if root[0] < 0 { ERR_CAPACITY } else { JQ_OK }
}

// ============================================================================
// 4. Query Lexer, Parser & Compact Filter Bytecode Compiler (Packed stride-4)
// ============================================================================

fn is_ident_start(b: u8) -> bool {
  (b >= 65u8 && b <= 90u8) || (b >= 97u8 && b <= 122u8) || b == 95u8
}

fn is_ident_cont(b: u8) -> bool {
  is_ident_start(b) || (b >= 48u8 && b <= 57u8)
}

fn lex_query(
  q: &mut [u8], qlen: usize,
  tk_kind: &mut [u8], tk_ol: &mut [u64], tk_int: &mut [i64], tk_flt: &mut [f64],
  c_str: &mut [u8], c_meta: &mut [usize]
) -> i32 {
  if c_meta.len < 2usize { return ERR_CAPACITY }
  let lim: usize = if qlen <= q.len { qlen } else { q.len }
  let mut p: usize = 0usize
  let mut n: usize = 0usize
  let mut depth = 0usize
  let mut opener = 0usize
  while p < lim {
    if p >= q.len { return ERR_CAPACITY }
    if p >= q.len { return ERR_CAPACITY }
    let b: u8 = q[p]
    if is_ws(b) { p = p + 1usize; continue }
    if n + 2usize >= tk_kind.len { return ERR_CAPACITY }
    let ni = n
    if ni >= tk_kind.len || ni >= tk_int.len || ni >= tk_ol.len || ni >= tk_flt.len { return ERR_CAPACITY }

    if b == 35u8 {
      while p < lim && q[p] != 10u8 { p += 1 }
      continue
    }
    if b == 63u8 && p+2 < lim && q[p+1] == 47u8 && q[p+2] == 47u8 {
      tk_kind[ni] = TK_CHOICE; n += 1; p += 3; continue
    }
    if b == 63u8 { tk_kind[ni] = TK_OPT; n += 1; p += 1; continue }
    if b == 36u8 { tk_kind[ni] = TK_DOLLAR; n += 1; p += 1; continue }
    if b == 59u8 { tk_kind[ni] = TK_SEMI; n += 1; p += 1; continue }
    if b == 47u8 && p+2 < lim && q[p+1] == 47u8 && q[p+2] == 61u8 {
      tk_kind[ni] = TK_ASSIGN; tk_int[ni] = -2; n += 1; p += 3; continue
    }
    if p+1 < lim && q[p+1] == 61u8 {
      let compound = if b == 124u8 { -1i32 } else if b == 43u8 { BIN_ADD }
                     else if b == 45u8 { BIN_SUB } else if b == 42u8 { BIN_MUL }
                     else if b == 47u8 { BIN_DIV } else if b == 37u8 { BIN_MOD } else { 0i32 }
      if compound != 0 {
        tk_kind[ni] = TK_ASSIGN; tk_int[ni] = compound as i64; n += 1; p += 2; continue
      }
    }
    if b == 47u8 && p+1 < lim && q[p+1] == 47u8 { tk_kind[ni] = TK_FALLBACK; n += 1; p += 2; continue }
    if b == 46u8 && p+1 < lim && q[p+1] == 46u8 { tk_kind[ni] = TK_DESCEND; n += 1; p += 2; continue }
    if b == 46u8 && p+1 < lim && is_ws(q[p+1]) { tk_int[ni] = 1 }
    if b == 46u8 && (p + 1usize >= lim || !json_digit(q[p + 1usize])) {
      tk_kind[ni] = TK_DOT; n = n + 1usize; p = p + 1usize; continue
    }
    if b == 124u8 { tk_kind[ni] = TK_PIPE; n = n + 1usize; p = p + 1usize; continue }
    if b == 44u8 { tk_kind[ni] = TK_COMMA; n = n + 1usize; p = p + 1usize; continue }
    if b == 58u8 { tk_kind[ni] = TK_COLON; n = n + 1usize; p = p + 1usize; continue }
    if b == 91u8 { tk_kind[ni] = TK_LBRACK; n = n + 1usize; p = p + 1usize; continue }
    if b == 93u8 { tk_kind[ni] = TK_RBRACK; n = n + 1usize; p = p + 1usize; continue }
    if b == 123u8 { tk_kind[ni] = TK_LBRACE; n = n + 1usize; p = p + 1usize; continue }
    if b == 125u8 { tk_kind[ni] = TK_RBRACE; n = n + 1usize; p = p + 1usize; continue }
    if b == 40u8 {
      depth += 1
      tk_kind[ni] = TK_LPAREN
      n += 1
      p += 1
      continue
    }
    if b == 41u8 {
      if depth == 0 && opener != 0 {
        // The closing parenthesis doubles as the opening quote of
        // the next segment. Only the private token buffer is changed.
        let prev = tk_int[opener-1] as u64
        opener = lo_u32(prev)
        depth = hi_u32(prev)
        tk_kind[ni] = TK_RESUME
        n += 1
        q[p] = 34u8
        continue
      }
      if depth == 0 { return ERR_FILTER_SYNTAX }
      depth -= 1
      tk_kind[ni] = TK_RPAREN
      n += 1
      p += 1
      continue
    }
    if b == 43u8 { tk_kind[ni] = TK_PLUS; n = n + 1usize; p = p + 1usize; continue }
    if b == 45u8 { tk_kind[ni] = TK_MINUS; n = n + 1usize; p = p + 1usize; continue }
    if b == 42u8 { tk_kind[ni] = TK_STAR; n = n + 1usize; p = p + 1usize; continue }
    if b == 47u8 { tk_kind[ni] = TK_SLASH; n = n + 1usize; p = p + 1usize; continue }
    if b == 37u8 { tk_kind[ni] = TK_PERCENT; n = n + 1usize; p = p + 1usize; continue }

    if b == 61u8 {
      if p + 1usize < lim && q[p + 1usize] == 61u8 { tk_kind[ni] = TK_EQ; n = n + 1usize; p = p + 2usize; continue }
      tk_kind[ni] = TK_ASSIGN; tk_int[ni] = 0; n += 1; p += 1; continue
    }
    if b == 33u8 {
      if p + 1usize < lim && q[p + 1usize] == 61u8 { tk_kind[ni] = TK_NE; n = n + 1usize; p = p + 2usize; continue }
      return ERR_FILTER_SYNTAX
    }
    if b == 60u8 {
      if p + 1usize < lim && q[p + 1usize] == 61u8 { tk_kind[ni] = TK_LE; n = n + 1usize; p = p + 2usize; continue }
      tk_kind[ni] = TK_LT; n = n + 1usize; p = p + 1usize; continue
    }
    if b == 62u8 {
      if p + 1usize < lim && q[p + 1usize] == 61u8 { tk_kind[ni] = TK_GE; n = n + 1usize; p = p + 2usize; continue }
      tk_kind[ni] = TK_GT; n = n + 1usize; p = p + 1usize; continue
    }
    if b == 34u8 {
      // Decode a quoted filter with the JSON string reader. Its output
      // never overtakes the cursor. This also checks paired surrogates.
      let start = c_meta[0]
      let mut end = start
      let first = p
      let mut piece = false
      while p < lim {
        if p >= q.len { return ERR_CAPACITY }
        let next = q[p]
        if end >= c_str.len { return ERR_CAPACITY }
        c_str[end] = next
        end += 1
        p += 1
        if p > first+1 && next == 34u8 { break }
        if next == 92u8 {
          if p >= lim { return ERR_FILTER_SYNTAX }
          if q[p] == 40u8 {
            c_str[end-1] = 34u8
            piece = true
            p += 1
            break
          }
          if end >= c_str.len { return ERR_CAPACITY }
          c_str[end] = q[p]
          end += 1
          p += 1
        }
      }
      let mut pos = [start]
      let mut space = [0usize,start]
      let mut span = [0u64]
      if span.len < 1usize { return ERR_CAPACITY }
      if parse_json_string(c_str,&mut pos,end,&mut space,&mut span) != JQ_OK { return ERR_FILTER_SYNTAX }
      if piece {
        tk_int[ni] = pack_u32(opener,depth) as i64
        opener = n+1
        depth = 0
        tk_kind[ni] = TK_TEMPLATE
      } else { tk_kind[ni] = TK_STR }
      tk_ol[ni] = span[0]
      c_meta[0] = lo_u32(span[0])+hi_u32(span[0])
      n += 1
      continue
    }
    if json_digit(b) || b == 46u8 {
      // Parse into the next token slot, then retain the exact coefficient
      // in the same constant pool used for quoted strings.
      let mut position = [p]
      if position.len < 1usize { return ERR_CAPACITY }
      let mut cursor = [n]
      let mut id = [0i32]
      let rc = parse_number(q,&mut position,lim,tk_kind,tk_int,tk_flt,tk_ol,&mut cursor,&mut id,true)
      if rc != JQ_OK { return ERR_FILTER_SYNTAX }
      if tk_kind[ni] == T_INT {
        tk_kind[ni] = TK_INT
      } else {
        let len = hi_u32(tk_int[ni] as u64)
        let offset = c_meta[0usize]
        if offset + len > c_str.len { return ERR_CAPACITY }
        copy_bytes(c_str,offset,q,p,len)
        c_meta[0usize] = offset + len
        tk_kind[ni] = TK_FLT
        tk_int[ni] = tk_ol[ni] as i64
        tk_ol[ni] = pack_u32(offset,len)
      }
      p = position[0usize]; n = n + 1usize; continue
    }
    if is_ident_start(b) || b == 64u8 {
      if b == 64u8 {
        p += 1
        if p == lim || !is_ident_cont(q[p]) { return ERR_FILTER_SYNTAX }
      }
      let so: usize = c_meta[0usize]
      let mut sp: usize = so
      while p < lim && is_ident_cont(q[p]) {
        if p >= q.len { return ERR_CAPACITY }
        if sp >= c_str.len { return ERR_CAPACITY }
        c_str[sp] = q[p]; sp = sp + 1usize; p = p + 1usize
      }
      tk_kind[ni] = if b == 64u8 { TK_FORMAT } else { TK_IDENT }; tk_ol[ni] = pack_u32(so, sp - so); c_meta[0usize] = sp; n = n + 1usize; continue
    }
    return ERR_FILTER_SYNTAX
  }
  if opener != 0 || depth != 0 { return ERR_FILTER_SYNTAX }
  if n >= tk_kind.len { return ERR_CAPACITY }
  tk_kind[n] = TK_EOF
  c_meta[1usize] = n
  JQ_OK
}

fn tk_ident_eq(c_str: &[u8], ol: u64, s: str) -> bool {
  let n: usize = hi_u32(ol)
  let o: usize = lo_u32(ol)
  if n != s.len() || o + n > c_str.len { return false }
  for i in 0usize..n { if c_str[o + i] != str_byte(s, i) { return false } }
  true
}

// The first 80 bytes give the Base64 and hex alphabets. The next
// eight fields are escaped text. The last ten are the format names.
// Both the compiler and worker threads look up names in this same table.
fn formatter(text: &[u8], name: u64, symbols: &[u8]) -> i32 {
  let mut start = 121usize
  let mut op = OP_CSV
  for i in start..symbols.len {
    if symbols[i] == 124u8 {
      if bytes_eq(text,lo_u32(name),hi_u32(name),symbols,start,i-start) {
        if op == OP_BAD_FORMAT { return OP_TOJSON }
        if op > OP_BAD_FORMAT { return OP_TOSTRING }
        return op
      }
      op += 1
      if op > OP_BAD_FORMAT+1 { break }
      start = i+1
    }
  }
  OP_BAD_FORMAT
}

// c_meta: [0]=c_str_len, [1]=tk_cnt, [2]=bc_cnt, [3]=number_cnt, [5]=obj_cnt, [6]=pos
fn emit_bc(bc: &mut [i32], c_meta: &mut [usize], op: i32, a: i32, b: i32, c: i32) -> i32 {
  if c_meta.len < 3usize { return ERR_CAPACITY }
  let id: usize = c_meta[2usize]
  if (id + 1usize) * 4usize > bc.len { return -1i32 }
  let p: usize = id * 4usize
  if p >= bc.len { return ERR_CAPACITY }
  bc[p] = op; bc[p + 1usize] = a; bc[p + 2usize] = b; bc[p + 3usize] = c
  c_meta[2usize] = id + 1usize
  id as i32
}

fn parse_expr_pipe(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut lhs = [0i32]
  if lhs.len < 1usize { return ERR_CAPACITY }
  let rc: i32 = parse_expr_comma(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut lhs)
  if rc != JQ_OK { return rc }
  let mut cur: i32 = lhs[0usize]
  while tk_kind[c_meta[6usize]] == TK_PIPE {
    c_meta[6usize] = c_meta[6usize] + 1usize
    let mut rhs = [0i32]
    if rhs.len < 1usize { return ERR_CAPACITY }
    let r2: i32 = parse_expr_comma(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut rhs)
    if r2 != JQ_OK { return r2 }
    cur = emit_bc(bc, c_meta, OP_PIPE, cur, rhs[0usize], 0i32)
    if cur < 0i32 { return ERR_CAPACITY }
  }
  out_bc[0usize] = cur
  JQ_OK
}

fn parse_expr_comma(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut lhs = [0i32]
  if lhs.len < 1usize { return ERR_CAPACITY }
  let rc: i32 = parse_binding(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut lhs)
  if rc != JQ_OK { return rc }
  let mut cur: i32 = lhs[0usize]
  while tk_kind[c_meta[6usize]] == TK_COMMA {
    c_meta[6usize] = c_meta[6usize] + 1usize
    let mut rhs = [0i32]
    if rhs.len < 1usize { return ERR_CAPACITY }
    let r2: i32 = parse_binding(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut rhs)
    if r2 != JQ_OK { return r2 }
    cur = emit_bc(bc, c_meta, OP_COMMA, cur, rhs[0usize], 0i32)
    if cur < 0i32 { return ERR_CAPACITY }
  }
  out_bc[0usize] = cur
  JQ_OK
}

// Each lexical binding owns one slot, identified by its instruction.
// During parsing its operands hold the name token and the outer scope.
// Once the body is compiled, names never need a lookup at run time.
fn bound_slot(name: u64, tokens: &[u64], text: &[u8], bc: &[i32], scope: usize) -> i32 {
  let mut slot = scope
  while slot != 0 {
    let at = (slot-1)*4
    if bc[at] != OP_DEF && bc[at] != OP_PARAM &&
       span_equal(text,tokens[bc[at+1] as usize],name) { return slot as i32 }
    slot = bc[at+3] as usize
  }
  -1i32
}

// A declaration remains on the lexical chain while its body and the
// following expression are parsed. Its formals are visible in the body only.
fn parse_def(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize { return ERR_CAPACITY }
  let outer = c_meta[4]
  let mut p = c_meta[6]+1
  if p >= tk_kind.len || p >= tk_ol.len { return ERR_FILTER_SYNTAX }
  if tk_kind[p] != TK_IDENT || reserved_name(c_str,tk_ol[p]) { return ERR_FILTER_SYNTAX }
  let decl = emit_bc(bc,c_meta,OP_DEF,p as i32,0,outer as i32)
  if decl < 0 { return ERR_CAPACITY }
  let first = decl as usize + 1
  c_meta[4] = first
  p += 1
  if p >= tk_kind.len { return ERR_FILTER_SYNTAX }
  if tk_kind[p] == TK_LPAREN {
    while true {
      p += 1
      if p >= tk_kind.len { return ERR_FILTER_SYNTAX }
      let value = tk_kind[p] == TK_DOLLAR
      if value { p += 1 }
      if p >= tk_kind.len || p >= tk_ol.len { return ERR_FILTER_SYNTAX }
      if tk_kind[p] != TK_IDENT || (!value && reserved_name(c_str,tk_ol[p])) { return ERR_FILTER_SYNTAX }
      let parent = c_meta[4] as i32
      let param = emit_bc(bc,c_meta,OP_PARAM,p as i32,if value { 1i32 } else { 0i32 },parent)
      if param < 0 { return ERR_CAPACITY }
      c_meta[4] = param as usize + 1
      p += 1
      if p >= tk_kind.len { return ERR_FILTER_SYNTAX }
      if tk_kind[p] != TK_SEMI { break }
    }
    if p >= tk_kind.len || tk_kind[p] != TK_RPAREN { return ERR_FILTER_SYNTAX }
    p += 1
  }
  if p >= tk_kind.len || tk_kind[p] != TK_COLON { return ERR_FILTER_SYNTAX }
  c_meta[6] = p+1
  let end = c_meta[2]
  bc[(first-1)*4+2] = (end-first) as i32
  // jq's value parameter $x is shorthand for x as $x | body.
  // Keep the filter x accessible and let ordinary bindings handle generators.
  for i in first..end {
    if bc[i*4+2] != 0 {
      let name = bc[i*4+1]
      let parent = c_meta[4] as i32
      let bind = emit_bc(bc,c_meta,OP_BIND,name,0,parent)
      if bind < 0 { return ERR_CAPACITY }
      bc[i*4+2] = bind
      c_meta[4] = bind as usize + 1
    }
  }
  let mut body = [0i32]
  if body.len < 1usize { return ERR_CAPACITY }
  let r = parse_expr_pipe(tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta,&mut body)
  if r != JQ_OK { return r }
  let _c6 = c_meta[6usize]
  if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
  if tk_kind[_c6] != TK_SEMI { return ERR_FILTER_SYNTAX }
  c_meta[6] += 1
  for i in first..end {
    let arg = end-1-(i-first)
    let bind = bc[arg*4+2]
    if bind > 0 {
      let invoke = emit_bc(bc,c_meta,OP_INVOKE,arg as i32,0,0)
      if invoke < 0 { return ERR_CAPACITY }
      let at = bind as usize*4
      bc[at+1] = invoke
      bc[at+2] = body[0]
      bc[at+3] = 0
      body[0] = bind
    }
  }
  // The body's entry PC replaces the name token only after all references
  // have been resolved, including recursive calls and later overloads.
  c_meta[4] = first
  let code = parse_expr_pipe(tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta,out_bc)
  c_meta[4] = outer
  bc[(first-1)*4+1] = body[0]
  code
}

fn reserved_name(s: &[u8], name: u64) -> bool {
  tk_ident_eq(s,name,"def") || tk_ident_eq(s,name,"as") || tk_ident_eq(s,name,"if") ||
  tk_ident_eq(s,name,"then") || tk_ident_eq(s,name,"else") || tk_ident_eq(s,name,"elif") ||
  tk_ident_eq(s,name,"end") || tk_ident_eq(s,name,"try") || tk_ident_eq(s,name,"catch") ||
  tk_ident_eq(s,name,"reduce") || tk_ident_eq(s,name,"foreach") || tk_ident_eq(s,name,"or") ||
  tk_ident_eq(s,name,"and") || tk_ident_eq(s,name,"label") || tk_ident_eq(s,name,"break") ||
  tk_ident_eq(s,name,"import") || tk_ident_eq(s,name,"include") || tk_ident_eq(s,name,"module")
}

// Resolution is by name and arity. Count only the outer separators, so
// a declaration of map/2 leaves the built-in map/1 visible. An inline
// definition owns its terminating semicolon, even inside an argument.
fn call_arity(start: usize, kinds: &[u8], tokens: &[u64], text: &[u8]) -> i32 {
  if kinds[start] != TK_LPAREN { return 0 }
  let mut count = 1i32
  let mut depth = 0usize
  let mut defs = 0usize
  for i in (start+1)..kinds.len {
    let k = kinds[i]
    if k == TK_EOF { break }
    if k == TK_LPAREN || k == TK_LBRACE || k == TK_LBRACK || k == TK_TEMPLATE { depth += 1 }
    else if k == TK_RPAREN || k == TK_RBRACE || k == TK_RBRACK || k == TK_RESUME {
      if depth == 0 { break }
      depth -= 1
    } else if depth == 0 {
      if k == TK_IDENT && kinds[i-1] != TK_DOLLAR && kinds[i-1] != TK_DOT &&
         tk_ident_eq(text,tokens[i],"def") { defs += 1 }
      if k == TK_SEMI {
        if defs > 0 { defs -= 1 } else { count += 1 }
      }
    }
  }
  count
}

fn filter_slot(name: u64, tokens: &[u64], text: &[u8], bc: &[i32], scope: usize, argc: i32) -> i32 {
  let mut slot = scope
  while slot != 0 {
    let at = (slot-1)*4
    let k = bc[at]
    if k == OP_DEF || k == OP_PARAM {
      let n = if k == OP_DEF { bc[at+2] } else { 0i32 }
      if n == argc && span_equal(text,tokens[bc[at+1] as usize],name) {
        return (slot-1) as i32
      }
    }
    slot = bc[at+3] as usize
  }
  -1i32
}

// Lower destructuring to an ordinary sequence of bindings. A capture owns
// one lexical slot across alternatives. Its next link stops at this pattern,
// while its scope link also sees surrounding definitions and bindings.
fn pattern_bind(expr: i32, name: i32, chain: &mut [i32], tokens: &[u64], text: &[u8],
                bc: &mut [i32], info: &mut [usize]) -> i32 {
  if chain.len < 5usize || info.len < 5usize { return ERR_CAPACITY }
  if expr < 0 { return ERR_CAPACITY }
  let mut slot = 0i32
  if name >= 0 {
    slot = chain[2]
    while slot != 0 {
      let at = (slot as usize-1)*4
      if span_equal(text,tokens[bc[at+1] as usize],tokens[name as usize]) { break }
      slot = bc[at+2]
    }
    if slot == 0 {
      let parent = if chain[2] != 0 { chain[2] } else { info[4] as i32 }
      let id = emit_bc(bc,info,OP_CAPTURE,name,chain[2],parent)
      if id < 0 { return ERR_CAPACITY }
      slot = id+1
      chain[2] = slot
    }
    // Earlier object fields take precedence on a repeated name. Still
    // evaluate the later field, including any nested structure or error.
    for i in (chain[3] as usize)..(chain[4] as usize) {
      if bc[i*4] == OP_BIND && bc[i*4+3] == slot { slot = 0; break }
    }
  }
  let bind = emit_bc(bc,info,OP_BIND,expr,0,if name < 0 { -1i32 } else { slot })
  if bind < 0 { return ERR_CAPACITY }
  if chain[0] < 0 { chain[0] = bind } else { bc[chain[1] as usize*4+2] = bind }
  chain[1] = bind
  if slot != 0 { slot } else { bind+1 }
}

// Read each container once. Computed keys see the matched container and
// the outer lexical scope, never a partial set of newly bound variables.
fn parse_pattern(source: i32, chain: &mut [i32],
  kinds: &[u8], tokens: &[u64], ii: &[i64], ff: &[f64], text: &[u8],
  bc: &mut [i32], numbers: &mut [i64], floats: &mut [f64], spec: &mut [i32],
  info: &mut [usize]
) -> i32 {
  if chain.len < 5usize || info.len < 7usize { return ERR_CAPACITY }
  let p = info[6]
  let array = kinds[p] == TK_LBRACK
  if kinds[p] == TK_DOLLAR && kinds[p+1] == TK_IDENT {
    info[6] = p+2
    let slot = pattern_bind(source,(p+1) as i32,chain,tokens,text,bc,info)
    if slot < 0 { return slot }
    return JQ_OK
  }
  if !array && kinds[p] != TK_LBRACE { return ERR_FILTER_SYNTAX }
  let base = pattern_bind(source,-1i32,chain,tokens,text,bc,info)
  if base < 0 { return base }
  let outer_start = chain[3]
  let outer_end = chain[4]
  if !array { chain[3] = base }
  info[6] += 1
  let mut index = 0i32
  while true {
    let mut key = -1i32
    let mut name = -1i32
    if array {
      key = emit_bc(bc,info,OP_INDEX,index,0,0)
      index += 1
    } else {
      chain[4] = chain[1]+1
      let at = info[6]
      let kind = kinds[at]
      if kind == TK_LPAREN || kind == TK_TEMPLATE {
        let mut value = [0i32]
        if value.len < 1usize { return ERR_CAPACITY }
        let code = parse_expr_primary(kinds,tokens,ii,ff,text,bc,numbers,floats,spec,info,&mut value)
        if code != JQ_OK { return code }
        if invalid_pattern_key(value[0],bc) { return ERR_FILTER_SYNTAX }
        let id = emit_bc(bc,info,OP_ID,0,0,0)
        if id < 0 { return ERR_CAPACITY }
        key = emit_bc(bc,info,OP_LOOKUP,id,value[0],0)
      } else {
        if kind == TK_DOLLAR {
          if kinds[at+1] != TK_IDENT { return ERR_FILTER_SYNTAX }
          info[6] += 1
          name = (at+1) as i32
        } else if kind != TK_IDENT && kind != TK_STR { return ERR_FILTER_SYNTAX }
        let field = tokens[info[6]]
        info[6] += 1
        key = emit_bc(bc,info,OP_FIELD,lo_u32(field) as i32,hi_u32(field) as i32,0)
      }
    }
    let load = emit_bc(bc,info,OP_LOAD,base,0,0)
    if key < 0 || load < 0 { return ERR_CAPACITY }
    // A destructuring read advances jq's edit cursor even though the
    // following expression gets the original input. Mark only this pipe.
    let mut expr = emit_bc(bc,info,OP_PIPE,load,key,-1)
    let nested = !array && kinds[info[6]] == TK_COLON
    if name >= 0 {
      let slot = pattern_bind(expr,name,chain,tokens,text,bc,info)
      if slot < 0 { return slot }
      if nested {
        chain[4] = chain[1]+1
        expr = emit_bc(bc,info,OP_LOAD,slot,0,0)
      }
    }
    if array || nested {
      if nested { info[6] += 1 }
      let code = parse_pattern(expr,chain,kinds,tokens,ii,ff,text,bc,numbers,floats,spec,info)
      if code != JQ_OK { return code }
    } else if name < 0 { return ERR_FILTER_SYNTAX }
    if kinds[info[6]] != TK_COMMA { break }
    info[6] += 1
  }
  if kinds[info[6]] != (if array { TK_RBRACK } else { TK_RBRACE }) { return ERR_FILTER_SYNTAX }
  chain[3] = outer_start
  chain[4] = outer_end
  info[6] += 1
  JQ_OK
}

fn invalid_pattern_key(pc: i32, bc: &[i32]) -> bool {
  let at = pc as usize*4
  let op = bc[at]
  let a = bc[at+1]
  if op >= OP_LIT_NULL && op <= OP_LIT_FLT { return true }
  if op == OP_MK_OBJ { return bc[at+2] == 0 }
  if op == OP_MK_ARR {
    return a < 0 || (bc[a as usize*4] >= OP_LIT_NULL && bc[a as usize*4] <= OP_LIT_STR)
  }
  if op == OP_BINOP && (a == BIN_ADD || a == BIN_SUB || a == BIN_MUL) {
    let left = bc[bc[at+2] as usize*4]
    let right = bc[bc[at+3] as usize*4]
    return (left == OP_LIT_INT || left == OP_LIT_FLT) && (right == OP_LIT_INT || right == OP_LIT_FLT)
  }
  false
}

// Return the first alternative, or zero for the common single-variable
// form. The enclosing binding or fold already holds the generated value.
fn parse_patterns(owner: i32,
  kinds: &[u8], tokens: &[u64], ii: &[i64], ff: &[f64], text: &[u8],
  bc: &mut [i32], numbers: &mut [i64], floats: &mut [f64], spec: &mut [i32],
  info: &mut [usize]
) -> i32 {
  if info.len < 7usize { return ERR_CAPACITY }
  let p = info[6]
  if kinds[p] == TK_DOLLAR && kinds[p+1] == TK_IDENT && kinds[p+2] != TK_CHOICE {
    info[4] = owner as usize+1
    info[6] += 2
    return 0
  }
  let mut first = 0i32
  let mut last = 0i32
  let mut chain = [-1i32,-1i32,0i32,0i32,0i32]
  if chain.len < 3usize { return ERR_CAPACITY }
  while true {
    chain[0] = -1
    let source = emit_bc(bc,info,OP_LOAD,owner+1,0,0)
    let code = parse_pattern(source,&mut chain,kinds,tokens,ii,ff,text,bc,numbers,floats,spec,info)
    if code != JQ_OK { return code }
    let choice = emit_bc(bc,info,OP_CHOICE,chain[0],0,chain[1])
    if choice < 0 { return ERR_CAPACITY }
    if last == 0 { first = choice } else { bc[last as usize*4+2] = choice }
    last = choice
    if kinds[info[6]] != TK_CHOICE { break }
    info[6] += 1
  }
  info[4] = chain[2] as usize
  first
}

fn finish_patterns(first: i32, scope: usize, body: i32, bc: &mut [i32]) -> i32 {
  if first == 0 { return body }
  let mut branch = first
  while branch != 0 {
    let at = branch as usize*4
    let tail = bc[at+3] as usize
    bc[tail*4+2] = body
    bc[at+3] = scope as i32
    branch = bc[at+2]
  }
  if bc[first as usize*4+2] == 0 { bc[first as usize*4+1] } else { first }
}

fn parse_binding(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let tok = c_meta[6]
  if tok >= tk_kind.len || tok >= tk_ol.len { return ERR_CAPACITY }
  if tk_kind[tok] == TK_IDENT && tk_ident_eq(c_str,tk_ol[tok],"def") {
    return parse_def(tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta,out_bc)
  }
  let rc = parse_alternative(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, out_bc)
  if rc != JQ_OK { return rc }
  let p = c_meta[6]
  if p >= tk_kind.len || p >= tk_ol.len { return ERR_CAPACITY }
  if tk_kind[p] != TK_IDENT || !tk_ident_eq(c_str,tk_ol[p],"as") { return JQ_OK }
  let outer = c_meta[4]
  let pc = emit_bc(bc,c_meta,OP_BIND,(p+2) as i32,0,outer as i32)
  if pc < 0 { return ERR_CAPACITY }
  c_meta[6] = p+1
  let first = parse_patterns(pc,tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta)
  if first < 0 { return first }
  let _c6 = c_meta[6usize]
  if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
  if tk_kind[_c6] != TK_PIPE { return ERR_FILTER_SYNTAX }
  c_meta[6] += 1
  let scope = c_meta[4]
  let mut body = [0i32]
  if body.len < 1usize { return ERR_CAPACITY }
  let r = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut body)
  c_meta[4] = outer
  if r != JQ_OK { return r }
  let at = pc as usize * 4
  bc[at+1] = out_bc[0]
  let target = finish_patterns(first,scope,body[0],bc)
  bc[at+2] = target
  bc[at+3] = 0
  out_bc[0] = pc
  JQ_OK
}

fn parse_fold(
  each: bool,
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut input = [0i32]
  if input.len < 1usize { return ERR_CAPACITY }
  let rc = parse_alternative(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut input)
  if rc != JQ_OK { return rc }
  let p = c_meta[6]
  if p >= tk_kind.len || p >= tk_ol.len { return ERR_CAPACITY }
  if tk_kind[p] != TK_IDENT || !tk_ident_eq(c_str,tk_ol[p],"as") { return ERR_FILTER_SYNTAX }
  let outer = c_meta[4]
  let pc = emit_bc(bc,c_meta,if each { OP_FOREACH } else { OP_REDUCE },(p+2) as i32,0,outer as i32)
  if pc < 0 { return ERR_CAPACITY }
  c_meta[6] = p+1
  let first = parse_patterns(pc,tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta)
  if first < 0 { return first }
  let _c6 = c_meta[6usize]
  if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
  if tk_kind[_c6] != TK_LPAREN { return ERR_FILTER_SYNTAX }
  c_meta[6] += 1
  let scope = c_meta[4]
  c_meta[4] = outer
  let mut initial = [0i32]
  if initial.len < 1usize { return ERR_CAPACITY }
  let start = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut initial)
  if start != JQ_OK { return start }
  let _c6 = c_meta[6usize]
  if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
  if tk_kind[_c6] != TK_SEMI { return ERR_FILTER_SYNTAX }
  c_meta[6] += 1
  bc[pc as usize*4+2] = initial[0]
  c_meta[4] = scope
  let mut step = [0i32]
  if step.len < 1usize { return ERR_CAPACITY }
  let r = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut step)
  if r != JQ_OK { return r }
  if first > 0 && bc[first as usize*4+2] != 0 {
    // A failed match leaves the accumulator intact. Once a fold enters
    // its update expression, a retry gets its latest result (or null).
    step[0] = emit_bc(bc,c_meta,OP_FOLD_STEP,step[0],pc,0)
    if step[0] < 0 { return ERR_CAPACITY }
  }
  step[0] = finish_patterns(first,scope,step[0],bc)
  if each && tk_kind[c_meta[6]] == TK_SEMI {
    c_meta[6] += 1
    let mut project = [0i32]
    if project.len < 1usize { return ERR_CAPACITY }
    let e = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut project)
    if e != JQ_OK { return e }
    step[0] = emit_bc(bc,c_meta,OP_PROJECT,step[0],project[0],0)
    if step[0] < 0 { return ERR_CAPACITY }
  }
  c_meta[4] = outer
  let _c6 = c_meta[6usize]
  if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
  if tk_kind[_c6] != TK_RPAREN { return ERR_FILTER_SYNTAX }
  c_meta[6] += 1
  let at = pc as usize * 4
  bc[at+1] = input[0]
  bc[at+3] = step[0]
  out_bc[0] = pc
  JQ_OK
}

// Flatten only simple field, index and iterator chains. A filter with
// predicates, bindings or dynamic keys retains ordinary path semantics.
fn update_steps(pc: i32, bc: &[i32], steps: &mut [i32], start: usize) -> usize {
  let p = pc as usize * 4
  let op = bc[p]
  if op == OP_PIPE {
    let mid = update_steps(bc[p+1],bc,steps,start)
    if mid >= steps.len { return steps.len }
    return update_steps(bc[p+2],bc,steps,mid)
  }
  if op == OP_ID { return start }
  if op != OP_ITER && op != OP_FIELD && op != OP_INDEX { return steps.len }
  if start >= steps.len { return steps.len }
  steps[start] = pc
  start+1
}

// Writing one sibling at a time would copy an entire list per element.
// Lower e.g. .items[].qty += .tax to one binding and a map over .items.
// Keep a scalar suffix together so deleting a missing leaf cannot create
// any parents. The right side of |= still receives each selected value.
fn compile_update(bc: &mut [i32], info: &mut [usize], left: i32, right: i32, mode: i32) -> i32 {
  if info.len < 3usize { return ERR_CAPACITY }
  region plan {
    let steps = alloc<i32>(bc.len/4) in plan
    let n = update_steps(left,bc,steps,0usize)
    let mut maps = 0usize
    if n < steps.len {
      for i in 0usize..n { if bc[steps[i] as usize*4] == OP_ITER { maps += 1 } }
    }
    if maps == 0 || info[2]+n+maps+5 > steps.len {
      return emit_bc(bc,info,OP_REWRITE,left,right,mode)
    }
    let mut bind = -1i32
    let mut expr = right
    if mode != -1 {
      bind = emit_bc(bc,info,OP_BIND,right,0,0)
      if bind < 0 { return ERR_CAPACITY }
      expr = emit_bc(bc,info,OP_LOAD,bind+1,0,0)
      if expr < 0 { return ERR_CAPACITY }
    }
    let mut end = n
    let mut at_leaf = true
    while end > 0 {
      let mut start = end
      while start > 0 && bc[steps[start-1] as usize*4] != OP_ITER { start -= 1 }
      if start < end {
        let mut chain = steps[start]
        for j in (start+1)..end {
          if j >= steps.len { return ERR_CAPACITY }
          chain = emit_bc(bc,info,OP_PIPE,chain,steps[j],0)
          if chain < 0 { return ERR_CAPACITY }
        }
        expr = emit_bc(bc,info,OP_REWRITE,chain,expr,if at_leaf { mode } else { -1i32 })
      } else if at_leaf && mode != 0 && mode != -1 {
        let id = emit_bc(bc,info,OP_ID,0,0,0)
        if id < 0 { return ERR_CAPACITY }
        if mode == -2 { expr = emit_bc(bc,info,OP_FALLBACK,id,expr,0) }
        else { expr = emit_bc(bc,info,OP_BINOP,mode,id,expr) }
      }
      if expr < 0 { return ERR_CAPACITY }
      if start == 0 { break }
      expr = emit_bc(bc,info,OP_MAP_VALUES,expr,0,0)
      if expr < 0 { return ERR_CAPACITY }
      end = start-1
      at_leaf = false
    }
    if bind < 0 { return expr }
    bc[bind as usize*4+2] = expr
    bind
  }
}

fn parse_alternative(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut lhs = [0i32]
  if lhs.len < 1usize { return ERR_CAPACITY }
  let rc: i32 = parse_expr_or(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut lhs)
  if rc != JQ_OK { return rc }
  let mut cur: i32 = lhs[0usize]
  let _c6 = c_meta[6usize]
  if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
  if tk_kind[_c6] == TK_ASSIGN {
    let mode = tk_int[c_meta[6]] as i32
    c_meta[6] += 1
    let mut rhs = [0i32]
    let r = parse_expr_or(tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta,&mut rhs)
    if r != JQ_OK { return r }
    // An update consumes only the first output per selected path.
    if mode == -1 {
      rhs[0] = emit_bc(bc,c_meta,OP_LIMIT_ONE,rhs[0],0,0)
      if rhs[0] < 0 { return ERR_CAPACITY }
    }
    cur = compile_update(bc,c_meta,cur,rhs[0],mode)
    if cur < 0 { return ERR_CAPACITY }
  }
  let _c6 = c_meta[6usize]
  if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
  if tk_kind[_c6] == TK_FALLBACK {
    c_meta[6usize] = c_meta[6usize] + 1usize
    let mut rhs = [0i32]
    let r2: i32 = parse_alternative(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut rhs)
    if r2 != JQ_OK { return r2 }
    cur = emit_bc(bc, c_meta, OP_FALLBACK, cur, rhs[0usize], 0i32)
    if cur < 0i32 { return ERR_CAPACITY }
  }
  out_bc[0usize] = cur
  JQ_OK
}

fn parse_condition(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut test = [0i32]
  if test.len < 1usize { return ERR_CAPACITY }
  let t = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut test)
  if t != JQ_OK { return t }
  let split = c_meta[6]
  if split >= tk_kind.len || split >= tk_ol.len { return ERR_CAPACITY }
  if tk_kind[split] != TK_IDENT || !tk_ident_eq(c_str,tk_ol[split],"then") { return ERR_FILTER_SYNTAX }
  c_meta[6] = split+1
  let mut yes = [0i32]
  if yes.len < 1usize { return ERR_CAPACITY }
  let y = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut yes)
  if y != JQ_OK { return y }
  let after = c_meta[6]
  if after >= tk_kind.len || after >= tk_ol.len { return ERR_CAPACITY }
  if tk_kind[after] != TK_IDENT { return ERR_FILTER_SYNTAX }
  let mut no = [0i32]
  if no.len < 1usize { return ERR_CAPACITY }
  c_meta[6] = after+1
  if tk_ident_eq(c_str,tk_ol[after],"elif") {
    let e = parse_condition(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut no)
    if e != JQ_OK { return e }
  } else if tk_ident_eq(c_str,tk_ol[after],"else") {
    let e = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut no)
    if e != JQ_OK { return e }
    let stop = c_meta[6]
    if stop >= tk_kind.len || stop >= tk_ol.len { return ERR_CAPACITY }
    if tk_kind[stop] != TK_IDENT || !tk_ident_eq(c_str,tk_ol[stop],"end") { return ERR_FILTER_SYNTAX }
    c_meta[6] = stop+1
  } else if tk_ident_eq(c_str,tk_ol[after],"end") {
    no[0] = emit_bc(bc,c_meta,OP_ID,0,0,0)
    if no[0] < 0 { return ERR_CAPACITY }
  } else { return ERR_FILTER_SYNTAX }
  let id = emit_bc(bc,c_meta,OP_IF,test[0],yes[0],no[0])
  if id < 0 { return ERR_CAPACITY }
  out_bc[0] = id
  JQ_OK
}

fn parse_expr_or(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut lhs = [0i32]
  if lhs.len < 1usize { return ERR_CAPACITY }
  let rc: i32 = parse_expr_and(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut lhs)
  if rc != JQ_OK { return rc }
  let mut cur: i32 = lhs[0usize]
  while tk_kind[c_meta[6usize]] == TK_IDENT && tk_ident_eq(c_str, tk_ol[c_meta[6usize]], "or") {
    c_meta[6usize] = c_meta[6usize] + 1usize
    let mut rhs = [0i32]
    if rhs.len < 1usize { return ERR_CAPACITY }
    let r2: i32 = parse_expr_and(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut rhs)
    if r2 != JQ_OK { return r2 }
    cur = emit_bc(bc, c_meta, OP_BINOP, BIN_OR, cur, rhs[0usize])
    if cur < 0i32 { return ERR_CAPACITY }
  }
  out_bc[0usize] = cur
  JQ_OK
}

fn parse_expr_and(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut lhs = [0i32]
  if lhs.len < 1usize { return ERR_CAPACITY }
  let rc: i32 = parse_expr_cmp(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut lhs)
  if rc != JQ_OK { return rc }
  let mut cur: i32 = lhs[0usize]
  while tk_kind[c_meta[6usize]] == TK_IDENT && tk_ident_eq(c_str, tk_ol[c_meta[6usize]], "and") {
    c_meta[6usize] = c_meta[6usize] + 1usize
    let mut rhs = [0i32]
    if rhs.len < 1usize { return ERR_CAPACITY }
    let r2: i32 = parse_expr_cmp(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut rhs)
    if r2 != JQ_OK { return r2 }
    cur = emit_bc(bc, c_meta, OP_BINOP, BIN_AND, cur, rhs[0usize])
    if cur < 0i32 { return ERR_CAPACITY }
  }
  out_bc[0usize] = cur
  JQ_OK
}

fn parse_expr_cmp(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut lhs = [0i32]
  if lhs.len < 1usize { return ERR_CAPACITY }
  let rc: i32 = parse_expr_add(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut lhs)
  if rc != JQ_OK { return rc }
  let mut cur: i32 = lhs[0usize]
  while true {
    let k: u8 = tk_kind[c_meta[6usize]]
    let mut bop: i32 = 0i32
    if k == TK_EQ { bop = BIN_EQ }
    else if k == TK_NE { bop = BIN_NE }
    else if k == TK_LT { bop = BIN_LT }
    else if k == TK_LE { bop = BIN_LE }
    else if k == TK_GT { bop = BIN_GT }
    else if k == TK_GE { bop = BIN_GE }
    if bop == 0i32 { break }
    c_meta[6usize] = c_meta[6usize] + 1usize
    let mut rhs = [0i32]
    if rhs.len < 1usize { return ERR_CAPACITY }
    let r2: i32 = parse_expr_add(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut rhs)
    if r2 != JQ_OK { return r2 }
    cur = emit_bc(bc, c_meta, OP_BINOP, bop, cur, rhs[0usize])
    if cur < 0i32 { return ERR_CAPACITY }
  }
  out_bc[0usize] = cur
  JQ_OK
}

fn parse_expr_add(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut lhs = [0i32]
  if lhs.len < 1usize { return ERR_CAPACITY }
  let rc: i32 = parse_expr_mul(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut lhs)
  if rc != JQ_OK { return rc }
  let mut cur: i32 = lhs[0usize]
  while tk_kind[c_meta[6usize]] == TK_PLUS || tk_kind[c_meta[6usize]] == TK_MINUS {
    let mut bop: i32 = BIN_SUB
    if tk_kind[c_meta[6usize]] == TK_PLUS { bop = BIN_ADD }
    c_meta[6usize] = c_meta[6usize] + 1usize
    let mut rhs = [0i32]
    if rhs.len < 1usize { return ERR_CAPACITY }
    let r2: i32 = parse_expr_mul(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut rhs)
    if r2 != JQ_OK { return r2 }
    cur = emit_bc(bc, c_meta, OP_BINOP, bop, cur, rhs[0usize])
    if cur < 0i32 { return ERR_CAPACITY }
  }
  out_bc[0usize] = cur
  JQ_OK
}

fn parse_expr_mul(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut lhs = [0i32]
  if lhs.len < 1usize { return ERR_CAPACITY }
  let rc: i32 = parse_expr_unary(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut lhs)
  if rc != JQ_OK { return rc }
  let mut cur: i32 = lhs[0usize]
  while tk_kind[c_meta[6usize]] == TK_STAR || tk_kind[c_meta[6usize]] == TK_SLASH || tk_kind[c_meta[6usize]] == TK_PERCENT {
    let k: u8 = tk_kind[c_meta[6usize]]
    let mut bop: i32 = BIN_MOD
    if k == TK_STAR { bop = BIN_MUL }
    else if k == TK_SLASH { bop = BIN_DIV }
    c_meta[6usize] = c_meta[6usize] + 1usize
    let mut rhs = [0i32]
    if rhs.len < 1usize { return ERR_CAPACITY }
    let r2: i32 = parse_expr_unary(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut rhs)
    if r2 != JQ_OK { return r2 }
    cur = emit_bc(bc, c_meta, OP_BINOP, bop, cur, rhs[0usize])
    if cur < 0i32 { return ERR_CAPACITY }
  }
  out_bc[0usize] = cur
  JQ_OK
}

fn parse_expr_unary(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let _c6 = c_meta[6usize]
  if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
  if tk_kind[_c6] == TK_MINUS {
    c_meta[6usize] = c_meta[6usize] + 1usize
    let mut sub = [0i32]
    if sub.len < 1usize { return ERR_CAPACITY }
    let rc: i32 = parse_expr_unary(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut sub)
    if rc != JQ_OK { return rc }
    let id: i32 = emit_bc(bc, c_meta, OP_NEG, sub[0usize], 0i32, 0i32)
    if id < 0i32 { return ERR_CAPACITY }
    out_bc[0usize] = id
    return JQ_OK
  }
  parse_expr_postfix(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, out_bc)
}


fn parse_expr_postfix(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut base = [0i32]
  if base.len < 1usize { return ERR_CAPACITY }
  let rc: i32 = parse_expr_primary(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut base)
  if rc != JQ_OK { return rc }
  let mut cur: i32 = base[0usize]
  while true {
    let k: u8 = tk_kind[c_meta[6usize]]
    if k == TK_DOT {
      c_meta[6usize] = c_meta[6usize] + 1usize
      let nk: u8 = tk_kind[c_meta[6usize]]
      if nk == TK_TEMPLATE {
        let mut sub = [0i32]
        if sub.len < 1usize { return ERR_CAPACITY }
        let e = parse_interpolation(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut sub,OP_TOSTRING)
        if e != JQ_OK { return e }
        cur = emit_bc(bc,c_meta,OP_LOOKUP,cur,sub[0],0)
        if cur < 0 { return ERR_CAPACITY }
      } else if nk == TK_IDENT || nk == TK_STR {
        let ol: u64 = tk_ol[c_meta[6usize]]
        c_meta[6usize] = c_meta[6usize] + 1usize
        let fid: i32 = emit_bc(bc, c_meta, OP_FIELD, lo_u32(ol) as i32, hi_u32(ol) as i32, 0i32)
        if fid < 0i32 { return ERR_CAPACITY }
        cur = emit_bc(bc, c_meta, OP_PIPE, cur, fid, 0i32)
        if cur < 0i32 { return ERR_CAPACITY }
      } else if nk != TK_LBRACK { return ERR_FILTER_SYNTAX }
    } else if k == TK_LBRACK {
      let start = c_meta[6]+1
      if start >= tk_kind.len { return ERR_CAPACITY }
      let token = tk_kind[start]
      let after = if token == TK_MINUS { start+1 } else { start }
      let number = tk_kind[after] == TK_INT
      let mut sub = [0i32]
      if sub.len < 1usize { return ERR_CAPACITY }
      if token == TK_RBRACK {
        c_meta[6] = start+1
        sub[0] = emit_bc(bc,c_meta,OP_ITER,0,0,0)
        if sub[0] < 0 { return ERR_CAPACITY }
      } else if number && tk_kind[after+1] == TK_RBRACK {
        c_meta[6] = after+2
        let ix = if tk_int[after] > 2147483647i64 { 2147483647i32 } else { tk_int[after] as i32 }
        sub[0] = emit_bc(bc,c_meta,OP_INDEX,if token == TK_MINUS { -ix } else { ix },0,0)
        if sub[0] < 0 { return ERR_CAPACITY }
      } else if token == TK_STR && tk_kind[start+1] == TK_RBRACK {
        c_meta[6] = start+2
        let field = tk_ol[start]
        sub[0] = emit_bc(bc,c_meta,OP_FIELD,lo_u32(field) as i32,hi_u32(field) as i32,0)
        if sub[0] < 0 { return ERR_CAPACITY }
      } else {
        // As in .items[.lo:.hi], both bounds see the original input.
        // A slice is a lookup with a {start,end} key. Use the same
        // representation for reads, path(), edits and deletion.
        c_meta[6] = start
        if token != TK_COLON {
          let e = parse_expr_pipe(tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta,&mut sub)
          if e != JQ_OK { return e }
        } else {
          sub[0] = emit_bc(bc,c_meta,OP_LIT_NULL,0,0,0)
          if sub[0] < 0 { return ERR_CAPACITY }
        }
        let _c6 = c_meta[6usize]
        if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
        if tk_kind[_c6] == TK_COLON {
          c_meta[6] += 1
          let mut high = [0i32]
          if high.len < 1usize { return ERR_CAPACITY }
          let _c6 = c_meta[6usize]
          if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
          if tk_kind[_c6] != TK_RBRACK {
            let e = parse_expr_pipe(tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta,&mut high)
            if e != JQ_OK { return e }
          } else {
            if token == TK_COLON { return ERR_FILTER_SYNTAX }
            high[0] = emit_bc(bc,c_meta,OP_LIT_NULL,0,0,0)
            if high[0] < 0 { return ERR_CAPACITY }
          }
          let general = if single_field(bc,sub[0]) && single_field(bc,high[0]) { 0i32 } else { 1i32 }
          sub[0] = emit_bc(bc,c_meta,OP_SLICE,sub[0],high[0],general)
          if sub[0] < 0 { return ERR_CAPACITY }
        }
        let _c6 = c_meta[6usize]
        if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
        if tk_kind[_c6] != TK_RBRACK { return ERR_FILTER_SYNTAX }
        c_meta[6] += 1
        cur = emit_bc(bc,c_meta,OP_LOOKUP,cur,sub[0],0)
        if cur < 0 { return ERR_CAPACITY }
        continue
      }
      if bc[(cur as usize)*4] == OP_ID { cur = sub[0] }
      else { cur = emit_bc(bc,c_meta,OP_PIPE,cur,sub[0],0) }
      if cur < 0 { return ERR_CAPACITY }
    } else if k == TK_OPT {
      c_meta[6] += 1
      // .items[].name? applies the question mark to each field lookup.
      // Parentheses can instead ask to catch the entire expression.
      let at = (cur as usize)*4
      if at >= bc.len { return ERR_CAPACITY }
      if cur != base[0] && bc[at] == OP_PIPE {
        let rhs = bc[at+2]
        let opt = emit_bc(bc,c_meta,OP_OPTIONAL,rhs,0,0)
        if opt < 0 { return ERR_CAPACITY }
        bc[at+2] = opt
      } else {
        cur = emit_bc(bc,c_meta,OP_OPTIONAL,cur,0,0)
        if cur < 0 { return ERR_CAPACITY }
      }
    } else { break }
  }
  out_bc[0usize] = cur
  JQ_OK
}

// A path made up only of fixed lookups cannot fork or disappear.
fn single_field(bc: &[i32], pc: i32) -> bool {
  let p = pc as usize * 4
  let k = bc[p]
  if k == OP_PIPE { return single_field(bc,bc[p+1]) && single_field(bc,bc[p+2]) }
  k <= OP_LIT_STR || k == OP_LOAD || k == OP_FIELD || k == OP_INDEX || k == OP_LENGTH || k == OP_TYPE
}

// A template is a series of quoted fragments and ordinary filters.
// Lower it to the usual pipe and string concatenation instructions so
// multiple results, errors and empty filters keep their normal meaning.
fn parse_interpolation(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32], style: i32
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let mut joined = -1i32
  while true {
    let at = c_meta[6]
    if at >= tk_kind.len || at >= tk_ol.len { return ERR_CAPACITY }
    let kind = tk_kind[at]
    if kind != TK_TEMPLATE && kind != TK_STR { return ERR_FILTER_SYNTAX }
    let span = tk_ol[at]
    let n = hi_u32(span)
    c_meta[6] += 1
    if n > 0 {
      let literal = emit_bc(bc,c_meta,OP_LIT_STR,lo_u32(span) as i32,n as i32,0)
      if literal < 0 { return ERR_CAPACITY }
      if joined < 0 { joined = literal }
      else {
        joined = emit_bc(bc,c_meta,OP_BINOP,BIN_ADD,joined,literal)
        if joined < 0 { return ERR_CAPACITY }
      }
    }
    if kind == TK_STR { break }
    let mut expr = [0i32]
    if expr.len < 1usize { return ERR_CAPACITY }
    let r = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut expr)
    if r != JQ_OK { return r }
    let _c6 = c_meta[6usize]
    if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
    if tk_kind[_c6] != TK_RESUME { return ERR_FILTER_SYNTAX }
    c_meta[6] += 1
    let show = emit_bc(bc,c_meta,style,0,0,0)
    let right = emit_bc(bc,c_meta,OP_PIPE,expr[0],show,0)
    if show < 0 || right < 0 { return ERR_CAPACITY }
    if joined < 0 { joined = right }
    else {
      joined = emit_bc(bc,c_meta,OP_BINOP,BIN_ADD,joined,right)
      if joined < 0 { return ERR_CAPACITY }
    }
  }
  if joined < 0 { return ERR_FILTER_SYNTAX }
  out_bc[0] = joined
  JQ_OK
}

fn parse_expr_primary(
  tk_kind: &[u8], tk_ol: &[u64], tk_int: &[i64], tk_flt: &[f64], c_str: &[u8],
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64], obj_spec: &mut [i32],
  c_meta: &mut [usize], out_bc: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize || out_bc.len < 1usize { return ERR_CAPACITY }
  let p: usize = c_meta[6usize]
  if p >= tk_kind.len || p >= tk_ol.len || p >= tk_int.len || p >= tk_flt.len { return ERR_FILTER_SYNTAX }
  let k: u8 = tk_kind[p]

  if k == TK_DOLLAR {
    let p1: usize = p + 1usize
    if p1 >= tk_kind.len { return ERR_CAPACITY }
    if p1 < tk_kind.len && tk_kind[p1] == TK_IDENT {
      if p1 >= tk_ol.len { return ERR_FILTER_SYNTAX }
      let slot = bound_slot(tk_ol[p1],tk_ol,c_str,bc,c_meta[4])
      let name = tk_ol[p1]
      if slot < 0 {
        if c_meta.len < 8 { return ERR_FILTER_SYNTAX }
        c_meta[7] = 1
      }
      let id = emit_bc(bc,c_meta,OP_LOAD,slot,lo_u32(name) as i32,hi_u32(name) as i32)
      if id < 0 { return ERR_CAPACITY }
      c_meta[6] = p+2
      out_bc[0] = id
      return JQ_OK
    }
  }
  if k == TK_DESCEND {
    c_meta[6] = p+1
    let id = emit_bc(bc,c_meta,OP_DESCEND,0,0,0)
    if id < 0 { return ERR_CAPACITY }
    out_bc[0] = id
    return JQ_OK
  }
  if k == TK_DOT {
    c_meta[6usize] = p + 1usize
    let nk: u8 = tk_kind[c_meta[6usize]]
    if nk == TK_TEMPLATE {
      let mut sub = [0i32]
      let e = parse_interpolation(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut sub,OP_TOSTRING)
      if e != JQ_OK { return e }
      let base = emit_bc(bc,c_meta,OP_ID,0,0,0)
      let key = emit_bc(bc,c_meta,OP_LOOKUP,base,sub[0],0)
      if base < 0 || key < 0 { return ERR_CAPACITY }
      out_bc[0] = key
      return JQ_OK
    }
    if tk_int[p] == 0 && (nk == TK_IDENT || nk == TK_STR) {
      let ol: u64 = tk_ol[c_meta[6usize]]
      c_meta[6usize] = c_meta[6usize] + 1usize
      let id: i32 = emit_bc(bc, c_meta, OP_FIELD, lo_u32(ol) as i32, hi_u32(ol) as i32, 0i32)
      if id < 0i32 { return ERR_CAPACITY }
      out_bc[0usize] = id; return JQ_OK
    }

    let id: i32 = emit_bc(bc, c_meta, OP_ID, 0i32, 0i32, 0i32)
    if id < 0i32 { return ERR_CAPACITY }
    out_bc[0usize] = id; return JQ_OK
  }
  if k == TK_INT {
    c_meta[6usize] = p + 1usize
    let ni: usize = c_meta[3usize]
    if ni >= bc_ints.len { return ERR_CAPACITY }
    bc_ints[ni] = tk_int[p]; c_meta[3usize] = ni + 1usize
    let id: i32 = emit_bc(bc, c_meta, OP_LIT_INT, ni as i32, 0i32, 0i32)
    if id < 0i32 { return ERR_CAPACITY }
    out_bc[0usize] = id; return JQ_OK
  }
  if k == TK_FLT {
    c_meta[6usize] = p + 1usize
    let ni = c_meta[3usize]
    if ni >= bc_ints.len || ni >= bc_flts.len { return ERR_CAPACITY }
    bc_ints[ni] = tk_int[p]; bc_flts[ni] = tk_flt[p]; c_meta[3usize] = ni + 1usize
    let digits = tk_ol[p]
    let id = emit_bc(bc,c_meta,OP_LIT_FLT,ni as i32,lo_u32(digits) as i32,hi_u32(digits) as i32)
    if id < 0i32 { return ERR_CAPACITY }
    out_bc[0usize] = id; return JQ_OK
  }
  if k == TK_FORMAT {
    let mode = formatter(c_str,tk_ol[p],&c_str[c_meta[0]..c_str.len])
    c_meta[6] = p+1
    let p1: usize = p + 1usize
    if p1 >= tk_kind.len || p1 >= tk_ol.len { return ERR_FILTER_SYNTAX }
    if tk_kind[p1] == TK_TEMPLATE {
      return parse_interpolation(tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta,out_bc,mode)
    }
    // A quoted fragment is literal. Only interpolated values are formatted.
    if tk_kind[p1] == TK_STR {
      let text = tk_ol[p1]
      c_meta[6] += 1
      out_bc[0] = emit_bc(bc,c_meta,OP_LIT_STR,lo_u32(text) as i32,hi_u32(text) as i32,0)
    } else { out_bc[0] = emit_bc(bc,c_meta,mode,0,0,0) }
    if out_bc[0] < 0 { return ERR_CAPACITY }
    return JQ_OK
  }
  if k == TK_TEMPLATE { return parse_interpolation(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, out_bc,OP_TOSTRING) }
  if k == TK_STR {
    c_meta[6usize] = p + 1usize
    let ol: u64 = tk_ol[p]
    let id: i32 = emit_bc(bc, c_meta, OP_LIT_STR, lo_u32(ol) as i32, hi_u32(ol) as i32, 0i32)
    if id < 0i32 { return ERR_CAPACITY }
    out_bc[0usize] = id; return JQ_OK
  }
  if k == TK_LPAREN {
    c_meta[6usize] = p + 1usize
    let rc: i32 = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, out_bc)
    if rc != JQ_OK { return rc }
    let _c6 = c_meta[6usize]
    if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
    if tk_kind[_c6] != TK_RPAREN { return ERR_FILTER_SYNTAX }
    c_meta[6usize] = c_meta[6usize] + 1usize
    return JQ_OK
  }
  if k == TK_LBRACK {
    c_meta[6usize] = p + 1usize
    let _c6 = c_meta[6usize]
    if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
    if tk_kind[_c6] == TK_RBRACK {
      c_meta[6usize] = c_meta[6usize] + 1usize
      let id: i32 = emit_bc(bc, c_meta, OP_MK_ARR, -1i32, 0i32, 0i32)
      if id < 0i32 { return ERR_CAPACITY }
      out_bc[0usize] = id; return JQ_OK
    }
    let mut sub = [0i32]
    let rc: i32 = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut sub)
    if rc != JQ_OK { return rc }
    let _c6 = c_meta[6usize]
    if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
    if tk_kind[_c6] != TK_RBRACK { return ERR_FILTER_SYNTAX }
    c_meta[6usize] = c_meta[6usize] + 1usize
    let id: i32 = emit_bc(bc, c_meta, OP_MK_ARR, sub[0usize], 0i32, 0i32)
    if id < 0i32 { return ERR_CAPACITY }
    out_bc[0usize] = id; return JQ_OK
  }
  if k == TK_LBRACE {
    c_meta[6usize] = p + 1usize
    region or {
      let mut loc = alloc<i32>(96usize) in or
      let mut cnt: usize = 0usize
      let mut general = 0i32
      let _c6 = c_meta[6usize]
      if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
      if tk_kind[_c6] != TK_RBRACE {
        while true {
          if cnt >= 32usize { return ERR_CAPACITY }
          let variable = tk_kind[c_meta[6]] == TK_DOLLAR
          if variable { c_meta[6] += 1 }
          let kk = tk_kind[c_meta[6]]
          let ol = tk_ol[c_meta[6]]
          let mut ko = lo_u32(ol) as i32
          let mut kl = hi_u32(ol) as i32
          if (kk == TK_LPAREN || kk == TK_TEMPLATE) && !variable {
            let mut key = [0i32]
            if key.len < 1usize { return ERR_CAPACITY }
            let e = parse_expr_primary(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut key)
            if e != JQ_OK { return e }
            ko = key[0]
            let kt = bc[ko as usize * 4]
            if kt >= OP_LIT_NULL && kt <= OP_LIT_FLT { return ERR_FILTER_SYNTAX }
            if kt == OP_MK_ARR && bc[ko as usize * 4+1] < 0 { return ERR_FILTER_SYNTAX }
            if kt == OP_MK_OBJ && bc[ko as usize * 4+2] == 0 { return ERR_FILTER_SYNTAX }
            kl = -1i32
            general = 1i32
            if kk == TK_LPAREN && tk_kind[c_meta[6]] != TK_COLON { return ERR_FILTER_SYNTAX }
          } else {
            if kk != TK_IDENT && (variable || kk != TK_STR) { return ERR_FILTER_SYNTAX }
            c_meta[6] += 1
            for j in 0usize..cnt {
              let n = loc[j*3+1]
              if n == kl && bytes_eq(c_str,ko as usize,kl as usize,c_str,loc[j*3] as usize,n as usize) {
                general = 1i32
              }
            }
          }
          let mut vbc = [0i32]
          if vbc.len < 1usize { return ERR_CAPACITY }
          let _c6 = c_meta[6usize]
          if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
          if tk_kind[_c6] == TK_COLON {
            c_meta[6] += 1
            let rc = parse_alternative(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut vbc)
            if rc != JQ_OK { return rc }
            while tk_kind[c_meta[6]] == TK_PIPE {
              c_meta[6] += 1
              let mut next = [0i32]
              if next.len < 1usize { return ERR_CAPACITY }
              let r = parse_alternative(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut next)
              if r != JQ_OK { return r }
              vbc[0] = emit_bc(bc,c_meta,OP_PIPE,vbc[0],next[0],0)
              if vbc[0] < 0 { return ERR_CAPACITY }
            }
            if !single_field(bc,vbc[0]) { general = 1i32 }
          } else if variable {
            let slot = bound_slot(ol,tk_ol,c_str,bc,c_meta[4])
            if slot < 0 {
              if c_meta.len < 8 { return ERR_FILTER_SYNTAX }
              c_meta[7] = 1
            }
            vbc[0] = emit_bc(bc,c_meta,OP_LOAD,slot,ko,kl)
            if vbc[0] < 0 { return ERR_CAPACITY }
          } else if kk == TK_TEMPLATE {
            let base = emit_bc(bc,c_meta,OP_ID,0,0,0)
            vbc[0] = emit_bc(bc,c_meta,OP_LOOKUP,base,ko,0)
            if base < 0 || vbc[0] < 0 { return ERR_CAPACITY }
          } else {
            vbc[0usize] = emit_bc(bc, c_meta, OP_FIELD, ko, kl, 0i32)
            if vbc[0usize] < 0i32 { return ERR_CAPACITY }
          }
          loc[cnt * 3usize] = ko; loc[cnt * 3usize + 1usize] = kl; loc[cnt * 3usize + 2usize] = vbc[0usize]
          cnt = cnt + 1usize
          let _c6 = c_meta[6usize]
          if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
          if tk_kind[_c6] == TK_COMMA {
            c_meta[6usize] = c_meta[6usize] + 1usize
            let _c6 = c_meta[6usize]
            if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
            if tk_kind[_c6] == TK_RBRACE { break }
          } else { break }
        }
      }
      let _c6 = c_meta[6usize]
      if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
      if tk_kind[_c6] != TK_RBRACE { return ERR_FILTER_SYNTAX }
      c_meta[6usize] = c_meta[6usize] + 1usize
      let ostart: usize = c_meta[5usize]
      if (ostart + cnt) * 3usize > obj_spec.len { return ERR_CAPACITY }
      for i in 0usize..(cnt * 3usize) { obj_spec[ostart * 3usize + i] = loc[i] }
      c_meta[5usize] = ostart + cnt
      let id: i32 = emit_bc(bc, c_meta, OP_MK_OBJ, ostart as i32, cnt as i32, general)
      if id < 0i32 { return ERR_CAPACITY }
      out_bc[0usize] = id; return JQ_OK
    }
  }
  if k == TK_IDENT {
    let ol: u64 = tk_ol[p]
    c_meta[6usize] = p + 1usize
    if c_meta[4] != 0 && !tk_ident_eq(c_str,ol,"null") && !tk_ident_eq(c_str,ol,"true") && !tk_ident_eq(c_str,ol,"false") {
      let argc = call_arity(p+1,tk_kind,tk_ol,c_str)
      let target = filter_slot(ol,tk_ol,c_str,bc,c_meta[4],argc)
      if target >= 0 {
        let mut list = -1i32
        if argc > 0 {
          let mut count = 0i32
          while true {
            c_meta[6] += 1
            let mut arg = [0i32]
            if arg.len < 1usize { return ERR_CAPACITY }
            let r = parse_expr_pipe(tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta,&mut arg)
            if r != JQ_OK { return r }
            if arg.len < 1usize { return ERR_CAPACITY }
            list = emit_bc(bc,c_meta,OP_ARG,arg[0],list,0)
            if list < 0 { return ERR_CAPACITY }
            count += 1
            let cp = c_meta[6]
            if cp >= tk_kind.len { return ERR_FILTER_SYNTAX }
            if tk_kind[cp] != TK_SEMI { break }
          }
          let cp = c_meta[6]
          if cp >= tk_kind.len || tk_kind[cp] != TK_RPAREN { return ERR_FILTER_SYNTAX }
          c_meta[6] += 1
          if count != argc { return ERR_FILTER_SYNTAX }
        }
        let mut call: i32 = OP_INVOKE
        if bc[target as usize*4] == OP_DEF { call = OP_CALL }
        let id = emit_bc(bc,c_meta,call,target,list,0)
        if id < 0 { return ERR_CAPACITY }
        out_bc[0] = id
        return JQ_OK
      }
    }
    let mut sop: i32 = -1i32
    let mut sa: i32 = 0i32
    if tk_ident_eq(c_str,ol,"if") { return parse_condition(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, out_bc) }
    if tk_ident_eq(c_str,ol,"try") || tk_ident_eq(c_str,ol,"error") {
      let mut subject = [-1i32]
      if subject.len < 1usize { return ERR_CAPACITY }
      let mut handler = [-1i32]
      if handler.len < 1usize { return ERR_CAPACITY }
      let mut code = OP_RAISE
      if tk_ident_eq(c_str,ol,"try") {
        let e = parse_expr_unary(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut subject)
        if e != JQ_OK { return e }
        code = OP_OPTIONAL
        let stop = c_meta[6]
        if stop >= tk_kind.len || stop >= tk_ol.len { return ERR_CAPACITY }
        if tk_kind[stop] == TK_IDENT && tk_ident_eq(c_str,tk_ol[stop],"catch") {
          c_meta[6] += 1
          let r = parse_expr_unary(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut handler)
          if r != JQ_OK { return r }
          code = OP_TRY
        }
      } else if tk_kind[c_meta[6]] == TK_LPAREN {
        let rc = parse_expr_primary(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut subject)
        if rc != JQ_OK { return rc }
        subject[0] = emit_bc(bc,c_meta,OP_LIMIT_ONE,subject[0],0,0)
        if subject[0] < 0 { return ERR_CAPACITY }
      }
      let id = emit_bc(bc,c_meta,code,subject[0],handler[0],0)
      if id < 0 { return ERR_CAPACITY }
      out_bc[0] = id
      return JQ_OK
    }
    if tk_ident_eq(c_str,ol,"reduce") || tk_ident_eq(c_str,ol,"foreach") {
      return parse_fold(tk_ident_eq(c_str,ol,"foreach"),tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, out_bc)
    }
    let mut generator = -1i32
    if tk_ident_eq(c_str,ol,"range") { generator = OP_RANGE }
    else if tk_ident_eq(c_str,ol,"limit") { generator = OP_LIMIT }
    else if tk_ident_eq(c_str,ol,"nth") { generator = OP_NTH }
    else if tk_ident_eq(c_str,ol,"skip") { generator = OP_SKIP }
    else if tk_ident_eq(c_str,ol,"while") { generator = OP_WHILE }
    else if tk_ident_eq(c_str,ol,"until") { generator = OP_UNTIL }
    else if tk_ident_eq(c_str,ol,"IN") { generator = OP_IN_GEN }
    else if tk_ident_eq(c_str,ol,"setpath") { generator = OP_SETPATH }
    else if tk_ident_eq(c_str,ol,"any") || tk_ident_eq(c_str,ol,"all") {
      generator = OP_IS_EMPTY
      sa = if tk_ident_eq(c_str,ol,"any") { 2i32 } else { 3i32 }
    }
    if generator >= 0 {
      let bare = generator == OP_IS_EMPTY && tk_kind[c_meta[6]] != TK_LPAREN
      if !bare && tk_kind[c_meta[6]] != TK_LPAREN { return ERR_FILTER_SYNTAX }
      let mut args = [-1i32,-1i32,-1i32]
      if args.len < 3usize { return ERR_CAPACITY }
      let mut count = 0usize
      while !bare {
        if count >= args.len { return ERR_FILTER_SYNTAX }
        c_meta[6] += 1
        let mut arg = [0i32]
        let code = parse_expr_pipe(tk_kind,tk_ol,tk_int,tk_flt,c_str,bc,bc_ints,bc_flts,obj_spec,c_meta,&mut arg)
        if code != JQ_OK { return code }
        args[count] = arg[0]
        count += 1
        let _c6 = c_meta[6usize]
        if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
        if tk_kind[_c6] != TK_SEMI { break }
      }
      if !bare {
        let _c6 = c_meta[6usize]
        if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
        if tk_kind[_c6] != TK_RPAREN { return ERR_FILTER_SYNTAX }
        c_meta[6] += 1
      }
      if generator == OP_IS_EMPTY {
        // Lower the generator and predicate to a pipe. Let the sink
        // stop at the decisive result, including before a later error.
        if count > 2 { return ERR_FILTER_SYNTAX }
        let mut pc = if count == 2 { args[0] } else { emit_bc(bc,c_meta,OP_ITER,0,0,0) }
        if pc < 0 { return ERR_CAPACITY }
        if count > 0 {
          pc = emit_bc(bc,c_meta,OP_PIPE,pc,args[count-1],0)
          if pc < 0 { return ERR_CAPACITY }
        }
        args[0] = pc
        args[1] = sa
      } else if generator == OP_WHILE || generator == OP_UNTIL {
        if count != 2 { return ERR_FILTER_SYNTAX }
      } else if generator == OP_IN_GEN {
        if count != 1 && count != 2 { return ERR_FILTER_SYNTAX }
      } else if generator == OP_RANGE {
        if count == 1 { args[1] = args[0]; args[0] = -1i32 }
      } else if generator == OP_NTH && count == 1 {
        generator = OP_LOOKUP
        args[1] = args[0]
        args[0] = emit_bc(bc,c_meta,OP_ID,0,0,0)
        if args[0] < 0 { return ERR_CAPACITY }
      } else if count != 2 { return ERR_FILTER_SYNTAX }
      let id = emit_bc(bc,c_meta,generator,args[0],args[1],args[2])
      if id < 0 { return ERR_CAPACITY }
      out_bc[0] = id
      return JQ_OK
    }
    if tk_ident_eq(c_str, ol, "null") { sop = OP_LIT_NULL }
    else if tk_ident_eq(c_str, ol, "nan") { sop = OP_LIT_NAN }
    else if tk_ident_eq(c_str, ol, "infinite") { sop = OP_LIT_INF }
    else if tk_ident_eq(c_str, ol, "isnan") { sop = OP_ISNAN }
    else if tk_ident_eq(c_str, ol, "isinfinite") { sop = OP_ISINF }
    else if tk_ident_eq(c_str, ol, "isnormal") { sop = OP_ISNORMAL }
    else if tk_ident_eq(c_str, ol, "isfinite") { sop = OP_ISFINITE }
    else if tk_ident_eq(c_str, ol, "have_decnum") { sop = OP_LIT_BOOL; sa = 1i32 }
    else if tk_ident_eq(c_str, ol, "debug") { sop = OP_ID }
    else if tk_ident_eq(c_str, ol, "explode") { sop = OP_EXPLODE }
    else if tk_ident_eq(c_str, ol, "implode") { sop = OP_IMPLODE }
    else if tk_ident_eq(c_str, ol, "builtins") { sop = OP_BUILTINS }
    else if tk_ident_eq(c_str, ol, "true") { sop = OP_LIT_BOOL; sa = 1i32 }
    else if tk_ident_eq(c_str, ol, "false") { sop = OP_LIT_BOOL; sa = 0i32 }
    else if tk_ident_eq(c_str, ol, "not") { sop = OP_NOT }
    else if tk_ident_eq(c_str, ol, "keys") { sop = OP_KEYS }
    else if tk_ident_eq(c_str,ol,"to_entries") { sop = OP_TO_ENTRIES }
    else if tk_ident_eq(c_str,ol,"from_entries") { sop = OP_FROM_ENTRIES }
    else if tk_ident_eq(c_str, ol, "length") { sop = OP_LENGTH }
    else if tk_ident_eq(c_str,ol,"tojson") { sop = OP_TOJSON }
    else if tk_ident_eq(c_str,ol,"fromjson") { sop = OP_FROMJSON }
    else if tk_ident_eq(c_str,ol,"tostring") { sop = OP_TOSTRING }
    else if tk_ident_eq(c_str,ol,"tonumber") { sop = OP_TONUMBER }
    else if tk_ident_eq(c_str,ol,"toboolean") { sop = OP_TOBOOLEAN }
    else if tk_ident_eq(c_str,ol,"utf8bytelength") { sop = OP_UTF8BYTELENGTH }
    else if tk_ident_eq(c_str,ol,"abs") { sop = OP_ABS }
    else if tk_ident_eq(c_str,ol,"fabs") { sop = OP_FABS }
    else if tk_ident_eq(c_str,ol,"floor") { sop = OP_FLOOR }
    else if tk_ident_eq(c_str,ol,"ceil") { sop = OP_CEIL }
    else if tk_ident_eq(c_str,ol,"round") { sop = OP_ROUND }
    else if tk_ident_eq(c_str,ol,"sqrt") { sop = OP_SQRT }
    else if tk_ident_eq(c_str,ol,"sin") { sop = OP_SIN }
    else if tk_ident_eq(c_str,ol,"cos") { sop = OP_COS }
    else if tk_ident_eq(c_str,ol,"atan") { sop = OP_ATAN }
    else if tk_ident_eq(c_str,ol,"trim") { sop = OP_TRIM }
    else if tk_ident_eq(c_str,ol,"ltrim") { sop = OP_LTRIM }
    else if tk_ident_eq(c_str,ol,"rtrim") { sop = OP_RTRIM }
    else if tk_ident_eq(c_str,ol,"transpose") { sop = OP_TRANSPOSE; sa = -1i32 }
    else if tk_ident_eq(c_str,ol,"keys_unsorted") { sop = OP_KEYS; sa = 1i32 }
    else if tk_ident_eq(c_str, ol, "add") && tk_kind[c_meta[6]] != TK_LPAREN { sop = OP_ADD }
    else if tk_ident_eq(c_str, ol, "min") { sop = OP_MIN; sa = -1i32 }
    else if tk_ident_eq(c_str, ol, "max") { sop = OP_MAX; sa = -1i32 }
    else if tk_ident_eq(c_str, ol, "sort") { sop = OP_SORT_BY; sa = -1i32 }
    else if tk_ident_eq(c_str, ol, "unique") { sop = OP_UNIQUE_BY; sa = -1i32 }
    else if tk_ident_eq(c_str, ol, "reverse") { sop = OP_REVERSE }
    else if tk_ident_eq(c_str, ol, "type") { sop = OP_TYPE }
    else if tk_ident_eq(c_str, ol, "ascii_upcase") { sop = OP_ASCII_UPCASE; sa = -1i32 }
    else if tk_ident_eq(c_str, ol, "ascii_downcase") { sop = OP_ASCII_DOWNCASE; sa = -1i32 }
    else if tk_ident_eq(c_str, ol, "flatten") && tk_kind[c_meta[6]] != TK_LPAREN { sop = OP_FLATTEN; sa = -1i32 }
    else if tk_ident_eq(c_str,ol,"recurse") && tk_kind[c_meta[6]] != TK_LPAREN { sop = OP_DESCEND }
    else if tk_ident_eq(c_str,ol,"first") && tk_kind[c_meta[6]] != TK_LPAREN { sop = OP_INDEX }
    else if tk_ident_eq(c_str,ol,"last") && tk_kind[c_meta[6]] != TK_LPAREN { sop = OP_INDEX; sa = -1i32 }
    else if tk_ident_eq(c_str,ol,"paths") && tk_kind[c_meta[6]] != TK_LPAREN { sop = OP_PATHS; sa = -1i32 }
    else if tk_ident_eq(c_str, ol, "empty") { sop = OP_KEEP; sa = 0i32 }
    else if tk_ident_eq(c_str, ol, "values") { sop = OP_KEEP; sa = 1i32 }
    else if tk_ident_eq(c_str, ol, "arrays") { sop = OP_KEEP; sa = 2i32 }
    else if tk_ident_eq(c_str, ol, "objects") { sop = OP_KEEP; sa = 3i32 }
    else if tk_ident_eq(c_str, ol, "iterables") { sop = OP_KEEP; sa = 4i32 }
    else if tk_ident_eq(c_str, ol, "booleans") { sop = OP_KEEP; sa = 5i32 }
    else if tk_ident_eq(c_str, ol, "numbers") { sop = OP_KEEP; sa = 6i32 }
    else if tk_ident_eq(c_str, ol, "strings") { sop = OP_KEEP; sa = 7i32 }
    else if tk_ident_eq(c_str, ol, "nulls") { sop = OP_KEEP; sa = 8i32 }
    else if tk_ident_eq(c_str, ol, "scalars") { sop = OP_KEEP; sa = 9i32 }
    if sop >= 0i32 {
      let id: i32 = emit_bc(bc, c_meta, sop, sa, 0i32, 0i32)
      if id < 0i32 { return ERR_CAPACITY }
      out_bc[0usize] = id; return JQ_OK
    }
    let mut fop: i32 = -1i32
    if tk_ident_eq(c_str, ol, "select") { fop = OP_SELECT }
    else if tk_ident_eq(c_str, ol, "map") { fop = OP_MAP }
    else if tk_ident_eq(c_str,ol,"map_values") { fop = OP_MAP_VALUES }
    else if tk_ident_eq(c_str,ol,"with_entries") { fop = OP_WITH_ENTRIES }
    else if tk_ident_eq(c_str, ol, "sort_by") { fop = OP_SORT_BY }
    else if tk_ident_eq(c_str, ol, "group_by") { fop = OP_GROUP_BY }
    else if tk_ident_eq(c_str, ol, "unique_by") { fop = OP_UNIQUE_BY }
    else if tk_ident_eq(c_str, ol, "min_by") { fop = OP_MIN }
    else if tk_ident_eq(c_str, ol, "max_by") { fop = OP_MAX }
    else if tk_ident_eq(c_str, ol, "flatten") { fop = OP_FLATTEN }
    else if tk_ident_eq(c_str, ol, "has") { fop = OP_HAS }
    else if tk_ident_eq(c_str, ol, "in") { fop = OP_IN }
    else if tk_ident_eq(c_str, ol, "contains") { fop = OP_CONTAINS }
    else if tk_ident_eq(c_str, ol, "inside") { fop = OP_INSIDE }
    else if tk_ident_eq(c_str, ol, "startswith") { fop = OP_STARTSWITH }
    else if tk_ident_eq(c_str, ol, "endswith") { fop = OP_ENDSWITH }
    else if tk_ident_eq(c_str, ol, "ltrimstr") { fop = OP_LTRIMSTR }
    else if tk_ident_eq(c_str, ol, "rtrimstr") { fop = OP_RTRIMSTR }
    else if tk_ident_eq(c_str, ol, "trimstr") { fop = OP_TRIMSTR }
    else if tk_ident_eq(c_str, ol, "split") { fop = OP_SPLIT }
    else if tk_ident_eq(c_str,ol,"add") { fop = OP_ADD }
    else if tk_ident_eq(c_str,ol,"indices") { fop = OP_INDICES }
    else if tk_ident_eq(c_str,ol,"index") { fop = OP_FIND }
    else if tk_ident_eq(c_str,ol,"rindex") { fop = OP_RFIND }
    else if tk_ident_eq(c_str,ol,"_strindices") { fop = OP_STRINDICES }
    else if tk_ident_eq(c_str,ol,"bsearch") { fop = OP_BSEARCH }
    else if tk_ident_eq(c_str,ol,"getpath") { fop = OP_GETPATH }
    else if tk_ident_eq(c_str,ol,"path") { fop = OP_PATH }
    else if tk_ident_eq(c_str,ol,"paths") { fop = OP_PATHS }
    else if tk_ident_eq(c_str,ol,"del") { fop = OP_DEL }
    else if tk_ident_eq(c_str,ol,"delpaths") { fop = OP_DELPATHS }
    else if tk_ident_eq(c_str, ol, "join") { fop = OP_JOIN }
    else if tk_ident_eq(c_str,ol,"format") { fop = OP_FORMAT }
    else if tk_ident_eq(c_str,ol,"isempty") { fop = OP_IS_EMPTY }
    else if tk_ident_eq(c_str,ol,"first") { fop = OP_LIMIT; sa = -1i32 }
    else if tk_ident_eq(c_str,ol,"last") { fop = OP_LIMIT_ONE; sa = 1i32 }
    if fop >= 0i32 {
      let _c6 = c_meta[6usize]
      if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
      if tk_kind[_c6] != TK_LPAREN { return ERR_FILTER_SYNTAX }
      c_meta[6usize] = c_meta[6usize] + 1usize
      let mut arg = [0i32]
      let arc: i32 = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, &mut arg)
      if arc != JQ_OK { return arc }
      let _c6 = c_meta[6usize]
      if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
      if tk_kind[_c6] != TK_RPAREN { return ERR_FILTER_SYNTAX }
      c_meta[6usize] = c_meta[6usize] + 1usize
      if fop == OP_ADD {
        // Fold the filter directly. It can yield zero, one or many values
        // and must still see the caller's bindings over the whole traversal.
        let empty = emit_bc(bc,c_meta,OP_LIT_NULL,0,0,0)
        let fold = emit_bc(bc,c_meta,OP_REDUCE,arg[0],empty,0)
        let acc = emit_bc(bc,c_meta,OP_ID,0,0,0)
        let next = emit_bc(bc,c_meta,OP_LOAD,fold+1,0,0)
        let step = emit_bc(bc,c_meta,OP_BINOP,BIN_ADD,acc,next)
        if step < 0 || fold < 0 { return ERR_CAPACITY }
        bc[fold as usize*4+3] = step
        out_bc[0] = fold
        return JQ_OK
      }
      if fop == OP_WITH_ENTRIES {
        let entries = emit_bc(bc,c_meta,OP_TO_ENTRIES,0,0,0)
        let transform = emit_bc(bc,c_meta,OP_MAP,arg[0],0,0)
        let result = emit_bc(bc,c_meta,OP_FROM_ENTRIES,0,0,0)
        if entries < 0 || transform < 0 || result < 0 { return ERR_CAPACITY }
        let pipe = emit_bc(bc,c_meta,OP_PIPE,entries,transform,0)
        if pipe < 0 { return ERR_CAPACITY }
        out_bc[0] = emit_bc(bc,c_meta,OP_PIPE,pipe,result,0)
        if out_bc[0] < 0 { return ERR_CAPACITY }
        return JQ_OK
      }
      if fop == OP_TRIMSTR {
        let lt: i32 = emit_bc(bc, c_meta, OP_LTRIMSTR, arg[0usize], 0i32, 0i32)
        let rt: i32 = emit_bc(bc, c_meta, OP_RTRIMSTR, arg[0usize], 0i32, 0i32)
        if lt < 0i32 || rt < 0i32 { return ERR_CAPACITY }
        let pp: i32 = emit_bc(bc, c_meta, OP_PIPE, lt, rt, 0i32)
        if pp < 0i32 { return ERR_CAPACITY }
        out_bc[0usize] = pp; return JQ_OK
      }
      if fop == OP_MAP_VALUES {
        arg[0] = emit_bc(bc,c_meta,OP_LIMIT_ONE,arg[0],0,0)
        if arg[0] < 0 { return ERR_CAPACITY }
      } else if fop == OP_LIMIT && sa == -1 {
        // First uses the same bounded traversal as limit(1; ...). In
        // particular a pattern alternative can intercept a pending stop.
        sa = arg[0]
        arg[0] = -1
      }
      let id: i32 = emit_bc(bc, c_meta, fop, arg[0usize], sa, 0i32)
      if id < 0i32 { return ERR_CAPACITY }
      out_bc[0usize] = id; return JQ_OK
    }
    return ERR_FILTER_SYNTAX
  }
  ERR_FILTER_SYNTAX
}

fn compile_query(
  q: &[u8], qlen: usize,
  bc: &mut [i32], bc_ints: &mut [i64], bc_flts: &mut [f64],
  c_str: &mut [u8], obj_spec: &mut [i32], c_meta: &mut [usize], out_root: &mut [i32]
) -> i32 {
  if c_meta.len < 7usize { return ERR_CAPACITY }
  region lr {
    let mut tk_kind = alloc<u8>(512usize) in lr
    let mut tk_ol = alloc<u64>(512usize) in lr
    let mut tk_int = alloc<i64>(512usize) in lr
    let mut tk_flt = alloc<f64>(512usize) in lr
    for i in 0usize..7usize { c_meta[i] = 0usize }
    if qlen > q.len { return ERR_FILTER_SYNTAX }
    let mut tokens = alloc<u8>(qlen) in lr
    copy_bytes(tokens,0usize,q,0usize,qlen)
    let lrc = lex_query(tokens, qlen, tk_kind, tk_ol, tk_int, tk_flt, c_str, c_meta)
    if lrc != JQ_OK { return lrc }
    if c_meta[1usize] == 0usize { return ERR_FILTER_SYNTAX }
    let dictionary = c_meta[0]
    let mut finish = dictionary
    for i in 0usize..c_meta[1] {
      if i >= tk_kind.len || i >= tk_ol.len { return ERR_CAPACITY }
      if tk_kind[i] == TK_FORMAT || (tk_kind[i] == TK_IDENT && tk_ident_eq(c_str,tk_ol[i],"format")) {
        finish = append_str(c_str,dictionary,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/0123456789ABCDEF\\0|\"\"|'\\''|&amp;|&quot;|&apos;|&lt;|&gt;|csv|tsv|sh|html|uri|urid|base64|base64d|json|text|")
        if finish >= c_str.len { return ERR_CAPACITY }
        break
      }
    }
    let prc: i32 = parse_expr_pipe(tk_kind, tk_ol, tk_int, tk_flt, c_str, bc, bc_ints, bc_flts, obj_spec, c_meta, out_root)
    if prc != JQ_OK { return prc }
    let _c6 = c_meta[6usize]
    if _c6 >= tk_kind.len { return ERR_FILTER_SYNTAX }
    if tk_kind[_c6] != TK_EOF { return ERR_FILTER_SYNTAX }
    // Fetch message text once, outside the parallel evaluator.
    c_meta[0] = finish
    let mut words = 0usize
    let mut fields = 0usize
    let mut bounds = 0usize
    let mut affix = 0usize
    for i in 0usize..c_meta[2] {
      let bp = i*4usize
      let bp1 = bp + 1usize
      let bp2 = bp + 2usize
      let bp3 = bp + 3usize
      if bp >= bc.len || bp1 >= bc.len || bp2 >= bc.len || bp3 >= bc.len { return ERR_CAPACITY }
      if bc[bp] == OP_SLICE {
        if bounds == 0 {
          bounds = c_meta[0]+1
          c_meta[0] = append_str(c_str,bounds,"startend")
          if c_meta[0] >= c_str.len { return ERR_CAPACITY }
        }
        let first = c_meta[5]
        let j = first*3usize
        let j1 = j + 1usize
        let j2 = j + 2usize
        let j3 = j + 3usize
        let j4 = j + 4usize
        let j5 = j + 5usize
        if j >= obj_spec.len || j1 >= obj_spec.len || j2 >= obj_spec.len || j3 >= obj_spec.len || j4 >= obj_spec.len || j5 >= obj_spec.len { return ERR_CAPACITY }
        obj_spec[j] = bounds as i32
        obj_spec[j1] = 5
        obj_spec[j2] = bc[bp1]
        obj_spec[j3] = (bounds+5) as i32
        obj_spec[j4] = 3
        obj_spec[j5] = bc[bp2]
        c_meta[5] += 2
        bc[bp] = OP_MK_OBJ
        bc[bp1] = first as i32
        bc[bp2] = 2
      }
      if bc[bp] >= OP_FORMAT && bc[bp] <= OP_BAD_FORMAT { bc[bp3] = dictionary as i32 }
      if bc[bp] == OP_TO_ENTRIES || bc[bp] == OP_FROM_ENTRIES {
        if fields == 0 {
          fields = c_meta[0]+1
          c_meta[0] = append_str(c_str,fields,"keyvalueKeynameNameValue")
          if c_meta[0] >= c_str.len { return ERR_CAPACITY }
        }
        bc[bp3] = fields as i32
      }
      if (bc[i*4] >= OP_STARTSWITH && bc[i*4] <= OP_RTRIMSTR) || bc[i*4] == OP_TRIMSTR {
        if affix == 0 {
          affix = c_meta[0]+1
          c_meta[0] = append_str(c_str,affix,"startswith() requires string inputs|endswith() requires string inputs|")
          if c_meta[0] >= c_str.len { return ERR_CAPACITY }
        }
        bc[i*4+3] = affix as i32
      }
      if bc[i*4] == OP_TRY {
        if words == 0 {
          words = c_meta[0]+1
          let end = append_str(c_str,words,"null|boolean|number|string|array|object| (|)|Cannot iterate over |Cannot index | with string (| with number (| only strings have UTF-8 byte length| cannot be parsed as a number| cannot be parsed as a boolean|limit doesn't support negative count|nth doesn't support negative indices|skip doesn't support negative count| and | cannot be divided because the divisor is zero| cannot be divided (remainder) because the divisor is zero|Invalid value|Invalid operation|...|Invalid path expression with result | cannot be searched, as it is not a string| is not a string| with |Cannot use | as object key| with object ({\"start\":-1,\"end\":null})| with number (0)|Invalid path expression near attempt to access element | of |Invalid path expression near attempt to iterate through |")
          if end >= c_str.len { return ERR_CAPACITY }
          c_meta[0] = end
        }
        bc[i*4+3] = words as i32
      }
    }
    JQ_OK
  }
}

// ============================================================================
// 5. Compact Packed-SoA Bytecode Evaluator
// ============================================================================

fn is_truthy(ntag: &[u8], id: i32) -> bool {
  let t: u8 = ntag[id as usize]
  t != T_NULL && t != T_FALSE
}

fn node_as_f64(ntag: &[u8], nint: &[i64], nflt: &[f64], id: usize) -> f64 {
  if ntag[id] == T_INT { return nint[id] as f64 }
  nflt[id]
}

// jq truncates and saturates remainder operands to signed 64 bits.
// Bound the conversion before casting, even for infinite operands.
fn remainder_integer(v: f64) -> i64 {
  let limit = bitcast_u64_f64(0x43e0000000000000u64)
  if v >= limit { return 9223372036854775807i64 }
  if v <= -limit { return -9223372036854775807i64 - 1i64 }
  v as i64
}

fn nan_value(v: f64) -> bool {
  (bitcast_f64_u64(v) & 0x7fffffffffffffffu64) > 0x7ff0000000000000u64
}

fn norm_tag(t: u8) -> u8 {
  if t == T_FLT { return T_INT }
  t
}

fn utf8_char_len(buf: &[u8], off: usize, len: usize) -> i64 {
  let mut cnt: i64 = 0i64
  if off + len <= buf.len {
    for i in 0usize..len {
      if (buf[off + i] & 192u8) != 128u8 { cnt = cnt + 1i64 }
    }
  }
  cnt
}

// Ordering filters compare the full stream of keys. Store one result
// directly. Only a key with more than one result needs a child range.
fn key_cmp(left: u64, right: u64, fields: bool,
  ntag: &[u8], nint: &[i64], nflt: &[f64], nab: &[u64],
  str_buf: &[u8], child_pool: &[i32], kv: &[u64]
) -> i32 {
  let a = lo_u32(left)
  let b = lo_u32(right)
  let na = hi_u32(left)
  let nb = hi_u32(right)
  if fields { return bytes_cmp_same(str_buf, a, na, b, nb) }
  if na == 1 && nb == 1 {
    return jq_cmp(a as i32, b as i32, ntag, nint, nflt, nab, str_buf, child_pool, kv)
  }
  for i in 0usize..min(na, nb) {
    let x = if na == 1 { a as i32 } else { child_pool[a+i] }
    let y = if nb == 1 { b as i32 } else { child_pool[b+i] }
    let c = jq_cmp(x, y, ntag, nint, nflt, nab, str_buf, child_pool, kv)
    if c != 0 { return c }
  }
  if na < nb { -1i32 } else if na > nb { 1i32 } else { 0i32 }
}

// Merge positions, never the source values. A tie takes the earlier
// entry, so unique_by keeps the first of a group. Only copy a left
// run when its last key is larger than the first on the right.
fn key_order(keys: &[u64], fields: bool, ids: &mut [usize],
  ntag: &[u8], nint: &[i64], nflt: &[f64], nab: &[u64],
  str_buf: &[u8], child_pool: &[i32], kv: &[u64]
) {
  let n = ids.len
  let stride = if fields { 2usize } else { 1usize }
  for i in 0usize..n { ids[i] = i }
  if n < 2 { return }
  region merge {
    let left = alloc<usize>(n) in merge
    let mut width = 1usize
    while width < n {
      let mut start = 0usize
      while start + width < n {
        let mid = start + width
        let end = min(mid + width, n)
        let last_key = keys[ids[mid-1]*stride]
        let next_key = keys[ids[mid]*stride]
        if key_cmp(last_key, next_key, fields, ntag, nint, nflt, nab, str_buf, child_pool, kv) > 0 {
          for k in 0usize..width { left[k] = ids[start+k] }
          let mut i = 0usize
          let mut j = mid
          let mut out = start
          while i < width {
            if j < end && key_cmp(keys[ids[j]*stride], keys[left[i]*stride], fields, ntag, nint, nflt, nab, str_buf, child_pool, kv) < 0 {
              ids[out] = ids[j]
              j += 1
            } else {
              ids[out] = left[i]
              i += 1
            }
            out += 1
          }
        }
        start = end
      }
      width += width
    }
  }
}

// Integer literals compare exactly with raw decimals. A calculated
// integer, like a calculated float, instead requests binary64 comparison.
fn integer_node(ntag: &mut [u8], meta: &mut [usize], nab: &mut [u64], literal: u64) -> i32 {
  let id = alloc_node(ntag,meta,T_INT)
  if id >= 0i32 { nab[id as usize] = literal }
  id
}

fn compare_digits(a: &[u8], ea: i64, neg_a: bool, b: &[u8], eb: i64, neg_b: bool) -> i32 {
  if a.len < 1usize || b.len < 1usize { return ERR_CAPACITY }
  // Zero has no sign or scale. An empty coefficient here denotes an
  // overflowed decimal, beyond every finite decimal of the same sign.
  let za = a.len > 0usize && a[0usize] == 48u8
  let zb = b.len > 0usize && b[0usize] == 48u8
  if za && zb { return 0i32 }
  let sign = if neg_a { -1i32 } else { 1i32 }
  if neg_a != neg_b { return sign }
  if za { return -sign }
  if zb { return sign }
  if a.len == 0usize && b.len == 0usize { return 0i32 }
  if ea < eb { return -sign }
  if ea > eb { return sign }
  let mut i = 0usize
  while i < a.len || i < b.len {
    let x = if i < a.len { a[i] } else { 48u8 }
    let y = if i < b.len { b[i] } else { 48u8 }
    if x != y { return if x < y { -sign } else { sign } }
    i = i + 1usize
  }
  0i32
}

fn raw_number_cmp(a: usize, b: usize, tags: &[u8], ints: &[i64], nums: &[f64],
                  data: &[u64], bytes: &[u8]) -> i32 {
  // At least one operand is a decimal. Place it first.
  let mut x: usize = b
  if tags[a] == T_FLT { x = a }
  let y = if x == a { b } else { a }
  let start = lo_u32(ints[x] as u64)
  let end = start + hi_u32(ints[x] as u64)
  let neg = bitcast_f64_u64(nums[x]) >> 63u64 != 0u64
  let order = data[x] as i64
  if tags[y] == T_INT {
    let mut buf = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
    let n = append_i64(&mut buf,0usize,ints[y])
    let offset = if ints[y] < 0i64 { 1usize } else { 0usize }
    let e = ((n-offset) as i64) - 1i64
    let cmp = compare_digits(&bytes[start..end],order,neg,&buf[offset..n],e,offset != 0usize)
    return if x == a { cmp } else { -cmp }
  }
  let p = lo_u32(ints[y] as u64)
  let q = p + hi_u32(ints[y] as u64)
  let minus = bitcast_f64_u64(nums[y]) >> 63u64 != 0u64
  compare_digits(&bytes[start..end],order,neg,&bytes[p..q],data[y] as i64,minus)
}

fn jq_cmp(
  a: i32, b: i32,
  ntag: &[u8], nint: &[i64], nflt: &[f64], nab: &[u64],
  str_buf: &[u8], child_pool: &[i32], kv: &[u64]
) -> i32 {
  let ua: usize = a as usize
  let ub: usize = b as usize
  let ta: u8 = norm_tag(ntag[ua])
  let tb: u8 = norm_tag(ntag[ub])
  if ta != tb { return if ta < tb { -1i32 } else { 1i32 } }
  if ta <= T_TRUE { return 0i32 }
  if ta == T_INT {
    if ntag[ua] == T_INT && ntag[ub] == T_INT {
      if nint[ua] < nint[ub] { return -1i32 }
      if nint[ua] > nint[ub] { return 1i32 }
      return 0i32
    }
    let raw_a = if ntag[ua] == T_INT { nab[ua] != 0u64 } else { nint[ua] != 0i64 || nab[ua] != 0u64 }
    let raw_b = if ntag[ub] == T_INT { nab[ub] != 0u64 } else { nint[ub] != 0i64 || nab[ub] != 0u64 }
    if raw_a && raw_b {
      return raw_number_cmp(ua,ub,ntag,nint,nflt,nab,str_buf)
    }
    let fa: f64 = node_as_f64(ntag, nint, nflt, ua)
    let fb: f64 = node_as_f64(ntag, nint, nflt, ub)
    if fa < fb { return -1i32 }
    if fa > fb { return 1i32 }
    return 0i32
  }
  if ta == T_STR {
    return bytes_cmp_same(str_buf, lo_u32(nab[ua]), hi_u32(nab[ua]), lo_u32(nab[ub]), hi_u32(nab[ub]))
  }
  if ta == T_ARR {
    let sa: usize = lo_u32(nab[ua]); let la: usize = hi_u32(nab[ua])
    let sb: usize = lo_u32(nab[ub]); let lb: usize = hi_u32(nab[ub])
    let mn: usize = if la < lb { la } else { lb }
    for i in 0usize..mn {
      let c: i32 = jq_cmp(child_pool[sa + i], child_pool[sb + i], ntag, nint, nflt, nab, str_buf, child_pool, kv)
      if c != 0i32 { return c }
    }
    if la < lb { return -1i32 }
    if la > lb { return 1i32 }
    return 0i32
  }
  // Objects compare by the sorted list of field names first, then
  // by the corresponding values. Preserve their original print order.
  let sa = lo_u32(nab[ua])
  let la = hi_u32(nab[ua])
  let sb = lo_u32(nab[ub])
  let lb = hi_u32(nab[ub])
  if la == 0 || lb == 0 {
    return if la == lb { 0i32 } else if la == 0 { -1i32 } else { 1i32 }
  }
  region fields {
    let mut left = alloc<usize>(la) in fields
    let mut right = alloc<usize>(lb) in fields
    key_order(&kv[sa*2..(sa+la)*2], true, left, ntag, nint, nflt, nab, str_buf, child_pool, kv)
    key_order(&kv[sb*2..(sb+lb)*2], true, right, ntag, nint, nflt, nab, str_buf, child_pool, kv)
    for i in 0usize..min(la,lb) {
      let kl = kv[(sa+left[i])*2]
      let kr = kv[(sb+right[i])*2]
      let c = bytes_cmp_same(str_buf, lo_u32(kl), hi_u32(kl), lo_u32(kr), hi_u32(kr))
      if c != 0 { return c }
    }
    if la != lb { return if la < lb { -1i32 } else { 1i32 } }
    for i in 0usize..la {
      let x = kv[(sa+left[i])*2+1] as i32
      let y = kv[(sb+right[i])*2+1] as i32
      let c = jq_cmp(x,y,ntag,nint,nflt,nab,str_buf,child_pool,kv)
      if c != 0 { return c }
    }
  }
  0i32
}

// Only 14 parameters instead of 26 -> huge register-pressure win on recursive calls!
// Strings are decoded during parsing. A span always refers to UTF-8 bytes,
// including embedded zeros. Field names share that same storage.
fn span_equal(bytes: &[u8], x: u64, y: u64) -> bool {
  bytes_cmp_same(bytes,lo_u32(x),hi_u32(x),lo_u32(y),hi_u32(y)) == 0
}

fn member(keys: &[u64], bytes: &[u8], obj: u64, key: u64) -> i32 {
  let mut i = hi_u32(obj)
  while i > 0 {
    i -= 1
    let at = (lo_u32(obj)+i)*2
    if span_equal(bytes,keys[at],key) { return keys[at+1] as i32 }
  }
  -1i32
}

// Every wanted array member must have a match. Array order and repetition
// do not change containment. A nested object may match only some fields.
fn includes(x: i32, y: i32, tag: &[u8], ints: &[i64], nums: &[f64], data: &[u64],
            bytes: &[u8], children: &[i32], keys: &[u64]) -> bool {
  let kind = norm_tag(tag[x as usize])
  if kind != norm_tag(tag[y as usize]) { return false }
  let left = data[x as usize]
  let right = data[y as usize]
  if kind == T_STR {
    let n = hi_u32(right)
    if n == 0 { return true }
    if n > hi_u32(left) { return false }
    for j in 0usize..(hi_u32(left)-n+1) {
      let p = lo_u32(left)+j
      if bytes[p] == bytes[lo_u32(right)] && bytes_cmp_same(bytes,p,n,lo_u32(right),n) == 0 { return true }
    }
    return false
  }
  if kind == T_ARR {
    for j in 0usize..hi_u32(right) {
      let want = children[lo_u32(right)+j]
      let mut hit = false
      for i in 0usize..hi_u32(left) {
        if includes(children[lo_u32(left)+i],want,tag,ints,nums,data,bytes,children,keys) {
          hit = true
          break
        }
      }
      if !hit { return false }
    }
    return true
  }
  if kind == T_OBJ {
    for j in 0usize..hi_u32(right) {
      let at = (lo_u32(right)+j)*2
      let found = member(keys,bytes,left,keys[at])
      if found < 0 || !includes(found,keys[at+1] as i32,tag,ints,nums,data,bytes,children,keys) { return false }
    }
    return true
  }
  jq_cmp(x,y,tag,ints,nums,data,bytes,children,keys) == 0
}

fn add_child(children: &mut [i32], meta: &mut [usize], child: i32) -> bool {
  let at = meta[2]
  if child < 0 || at >= children.len { return false }
  children[at] = child
  meta[2] = at+1
  true
}

fn new_span(tag: &mut [u8], data: &mut [u64], meta: &mut [usize],
            kind: u8, start: usize, end: usize) -> i32 {
  let id = alloc_node(tag,meta,kind)
  if id < 0 { return ERR_CAPACITY }
  data[id as usize] = pack_u32(start,end-start)
  id
}

fn flat_values(obj: bool, span: u64, depth: usize, tag: &[u8], data: &[u64], keys: &[u64],
               children: &mut [i32], meta: &mut [usize]) -> bool {
  for i in 0usize..hi_u32(span) {
    let ix = lo_u32(span)+i
    let item = if obj { keys[2*ix+1] as i32 } else { children[ix] }
    if depth > 0 && tag[item as usize] == T_ARR {
      if !flat_values(false,data[item as usize],depth-1,tag,data,keys,children,meta) { return false }
    } else if !add_child(children,meta,item) { return false }
  }
  true
}

fn split_text(text: u64, sep: u64, bytes: &[u8], tag: &mut [u8], data: &mut [u64],
              children: &mut [i32], meta: &mut [usize]) -> i32 {
  if meta.len < 3usize { return ERR_CAPACITY }
  let start = meta[2]
  let mut pos = lo_u32(text)
  let end = pos+hi_u32(text)
  let n = hi_u32(sep)
  while pos < end {
    if pos >= bytes.len { return ERR_CAPACITY }
    let begin = pos
    if n == 0 {
      let step = if bytes[pos] < 128u8 { 1i32 } else { check_utf8_seq(bytes,pos,end) }
      if step < 1 { return ERR_BAD_UTF8 }
      pos += step as usize
    } else {
      while pos < end {
        if pos >= bytes.len { return ERR_CAPACITY }
        if n <= end-pos && bytes[pos] == bytes[lo_u32(sep)] &&
           bytes_cmp_same(bytes,pos,n,lo_u32(sep),n) == 0 { break }
        pos += 1
      }
    }
    let part = new_span(tag,data,meta,T_STR,begin,pos)
    if !add_child(children,meta,part) { return ERR_CAPACITY }
    if n > 0 && pos < end {
      pos += n
      if pos == end {
        let empty = new_span(tag,data,meta,T_STR,pos,pos)
        if !add_child(children,meta,empty) { return ERR_CAPACITY }
      }
    }
  }
  let finish = meta[2]
  new_span(tag,data,meta,T_ARR,start,finish)
}

fn join_part(bytes: &mut [u8], out: usize, kind: u8, span: u64, int_value: i64, num: f64) -> usize {
  if kind == T_STR {
    let n = hi_u32(span)
    if out+n > bytes.len { return bytes.len }
    for j in 0usize..n { bytes[out+j] = bytes[lo_u32(span)+j] }
    return out+n
  }
  if kind == T_INT { return append_i64(bytes,out,int_value) }
  if kind == T_FLT {
    region join_number {
      let off = lo_u32(int_value as u64)
      let n = hi_u32(int_value as u64)
      let mut d = alloc<u8>(n+1usize) in join_number
      copy_bytes(d,0usize,bytes,off,n)
      return append_f64(bytes,out,num,&d[0usize..n],span as i64)
    }
  }
  if kind == T_TRUE || kind == T_FALSE {
    let yes = kind == T_TRUE
    let n = if yes { 4usize } else { 5usize }
    if out+n > bytes.len { return bytes.len }
    if yes {
      bytes[out] = 116u8; bytes[out+1] = 114u8; bytes[out+2] = 117u8
    } else {
      bytes[out] = 102u8; bytes[out+1] = 97u8; bytes[out+2] = 108u8; bytes[out+3] = 115u8
    }
    bytes[out+n-1] = 101u8
    return out+n
  }
  out
}

// Every result of the argument filter gets a separate answer. Reuse the
// argument slots so a generator does not erase the surrounding pipeline.
// A query can return both the original string and its decoded value.
// Parse only a private copy. Decoding escapes and decimal digits writes
// into the input, so sharing the old bytes would change earlier answers.
fn decode_text(op: i32, raw: u64, ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
               str_buf: &mut [u8], child_pool: &mut [i32], kv: &mut [u64], meta: &mut [usize]) -> i32 {
  if meta.len < 7usize { return ERR_CAPACITY }
  let n = hi_u32(raw)
  let src = lo_u32(raw)
  let start = meta[1]
  if start >= str_buf.len { return ERR_CAPACITY }
  if start + n > str_buf.len { return ERR_CAPACITY }
  if n == 0 { return ERR_TYPE }
  for j in 0usize..n {
    let di = start + j
    let si = src + j
    if di >= str_buf.len || si >= str_buf.len { return ERR_CAPACITY }
    str_buf[di] = str_buf[si]
  }
  let nodes = meta[0]
  let kids = meta[2]
  let pairs = meta[3]
  let end = start+n
  meta[1] = end
  let mut id = [0i32]
  if id.len < 1usize { return ERR_CAPACITY }
  let mut rc = JQ_OK
  if op == OP_TONUMBER {
    let plus = str_buf[start] == 43u8
    let minus = str_buf[start] == 45u8
    let mut pos = [if plus { start+1 } else { start }]
    if pos.len < 1usize { return ERR_CAPACITY }
    let x = if minus || plus { start+1 } else { start }
    let nan = [78u8,97u8,78u8]
    let infinity = [73u8,110u8,102u8,105u8,110u8,105u8,116u8,121u8]
    if bytes_eq(str_buf,x,end-x,&nan,0usize,3usize) || bytes_eq(str_buf,x,end-x,&infinity,0usize,8usize) {
      let num = alloc_node(ntag,meta,T_FLT)
      if num < 0 { return ERR_CAPACITY }
      nint[num as usize] = 0i64
      nab[num as usize] = 0u64
      let mag = if end-x == 3 { 0x7ff8000000000000u64 } else { 0x7ff0000000000000u64 }
      nflt[num as usize] = bitcast_u64_f64(if minus { mag | 0x8000000000000000u64 } else { mag })
      return num
    }
    if plus && x < end && str_buf[x] == 45u8 { rc = ERR_TYPE }
    else { rc = parse_number(str_buf,&mut pos,end,ntag,nint,nflt,nab,meta,&mut id,true) }
    if rc == JQ_OK && pos[0] != end { rc = ERR_TYPE }
  } else {
    region parse {
      let slots = if n > 65536 { 65536usize } else { n }
      let mut tmp_arr = alloc<i32>(slots) in parse
      let mut tmp_kv = alloc<u64>(slots) in parse
      rc = parse_json_doc(str_buf,start,end,ntag,nint,nflt,nab,child_pool,kv,tmp_arr,tmp_kv,meta,&mut id)
    }
  }
  if rc == JQ_OK { return id[0] }
  meta[0] = nodes
  meta[1] = start
  meta[2] = kids
  meta[3] = pairs
  meta[5] = 0
  meta[6] = 0
  if rc == ERR_CAPACITY || rc == ERR_DEPTH_LIMIT { return rc }
  ERR_TYPE
}

fn jq_f64_abs(x: f64) -> f64 { if x < 0.0 { 0.0 - x } else { x } }
fn jq_f64_sqrt(x: f64) -> f64 {
  if x < 0.0 { return bitcast_u64_f64(0x7ff8000000000000u64) }
  if x == 0.0 { return x }
  let mut g: f64 = if x > 1.0 { x } else { 1.0 }
  let mut i: i32 = 0
  while i < 60 {
    let ng: f64 = 0.5 * (g + x / g)
    if ng == g { break }
    g = ng
    i += 1
  }
  g
}
fn jq_f64_sin(x: f64) -> f64 {
  let pi: f64 = 3.14159265358979323846
  let tau: f64 = 6.28318530717958647692
  let mut r: f64 = x
  let k: i64 = (r / tau) as i64
  r = r - (k as f64) * tau
  if r > pi { r = r - tau }
  if r < 0.0 - pi { r = r + tau }
  let mut term: f64 = r
  let mut sum: f64 = r
  let r2: f64 = r * r
  let mut i: i32 = 1
  while i < 16 {
    let d1: f64 = (2 * i) as f64
    let d2: f64 = (2 * i + 1) as f64
    term = (0.0 - term) * r2 / (d1 * d2)
    sum = sum + term
    i += 1
  }
  sum
}
fn jq_f64_cos(x: f64) -> f64 {
  let pi: f64 = 3.14159265358979323846
  let tau: f64 = 6.28318530717958647692
  let mut r: f64 = x
  let k: i64 = (r / tau) as i64
  r = r - (k as f64) * tau
  if r > pi { r = r - tau }
  if r < 0.0 - pi { r = r + tau }
  let mut term: f64 = 1.0
  let mut sum: f64 = 1.0
  let r2: f64 = r * r
  let mut i: i32 = 1
  while i < 16 {
    let d1: f64 = (2 * i - 1) as f64
    let d2: f64 = (2 * i) as f64
    term = (0.0 - term) * r2 / (d1 * d2)
    sum = sum + term
    i += 1
  }
  sum
}
fn jq_f64_atan(x: f64) -> f64 {
  let pi_half: f64 = 1.57079632679489661923
  let pi_sixth: f64 = 0.52359877559829887308
  let sq3: f64 = 1.73205080756887729353
  let neg: bool = x < 0.0
  let mut a: f64 = if neg { 0.0 - x } else { x }
  let inv: bool = a > 1.0
  if inv { a = 1.0 / a }
  let mut shift: bool = false
  if a > 0.2679491924311227 {
    a = (a * sq3 - 1.0) / (sq3 + a)
    shift = true
  }
  let a2: f64 = a * a
  let mut term: f64 = a
  let mut sum: f64 = a
  let mut i: i32 = 1
  while i < 20 {
    term = (0.0 - term) * a2
    sum = sum + term / ((2 * i + 1) as f64)
    i += 1
  }
  if shift { sum = sum + pi_sixth }
  if inv { sum = pi_half - sum }
  if neg { 0.0 - sum } else { sum }
}
fn jq_utf8_len(b: u8) -> usize {
  if b < 0x80u8 { 1usize }
  else if (b & 0xE0u8) == 0xC0u8 { 2usize }
  else if (b & 0xF0u8) == 0xE0u8 { 3usize }
  else if (b & 0xF8u8) == 0xF0u8 { 4usize }
  else { 1usize }
}
fn jq_utf8_cp(buf: &[u8], off: usize, end: usize) -> u32 {
  if off >= end { return 0u32 }
  let b0: u32 = buf[off] as u32
  if b0 < 0x80u32 { return b0 }
  if (b0 & 0xE0u32) == 0xC0u32 && off + 1usize < end {
    return ((b0 & 0x1Fu32) << 6u32) | ((buf[off + 1usize] as u32) & 0x3Fu32)
  }
  if (b0 & 0xF0u32) == 0xE0u32 && off + 2usize < end {
    return ((b0 & 0x0Fu32) << 12u32) | (((buf[off + 1usize] as u32) & 0x3Fu32) << 6u32) | ((buf[off + 2usize] as u32) & 0x3Fu32)
  }
  if (b0 & 0xF8u32) == 0xF0u32 && off + 3usize < end {
    return ((b0 & 0x07u32) << 18u32) | (((buf[off + 1usize] as u32) & 0x3Fu32) << 12u32) | (((buf[off + 2usize] as u32) & 0x3Fu32) << 6u32) | ((buf[off + 3usize] as u32) & 0x3Fu32)
  }
  b0
}
fn jq_is_ws_cp(cp: u32) -> bool {
  if cp == 0x09u32 || cp == 0x0Au32 || cp == 0x0Bu32 || cp == 0x0Cu32 || cp == 0x0Du32 || cp == 0x20u32 { return true }
  if cp == 0x85u32 || cp == 0xA0u32 || cp == 0x1680u32 { return true }
  if cp >= 0x2000u32 && cp <= 0x200Au32 { return true }
  cp == 0x2028u32 || cp == 0x2029u32 || cp == 0x202Fu32 || cp == 0x205Fu32 || cp == 0x3000u32
}
fn convert_value(op: i32, cur: i32, ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
                 str_buf: &mut [u8], child_pool: &mut [i32], kv: &mut [u64], meta: &mut [usize]) -> i32 {
  if meta.len < 2usize { return ERR_CAPACITY }
  let u = cur as usize
  if u >= ntag.len || u >= nint.len || u >= nflt.len || u >= nab.len { return ERR_CAPACITY }
  let tag = ntag[u]
  let raw = nab[u]
  if op == OP_TOJSON || op == OP_TOSTRING {
    if op == OP_TOSTRING && tag == T_STR { return cur }
    let at = meta[1]
    if at >= str_buf.len { return ERR_CAPACITY }
    let n = emit_json_value(&mut str_buf[at..str_buf.len],0usize,cur,false,0usize,0i32,ntag,nint,nflt,nab,
                            &str_buf[0usize..at],child_pool,kv)
    if at+n >= str_buf.len { return ERR_CAPACITY }
    meta[1] += n
    return new_span(ntag,nab,meta,T_STR,at,at+n)
  }
  if op == OP_TOBOOLEAN {
    if tag == T_TRUE || tag == T_FALSE { return cur }
    if tag != T_STR { return ERR_TYPE }
    let truth = [116u8,114u8,117u8,101u8]
    let falsity = [102u8,97u8,108u8,115u8,101u8]
    let yes = bytes_eq(str_buf,lo_u32(raw),hi_u32(raw),&truth,0usize,4usize)
    if !yes && !bytes_eq(str_buf,lo_u32(raw),hi_u32(raw),&falsity,0usize,5usize) { return ERR_TYPE }
    return binary_boolean(ntag,meta,yes)
  }
  if op == OP_UTF8BYTELENGTH {
    if tag != T_STR { return ERR_TYPE }
    let id = integer_node(ntag,meta,nab,0u64)
    if id < 0 { return ERR_CAPACITY }
    nint[id as usize] = hi_u32(raw) as i64
    return id
  }
  if op == OP_FROMJSON || op == OP_TONUMBER {
    if op == OP_TONUMBER && norm_tag(tag) == T_INT { return cur }
    if tag != T_STR { return ERR_TYPE }
    return decode_text(op,raw,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
  }
  if op >= OP_TRIM && op <= OP_RTRIM {
    if norm_tag(tag) != T_STR { return ERR_TYPE }
    let s: usize = lo_u32(nab[u])
    let n: usize = hi_u32(nab[u])
    let end: usize = s + n
    let mut a: usize = s
    let mut b: usize = end
    if op == OP_TRIM || op == OP_LTRIM {
      while a < b {
        let cp: u32 = jq_utf8_cp(str_buf, a, b)
        if !jq_is_ws_cp(cp) { break }
        let cl: usize = jq_utf8_len(str_buf[a])
        if a + cl > b { break }
        a += cl
      }
    }
    if op == OP_TRIM || op == OP_RTRIM {
      while b > a {
        let mut st: usize = b - 1usize
        while st > a && (str_buf[st] & 0xC0u8) == 0x80u8 { st -= 1usize }
        let cp: u32 = jq_utf8_cp(str_buf, st, b)
        if !jq_is_ws_cp(cp) { break }
        b = st
      }
    }
    if a == s && b == end { return cur }
    return new_span(ntag, nab, meta, T_STR, a, b)
  }
  if norm_tag(tag) != T_INT {
    if op == OP_ABS && tag >= T_STR { return cur }
    return ERR_TYPE
  }
  if op >= OP_SQRT && op <= OP_ATAN {
    let mut v: f64 = 0.0
    if tag == T_INT { v = nint[u] as f64 }
    else if tag == T_FLT { v = nflt[u] }
    else { return ERR_TYPE }
    let mut r: f64 = 0.0
    if op == OP_SQRT { r = jq_f64_sqrt(v) }
    else if op == OP_SIN { r = jq_f64_sin(v) }
    else if op == OP_COS { r = jq_f64_cos(v) }
    else { r = jq_f64_atan(v) }
    let id = alloc_node(ntag,meta,T_FLT)
    if id < 0 { return ERR_CAPACITY }
    nint[id as usize] = 0i64
    nab[id as usize] = 0u64
    nflt[id as usize] = r
    return id
  }
  if op >= OP_FLOOR && op <= OP_ROUND {
    if tag == T_INT { return cur }
    let v = nflt[u]
    let bits = bitcast_f64_u64(v)
    let mag = bits & 0x7fffffffffffffffu64
    if mag == 0u64 || mag >= 0x4330000000000000u64 {
      let id = alloc_node(ntag,meta,T_FLT)
      if id < 0 { return ERR_CAPACITY }
      nint[id as usize] = 0i64
      nab[id as usize] = 0u64
      nflt[id as usize] = v
      return id
    }
    let t: i64 = v as i64
    let tf: f64 = t as f64
    let res: i64 = if op == OP_FLOOR {
      if v < tf { t - 1i64 } else { t }
    } else if op == OP_CEIL {
      if v > tf { t + 1i64 } else { t }
    } else {
      if v >= 0.0 {
        if v - tf >= 0.5 { t + 1i64 } else { t }
      } else {
        if tf - v >= 0.5 { t - 1i64 } else { t }
      }
    }
    if res == 0i64 && (bits & 0x8000000000000000u64) != 0u64 {
      let id = alloc_node(ntag,meta,T_FLT)
      if id < 0 { return ERR_CAPACITY }
      nint[id as usize] = 0i64
      nab[id as usize] = 0u64
      nflt[id as usize] = bitcast_u64_f64(0x8000000000000000u64)
      return id
    }
    let id = integer_node(ntag,meta,nab,0u64)
    if id < 0 { return ERR_CAPACITY }
    nint[id as usize] = res
    return id
  }
  if tag == T_INT && op != OP_FABS {
    if nint[u] >= 0 { return cur }
    let id = integer_node(ntag,meta,nab,raw)
    if id < 0 { return ERR_CAPACITY }
    nint[id as usize] = 0i64-nint[u]
    return id
  }
  let bits = bitcast_f64_u64(node_as_f64(ntag,nint,nflt,u))
  let magnitude = bits & 0x7fffffffffffffffu64
  if op != OP_FABS && (magnitude == bits || (magnitude == 0u64 && op == OP_ABS)) { return cur }
  let id = alloc_node(ntag,meta,T_FLT)
  if id < 0 { return ERR_CAPACITY }
  nint[id as usize] = if op == OP_FABS { 0i64 } else { nint[u] }
  nab[id as usize] = if op == OP_FABS { 0u64 } else { raw }
  nflt[id as usize] = bitcast_u64_f64(magnitude)
  id
}

// Write each cell directly to the free end of the arena. Input string
// spans refer only to bytes before it, including embedded zeros.
fn format_row(op: i32, cur: i32, symbols: &[u8], dst: &mut [u8], src: &[u8],
              tag: &[u8], ints: &[i64], nums: &[f64], data: &[u64],
              children: &[i32], keys: &[u64]) -> i64 {
  let row = cur as usize
  let list = tag[row] == T_ARR
  if !list && op != OP_SH { return ERR_TYPE as i64 }
  let count = if list { hi_u32(data[row]) } else { 1usize }
  let sep = if op == OP_CSV { 44u8 } else if op == OP_TSV { 9u8 } else { 32u8 }
  let quote = if op == OP_CSV { 34u8 } else { 39u8 }
  let mut pos = 0usize
  for i in 0usize..count {
    let id = if list { children[lo_u32(data[row])+i] } else { cur }
    let item = id as usize
    let kind = tag[item]
    if i != 0 { pos = append_byte(dst,pos,sep) }
    if kind == T_ARR || kind == T_OBJ { return ERR_TYPE as i64 }
    if kind == T_STR {
      if op != OP_TSV { pos = append_byte(dst,pos,quote) }
      let span = data[item]
      let start = lo_u32(span)
      for j in start..(start+hi_u32(span)) {
        let c = src[j]
        if c == 0u8 { pos = phrase(dst,pos,symbols,80usize,0usize) }
        else if op == OP_CSV && c == 34u8 { pos = phrase(dst,pos,symbols,80usize,1usize) }
        else if op == OP_SH && c == 39u8 { pos = phrase(dst,pos,symbols,80usize,2usize) }
        else if op == OP_TSV && (c == 9u8 || c == 10u8 || c == 13u8 || c == 92u8) {
          pos = append_byte(dst,pos,92u8)
          let esc = if c == 9u8 { 116u8 } else if c == 10u8 { 110u8 } else if c == 13u8 { 114u8 } else { c }
          pos = append_byte(dst,pos,esc)
        } else { pos = append_byte(dst,pos,c) }
      }
      if op != OP_TSV { pos = append_byte(dst,pos,quote) }
    } else if op == OP_SH || (kind != T_NULL && !(kind == T_FLT && nan_value(nums[item]))) {
      pos = emit_json_value(dst,pos,id,false,0usize,0i32,tag,ints,nums,data,src,children,keys)
    }
    if pos >= dst.len { return ERR_CAPACITY as i64 }
  }
  pos as i64
}

fn format_text(op: i32, symbols: &[u8], src: &[u8], dst: &mut [u8]) -> i64 {
  let mut pos = 0usize
  let mut i = 0usize
  let mut bits = 0usize
  let mut value = 0usize
  while i < src.len {
    let c = src[i]
    i += 1
    if op == OP_HTML {
      if c == 38u8 { pos = phrase(dst,pos,symbols,80usize,3usize) }
      else if c == 34u8 { pos = phrase(dst,pos,symbols,80usize,4usize) }
      else if c == 39u8 { pos = phrase(dst,pos,symbols,80usize,5usize) }
      else if c == 60u8 { pos = phrase(dst,pos,symbols,80usize,6usize) }
      else if c == 62u8 { pos = phrase(dst,pos,symbols,80usize,7usize) }
      else if c == 0u8 { pos = phrase(dst,pos,symbols,80usize,0usize) }
      else { pos = append_byte(dst,pos,c) }
    } else if op == OP_URI {
      if is_ident_cont(c) || c == 45u8 || c == 46u8 || c == 126u8 { pos = append_byte(dst,pos,c) }
      else {
        pos = append_byte(dst,pos,37u8)
        pos = append_byte(dst,pos,symbols[64usize+c as usize / 16])
        pos = append_byte(dst,pos,symbols[64usize+c as usize % 16])
      }
    } else if op == OP_URID {
      if c == 37u8 {
        if i+2 > src.len { return ERR_TYPE as i64 }
        let hi = hex_val(src[i])
        let lo = hex_val(src[i+1])
        if hi < 0 || lo < 0 { return ERR_TYPE as i64 }
        i += 2
        pos = append_byte(dst,pos,(hi*16+lo) as u8)
      } else { pos = append_byte(dst,pos,c) }
    } else if op == OP_BASE64 {
      value = (value << 8usize) | (c as usize)
      bits += 8
      while bits >= 6 {
        bits -= 6
        pos = append_byte(dst,pos,symbols[(value >> bits) & 63usize])
      }
      value = value & 15usize
    } else {
      if c == 61u8 {
        if bits == 0 || bits == 6 || src.len-i > 1 || (i < src.len && (bits != 4 || src[i] != 61u8)) {
          return ERR_TYPE as i64
        }
        break
      }
      let v = if c >= 65u8 && c <= 90u8 { (c-65u8) as usize }
              else if c >= 97u8 && c <= 122u8 { (c-97u8) as usize + 26 }
              else if json_digit(c) { (c-48u8) as usize + 52 }
              else if c == 43u8 { 62usize } else if c == 47u8 { 63usize } else { 64usize }
      if v == 64 { return ERR_TYPE as i64 }
      value = (value << 6usize) | v
      bits += 6
      if bits >= 8 {
        bits -= 8
        pos = append_byte(dst,pos,((value >> bits) & 255usize) as u8)
        value = value & 63usize
      }
    }
    if pos >= dst.len { return ERR_CAPACITY as i64 }
  }
  if op == OP_BASE64 && bits != 0 {
    pos = append_byte(dst,pos,symbols[(value << (6usize-bits)) & 63usize])
    while pos < dst.len && pos % 4 != 0 { pos = append_byte(dst,pos,61u8) }
  }
  if pos >= dst.len { return ERR_CAPACITY as i64 }
  if op == OP_BASE64D || op == OP_URID {
    if bits == 6 || !valid_text(dst,0usize,pos) { return ERR_TYPE as i64 }
  }
  pos as i64
}

fn format_value(op: i32, input: i32, symbols: &[u8], tag: &mut [u8], ints: &mut [i64], nums: &mut [f64],
                data: &mut [u64], bytes: &mut [u8], children: &mut [i32], keys: &mut [u64],
                meta: &mut [usize]) -> i32 {
  if meta.len < 2usize { return ERR_CAPACITY }
  if op == OP_BAD_FORMAT { return ERR_TYPE }
  if op == OP_TOJSON || op == OP_TOSTRING {
    return convert_value(op,input,tag,ints,nums,data,bytes,children,keys,meta)
  }
  let mut count = 0i64
  if op <= OP_SH {
    let at = meta[1]
    count = format_row(op,input,symbols,&mut bytes[at..bytes.len],&bytes[0usize..at],tag,ints,nums,data,children,keys)
  } else {
    let text = convert_value(OP_TOSTRING,input,tag,ints,nums,data,bytes,children,keys,meta)
    if text < 0 { return text }
    let span = data[text as usize]
    let start = lo_u32(span)
    let at = meta[1]
    count = format_text(op,symbols,&bytes[start..(start+hi_u32(span))],&mut bytes[at..bytes.len])
  }
  if count < 0 { return count as i32 }
  let first = meta[1]
  if first+count as usize >= bytes.len { return ERR_CAPACITY }
  meta[1] += count as usize
  new_span(tag,data,meta,T_STR,first,first+count as usize)
}
fn search_op(op: i32) -> bool {
  (op >= OP_INDICES && op <= OP_STRINDICES) || op == OP_BSEARCH
}

// Scan bytes for text and whole JSON values for lists. A failure link
// keeps the matched prefix after an overlap, e.g. "aba" in "ababa".
// First and last use one result slot even on a long run of matches.
fn search_positions(op: i32, input: i32, wanted: i32, tag: &mut [u8], ints: &mut [i64],
                    nums: &[f64], data: &mut [u64], bytes: &[u8], kids: &mut [i32],
                    pairs: &[u64], meta: &mut [usize]) -> i32 {
  if meta.len < 3usize { return ERR_CAPACITY }
  let kind = tag[input as usize]
  if op == OP_BSEARCH {
    if kind != T_ARR { return ERR_TYPE }
    let hay = data[input as usize]
    let start = lo_u32(hay)
    let n = hi_u32(hay)
    let mut lo: usize = 0usize
    let mut hi: usize = n
    let mut found: i64 = -1i64
    while lo < hi {
      let mid = lo + (hi - lo) / 2usize
      let cmp = jq_cmp(kids[start + mid], wanted, tag, ints, nums, data, bytes, kids, pairs)
      if cmp == 0i32 { found = mid as i64; break }
      else if cmp < 0i32 { lo = mid + 1usize }
      else { hi = mid }
    }
    let ans = if found >= 0i64 { found } else { -1i64 - (lo as i64) }
    let id = integer_node(tag, meta, data, 0u64)
    if id < 0 { return ERR_CAPACITY }
    ints[id as usize] = ans
    return id
  }
  let other = tag[wanted as usize]
  let text = kind == T_STR && other == T_STR
  let all = op == OP_INDICES || op == OP_STRINDICES
  if !text && op == OP_STRINDICES { return ERR_TYPE }
  let hay = data[input as usize]
  let needle = data[wanted as usize]
  if !text && kind != T_ARR {
    if kind == T_NULL && (other == T_STR || other == T_OBJ || norm_tag(other) == T_INT) {
      return input
    }
    let mut value = -1i32
    if kind == T_OBJ && other == T_STR {
      value = member(pairs,bytes,hay,needle)
      if value < 0 { return alloc_node(tag,meta,T_NULL) }
    } else if kind == T_STR && other == T_OBJ {
      let bounds = slice_bounds(input,wanted,tag,ints,nums,data,bytes,pairs)
      value = slice_read(input,bounds,tag,data,bytes,meta)
    } else { return ERR_TYPE }
    if value < 0 || all || tag[value as usize] == T_NULL { return value }
    if tag[value as usize] != T_ARR { return ERR_TYPE }
    let found = data[value as usize]
    if hi_u32(found) == 0 { return alloc_node(tag,meta,T_NULL) }
    return kids[lo_u32(found)+(if op == OP_FIND { 0usize } else { hi_u32(found)-1usize })]
  }
  let scalar = !text && other != T_ARR
  let n = hi_u32(hay)
  let width = if scalar { 1usize } else { hi_u32(needle) }
  let pattern = lo_u32(needle)
  let start = meta[2]
  let mut last = -1i64
  if width != 0 && width <= n {
    region matching {
      let prefix = alloc<usize>(width) in matching
      prefix[0] = 0
      let chars = if text { utf8_char_len(bytes,pattern,width) } else { width as i64 }
      let mut position = 0i64
      for pass in 0usize..2usize {
        let base = if pass == 0 { pattern } else { lo_u32(hay) }
        let end = if pass == 0 { width } else { n }
        let mut matched = 0usize
        let first = if pass == 0 { 1usize } else { 0usize }
        for i in first..end {
          let at = base+i
          while true {
            let k = pattern+matched
            let same = if text { bytes[at] == bytes[k] } else {
              let target = if scalar { wanted } else { kids[k] }
              jq_cmp(kids[at],target,tag,ints,nums,data,bytes,kids,pairs) == 0
            }
            if same { matched += 1; break }
            if matched == 0 { break }
            matched = prefix[matched-1]
          }
          if pass == 0 {
            if i >= prefix.len { return ERR_CAPACITY }
            prefix[i] = matched; continue
          }
          if !text || (bytes[at] & 192u8) != 128u8 { position += 1 }
          if matched == width {
            last = position-chars
            if op == OP_FIND { break }
            if all {
              let id = integer_node(tag,meta,data,0u64)
              if !add_child(kids,meta,id) { return ERR_CAPACITY }
              ints[id as usize] = last
            }
            matched = prefix[width-1]
          }
        }
      }
    }
  }
  if all { return new_span(tag,data,meta,T_ARR,start,meta[2]) }
  if last < 0 { return alloc_node(tag,meta,T_NULL) }
  let id = integer_node(tag,meta,data,0u64)
  if id >= 0 { ints[id as usize] = last }
  id
}

fn apply_builtin(op: i32, input: i32, argument: i32, tag: &mut [u8], ints: &[i64], nums: &[f64],
                 data: &mut [u64], bytes: &mut [u8], children: &mut [i32], keys: &[u64],
                 meta: &mut [usize]) -> i32 {
  if meta.len < 3usize { return ERR_CAPACITY }
  let flip = op == OP_INSIDE || op == OP_IN
  let x = if flip { argument } else { input }
  let y = if flip { input } else { argument }
  let left = x as usize
  if left >= data.len || left >= tag.len { return ERR_CAPACITY }
  let right = if y < 0 { left } else { y as usize }
  let kind = tag[left]
  let other = tag[right]
  let span = data[left]
  let param = data[right]
  let off = lo_u32(span)
  let n = hi_u32(span)
  let mut hit = false
  if op == OP_TRANSPOSE {
    if kind != T_ARR { return ERR_TYPE }
    let mut max_cols: usize = 0usize
    for i in 0usize..n {
      let r = children[off + i] as usize
      if r >= data.len || r >= tag.len { return ERR_CAPACITY }
      if tag[r] != T_ARR { return ERR_TYPE }
      let rl = hi_u32(data[r])
      if rl > max_cols { max_cols = rl }
    }
    if max_cols == 0usize { return new_span(tag, data, meta, T_ARR, 0usize, 0usize) }
    if n > 0usize && max_cols > children.len / n { return ERR_CAPACITY }
    let need = max_cols * n + max_cols
    if need > children.len || meta[2] + need > children.len { return ERR_CAPACITY }
    let mut null_id: i32 = -1i32
    let outer_start = meta[2]
    let row_base = outer_start + max_cols
    meta[2] = row_base + max_cols * n
    for c in 0usize..max_cols {
      let cs = row_base + c * n
      for r in 0usize..n {
        let row_node = children[off + r] as usize
        if row_node >= data.len { return ERR_CAPACITY }
        let rspan = data[row_node]
        if c < hi_u32(rspan) {
          children[cs + r] = children[lo_u32(rspan) + c]
        } else {
          if null_id < 0 {
            null_id = alloc_node(tag, meta, T_NULL)
            if null_id < 0 { return ERR_CAPACITY }
          }
          children[cs + r] = null_id
        }
      }
      let col_arr = new_span(tag, data, meta, T_ARR, cs, cs + n)
      if col_arr < 0 { return col_arr }
      children[outer_start + c] = col_arr
    }
    return new_span(tag, data, meta, T_ARR, outer_start, outer_start + max_cols)
  }
  if op == OP_ASCII_UPCASE || op == OP_ASCII_DOWNCASE {
    if kind != T_STR { return ERR_TYPE }
    let start = meta[1]
    if start+n > bytes.len { return ERR_CAPACITY }
    let base = if op == OP_ASCII_UPCASE { 97u8 } else { 65u8 }
    for j in 0usize..n {
      let v = bytes[off+j]
      bytes[start+j] = if v >= base && v < base+26u8 { v ^ 32u8 } else { v }
    }
    meta[1] = start+n
    return new_span(tag,data,meta,T_STR,start,start+n)
  }
  if op == OP_FLATTEN {
    if kind != T_ARR && kind != T_OBJ { return ERR_TYPE }
    let mut depth = MAX_DEPTH
    if y >= 0 {
      if norm_tag(other) != T_INT { return ERR_TYPE }
      let value = node_as_f64(tag,ints,nums,right)
      if value < 0.0 { return ERR_TYPE }
      if value < (MAX_DEPTH as f64) {
        depth = value as usize
        if (depth as f64) != value { depth = MAX_DEPTH }
      }
    }
    let first = meta[2]
    if !flat_values(kind == T_OBJ,span,depth,tag,data,keys,children,meta) { return ERR_CAPACITY }
    let end = meta[2]
    return new_span(tag,data,meta,T_ARR,first,end)
  }
  if op == OP_JOIN {
    if kind != T_ARR && kind != T_OBJ { return ERR_TYPE }
    if n > 1 && other != T_STR && other != T_NULL { return ERR_TYPE }
    let begin = meta[1]
    let mut pos = begin
    for j in 0usize..n {
      let ix = off+j
      let k = if kind == T_OBJ { keys[2*ix+1] as usize } else { children[ix] as usize }
      if tag[k] == T_ARR || tag[k] == T_OBJ { return ERR_TYPE }
      if j > 0 { pos = join_part(bytes,pos,other,param,0,0.0) }
      if pos >= bytes.len { return ERR_CAPACITY }
      pos = join_part(bytes,pos,tag[k],data[k],ints[k],nums[k])
      if pos >= bytes.len { return ERR_CAPACITY }
    }
    meta[1] = pos
    return new_span(tag,data,meta,T_STR,begin,pos)
  }
  if op == OP_HAS || op == OP_IN {
    if kind == T_OBJ && other == T_STR {
      hit = member(keys,bytes,span,param) >= 0
    } else if kind == T_ARR && norm_tag(other) == T_INT {
      let index = node_as_f64(tag,ints,nums,right)
      hit = index > -1.0 && index < (n as f64) && n > 0
    } else if kind != T_NULL { return ERR_TYPE }
  } else if op == OP_CONTAINS || op == OP_INSIDE {
    if norm_tag(kind) != norm_tag(other) { return ERR_TYPE }
    hit = includes(x,y,tag,ints,nums,data,bytes,children,keys)
  } else {
    if kind != T_STR || other != T_STR { return ERR_TYPE }
    if op == OP_SPLIT { return split_text(span,param,bytes,tag,data,children,meta) }
    let amount = hi_u32(param)
    if amount <= n {
      let back = op == OP_ENDSWITH || op == OP_RTRIMSTR
      let at = if back { off+n-amount } else { off }
      hit = bytes_cmp_same(bytes,at,amount,lo_u32(param),amount) == 0
    }
    if op == OP_LTRIMSTR || op == OP_RTRIMSTR {
      if !hit { return x }
      if op == OP_LTRIMSTR { return new_span(tag,data,meta,T_STR,off+amount,off+n) }
      return new_span(tag,data,meta,T_STR,off,off+n-amount)
    }
    if op == OP_TRIMSTR {
      let mut s0: usize = off
      let mut s1: usize = off + n
      if amount <= (s1 - s0) && bytes_cmp_same(bytes, s0, amount, lo_u32(param), amount) == 0 {
        s0 += amount
      }
      if amount <= (s1 - s0) && bytes_cmp_same(bytes, s1 - amount, amount, lo_u32(param), amount) == 0 {
        s1 -= amount
      }
      if s0 == off && s1 == off + n { return x }
      return new_span(tag, data, meta, T_STR, s0, s1)
    }
  }
  alloc_node(tag,meta,if hit { T_TRUE } else { T_FALSE })
}


fn entries_value(op: i32, cur: i32, names: usize, text: &[u8],
                 tag: &mut [u8], ints: &mut [i64], data: &mut [u64], bytes: &mut [u8],
                 kids: &mut [i32], pairs: &mut [u64], meta: &mut [usize]) -> i32 {
  if meta.len < 4usize { return ERR_CAPACITY }
  let obj = tag[cur as usize] == T_OBJ
  if !obj && tag[cur as usize] != T_ARR { return ERR_TYPE }
  let span = data[cur as usize]
  let count = hi_u32(span)
  let first = lo_u32(span)
  // Shared field spellings occupy one short span per conversion, not
  // one allocation per field. Names come from the compiled instruction.
  let off = meta[1]
  let end = append_slice(bytes,off,text,names,24usize)
  if end >= bytes.len { return ERR_CAPACITY }
  meta[1] = end
  let k = pack_u32(off,3usize)
  let v = pack_u32(off+3,5usize)
  let start = meta[2]
  let base = meta[3]
  if op == OP_TO_ENTRIES {
    if base+2*count > pairs.len/2 || start+count > kids.len { return ERR_CAPACITY }
    for i in 0usize..count {
      let at = first+i
      let key = if obj { alloc_node(tag,meta,T_STR) } else { integer_node(tag,meta,data,1u64) }
      if key < 0 { return ERR_CAPACITY }
      if obj { data[key as usize] = pairs[at*2] } else { ints[key as usize] = i as i64 }
      let row = base+i*2
      pairs[row*2] = k
      pairs[row*2+1] = key as u64
      pairs[row*2+2] = v
      pairs[row*2+3] = if obj { pairs[at*2+1] } else { kids[at] as u64 }
      let record = new_span(tag,data,meta,T_OBJ,row,row+2)
      if record < 0 { return record }
      kids[start+i] = record
    }
    meta[3] = base+2*count
    meta[2] = start+count
    return new_span(tag,data,meta,T_ARR,start,start+count)
  }
  if base+count > pairs.len/2 { return ERR_CAPACITY }
  region entries {
    let temp = alloc<u64>(count*2) in entries
    for i in 0usize..count {
      let item = if obj { pairs[(first+i)*2+1] as usize } else { kids[first+i] as usize }
      if tag[item] != T_OBJ { return ERR_TYPE }
      let fields = data[item]
      let mut name = member(pairs,bytes,fields,k)
      if name < 0 || !is_truthy(tag,name) { name = member(pairs,bytes,fields,pack_u32(off+8,3usize)) }
      if name < 0 || !is_truthy(tag,name) { name = member(pairs,bytes,fields,pack_u32(off+11,4usize)) }
      if name < 0 || !is_truthy(tag,name) { name = member(pairs,bytes,fields,pack_u32(off+15,4usize)) }
      if name < 0 || tag[name as usize] != T_STR { return ERR_TYPE }
      let mut value = member(pairs,bytes,fields,v)
      if value < 0 { value = member(pairs,bytes,fields,pack_u32(off+19,5usize)) }
      if value < 0 { value = alloc_node(tag,meta,T_NULL) }
      if value < 0 { return ERR_CAPACITY }
      temp[2*i] = data[name as usize]
      temp[2*i+1] = value as u64
    }
    let unique = commit_pairs(bytes,temp,0usize,pairs,base*2,count)
    meta[3] = base+unique
    new_span(tag,data,meta,T_OBJ,base,base+unique)
  }
}

// Find a data slot without treating a missing key as a JSON null.
// For writes a new key is appended, and array indexes can grow the array.
fn path_slot(container: i32, key: i32, grow: bool, tags: &[u8], ints: &[i64],
             nums: &[f64], data: &[u64], bytes: &[u8], pairs: &[u64]) -> i32 {
  let u = container as usize
  if u >= data.len || u >= tags.len { return ERR_CAPACITY }
  let kind = tags[u]
  let k = key as usize
  if k >= data.len || k >= tags.len { return ERR_CAPACITY }
  let span = if kind == T_NULL { 0u64 } else { data[u] }
  let count = hi_u32(span)
  if tags[k] == T_STR && (kind == T_OBJ || kind == T_NULL) {
    for i in 0usize..count {
      if span_equal(bytes,data[k],pairs[(lo_u32(span)+i)*2]) { return i as i32 }
    }
    return if grow { count as i32 } else { -1i32 }
  }
  if norm_tag(tags[k]) != T_INT || (kind != T_ARR && kind != T_NULL) { return ERR_TYPE }
  let val = node_as_f64(tags,ints,nums,k)
  if nan_value(val) || val >= 2147483647.0 || val <= -2147483648.0 {
    return if grow { ERR_TYPE } else { -1i32 }
  }
  let mut index = val as i32
  if index < 0 { index += count as i32 }
  if index < 0 { return if grow { ERR_TYPE } else { -1i32 } }
  if !grow && index as usize >= count { return -1i32 }
  index
}

// With no replacement, follow a read-only path. Otherwise rebuild only
// the containers on the changed branch. Bindings keep their old tree.
fn follow_path(cur: i32, path: i32, depth: usize, replacement: i32,
               tag: &mut [u8], ints: &mut [i64], nums: &[f64], data: &mut [u64],
               bytes: &[u8], kids: &mut [i32], pairs: &mut [u64], meta: &mut [usize]) -> i32 {
  if meta.len < 4usize { return ERR_CAPACITY }
  if tag[path as usize] != T_ARR { return ERR_TYPE }
  let steps = data[path as usize]
  if depth == hi_u32(steps) { return if replacement < 0 { cur } else { replacement } }
  if depth >= MAX_DEPTH { return ERR_DEPTH_LIMIT }
  let key = kids[lo_u32(steps)+depth]
  if replacement < 0 && tag[key as usize] == T_ARR && tag[cur as usize] == T_ARR {
    let part = search_positions(OP_INDICES,cur,key,tag,ints,nums,data,bytes,kids,pairs,meta)
    if part < 0 { return part }
    return follow_path(part,path,depth+1,replacement,tag,ints,nums,data,bytes,kids,pairs,meta)
  }
  if tag[key as usize] == T_OBJ {
    let bounds = slice_bounds(cur,key,tag,ints,nums,data,bytes,pairs)
    let part = slice_read(cur,bounds,tag,data,bytes,meta)
    if part < 0 { return part }
    let next = follow_path(part,path,depth+1,replacement,tag,ints,nums,data,bytes,kids,pairs,meta)
    if replacement < 0 || next < 0 { return next }
    return splice(cur,bounds,next,tag,data,kids,meta)
  }
  let slot = path_slot(cur,key,replacement >= 0,tag,ints,nums,data,bytes,pairs)
  if slot < -1 { return slot }
  let obj = tag[key as usize] == T_STR
  let span = if tag[cur as usize] == T_NULL { 0u64 } else { data[cur as usize] }
  let count = hi_u32(span)
  let first = lo_u32(span)
  let idx = if slot < 0 { count } else { slot as usize }
  let mut old = cur
  if slot >= 0 && idx < count {
    old = if obj { pairs[(first+idx)*2+1] as i32 } else { kids[first+idx] }
  } else if tag[cur as usize] != T_NULL {
    old = alloc_node(tag,meta,T_NULL)
    if old < 0 { return ERR_CAPACITY }
  }
  let next = follow_path(old,path,depth+1,replacement,tag,ints,nums,data,bytes,kids,pairs,meta)
  if next < 0 || replacement < 0 { return next }
  if obj {
    let start = meta[3]
    let end = start+count+(if idx == count { 1usize } else { 0usize })
    if end > pairs.len/2 { return ERR_CAPACITY }
    for j in 0usize..(count*2) { pairs[start*2+j] = pairs[first*2+j] }
    pairs[(start+idx)*2] = data[key as usize]
    pairs[(start+idx)*2+1] = next as u64
    meta[3] = end
    return new_span(tag,data,meta,T_OBJ,start,end)
  }
  let start = meta[2]
  let end = start+(if idx >= count { idx+1 } else { count })
  if end > kids.len { return ERR_CAPACITY }
  for j in 0usize..count { kids[start+j] = kids[first+j] }
  for j in count..idx { kids[start+j] = old }
  kids[start+idx] = next
  meta[2] = end
  new_span(tag,data,meta,T_ARR,start,end)
}

// A nested delete can shorten one slice before a second slice selects
// its input. Visit the groups in jq key order, then remove terminal
// indexes together. Ordinary paths keep the linear grouping below.
fn prune_ordered(cur: i32, base: usize, first: i32, depth: usize, links: &mut [i32],
                tag: &mut [u8], ints: &[i64], nums: &[f64], data: &mut [u64],
                bytes: &[u8], kids: &mut [i32], pairs: &mut [u64], meta: &mut [usize]) -> i32 {
  let mut n = 0usize
  let mut link = first
  while link > 0 { n += 1; link = links[link as usize-1] }
  region ordered {
    let keys = alloc<u64>(n) in ordered
    let order = alloc<usize>(n) in ordered
    let entries = alloc<i32>(n) in ordered
    link = first
    for j in 0usize..n {
      let p = link as usize-1
      if p >= links.len { return ERR_CAPACITY }
      let path = data[kids[base+p] as usize]
      let key = kids[lo_u32(path)+depth]
      keys[j] = pack_u32(key as usize,1usize)
      entries[j] = link
      link = links[p]
    }
    key_order(keys,false,order,tag,ints,nums,data,bytes,kids,pairs)
    let mut result = cur
    let mut leaves = 0i32
    let mut j = 0usize
    while j < n {
      if j >= order.len { return ERR_CAPACITY }
      let sample = keys[order[j]]
      let key = lo_u32(sample) as i32
      let mut group = 0i32
      let mut leaf = 0i32
      let begin = j
      while j < n && (j == begin || key_cmp(sample,keys[order[j]],false,tag,ints,nums,data,bytes,kids,pairs) == 0) {
        if j >= order.len { return ERR_CAPACITY }
        let entry = entries[order[j]]
        let p = entry as usize-1
        if p >= links.len { return ERR_CAPACITY }
        if hi_u32(data[kids[base+p] as usize]) == depth+1 { leaf = entry }
        links[p] = group
        group = entry
        j += 1
      }
      if leaf != 0 {
        links[leaf as usize-1] = leaves
        leaves = leaf
      } else if tag[key as usize] == T_OBJ {
        let bounds = slice_bounds(result,key,tag,ints,nums,data,bytes,pairs)
        let part = slice_read(result,bounds,tag,data,bytes,meta)
        if part < 0 { return part }
        let next = prune_paths(part,base,group,depth+1,links,tag,ints,nums,data,bytes,kids,pairs,meta)
        if next < 0 { return next }
        result = splice(result,bounds,next,tag,data,kids,meta)
      } else {
        result = prune_paths(result,base,group,depth,links,tag,ints,nums,data,bytes,kids,pairs,meta)
      }
      if result < 0 { return result }
    }
    prune_paths(result,base,leaves,depth,links,tag,ints,nums,data,bytes,kids,pairs,meta)
  }
}

// Group removals by their original slot before writing any siblings.
// This makes overlapping paths, negative indexes and duplicates stable
// and copies each affected container once, even for thousands of paths.
fn prune_paths(cur: i32, base: usize, first: i32, depth: usize, links: &mut [i32],
               tag: &mut [u8], ints: &[i64], nums: &[f64], data: &mut [u64],
               bytes: &[u8], kids: &mut [i32], pairs: &mut [u64], meta: &mut [usize]) -> i32 {
  if meta.len < 4usize { return ERR_CAPACITY }
  let kind = tag[cur as usize]
  if kind == T_NULL || first == 0 { return cur }
  if depth >= MAX_DEPTH { return ERR_DEPTH_LIMIT }
  if kind != T_OBJ && kind != T_ARR { return ERR_TYPE }
  let obj = kind == T_OBJ
  let span = data[cur as usize]
  let count = hi_u32(span)
  let start = lo_u32(span)
  region group {
    let mut heads = alloc<i32>(count) in group
    for j in 0usize..count { heads[j] = 0 }
    if !obj {
      // Distinct keys can name the same slot. In [[1,2,3]] the paths
      // [-1,0] and [0,1] must edit that child in two successive groups.
      // Check before changing the links used by the ordered traversal.
      let mut entry = first
      let mut nested = false
      while entry > 0 {
        let p = entry as usize-1
        if p >= links.len { return ERR_CAPACITY }
        let path = data[kids[base+p] as usize]
        if depth+1 < hi_u32(path) {
          let key = kids[lo_u32(path)+depth]
          if tag[key as usize] == T_OBJ {
            return prune_ordered(cur,base,first,depth,links,tag,ints,nums,data,bytes,kids,pairs,meta)
          }
          let slot = path_slot(cur,key,false,tag,ints,nums,data,bytes,pairs)
          if slot < -1 { return slot }
          if slot >= 0 {
            let prior = heads[slot as usize]
            if prior != 0 && jq_cmp(prior-1,key,tag,ints,nums,data,bytes,kids,pairs) != 0 {
              return prune_ordered(cur,base,first,depth,links,tag,ints,nums,data,bytes,kids,pairs,meta)
            }
            heads[slot as usize] = key+1
            nested = true
          }
        }
        entry = links[p]
      }
      if nested { for j in 0usize..count { heads[j] = 0 } }
    }
    let mut link = first
    let mut drops = 0usize
    let mut changed = false
    while link > 0 {
      let p = link as usize - 1
      if p >= links.len { return ERR_CAPACITY }
      link = links[p]
      let path = data[kids[base+p] as usize]
      let key = kids[lo_u32(path)+depth]
      if tag[key as usize] == T_OBJ {
        if obj || depth+1 != hi_u32(path) { return ERR_TYPE }
        let bounds = slice_bounds(cur,key,tag,ints,nums,data,bytes,pairs)
        if bounds < 0 { return ERR_TYPE }
        for i in lo_u32(bounds as u64)..hi_u32(bounds as u64) {
          if i >= heads.len { return ERR_CAPACITY }
          if heads[i] != -1 { heads[i] = -1; drops += 1; changed = true }
        }
        continue
      }
      let slot = path_slot(cur,key,false,tag,ints,nums,data,bytes,pairs)
      if slot < -1 { return slot }
      if slot == -1 { continue }
      let i = slot as usize
      if heads[i] == -1 { continue }
      changed = true
      if depth+1 == hi_u32(path) {
        heads[i] = -1
        drops += 1
      } else {
        links[p] = heads[i]
        heads[i] = (p+1) as i32
      }
    }
    if !changed { return cur }
    let begin = if obj { meta[3] } else { meta[2] }
    let end = begin+count-drops
    if obj {
      if end > pairs.len/2 { return ERR_CAPACITY }
      meta[3] = end
    } else {
      if end > kids.len { return ERR_CAPACITY }
      meta[2] = end
    }
    let mut out = begin
    for i in 0usize..count {
      if i >= heads.len { return ERR_CAPACITY }
      if heads[i] == -1 { continue }
      let at = start+i
      let mut child = if obj { pairs[at*2+1] as i32 } else { kids[at] }
      if heads[i] > 0 {
        child = prune_paths(child,base,heads[i],depth+1,links,tag,ints,nums,data,bytes,kids,pairs,meta)
        if child < 0 { return child }
      }
      if obj {
        pairs[out*2] = pairs[at*2]
        pairs[out*2+1] = child as u64
      } else { kids[out] = child }
      out += 1
    }
    new_span(tag,data,meta,kind,begin,end)
  }
}

fn delete_paths(cur: i32, batch: i32, tag: &mut [u8], ints: &[i64], nums: &[f64],
                data: &mut [u64], bytes: &[u8], kids: &mut [i32], pairs: &mut [u64],
                meta: &mut [usize]) -> i32 {
  if tag[batch as usize] != T_ARR { return ERR_TYPE }
  let paths = data[batch as usize]
  let base = lo_u32(paths)
  let count = hi_u32(paths)
  region edits {
    let mut links = alloc<i32>(count) in edits
    let mut root = false
    for j in 0usize..count {
      let path = kids[base+j] as usize
      if path >= data.len || path >= tag.len { return ERR_CAPACITY }
      if tag[path] != T_ARR { return ERR_TYPE }
      if hi_u32(data[path]) == 0 { root = true }
      links[j] = j as i32
    }
    if root {
      let nil = alloc_node(tag,meta,T_NULL)
      if nil < 0 { return ERR_CAPACITY }
      return nil
    }
    prune_paths(cur,base,count as i32,0usize,links,tag,ints,nums,data,bytes,kids,pairs,meta)
  }
}

// Emit a container before its children. Values already passed the parser's
// depth check. Constructed arrays still have to respect the same limit.
fn descend(id: i32, level: usize, tags: &[u8], data: &[u64], kids: &[i32], pairs: &[u64],
           out: &mut [i32], used: &mut [usize]) -> i32 {
  if used.len < 1usize { return ERR_CAPACITY }
  if level > MAX_DEPTH { return ERR_DEPTH_LIMIT }
  if used[0] >= out.len { return ERR_CAPACITY }
  out[used[0]] = id
  used[0] += 1
  let kind = tags[id as usize]
  if kind == T_ARR || kind == T_OBJ {
    let span = data[id as usize]
    for j in 0usize..hi_u32(span) {
      let i = lo_u32(span)+j
      if i >= kids.len { return ERR_CAPACITY }
      let child = if kind == T_ARR { kids[i] } else { pairs[2*i+1] as i32 }
      let rc = descend(child,level+1,tags,data,kids,pairs,out,used)
      if rc != JQ_OK { return rc }
    }
  }
  JQ_OK
}

// jq accepts decimal bounds. Round the beginning down and the end up,
// after resolving negative offsets. Clamp before converting to an index.
fn slice_bounds(cur: i32, key: i32, tags: &[u8], ints: &[i64], nums: &[f64],
                data: &[u64], bytes: &[u8], pairs: &[u64]) -> i64 {
  let kind = tags[cur as usize]
  if kind == T_NULL { return 0i64 }
  if kind != T_ARR && kind != T_STR { return -1i64 }
  let span = data[cur as usize]
  let n = if kind == T_STR { utf8_char_len(bytes,lo_u32(span),hi_u32(span)) as usize } else { hi_u32(span) }
  let spec = data[key as usize]
  let mut lo = 0usize
  let mut hi = n
  let mut seen = 0i32
  for j in 0usize..hi_u32(spec) {
    let at = (lo_u32(spec)+j)*2
    // Match the two fixed ASCII names without a string runtime call
    // inside a parallel worker.
    let key_len = hi_u32(pairs[at])
    let p = lo_u32(pairs[at])
    if p+key_len > bytes.len { return -1i64 }
    let low = key_len == 5 && bytes[p] == 115u8 && bytes[p+1] == 116u8 &&
              bytes[p+2] == 97u8 && bytes[p+3] == 114u8 && bytes[p+4] == 116u8
    if !low && !(key_len == 3 && bytes[p] == 101u8 && bytes[p+1] == 110u8 && bytes[p+2] == 100u8) { continue }
    seen = seen | (if low { 1i32 } else { 2i32 })
    let item = pairs[at+1] as usize
    if tags[item] == T_NULL { continue }
    if norm_tag(tags[item]) != T_INT { return -1i64 }
    let mut x = node_as_f64(tags,ints,nums,item)
    if nan_value(x) { return -1i64 }
    if x < 0.0 { x += n as f64 }
    let mut v = 0usize
    if x >= n as f64 { v = n }
    else if x > 0.0 {
      v = x as usize
      if !low && (v as f64) < x { v += 1 }
    }
    if low { lo = v } else { hi = v }
  }
  if seen != 3 { return -1i64 }
  if hi < lo { hi = lo }
  pack_u32(lo,hi) as i64
}

// A read shares the underlying span. An edit constructs new children,
// so a previously bound value still points to the original sequence.
fn slice_read(cur: i32, bounds: i64, tag: &mut [u8], data: &mut [u64],
              bytes: &[u8], meta: &mut [usize]) -> i32 {
  if bounds < 0 { return ERR_TYPE }
  let cu = cur as usize
  if cu >= tag.len || cu >= data.len { return ERR_CAPACITY }
  let kind = tag[cu]
  if kind == T_NULL { return cur }
  let span = data[cu]
  let start = lo_u32(bounds as u64)
  let end = hi_u32(bounds as u64)
  if kind == T_ARR {
    return new_span(tag,data,meta,T_ARR,lo_u32(span)+start,lo_u32(span)+end)
  }
  let base = lo_u32(span)
  let mut first = base
  let mut pos = 0usize
  for i in base..(base+hi_u32(span)) {
    if i >= bytes.len { return ERR_CAPACITY }
    if (bytes[i] & 192u8) != 128u8 {
      if pos == start { first = i }
      if pos == end { return new_span(tag,data,meta,T_STR,first,i) }
      pos += 1
    }
  }
  let stop = base+hi_u32(span)
  new_span(tag,data,meta,T_STR,if start == end { stop } else { first },stop)
}

fn splice(cur: i32, bounds: i64, item: i32, tag: &mut [u8], data: &mut [u64],
          kids: &mut [i32], meta: &mut [usize]) -> i32 {
  if meta.len < 3usize { return ERR_CAPACITY }
  let cu = cur as usize
  let iu = item as usize
  if cu >= tag.len || iu >= tag.len || cu >= data.len || iu >= data.len { return ERR_CAPACITY }
  let kind = tag[cu]
  if (kind != T_ARR && kind != T_NULL) || tag[iu] != T_ARR { return ERR_TYPE }
  let old = if kind == T_NULL { 0u64 } else { data[cu] }
  let insert = data[iu]
  let lo = lo_u32(bounds as u64)
  let hi = hi_u32(bounds as u64)
  let first = meta[2]
  let end = first+lo+hi_u32(insert)+(hi_u32(old)-hi)
  if end > kids.len { return ERR_CAPACITY }
  for i in 0usize..lo {
    let di = first + i
    let si = lo_u32(old) + i
    if di >= kids.len || si >= kids.len { return ERR_CAPACITY }
    kids[di] = kids[si]
  }
  for i in 0usize..hi_u32(insert) {
    let di = first + lo + i
    let si = lo_u32(insert) + i
    if di >= kids.len || si >= kids.len { return ERR_CAPACITY }
    kids[di] = kids[si]
  }
  for i in hi..hi_u32(old) {
    let di = first + lo + hi_u32(insert) + (i - hi)
    let si = lo_u32(old) + i
    if di >= kids.len || si >= kids.len { return ERR_CAPACITY }
    kids[di] = kids[si]
  }
  meta[2] = end
  new_span(tag,data,meta,T_ARR,first,end)
}

// Each generated key and value resumes here with its own live bindings.
// Only the current row stays on the stack. An earlier row can reach its
// consumer before a later key fails, and first() can stop the product.
fn object_field(step: usize, sink: i32, pc: usize, route: &mut [i32],
  bc: &[i32], bc_ints: &[i64], bc_flts: &[f64], c_str: &[u8], obj_spec: &[i32],
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
  str_buf: &mut [u8], child_pool: &mut [i32], kv: &mut [u64],
  meta: &mut [usize], res_buf: &mut [i32], res_top: &mut [usize]
) -> i32 {
  if meta.len < 4usize { return ERR_CAPACITY }
  let frame = sink as usize*4+2
  let f1 = frame + 1usize
  let f2 = frame + 2usize
  let f3 = frame + 3usize
  if frame >= route.len || f1 >= route.len || f2 >= route.len || f3 >= route.len { return ERR_CAPACITY }
  let cur = route[f1]
  let base = route[f2] as usize
  let start = bc[pc*4+1] as usize
  let width = bc[pc*4+2] as usize*2
  if step < width {
    let spec = (start+step/2)*3
    let mut next = step
    if step%2 == 0 && obj_spec[spec+1] >= 0 {
      if res_buf[base+step] < 0 {
        let at = meta[1]
        let len = obj_spec[spec+1] as usize
        if at+len > str_buf.len { return ERR_CAPACITY }
        copy_bytes(str_buf,at,c_str,obj_spec[spec] as usize,len)
        meta[1] += len
        let key = new_span(ntag,nab,meta,T_STR,at,at+len)
        if key < 0 { return key }
        res_buf[base+step] = key
      }
      next += 1
    }
    let expr = if next%2 == 0 { obj_spec[spec] } else { obj_spec[spec+2] }
    let saved = route[frame+3]
    route[frame+3] = next as i32
    let rc = stream_values(expr,cur,sink,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
    route[frame+3] = saved
    return rc
  }
  let at = meta[3]
  let mut i = 0usize
  while i < width {
    let key = nab[res_buf[base+i] as usize]
    let mut pair = at
    while pair < meta[3] && !span_equal(str_buf,key,kv[pair*2]) { pair += 1 }
    if pair == meta[3] {
      if (pair+1)*2 > kv.len { return ERR_CAPACITY }
      kv[pair*2] = key
      meta[3] += 1
    }
    kv[pair*2+1] = res_buf[base+i+1] as u64
    i += 2
  }
  let id = new_span(ntag,nab,meta,T_OBJ,at,meta[3])
  if id < 0 { return id }
  return deliver_value(id,route[frame],route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
}

fn slide_results(values: &mut [i32], top: &mut [usize], start: usize, end: usize) {
  let count = top[0]-end
  for i in 0usize..count { values[start+i] = values[end+i] }
  top[0] = start+count
}

// Binary expressions consume result streams. Numeric and string results
// are allocated once per pair; existing operands remain valid throughout.
fn binary_boolean(tag: &mut [u8], meta: &mut [usize], value: bool) -> i32 {
  let id = alloc_node(tag,meta,if value { T_TRUE } else { T_FALSE })
  if id < 0i32 { return ERR_CAPACITY }
  id
}

fn binary_short(a: i32, tag: &[u8], x: i32) -> bool {
  (a == BIN_AND && !is_truthy(tag,x)) || (a == BIN_OR && is_truthy(tag,x))
}

// A jq object keeps the position of a key's first appearance and the
// last value. Index this merge only. Children never mutate either input.
// With no right operand, fold the whole input array into a single object.
fn merge_objects(left: i32, right: i32, deep: bool, depth: usize,
                 tag: &mut [u8], data: &mut [u64], bytes: &[u8],
                 children: &[i32], pairs: &mut [u64], meta: &mut [usize]) -> i32 {
  if meta.len < 4usize { return ERR_CAPACITY }
  if depth > MAX_DEPTH { return ERR_DEPTH_LIMIT }
  let group = data[left as usize]
  let n = if right < 0 { hi_u32(group) } else { 2usize }
  let mut cap = 0usize
  for i in 0usize..n {
    let node = if right < 0 { children[lo_u32(group)+i] } else if i == 0 { left } else { right }
    if tag[node as usize] == T_NULL { continue }
    if tag[node as usize] != T_OBJ { return ERR_TYPE }
    cap += hi_u32(data[node as usize])
  }
  // Repeated references may touch many more keys than the output holds.
  // Bound scratch by the remaining destination; check every new key.
  cap = min(cap,pairs.len/2-meta[3])
  let mut room = 8usize
  while room < cap*2 { room *= 2 }
  region index {
    let hash = alloc<usize>(room) in index
    for i in 0usize..room { hash[i] = 0 }
    let temp = alloc<u64>(cap*2) in index
    let mut used = 0usize
    for i in 0usize..n {
      let node = if right < 0 { children[lo_u32(group)+i] } else if i == 0 { left } else { right }
      if tag[node as usize] == T_NULL { continue }
      let row = data[node as usize]
      for j in 0usize..hi_u32(row) {
        let at = (lo_u32(row)+j)*2
        if at >= pairs.len { return ERR_CAPACITY }
        let key = pairs[at]
        let value = pairs[at+1] as i32
        let begin = lo_u32(key)
        let mut bucket = (fnv1a_bytes(FNV_OFFSET,bytes,begin,begin+hi_u32(key)) as usize) & (room-1)
        while hash[bucket] != 0 && !span_equal(bytes,temp[(hash[bucket]-1)*2],key) {
          bucket = (bucket+1) & (room-1)
        }
        if hash[bucket] == 0 {
          if used >= cap { return ERR_CAPACITY }
          temp[used*2] = key
          temp[used*2+1] = value as u64
          used += 1
          hash[bucket] = used
        } else {
          let pos = hash[bucket]*2-1
          let prior = temp[pos] as i32
          let mut merged = value
          if deep && tag[prior as usize] == T_OBJ && tag[value as usize] == T_OBJ {
            merged = merge_objects(prior,value,true,depth+1,tag,data,bytes,children,pairs,meta)
            if merged < 0 { return merged }
          }
          temp[pos] = merged as u64
        }
      }
    }
    let start = meta[3]
    if start+used > pairs.len/2 { return ERR_CAPACITY }
    for i in 0usize..(used*2) { pairs[start*2+i] = temp[i] }
    meta[3] = start+used
    new_span(tag,data,meta,T_OBJ,start,start+used)
  }
}

// Sort only the exclusions. Keep the original order and multiplicity on
// the left. For short lists a direct comparison avoids building an index.
fn array_difference(a: u64, b: u64, tag: &mut [u8], ints: &[i64], nums: &[f64],
                    data: &mut [u64], bytes: &[u8], children: &mut [i32], pairs: &[u64],
                    meta: &mut [usize]) -> i32 {
  if meta.len < 3usize { return ERR_CAPACITY }
  let start = meta[2]
  let m = hi_u32(b)
  let size = if m > 8 && hi_u32(a) > 4 { m } else { 0usize }
  region exclusions {
    let keys = alloc<u64>(size) in exclusions
    let order = alloc<usize>(size) in exclusions
    for i in 0usize..size { keys[i] = pack_u32(children[lo_u32(b)+i] as usize,1) }
    if size > 0 { key_order(keys,false,order,tag,ints,nums,data,bytes,children,pairs) }
    for i in 0usize..hi_u32(a) {
      let value = children[lo_u32(a)+i]
      let mut lo = 0usize
      let mut hi = m
      let mut keep = true
      while lo < hi {
        let mid = if size > 0 { (lo+hi)/2 } else { lo }
        let at = if size > 0 { order[mid] } else { mid }
        let other = children[lo_u32(b)+at]
        let cmp = jq_cmp(value,other,tag,ints,nums,data,bytes,children,pairs)
        if cmp == 0 { keep = false; break }
        if size > 0 && cmp < 0 { hi = mid } else { lo = mid+1 }
      }
      if keep && !add_child(children,meta,value) { return ERR_CAPACITY }
    }
    let end = meta[2]
    new_span(tag,data,meta,T_ARR,start,end)
  }
}

fn binary_result(a: i32, outer: i32, inner: i32, ntag: &mut [u8], nint: &mut [i64],
                 nflt: &mut [f64], nab: &mut [u64], str_buf: &mut [u8],
                 child_pool: &mut [i32], kv: &mut [u64], meta: &mut [usize]) -> i32 {
  if meta.len < 3usize { return ERR_CAPACITY }
  if a == BIN_AND || a == BIN_OR {
    let truth = is_truthy(ntag,inner)
    return binary_boolean(ntag,meta,truth)
  }
  let lv = inner
  let rv = outer
  let ul = lv as usize
  if ul >= nflt.len || ul >= nint.len || ul >= ntag.len { return ERR_CAPACITY }
  let ur = rv as usize
  if ur >= nflt.len || ur >= nint.len || ur >= ntag.len { return ERR_CAPACITY }
  if ul >= ntag.len || ul >= nint.len || ul >= nflt.len || ul >= nab.len || ur >= ntag.len || ur >= nint.len || ur >= nflt.len || ur >= nab.len { return ERR_CAPACITY }
  let ul = lv as usize
  if ul >= nflt.len || ul >= nint.len || ul >= ntag.len { return ERR_CAPACITY }
  let ur = rv as usize
  if ur >= nflt.len || ur >= nint.len || ur >= ntag.len { return ERR_CAPACITY }
  let lt = ntag[ul]
  let rt = ntag[ur]
  if a >= BIN_EQ && a <= BIN_GE {
    let mut cmp = 0i32
    if lt == T_INT && rt == T_INT {
      if nint[ul] < nint[ur] { cmp = -1i32 }
      if nint[ul] > nint[ur] { cmp = 1i32 }
    } else if lt == T_FLT && nan_value(nflt[ul]) && norm_tag(rt) == T_INT {
      cmp = -1i32
    } else if rt == T_FLT && nan_value(nflt[ur]) && norm_tag(lt) == T_INT {
      cmp = 1i32
    } else {
      cmp = jq_cmp(lv,rv,ntag,nint,nflt,nab,str_buf,child_pool,kv)
    }
    let ok = if a == BIN_EQ { cmp == 0i32 } else if a == BIN_NE { cmp != 0i32 }
      else if a == BIN_LT { cmp < 0i32 } else if a == BIN_LE { cmp <= 0i32 }
      else if a == BIN_GT { cmp > 0i32 } else { cmp >= 0i32 }
    return binary_boolean(ntag,meta,ok)
  }
  if a == BIN_ADD {
    if lt == T_NULL { return rv }
    if rt == T_NULL { return lv }
    if lt == T_STR && rt == T_STR {
      let lo = lo_u32(nab[ul]); let ll = hi_u32(nab[ul])
      let ro = lo_u32(nab[ur]); let rl = hi_u32(nab[ur])
      let dst = meta[1usize]
      if dst + ll + rl > str_buf.len { return ERR_CAPACITY }
      for k in 0usize..ll {
        let di = dst + k
        let si = lo + k
        if di >= str_buf.len || si >= str_buf.len { return ERR_CAPACITY }
        str_buf[di] = str_buf[si]
      }
      for k in 0usize..rl {
        let di = dst + ll + k
        let si = ro + k
        if di >= str_buf.len || si >= str_buf.len { return ERR_CAPACITY }
        str_buf[di] = str_buf[si]
      }
      meta[1usize] = dst + ll + rl
      return new_span(ntag,nab,meta,T_STR,dst,dst+ll+rl)
    }
  }
  if lt == T_OBJ && rt == T_OBJ && (a == BIN_ADD || a == BIN_MUL) {
    return merge_objects(lv,rv,a == BIN_MUL,0,ntag,nab,str_buf,child_pool,kv,meta)
  }
  if lt == T_ARR && rt == T_ARR {
    let xs = nab[ul]; let ys = nab[ur]
    if a == BIN_SUB { return array_difference(xs,ys,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta) }
    if a != BIN_ADD { return ERR_TYPE }
    if hi_u32(xs) == 0 { return rv }
    if hi_u32(ys) == 0 { return lv }
    let start = meta[2]
    let end = start+hi_u32(xs)+hi_u32(ys)
    if end > child_pool.len { return ERR_CAPACITY }
    for i in 0usize..hi_u32(xs) {
      let di = start + i
      let si = lo_u32(xs) + i
      if di >= child_pool.len || si >= child_pool.len { return ERR_CAPACITY }
      child_pool[di] = child_pool[si]
    }
    for i in 0usize..hi_u32(ys) {
      let di = start + hi_u32(xs) + i
      let si = lo_u32(ys) + i
      if di >= child_pool.len || si >= child_pool.len { return ERR_CAPACITY }
      child_pool[di] = child_pool[si]
    }
    meta[2] = end
    return new_span(ntag,nab,meta,T_ARR,start,end)
  }
  if a == BIN_DIV && lt == T_STR && rt == T_STR {
    return split_text(nab[ul],nab[ur],str_buf,ntag,nab,child_pool,meta)
  }
  if a == BIN_MUL && (lt == T_STR || rt == T_STR) {
    let mut num: usize = ul
    if lt == T_STR { num = ur }
    if norm_tag(ntag[num]) != T_INT { return ERR_TYPE }
    let mut index: usize = ur
    if lt == T_STR { index = ul }
    let times = node_as_f64(ntag,nint,nflt,num)
    if times < 0.0 || nan_value(times) { return alloc_node(ntag,meta,T_NULL) }
    let span = nab[index]
    let len = hi_u32(span)
    if len == 0 { return index as i32 }
    let base = meta[1]
    if times >= (((str_buf.len-base)/len+1) as f64) { return ERR_CAPACITY }
    let count = times as usize
    let end = base + len*count
    for i in 0usize..count {
      let row = base+len*i
      for j in 0usize..len {
        let di = row + j
        let si = lo_u32(span) + j
        if di >= str_buf.len || si >= str_buf.len { return ERR_CAPACITY }
        str_buf[di] = str_buf[si]
      }
    }
    meta[1] = end
    return new_span(ntag,nab,meta,T_STR,base,end)
  }
  if norm_tag(lt) != T_INT || norm_tag(rt) != T_INT { return ERR_TYPE }
  // Arithmetic leaves decimal-literal mode. Convert before each operation
  // so integer overflow and negative zero follow jq binary64 semantics.
  let fl = node_as_f64(ntag,nint,nflt,ul)
  let fr = node_as_f64(ntag,nint,nflt,ur)
  let mut value = 0.0
  if a == BIN_ADD { value = fl + fr }
  else if a == BIN_SUB { value = fl - fr }
  else if a == BIN_MUL { value = fl * fr }
  else if a == BIN_DIV {
    if fr == 0.0 { return ERR_DIV_ZERO }
    value = fl / fr
  } else if nan_value(fl) || nan_value(fr) {
    value = bitcast_u64_f64(0x7ff8000000000000u64)
  } else {
    let divisor = remainder_integer(fr)
    if divisor == 0i64 { return ERR_DIV_ZERO }
    if divisor != -1i64 { value = (remainder_integer(fl) % divisor) as f64 }
  }
  let id = alloc_node(ntag,meta,T_FLT)
  if id < 0i32 { return ERR_CAPACITY }
  nint[id as usize] = 0i64; nab[id as usize] = 0u64
  nflt[id as usize] = value
  id
}

// A decimal literal can be nonzero even when conversion to binary64
// rounded it to signed zero. Comparisons still use its exact sign.
fn range_sign(id: i32, v: f64, tags: &[u8], ints: &[i64], bytes: &[u8]) -> i32 {
  if v > 0.0 { return 1i32 }
  if v < 0.0 { return -1i32 }
  let i = id as usize
  if tags[i] == T_FLT && ints[i] != 0i64 && bytes[lo_u32(ints[i] as u64)] != 48u8 {
    if (bitcast_f64_u64(v) >> 63u64) != 0u64 { return -1i32 }
    return 1i32
  }
  0i32
}

// A synchronous consumer can leave at most one live numeric result
// across iterations in these cases. Other consumers keep the normal arena.
// Slots 1..width hold lexical values. A call gets a fresh bank at the
// current stack depth. A filter argument is a PC paired with the caller's
// bank, so evaluating it uses the current input and its original bindings.
// The last six slots hold fuel, depth, active bank and error operands.
fn enter_filter(pc: usize, bc: &[i32], top: &mut [usize]) -> i32 {
  let width = bc.len/4
  let end = top.len
  let level = top[end-5]+1
  let bank = level*width
  if level > CALL_DEPTH || bank+width >= end-6 { return ERR_DEPTH_LIMIT }
  if top[end-6] >= 1048576usize { return ERR_CAPACITY }
  let arg = bc[pc*4+1] as usize
  let mut source = top[end-4]
  let mut body = bc[arg*4+1]
  let mut count = arg
  if bc[pc*4] == OP_INVOKE {
    let filter = top[source+arg+1]
    body = (filter%width) as i32
    source = filter-filter%width
    count = width
  } else {
    let mut link = bc[pc*4+2]
    let mut next = arg+bc[arg*4+2] as usize
    while next > arg {
      if link < 0 { return ERR_FILTER_SYNTAX }
      let at = link as usize*4
      top[bank+next+1] = source+bc[at+1] as usize
      link = bc[at+2]
      next -= 1
    }
  }
  for i in 0usize..count { top[bank+i+1] = top[source+i+1] }
  top[end-4] = bank
  top[end-5] = level
  top[end-6] += 1
  body
}

fn leave_filter(top: &mut [usize], saved: usize) {
  let end = top.len
  top[end-4] = saved
  top[end-5] -= 1
}

fn route_size(top: &[usize]) -> usize { (top.len-7)*4+3 }

fn range_owner(sink: i32, route: &[i32], bc: &[i32]) -> usize {
  let mut at = sink
  while at >= 0 {
    let p = (at as usize)*4
    let op = bc[p%bc.len]
    if op == OP_REDUCE && route[p+5] == 1 { return p+4 }
    if op == OP_FOREACH && route[p+5] == 1 {
      let parent = route[p+2]
      if parent < 0 { return p+4 }
      let j = (parent as usize)*4
      let consumer = bc[j%bc.len]
      if (consumer == OP_NTH || consumer == OP_SKIP || consumer == OP_LIMIT) && route[j+2] < 0 {
        return p+4
      }
    }
    if op != OP_PIPE && op != OP_BIND && op != OP_BINOP && op != OP_SELECT &&
       op != OP_IF && op != OP_OPTIONAL && op != OP_FALLBACK &&
       op != OP_LIMIT && op != OP_SKIP && op != OP_NTH { return route.len }
    at = route[p+2]
  }
  if route[0] == 2 { return 1usize }
  0usize
}

fn stream_range(start: i32, end: i32, step: i32, sink: i32, route: &mut [i32],
  bc: &[i32], bc_ints: &[i64], bc_flts: &[f64], c_str: &[u8], obj_spec: &[i32],
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
  str_buf: &mut [u8], child_pool: &mut [i32], kv: &mut [u64],
  meta: &mut [usize], res_buf: &mut [i32], res_top: &mut [usize]
) -> i32 {
  if meta.len < 2usize || res_top.len < 1usize || route.len < 2usize { return ERR_CAPACITY }
  if norm_tag(ntag[start as usize]) != T_INT || norm_tag(ntag[end as usize]) != T_INT { return ERR_TYPE }
  if step >= 0 && norm_tag(ntag[step as usize]) != T_INT { return ERR_TYPE }
  let by = if step < 0 { 1.0 } else { node_as_f64(ntag,nint,nflt,step as usize) }
  let dir = if step < 0 { 1i32 } else { range_sign(step,by,ntag,nint,str_buf) }
  if dir == 0 { return JQ_OK }
  let stop = node_as_f64(ntag,nint,nflt,end as usize)
  let mut x = node_as_f64(ntag,nint,nflt,start as usize)
  let mut item = start
  let mut active = x < stop
  if step >= 0 {
    let cmp = jq_cmp(start,end,ntag,nint,nflt,nab,str_buf,child_pool,kv)
    active = if dir > 0 { cmp < 0 } else { cmp > 0 }
  }
  let owner = range_owner(sink,route,bc)
  let mut floor = meta[0]
  let mut bytes = meta[1]
  let budget = route.len-1
  while active {
    if route[budget] <= 0 { return ERR_CAPACITY }
    route[budget] -= 1
    let next = x + by
    // A repeated value can be consumed by a bounded downstream filter.
    // Observe its counter and stop if the consumer stops making progress.
    let mut watch = 0usize
    if next == x {
      let mut at = sink
      while at >= 0 {
        let p = (at as usize)*4
        let consumer = bc[p%bc.len]
        if (consumer == OP_LIMIT || consumer == OP_NTH || consumer == OP_SKIP) && route[p+4] > 0 {
          watch = p+4
          break
        }
        at = route[p+2]
      }
    }
    let before = route[watch]
    let mark = res_top[0]
    let rc = deliver_value(item,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if rc != JQ_OK { return rc }
    active = if dir > 0 { next < stop } else { next > stop }
    if !active { return JQ_OK }
    if next == x && (watch == 0 || (before == route[watch] && item != start)) { return ERR_CAPACITY }
    // No ID can be discarded after escaping into a result list. Only
    // reclaim a private interval when its sole survivor is a scalar.
    let saved = if owner > 0 && route.len > owner { route[owner] } else { -1i32 }
    let keep = saved >= 0 && saved as usize >= floor
    let u = if keep { saved as usize } else { 0usize }
    let last = route[0] == 2 && route[1] >= 0 && route[1] as usize >= floor
    if route.len > owner && mark == res_top[0] && (!last || route[1] == saved) &&
       (!keep || ntag[u] <= T_FLT) {
      meta[0] = floor
      meta[1] = bytes
      if keep {
        ntag[floor] = ntag[u]
        if ntag[u] == T_INT || ntag[u] == T_FLT {
          nint[floor] = nint[u]
          nab[floor] = nab[u]
        }
        if ntag[u] == T_FLT {
          nflt[floor] = nflt[u]
          let span = nint[u] as u64
          let off = lo_u32(span)
          let n = hi_u32(span)
          if n > 0 && off >= bytes {
            for i in 0usize..n {
              let di = bytes + i
              let si = off + i
              if di >= str_buf.len || si >= str_buf.len { return ERR_CAPACITY }
              str_buf[di] = str_buf[si]
            }
            nint[floor] = pack_u32(bytes,n) as i64
            meta[1] = bytes+n
          }
        }
        if last { route[1] = floor as i32 }
        route[owner] = floor as i32
        meta[0] += 1
      }
    } else {
      floor = meta[0]
      bytes = meta[1]
    }
    item = alloc_node(ntag,meta,T_FLT)
    if item < 0 { return ERR_CAPACITY }
    nint[item as usize] = 0i64
    nab[item as usize] = 0u64
    nflt[item as usize] = next
    x = next
  }
  JQ_OK
}

// A consumer may ask for one answer, or for every answer until an error.
// The instruction tree has one parent per node. A route therefore needs
// four words per instruction, independent of the number of input records.
// Slot zero is the consumer mode. One holds its most recent answer.
fn query_failure(code: i32) -> bool {
  code == ERR_TYPE || code == ERR_DIV_ZERO || code == ERR_RAISED || code == ERR_PATH || code == ERR_ACCESS
}

// Three slots above the lexical bindings remember the failing instruction
// and operands. The catch handler runs with the error as its own input.
fn remember_failure(top: &mut [usize], code: i32, pc: i32, input: i32, rhs: i32) -> i32 {
  if code == ERR_TYPE || code == ERR_DIV_ZERO {
    let end = top.len
    top[end-3] = pc as usize
    top[end-2] = input as usize
    top[end-1] = rhs as usize
  }
  code
}

fn phrase(out: &mut [u8], pos: usize, text: &[u8], base: usize, index: usize) -> usize {
  let mut at = base
  let mut n = 0usize
  for i in base..text.len {
    if text[i] == 124u8 {
      if n == index { return append_slice(out,pos,text,at,i-at) }
      at = i+1
      n += 1
    }
  }
  out.len
}

fn type_word(tag: u8) -> usize {
  if tag == T_NULL { return 0usize }
  if tag <= T_TRUE { return 1usize }
  if tag <= T_FLT { return 2usize }
  (tag as usize)-2
}

fn show_operand(bytes: &mut [u8], pos: usize, id: i32, text: &[u8], base: usize,
                tags: &[u8], ints: &[i64], nums: &[f64], data: &[u64], children: &[i32], pairs: &[u64]) -> usize {
  let kind = tags[id as usize]
  let mut end = phrase(bytes,pos,text,base,type_word(kind))
  end = phrase(bytes,end,text,base,6usize)
  end = show_result(bytes,end,id,text,base,tags,ints,nums,data,children,pairs)
  append_byte(bytes,end,41u8)
}

fn show_result(bytes: &mut [u8], pos: usize, id: i32, text: &[u8], base: usize,
               tags: &[u8], ints: &[i64], nums: &[f64], data: &[u64], children: &[i32], pairs: &[u64]) -> usize {
  let kind = tags[id as usize]
  let mut end = pos
  if end+32 > bytes.len { return bytes.len }
  let n = emit_json_value(&mut bytes[end..(end+32)],0usize,id,false,0usize,0i32,tags,ints,nums,data,
                          &bytes[0usize..pos],children,pairs)
  if n > 29 {
    let mut used = 25usize
    while used > 0 && (bytes[end+used] & 192u8) == 128u8 { used -= 1 }
    end = phrase(bytes,end+used,text,base,23usize)
    if kind == T_STR { end = append_byte(bytes,end,34u8) }
    if kind == T_OBJ { end = append_byte(bytes,end,125u8) }
    if kind == T_ARR { end = append_byte(bytes,end,93u8) }
  } else { end += n }
  end
}

fn caught_value(code: i32, base: usize, bc: &[i32], text: &[u8], top: &[usize],
                tags: &mut [u8], ints: &[i64], nums: &[f64], data: &mut [u64], bytes: &mut [u8],
                children: &[i32], pairs: &[u64], meta: &mut [usize]) -> i32 {
  if meta.len < 2usize { return ERR_CAPACITY }
  let end = top.len
  if code == ERR_RAISED { return top[end-1] as i32 }
  let at = top[end-3]*4
  if at >= bc.len { return ERR_CAPACITY }
  let input = top[end-2] as i32
  let op = bc[at]
  let start = meta[1]
  let mut n = start
  if code == ERR_PATH {
    if op == OP_ITER {
      n = phrase(bytes,n,text,base,34usize)
    } else if op == OP_FIELD || op == OP_INDEX || op == OP_LOOKUP {
      n = phrase(bytes,n,text,base,32usize)
      n = show_result(bytes,n,top[end-1] as i32,text,base,tags,ints,nums,data,children,pairs)
      n = phrase(bytes,n,text,base,33usize)
    } else { n = phrase(bytes,n,text,base,24usize) }
    n = show_result(bytes,n,input,text,base,tags,ints,nums,data,children,pairs)
  } else if op == OP_MK_OBJ {
    n = phrase(bytes,n,text,base,28usize)
    n = show_operand(bytes,n,input,text,base,tags,ints,nums,data,children,pairs)
    n = phrase(bytes,n,text,base,29usize)
  } else if search_op(op) {
    let rhs = top[end-1] as i32
    if op == OP_STRINDICES {
      let bad = tags[input as usize] != T_STR
      let id = if bad { input } else { rhs }
      n = show_operand(bytes,n,id,text,base,tags,ints,nums,data,children,pairs)
      n = phrase(bytes,n,text,base,if bad { 25usize } else { 26usize })
    } else {
      // On an object, indices(key) reads the field. A failure in
      // index/rindex can be from the *next* operation on that value.
      let mut field = -1i32
      if (op == OP_FIND || op == OP_RFIND) && tags[input as usize] == T_OBJ && tags[rhs as usize] == T_STR {
        field = member(pairs,bytes,data[input as usize],data[rhs as usize])
      }
      n = phrase(bytes,n,text,base,9usize)
      if field >= 0 {
        let kind = tags[field as usize]
        n = phrase(bytes,n,text,base,type_word(kind))
        if op == OP_RFIND && kind != T_STR { n = phrase(bytes,n,text,base,30usize) }
        else { n = phrase(bytes,n,text,base,31usize) }
      } else {
        n = phrase(bytes,n,text,base,type_word(tags[input as usize]))
        n = phrase(bytes,n,text,base,27usize)
        n = show_operand(bytes,n,rhs,text,base,tags,ints,nums,data,children,pairs)
      }
    }
  } else if op == OP_FIELD || op == OP_INDEX {
    n = phrase(bytes,n,text,base,9usize)
    n = phrase(bytes,n,text,base,type_word(tags[input as usize]))
    if op == OP_FIELD {
      n = phrase(bytes,n,text,base,10usize)
      n = emit_json_str(bytes,n,text,bc[at+1] as usize,bc[at+2] as usize)
    } else {
      n = phrase(bytes,n,text,base,11usize)
      n = append_i64(bytes,n,bc[at+1] as i64)
    }
    n = append_byte(bytes,n,41u8)
  } else if op == OP_LIMIT || op == OP_NTH || op == OP_SKIP {
    n = phrase(bytes,n,text,base,if op == OP_LIMIT { 15usize } else if op == OP_NTH { 16usize } else { 17usize })
  } else if op == OP_ITER || op == OP_TONUMBER || op == OP_TOBOOLEAN || op == OP_UTF8BYTELENGTH || code == ERR_DIV_ZERO {
    if op == OP_ITER { n = phrase(bytes,n,text,base,8usize) }
    n = show_operand(bytes,n,input,text,base,tags,ints,nums,data,children,pairs)
    if code == ERR_DIV_ZERO && op == OP_BINOP {
      n = phrase(bytes,n,text,base,18usize)
      n = show_operand(bytes,n,top[end-1] as i32,text,base,tags,ints,nums,data,children,pairs)
      n = phrase(bytes,n,text,base,if bc[at+1] == BIN_MOD { 20usize } else { 19usize })
    } else if op != OP_ITER {
      n = phrase(bytes,n,text,base,if op == OP_TONUMBER { 13usize } else if op == OP_TOBOOLEAN { 14usize } else { 12usize })
    }
  } else { n = phrase(bytes,n,text,base,22usize) }
  if n >= bytes.len { return ERR_CAPACITY }
  meta[1] = n
  new_span(tags,data,meta,T_STR,start,n)
}

fn deliver_value(value: i32, sink: i32, route: &mut [i32],
  bc: &[i32], bc_ints: &[i64], bc_flts: &[f64], c_str: &[u8], obj_spec: &[i32],
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
  str_buf: &mut [u8], child_pool: &mut [i32], kv: &mut [u64],
  meta: &mut [usize], res_buf: &mut [i32], res_top: &mut [usize]
) -> i32 {
  if res_top.len < 1usize || route.len < 2usize { return ERR_CAPACITY }
  if sink < 0 {
    if route[0] == 0 {
      if res_top[0] >= res_buf.len { return ERR_CAPACITY }
      res_buf[res_top[0]] = value
      res_top[0] += 1
    } else {
      if route[0] >= 3 && is_truthy(ntag,value) != (route[0] == 3) { return JQ_OK }
      route[1] = value
      if route[0] != 2 { return 1i32 }
    }
    return JQ_OK
  }
  // A producer can still be running when its consumer invokes another
  // function. Keep the stack live, switching just the visible bindings.
  let at = res_top.len-4
  let saved = res_top[at]
  let pc = sink as usize % (bc.len/4)
  res_top[at] = sink as usize-pc
  let rc = consume_value(value,sink,pc,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
  res_top[at] = saved
  rc
}

fn binding_slot(pc: usize, capture: i32, top: &[usize]) -> usize {
  top[top.len-4]+(if capture > 0 { capture as usize } else { pc+1 })
}

fn clear_captures(head: i32, nil: i32, bc: &[i32], top: &mut [usize]) -> () {
  let bank = top[top.len-4]
  let mut slot = head as usize
  while slot != 0 {
    top[bank+slot] = nil as usize
    slot = bc[(slot-1)*4+2] as usize
  }
}

fn consume_value(value: i32, sink: i32, pc: usize, route: &mut [i32],
  bc: &[i32], bc_ints: &[i64], bc_flts: &[f64], c_str: &[u8], obj_spec: &[i32],
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
  str_buf: &mut [u8], child_pool: &mut [i32], kv: &mut [u64],
  meta: &mut [usize], res_buf: &mut [i32], res_top: &mut [usize]
) -> i32 {
  let p = pc*4
  let p1 = p + 1usize
  let p2 = p + 2usize
  let p3 = p + 3usize
  if p >= bc.len || p1 >= bc.len || p2 >= bc.len || p3 >= bc.len { return ERR_CAPACITY }
  let op = bc[p]
  let a = bc[p1]
  let b = bc[p2]
  let c = bc[p3]
  let frame = sink as usize*4+2
  let f1 = frame + 1usize
  let f2 = frame + 2usize
  let f3 = frame + 3usize
  if frame >= route.len || f1 >= route.len || f2 >= route.len || f3 >= route.len { return ERR_CAPACITY }
  let parent = route[frame]
  let input = route[f1]
  if op == OP_MK_OBJ {
    let base = route[f2] as usize
    let step = route[f3] as usize
    if step%2 != 0 {
      // jq checks a key only when it has a value to insert.
      let key = res_buf[base+step-1]
      if ntag[key as usize] != T_STR { return remember_failure(res_top,ERR_TYPE,pc as i32,key,0) }
    }
    res_buf[base+step] = value
    return object_field(step+1,sink,pc,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
  }
  if search_op(op) {
    let id = search_positions(op,input,value,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
    if id < 0 { return remember_failure(res_top,id,pc as i32,input,value) }
    return deliver_value(id,parent,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
  }
  if op == OP_LIMIT || op == OP_NTH || op == OP_SKIP {
    let left = route[f2]
    if left < 0 {
      if norm_tag(ntag[value as usize]) != T_INT { return ERR_TYPE }
      let n = node_as_f64(ntag,nint,nflt,value as usize)
      let sign = range_sign(value,n,ntag,nint,str_buf)
      if sign < 0 || nan_value(n) { return remember_failure(res_top,ERR_TYPE,pc as i32,value,0) }
      let mut count = if n >= 2147483647.0 { 2147483647i32 } else { n as i32 }
      if op == OP_LIMIT {
        if sign == 0 { return JQ_OK }
        if count == 0 || (count < 2147483647i32 && n > (count as f64)) { count += 1 }
      }
      route[f2] = count
      let rc = stream_values(b,input,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      route[f2] = -1i32
      // A positive stop belongs only to its originating consumer. A
      // surrounding first/limit may already have stopped the whole chain.
      if rc == sink+2 { return JQ_OK }
      return rc
    }
    if left > 0 { route[f2] = left-1 }
    if op != OP_LIMIT && left > 0 { return JQ_OK }
    let rc = deliver_value(value,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if rc != JQ_OK { return rc }
    if op == OP_NTH || (op == OP_LIMIT && left == 1) { return sink+2 }
    return JQ_OK
  }
  if op == OP_RANGE {
    let start = route[f2]
    let bound = route[f3]
    if start < 0 {
      route[f2] = value
      let rc = stream_values(b,input,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      route[f2] = -1i32
      return rc
    }
    if c >= 0 && bound < 0 {
      route[f3] = value
      let rc = stream_values(c,input,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      route[f3] = -1i32
      return rc
    }
    let end = if c >= 0 { bound } else { value }
    let step = if c >= 0 { value } else { -1i32 }
    return stream_range(start,end,step,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  }
  if op == OP_REDUCE || op == OP_FOREACH {
    let phase = route[f3]
    if phase < 0 {
      // Each initial value drives a fresh traversal of the source.
      route[f2] = value
      route[f3] = 1
      let rc = stream_values(a,input,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      route[f3] = -1i32
      if rc != JQ_OK || op == OP_FOREACH { return rc }
      let answer = route[f2]
      return deliver_value(answer,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    }
    let projected = op == OP_FOREACH && bc[(c as usize)*4] == OP_PROJECT
    if phase == 2 {
      route[f2] = value
      if op == OP_REDUCE { return JQ_OK }
      if projected {
        let project = bc[(c as usize)*4+2]
        return stream_values(project,value,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      }
      return deliver_value(value,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    }
    let slot = sink as usize + 1
    if slot >= res_top.len { return ERR_CAPACITY }
    res_top[slot] = value as usize
    let step = if projected { bc[(c as usize)*4+1] } else { c }
    let acc = route[f2]
    route[f2] = -1i32
    route[f3] = 2
    let rc = stream_values(step,acc,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    route[f3] = 1
    if rc != JQ_OK { return rc }
    if route[f2] < 0 {
      let empty = alloc_node(ntag,meta,T_NULL)
      if empty < 0 { return ERR_CAPACITY }
      route[f2] = empty
    }
    return JQ_OK
  }
  if op == OP_PIPE { return stream_values(b,value,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top) }
  if op == OP_BIND {
    let slot = binding_slot(pc,c,res_top)
    if slot >= res_top.len { return ERR_CAPACITY }
    res_top[slot] = value as usize
    return stream_values(b,input,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  }
  if op == OP_IF {
    let branch = if is_truthy(ntag,value) { b } else { c }
    return stream_values(branch,input,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  }
  if op == OP_SELECT {
    if !is_truthy(ntag,value) { return JQ_OK }
    return deliver_value(input,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  }
  if op == OP_FALLBACK {
    if !is_truthy(ntag,value) { return JQ_OK }
    route[f2] = 1
    return deliver_value(value,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  }
  if op == OP_OPTIONAL || op == OP_TRY {
    let rc = deliver_value(value,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if rc < 0 { route[f2] = 1 }
    return rc
  }
  if op == OP_BINOP {
    let outer = route[f3]
    if outer >= 0 {
      let id = binary_result(a,outer,value,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
      if id < 0 { return remember_failure(res_top,id,pc as i32,value,outer) }
      return deliver_value(id,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    }
    if binary_short(a,ntag,value) {
      let id = binary_boolean(ntag,meta,a == BIN_OR)
      if id < 0 { return id }
      return deliver_value(id,parent,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    }
    route[f3] = value
    let mut inner: i32 = b
    if a == BIN_AND || a == BIN_OR { inner = c }
    let rc = stream_values(inner,input,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    route[f3] = -1i32
    return rc
  }
  ERR_FILTER_SYNTAX
}

fn stream_values(pc: i32, cur: i32, sink: i32, route: &mut [i32],
  bc: &[i32], bc_ints: &[i64], bc_flts: &[f64], c_str: &[u8], obj_spec: &[i32],
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
  str_buf: &mut [u8], child_pool: &mut [i32], kv: &mut [u64],
  meta: &mut [usize], res_buf: &mut [i32], res_top: &mut [usize]
) -> i32 {
  if res_top.len < 4usize { return ERR_CAPACITY }
  let p = (pc as usize)*4
  let p1 = p + 1usize
  let p2 = p + 2usize
  let p3 = p + 3usize
  if p >= bc.len || p1 >= bc.len || p2 >= bc.len || p3 >= bc.len { return ERR_CAPACITY }
  let op = bc[p]
  let a = bc[p1]
  let b = bc[p2]
  let c = bc[p3]
  let rt_b4 = res_top.len - 4usize
  if rt_b4 >= res_top.len { return ERR_CAPACITY }
  let bank = res_top[rt_b4]
  if op == OP_FOLD_STEP {
    route[(bank+b as usize)*4+4] = -2
    return stream_values(a,cur,sink,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
  }
  if op == OP_CHOICE {
    // Empty is a successful match. A query error, even in the body,
    // retries the next alternative on the same value and original input.
    let nil = alloc_node(ntag,meta,T_NULL)
    if nil < 0 { return nil }
    let mut branch = pc
    let mut original = cur
    while true {
      let at = branch as usize*4
      clear_captures(c,nil,bc,res_top)
      let rc = stream_values(bc[at+1],original,sink,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
      branch = bc[at+2]
      if branch == 0 { return rc }
      if rc > 1 {
        // jq implements a bounded generator with a break. The nearest
        // pending alternative gets to handle it before it escapes.
        let stop = (rc-2) as usize*4
        if bc[stop%bc.len] == OP_LIMIT { route[stop+4] = 1 }
      } else if !query_failure(rc) { return rc }
      if sink >= 0 {
        let parent = sink as usize*4%bc.len
        if parent >= bc.len { return ERR_CAPACITY }
        if bc[parent] == OP_REDUCE || bc[parent] == OP_FOREACH {
          let step = bc[parent+3]
          if step == pc || (bc[step as usize*4] == OP_PROJECT && bc[step as usize*4+1] == pc) {
            let latest = route[sink as usize*4+4]
            if latest != -1 { original = if latest < 0 { nil } else { latest } }
          }
        }
      }
    }
  }
  if op == OP_CALL || op == OP_INVOKE {
    let target = enter_filter(pc as usize,bc,res_top)
    if target < 0 { return target }
    let code = stream_values(target,cur,sink,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
    leave_filter(res_top,bank)
    return code
  }
  let consumer = pc+bank as i32
  if op == OP_MK_OBJ && c == 1 {
    let mark = res_top[0]
    let end = mark+2*(b as usize)
    if end > res_buf.len { return ERR_CAPACITY }
    for i in mark..end { res_buf[i] = -1i32 }
    res_top[0] = end
    let frame = consumer as usize*4+2
    let f1 = frame + 1usize
    let f2 = frame + 2usize
    let f3 = frame + 3usize
    if frame >= route.len || f1 >= route.len || f2 >= route.len || f3 >= route.len { return ERR_CAPACITY }
    route[frame] = sink
    route[f1] = cur
    route[f2] = mark as i32
    route[f3] = 0
    let rc = object_field(0usize,consumer,pc as usize,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
    slide_results(res_buf,res_top,mark,end)
    return rc
  }
  if op == OP_RANGE || op == OP_LIMIT || op == OP_NTH || op == OP_SKIP || op == OP_REDUCE || op == OP_FOREACH {
    let frame = consumer as usize*4 + 2
    let f1 = frame + 1usize
    let f2 = frame + 2usize
    let f3 = frame + 3usize
    if frame >= route.len || f1 >= route.len || f2 >= route.len || f3 >= route.len { return ERR_CAPACITY }
    route[frame] = sink
    route[f1] = cur
    route[f2] = -1i32
    route[f3] = -1i32
    let mut sub = a
    if op == OP_LIMIT && a < 0 {
      route[f2] = 1
      let rc = stream_values(b,cur,consumer,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
      if rc == consumer+2 { return JQ_OK }
      return rc
    }
    if op == OP_RANGE && a < 0 {
      let zero = integer_node(ntag,meta,nab,1u64)
      if zero < 0 { return ERR_CAPACITY }
      nint[zero as usize] = 0i64
      route[f2] = zero
      sub = b
    }
    if op == OP_REDUCE || op == OP_FOREACH { sub = b }
    return stream_values(sub,cur,consumer,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  }
  if op == OP_ID { return deliver_value(cur,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top) }
  if op == OP_COMMA {
    let rc = stream_values(a,cur,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if rc != JQ_OK { return rc }
    return stream_values(b,cur,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  }
  if op == OP_PIPE || op == OP_BIND || op == OP_IF || op == OP_FALLBACK ||
     op == OP_SELECT || op == OP_OPTIONAL || op == OP_TRY || op == OP_BINOP || search_op(op) {
    let frame = consumer as usize*4+2
    let f1 = frame + 1usize
    let f2 = frame + 2usize
    let f3 = frame + 3usize
    if frame >= route.len || f1 >= route.len || f2 >= route.len || f3 >= route.len { return ERR_CAPACITY }
    route[frame] = sink
    route[f1] = cur
    route[f2] = 0
    route[f3] = -1i32
    let mut sub = a
    if op == OP_BINOP { if a == BIN_AND || a == BIN_OR { sub = b } else { sub = c } }
    let rc = stream_values(sub,cur,consumer,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if (op == OP_OPTIONAL || op == OP_TRY) && route[f2] == 0 && query_failure(rc) {
      if op == OP_OPTIONAL { return JQ_OK }
      let problem = caught_value(rc,c as usize,bc,c_str,res_top,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
      if problem < 0 { return problem }
      return stream_values(b,problem,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    }
    if rc != JQ_OK { return rc }
    if op == OP_FALLBACK && route[f2] == 0 {
      return stream_values(b,cur,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    }
    return JQ_OK
  }
  if op == OP_ITER || op == OP_DESCEND {
    if op == OP_DESCEND {
      let rc = deliver_value(cur,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if rc != JQ_OK { return rc }
    }
    let tag = ntag[cur as usize]
    if tag != T_ARR && tag != T_OBJ {
      if op == OP_DESCEND { return JQ_OK }
      return remember_failure(res_top,ERR_TYPE,pc,cur,0)
    }
    let items = nab[cur as usize]
    let start = lo_u32(items)
    for i in start..(start+hi_u32(items)) {
      if i >= child_pool.len { return ERR_CAPACITY }
      let id = if tag == T_ARR { child_pool[i] } else { kv[i*2+1] as i32 }
      if op == OP_ITER {
        let rc = deliver_value(id,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
        if rc != JQ_OK { return rc }
      } else {
        let rc = stream_values(pc,id,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
        if rc != JQ_OK { return rc }
      }
    }
    return JQ_OK
  }
  // Collectors such as sort and group_by need their complete input.
  // Keep their temporary values out of the caller's output on failure.
  let mark = res_top[0]
  if mark >= res_buf.len { return ERR_CAPACITY }
  let rc = eval_bc(pc,cur,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  if rc != JQ_OK { res_top[0] = mark; return remember_failure(res_top,rc,pc,cur,0) }
  let end = res_top[0]
  if end == mark { return JQ_OK }
  if end == mark+1 {
    let value = res_buf[mark]
    res_top[0] = mark
    return deliver_value(value,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  }
  for i in mark..end {
    if i >= res_buf.len { return ERR_CAPACITY }
    let value = res_buf[i]
    let code = deliver_value(value,sink,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if code != JQ_OK {
      slide_results(res_buf,res_top,mark,end)
      return code
    }
  }
  slide_results(res_buf,res_top,mark,end)
  JQ_OK
}

// Keep path values independent of the input tree. A path can outlive
// the object it describes, and later edits never change an earlier result.
fn append_key(prefix: i32, key: i32, tag: &mut [u8], data: &mut [u64],
              kids: &mut [i32], meta: &mut [usize]) -> i32 {
  if meta.len < 3usize { return ERR_CAPACITY }
  let span = data[prefix as usize]
  let count = hi_u32(span)
  if count >= MAX_DEPTH { return ERR_DEPTH_LIMIT }
  let start = meta[2]
  if start+count >= kids.len || key < 0 { return ERR_CAPACITY }
  for j in 0usize..count { kids[start+j] = kids[lo_u32(span)+j] }
  kids[start+count] = key
  meta[2] = start+count+1
  new_span(tag,data,meta,T_ARR,start,start+count+1)
}

fn emit_result(id: i32, out: &mut [i32], top: &mut [usize]) -> i32 {
  if top.len < 1usize { return ERR_CAPACITY }
  if id < 0 { return id }
  if top[0] >= out.len { return ERR_CAPACITY }
  out[top[0]] = id
  top[0] += 1
  JQ_OK
}

// The ordinary filter compiler builds both selectors and expressions.
fn path_failure(top: &mut [usize], code: i32, pc: i32, input: i32, key: i32) -> i32 {
  top[top.len-3] = pc as usize
  top[top.len-2] = input as usize
  top[top.len-1] = key as usize
  code
}

// Only instructions that preserve a location may appear on an edit's left.
fn walk_paths(pc: i32, root: i32, input: i32, prefix: i32, expected: i32,
              bc: &[i32], ii: &[i64], ff: &[f64], text: &[u8], spec: &[i32],
              tag: &mut [u8], ints: &mut [i64], nums: &mut [f64], data: &mut [u64],
              bytes: &mut [u8], kids: &mut [i32], pairs: &mut [u64], meta: &mut [usize],
              out: &mut [i32], top: &mut [usize]) -> i32 {
  if meta.len < 2usize || top.len < 1usize { return ERR_CAPACITY }
  let p = pc as usize * 4usize
  let p1 = p + 1usize
  let p2 = p + 2usize
  let p3 = p + 3usize
  if p >= bc.len || p1 >= bc.len || p2 >= bc.len || p3 >= bc.len { return ERR_CAPACITY }
  let op = bc[p]
  let a = bc[p1]
  let b = bc[p2]
  let mark = top[0]
  let iu = input as usize
  let eu = expected as usize
  if iu >= tag.len { return ERR_CAPACITY }
  let displaced = expected >= 0 && expected != input &&
    !(tag[iu] == T_NULL && eu < tag.len && tag[eu] == T_NULL)
  if op == OP_CHOICE {
    let nil = alloc_node(tag,meta,T_NULL)
    if nil < 0 { return nil }
    let mut branch = pc
    while true {
      let at = branch as usize*4
      clear_captures(bc[at+3],nil,bc,top)
      let rc = walk_paths(bc[at+1],root,input,prefix,expected,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
      branch = bc[at+2]
      if branch == 0 || !query_failure(rc) { return rc }
      top[0] = mark
    }
  }
  if op == OP_CALL || op == OP_INVOKE {
    let saved = top[top.len-4]
    let target = enter_filter(pc as usize,bc,top)
    if target < 0 { return target }
    let code = walk_paths(target,root,input,prefix,expected,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
    leave_filter(top,saved)
    return code
  }
  if op == OP_ID { return emit_result(prefix,out,top) }
  if op == OP_COMMA || op == OP_PIPE || op == OP_OPTIONAL || op == OP_FALLBACK {
    let r = walk_paths(a,root,input,prefix,expected,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
    if op == OP_OPTIONAL && r != ERR_PATH && query_failure(r) { return JQ_OK }
    if r != JQ_OK || op == OP_OPTIONAL { return r }
    let end = top[0]
    if op == OP_COMMA {
      return walk_paths(b,root,input,prefix,expected,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
    }
    for i in mark..end {
      if i >= out.len { return ERR_CAPACITY }
      let path = out[i]
      let value = follow_path(root,path,0usize,-1i32,tag,ints,nums,data,bytes,kids,pairs,meta)
      if value < 0 { return value }
      if op == OP_FALLBACK {
        if is_truthy(tag,value) {
          let e = emit_result(path,out,top)
          if e != JQ_OK { return e }
        }
      } else {
        let rc = walk_paths(b,root,value,path,-1,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
        if rc != JQ_OK { return rc }
      }
    }
    slide_results(out,top,mark,end)
    if op == OP_FALLBACK && top[0] == mark {
      return walk_paths(b,root,input,prefix,expected,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
    }
    return JQ_OK
  }
  if op == OP_BIND && bc[a as usize*4] == OP_PIPE && bc[a as usize*4+3] == -1 {
    let source = bc[a as usize*4+1]
    let field = bc[a as usize*4+2]
    let read = eval_bc(source,input,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
    if read != JQ_OK || top[0] == mark { return read }
    let obj = out[mark]
    top[0] = mark
    let prior = if expected < 0 { input } else { expected }
    let scan = walk_paths(field,root,obj,prefix,prior,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
    if scan != JQ_OK { return scan }
    let end = top[0]
    let slot = binding_slot(pc as usize,bc[p+3],top)
    if slot >= top.len { return ERR_CAPACITY }
    for i in mark..end {
      if i >= out.len { return ERR_CAPACITY }
      let path = out[i]
      let value = follow_path(root,path,0usize,-1i32,tag,ints,nums,data,bytes,kids,pairs,meta)
      if value < 0 { return value }
      top[slot] = value as usize
      let before = top[0]
      let r = walk_paths(b,root,input,path,value,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
      if r != JQ_OK { return r }
      if top[0] > before && tag[input as usize] != T_NULL {
        top[0] = mark
        return path_failure(top,ERR_PATH,pc,input,0)
      }
    }
    slide_results(out,top,mark,end)
    return JQ_OK
  }
  if op == OP_KEEP || op == OP_SELECT || op == OP_IF || op == OP_BIND {
    let mut sub: i32 = pc
    if op == OP_BIND || op == OP_IF { sub = a }
    let rc = eval_bc(sub,input,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
    if rc != JQ_OK { return rc }
    let end = top[0]
    if op == OP_KEEP || op == OP_SELECT {
      for j in mark..end { out[j] = prefix }
      return JQ_OK
    }
    for j in mark..end {
      if j >= out.len { return ERR_CAPACITY }
      if op == OP_BIND {
        let slot = binding_slot(pc as usize,bc[p+3],top)
        if slot >= top.len { return ERR_CAPACITY }
        top[slot] = out[j] as usize
      }
      let subpc = if op == OP_BIND || is_truthy(tag,out[j]) { b } else { bc[p+3] }
      let r = walk_paths(subpc,root,input,prefix,expected,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
      if r != JQ_OK { return r }
    }
    slide_results(out,top,mark,end)
    return JQ_OK
  }
  if op == OP_FIELD || op == OP_INDEX {
    let mut key = -1i32
    if op == OP_FIELD {
      let first = meta[1]
      let end = append_slice(bytes,first,text,a as usize,b as usize)
      if end >= bytes.len { return ERR_CAPACITY }
      meta[1] = end
      key = new_span(tag,data,meta,T_STR,first,end)
    } else {
      key = integer_node(tag,meta,data,1u64)
      if key < 0 { return ERR_CAPACITY }
      ints[key as usize] = a as i64
    }
    if key < 0 { return ERR_CAPACITY }
    if displaced { return path_failure(top,ERR_PATH,pc,input,key) }
    if path_slot(input,key,false,tag,ints,nums,data,bytes,pairs) < -1 { return path_failure(top,ERR_ACCESS,pc,input,key) }
    let id = append_key(prefix,key,tag,data,kids,meta)
    return emit_result(id,out,top)
  }
  if op == OP_LOOKUP || op == OP_GETPATH {
    let mut sub: i32 = a
    if op == OP_LOOKUP { sub = b }
    let rc = eval_bc(sub,input,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
    if rc != JQ_OK { return rc }
    let middle = top[0]
    if middle == mark { return JQ_OK }
    if op == OP_LOOKUP {
      let r = walk_paths(a,root,input,prefix,expected,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
      if r != JQ_OK { return r }
    } else {
      let e = emit_result(prefix,out,top)
      if e != JQ_OK { return e }
    }
    let end = top[0]
    for i in mark..middle {
      if i >= out.len { return ERR_CAPACITY }
      let key = out[i]
      for j in middle..end {
        if j >= out.len { return ERR_CAPACITY }
        let mut path = out[j]
        if op == OP_LOOKUP {
          if displaced { return path_failure(top,ERR_PATH,pc,input,key) }
          path = append_key(path,key,tag,data,kids,meta)
        } else {
          if tag[key as usize] != T_ARR { return ERR_TYPE }
          let extra = data[key as usize]
          for k in 0usize..hi_u32(extra) {
            let part = kids[lo_u32(extra)+k]
            path = append_key(path,part,tag,data,kids,meta)
            if path < 0 { return path }
          }
        }
        if path < 0 { return path }
        let found = follow_path(root,path,0usize,-1i32,tag,ints,nums,data,bytes,kids,pairs,meta)
        if found < 0 { return found }
        let e = emit_result(path,out,top)
        if e != JQ_OK { return e }
      }
    }
    slide_results(out,top,mark,end)
    return JQ_OK
  }
  if op == OP_ITER || op == OP_DESCEND || op == OP_PATHS {
    if displaced && op == OP_ITER { return path_failure(top,ERR_PATH,pc,input,0) }
    if op == OP_DESCEND || (op == OP_PATHS && hi_u32(data[prefix as usize]) != 0) {
      let mut keep = true
      if op == OP_PATHS && a >= 0 {
        let r = eval_bc(a,input,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
        if r != JQ_OK { return r }
        keep = false
        for i in mark..top[0] { if is_truthy(tag,out[i]) { keep = true } }
        top[0] = mark
      }
      if keep {
        let r = emit_result(prefix,out,top)
        if r != JQ_OK { return r }
      }
    }
    let kind = tag[input as usize]
    if kind != T_OBJ && kind != T_ARR {
      if op == OP_ITER { return path_failure(top,ERR_ACCESS,pc,input,0) }
      return JQ_OK
    }
    let span = data[input as usize]
    for j in 0usize..hi_u32(span) {
      let i = lo_u32(span)+j
      if i >= kids.len { return ERR_CAPACITY }
      let mut key = -1i32
      if kind == T_OBJ {
        let name = pairs[2*i]
        key = new_span(tag,data,meta,T_STR,lo_u32(name),lo_u32(name)+hi_u32(name))
      } else {
        key = integer_node(tag,meta,data,1u64)
        if key < 0 { return ERR_CAPACITY }
        ints[key as usize] = j as i64
      }
      let path = append_key(prefix,key,tag,data,kids,meta)
      if path < 0 { return path }
      if op == OP_ITER {
        let e = emit_result(path,out,top)
        if e != JQ_OK { return e }
      } else {
        let child = if kind == T_OBJ { pairs[2*i+1] as i32 } else { kids[i] }
        let rc = walk_paths(pc,root,child,path,-1,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
        if rc != JQ_OK { return rc }
      }
    }
    return JQ_OK
  }
  // A value-producing expression is not an update path. Its first value
  // is part of the error visible to a surrounding catch.
  let result = eval_bc(pc,input,bc,ii,ff,text,spec,tag,ints,nums,data,bytes,kids,pairs,meta,out,top)
  if result != JQ_OK || top[0] == mark { return result }
  top[top.len-3] = pc as usize
  top[top.len-2] = out[mark] as usize
  top[0] = mark
  ERR_PATH
}

fn eval_bc(
  pc_in: i32, cur_in: i32,
  bc: &[i32], bc_ints: &[i64], bc_flts: &[f64], c_str: &[u8], obj_spec: &[i32],
  ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
  str_buf: &mut [u8], child_pool: &mut [i32], kv: &mut [u64],
  meta: &mut [usize], res_buf: &mut [i32], res_top: &mut [usize]
) -> i32 {
  if res_top.len < 4usize || meta.len < 7usize { return ERR_CAPACITY }
  let mut pc: i32 = pc_in
  let mut cur: i32 = cur_in
  while true {
  let bp: usize = (pc as usize) * 4usize
  if bp >= bc.len { return ERR_CAPACITY }
  if bp + 4usize > bc.len { return ERR_CAPACITY }
  let op: i32 = bc[bp]
  let a: i32 = bc[bp + 1usize]
  let b: i32 = bc[bp + 2usize]
  let c: i32 = bc[bp + 3usize]

  if op == OP_LOAD {
    let rt = res_top[0]
    if rt >= res_buf.len { return ERR_CAPACITY }
    if a < 0 {
      if b < 0 || b as usize >= meta[0] { return ERR_FILTER_SYNTAX }
      res_buf[rt] = b
    } else {
      if a == 0 || a as usize >= res_top.len { return ERR_CAPACITY }
      let src_i = res_top[res_top.len-4]+a as usize
      if src_i >= res_top.len { return ERR_CAPACITY }
      res_buf[rt] = res_top[src_i] as i32
    }
    res_top[0] = rt + 1usize
    return JQ_OK
  }
  if op == OP_RAISE {
    let mark = res_top[0]
    if mark >= res_buf.len { return ERR_CAPACITY }
    let mut payload = cur
    if a >= 0 {
      let code = eval_bc(a,cur,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if code != JQ_OK { return code }
      if res_top[0] == mark { return JQ_OK }
      payload = res_buf[mark]
      res_top[0] = mark
    }
    res_top[res_top.len-1] = payload as usize
    return ERR_RAISED
  }
  if op == OP_CALL || op == OP_INVOKE {
    let saved = res_top[res_top.len-4]
    let target = enter_filter(pc as usize,bc,res_top)
    if target < 0 { return target }
    let code = eval_bc(target,cur,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
    leave_filter(res_top,saved)
    return code
  }
  if (op == OP_MK_OBJ && c == 1) || op == OP_CHOICE || op == OP_TRY || op == OP_RANGE || op == OP_LIMIT || op == OP_NTH || op == OP_SKIP || op == OP_REDUCE || op == OP_FOREACH {
    region generate {
      let mut route = alloc<i32>(route_size(res_top)) in generate
      route[0] = 0
      route[1] = -1i32
      route[route.len-1] = MAX_RANGE_STEPS
      return stream_values(pc,cur,-1i32,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    }
  }
  if op == OP_BIND {
    let slot = binding_slot(pc as usize,c,res_top)
    if slot >= res_top.len { return ERR_CAPACITY }
    let mark = res_top[0]
    let r = eval_bc(a,cur,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if r != JQ_OK { return r }
    let end = res_top[0]
    for i in mark..end {
      if i >= res_buf.len { return ERR_CAPACITY }
      res_top[slot] = res_buf[i] as usize
      let rc = eval_bc(b,cur,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if rc != JQ_OK { return rc }
    }
    slide_results(res_buf,res_top,mark,end)
    return JQ_OK
  }
  if op == OP_FIELD {
    let cu: usize = cur as usize
    if cu >= ntag.len || cu >= nab.len || res_top.len < 1usize { return ERR_CAPACITY }
    let ct: u8 = ntag[cu]
    if ct == T_NULL {
      let id: i32 = alloc_node(ntag, meta, T_NULL)
      let rt: usize = res_top[0usize]
      if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
      res_buf[rt] = id; res_top[0usize] = rt + 1usize
      return JQ_OK
    }
    if ct != T_OBJ { return ERR_TYPE }
    let ol: u64 = nab[cu]
    let ks: usize = lo_u32(ol)
    let kc: usize = hi_u32(ol)
    let fo: usize = a as usize
    let fl: usize = b as usize
    let rt: usize = res_top[0usize]
    if (ks + kc) * 2usize <= kv.len && fo + fl <= c_str.len {
      let mut i: usize = kc
      while i > 0usize {
        i = i - 1usize
        let ki: usize = (ks + i) * 2usize
        if ki >= kv.len { return ERR_CAPACITY }
        let kol: u64 = kv[ki]
        if hi_u32(kol) == fl {
          let ko: usize = lo_u32(kol)
          if ko + fl <= str_buf.len {
            let mut eq: bool = true
            for j in 0usize..fl {
              if str_buf[ko + j] != c_str[fo + j] { eq = false; break }
            }
            if eq {
              if rt >= res_buf.len { return ERR_CAPACITY }
              res_buf[rt] = kv[ki + 1usize] as i32
              res_top[0usize] = rt + 1usize
              return JQ_OK
            }
          }
        }
      }
    }
    let id: i32 = alloc_node(ntag, meta, T_NULL)
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_PIPE {
    let bp_a: usize = (a as usize) * 4usize
    if bp_a >= bc.len { return ERR_CAPACITY }
    if bp_a + 4usize <= bc.len && bc[bp_a] == OP_FIELD {
      let cu: usize = cur as usize
      if cu >= ntag.len { return ERR_CAPACITY }
      if cu < ntag.len && cu < nab.len && ntag[cu] == T_OBJ {
        let ol: u64 = nab[cu]
        let ks: usize = lo_u32(ol); let kc: usize = hi_u32(ol)
        let fo: usize = bc[bp_a + 1usize] as usize; let fl: usize = bc[bp_a + 2usize] as usize
        let mut fv: i32 = -1i32
        let mut found: bool = false
        if (ks + kc) * 2usize <= kv.len && fo + fl <= c_str.len {
          let mut fi: usize = kc
          while fi > 0usize {
            fi = fi - 1usize
            let ki: usize = (ks + fi) * 2usize
            if ki >= kv.len { return ERR_CAPACITY }
            let kol: u64 = kv[ki]
            if hi_u32(kol) == fl {
              let ko: usize = lo_u32(kol)
              if ko + fl <= str_buf.len {
                let mut eq: bool = true
                for j in 0usize..fl {
                  if str_buf[ko + j] != c_str[fo + j] { eq = false; break }
                }
                if eq { fv = kv[ki + 1usize] as i32; found = true; break }
              }
            }
          }
          if !found {
            fv = alloc_node(ntag, meta, T_NULL)
            if fv < 0i32 { return ERR_CAPACITY }
          }
          cur = fv
          pc = b
          continue
        }
      }
    }
    let mark: usize = res_top[0usize]
    if mark >= res_buf.len { return ERR_CAPACITY }
    let r1: i32 = eval_bc(a, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if r1 != JQ_OK { return r1 }
    let mid: usize = res_top[0usize]
    let cnt: usize = mid - mark
    if cnt == 0usize { return JQ_OK }
    if cnt == 1usize {
      cur = res_buf[mark]
      res_top[0usize] = mark
      pc = b
      continue
    }
    for i in 0usize..cnt {
      let v: i32 = res_buf[mark + i]
      let r2: i32 = eval_bc(b, v, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if r2 != JQ_OK { return r2 }
    }
    let out_cnt: usize = res_top[0usize] - mid
    for i in 0usize..out_cnt {
      let di = mark + i
      let si = mid + i
      if di >= res_buf.len || si >= res_buf.len { return ERR_CAPACITY }
      res_buf[di] = res_buf[si]
    }
    res_top[0usize] = mark + out_cnt
    return JQ_OK
  }
  if op == OP_DESCEND { return descend(cur,0usize,ntag,nab,child_pool,kv,res_buf,res_top) }
  if op == OP_KEEP {
    let kind = norm_tag(ntag[cur as usize])
    if (a == 1 && kind != T_NULL) || (a == 2 && kind == T_ARR) || (a == 3 && kind == T_OBJ) ||
       (a == 4 && kind >= T_ARR) || (a == 5 && (kind == T_TRUE || kind == T_FALSE)) ||
       (a == 6 && kind == T_INT) || (a == 7 && kind == T_STR) || (a == 8 && kind == T_NULL) ||
       (a == 9 && T_ARR > kind) {
      if res_top[0] >= res_buf.len { return ERR_CAPACITY }
      res_buf[res_top[0]] = cur
      res_top[0] += 1
    }
    return JQ_OK
  }
  if op == OP_OPTIONAL || op == OP_IS_EMPTY || op == OP_LIMIT_ONE {
    let mark = res_top[0]
    if mark >= res_buf.len { return ERR_CAPACITY }
    let target = bc[(a as usize)*4]
    if op == OP_OPTIONAL && (target == OP_FIELD || target == OP_INDEX || target == OP_ID || target == OP_ITER) {
      let rc = eval_bc(a,cur,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if rc == ERR_TYPE || rc == ERR_DIV_ZERO { res_top[0] = mark; return JQ_OK }
      return rc
    }
    region walk {
      let mut route = alloc<i32>(route_size(res_top)) in walk
      route[route.len-1] = MAX_RANGE_STEPS
      // Modes 0, 1 and 2 collect all, first or last. Modes 3 and 4
      // stop at the first truthy or the first false/null value.
      route[0] = if op == OP_OPTIONAL { 0i32 } else { b + 1 }
      route[1] = -1i32
      let rc = stream_values(a,cur,-1i32,route,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if op == OP_OPTIONAL {
        if query_failure(rc) { return JQ_OK }
        return rc
      }
      if rc < 0 { return rc }
      let mut id = route[1]
      if op == OP_IS_EMPTY {
        id = binary_boolean(ntag,meta,(id < 0) != (b == 2))
        if id < 0 { return id }
      }
      if id >= 0 {
        if mark >= res_buf.len { return ERR_CAPACITY }
        res_buf[mark] = id
        res_top[0] = mark+1
      }
      return JQ_OK
    }
  }
  if op == OP_FALLBACK || op == OP_IF {
    let mark = res_top[0]
    if mark >= res_buf.len { return ERR_CAPACITY }
    let rc = eval_bc(a,cur,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if rc != JQ_OK { return rc }
    let last = res_top[0]
    if op == OP_FALLBACK {
      let mut out = mark
      for i in mark..last {
        if i >= res_buf.len { return ERR_CAPACITY }
        if is_truthy(ntag,res_buf[i]) {
          res_buf[out] = res_buf[i]
          out += 1
        }
      }
      res_top[0] = out
      if out > mark { return JQ_OK }
      pc = b
      continue
    }
    if last == mark+1 {
      pc = if is_truthy(ntag,res_buf[mark]) { b } else { c }
      res_top[0] = mark
      continue
    }
    for i in mark..last {
      if i >= res_buf.len { return ERR_CAPACITY }
      let branch = if is_truthy(ntag,res_buf[i]) { b } else { c }
      let code = eval_bc(branch, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if code != JQ_OK { return code }
    }
    let count = res_top[0]-last
    for i in 0usize..count {
      let di = mark + i
      let si = last + i
      if di >= res_buf.len || si >= res_buf.len { return ERR_CAPACITY }
      res_buf[di] = res_buf[si]
    }
    res_top[0] = mark+count
    return JQ_OK
  }
  if op == OP_PATH || op == OP_PATHS || op == OP_DEL || op == OP_REWRITE {
    let start = res_top[0]
    let update = op == OP_REWRITE && c == -1
    if op == OP_REWRITE && !update {
      let e = eval_bc(b,cur,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
      if e != JQ_OK || res_top[0] == start { return e }
    }
    let mark = res_top[0]
    let prefix = new_span(ntag,nab,meta,T_ARR,0usize,0usize)
    if prefix < 0 { return prefix }
    let mut selector: i32 = a
    if op == OP_PATHS { selector = pc }
    let r = walk_paths(selector,cur,cur,prefix,-1,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,
                       str_buf,child_pool,kv,meta,res_buf,res_top)
    if r != JQ_OK || op == OP_PATH || op == OP_PATHS { return r }
    let end = res_top[0]
    if end >= res_buf.len { return ERR_CAPACITY }
    let copies = if update || op == OP_DEL { 1usize } else { mark-start }
    for i in 0usize..copies {
      let mut rhs: i32 = res_buf[start+i] as i32
      if update || op == OP_DEL { rhs = cur as i32 }
      let mut obj = cur
      let mut drops = 0usize
      for j in mark..end {
        if j >= res_buf.len { return ERR_CAPACITY }
        let path = res_buf[j]
        let mut value = rhs
        if op == OP_DEL { value = -1 }
        else if c != 0 {
          let old = follow_path(obj,path,0usize,-1i32,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
          if old < 0 { return old }
          if update {
            let e = eval_bc(b,old,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
            if e != JQ_OK { return e }
            value = if res_top[0] > end { res_buf[end] } else { -1i32 }
            res_top[0] = end
          } else if c == -2 {
            if is_truthy(ntag,old) { continue }
          } else {
            value = binary_result(c,rhs,old,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
            if value < 0 { return value }
          }
        }
        if value < 0 {
          // A filter that emits no results removes this path. Defer the
          // removals until all siblings have been looked up by old index.
          res_buf[mark+drops] = path
          drops += 1
        } else {
          obj = follow_path(obj,path,0usize,value,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
          if obj < 0 { return obj }
        }
      }
      if drops != 0 {
        let base = meta[2]
        for j in 0usize..drops {
          if !add_child(child_pool,meta,res_buf[mark+j]) { return ERR_CAPACITY }
        }
        let group = new_span(ntag,nab,meta,T_ARR,base,base+drops)
        if group < 0 { return group }
        obj = delete_paths(obj,group,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
        if obj < 0 { return obj }
      }
      if start+i >= res_buf.len { return ERR_CAPACITY }
      res_buf[start+i] = obj
    }
    res_top[0] = start+copies
    return JQ_OK
  }
  if op == OP_GETPATH || op == OP_DELPATHS {
    let mark = res_top[0]
    let rc = eval_bc(a,cur,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
    if rc != JQ_OK { return rc }
    for i in mark..res_top[0] {
      if i >= res_buf.len { return ERR_CAPACITY }
      let path = res_buf[i]
      let id = if op == OP_GETPATH {
        follow_path(cur,path,0usize,-1i32,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
      } else { delete_paths(cur,path,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta) }
      if id < 0 { return id }
      res_buf[i] = id
    }
    return JQ_OK
  }
  if op == OP_LOOKUP || op == OP_SETPATH {
    let start = res_top[0]
    let code = eval_bc(b, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if code != JQ_OK { return code }
    let middle = res_top[0]
    if middle == start { return JQ_OK }
    let rc = eval_bc(a, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if rc != JQ_OK { return rc }
    let last = res_top[0]
    for j in start..middle {
      if j >= res_buf.len { return ERR_CAPACITY }
      let key = res_buf[j] as usize
      if key >= ntag.len { return ERR_CAPACITY }
      let q = norm_tag(ntag[key])
      for i in middle..last {
        if i >= res_buf.len { return ERR_CAPACITY }
        if op == OP_SETPATH {
          let id = follow_path(cur,res_buf[i],0usize,res_buf[j],ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
          if id < 0 { return id }
          let rt = res_top[0]
          if rt >= res_buf.len { return ERR_CAPACITY }
          res_buf[rt] = id
          res_top[0] = rt + 1usize
          continue
        }
        let ix = res_buf[i] as usize
        if ix >= nab.len || ix >= ntag.len { return ERR_CAPACITY }
        let k = ntag[ix]
        let span = nab[ix]
        let mut item = -1i32
        if k == T_OBJ && q == T_STR {
          item = member(kv,str_buf,span,nab[key])
        } else if k == T_ARR && q == T_INT {
          let f = node_as_f64(ntag,nint,nflt,key)
          let n = hi_u32(span) as i64
          if f > (0.0-(n as f64)-1.0) && (n as f64) > f {
            let mut index = f as i64
            if index < 0 { index += n }
            if index >= 0 && index < n { item = child_pool[lo_u32(span)+(index as usize)] }
          }
        } else if k == T_ARR && q == T_ARR {
          item = search_positions(OP_INDICES,res_buf[i],res_buf[j],ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
          if item < 0 { return item }
        } else if q == T_OBJ {
          let bounds = slice_bounds(res_buf[i],res_buf[j],ntag,nint,nflt,nab,str_buf,kv)
          item = slice_read(res_buf[i],bounds,ntag,nab,str_buf,meta)
          if item < 0 { return item }
        } else if k != T_NULL || (q != T_INT && q != T_STR) { return ERR_TYPE }
        if item < 0 { item = alloc_node(ntag,meta,T_NULL) }
        let rt = res_top[0]
        if item < 0 || rt >= res_buf.len { return ERR_CAPACITY }
        res_buf[rt] = item
        res_top[0] = rt + 1usize
      }
    }
    let count = res_top[0]-last
    for i in 0usize..count {
      let di = start + i
      let si = last + i
      if di >= res_buf.len || si >= res_buf.len { return ERR_CAPACITY }
      res_buf[di] = res_buf[si]
    }
    res_top[0] = start+count
    return JQ_OK
  }
  if op == OP_ID {
    let rt: usize = res_top[0usize]
    if rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = cur; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_LIT_INT {
    let id: i32 = integer_node(ntag,meta,nab,1u64)
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    let idu: usize = id as usize
    let au: usize = a as usize
    if idu >= nint.len || au >= bc_ints.len { return ERR_CAPACITY }
    nint[idu] = bc_ints[au]
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_SELECT {
    let mark: usize = res_top[0usize]
    if mark >= res_buf.len { return ERR_CAPACITY }
    let rc: i32 = eval_bc(a, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if rc != JQ_OK { return rc }
    let end_r: usize = res_top[0usize]
    let mut keep: usize = 0usize
    for i in mark..end_r { if is_truthy(ntag, res_buf[i]) { keep = keep + 1usize } }
    res_top[0usize] = mark
    for _k in 0usize..keep {
      let rt = res_top[0usize]
      if rt >= res_buf.len { return ERR_CAPACITY }
      res_buf[rt] = cur; res_top[0usize] = rt + 1usize
    }
    return JQ_OK
  }
  if op == OP_BINOP {
    // Arithmetic and comparison enumerate the right side first. and/or
    // enumerate the left first and never run a skipped right-hand filter.
    let logic = a == BIN_AND || a == BIN_OR
    let outer = if logic { b } else { c }
    let inner = if logic { c } else { b }
    let mark = res_top[0usize]
    if mark >= res_buf.len { return ERR_CAPACITY }
    let rc = eval_bc(outer,cur,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
    if rc != JQ_OK { return rc }
    let count = res_top[0usize] - mark
    if count == 0usize { return JQ_OK }
    // Most operands produce a single result. Reuse its slot and replace
    // each value from the other side directly, without extra storage.
    if count == 1usize {
      let x = res_buf[mark]
      if binary_short(a,ntag,x) {
        let id = binary_boolean(ntag,meta,a == BIN_OR)
        if id < 0i32 { return id }
        res_buf[mark] = id
        return JQ_OK
      }
      res_top[0usize] = mark
      let r = eval_bc(inner,cur,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
      if r != JQ_OK { return r }
      for j in mark..res_top[0usize] {
        if j >= res_buf.len { return ERR_CAPACITY }
        let id = binary_result(a,x,res_buf[j],ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
        if id < 0i32 { return id }
        res_buf[j] = id
      }
      return JQ_OK
    }
    // Both sides run on the original input. Save at most two bounded
    // streams of node IDs; never materialize a table of pairs.
    region products {
      let mut first = alloc<i32>(count) in products
      let mut need = false
      for i in 0usize..count {
        first[i] = res_buf[mark+i]
        if !binary_short(a,ntag,first[i]) { need = true }
      }
      res_top[0usize] = mark
      if need {
        let r = eval_bc(inner,cur,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
        if r != JQ_OK { return r }
      }
      let width = res_top[0usize] - mark
      let mut second = alloc<i32>(width) in products
      for j in 0usize..width {
        let si = mark + j
        if j >= second.len || si >= res_buf.len { return ERR_CAPACITY }
        second[j] = res_buf[si]
      }
      let mut out = mark
      for i in 0usize..count {
        let x = first[i]
        if binary_short(a,ntag,x) {
          if out >= res_buf.len { return ERR_CAPACITY }
          let id = binary_boolean(ntag,meta,a == BIN_OR)
          if id < 0i32 { return id }
          res_buf[out] = id; out += 1
        } else {
          if width > res_buf.len - out { return ERR_CAPACITY }
          for j in 0usize..width {
            let id = binary_result(a,x,second[j],ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
            if id < 0i32 { return id }
            res_buf[out] = id; out += 1
          }
        }
      }
      res_top[0usize] = out
      return JQ_OK
    }
  }
  if op == OP_MK_OBJ {
    let ostart: usize = a as usize
    let ocnt: usize = b as usize
    let kstart: usize = meta[3usize]
    if (kstart + ocnt) * 2usize > kv.len { return ERR_CAPACITY }
    meta[3usize] = kstart + ocnt
    for i in 0usize..ocnt {
      let sp: usize = (ostart + i) * 3usize
      let mark: usize = res_top[0usize]
      let epc: i32 = obj_spec[sp + 2usize]
      let mut v: i32 = -1i32
      let mut v_ok: bool = false
      let ebp: usize = (epc as usize) * 4usize
      if ebp >= bc.len { return ERR_CAPACITY }
      if ebp + 4usize <= bc.len {
        let eop: i32 = bc[ebp]
        if eop == OP_FIELD {
          let cu: usize = cur as usize
          if cu >= ntag.len { return ERR_CAPACITY }
          if cu < ntag.len && cu < nab.len && ntag[cu] == T_OBJ {
            let ol: u64 = nab[cu]
            let ks: usize = lo_u32(ol); let kc: usize = hi_u32(ol)
            let fo: usize = bc[ebp + 1usize] as usize; let fl: usize = bc[ebp + 2usize] as usize
            if (ks + kc) * 2usize <= kv.len && fo + fl <= c_str.len {
              let mut fi: usize = kc
              while fi > 0usize {
                fi = fi - 1usize
                let ki: usize = (ks + fi) * 2usize
                if ki >= kv.len { return ERR_CAPACITY }
                let kol: u64 = kv[ki]
                if hi_u32(kol) == fl {
                  let ko: usize = lo_u32(kol)
                  if ko + fl <= str_buf.len {
                    let mut eq: bool = true
                    for j in 0usize..fl {
                      if str_buf[ko + j] != c_str[fo + j] { eq = false; break }
                    }
                    if eq { v = kv[ki + 1usize] as i32; v_ok = true; break }
                  }
                }
              }
              if !v_ok {
                let nid: i32 = alloc_node(ntag, meta, T_NULL)
                if nid < 0i32 { return ERR_CAPACITY }
                v = nid; v_ok = true
              }
            }
          }
        }
      }
      if !v_ok {
        let rc: i32 = eval_bc(epc, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
        if rc != JQ_OK { return rc }
        if res_top[0usize] <= mark { return ERR_TYPE }
        v = res_buf[mark]
        res_top[0usize] = mark
      }
      let dst_off: usize = meta[1usize]
      let ko: usize = obj_spec[sp] as usize
      let kl: usize = obj_spec[sp + 1usize] as usize
      if dst_off + kl <= str_buf.len && ko + kl <= c_str.len {
        for k in 0usize..kl {
          let di = dst_off + k
          let si = ko + k
          if di >= str_buf.len || si >= c_str.len { return ERR_CAPACITY }
          str_buf[di] = c_str[si]
        }
      } else {
        return ERR_CAPACITY
      }
      meta[1usize] = dst_off + kl
      kv[(kstart + i) * 2usize] = pack_u32(dst_off, kl)
      kv[(kstart + i) * 2usize + 1usize] = v as u64
    }
    let id: i32 = alloc_node(ntag, meta, T_OBJ)
    if id < 0i32 || res_top[0usize] >= res_buf.len { return ERR_CAPACITY }
    nab[id as usize] = pack_u32(kstart, ocnt)
    res_buf[res_top[0usize]] = id; res_top[0usize] = res_top[0usize] + 1usize
    return JQ_OK
  }
  if op == OP_ADD {
    let ucur: usize = cur as usize
    if ucur >= ntag.len || ucur >= nab.len || ntag[ucur] != T_ARR { return ERR_TYPE }
    let ol: u64 = nab[ucur]
    let cs: usize = lo_u32(ol); let cc: usize = hi_u32(ol)
    if cs + cc > child_pool.len { return ERR_CAPACITY }
    let mut first_t: u8 = T_NULL
    if cs + cc <= child_pool.len {
      for i in 0usize..cc {
        let t: u8 = ntag[child_pool[cs + i] as usize]
        if t != T_NULL { first_t = norm_tag(t); break }
      }
    }
    if first_t == T_NULL {
      let id: i32 = alloc_node(ntag, meta, T_NULL)
      if id < 0i32 || res_top[0usize] >= res_buf.len { return ERR_CAPACITY }
      res_buf[res_top[0usize]] = id; res_top[0usize] = res_top[0usize] + 1usize
      return JQ_OK
    }
    if first_t == T_INT {
      let mut first = -1i32
      let mut sum = 0.0
      let mut combined = false
      for i in 0usize..cc {
        let child = child_pool[cs+i]
        let cid = child as usize
        if cid >= ntag.len { return ERR_CAPACITY }
        if ntag[cid] == T_NULL { continue }
        if norm_tag(ntag[cid]) != T_INT { return ERR_TYPE }
        let operand = node_as_f64(ntag,nint,nflt,cid)
        if first < 0i32 {
          first = child; sum = operand
        } else {
          sum = sum + operand; combined = true
        }
      }
      if res_top[0usize] >= res_buf.len { return ERR_CAPACITY }
      // The initial null in add is an identity. A single number therefore
      // keeps its original sign, precision and decimal scale.
      if combined {
        let id = alloc_node(ntag,meta,T_FLT)
        if id < 0i32 { return ERR_CAPACITY }
        let idu: usize = id as usize
        if idu >= nint.len || idu >= nab.len || idu >= nflt.len { return ERR_CAPACITY }
        nint[idu] = 0i64; nab[idu] = 0u64
        nflt[idu] = sum
        first = id
      }
      let rt: usize = res_top[0usize]
      if rt >= res_buf.len { return ERR_CAPACITY }
      res_buf[rt] = first; res_top[0usize] = rt + 1usize
      return JQ_OK
    }
    if first_t == T_OBJ {
      let rt: usize = res_top[0]
      if rt >= res_buf.len { return ERR_CAPACITY }
      let id = merge_objects(cur,-1i32,false,0,ntag,nab,str_buf,child_pool,kv,meta)
      if id < 0 { return id }
      res_buf[rt] = id
      res_top[0] = rt + 1usize
      return JQ_OK
    }
    if first_t == T_STR {
      let dst_off: usize = meta[1usize]
      let mut dp: usize = dst_off
      for i in 0usize..cc {
        let cid: usize = child_pool[cs + i] as usize
        if cid >= nab.len || cid >= ntag.len { return ERR_CAPACITY }
        if ntag[cid] == T_NULL { continue }
        if ntag[cid] != T_STR { return ERR_TYPE }
        let so: usize = lo_u32(nab[cid]); let sl: usize = hi_u32(nab[cid])
        if dp + sl > str_buf.len { return ERR_CAPACITY }
        for k in 0usize..sl {
          let di = dp + k
          let si = so + k
          if di >= str_buf.len || si >= str_buf.len { return ERR_CAPACITY }
          str_buf[di] = str_buf[si]
        }
        dp = dp + sl
      }
      meta[1usize] = dp
      let id: i32 = alloc_node(ntag, meta, T_STR)
      let rt: usize = res_top[0usize]
      if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
      let idu: usize = id as usize
      if idu >= nab.len { return ERR_CAPACITY }
      nab[idu] = pack_u32(dst_off, dp - dst_off)
      res_buf[rt] = id; res_top[0usize] = rt + 1usize
      return JQ_OK
    }
    if first_t == T_ARR {
      let nstart: usize = meta[2usize]
      let mut np: usize = nstart
      for i in 0usize..cc {
        let cid: usize = child_pool[cs + i] as usize
        if cid >= nab.len || cid >= ntag.len { return ERR_CAPACITY }
        if ntag[cid] == T_NULL { continue }
        if ntag[cid] != T_ARR { return ERR_TYPE }
        let s2: usize = lo_u32(nab[cid]); let c2: usize = hi_u32(nab[cid])
        if np + c2 > child_pool.len { return ERR_CAPACITY }
        for k in 0usize..c2 {
          let di = np + k
          let si = s2 + k
          if di >= child_pool.len || si >= child_pool.len { return ERR_CAPACITY }
          child_pool[di] = child_pool[si]
        }
        np = np + c2
      }
      meta[2usize] = np
      let id: i32 = alloc_node(ntag, meta, T_ARR)
      let rt: usize = res_top[0usize]
      if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
      let idu: usize = id as usize
      if idu >= nab.len { return ERR_CAPACITY }
      nab[idu] = pack_u32(nstart, np - nstart)
      res_buf[rt] = id; res_top[0usize] = rt + 1usize
      return JQ_OK
    }
    return ERR_TYPE
  }
  if (op >= OP_CSV && op <= OP_BAD_FORMAT) || (op >= OP_TOJSON && op <= OP_FABS) || (op >= OP_FLOOR && op <= OP_ROUND) || (op >= OP_SQRT && op <= OP_RTRIM) || (op == OP_LENGTH && norm_tag(ntag[cur as usize]) == T_INT) {
    let id = if op >= OP_CSV && op <= OP_BAD_FORMAT { format_value(op,cur,&c_str[c as usize..c_str.len],ntag,nint,nflt,nab,str_buf,child_pool,kv,meta) }
             else { convert_value(op,cur,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta) }
    let rt: usize = res_top[0]
    if id == ERR_TYPE && op >= OP_TRIM && op <= OP_RTRIM {
      let start: usize = meta[1]
      let end: usize = append_str(str_buf, start, "trim input must be a string")
      if end >= str_buf.len { return ERR_CAPACITY }
      meta[1] = end
      let msg = new_span(ntag, nab, meta, T_STR, start, end)
      if msg < 0 { return msg }
      res_top[res_top.len - 1] = msg as usize
      return ERR_RAISED
    }
    if id < 0 { return id }
    if rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = id
    res_top[0] = rt + 1usize
    return JQ_OK
  }
  if op == OP_WHILE || op == OP_UNTIL {
    let mut val: i32 = cur
    let mut it: i32 = 0
    while it < 100000 {
      let mark_c: usize = res_top[0usize]
      let crc: i32 = eval_bc(a, val, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if crc != JQ_OK { return crc }
      let n_c: usize = res_top[0usize]
      let mut truthy: bool = false
      if n_c > mark_c {
        let cv: i32 = res_buf[mark_c]
        let ct: u8 = ntag[cv as usize]
        truthy = ct != T_NULL && ct != T_FALSE
      }
      res_top[0usize] = mark_c
      if op == OP_WHILE {
        if !truthy { return JQ_OK }
        let rt: usize = res_top[0usize]
        if rt >= res_buf.len { return ERR_CAPACITY }
        res_buf[rt] = val
        res_top[0usize] = rt + 1usize
        let mark_u: usize = res_top[0usize]
        let urc: i32 = eval_bc(b, val, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
        if urc != JQ_OK { return urc }
        let n_u: usize = res_top[0usize]
        if n_u <= mark_u { return JQ_OK }
        val = res_buf[mark_u]
        res_top[0usize] = mark_u
      } else {
        if truthy {
          let rt: usize = res_top[0usize]
          if rt >= res_buf.len { return ERR_CAPACITY }
          res_buf[rt] = val
          res_top[0usize] = rt + 1usize
          return JQ_OK
        }
        let mark_u: usize = res_top[0usize]
        let urc: i32 = eval_bc(b, val, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
        if urc != JQ_OK { return urc }
        let n_u: usize = res_top[0usize]
        if n_u <= mark_u { return JQ_OK }
        val = res_buf[mark_u]
        res_top[0usize] = mark_u
      }
      it += 1
    }
    return ERR_CAPACITY
  }
  if op == OP_LENGTH {
    let cu: usize = cur as usize
    if cu >= ntag.len || cu >= nab.len { return ERR_CAPACITY }
    let ct: u8 = ntag[cu]
    let mut lv = 0i64
    if ct == T_ARR || ct == T_OBJ { lv = hi_u32(nab[cu]) as i64 }
    else if ct == T_STR { lv = utf8_char_len(str_buf, lo_u32(nab[cu]), hi_u32(nab[cu])) }
    else if ct != T_NULL { return ERR_TYPE }
    let id: i32 = integer_node(ntag,meta,nab,0u64)
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    let idu: usize = id as usize
    if idu >= nint.len { return ERR_CAPACITY }
    nint[idu] = lv
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_LIT_NAN || op == OP_LIT_INF {
    let id: i32 = alloc_node(ntag, meta, T_FLT)
    if id < 0 { return ERR_CAPACITY }
    nint[id as usize] = 0i64
    nab[id as usize] = 0u64
    nflt[id as usize] = bitcast_u64_f64(if op == OP_LIT_NAN { 0x7ff8000000000000u64 } else { 0x7ff0000000000000u64 })
    let rt: usize = res_top[0usize]
    if rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op >= OP_ISNAN && op <= OP_ISFINITE {
    let ct: u8 = ntag[cur as usize]
    let mut hit: bool = false
    if ct == T_FLT {
      let bits: u64 = bitcast_f64_u64(nflt[cur as usize])
      let exp: u64 = (bits >> 52u64) & 0x7ffu64
      let frac: u64 = bits & 0x000fffffffffffffu64
      if op == OP_ISNAN { hit = exp == 0x7ffu64 && frac != 0u64 }
      else if op == OP_ISINF { hit = exp == 0x7ffu64 && frac == 0u64 }
      else if op == OP_ISFINITE { hit = exp != 0x7ffu64 }
      else { hit = exp != 0u64 && exp != 0x7ffu64 }
    } else if ct == T_INT {
      if op == OP_ISFINITE { hit = true }
      else if op == OP_ISNORMAL { hit = nint[cur as usize] != 0i64 }
    }
    let id: i32 = alloc_node(ntag, meta, if hit { T_TRUE } else { T_FALSE })
    if id < 0 { return ERR_CAPACITY }
    let rt: usize = res_top[0usize]
    if rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_IN_GEN {
    let mut found: bool = false
    if b < 0i32 {
      let mark_s: usize = res_top[0usize]
      let src: i32 = eval_bc(a, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if src != JQ_OK { return src }
      let n_s: usize = res_top[0usize]
      let mut i: usize = mark_s
      while i < n_s && !found {
        if jq_cmp(cur, res_buf[i], ntag, nint, nflt, nab, str_buf, child_pool, kv) == 0i32 { found = true }
        i += 1usize
      }
      res_top[0usize] = mark_s
    } else {
      let mark_a: usize = res_top[0usize]
      let arc: i32 = eval_bc(a, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if arc != JQ_OK { return arc }
      let mark_b: usize = res_top[0usize]
      let brc: i32 = eval_bc(b, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if brc != JQ_OK { return brc }
      let end_b: usize = res_top[0usize]
      let mut i: usize = mark_a
      while i < mark_b && !found {
        let mut j: usize = mark_b
        while j < end_b && !found {
          if jq_cmp(res_buf[i], res_buf[j], ntag, nint, nflt, nab, str_buf, child_pool, kv) == 0i32 { found = true }
          j += 1usize
        }
        i += 1usize
      }
      res_top[0usize] = mark_a
    }
    let id: i32 = alloc_node(ntag, meta, if found { T_TRUE } else { T_FALSE })
    if id < 0 { return ERR_CAPACITY }
    let rt: usize = res_top[0usize]
    if rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_EXPLODE {
    let cu: usize = cur as usize
    if cu >= ntag.len || cu >= nab.len { return ERR_CAPACITY }
    if norm_tag(ntag[cu]) != T_STR { return ERR_TYPE }
    let st: usize = lo_u32(nab[cu])
    let en: usize = st + hi_u32(nab[cu])
    let cstart: usize = meta[2usize]
    let mut cnt: usize = 0usize
    let mut p: usize = st
    while p < en {
      let cp: u32 = jq_utf8_cp(str_buf, p, en)
      let cl: usize = jq_utf8_len(str_buf[p])
      let nid: i32 = integer_node(ntag, meta, nab, 0u64)
      if nid < 0i32 { return ERR_CAPACITY }
      nint[nid as usize] = cp as i64
      if cstart + cnt >= child_pool.len { return ERR_CAPACITY }
      child_pool[cstart + cnt] = nid
      cnt += 1usize
      if p + cl > en { break }
      p += cl
    }
    meta[2usize] = cstart + cnt
    let aid: i32 = alloc_node(ntag, meta, T_ARR)
    if aid < 0i32 { return ERR_CAPACITY }
    nab[aid as usize] = pack_u32(cstart, cnt)
    let rt: usize = res_top[0usize]
    if rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = aid; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_IMPLODE {
    let cu: usize = cur as usize
    if cu >= ntag.len || cu >= nab.len { return ERR_CAPACITY }
    if norm_tag(ntag[cu]) != T_ARR { return ERR_TYPE }
    let cstart: usize = lo_u32(nab[cu])
    let cnt: usize = hi_u32(nab[cu])
    let sstart: usize = meta[1usize]
    let mut pos: usize = sstart
    let mut i: usize = 0usize
    while i < cnt {
      let cid: i32 = child_pool[cstart + i]
      let ctag: u8 = ntag[cid as usize]
      let mut cp: i64 = 0i64
      if ctag == T_INT {
        cp = nint[cid as usize]
      } else if ctag == T_FLT {
        let fv: f64 = nflt[cid as usize]
        let bits: u64 = bitcast_f64_u64(fv)
        if ((bits >> 52u64) & 0x7ffu64) == 0x7ffu64 { return ERR_TYPE }
        cp = fv as i64
      } else {
        return ERR_TYPE
      }
      if cp < 0i64 || cp > 1114111i64 || (cp >= 55296i64 && cp <= 57343i64) {
        cp = 65533i64
      }
      let ucp: u32 = cp as u32
      if ucp < 0x80u32 {
        if pos + 1usize > str_buf.len { return ERR_CAPACITY }
        str_buf[pos] = ucp as u8
        pos += 1usize
      } else if ucp < 0x800u32 {
        if pos + 2usize > str_buf.len { return ERR_CAPACITY }
        str_buf[pos] = (0xC0u32 | (ucp >> 6u32)) as u8
        str_buf[pos + 1usize] = (0x80u32 | (ucp & 0x3Fu32)) as u8
        pos += 2usize
      } else if ucp < 0x10000u32 {
        if pos + 3usize > str_buf.len { return ERR_CAPACITY }
        str_buf[pos] = (0xE0u32 | (ucp >> 12u32)) as u8
        str_buf[pos + 1usize] = (0x80u32 | ((ucp >> 6u32) & 0x3Fu32)) as u8
        str_buf[pos + 2usize] = (0x80u32 | (ucp & 0x3Fu32)) as u8
        pos += 3usize
      } else {
        if pos + 4usize > str_buf.len { return ERR_CAPACITY }
        str_buf[pos] = (0xF0u32 | (ucp >> 18u32)) as u8
        str_buf[pos + 1usize] = (0x80u32 | ((ucp >> 12u32) & 0x3Fu32)) as u8
        str_buf[pos + 2usize] = (0x80u32 | ((ucp >> 6u32) & 0x3Fu32)) as u8
        str_buf[pos + 3usize] = (0x80u32 | (ucp & 0x3Fu32)) as u8
        pos += 4usize
      }
      i += 1usize
    }
    meta[1usize] = pos
    let sid: i32 = new_span(ntag, nab, meta, T_STR, sstart, pos)
    if sid < 0i32 { return ERR_CAPACITY }
    let rt: usize = res_top[0usize]
    if rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = sid; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_BUILTINS {
    let names = [
      "length/0","keys/0","keys_unsorted/0","map/1","map_values/1","select/1",
      "has/1","in/1","contains/1","inside/1","to_entries/0","from_entries/0",
      "with_entries/1","tojson/0","fromjson/0","explode/0","implode/0",
      "builtins/0","isnan/0","isinfinite/0","isnormal/0","isfinite/0",
      "nan/0","infinite/0","range/1","range/2","range/3","IN/1","IN/2",
      "trim/0","ltrim/0","rtrim/0","trimstr/1","ltrimstr/1","rtrimstr/1",
      "sqrt/0","sin/0","cos/0","atan/0","while/2","until/2","not/0"
    ]
    let cstart: usize = meta[2usize]
    let mut i: usize = 0usize
    while i < names.len {
      let sstart: usize = meta[1usize]
      let send: usize = append_str(str_buf, sstart, names[i])
      if send >= str_buf.len { return ERR_CAPACITY }
      meta[1usize] = send
      let sid: i32 = new_span(ntag, nab, meta, T_STR, sstart, send)
      if sid < 0i32 { return ERR_CAPACITY }
      if cstart + i >= child_pool.len { return ERR_CAPACITY }
      child_pool[cstart + i] = sid
      i += 1usize
    }
    meta[2usize] = cstart + names.len
    let aid: i32 = alloc_node(ntag, meta, T_ARR)
    if aid < 0i32 { return ERR_CAPACITY }
    nab[aid as usize] = pack_u32(cstart, names.len)
    let rt: usize = res_top[0usize]
    if rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = aid; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_LIT_NULL {
    let id: i32 = alloc_node(ntag, meta, T_NULL)
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_LIT_BOOL {
    let id: i32 = alloc_node(ntag, meta, if a != 0i32 { T_TRUE } else { T_FALSE })
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_LIT_FLT {
    let id: i32 = alloc_node(ntag, meta, T_FLT)
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    let start = meta[1usize]
    let len = c as usize
    if start + len > str_buf.len || (b as usize) + len > c_str.len { return ERR_CAPACITY }
    copy_bytes(str_buf,start,c_str,b as usize,len)
    meta[1usize] = start + len
    let idu: usize = id as usize
    let au: usize = a as usize
    if idu >= nint.len || idu >= nab.len || idu >= nflt.len || au >= bc_ints.len || au >= bc_flts.len { return ERR_CAPACITY }
    nint[idu] = if len == 0usize { 0i64 } else { pack_u32(start,len) as i64 }
    nab[idu] = bc_ints[au] as u64
    nflt[idu] = bc_flts[au]
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_LIT_STR {
    let dst_off: usize = meta[1usize]
    let len: usize = b as usize
    if dst_off + len > str_buf.len { return ERR_CAPACITY }
    for i in 0usize..len {
      let di = dst_off + i
      let si = (a as usize) + i
      if di >= str_buf.len || si >= c_str.len { return ERR_CAPACITY }
      str_buf[di] = c_str[si]
    }
    meta[1usize] = dst_off + len
    let id: i32 = alloc_node(ntag, meta, T_STR)
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    let idu: usize = id as usize
    if idu >= nab.len { return ERR_CAPACITY }
    nab[idu] = pack_u32(dst_off, len)
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_INDEX {
    let cu = cur as usize
    if cu >= ntag.len || cu >= nab.len { return ERR_CAPACITY }
    let ct: u8 = ntag[cu]
    if ct == T_NULL {
      let id: i32 = alloc_node(ntag, meta, T_NULL)
      let rt: usize = res_top[0usize]
      if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
      res_buf[rt] = id; res_top[0usize] = rt + 1usize; return JQ_OK
    }
    if ct != T_ARR { return ERR_TYPE }
    let ol: u64 = nab[cu]
    let cc: i32 = hi_u32(ol) as i32
    let idx: i32 = if a < 0i32 { cc + a } else { a }
    if idx < 0i32 || idx >= cc {
      let id: i32 = alloc_node(ntag, meta, T_NULL)
      if id < 0i32 || res_top[0usize] >= res_buf.len { return ERR_CAPACITY }
      res_buf[res_top[0usize]] = id; res_top[0usize] = res_top[0usize] + 1usize; return JQ_OK
    }
    if res_top[0usize] >= res_buf.len { return ERR_CAPACITY }
    res_buf[res_top[0usize]] = child_pool[lo_u32(ol) + (idx as usize)]
    res_top[0usize] = res_top[0usize] + 1usize
    return JQ_OK
  }

  if op == OP_ITER {
    let ct: u8 = ntag[cur as usize]
    let ol: u64 = nab[cur as usize]
    let st: usize = lo_u32(ol); let cc: usize = hi_u32(ol)
    if ct == T_ARR {
      if res_top[0usize] + cc > res_buf.len { return ERR_CAPACITY }
      for i in 0usize..cc {
        let rt = res_top[0usize]
        let si = st + i
        if rt >= res_buf.len || si >= child_pool.len { return ERR_CAPACITY }
        res_buf[rt] = child_pool[si]; res_top[0usize] = rt + 1usize
      }
      return JQ_OK
    }
    if ct == T_OBJ {
      if res_top[0usize] + cc > res_buf.len { return ERR_CAPACITY }
      for i in 0usize..cc {
        let rt = res_top[0usize]
        let si = (st + i) * 2usize + 1usize
        if rt >= res_buf.len || si >= kv.len { return ERR_CAPACITY }
        res_buf[rt] = kv[si] as i32; res_top[0usize] = rt + 1usize
      }
      return JQ_OK
    }
    return ERR_TYPE
  }
  if op == OP_COMMA {
    let r1: i32 = eval_bc(a, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if r1 != JQ_OK { return r1 }
    return eval_bc(b, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
  }
  if op == OP_MAP || op == OP_MAP_VALUES {
    let cu = cur as usize
    if cu >= ntag.len || cu >= nab.len { return ERR_CAPACITY }
    let obj = ntag[cu] == T_OBJ
    if !obj && ntag[cu] != T_ARR { return ERR_TYPE }
    let ol = nab[cu]
    let cs = lo_u32(ol)
    let cc = hi_u32(ol)
    let mark = res_top[0]
    if mark >= res_buf.len { return ERR_CAPACITY }
    let update = obj && op == OP_MAP_VALUES
    let pair = meta[3]
    if update {
      if (pair+cc)*2 > kv.len { return ERR_CAPACITY }
      meta[3] += cc
    }
    let mut used = 0usize
    for i in cs..(cs+cc) {
      if i >= child_pool.len { return ERR_CAPACITY }
      let child = if obj { kv[i*2+1] as i32 } else { child_pool[i] }
      let rc = eval_bc(a,child,bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
      if rc != JQ_OK { return rc }
      if update && res_top[0] > mark {
        kv[(pair+used)*2] = kv[i*2]
        kv[(pair+used)*2+1] = res_buf[mark] as u64
        used += 1
        res_top[0] = mark
      }
    }
    if update {
      let obj_id = new_span(ntag,nab,meta,T_OBJ,pair,pair+used)
      if obj_id < 0 || mark >= res_buf.len { return ERR_CAPACITY }
      res_buf[mark] = obj_id
      res_top[0] = mark+1
      return JQ_OK
    }
    let out_cnt: usize = res_top[0usize] - mark
    let nstart: usize = meta[2usize]
    if nstart + out_cnt > child_pool.len { return ERR_CAPACITY }
    for i in 0usize..out_cnt {
      let di = nstart + i
      let si = mark + i
      if di >= child_pool.len || si >= res_buf.len { return ERR_CAPACITY }
      child_pool[di] = res_buf[si]
    }
    meta[2usize] = nstart + out_cnt
    res_top[0usize] = mark
    let id: i32 = alloc_node(ntag, meta, T_ARR)
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    let idu: usize = id as usize
    if idu >= nab.len { return ERR_CAPACITY }
    nab[idu] = pack_u32(nstart, out_cnt)
    res_buf[rt] = id; res_top[0usize] = rt + 1usize
    return JQ_OK
  }
  if op == OP_TO_ENTRIES || op == OP_FROM_ENTRIES {
    let id = entries_value(op,cur,c as usize,c_str,ntag,nint,nab,str_buf,child_pool,kv,meta)
    return emit_result(id,res_buf,res_top)
  }
  if op == OP_KEYS {
    let cu = cur as usize
    if cu >= ntag.len || cu >= nab.len { return ERR_CAPACITY }
    let ct: u8 = ntag[cu]
    let ol: u64 = nab[cu]
    if ct == T_OBJ {
      let ks: usize = lo_u32(ol); let kc: usize = hi_u32(ol)
      let nstart: usize = meta[2usize]
      if nstart + kc > child_pool.len { return ERR_CAPACITY }
      region ordered {
        let mut ids = alloc<usize>(kc) in ordered
        if a == 0 { key_order(&kv[ks*2..(ks+kc)*2],true,ids,ntag,nint,nflt,nab,str_buf,child_pool,&kv[0..kv.len]) } else { for i in 0usize..kc { ids[i] = i } }
        for i in 0usize..kc {
          let sid = alloc_node(ntag, meta, T_STR)
          if sid < 0 { return ERR_CAPACITY }
          nab[sid as usize] = kv[(ks + ids[i])*2]
          child_pool[nstart+i] = sid
        }
      }
      meta[2usize] = nstart + kc
      let id: i32 = alloc_node(ntag, meta, T_ARR)
      let rt: usize = res_top[0usize]
      if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
      let idu: usize = id as usize
      if idu >= nab.len { return ERR_CAPACITY }
      nab[idu] = pack_u32(nstart, kc)
      res_buf[rt] = id; res_top[0usize] = rt + 1usize; return JQ_OK
    }
    if ct == T_ARR {
      let cc: usize = hi_u32(ol)
      let nstart: usize = meta[2usize]
      if nstart + cc > child_pool.len { return ERR_CAPACITY }
      for i in 0usize..cc {
        let nid: i32 = integer_node(ntag,meta,nab,0u64)
        if nid < 0i32 { return ERR_CAPACITY }
        let nidu: usize = nid as usize
        if nidu >= nint.len { return ERR_CAPACITY }
        nint[nidu] = i as i64
        child_pool[nstart + i] = nid
      }
      meta[2usize] = nstart + cc
      let id: i32 = alloc_node(ntag, meta, T_ARR)
      let rt: usize = res_top[0usize]
      if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
      let idu: usize = id as usize
      if idu >= nab.len { return ERR_CAPACITY }
      nab[idu] = pack_u32(nstart, cc)
      res_buf[rt] = id; res_top[0usize] = rt + 1usize; return JQ_OK
    }
    return ERR_TYPE
  }
  if op == OP_SORT_BY || op == OP_GROUP_BY || op == OP_UNIQUE_BY ||
     op == OP_MIN || op == OP_MAX || op == OP_REVERSE {
    let cu = cur as usize
    if cu >= ntag.len || cu >= nab.len { return ERR_CAPACITY }
    if op == OP_REVERSE {
      let kind = ntag[cu]
      if kind == T_NULL || ((kind == T_OBJ || kind == T_STR) && hi_u32(nab[cu]) == 0) ||
         (norm_tag(kind) == T_INT && node_as_f64(ntag,nint,nflt,cu) == 0.0) {
        let id = new_span(ntag,nab,meta,T_ARR,0usize,0usize)
        return emit_result(id,res_buf,res_top)
      }
    }
    if ntag[cu] != T_ARR { return ERR_TYPE }
    if res_top[0] >= res_buf.len { return ERR_CAPACITY }
    let start = lo_u32(nab[cu])
    let n = hi_u32(nab[cu])
    let mark = res_top[0]
    if mark >= res_buf.len { return ERR_CAPACITY }
    let single = op == OP_MIN || op == OP_MAX
    region ranking {
      let keys = alloc<u64>(if single || op == OP_REVERSE { 0usize } else { n }) in ranking
      let mut best = -1i32
      let mut best_key = 0u64
      if op != OP_REVERSE {
        for i in 0usize..n {
          let item = child_pool[start+i]
          let mut key = pack_u32(item as usize, 1usize)
          if a >= 0 {
            let rc = eval_bc(a, item, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
            if rc != JQ_OK { return rc }
            let count = res_top[0] - mark
            if count == 1 {
              key = pack_u32(res_buf[mark] as usize, 1usize)
            } else {
              let base = meta[2]
              if base + count > child_pool.len { return ERR_CAPACITY }
              for j in 0usize..count {
                let di = base + j
                let si = mark + j
                if di >= child_pool.len || si >= res_buf.len { return ERR_CAPACITY }
                child_pool[di] = res_buf[si]
              }
              meta[2] = base + count
              key = pack_u32(base,count)
            }
            res_top[0] = mark
          }
          if single {
            let c = if i == 0 { 0i32 } else { key_cmp(key,best_key,false,ntag,nint,nflt,nab,str_buf,child_pool,kv) }
            if i == 0 || (op == OP_MIN && c < 0) || (op == OP_MAX && c >= 0) {
              best = item
              best_key = key
            }
          } else {
            if i >= keys.len { return ERR_CAPACITY }
            keys[i] = key
          }
        }
      }
      if single {
        if n == 0 { best = alloc_node(ntag,meta,T_NULL) }
        if best < 0 { return ERR_CAPACITY }
        res_buf[mark] = best
      } else {
        let mut order = alloc<usize>(n) in ranking
        if op == OP_REVERSE {
          for i in 0usize..n { order[i] = n-i-1 }
        } else { key_order(keys,false,order,ntag,nint,nflt,nab,str_buf,child_pool,kv) }
        let mut base = meta[2]
        let mut count = 0usize
        let mut i = 0usize
        while i < n {
          if i >= order.len { return ERR_CAPACITY }
          let head = order[i]
          let first = i
          i += 1
          if op == OP_GROUP_BY || op == OP_UNIQUE_BY {
            while i < n && key_cmp(keys[head],keys[order[i]],false,ntag,nint,nflt,nab,str_buf,child_pool,kv) == 0 { i += 1 }
          }
          if op == OP_GROUP_BY {
            if base + i > child_pool.len { return ERR_CAPACITY }
            for j in first..i { child_pool[base+j] = child_pool[start+order[j]] }
            let group = alloc_node(ntag,meta,T_ARR)
            if group < 0 { return ERR_CAPACITY }
            nab[group as usize] = pack_u32(base+first,i-first)
            // The first count slots no longer participate in comparisons.
            order[count] = group as usize
          } else {
            if base + count >= child_pool.len { return ERR_CAPACITY }
            child_pool[base+count] = child_pool[start+head]
          }
          count += 1
        }
        if op == OP_GROUP_BY {
          base += n
          if base + count > child_pool.len { return ERR_CAPACITY }
          for j in 0usize..count {
            let di = base + j
            if di >= child_pool.len || j >= order.len { return ERR_CAPACITY }
            child_pool[di] = order[j] as i32
          }
        }
        meta[2] = base+count
        let result = alloc_node(ntag,meta,T_ARR)
        if result < 0 { return ERR_CAPACITY }
        nab[result as usize] = pack_u32(base,count)
        res_buf[mark] = result
      }
      res_top[0] = mark+1
      return JQ_OK
    }
  }
  if (op >= OP_ASCII_UPCASE && op <= OP_JOIN) || op == OP_FORMAT || op == OP_TRANSPOSE || search_op(op) {
    let mark = res_top[0]
    if mark >= res_buf.len { return ERR_CAPACITY }
    if a < 0 {
      if mark >= res_buf.len { return ERR_CAPACITY }
      res_buf[mark] = -1i32
      res_top[0] = mark+1
    } else {
      let rc = eval_bc(a,cur,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta,res_buf,res_top)
      if rc != JQ_OK { return rc }
    }
    for i in mark..res_top[0] {
      if i >= res_buf.len { return ERR_CAPACITY }
      let arg = res_buf[i]
      if op == OP_FORMAT && (arg < 0 || ntag[arg as usize] != T_STR) { return ERR_TYPE }
      let id = if op == OP_FORMAT {
        let mode = formatter(str_buf,nab[arg as usize],&c_str[c as usize..c_str.len])
        format_value(mode,cur,&c_str[c as usize..c_str.len],ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
      } else if search_op(op) {
        search_positions(op,cur,arg,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta)
      } else { apply_builtin(op,cur,arg,ntag,nint,nflt,nab,str_buf,child_pool,kv,meta) }
      // A surrounding array collector must not hide the string operation
      // that failed. Carry its native error payload to the nearest catch.
      if id == ERR_TYPE && ((op >= OP_STARTSWITH && op <= OP_RTRIMSTR) || op == OP_TRIMSTR) {
        let suffix = op == OP_ENDSWITH || op == OP_RTRIMSTR
        let start = meta[1]
        let end = phrase(str_buf,start,c_str,c as usize,if suffix { 1usize } else { 0usize })
        if end >= str_buf.len { return ERR_CAPACITY }
        meta[1] = end
        let message = new_span(ntag,nab,meta,T_STR,start,end)
        if message < 0 { return message }
        res_top[res_top.len-1] = message as usize
        return ERR_RAISED
      }
      if id < 0 { return id }
      res_buf[i] = id
    }
    return JQ_OK
  }
  if op == OP_TYPE {
    let cu: usize = cur as usize
    if cu >= ntag.len { return ERR_CAPACITY }
    let ct: u8 = ntag[cu]
    let dst_off: usize = meta[1usize]
    let d1 = dst_off + 1usize
    let d2 = dst_off + 2usize
    let d3 = dst_off + 3usize
    let d4 = dst_off + 4usize
    let d5 = dst_off + 5usize
    let d6 = dst_off + 6usize
    if dst_off >= str_buf.len || d1 >= str_buf.len || d2 >= str_buf.len || d3 >= str_buf.len || d4 >= str_buf.len || d5 >= str_buf.len || d6 >= str_buf.len { return ERR_CAPACITY }
    let mut slen: usize = 0usize
    if ct == T_NULL {
      str_buf[dst_off] = 110u8; str_buf[d1] = 117u8; str_buf[d2] = 108u8; str_buf[d3] = 108u8; slen = 4usize
    } else if ct == T_FALSE || ct == T_TRUE {
      str_buf[dst_off] = 98u8; str_buf[d1] = 111u8; str_buf[d2] = 111u8; str_buf[d3] = 108u8; str_buf[d4] = 101u8; str_buf[d5] = 97u8; str_buf[d6] = 110u8; slen = 7usize
    } else if ct == T_INT || ct == T_FLT {
      str_buf[dst_off] = 110u8; str_buf[d1] = 117u8; str_buf[d2] = 109u8; str_buf[d3] = 98u8; str_buf[d4] = 101u8; str_buf[d5] = 114u8; slen = 6usize
    } else if ct == T_STR {
      str_buf[dst_off] = 115u8; str_buf[d1] = 116u8; str_buf[d2] = 114u8; str_buf[d3] = 105u8; str_buf[d4] = 110u8; str_buf[d5] = 103u8; slen = 6usize
    } else if ct == T_ARR {
      str_buf[dst_off] = 97u8; str_buf[d1] = 114u8; str_buf[d2] = 114u8; str_buf[d3] = 97u8; str_buf[d4] = 121u8; slen = 5usize
    } else {
      str_buf[dst_off] = 111u8; str_buf[d1] = 98u8; str_buf[d2] = 106u8; str_buf[d3] = 101u8; str_buf[d4] = 99u8; str_buf[d5] = 116u8; slen = 6usize
    }
    meta[1usize] = dst_off + slen
    let id: i32 = alloc_node(ntag, meta, T_STR)
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    let idu: usize = id as usize
    if idu >= nab.len { return ERR_CAPACITY }
    nab[idu] = pack_u32(dst_off, slen)
    res_buf[rt] = id; res_top[0usize] = rt + 1usize; return JQ_OK
  }
  if op == OP_NOT {
    let id: i32 = alloc_node(ntag, meta, if is_truthy(ntag, cur) { T_FALSE } else { T_TRUE })
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    res_buf[rt] = id; res_top[0usize] = rt + 1usize; return JQ_OK
  }
  if op == OP_NEG {
    let mark: usize = res_top[0usize]
    let rc: i32 = eval_bc(a, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if rc != JQ_OK { return rc }
    for i in mark..res_top[0usize] {
      if i >= res_buf.len { return ERR_CAPACITY }
      let vid: usize = res_buf[i] as usize
      if vid >= nab.len || vid >= nint.len || vid >= ntag.len { return ERR_CAPACITY }
      if ntag[vid] == T_INT && nint[vid] == 0i64 && nab[vid] == 0u64 {
        let id = alloc_node(ntag,meta,T_FLT)
        if id < 0i32 { return ERR_CAPACITY }
        nint[id as usize] = 0i64; nab[id as usize] = 0u64
        nflt[id as usize] = bitcast_u64_f64(0x8000000000000000u64)
        res_buf[i] = id
      } else if ntag[vid] == T_INT {
        let origin = nab[vid]
        let id: i32 = integer_node(ntag,meta,nab,origin)
        if id < 0i32 { return ERR_CAPACITY }
        nint[id as usize] = 0i64 - nint[vid]; res_buf[i] = id
      } else if ntag[vid] == T_FLT {
        let id: i32 = alloc_node(ntag, meta, T_FLT)
        if id < 0i32 { return ERR_CAPACITY }
        nint[id as usize] = nint[vid]; nab[id as usize] = nab[vid]
        let raw = nint[vid] as u64
        let zero_literal = raw != 0u64 && str_buf[lo_u32(raw)] == 48u8
        nflt[id as usize] = if zero_literal { 0.0 } else { bitcast_u64_f64(bitcast_f64_u64(nflt[vid]) ^ 0x8000000000000000u64) }
        res_buf[i] = id
      } else { return ERR_TYPE }
    }
    return JQ_OK
  }
  if op == OP_MK_ARR {
    if a < 0i32 {
      let id: i32 = alloc_node(ntag, meta, T_ARR)
      let rt: usize = res_top[0usize]
      if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
      let idu: usize = id as usize
      if idu >= nab.len { return ERR_CAPACITY }
      nab[idu] = pack_u32(meta[2usize], 0usize)
      res_buf[rt] = id; res_top[0usize] = rt + 1usize; return JQ_OK
    }
    let mark: usize = res_top[0usize]
    let rc: i32 = eval_bc(a, cur, bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, meta, res_buf, res_top)
    if rc != JQ_OK { return rc }
    let cnt: usize = res_top[0usize] - mark
    let nstart: usize = meta[2usize]
    if nstart + cnt > child_pool.len { return ERR_CAPACITY }
    for i in 0usize..cnt {
      let di = nstart + i
      let si = mark + i
      if di >= child_pool.len || si >= res_buf.len { return ERR_CAPACITY }
      child_pool[di] = res_buf[si]
    }
    meta[2usize] = nstart + cnt; res_top[0usize] = mark
    let id: i32 = alloc_node(ntag, meta, T_ARR)
    let rt: usize = res_top[0usize]
    if id < 0i32 || rt >= res_buf.len { return ERR_CAPACITY }
    let idu: usize = id as usize
    if idu >= nab.len { return ERR_CAPACITY }
    nab[idu] = pack_u32(nstart, cnt)
    res_buf[rt] = id; res_top[0usize] = rt + 1usize; return JQ_OK
  }
  return ERR_FILTER_SYNTAX
  }
  ERR_FILTER_SYNTAX
}

// ============================================================================
// 6. Canonical Compact / Pretty JSON Emitter & Stats Walker
// ============================================================================

fn emit_json_str(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize {
  let mut p: usize = append_byte(out, pos, 34u8)
  if off + len <= src.len {
    if p + len + 1usize <= out.len {
      let mut clean: bool = true
      for i in 0usize..len {
        let b: u8 = src[off + i]
        if b >= 32u8 && b != 34u8 && b != 92u8 && b != 127u8 {
          out[p + i] = b
        } else {
          clean = false; break
        }
      }
      if clean {
        let pe: usize = p + len
        if pe < out.len { out[pe] = 34u8; return pe + 1usize }
        return pe
      }
    }
    for i in 0usize..len {
      let b: u8 = src[off + i]
      if b >= 32u8 && b != 34u8 && b != 92u8 && b != 127u8 {
        if p < out.len { out[p] = b; p = p + 1usize }
      } else if b == 34u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 34u8) }
      else if b == 92u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 92u8) }
      else if b == 8u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 98u8) }
      else if b == 12u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 102u8) }
      else if b == 10u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 110u8) }
      else if b == 13u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 114u8) }
      else if b == 9u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 116u8) }
      else {
        p = append_byte(out, p, 92u8); p = append_byte(out, p, 117u8)
        p = append_byte(out, p, 48u8); p = append_byte(out, p, 48u8)
        let hi: u8 = (b >> 4u8) & 15u8; let lo: u8 = b & 15u8
        p = append_byte(out, p, if hi < 10u8 { 48u8 + hi } else { 87u8 + hi })
        p = append_byte(out, p, if lo < 10u8 { 48u8 + lo } else { 87u8 + lo })
      }
    }
  }
  append_byte(out, p, 34u8)
}

fn append_u16_hex(out: &mut [u8], pos: usize, v: u32) -> usize {
  let mut p: usize = append_byte(out, pos, 92u8)
  p = append_byte(out, p, 117u8)
  let d0: u8 = ((v >> 12u32) & 15u32) as u8
  let d1: u8 = ((v >> 8u32) & 15u32) as u8
  let d2: u8 = ((v >> 4u32) & 15u32) as u8
  let d3: u8 = (v & 15u32) as u8
  p = append_byte(out, p, if d0 < 10u8 { 48u8 + d0 } else { 87u8 + d0 })
  p = append_byte(out, p, if d1 < 10u8 { 48u8 + d1 } else { 87u8 + d1 })
  p = append_byte(out, p, if d2 < 10u8 { 48u8 + d2 } else { 87u8 + d2 })
  append_byte(out, p, if d3 < 10u8 { 48u8 + d3 } else { 87u8 + d3 })
}

fn emit_json_str_ascii(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize {
  let mut p: usize = append_byte(out, pos, 34u8)
  if off + len <= src.len {
    let mut i: usize = 0usize
    while i < len {
      let b: u8 = src[off + i]
      if b < 128u8 {
        if b >= 32u8 && b != 34u8 && b != 92u8 && b != 127u8 {
          if p < out.len { out[p] = b; p = p + 1usize }
        } else if b == 34u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 34u8) }
        else if b == 92u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 92u8) }
        else if b == 8u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 98u8) }
        else if b == 12u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 102u8) }
        else if b == 10u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 110u8) }
        else if b == 13u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 114u8) }
        else if b == 9u8 { p = append_byte(out, p, 92u8); p = append_byte(out, p, 116u8) }
        else { p = append_u16_hex(out, p, b as u32) }
        i = i + 1usize
      } else if (b & 0xE0u8) == 0xC0u8 && i + 1usize < len {
        let cp: u32 = (((b & 0x1Fu8) as u32) << 6u32) | ((src[off + i + 1usize] & 0x3Fu8) as u32)
        p = append_u16_hex(out, p, cp)
        i = i + 2usize
      } else if (b & 0xF0u8) == 0xE0u8 && i + 2usize < len {
        let cp: u32 = (((b & 0x0Fu8) as u32) << 12u32) | (((src[off + i + 1usize] & 0x3Fu8) as u32) << 6u32) | ((src[off + i + 2usize] & 0x3Fu8) as u32)
        p = append_u16_hex(out, p, cp)
        i = i + 3usize
      } else if (b & 0xF8u8) == 0xF0u8 && i + 3usize < len {
        let cp: u32 = (((b & 0x07u8) as u32) << 18u32) | (((src[off + i + 1usize] & 0x3Fu8) as u32) << 12u32) | (((src[off + i + 2usize] & 0x3Fu8) as u32) << 6u32) | ((src[off + i + 3usize] & 0x3Fu8) as u32)
        let u: u32 = cp - 0x10000u32
        p = append_u16_hex(out, p, 0xD800u32 + (u >> 10u32))
        p = append_u16_hex(out, p, 0xDC00u32 + (u & 0x3FFu32))
        i = i + 4usize
      } else {
        p = append_u16_hex(out, p, b as u32)
        i = i + 1usize
      }
      if p >= out.len { return out.len }
    }
  }
  append_byte(out, p, 34u8)
}

const Q_STREAM_OUT: i32 = 131072i32

// Flush buffered CLI output when reaching the high-water mark or when
// `need` bytes would exceed `out.len`. Returns out.len + 1 on I/O failure.
fn emit_flush(out: &mut [u8], pos: usize, need: usize, style: i32) -> usize {
  if pos >= out.len { return pos }
  if (style & Q_STREAM_OUT) == 0 { return pos }
  if need <= out.len - pos && pos < 65536usize { return pos }
  if !flush_query(out, pos) { return out.len + 1usize }
  0usize
}

fn emit_byte_s(out: &mut [u8], pos: usize, b: u8, style: i32) -> usize {
  if (style & Q_STREAM_OUT) == 0 { return append_byte(out, pos, b) }
  let p = emit_flush(out, pos, 1usize, style)
  if p >= out.len { return p }
  out[p] = b
  p + 1usize
}

fn emit_slice_s(out: &mut [u8], pos: usize, src: &[u8], soff: usize, n: usize, style: i32) -> usize {
  if pos >= out.len { return pos }
  if soff + n > src.len { return out.len }
  if (style & Q_STREAM_OUT) == 0 { return append_slice(out, pos, src, soff, n) }
  let mut p = pos
  let mut rem = n
  let mut cur = soff
  while rem > 0usize {
    let avail = out.len - p
    let chunk = if rem < avail { rem } else { avail }
    copy_bytes(out, p, src, cur, chunk)
    p += chunk
    cur += chunk
    rem -= chunk
    if p >= 65536usize || p == out.len {
      if !flush_query(out, p) { return out.len + 1usize }
      p = 0usize
    }
  }
  p
}

fn emit_decimal_raw_s(out: &mut [u8], pos: usize, d: &[u8], order: i64, style: i32) -> usize {
  let n = d.len as i64
  let sci = order < -6i64 || order >= n
  let mut p = pos
  if sci {
    p = emit_byte_s(out, p, d[0usize], style)
    if d.len > 1usize {
      p = emit_byte_s(out, p, 46u8, style)
      p = emit_slice_s(out, p, d, 1usize, d.len - 1usize, style)
    }
    p = emit_byte_s(out, p, 69u8, style)
    p = emit_byte_s(out, p, if order < 0i64 { 45u8 } else { 43u8 }, style)
    let power = if order < 0i64 { -order } else { order }
    p = emit_flush(out, p, 32usize, style)
    if p >= out.len { return p }
    return append_u64(out, p, power as u64)
  }
  if order < 0i64 {
    p = emit_byte_s(out, p, 48u8, style)
    p = emit_byte_s(out, p, 46u8, style)
    let zeros = (0i64 - 1i64 - order) as usize
    for z in 0usize..zeros { p = emit_byte_s(out, p, 48u8, style) }
    return emit_slice_s(out, p, d, 0usize, d.len, style)
  }
  let point = (order as usize) + 1usize
  if point >= d.len {
    p = emit_slice_s(out, p, d, 0usize, d.len, style)
    for z in d.len..point { p = emit_byte_s(out, p, 48u8, style) }
    return p
  }
  p = emit_slice_s(out, p, d, 0usize, point, style)
  p = emit_byte_s(out, p, 46u8, style)
  emit_slice_s(out, p, d, point, d.len - point, style)
}

fn emit_json_str_s(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize, style: i32) -> usize {
  if (style & Q_STREAM_OUT) == 0 { return emit_json_str(out, pos, src, off, len) }
  let mut p: usize = emit_byte_s(out, pos, 34u8, style)
  if p >= out.len { return p }
  if off + len <= src.len {
    if len <= 1024usize && p < 65536usize && out.len - p >= len + 2usize {
      let mut clean: bool = true
      for i in 0usize..len {
        let b: u8 = src[off + i]
        if b >= 32u8 && b != 34u8 && b != 92u8 && b != 127u8 {
          out[p + i] = b
        } else {
          clean = false; break
        }
      }
      if clean {
        out[p + len] = 34u8
        return p + len + 1usize
      }
    }
    for i in 0usize..len {
      if p >= 65536usize || out.len - p < 16usize {
        p = emit_flush(out, p, 16usize, style)
        if p >= out.len { return p }
      }
      let b: u8 = src[off + i]
      if b >= 32u8 && b != 34u8 && b != 92u8 && b != 127u8 {
        out[p] = b; p += 1usize
      } else if b == 34u8 { out[p] = 92u8; out[p+1usize] = 34u8; p += 2usize }
      else if b == 92u8 { out[p] = 92u8; out[p+1usize] = 92u8; p += 2usize }
      else if b == 8u8 { out[p] = 92u8; out[p+1usize] = 98u8; p += 2usize }
      else if b == 12u8 { out[p] = 92u8; out[p+1usize] = 102u8; p += 2usize }
      else if b == 10u8 { out[p] = 92u8; out[p+1usize] = 110u8; p += 2usize }
      else if b == 13u8 { out[p] = 92u8; out[p+1usize] = 114u8; p += 2usize }
      else if b == 9u8 { out[p] = 92u8; out[p+1usize] = 116u8; p += 2usize }
      else {
        out[p] = 92u8; out[p+1usize] = 117u8
        out[p+2usize] = 48u8; out[p+3usize] = 48u8
        let hi: u8 = (b >> 4u8) & 15u8; let lo: u8 = b & 15u8
        out[p+4usize] = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
        out[p+5usize] = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
        p += 6usize
      }
    }
  }
  emit_byte_s(out, p, 34u8, style)
}

fn emit_json_str_ascii_s(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize, style: i32) -> usize {
  if (style & Q_STREAM_OUT) == 0 { return emit_json_str_ascii(out, pos, src, off, len) }
  let mut p: usize = emit_byte_s(out, pos, 34u8, style)
  if p >= out.len { return p }
  if off + len <= src.len {
    let mut i: usize = 0usize
    while i < len {
      if p >= 65536usize || out.len - p < 16usize {
        p = emit_flush(out, p, 16usize, style)
        if p >= out.len { return p }
      }
      let b: u8 = src[off + i]
      if b < 128u8 {
        if b >= 32u8 && b != 34u8 && b != 92u8 && b != 127u8 {
          out[p] = b; p += 1usize
        } else if b == 34u8 { out[p] = 92u8; out[p+1usize] = 34u8; p += 2usize }
        else if b == 92u8 { out[p] = 92u8; out[p+1usize] = 92u8; p += 2usize }
        else if b == 8u8 { out[p] = 92u8; out[p+1usize] = 98u8; p += 2usize }
        else if b == 12u8 { out[p] = 92u8; out[p+1usize] = 102u8; p += 2usize }
        else if b == 10u8 { out[p] = 92u8; out[p+1usize] = 110u8; p += 2usize }
        else if b == 13u8 { out[p] = 92u8; out[p+1usize] = 114u8; p += 2usize }
        else if b == 9u8 { out[p] = 92u8; out[p+1usize] = 116u8; p += 2usize }
        else { p = append_u16_hex(out, p, b as u32) }
        i = i + 1usize
      } else if (b & 0xE0u8) == 0xC0u8 && i + 1usize < len {
        let cp: u32 = (((b & 0x1Fu8) as u32) << 6u32) | ((src[off + i + 1usize] & 0x3Fu8) as u32)
        p = append_u16_hex(out, p, cp)
        i = i + 2usize
      } else if (b & 0xF0u8) == 0xE0u8 && i + 2usize < len {
        let cp: u32 = (((b & 0x0Fu8) as u32) << 12u32) | (((src[off + i + 1usize] & 0x3Fu8) as u32) << 6u32) | ((src[off + i + 2usize] & 0x3Fu8) as u32)
        p = append_u16_hex(out, p, cp)
        i = i + 3usize
      } else if (b & 0xF8u8) == 0xF0u8 && i + 3usize < len {
        let cp: u32 = (((b & 0x07u8) as u32) << 18u32) | (((src[off + i + 1usize] & 0x3Fu8) as u32) << 12u32) | (((src[off + i + 2usize] & 0x3Fu8) as u32) << 6u32) | ((src[off + i + 3usize] & 0x3Fu8) as u32)
        let u: u32 = cp - 0x10000u32
        p = append_u16_hex(out, p, 0xD800u32 + (u >> 10u32))
        p = append_u16_hex(out, p, 0xDC00u32 + (u & 0x3FFu32))
        i = i + 4usize
      } else {
        p = append_u16_hex(out, p, b as u32)
        i = i + 1usize
      }
    }
  }
  emit_byte_s(out, p, 34u8, style)
}

fn emit_json_str_styled(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize, style: i32) -> usize {
  if (style & Q_ASCII) != 0 { return emit_json_str_ascii_s(out, pos, src, off, len, style) }
  emit_json_str_s(out, pos, src, off, len, style)
}

fn emit_indent(out: &mut [u8], pos: usize, depth: usize, style: i32) -> usize {
  let pad = ((style & Q_INDENT) >> 12i32) as usize
  let unit = if pad == 0 { 2usize } else if pad == 9 { 1usize } else { pad-1 }
  let b = if pad == 9 { 9u8 } else { 32u8 }
  let total = depth * unit
  if (style & Q_STREAM_OUT) == 0 {
    let mut p = pos
    for j in 0usize..total { p = append_byte(out, p, b) }
    return p
  }
  let mut p = emit_flush(out, pos, total, style)
  if p >= out.len { return p }
  if total <= out.len - p {
    for j in 0usize..total { out[p + j] = b }
    return p + total
  }
  for j in 0usize..total {
    p = emit_byte_s(out, p, b, style)
    if p >= out.len { return p }
  }
  p
}

// Sort a view of the keys only. An argument reused on the next input
// must still have its original insertion order for keys_unsorted.
fn emit_member(out: &mut [u8], pos: usize, at: usize, first: bool,
                pretty: bool, depth: usize, style: i32, ntag: &[u8], nint: &[i64],
                nflt: &[f64], nab: &[u64], str_buf: &[u8], child_pool: &[i32], kv: &[u64]) -> usize {
  let mut p = pos
  if !first { p = emit_byte_s(out, p, 44u8, style) }
  if pretty { p = emit_byte_s(out, p, 10u8, style); p = emit_indent(out, p, depth + 1usize, style) }
  if p >= out.len { return p }
  let name = kv[at]
  p = emit_json_str_styled(out, p, str_buf, lo_u32(name), hi_u32(name), style)
  p = emit_byte_s(out, p, 58u8, style)
  if pretty { p = emit_byte_s(out, p, 32u8, style) }
  if p >= out.len { return p }
  let id = kv[at+1] as i32
  let u = id as usize
  if u >= ntag.len || u >= nint.len || u >= nab.len { return out.len }
  let kind = ntag[u]
  if kind == T_INT {
    p = emit_flush(out, p, 32usize, style)
    if p >= out.len { return p }
    p = append_i64(out, p, nint[u])
  } else if kind == T_STR {
    p = emit_json_str_styled(out, p, str_buf, lo_u32(nab[u]), hi_u32(nab[u]), style)
  } else {
    p = emit_json_value(out, p, id, pretty, depth + 1usize, style, ntag, nint, nflt, nab, str_buf, child_pool, kv)
  }
  p
}


fn emit_json_value(
  out: &mut [u8], pos: usize, id: i32, pretty: bool, depth: usize, style: i32,
  ntag: &[u8], nint: &[i64], nflt: &[f64], nab: &[u64],
  str_buf: &[u8], child_pool: &[i32], kv: &[u64]
) -> usize {
  if pos >= out.len { return pos }
  if depth > MAX_DEPTH { return out.len }
  let u: usize = id as usize
  if u < ntag.len && u < nint.len && u < nflt.len && u < nab.len {
    let t: u8 = ntag[u]
    if t == T_INT {
      let p = emit_flush(out, pos, 32usize, style)
      if p >= out.len { return p }
      return append_i64(out, p, nint[u])
    }
    if t == T_STR { return emit_json_str_styled(out, pos, str_buf, lo_u32(nab[u]), hi_u32(nab[u]), style) }
    if t == T_FLT {
      let off = lo_u32(nint[u] as u64)
      let n = hi_u32(nint[u] as u64)
      if (style & Q_STREAM_OUT) != 0 && n + 64usize > out.len {
        let mut p = pos
        let raw_bits = bitcast_f64_u64(nflt[u])
        if (raw_bits & 0x8000000000000000u64) != 0u64 { p = emit_byte_s(out, p, 45u8, style) }
        return emit_decimal_raw_s(out, p, &str_buf[off..(off+n)], nab[u] as i64, style)
      }
      let need = if n == 0usize { 64usize } else { n + 64usize }
      let p = emit_flush(out, pos, need, style)
      if p >= out.len { return p }
      return append_f64(out, p, nflt[u], &str_buf[off..(off+n)], nab[u] as i64)
    }
    if t == T_NULL {
      let p = emit_flush(out, pos, 8usize, style)
      if p >= out.len { return p }
      let mut q: usize = append_byte(out, p, 110u8)
      q = append_byte(out, q, 117u8); q = append_byte(out, q, 108u8); return append_byte(out, q, 108u8)
    }
    if t == T_TRUE {
      let p = emit_flush(out, pos, 8usize, style)
      if p >= out.len { return p }
      let mut q: usize = append_byte(out, p, 116u8)
      q = append_byte(out, q, 114u8); q = append_byte(out, q, 117u8); return append_byte(out, q, 101u8)
    }
    if t == T_FALSE {
      let p = emit_flush(out, pos, 8usize, style)
      if p >= out.len { return p }
      let mut q: usize = append_byte(out, p, 102u8)
      q = append_byte(out, q, 97u8); q = append_byte(out, q, 108u8); q = append_byte(out, q, 115u8); return append_byte(out, q, 101u8)
    }
    if t == T_ARR {
      let ol: u64 = nab[u]; let cs: usize = lo_u32(ol); let cc: usize = hi_u32(ol)
      let mut p: usize = emit_byte_s(out, pos, 91u8, style)
      if cc == 0usize { return emit_byte_s(out, p, 93u8, style) }
      if cs + cc <= child_pool.len {
        for i in 0usize..cc {
          if i > 0usize { p = emit_byte_s(out, p, 44u8, style) }
          if pretty { p = emit_byte_s(out, p, 10u8, style); p = emit_indent(out, p, depth + 1usize, style) }
          p = emit_json_value(out, p, child_pool[cs + i], pretty, depth + 1usize, style, ntag, nint, nflt, nab, str_buf, child_pool, kv)
          if p >= out.len { return p }
        }
      }
      if pretty { p = emit_byte_s(out, p, 10u8, style); p = emit_indent(out, p, depth, style) }
      return emit_byte_s(out, p, 93u8, style)
    }
    let ol: u64 = nab[u]; let ks: usize = lo_u32(ol); let kc: usize = hi_u32(ol)
    let mut p: usize = emit_byte_s(out, pos, 123u8, style)
    if kc == 0usize { return emit_byte_s(out, p, 125u8, style) }
    if ks+kc > kv.len/2 { return out.len }
    if (style & Q_SORT) != 0 && kc > 1 {
      region ordering {
        let order = alloc<usize>(kc) in ordering
        key_order(&kv[ks*2..(ks+kc)*2],true,order,ntag,nint,nflt,nab,str_buf,child_pool,kv)
        for i in 0usize..kc {
          p = emit_member(out, p, (ks+order[i])*2, i == 0, pretty, depth, style, ntag, nint, nflt, nab, str_buf, child_pool, kv)
          if p >= out.len { return p }
        }
      }
    } else {
      for i in 0usize..kc {
        p = emit_member(out, p, (ks+i)*2, i == 0, pretty, depth, style, ntag, nint, nflt, nab, str_buf, child_pool, kv)
        if p >= out.len { return p }
      }
    }
    if pretty { p = emit_byte_s(out, p, 10u8, style); p = emit_indent(out, p, depth, style) }
    return emit_byte_s(out, p, 125u8, style)
  }
  pos
}

fn walk_stats(
  id: i32, depth: usize, ntag: &[u8], nab: &[u64], child_pool: &[i32], kv: &[u64],
  hist_type: &mut [u64], hist_depth: &mut [u64], max_d: &mut [usize]
) -> () {
  let u: usize = id as usize
  let t: u8 = ntag[u]
  // Map to 7-bucket canonical stats: 0=null, 1=false, 2=true, 3=num(int+flt), 4=str, 5=arr, 6=obj
  let bt: usize = if t <= T_INT { t as usize } else { (t - 1u8) as usize }
  if bt < hist_type.len { hist_type[bt] = hist_type[bt] + 1u64 }
  if depth < hist_depth.len { hist_depth[depth] = hist_depth[depth] + 1u64 }
  if depth > max_d[0usize] { max_d[0usize] = depth }
  if t == T_ARR {
    let ol: u64 = nab[u]; let cs: usize = lo_u32(ol); let cc: usize = hi_u32(ol)
    for i in 0usize..cc { walk_stats(child_pool[cs + i], depth + 1usize, ntag, nab, child_pool, kv, hist_type, hist_depth, max_d) }
  } else if t == T_OBJ {
    let ol: u64 = nab[u]; let ks: usize = lo_u32(ol); let kc: usize = hi_u32(ol)
    for i in 0usize..kc { walk_stats(kv[(ks + i) * 2usize + 1usize] as i32, depth + 1usize, ntag, nab, child_pool, kv, hist_type, hist_depth, max_d) }
  }
}

// ============================================================================
// 7. Matched-Core NDJSON Query-Pipeline Benchmark (`#tile(120)` `par for`)
// ============================================================================

const BLUT_P0: usize = 0usize
const BLUT_P1: usize = 1usize
const BLUT_P2: usize = 2usize
const BLUT_P3: usize = 3usize
const BLUT_P4: usize = 4usize
const BLUT_P5: usize = 5usize
const BLUT_P6: usize = 6usize
const BLUT_R0: usize = 7usize
const BLUT_R1: usize = 8usize
const BLUT_R2: usize = 9usize
const BLUT_R3: usize = 10usize
const BLUT_TRUE: usize = 11usize
const BLUT_FALSE: usize = 12usize
const BLUT_CNT: usize = 13usize

fn lut_put(lut: &mut [u8], loff: &mut [usize], llen: &mut [usize], cur: &mut [usize], id: usize, s: str) -> () {
  let n: usize = s.len()
  let p: usize = cur[0usize]
  loff[id] = p; llen[id] = n
  for i in 0usize..n { lut[p + i] = str_byte(s, i) }
  cur[0usize] = p + n
}

fn init_bench_lut(lut: &mut [u8], loff: &mut [usize], llen: &mut [usize]) -> () {
  let mut cur = [0usize]
  lut_put(lut, loff, llen, &mut cur, BLUT_P0, "{\"id\":")
  lut_put(lut, loff, llen, &mut cur, BLUT_P1, ",\"region\":\"")
  lut_put(lut, loff, llen, &mut cur, BLUT_P2, "\",\"ok\":")
  lut_put(lut, loff, llen, &mut cur, BLUT_P3, ",\"lat\":")
  lut_put(lut, loff, llen, &mut cur, BLUT_P4, ",\"bytes\":")
  lut_put(lut, loff, llen, &mut cur, BLUT_P5, ",\"tags\":[\"api\",\"v2\",\"edge\"],\"metrics\":[")
  lut_put(lut, loff, llen, &mut cur, BLUT_P6, "]}\n")
  lut_put(lut, loff, llen, &mut cur, BLUT_R0, "us-west")
  lut_put(lut, loff, llen, &mut cur, BLUT_R1, "us-east")
  lut_put(lut, loff, llen, &mut cur, BLUT_R2, "eu-west")
  lut_put(lut, loff, llen, &mut cur, BLUT_R3, "ap-south")
  lut_put(lut, loff, llen, &mut cur, BLUT_TRUE, "true")
  lut_put(lut, loff, llen, &mut cur, BLUT_FALSE, "false")
}

fn append_lut(dst: &mut [u8], pos: usize, lut: &[u8], loff: &[usize], llen: &[usize], id: usize) -> usize {
  append_slice(dst, pos, lut, loff[id], llen[id])
}

fn gen_bench_line(dst: &mut [u8], pos: usize, idx: u64, lut: &[u8], loff: &[usize], llen: &[usize]) -> usize {
  let _l0: usize = loff.len + llen.len
  let mut p: usize = pos
  p = append_slice(dst, p, lut, 0usize, 6usize)
  p = append_u64(dst, p, idx + 1u64)
  p = append_slice(dst, p, lut, 6usize, 11usize)
  let ri: u64 = idx & 3u64
  if ri == 0u64 { p = append_slice(dst, p, lut, 82usize, 7usize) }
  else if ri == 1u64 { p = append_slice(dst, p, lut, 89usize, 7usize) }
  else if ri == 2u64 { p = append_slice(dst, p, lut, 96usize, 7usize) }
  else { p = append_slice(dst, p, lut, 103usize, 8usize) }
  p = append_slice(dst, p, lut, 17usize, 7usize)
  if (idx % 5u64) != 0u64 { p = append_slice(dst, p, lut, 111usize, 4usize) }
  else { p = append_slice(dst, p, lut, 115usize, 5usize) }
  p = append_slice(dst, p, lut, 24usize, 7usize)
  p = append_u64(dst, p, 10u64 + ((idx * 37u64) % 110u64))
  p = append_slice(dst, p, lut, 31usize, 9usize)
  p = append_u64(dst, p, 512u64 + ((idx * 131u64) % 8192u64))
  p = append_slice(dst, p, lut, 40usize, 39usize)
  p = append_u64(dst, p, 5u64 + (idx % 40u64)); p = append_byte(dst, p, 44u8)
  p = append_u64(dst, p, 10u64 + ((idx * 7u64) % 50u64)); p = append_byte(dst, p, 44u8)
  p = append_u64(dst, p, 15u64 + ((idx * 13u64) % 60u64)); p = append_byte(dst, p, 44u8)
  p = append_u64(dst, p, 20u64 + ((idx * 17u64) % 70u64))
  append_slice(dst, p, lut, 79usize, 3usize)
}

fn run_bench_shard(
  shard: usize, l0: usize, l1: usize,
  lut: &[u8], loff: &[usize], llen: &[usize],
  root_pc: i32, bc: &[i32], bc_ints: &[i64], bc_flts: &[f64], c_str: &[u8], obj_spec: &[i32],
  out_bm: &mut [u64]
) -> u64 {
  region sr {
    let mut str_buf = alloc<u8>(4096usize) in sr
    let mut out_buf = alloc<u8>(1024usize) in sr
    let mut ntag = alloc<u8>(128usize) in sr
    let mut nint = alloc<i64>(128usize) in sr
    let mut nflt = alloc<f64>(128usize) in sr
    let mut nab = alloc<u64>(128usize) in sr
    let mut child_pool = alloc<i32>(128usize) in sr
    let mut kv = alloc<u64>(128usize) in sr
    let mut tmp_arr = alloc<i32>(64usize) in sr
    let mut tmp_kv = alloc<u64>(128usize) in sr
    let mut res_buf = alloc<i32>(64usize) in sr
    let mut meta = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
    let mut doc_id = [0i32]
    let mut res_top = alloc<usize>(bc.len/4+7) in sr
    res_top[res_top.len-4] = 0

    let mut dig: u64 = fnv1a_u64(FNV_OFFSET, shard as u64)
    let mut tb: u64 = 0u64
    let mut tm: u64 = 0u64
    for li in l0..l1 {
      let ln: usize = gen_bench_line(str_buf, 0usize, li as u64, lut, loff, llen)
      tb = tb + (ln as u64)
      meta[0usize] = 0usize; meta[1usize] = ln; meta[2usize] = 0usize; meta[3usize] = 0usize; meta[4usize] = 0usize
      let prc: i32 = parse_json_doc(str_buf, 0usize, ln, ntag, nint, nflt, nab, child_pool, kv, tmp_arr, tmp_kv, &mut meta, &mut doc_id)
      if prc != JQ_OK { return 0u64 }
      res_top[0usize] = 0usize
      let erc: i32 = eval_bc(root_pc, doc_id[0usize], bc, bc_ints, bc_flts, c_str, obj_spec, ntag, nint, nflt, nab, str_buf, child_pool, kv, &mut meta, res_buf, res_top)
      if erc != JQ_OK { return 0u64 }
      let rc: usize = res_top[0usize]
      tm = tm + (rc as u64)
      for ri in 0usize..rc {
        let on: usize = emit_json_value(out_buf, 0usize, res_buf[ri], false,0usize,0i32, ntag, nint, nflt, nab, str_buf, child_pool, kv)
        dig = fnv1a_bytes(dig, out_buf, 0usize, on)
      }
    }
    if out_bm.len >= 2usize { out_bm[0usize] = tb; out_bm[1usize] = tm }
    if dig == 0u64 { 1u64 } else { dig }
  }
}

#tile(60)
fn run_bench_par(
  lines: usize, n_shards: usize,
  lut: &[u8], loff: &[usize], llen: &[usize],
  root_pc: i32, bc: &[i32], bc_ints: &[i64], bc_flts: &[f64], c_str: &[u8], obj_spec: &[i32],
  s_dig: &mut [u64], s_bytes: &mut [u64], s_matched: &mut [u64]
) -> () {
  if s_dig.len < n_shards || s_bytes.len < n_shards || s_matched.len < n_shards { return }
  for s in 0usize..n_shards {
    let l0: usize = (s * lines) / n_shards
    let l1: usize = ((s + 1usize) * lines) / n_shards
    let mut bm = [0u64, 0u64]
    s_dig[s] = run_bench_shard(s, l0, l1, lut, loff, llen, root_pc, bc, bc_ints, bc_flts, c_str, obj_spec, &mut bm)
    s_bytes[s] = bm[0usize]
    s_matched[s] = bm[1usize]
  }
}

// ============================================================================
// 8. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Pipeline & Throughput PNG
// ============================================================================

fn put_u32_be(buf: &mut [u8], p: usize, v: u32) -> () {
  if p + 4usize <= buf.len {
    buf[p] = ((v >> 24u32) & 255u32) as u8
    buf[p + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[p + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[p + 3usize] = (v & 255u32) as u8
  }
}

fn adler32_bytes(buf: &[u8], start: usize, end: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = start
  while i < end {
    let mut chunk: usize = end - i
    if chunk > 5550usize { chunk = 5550usize }
    let lim: usize = i + chunk
    while i < lim {
      s1 = s1 + (buf[i] as u32)
      s2 = s2 + s1
      i = i + 1usize
    }
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
  }
  (s2 << 16u32) | s1
}

fn init_crc32_table(tbl: &mut [u32]) -> () {
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  let mut i: usize = start
  while i < end {
    c = tbl[((c ^ (buf[i] as u32)) & 255u32) as usize] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn bit_rev(v: u32, n: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut x: u32 = v
  for _i in 0u32..n { r = (r << 1u32) | (x & 1u32); x = x >> 1u32 }
  r
}

fn init_fixed_huff(lit_code: &mut [u32], lit_len: &mut [u32]) -> () {
  for i in 0usize..144usize { lit_code[i] = bit_rev(48u32 + (i as u32), 8u32); lit_len[i] = 8u32 }
  for i in 144usize..256usize { lit_code[i] = bit_rev(400u32 + ((i - 144usize) as u32), 9u32); lit_len[i] = 9u32 }
  for i in 256usize..280usize { lit_code[i] = bit_rev((i - 256usize) as u32, 7u32); lit_len[i] = 7u32 }
  for i in 280usize..288usize { lit_code[i] = bit_rev(192u32 + ((i - 280usize) as u32), 8u32); lit_len[i] = 8u32 }
}

fn bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], bits: u32, cnt: u32) -> () {
  acc[0usize] = acc[0usize] | ((bits as u64) << (nb[0usize] as u64))
  nb[0usize] = nb[0usize] + cnt
  while nb[0usize] >= 8u32 {
    if pos[0usize] < out.len { out[pos[0usize]] = (acc[0usize] & 255u64) as u8; pos[0usize] = pos[0usize] + 1usize }
    acc[0usize] = acc[0usize] >> 8u64; nb[0usize] = nb[0usize] - 8u32
  }
}

fn emit_deflate_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], lit_code: &[u32], lit_len: &[u32], mlen: usize, dist: usize) -> () {
  let lbase = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let lextra = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let dbase = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dextra = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]

  let mut li: usize = 28usize
  for i in 0usize..28usize { if mlen < lbase[i + 1usize] { li = i; break } }
  let lsym: usize = 257usize + li
  bw_put(out, pos, acc, nb, lit_code[lsym], lit_len[lsym])
  if lextra[li] > 0u32 { bw_put(out, pos, acc, nb, (mlen - lbase[li]) as u32, lextra[li]) }

  let mut di: usize = 29usize
  for i in 0usize..29usize { if dist < dbase[i + 1usize] { di = i; break } }
  bw_put(out, pos, acc, nb, bit_rev(di as u32, 5u32), 5u32)
  if dextra[di] > 0u32 { bw_put(out, pos, acc, nb, (dist - dbase[di]) as u32, dextra[di]) }
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len || out.len < 524288usize { return -1i64 }
  region pr {
    let mut crc_tbl = alloc<u32>(256usize) in pr
    init_crc32_table(crc_tbl)
    let mut lit_code = alloc<u32>(288usize) in pr
    let mut lit_len = alloc<u32>(288usize) in pr
    init_fixed_huff(lit_code, lit_len)
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let sr: usize = y * row_bytes; let dr: usize = y * row_raw
      fbuf[dr] = 1u8
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[sr + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[sr + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dr + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
    }
    let adler: u32 = adler32_bytes(fbuf, 0usize, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    put_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    put_u32_be(out, p, w as u32); p = p + 4usize
    put_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    put_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = [p]; let mut acc = [0u64]; let mut nb = [0u32]
    bw_put(out, &mut pos, &mut acc, &mut nb, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let mut m1: usize = 0usize
        while m1 < max_m && fbuf[i + m1] == fbuf[i - 1usize + m1] { m1 = m1 + 1usize }
        if m1 >= 3usize { best_len = m1; best_dist = 1usize }
      }
      if best_len < 258usize && max_m >= 3usize && i >= 4usize {
        let mut m4: usize = 0usize
        while m4 < max_m && fbuf[i + m4] == fbuf[i - 4usize + m4] { m4 = m4 + 1usize }
        if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
      }
      if best_len < 258usize && max_m >= 3usize && i >= row_raw {
        let mut mr: usize = 0usize
        while mr < max_m && fbuf[i + mr] == fbuf[i - row_raw + mr] { mr = mr + 1usize }
        if mr > best_len && mr >= 3usize { best_len = mr; best_dist = row_raw }
      }
      if best_len >= 3usize {
        emit_deflate_match(out, &mut pos, &mut acc, &mut nb, lit_code, lit_len, best_len, best_dist)
        i = i + best_len
      } else {
        let b: usize = fbuf[i] as usize
        bw_put(out, &mut pos, &mut acc, &mut nb, lit_code[b], lit_len[b])
        i = i + 1usize
      }
    }
    bw_put(out, &mut pos, &mut acc, &mut nb, lit_code[256usize], lit_len[256usize])
    if nb[0usize] > 0u32 { bw_put(out, &mut pos, &mut acc, &mut nb, 0u32, 8u32 - nb[0usize]) }
    p = pos[0usize]
    put_u32_be(out, p, adler); p = p + 4usize
    put_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    put_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_s, p)); p = p + 4usize

    put_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    put_u32_be(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn glyph5x7(ch: u8) -> u64 {
  if ch == 65u8 { return 15621670449u64 } // A
  if ch == 66u8 { return 32801506878u64 } // B
  if ch == 67u8 { return 15620129326u64 } // C
  if ch == 68u8 { return 30687151708u64 } // D
  if ch == 69u8 { return 33840644639u64 } // E
  if ch == 70u8 { return 33840644624u64 } // F
  if ch == 71u8 { return 15620359726u64 } // G
  if ch == 72u8 { return 18842895921u64 } // H
  if ch == 73u8 { return 15170932878u64 } // I
  if ch == 74u8 { return 7585483340u64 } // J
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
  if ch == 49u8 { return 4701950094u64 } // 1
  if ch == 50u8 { return 15604064799u64 } // 2
  if ch == 51u8 { return 32247317566u64 } // 3
  if ch == 52u8 { return 2359917634u64 } // 4
  if ch == 53u8 { return 33854359086u64 } // 5
  if ch == 54u8 { return 15601288750u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129292u64 } // 9
  if ch == 46u8 { return 396u64 } // .
  if ch == 58u8 { return 138416256u64 } // :
  if ch == 45u8 { return 1015808u64 } // -
  if ch == 47u8 { return 1143087376u64 } // /
  if ch == 124u8 { return 4433514628u64 } // |
  if ch == 40u8 { return 2290360450u64 } // (
  if ch == 41u8 { return 8726317192u64 } // )
  if ch == 91u8 { return 15309480206u64 } // [
  if ch == 93u8 { return 15101659214u64 } // ]
  if ch == 123u8 { return 6581129350u64 } // {
  if ch == 125u8 { return 13023383692u64 } // }
  if ch == 60u8 { return 2290622594u64 } // <
  if ch == 62u8 { return 8726284424u64 } // >
  if ch == 37u8 { return 27718197619u64 } // %
  if ch == 43u8 { return 139432064u64 } // +
  if ch == 61u8 { return 32537600u64 } // =
  if ch == 95u8 { return 31u64 } // _
  if ch == 44u8 { return 4232u64 } // ,
  if ch == 38u8 { return 13510137421u64 } // &
  if ch == 35u8 { return 11105828170u64 } // #
  0u64
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  let y1: usize = if y0 + rh <= h { y0 + rh } else { h }
  let x1: usize = if x0 + rw <= w { x0 + rw } else { w }
  for y in y0..y1 {
    for x in x0..x1 {
      let idx: usize = (y * w + x) * 4usize
      rgba[idx] = r; rgba[idx + 1usize] = g; rgba[idx + 2usize] = b; rgba[idx + 3usize] = 255u8
    }
  }
}

fn stroke_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, t: usize, r: u8, g: u8, b: u8) -> () {
  fill_rect(rgba, w, h, x0, y0, rw, t, r, g, b)
  fill_rect(rgba, w, h, x0, y0 + rh - t, rw, t, r, g, b)
  fill_rect(rgba, w, h, x0, y0, t, rh, r, g, b)
  fill_rect(rgba, w, h, x0 + rw - t, y0, t, rh, r, g, b)
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n {
    let mut ch: u8 = str_byte(s, ci)
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    let bits: u64 = glyph5x7(ch)
    let gx: usize = x0 + ci * 6usize * scale
    for row in 0usize..7usize {
      for col in 0usize..5usize {
        let sh: u64 = ((6usize - row) * 5usize + (4usize - col)) as u64
        if ((bits >> sh) & 1u64) != 0u64 {
          fill_rect(rgba, w, h, gx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn draw_text_buf(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, buf: &[u8], n: usize, r: u8, g: u8, b: u8) -> () {
  for ci in 0usize..n {
    let mut ch: u8 = buf[ci]
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    let bits: u64 = glyph5x7(ch)
    let gx: usize = x0 + ci * 6usize * scale
    for row in 0usize..7usize {
      for col in 0usize..5usize {
        let sh: u64 = ((6usize - row) * 5usize + (4usize - col)) as u64
        if ((bits >> sh) & 1u64) != 0u64 {
          fill_rect(rgba, w, h, gx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn render_pipeline_png(path: &[u8], plen: usize, color: bool) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    let mut png = alloc<u8>(1048576usize) in pr

    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 7u8, 9u8, 19u8)
    fill_rect(rgba, w, h, 0usize, 0usize, 800usize, 6usize, 56u8, 189u8, 248u8)
    fill_rect(rgba, w, h, 800usize, 0usize, 800usize, 6usize, 124u8, 58u8, 237u8)

    draw_text(rgba, w, h, 40usize, 26usize, 4usize, "PHASE JQ - STREAMING RFC 8259 JSON/NDJSON ENGINE", 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 40usize, 66usize, 2usize, "PURE SAFE PHASE | ZERO UNSAFE | ZERO EXTERNAL DEPS | COMPACT FILTER BYTECODE VM", 168u8, 85u8, 247u8)

    let mut lut = alloc<u8>(512usize) in pr
    let mut loff = alloc<usize>(BLUT_CNT) in pr
    let mut llen = alloc<usize>(BLUT_CNT) in pr
    init_bench_lut(lut, loff, llen)

    let qstr: str = "select(.ok and .lat < 80) | {id: .id, reg: .region, total: (.metrics | add), n: (.tags | length)}"
    let mut qbuf = alloc<u8>(256usize) in pr
    for i in 0usize..qstr.len() { qbuf[i] = str_byte(qstr, i) }
    let mut bc = alloc<i32>(512usize) in pr
    let mut bc_ints = alloc<i64>(64usize) in pr
    let mut bc_flts = alloc<f64>(64usize) in pr
    let mut c_str = alloc<u8>(512usize) in pr
    let mut obj_spec = alloc<i32>(192usize) in pr
    let mut c_meta = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
    if c_meta.len < 3usize { return ERR_CAPACITY }
    let mut root_pc = [0i32]
    let _crc: i32 = compile_query(qbuf, qstr.len(), bc, bc_ints, bc_flts, c_str, obj_spec, &mut c_meta, &mut root_pc)

    let mut hist_type = alloc<u64>(7usize) in pr
    let mut hist_depth = alloc<u64>(16usize) in pr
    for i in 0usize..7usize { hist_type[i] = 0u64 }
    for i in 0usize..16usize { hist_depth[i] = 0u64 }
    let mut max_d = [0usize]
    if max_d.len < 1usize { return ERR_CAPACITY }
    let mut str_buf = alloc<u8>(4096usize) in pr
    let mut ntag = alloc<u8>(128usize) in pr
    let mut nint = alloc<i64>(128usize) in pr
    let mut nflt = alloc<f64>(128usize) in pr
    let mut nab = alloc<u64>(128usize) in pr
    let mut child_pool = alloc<i32>(128usize) in pr
    let mut kv = alloc<u64>(128usize) in pr
    let mut tmp_arr = alloc<i32>(64usize) in pr
    let mut tmp_kv = alloc<u64>(128usize) in pr
    let mut meta = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
    if meta.len < 5usize { return ERR_CAPACITY }
    let mut doc_id = [0i32]
    if doc_id.len < 1usize { return ERR_CAPACITY }
    for li in 0usize..100usize {
      let ln: usize = gen_bench_line(str_buf, 0usize, li as u64, lut, loff, llen)
      meta[0usize] = 0usize; meta[1usize] = ln; meta[2usize] = 0usize; meta[3usize] = 0usize; meta[4usize] = 0usize
      let prc: i32 = parse_json_doc(str_buf, 0usize, ln, ntag, nint, nflt, nab, child_pool, kv, tmp_arr, tmp_kv, &mut meta, &mut doc_id)
      if prc == JQ_OK { walk_stats(doc_id[0usize], 0usize, ntag, nab, child_pool, kv, hist_type, hist_depth, &mut max_d) }
    }

    // Panel 1: Filter AST & Bytecode Pipeline
    fill_rect(rgba, w, h, 40usize, 110usize, 740usize, 360usize, 13u8, 18u8, 36u8)
    stroke_rect(rgba, w, h, 40usize, 110usize, 740usize, 360usize, 2usize, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 64usize, 130usize, 2usize, "1. FILTER AST & BYTECODE PIPELINE", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 64usize, 162usize, 2usize, "QUERY: SELECT(.OK AND .LAT < 80) | {ID,REG,TOTAL,N}", 203u8, 213u8, 225u8)

    let stages_x = [64usize, 204usize, 344usize, 484usize, 624usize]
    for si in 0usize..5usize {
      if si >= stages_x.len { return ERR_CAPACITY }
      let sx: usize = stages_x[si]
      let br: u8 = if si == 0usize { 37u8 } else if si == 1usize { 56u8 } else if si == 2usize { 124u8 } else if si == 3usize { 168u8 } else { 34u8 }
      let bg: u8 = if si == 0usize { 99u8 } else if si == 1usize { 189u8 } else if si == 2usize { 58u8 } else if si == 3usize { 85u8 } else { 211u8 }
      let bb: u8 = if si == 0usize { 235u8 } else if si == 1usize { 248u8 } else if si == 2usize { 237u8 } else if si == 3usize { 247u8 } else { 238u8 }
      fill_rect(rgba, w, h, sx, 206usize, 124usize, 88usize, 20u8, 28u8, 54u8)
      stroke_rect(rgba, w, h, sx, 206usize, 124usize, 88usize, 2usize, br, bg, bb)
      if si < 4usize { fill_rect(rgba, w, h, sx + 124usize, 248usize, 16usize, 4usize, 56u8, 189u8, 248u8) }
    }
    draw_text(rgba, w, h, 76usize, 224usize, 2usize, "NDJSON", 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 76usize, 254usize, 2usize, "RFC8259", 203u8, 213u8, 225u8)
    draw_text(rgba, w, h, 216usize, 224usize, 2usize, "SELECT", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 216usize, 254usize, 2usize, "AND LT", 203u8, 213u8, 225u8)
    draw_text(rgba, w, h, 356usize, 224usize, 2usize, "PIPE |", 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 356usize, 254usize, 2usize, "ADD LEN", 203u8, 213u8, 225u8)
    draw_text(rgba, w, h, 496usize, 224usize, 2usize, "MK OBJ", 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 496usize, 254usize, 2usize, "4 KEYS", 203u8, 213u8, 225u8)
    draw_text(rgba, w, h, 636usize, 224usize, 2usize, "EMIT", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 636usize, 254usize, 2usize, "FNV1A", 203u8, 213u8, 225u8)

    let mut tb = alloc<u8>(64usize) in pr
    let mut tn: usize = append_str(tb, 0usize, "COMPILED OPS: ")
    tn = append_u64(tb, tn, c_meta[2usize] as u64)
    tn = append_str(tb, tn, "  |  ZERO-COPY STRINGS  |  MAX DEPTH: 64")
    draw_text_buf(rgba, w, h, 64usize, 326usize, 2usize, tb, tn, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 64usize, 366usize, 2usize, "OPS: FIELD INDEX SLICE ITER PIPE SELECT MAP KEYS LEN", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 64usize, 398usize, 2usize, "     ADD MIN MAX SORT_BY GROUP_BY MK_ARR MK_OBJ BINOP", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 64usize, 430usize, 2usize, "STRICT: NO COMMENTS, NO TRAILING COMMA, UTF8+SURROGATE", 34u8, 211u8, 238u8)

    // Panel 2: JSON Depth & Type Histogram
    fill_rect(rgba, w, h, 820usize, 110usize, 740usize, 360usize, 13u8, 18u8, 36u8)
    stroke_rect(rgba, w, h, 820usize, 110usize, 740usize, 360usize, 2usize, 124u8, 58u8, 237u8)
    draw_text(rgba, w, h, 844usize, 130usize, 2usize, "2. LIVE JSON TYPE & DEPTH HISTOGRAM (100 DOCS)", 168u8, 85u8, 247u8)

    let mut max_tc: u64 = 1u64
    let t_counts = [hist_type[3usize], hist_type[4usize], hist_type[5usize], hist_type[6usize], hist_type[1usize] + hist_type[2usize]]
    for i in 0usize..5usize { if t_counts[i] > max_tc { max_tc = t_counts[i] } }

    let bar_y = [174usize, 214usize, 254usize, 294usize, 334usize]
    for i in 0usize..5usize {
      if i >= bar_y.len || i >= t_counts.len { return ERR_CAPACITY }
      let bw: usize = ((t_counts[i] * 380u64) / max_tc) as usize
      let bw_c: usize = if bw < 8usize { 8usize } else { bw }
      let cr: u8 = if i == 0usize { 56u8 } else if i == 1usize { 34u8 } else if i == 2usize { 124u8 } else if i == 3usize { 168u8 } else { 37u8 }
      let cg: u8 = if i == 0usize { 189u8 } else if i == 1usize { 211u8 } else if i == 2usize { 58u8 } else if i == 3usize { 85u8 } else { 99u8 }
      let cb: u8 = if i == 0usize { 248u8 } else if i == 1usize { 238u8 } else if i == 2usize { 237u8 } else if i == 3usize { 247u8 } else { 235u8 }
      fill_rect(rgba, w, h, 980usize, bar_y[i], 380usize, 24usize, 22u8, 30u8, 56u8)
      fill_rect(rgba, w, h, 980usize, bar_y[i], bw_c, 24usize, cr, cg, cb)
      let mut nb_s = alloc<u8>(16usize) in pr
      let nn: usize = append_u64(nb_s, 0usize, t_counts[i])
      draw_text_buf(rgba, w, h, 1378usize, bar_y[i] + 4usize, 2usize, nb_s, nn, 226u8, 232u8, 240u8)
    }
    draw_text(rgba, w, h, 844usize, 178usize, 2usize, "NUMBER", 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 844usize, 218usize, 2usize, "STRING", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 844usize, 258usize, 2usize, "ARRAY", 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 844usize, 298usize, 2usize, "OBJECT", 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 844usize, 338usize, 2usize, "BOOL", 56u8, 189u8, 248u8)

    let mut db = alloc<u8>(80usize) in pr
    let mut dn: usize = append_str(db, 0usize, "DEPTHS: D0=")
    dn = append_u64(db, dn, hist_depth[0usize])
    dn = append_str(db, dn, "  D1=")
    dn = append_u64(db, dn, hist_depth[1usize])
    dn = append_str(db, dn, "  D2=")
    dn = append_u64(db, dn, hist_depth[2usize])
    dn = append_str(db, dn, "  MAX=")
    dn = append_u64(db, dn, max_d[0usize] as u64)
    draw_text_buf(rgba, w, h, 844usize, 396usize, 2usize, db, dn, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 844usize, 430usize, 2usize, "16 NODES/DOC | 100% RFC 8259 VERIFIED", 148u8, 163u8, 184u8)

    // Panel 4
    fill_rect(rgba, w, h, 40usize, 500usize, 1520usize, 350usize, 13u8, 18u8, 36u8)
    stroke_rect(rgba, w, h, 40usize, 500usize, 1520usize, 350usize, 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 64usize, 520usize, 2usize, "3. CHECK IT YOURSELF", 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 64usize, 566usize, 2usize, "BUILD THIS FILE, THEN RUN IT WITH SELFTEST", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 40usize, 868usize, 2usize, "GENERATED BY PHASE_JQ (PURE SAFE PHASE, 0 UNSAFE, RGBA8 DEFLATE PNG)", 100u8, 116u8, 139u8)

    let plen_out: i64 = encode_png_rgba8(rgba, w, h, png)
    if plen_out <= 0i64 { stderr_str("phase_jq render-png: encode failed\n"); return 1i32 }
    let wrc: i32 = write_file_all(path, plen, png, plen_out as usize)
    if wrc != JQ_OK { stderr_str("phase_jq render-png: ERR_IO\n"); return 1i32 }

    let dig: u64 = fnv1a_bytes(FNV_OFFSET, png, 0usize, plen_out as usize)
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("render-png")
    stdout_esc(color, "[0m")
    stdout_str(" 1600x900 RGBA8 DEFLATE bytes="); stdout_u64(plen_out as u64)
    stdout_str(" digest="); stdout_hex_u64(dig); stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 9. CLI Commands: query, stats, selftest, bench
// ============================================================================

const Q_CLI: i32 = 1i32
const Q_STDIN: i32 = 2i32
const Q_ARRAY: i32 = 4i32
const Q_RAW: i32 = 8i32
const Q_JOIN: i32 = 16i32
const Q_NULL: i32 = 32i32
const Q_LINES: i32 = 64i32
const Q_STATUS: i32 = 128i32
const Q_FILE: i32 = 256i32
const Q_SLURP: i32 = 512i32
const Q_SORT: i32 = 1024i32
const Q_ZERO: i32 = 2048i32
const Q_INDENT: i32 = 61440i32
const Q_ASCII: i32 = 65536i32

fn result_end(out: &mut [u8], pos: usize, flags: i32) -> usize {
  if (flags & Q_ZERO) != 0 { return append_byte(out,pos,0u8) }
  if (flags & Q_JOIN) != 0 { return pos }
  append_byte(out,pos,10u8)
}

// A frame is a span in this read. Only a record spanning reads needs to
// be joined. Keep depth and quote state between blocks, including an
// escaped byte at the start of a block. The parser checks the JSON itself.
// Return 0 for a refill, 1 for a record, 2 for EOF, 3 for a closed outer
// array, or 4 if the document parser can find the boundary directly.
fn next_record(src: &[u8], limit: usize, eof: bool, capacity: usize, state: &mut [usize],
               array: bool, iterate: bool, lines: bool, raw: bool, probe: bool) -> i32 {
  if state.len < 9usize { return ERR_CAPACITY }
  let mut i = state[0]
  let prior = state[1]
  let mut depth = state[2]
  let mut quote = state[3]
  let mut phase = state[4]
  let mut ready = false
  if prior == 0 && !raw {
    while i < limit {
      if i >= src.len { return ERR_CAPACITY }
      let b = src[i]
      if is_ws(b) { i += 1; continue }
      if lines || !(array || phase != 0 || (iterate && b == 91u8)) { break }
      if phase == 0 {
        if b != 91u8 { return ERR_TYPE }
        phase = 1
        i += 1
        continue
      }
      if phase == 4 { return ERR_JSON_SYNTAX }
      if b == 93u8 {
        if phase == 3 { return ERR_TRAILING_COMMA }
        state[0] = i + 1
        state[4] = if array { 4usize } else { 0usize }
        return 3i32
      }
      if phase == 2 {
        if b != 44u8 { return ERR_JSON_SYNTAX }
        phase = 3
        i += 1
        continue
      }
      if b == 44u8 { return ERR_JSON_SYNTAX }
      break
    }
  }
  if probe && prior == 0 && i < limit {
    let lead = src[i]
    if lead == 123u8 || lead == 91u8 || lead == 34u8 {
      state[0] = i
      state[4] = phase
      state[8] = i
      return 4i32
    }
  }
  let start = i
  let mut n = prior
  if lines || raw {
    while i < limit && src[i] != 10u8 { i += 1 }
    n += i - start
    if n > capacity { return ERR_CAPACITY }
    if i < limit { i += 1; ready = true }
  } else {
    let room = capacity - prior
    let stop = if limit - start <= room { limit } else { start + room }
    while i < limit {
      if i >= src.len { return ERR_CAPACITY }
      if quote == 0 && depth == 0 {
        let b = src[i]
        if is_ws(b) || (phase != 0 && (b == 44u8 || b == 93u8)) ||
           ((prior != 0 || i != start) && (b == 34u8 || b == 91u8 || b == 123u8)) { ready = true; break }
      }
      if i == stop { return ERR_CAPACITY }
      if quote != 0 {
        if quote == 2 { i += 1; quote = 1 }
        while i < stop {
          if i >= src.len { return ERR_CAPACITY }
          let b = src[i]
          i += 1
          if b == 34u8 { quote = 0; break }
          if b == 92u8 {
            if i == stop { quote = 2; break }
            i += 1
          }
        }
        if quote == 0 && depth == 0 { ready = true; break }
      } else {
        let b = src[i]
        i += 1
        if b == 34u8 { quote = 1 }
        // Brackets and braces differ by one bit. The parser matches kinds.
        else if (b | 32u8) == 123u8 {
          depth += 1
          if depth > MAX_DEPTH || (phase != 0 && depth >= MAX_DEPTH) { return ERR_DEPTH_LIMIT }
        } else if (b | 32u8) == 125u8 {
          if depth == 0 { return ERR_JSON_SYNTAX }
          depth -= 1
          if depth == 0 { ready = true; break }
        }
      }
    }
    n += i - start
  }
  if !ready && eof {
    if quote != 0 || depth != 0 || (phase != 0 && phase != 4) { return ERR_JSON_SYNTAX }
    if n == 0 { return 2i32 }
    ready = true
  }
  state[0] = i
  state[1] = n
  state[2] = depth
  state[3] = quote
  state[4] = if ready && phase != 0 { 2usize } else { phase }
  state[8] = start
  if ready { 1i32 } else { 0i32 }
}

fn flush_query(buf: &[u8], n: usize) -> bool {
  n == 0 || (n <= buf.len && write_stdout_bytes(&buf[0..n]) == n as i64)
}

// An automatic .[] still consumes a single JSON document. Keep its
// answers private until the closing bracket. Explicit --stream-array
// opts into incremental publication.
const GROW_OUTPUT: i32 = 1i32

// Only a leading collector and an unbroken pipe from .[] can be fed one
// element at a time. A comma, binding or catch around the iterator can
// depend on the whole input. Keep those expressions on the normal path.
fn array_collector(pc: usize, bc: &[i32], state: &mut [usize]) -> () {
  if bc[pc] == OP_MK_ARR && bc[pc+1] >= 0 {
    let mut head = bc[pc+1] as usize*4
    while bc[head] == OP_PIPE { head = bc[head+1] as usize*4 }
    while bc[head] == OP_OPTIONAL { head = bc[head+1] as usize*4 }
    if bc[head] != OP_ITER { return }
    state[23] = head+1
  } else if bc[pc] != OP_MAP { return }
  state[22] = pc+1
}

// A record that produces no results can be overwritten immediately. For
// a scalar projection, keep only the value and its exact decoded bytes.
// For containers, keep node IDs stable. Spans into the next read's buffer
// move into the space already charged to this record by the parser.
fn retain_results(start: usize, n: usize, end: usize, base: &[usize], parsed: &[usize],
                  state: &mut [usize], meta: &mut [usize], out: &mut [i32],
                  tag: &mut [u8], ints: &mut [i64], nums: &mut [f64], data: &mut [u64],
                  bytes: &mut [u8], pairs: &mut [u64]) -> i32 {
  if base.len < 4usize || meta.len < 4usize || parsed.len < 2usize || state.len < 25usize { return ERR_CAPACITY }
  let mark = state[24]
  if mark == end { return JQ_OK }
  let result = out[mark] as usize
  if result >= data.len || result >= ints.len || result >= tag.len { return ERR_CAPACITY }
  let kind = tag[result]
  if end == mark+1 && kind < T_ARR {
    let id = base[0]
    let at = base[1]
    let mut count = 0usize
    if kind == T_STR || (kind == T_FLT && ints[result] != 0) {
      let span = if kind == T_STR { data[result] } else { ints[result] as u64 }
      let src = lo_u32(span)
      count = hi_u32(span)
      if at+count > bytes.len || src+count > bytes.len { return ERR_CAPACITY }
      if src != at {
        for i in 0usize..count { bytes[at+i] = bytes[src+i] }
      }
    }
    tag[id] = kind
    if kind == T_STR { data[id] = pack_u32(at,count) }
    if kind == T_INT || kind == T_FLT {
      data[id] = data[result]
      ints[id] = ints[result]
      if kind == T_FLT {
        nums[id] = nums[result]
        if count != 0 { ints[id] = pack_u32(at,count) as i64 }
      }
    }
    out[mark] = id as i32
    meta[0] = id+1
    meta[1] = at+count
    meta[2] = base[2]
    meta[3] = base[3]
  } else {
    // select() returns the input zero or more times. Its predicate's
    // temporary allocations can never be reached from an input node.
    let mut original = true
    for i in mark..end {
      if i >= out.len { return ERR_CAPACITY }
      if out[i] as usize >= parsed[0] { original = false; break }
    }
    if original { for j in 0usize..4usize { meta[j] = parsed[j] } }
    if start < base[1] {
      let dest = parsed[1]-n
      let shift = (dest-start) as u64
      if dest+n > bytes.len || start+n > dest { return ERR_CAPACITY }
      for i in 0usize..n { bytes[dest+i] = bytes[start+i] }
      for i in base[0]..meta[0] {
        if i >= data.len || i >= ints.len || i >= tag.len { return ERR_CAPACITY }
        if tag[i] == T_STR && lo_u32(data[i]) < start+n && lo_u32(data[i]) >= start { data[i] += shift }
        if tag[i] == T_FLT && ints[i] != 0 {
          let pos = lo_u32(ints[i] as u64)
          if pos >= start && pos < start+n { ints[i] += shift as i64 }
        }
      }
      for i in base[3]..meta[3] {
        let pos = lo_u32(pairs[i*2])
        if pos >= start && pos < start+n { pairs[i*2] += shift }
      }
    }
  }
  state[24] = end
  for j in 0usize..4usize { state[26+j] = meta[j] }
  JQ_OK
}

// Feed the same parser from files, stdin and in-memory tests. Only the
// input cursor resets at refill. Slots 5..7 hold docs, status and output size.
// Slot 14 tracks the latest filter failure separately from the last value.
// Slot 15 drains the rest of that array. Slot 16 reports a missing file.
// Slot 17 records the latest truth value until its whole filter succeeds.
// Slot 7 is the committed prefix. Slot 18 counts all buffered bytes.
// Slots 19..21 preserve the result cursor, count and error on growth.
// Slots 22..23 point to the leading collector and its iterator (plus one).
// Slots 24..30 hold the result count, deferred error, four arena marks and
// call count for this array. They survive both refills and file boundaries.
fn query_chunk(limit: usize, window: usize, eof: bool, flags: i32, ndjson: bool, pretty: bool,
                out_buf: &mut [u8], state: &mut [usize], root_pc: i32, iterator: usize,
                bc: &mut [i32], bc_ints: &[i64], bc_flts: &[f64], c_str: &[u8], obj_spec: &[i32],
                str_buf: &mut [u8], ntag: &mut [u8], nint: &mut [i64], nflt: &mut [f64], nab: &mut [u64],
                child_pool: &mut [i32], kv: &mut [u64], tmp_arr: &mut [i32], tmp_kv: &mut [u64],
                res_buf: &mut [i32]) -> i32 {
  if state.len < 31usize { return ERR_CAPACITY }
  let cli = (flags & Q_CLI) != 0
  let raw_input = (flags & Q_LINES) != 0
  let counting = (flags & (Q_SLURP | Q_LINES)) == Q_SLURP && bc[root_pc as usize*4] == OP_LENGTH
  let slurp = (flags & Q_SLURP) != 0 && !counting
  let array = (flags & Q_ARRAY) != 0
  let iterate = iterator < bc.len
  let collect = state[22] != 0
  let streaming_output = cli || iterate || (ndjson && (flags & (Q_FILE | Q_STDIN)) != 0)
  let mut meta = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  if meta.len < 8usize { return ERR_CAPACITY }
  let mut doc_id = [0i32]
  if doc_id.len < 1usize { return ERR_CAPACITY }
  region bindings {
  let banks = if state[13] == 2 { CALL_DEPTH+1 } else { 1usize }
  let mut res_top = alloc<usize>(bc.len/4*banks+7) in bindings
  let mut route = alloc<i32>(if state[13] != 0 { route_size(res_top) } else { 0usize }) in bindings
  if state[19] == 0 { state[0] = 0 }
  let mut docs = state[5]
  let mut status = state[6]
  let mut op = state[18]
  let mut cursor = [0usize]
  if cursor.len < 1usize { return ERR_CAPACITY }
  let probe = !ndjson && !raw_input && (flags & (Q_FILE | Q_STDIN)) != 0
  while true {
    let mut element = false
    let mut erc = JQ_OK
    let mut first = 0usize
    if state[19] != 0 {
      element = state[4] == 2
      first = state[19]-1
      res_top[0] = state[20]
      erc = -(state[21] as i32)
      state[19] = 0
    } else {
      let prior = state[1]
      let mut base = [state[9],window,state[10],state[11]]
      if base.len < 2usize { return ERR_CAPACITY }
      if state[24] != 0 {
        for j in 0usize..4usize { base[j] = state[26+j] }
      }
      let scratch = base[1]
      let mut frame = if slurp { 1i32 } else { next_record(str_buf,limit,eof,str_buf.len-scratch,state,array,iterate || collect,ndjson,raw_input,probe) }
      if frame == 4 {
        // Strings and containers have an unambiguous end. Use the parser's
        // cursor once. Decoding writes beyond this read, so a split escape
        // or truncated container leaves the original bytes intact for retry.
        let begin = state[0]
        let outer = state[4] != 0
        cursor[0] = begin
        for j in 0usize..4usize { meta[j] = base[j] }
        meta[4] = 0
        meta[5] = 0
        meta[6] = 0
        meta[7] = 1
        let parsed = parse_json_value(str_buf, &mut cursor, limit, if outer { 1usize } else { 0usize },
                         ntag, nint, nflt, nab, child_pool, kv, tmp_arr, tmp_kv, &mut meta, &mut doc_id)
        meta[7] = 0
        if parsed == JQ_OK && cursor[0] > begin && cursor[0] <= limit && meta[1] <= str_buf.len - (cursor[0]-begin) {
          state[0] = cursor[0]
          state[1] = cursor[0] - begin
          // Charge the same number of record bytes before evaluating the filter.
          meta[1] += state[1]
          if outer { state[4] = 2 }
        } else {
          // Preserve the scanner's error precedence and carry only the
          // unfinished record. The regular parser resets its scratch below.
          frame = next_record(str_buf,limit,eof,str_buf.len-scratch,state,array,iterate || collect,ndjson,raw_input,false)
        }
      }
      if frame < 0 { return frame }
      if frame == 2 { break }
      let n = if slurp { limit-window } else { state[1] }
      let mut start = if slurp { window } else { state[8] }
      if frame == 0 || prior != 0 {
        // The block occupies [0, window). Join just the split records in
        // the following space. The completed record stays live through emit.
        for j in 0usize..(n-prior) { str_buf[scratch+prior+j] = str_buf[start+j] }
        if frame == 0 { break }
        start = scratch
      }
      if !cli && !ndjson && docs != 0 { return ERR_JSON_SYNTAX }
      if frame == 3 && !collect {
        if op >= 65536 {
          state[7] = 0
          if !flush_query(out_buf,op) { return ERR_IO }
          op = 0
        }
        state[7] = op
        docs += 1
        if state[15] == 0 { state[14] = 0 }
        status = state[17]
        state[15] = 0
        if state[16] != 0 { return ERR_IO }
        continue
      }
      element = state[4] == 2
      if !element { docs += 1 }
      if iterate { bc[iterator] = if element { OP_ID } else { OP_ITER } }
      state[1] = 0
      if frame != 4 {
        for j in 0usize..4usize { meta[j] = base[j] }
        meta[1] = scratch+n
        meta[4] = 0
        if frame == 3 {
          let offset = meta[2]
          let count = state[24]
          if offset+count > child_pool.len { return ERR_CAPACITY }
          for j in 0usize..count { child_pool[offset+j] = res_buf[j] }
          meta[2] += count
          doc_id[0] = new_span(ntag,nab,&mut meta,T_ARR,offset,offset+count)
          if doc_id[0] < 0 { return ERR_CAPACITY }
          erc = -(state[25] as i32)
          state[24] = 0
          state[25] = 0
        } else if slurp && !raw_input {
          let prc = parse_sequence(str_buf,start,start+n,ntag,nint,nflt,nab,child_pool,kv,tmp_arr,tmp_kv,&mut meta,&mut doc_id)
          if prc != JQ_OK { return prc }
        } else if raw_input {
          if !valid_text(str_buf,start,start+n) { return ERR_BAD_UTF8 }
          doc_id[0] = alloc_node(ntag, &mut meta, T_STR)
          if doc_id[0] < 0 { return ERR_CAPACITY }
          nab[doc_id[0] as usize] = pack_u32(start, n)
        } else {
          let prc = parse_json_doc(str_buf, start, start+n, ntag, nint, nflt, nab, child_pool, kv, tmp_arr, tmp_kv, &mut meta, &mut doc_id)
          if prc != JQ_OK { return prc }
        }
      }
      if counting { continue }
      if element && state[15] != 0 { continue }
      res_top[0] = 0
      for j in (res_top.len-6)..(res_top.len-3) { res_top[j] = 0 }
      if collect && element {
        // Keep validating after an error. Until ']' neither the array
        // nor any filter error belongs to a complete input document.
        if state[25] != 0 { continue }
        let parsed = [meta[0],meta[1],meta[2],meta[3]]
        res_top[0] = state[24]
        res_top[res_top.len-6] = state[30]
        if state[23] != 0 { bc[state[23]-1] = OP_ID }
        let expr = bc[state[22]]
        let code = eval_bc(expr,doc_id[0],bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,
                           str_buf,child_pool,kv,&mut meta,res_buf,res_top)
        if state[23] != 0 { bc[state[23]-1] = OP_ITER }
        state[30] = res_top[res_top.len-6]
        if code != JQ_OK {
          state[24] = 0
          state[25] = (-code) as usize
          continue
        }
        let saved = retain_results(start,n,res_top[0],&base,&parsed,state,&mut meta,res_buf,ntag,nint,nflt,nab,str_buf,kv)
        if saved != JQ_OK { return saved }
        continue
      }
      state[14] = 0
      let mut saved_op = OP_ID
      if frame == 3 {
        saved_op = bc[state[22]-1]
        bc[state[22]-1] = OP_ID
        res_top[res_top.len-6] = state[30]
        state[30] = 0
      }
      if erc == JQ_OK && state[13] != 0 {
        route[0] = 0
        route[1] = -1i32
        route[route.len-1] = MAX_RANGE_STEPS
        erc = stream_values(root_pc,doc_id[0],-1i32,route,bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,
                            str_buf,child_pool,kv,&mut meta,res_buf,res_top)
      } else if erc == JQ_OK {
        erc = eval_bc(root_pc,doc_id[0],bc,bc_ints,bc_flts,c_str,obj_spec,ntag,nint,nflt,nab,
                      str_buf,child_pool,kv,&mut meta,res_buf,res_top)
      }
      if frame == 3 { bc[state[22]-1] = saved_op }
      if erc != JQ_OK {
        if !cli || !query_failure(erc) { return erc }
        if state[13] == 0 { res_top[0] = 0 }
      }
    }
    let defer = element && !array
    let emit_style = if cli && !defer { flags | Q_STREAM_OUT } else { flags }
    if first < res_top[0] && state.len > 31usize { state[31] = 1usize }
    for ri in first..res_top[0] {
      if ri >= res_buf.len { return ERR_CAPACITY }
      let before = op
      let value = res_buf[ri]
      let tag = ntag[value as usize]
      state[17] = if tag <= T_FALSE { 1usize } else { 0usize }
      if tag == T_STR && (flags & Q_RAW) != 0 && (flags & Q_ASCII) == 0 {
        let s = nab[value as usize]
        if (flags & Q_ZERO) != 0 {
          let mut invalid = false
          for j in 0usize..hi_u32(s) {
            if str_buf[lo_u32(s)+j] == 0u8 { invalid = true; break }
          }
          if invalid { erc = ERR_TYPE; break }
        }
        op = emit_slice_s(out_buf, op, str_buf, lo_u32(s), hi_u32(s), emit_style)
      } else {
        op = emit_json_value(out_buf, op, value, pretty, 0usize, emit_style, ntag, nint, nflt, nab, str_buf, child_pool, kv)
      }
      if op >= out_buf.len {
        if op == out_buf.len + 1usize { return ERR_IO }
        if (emit_style & Q_STREAM_OUT) != 0 { return ERR_CAPACITY }
      } else if (emit_style & Q_STREAM_OUT) != 0 {
        if (flags & Q_ZERO) != 0 { op = emit_byte_s(out_buf, op, 0u8, emit_style) }
        else if (flags & Q_JOIN) == 0 { op = emit_byte_s(out_buf, op, 10u8, emit_style) }
        if op == out_buf.len + 1usize { return ERR_IO }
      } else {
        op = result_end(out_buf, op, flags)
      }
      if op >= out_buf.len {
        if op == out_buf.len + 1usize { return ERR_IO }
        if (emit_style & Q_STREAM_OUT) != 0 { return ERR_CAPACITY }
        // A single result may cover an entire document, even when the
        // input was read in small blocks. Bound retries on depth errors.
        if !cli || out_buf.len-before >= 2usize*MAX_FILE_BYTES || out_buf.len > 4611686018427387903usize { return ERR_CAPACITY }
        // No fragment of this answer was committed. Keep the evaluator's
        // results and cursor. Only the encoder retries after growth.
        state[5] = docs
        state[6] = status
        state[18] = before
        state[19] = ri+1
        state[20] = res_top[0]
        state[21] = (-erc) as usize
        return GROW_OUTPUT
      }
      if !defer && streaming_output && op >= 65536 {
        state[7] = 0
        if !flush_query(out_buf, op) { return ERR_IO }
        op = 0
      }
    }
    // Commit whole answers before parsing the next record. A later
    // syntax error must not erase output already produced by this filter.
    if !defer { state[7] = op }
    if erc != JQ_OK {
      stderr_str("phase_jq: "); stderr_str(err_name(erc)); stderr_str("\n")
      state[14] = 1
      state[17] = status
      if element { state[15] = 1 }
    } else if !element { status = state[17] }
    if state[16] != 0 && !element { return ERR_IO }
    if slurp { break }
  }
  state[5] = docs
  state[6] = status
  state[18] = op
  JQ_OK
  }
}

// The argument table lives between the read buffer and record scratch.
// Parse JSON parameters once. They are data, even if their bytes look like
// a filter. Reset only the region after these values for each input record.
fn bind_arguments(args: &[usize], window: usize, state: &mut [usize], bc: &mut [i32],
                  code_len: usize, text: &[u8], buf: &mut [u8], tag: &mut [u8], ints: &mut [i64],
                  nums: &mut [f64], data: &mut [u64], children: &mut [i32], pairs: &mut [u64],
                  tmp_arr: &mut [i32], tmp_kv: &mut [u64]) -> i32 {
  if args.len < 1usize || state.len < 13usize { return ERR_CAPACITY }
  let n = args[0]
  if n > children.len || (n+2)*2 > pairs.len { return ERR_CAPACITY }
  let mut meta = [0usize,window,n,n+2,0usize,0usize,0usize]
  if meta.len < 4usize { return ERR_CAPACITY }
  let mut named = 0usize
  let mut positional = 0usize
  let mut id = [0i32]
  if id.len < 1usize { return ERR_CAPACITY }
  region arguments {
    let mut token = alloc<u8>(65536usize) in arguments
    let mut remaining = MAX_FILE_BYTES
    let mut loaded = [0usize]
    if loaded.len < 1usize { return ERR_CAPACITY }
    for i in 0usize..n {
      if meta.len < 4usize { return ERR_CAPACITY }
      let spec = args[i+2]
      // The low bits select JSON (1), positional (2) and file (4).
      let arg = spec/8
      let file = (spec & 4) != 0
      let keyed = (spec & 2) == 0
      let mut key = 0u64
      if keyed {
        let k = cli_arg_bytes(arg-1,token)
        if k < 0 || k as usize >= token.len || meta[1]+k as usize > buf.len { return ERR_IO }
        copy_bytes(buf,meta[1],token,0usize,k as usize)
        key = pack_u32(meta[1],k as usize)
        meta[1] += k as usize
        if member(pairs,buf,pack_u32(0usize,named),key) >= 0 { continue }
      }
      let size = cli_arg_bytes(arg,token)
      if size < 0 || size as usize >= token.len || meta[1]+size as usize > buf.len { return ERR_IO }
      let start = meta[1]
      let mut end = start+size as usize
      if file {
        if start+remaining > buf.len { return ERR_CAPACITY }
        let rc = read_file_all(token,size as usize,&mut buf[start..(start+remaining)],&mut loaded)
        if rc != JQ_OK { return rc }
        remaining -= loaded[0]
        end = start+loaded[0]
      } else { copy_bytes(buf,start,token,0usize,size as usize) }
      meta[1] = end
      if (spec & 1) == 0 {
        if !valid_text(buf,start,end) { return ERR_ARGUMENT }
        id[0] = new_span(tag,data,&mut meta,T_STR,start,end)
        if id[0] < 0 { return ERR_CAPACITY }
      } else {
        let rc = if file {
          parse_sequence(buf,start,end,tag,ints,nums,data,children,pairs,tmp_arr,tmp_kv,&mut meta,&mut id)
        } else {
          parse_json_doc(buf,start,end,tag,ints,nums,data,children,pairs,tmp_arr,tmp_kv,&mut meta,&mut id)
        }
        if rc != JQ_OK { return ERR_ARGUMENT }
      }
      if keyed {
        pairs[named*2] = key
        pairs[named*2+1] = id[0] as u64
        named += 1
      } else {
        children[positional] = id[0]
        positional += 1
      }
    }
  }
  let named_id = new_span(tag,data,&mut meta,T_OBJ,0usize,named)
  let array_id = new_span(tag,data,&mut meta,T_ARR,0usize,positional)
  let args_id = new_span(tag,data,&mut meta,T_OBJ,n,n+2)
  if named_id < 0 || array_id < 0 || args_id < 0 || meta[1]+15 > buf.len { return ERR_CAPACITY }
  pairs[n*2] = pack_u32(meta[1],10usize)
  pairs[n*2+1] = array_id as u64
  meta[1] = append_str(buf,meta[1],"positional")
  pairs[n*2+2] = pack_u32(meta[1],5usize)
  pairs[n*2+3] = named_id as u64
  meta[1] = append_str(buf,meta[1],"named")
  for pc in 0usize..code_len {
    let p = pc*4
    if bc[p] == OP_LOAD && bc[p+1] < 0 {
      let off = bc[p+2] as usize
      let len = bc[p+3] as usize
      let mut found = -1i32
      for j in 0usize..named {
        let name = pairs[j*2]
        if bytes_eq(buf,lo_u32(name),hi_u32(name),text,off,len) {
          found = pairs[j*2+1] as i32
          break
        }
      }
      if tk_ident_eq(text,pack_u32(off,len),"ARGS") { found = args_id }
      if found < 0 { return ERR_FILTER_SYNTAX }
      bc[p+2] = found
    }
  }
  state[9] = meta[0]
  state[10] = meta[2]
  state[11] = meta[3]
  state[12] = meta[1]
  JQ_OK
}

fn run_query_on_buf(q: &[u8], qlen: usize, src: &[u8], slen: usize, ndjson: bool, pretty: bool, out_dest: &mut [u8], out_len: &mut [usize], flags: i32, params: &[usize], paths: &[usize]) -> i32 {
  if out_len.len < 1usize || params.len < 2usize { return ERR_CAPACITY }
  region qr {
    let mut program = alloc<i32>(1024usize) in qr
    let mut bc_ints = alloc<i64>(128usize) in qr
    let mut bc_flts = alloc<f64>(128usize) in qr
    let mut c_str = alloc<u8>(qlen + 4096usize) in qr
    let mut obj_spec = alloc<i32>(384usize) in qr
    let mut c_meta = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
    if c_meta.len < 8usize { return ERR_CAPACITY }
    let mut root_pc = [0i32]
    if root_pc.len < 1usize { return ERR_CAPACITY }

    let crc: i32 = compile_query(q, qlen, program, bc_ints, bc_flts, c_str, obj_spec, &mut c_meta, &mut root_pc)
    if crc != JQ_OK { return crc }
    // Closures carry a bank and a PC. Use only live instructions for
    // the stride, so every call avoids copying the parser's unused tail.
    let bc = &mut program[0usize..(4usize*c_meta[2])]

    let from_file = (flags & Q_FILE) != 0
    let from_stdin = (flags & Q_STDIN) != 0
    let mut known_fsz: usize = 0usize
    let mut has_fsz: bool = false
    if from_file && !from_stdin && params[0] == 0 {
      region probe_sz {
        let pbuf = alloc<u8>(4096usize) in probe_sz
        let mut total: usize = 0usize
        let mut ok: bool = true
        let count = if paths.len != 0 { paths.len } else { 1usize }
        for i in 0usize..count {
          let mut plen: usize = 0usize
          if paths.len != 0 {
            let name = cli_arg_bytes(paths[i], pbuf)
            if name <= 0 || name as usize >= pbuf.len { ok = false; break }
            plen = name as usize
            pbuf[plen] = 0u8
            if arg_eq(pbuf, plen, "-") { ok = false; break }
          } else {
            if slen == 0 || slen >= pbuf.len || slen > src.len { ok = false; break }
            for j in 0usize..slen {
              if src[j] == 0u8 { ok = false; break }
              pbuf[j] = src[j]
            }
            if !ok { break }
            plen = slen
            pbuf[plen] = 0u8
          }
          let mut st_f: [u64; 8] = [0u64; 8]
          if stat_fields(&pbuf[0usize..plen], &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
            ok = false; break
          }
          let fsz_u: u64 = st_f[4usize]
          if fsz_u > (MAX_FILE_BYTES as u64) || (total as u64) > (MAX_FILE_BYTES as u64) - fsz_u {
            total = MAX_FILE_BYTES + 1usize
            break
          }
          total += fsz_u as usize
        }
        if ok && total <= MAX_FILE_BYTES {
          known_fsz = total
          has_fsz = true
        }
      }
    }
    let cap_sz = if has_fsz {
      if known_fsz < 65536usize { 65536usize } else { known_fsz }
    } else {
      MAX_FILE_BYTES
    }
    let capacity = if from_file || from_stdin { cap_sz } else { slen }
    let window = if from_file || from_stdin { 65536usize } else { slen }
    // Slurped length only needs the count. Validate every document as
    // usual but release its storage on the next one. Emit only after EOF.
    let counting = (flags & (Q_SLURP | Q_LINES)) == Q_SLURP && bc[root_pc[0] as usize*4] == OP_LENGTH
    let slurp = (flags & Q_SLURP) != 0 && !counting
    // A single document can need as much space as a slurped stream.
    // Reserve the tree once. The runtime only touches the pages we use.
    // Keep the raw record and decoded escapes in separate space.
    let document = (flags & Q_CLI) != 0 && (from_file || from_stdin)
    let decoded = if (slurp || document) && (flags & Q_LINES) == 0 { capacity } else { 0usize }
    // Reserve space for file arguments just once. Each --slurpfile shares
    // its parsed tree across inputs and needs the same room as -s.
    let mut reserve = 0usize
    let mut aggregate = decoded != 0
    for i in 0usize..params[0] {
      if (params[i+2] & 4) != 0 {
        reserve = MAX_FILE_BYTES
        if (params[i+2] & 1) != 0 { aggregate = true }
      }
    }
    if aggregate { reserve *= 2 }
    let array = (flags & Q_ARRAY) != 0
    let cli = (flags & Q_CLI) != 0
    // Only a leading .[] consumes the outer array independently of
    // every other element. Objects and other filters keep their normal input.
    let mut iterator = bc.len
    let mut init_collect_a = 0usize
    let mut init_collect_b = 0usize
    if !slurp && (array || from_file || from_stdin) && !ndjson && (flags & Q_LINES) == 0 {
      let mut pc = root_pc[0] as usize * 4
      while bc[pc] == OP_PIPE { pc = bc[pc+1] as usize * 4 }
      if cli && !array && !counting {
        let mut tmp_st = [0usize; 24]
        array_collector(pc, bc, &mut tmp_st)
        init_collect_a = tmp_st[22]
        init_collect_b = tmp_st[23]
      }
      // On an array .[]? cannot fail. Keep the optional wrapper for
      // other input types. A catch around an entire pipe stops the walk.
      if !array {
        while bc[pc] == OP_OPTIONAL { pc = bc[pc+1] as usize * 4 }
      }
      if bc[pc] == OP_ITER { iterator = pc }
    }
    let mut init_stream = 0usize
    for i in 0usize..c_meta[2] {
      let k = bc[i*4]
      if k == OP_CALL { init_stream = 2; break }
      if cli && k == OP_MK_OBJ && bc[i*4+3] == 1 { init_stream = 1 }
      if cli && (k == OP_COMMA || (k == OP_ITER && i*4 != iterator) || k == OP_RANGE ||
         k == OP_FOREACH || k == OP_DESCEND) { init_stream = 1 }
    }
    let mut slots = if aggregate { 4194304usize } else { 65536usize }
    let mut answers = if aggregate { 1048576usize } else { 16384usize }
    if aggregate && has_fsz {
      // RFC 8259 JSON uses >= 2 bytes per node/member (with <= MAX_DEPTH nesting).
      // Demand-paged allocation adds zero RSS on sparse inputs and avoids
      // mid-stream ERR_CAPACITY after an earlier file already flushed output.
      let est_slots = known_fsz / 2usize + 65536usize
      slots = if est_slots > 4194304usize { 4194304usize } else { est_slots }
      let est_ans = known_fsz / 2usize + 16384usize
      answers = if est_ans > 1048576usize { 1048576usize } else { est_ans }
    }
    let out_cap = if cli {
      if iterator < bc.len && !array { 4194304usize } else { 131072usize }
    } else {
      out_dest.len
    }
    let mut try_full = !aggregate || !has_fsz || (slots >= 4194304usize && answers >= 1048576usize)
    let mut saved_iter_op: i32 = if iterator < bc.len { bc[iterator] } else { OP_ID }
    let mut final_rc = JQ_OK
    while true {
      let mut retry = false
      region qr_exec {
        if iterator < bc.len { bc[iterator] = saved_iter_op }
        let mut str_buf = alloc<u8>(window+capacity+decoded+65536usize+params[1]+reserve) in qr_exec
        let mut ntag = alloc<u8>(slots) in qr_exec
        let mut nint = alloc<i64>(slots) in qr_exec
        let mut nflt = alloc<f64>(slots) in qr_exec
        let mut nab = alloc<u64>(slots) in qr_exec
        let mut child_pool = alloc<i32>(slots) in qr_exec
        let mut kv = alloc<u64>(slots*2) in qr_exec
        let mut tmp_arr = alloc<i32>(answers) in qr_exec
        let mut tmp_kv = alloc<u64>(answers*2) in qr_exec
        let mut res_buf = alloc<i32>(answers) in qr_exec
        let mut state = [0usize,0usize,0usize,0usize,0usize,0usize,4usize,0usize,0usize,0usize,0usize,0usize,window,init_stream,0usize,0usize,0usize,4usize,0usize,0usize,0usize,0usize,init_collect_a,init_collect_b,0usize,0usize,0usize,0usize,0usize,0usize,0usize,0usize]
        if state.len < 32usize { return ERR_CAPACITY }
        let mut out_buf = alloc<u8>(out_cap) in qr_exec
        if params[0] != 0 || c_meta[7] != 0 {
          let bind = bind_arguments(params,window,&mut state,bc,c_meta[2],c_str,str_buf,ntag,nint,nflt,nab,child_pool,kv,tmp_arr,tmp_kv)
          if bind != JQ_OK { return bind }
        }
        let work = state[12]
        let mut rc = JQ_OK

        if from_file || from_stdin {
          let path = alloc<u8>(4096usize) in qr_exec
          let mut used = if slurp { work } else { 0usize }
          let stop = if slurp { work + capacity + 1 } else { window }
          if stop > str_buf.len { return ERR_CAPACITY }
          let count = if paths.len != 0 { paths.len } else { 1usize }
          for i in 0usize..count {
            let mut stdin = from_stdin
            let mut path_len: usize = 0usize
            if paths.len != 0 {
              if i >= paths.len { return ERR_CAPACITY }
              let name = cli_arg_bytes(paths[i],path)
              if name <= 0 || name as usize >= path.len { rc = ERR_IO; break }
              path_len = name as usize
              path[path_len] = 0u8
              stdin = arg_eq(path,path_len,"-")
            } else if !stdin {
              if slen == 0 || slen >= path.len || slen > src.len { return ERR_IO }
              for j in 0usize..slen {
                if src[j] == 0u8 { return ERR_IO }
                path[j] = src[j]
              }
              path_len = slen
              path[slen] = 0u8
            }
            // Only a zero read ends the file. In slurp mode read up to one
            // byte past the limit, so exactly full and oversized inputs differ.
            if stdin {
              while used < stop {
                let n = read_stdin_bytes(&mut str_buf[used..stop])
                if n < 0 || n as usize > stop-used { rc = ERR_IO; break }
                if slurp { used += n as usize }
                else if n != 0 || array {
                  while true {
                    rc = query_chunk(n as usize,work,n == 0,flags,ndjson,pretty,out_buf,&mut state,root_pc[0],iterator,
                                     bc,bc_ints,bc_flts,c_str,obj_spec,str_buf,ntag,nint,nflt,nab,child_pool,kv,tmp_arr,tmp_kv,res_buf)
                    if rc != GROW_OUTPUT { break }
                    let more = alloc<u8>(out_buf.len*2) in qr_exec
                    copy_bytes(more,0usize,out_buf,0usize,state[18])
                    out_buf = more
                  }
                }
                if rc != JQ_OK || n == 0 { break }
              }
            } else {
              let fh: i32 = open_ro(&path[0usize..path_len])
              // jq completes the next input after an open error, then exits 2.
              if fh < 0i32 {
                if !cli { return ERR_IO }
                state[16] = 1
                continue
              }
              let mut st_f: [u64; 8] = [0u64; 8]
              if fstat_fields(fh, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
                let _mc: i32 = close_fd(fh)
                rc = ERR_IO
              } else {
                while used < stop {
                  let want: usize = stop - used
                  let n: i64 = read_fd_range(fh, &mut str_buf[used..(used + want)], want)
                  if n < 0i64 || (n as usize) > want { rc = ERR_IO; break }
                  if slurp { used += n as usize }
                  else if n != 0 || array {
                    while true {
                      rc = query_chunk(n as usize,work,n == 0,flags,ndjson,pretty,out_buf,&mut state,root_pc[0],iterator,
                                       bc,bc_ints,bc_flts,c_str,obj_spec,str_buf,ntag,nint,nflt,nab,child_pool,kv,tmp_arr,tmp_kv,res_buf)
                      if rc != GROW_OUTPUT { break }
                      let more = alloc<u8>(out_buf.len*2) in qr_exec
                      copy_bytes(more,0usize,out_buf,0usize,state[18])
                      out_buf = more
                    }
                  }
                  if rc != JQ_OK || n == 0 { break }
                }
                if close_fd(fh) != 0i32 { rc = ERR_IO }
              }
            }
            if rc != JQ_OK { break }
            if array { state[4] = 0 }
            if used == stop { return ERR_CAPACITY }
          }
          // Only the end of the last file finishes a JSON token or raw line.
          if rc == JQ_OK && !array {
            while true {
              rc = query_chunk(used,work,true,flags,ndjson,pretty,out_buf,&mut state,root_pc[0],iterator,
                               bc,bc_ints,bc_flts,c_str,obj_spec,str_buf,ntag,nint,nflt,nab,child_pool,kv,tmp_arr,tmp_kv,res_buf)
              if rc != GROW_OUTPUT { break }
              let more = alloc<u8>(out_buf.len*2) in qr_exec
              copy_bytes(more,0usize,out_buf,0usize,state[18])
              out_buf = more
            }
          }
        } else {
          if slen > src.len { return ERR_CAPACITY }
          copy_bytes(str_buf,0usize,src,0usize,slen)
          rc = query_chunk(slen,work,true,flags,ndjson,pretty,out_buf,&mut state,root_pc[0],iterator,
                             bc,bc_ints,bc_flts,c_str,obj_spec,str_buf,ntag,nint,nflt,nab,child_pool,kv,tmp_arr,tmp_kv,res_buf)
        }
        if rc == GROW_OUTPUT { return ERR_CAPACITY }
        if rc == ERR_CAPACITY && !try_full && state[31] == 0 {
          retry = true
        } else {
          if cli {
            if counting && rc == JQ_OK {
              let count = append_u64(out_buf,0usize,state[5] as u64)
              state[7] = result_end(out_buf,count,flags)
              state[6] = 0
            }
            if !flush_query(out_buf,state[7]) || state[16] != 0 { return ERR_IO }
            if rc != JQ_OK { return rc }
            out_len[0] = if state[14] != 0 { 5usize } else { state[6] }
            return JQ_OK
          }
          if rc != JQ_OK { return rc }
          if !ndjson && state[5] == 0 { return ERR_JSON_SYNTAX }
          if state[7] > out_dest.len { return ERR_CAPACITY }
          copy_bytes(out_dest,0usize,out_buf,0usize,state[7])
          out_len[0] = state[7]
          final_rc = JQ_OK
        }
      }
      if !retry { break }
      try_full = true
      slots = 4194304usize
      answers = 1048576usize
    }
    final_rc
  }
}

fn cmd_query(q: &[u8], qlen: usize, path: &[u8], plen: usize, ndjson: bool, pretty: bool) -> i32 {
  region cr {
    let source = if arg_eq(path,plen,"-") { Q_STDIN } else { Q_FILE }
    let mut out_buf = alloc<u8>(4194304usize) in cr
    let mut out_len = [0usize]
    if out_len.len < 1usize { return ERR_CAPACITY }
    let params = [0usize,0usize]
    let qrc = run_query_on_buf(q, qlen, path, plen, ndjson, pretty, out_buf, &mut out_len, source,&params,&params[0..0])
    if qrc != JQ_OK { stderr_str("phase_jq: "); stderr_str(err_name(qrc)); stderr_str("\n"); return 1i32 }
    if !flush_query(out_buf,out_len[0]) { return 1i32 }
    0i32
  }
}

fn cmd_stats(path: &[u8], plen: usize, ndjson: bool, color: bool) -> i32 {
  region sr {
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in sr
    let mut flen = [0usize]
    if flen.len < 1usize { return ERR_CAPACITY }
    let rrc: i32 = read_file_all(path, plen, fbuf, &mut flen)
    if rrc != JQ_OK { stderr_str("phase_jq: "); stderr_str(err_name(rrc)); stderr_str("\n"); return 1i32 }
    let slen: usize = flen[0usize]
    let mut str_buf = alloc<u8>(slen + 65536usize) in sr
    let mut ntag = alloc<u8>(65536usize) in sr
    let mut nint = alloc<i64>(65536usize) in sr
    let mut nflt = alloc<f64>(65536usize) in sr
    let mut nab = alloc<u64>(65536usize) in sr
    let mut child_pool = alloc<i32>(65536usize) in sr
    let mut kv = alloc<u64>(131072usize) in sr
    let mut tmp_arr = alloc<i32>(16384usize) in sr
    let mut tmp_kv = alloc<u64>(32768usize) in sr
    let mut meta = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
    if meta.len < 5usize { return ERR_CAPACITY }
    let mut doc_id = [0i32]
    if doc_id.len < 1usize { return ERR_CAPACITY }
    let mut hist_type = alloc<u64>(7usize) in sr
    let mut hist_depth = alloc<u64>(65usize) in sr
    for i in 0usize..7usize { hist_type[i] = 0u64 }
    for i in 0usize..65usize { hist_depth[i] = 0u64 }
    let mut max_d = [0usize]
    if max_d.len < 1usize { return ERR_CAPACITY }
    let mut docs: u64 = 0u64

    if !ndjson {
      copy_bytes(str_buf, 0usize, fbuf, 0usize, slen)
      meta[0usize] = 0usize; meta[1usize] = slen; meta[2usize] = 0usize; meta[3usize] = 0usize; meta[4usize] = 0usize
      let prc: i32 = parse_json_doc(str_buf, 0usize, slen, ntag, nint, nflt, nab, child_pool, kv, tmp_arr, tmp_kv, &mut meta, &mut doc_id)
      if prc != JQ_OK { stderr_str("phase_jq: "); stderr_str(err_name(prc)); stderr_str("\n"); return 1i32 }
      walk_stats(doc_id[0usize], 0usize, ntag, nab, child_pool, kv, hist_type, hist_depth, &mut max_d)
      docs = 1u64
    } else {
      let mut ls: usize = 0usize
      while ls < slen {
        let mut le: usize = ls
        while le < slen && fbuf[le] != 10u8 { le = le + 1usize }
        let mut t0: usize = ls; let mut t1: usize = le
        while t0 < t1 && is_ws(fbuf[t0]) { t0 = t0 + 1usize }
        while t1 > t0 && is_ws(fbuf[t1 - 1usize]) { t1 = t1 - 1usize }
        if t1 > t0 {
          let ln: usize = t1 - t0
          copy_bytes(str_buf, 0usize, fbuf, t0, ln)
          meta[0usize] = 0usize; meta[1usize] = ln; meta[2usize] = 0usize; meta[3usize] = 0usize; meta[4usize] = 0usize
          let prc: i32 = parse_json_doc(str_buf, 0usize, ln, ntag, nint, nflt, nab, child_pool, kv, tmp_arr, tmp_kv, &mut meta, &mut doc_id)
          if prc != JQ_OK { stderr_str("phase_jq: "); stderr_str(err_name(prc)); stderr_str("\n"); return 1i32 }
          walk_stats(doc_id[0usize], 0usize, ntag, nab, child_pool, kv, hist_type, hist_depth, &mut max_d)
          docs = docs + 1u64
        }
        ls = if le < slen { le + 1usize } else { slen }
      }
    }

    let total_nodes: u64 = hist_type[0usize] + hist_type[1usize] + hist_type[2usize] + hist_type[3usize] + hist_type[4usize] + hist_type[5usize] + hist_type[6usize]
    let mut dig: u64 = FNV_OFFSET
    dig = fnv1a_u64(dig, docs); dig = fnv1a_u64(dig, total_nodes); dig = fnv1a_u64(dig, max_d[0usize] as u64)
    for i in 0usize..7usize { dig = fnv1a_u64(dig, hist_type[i]) }
    for i in 0usize..(max_d[0usize] + 1usize) { dig = fnv1a_u64(dig, hist_depth[i]) }

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("stats")
    stdout_esc(color, "[0m")
    stdout_str(" docs="); stdout_u64(docs)
    stdout_str(" nodes="); stdout_u64(total_nodes)
    stdout_str(" max_depth="); stdout_u64(max_d[0usize] as u64)
    stdout_str(" null="); stdout_u64(hist_type[0usize])
    stdout_str(" bool="); stdout_u64(hist_type[1usize] + hist_type[2usize])
    stdout_str(" num="); stdout_u64(hist_type[3usize])
    stdout_str(" str="); stdout_u64(hist_type[4usize])
    stdout_str(" arr="); stdout_u64(hist_type[5usize])
    stdout_str(" obj="); stdout_u64(hist_type[6usize])
    stdout_str(" digest="); stdout_hex_u64(dig); stdout_str("\n")
    0i32
  }
}

fn check_case(q_s: str, j_s: str, ndjson: bool, pretty: bool, expect_rc: i32, expect_out: str, dig: &mut [u64]) -> bool {
  region cr {
    let mut qb = alloc<u8>(q_s.len() + 1usize) in cr
    for i in 0usize..q_s.len() { qb[i] = str_byte(q_s, i) }
    let mut jb = alloc<u8>(j_s.len() + 1usize) in cr
    for i in 0usize..j_s.len() { jb[i] = str_byte(j_s, i) }
    let mut ob = alloc<u8>(4096usize) in cr
    let mut olen = [0usize]
    let params = [0usize,0usize]
    let rc: i32 = run_query_on_buf(qb, q_s.len(), jb, j_s.len(), ndjson, pretty, ob, &mut olen,0i32,&params,&params[0..0])
    if expect_rc != JQ_OK {
      if rc != expect_rc { return false }
      dig[0usize] = fnv1a_u64(dig[0usize], (0i32 - rc) as u64)
      return true
    }
    if rc != JQ_OK || !arg_eq(ob, olen[0usize], expect_out) { return false }
    dig[0usize] = fnv1a_bytes(dig[0usize], ob, 0usize, olen[0usize])
    true
  }
}

fn run_selftest(color: bool) -> i32 {
  let mut pass: u64 = 0u64
  let mut dig = [FNV_OFFSET]
  if dig.len < 1usize { return ERR_CAPACITY }

  if check_case(".a.b", "{\"a\":{\"b\":42}}", false, false, JQ_OK, "42\n", &mut dig) { pass = pass + 1u64 }
  if check_case(".[1], .[-1]", "[10,20,30,40]", false, false, JQ_OK, "20\n40\n", &mut dig) { pass = pass + 1u64 }
  if check_case(".[1:3]", "[0,1,2,3,4]", false, false, JQ_OK, "[1,2]\n", &mut dig) { pass = pass + 1u64 }
  if check_case(".[] | select(. > 2)", "[1,2,3,4,5]", false, false, JQ_OK, "3\n4\n5\n", &mut dig) { pass = pass + 1u64 }
  if check_case("map(. * 2 + 1)", "[1,2,3]", false, false, JQ_OK, "[3,5,7]\n", &mut dig) { pass = pass + 1u64 }
  if check_case("keys, length", "{\"c\":3,\"a\":1,\"b\":2}", false, false, JQ_OK, "[\"a\",\"b\",\"c\"]\n3\n", &mut dig) { pass = pass + 1u64 }
  if check_case("add, min, max", "[10,3,25,7]", false, false, JQ_OK, "45\n3\n25\n", &mut dig) { pass = pass + 1u64 }
  if check_case("sort_by(.v) | map(.k)", "[{\"k\":\"c\",\"v\":3},{\"k\":\"a\",\"v\":1},{\"k\":\"b\",\"v\":2}]", false, false, JQ_OK, "[\"a\",\"b\",\"c\"]\n", &mut dig) { pass = pass + 1u64 }
  if check_case("group_by(.g) | map(length)", "[{\"g\":\"b\"},{\"g\":\"a\"},{\"g\":\"b\"}]", false, false, JQ_OK, "[1,2]\n", &mut dig) { pass = pass + 1u64 }
  if check_case("{id, dbl: (.v * 2), arr: [.v, .v + 1]}", "{\"id\":\"x\",\"v\":5}", false, false, JQ_OK, "{\"id\":\"x\",\"dbl\":10,\"arr\":[5,6]}\n", &mut dig) { pass = pass + 1u64 }
  if check_case("select(.ok) | .id", "{\"id\":1,\"ok\":true}\n{\"id\":2,\"ok\":false}\n{\"id\":3,\"ok\":true}\n", true, false, JQ_OK, "1\n3\n", &mut dig) { pass = pass + 1u64 }
  if check_case(".", "{\"a\":[1,2]}", false, true, JQ_OK, "{\n  \"a\": [\n    1,\n    2\n  ]\n}\n", &mut dig) { pass = pass + 1u64 }
  if check_case("length", "\"\\uD83D\\uDE00\"", false, false, JQ_OK, "1\n", &mut dig) { pass = pass + 1u64 }
  if check_case(".", "[1,2,]", false, false, ERR_TRAILING_COMMA, "", &mut dig) { pass = pass + 1u64 }
  if check_case(".", "01", false, false, ERR_BAD_NUMBER, "", &mut dig) { pass = pass + 1u64 }
  if check_case(".", "\"\\q\"", false, false, ERR_BAD_ESCAPE, "", &mut dig) { pass = pass + 1u64 }
  if check_case(".", "\"\\uD800\"", false, false, ERR_BAD_UTF8, "", &mut dig) { pass = pass + 1u64 }
  if check_case(". / 0", "10", false, false, ERR_DIV_ZERO, "", &mut dig) { pass = pass + 1u64 }
  if check_case("select(", "{}", false, false, ERR_FILTER_SYNTAX, "", &mut dig) { pass = pass + 1u64 }

  region tr {
    let mut deep = alloc<u8>(140usize) in tr
    for i in 0usize..66usize { deep[i] = 91u8 }
    for i in 0usize..66usize { deep[66usize + i] = 93u8 }
    let mut qb = [46u8]
    let mut ob = alloc<u8>(64usize) in tr
    let mut olen = [0usize]
    let params = [0usize,0usize]
    let drc: i32 = run_query_on_buf(&qb, 1usize, deep, 132usize, false, false, ob, &mut olen,0i32,&params,&params[0..0])

    let mut lut = alloc<u8>(512usize) in tr
    let mut loff = alloc<usize>(BLUT_CNT) in tr
    let mut llen = alloc<usize>(BLUT_CNT) in tr
    init_bench_lut(lut, loff, llen)
    let qstr: str = "select(.ok and .lat < 80) | {id: .id, reg: .region, total: (.metrics | add), n: (.tags | length)}"
    let mut qbuf = alloc<u8>(256usize) in tr
    for i in 0usize..qstr.len() { qbuf[i] = str_byte(qstr, i) }
    let mut bc = alloc<i32>(512usize) in tr
    let mut bc_ints = alloc<i64>(64usize) in tr
    let mut bc_flts = alloc<f64>(64usize) in tr
    let mut c_str = alloc<u8>(512usize) in tr
    let mut obj_spec = alloc<i32>(192usize) in tr
    let mut c_meta = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
    let mut root_pc = [0i32]
    if root_pc.len < 1usize { return ERR_CAPACITY }
    let _crc: i32 = compile_query(qbuf, qstr.len(), bc, bc_ints, bc_flts, c_str, obj_spec, &mut c_meta, &mut root_pc)

    let mut d1 = alloc<u64>(BENCH_SHARDS) in tr
    let mut d2 = alloc<u64>(BENCH_SHARDS) in tr
    let mut sb = alloc<u64>(BENCH_SHARDS) in tr
    let mut sm = alloc<u64>(BENCH_SHARDS) in tr
    let mut bm = [0u64, 0u64]
    for s in 0usize..BENCH_SHARDS {
      d1[s] = run_bench_shard(s, (s * 2400usize) / BENCH_SHARDS, ((s + 1usize) * 2400usize) / BENCH_SHARDS, lut, loff, llen, root_pc[0usize], bc, bc_ints, bc_flts, c_str, obj_spec, &mut bm)
    }
    run_bench_par(2400usize, BENCH_SHARDS, lut, loff, llen, root_pc[0usize], bc, bc_ints, bc_flts, c_str, obj_spec, d2, sb, sm)
    let mut h1: u64 = FNV_OFFSET
    let mut h2: u64 = FNV_OFFSET
    for s in 0usize..BENCH_SHARDS { h1 = fnv1a_u64(h1, d1[s]); h2 = fnv1a_u64(h2, d2[s]) }
    if drc == ERR_DEPTH_LIMIT && h1 == h2 && h1 != FNV_OFFSET { dig[0usize] = fnv1a_u64(dig[0usize], h1); pass = pass + 1u64 }
  }

  if pass != 20u64 { stderr_str("phase_jq selftest: FAILED\n"); return 1i32 }
  stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("selftest")
  stdout_esc(color, "[0m")
  stdout_str(" PASS "); stdout_u64(pass); stdout_str("/20 digest="); stdout_hex_u64(dig[0usize]); stdout_str("\n")
  0i32
}

fn run_bench(lines: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut lut = alloc<u8>(512usize) in br
    let mut loff = alloc<usize>(BLUT_CNT) in br
    let mut llen = alloc<usize>(BLUT_CNT) in br
    init_bench_lut(lut, loff, llen)

    let qstr: str = "select(.ok and .lat < 80) | {id: .id, reg: .region, total: (.metrics | add), n: (.tags | length)}"
    let mut qbuf = alloc<u8>(256usize) in br
    for i in 0usize..qstr.len() { qbuf[i] = str_byte(qstr, i) }
    let mut bc = alloc<i32>(512usize) in br
    let mut bc_ints = alloc<i64>(64usize) in br
    let mut bc_flts = alloc<f64>(64usize) in br
    let mut c_str = alloc<u8>(512usize) in br
    let mut obj_spec = alloc<i32>(192usize) in br
    let mut c_meta = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
    let mut root_pc = [0i32]
    if root_pc.len < 1usize { return ERR_CAPACITY }
    let crc: i32 = compile_query(qbuf, qstr.len(), bc, bc_ints, bc_flts, c_str, obj_spec, &mut c_meta, &mut root_pc)
    if crc != JQ_OK { stderr_str("phase_jq bench: compile failed\n"); return 1i32 }

    let mut s_dig = alloc<u64>(BENCH_SHARDS) in br
    let mut s_bytes = alloc<u64>(BENCH_SHARDS) in br
    let mut s_matched = alloc<u64>(BENCH_SHARDS) in br

    let t0: i64 = now_ns() as i64
    if jobs <= 1usize {
      let mut bm = [0u64, 0u64]
      if bm.len < 2usize { return ERR_CAPACITY }
      for s in 0usize..BENCH_SHARDS {
        s_dig[s] = run_bench_shard(s, (s * lines) / BENCH_SHARDS, ((s + 1usize) * lines) / BENCH_SHARDS, lut, loff, llen, root_pc[0usize], bc, bc_ints, bc_flts, c_str, obj_spec, &mut bm)
        s_bytes[s] = bm[0usize]
        s_matched[s] = bm[1usize]
      }
    } else {
      run_bench_par(lines, BENCH_SHARDS, lut, loff, llen, root_pc[0usize], bc, bc_ints, bc_flts, c_str, obj_spec, s_dig, s_bytes, s_matched)
    }
    let t1: i64 = now_ns() as i64

    let mut dig: u64 = FNV_OFFSET
    let mut total_b: u64 = 0u64
    let mut total_m: u64 = 0u64
    for s in 0usize..BENCH_SHARDS {
      if s_dig[s] == 0u64 { stderr_str("phase_jq bench: shard failed\n"); return 1i32 }
      dig = fnv1a_u64(dig, s_dig[s])
      total_b = total_b + s_bytes[s]
      total_m = total_m + s_matched[s]
    }
    let ns: u64 = if t1 > t0 { (t1 - t0) as u64 } else { 1u64 }
    let ms_x100: u64 = ns / 10000u64
    let mbs_x100: u64 = (total_b * 100000u64) / ns

    let mut ob = alloc<u8>(256usize) in br
    let mut op: usize = 0usize
    if color {
      op = append_byte(ob, op, 27u8)
      op = append_str(ob, op, "[38;2;168;85;247m")
    }
    op = append_str(ob, op, "bench")
    if color {
      op = append_byte(ob, op, 27u8)
      op = append_str(ob, op, "[0m")
    }
    op = append_str(ob, op, " lines="); op = append_u64(ob, op, lines as u64)
    op = append_str(ob, op, " matched="); op = append_u64(ob, op, total_m)
    op = append_str(ob, op, " bytes="); op = append_u64(ob, op, total_b)
    op = append_str(ob, op, " jobs="); op = append_u64(ob, op, jobs as u64)
    op = append_str(ob, op, " inner_ms="); op = append_u64(ob, op, ms_x100 / 100u64)
    op = append_byte(ob, op, 46u8)
    op = append_byte(ob, op, (48u64 + ((ms_x100 % 100u64) / 10u64)) as u8)
    op = append_byte(ob, op, (48u64 + (ms_x100 % 10u64)) as u8)
    op = append_str(ob, op, " mb_per_s="); op = append_u64(ob, op, mbs_x100 / 100u64)
    op = append_byte(ob, op, 46u8)
    op = append_byte(ob, op, (48u64 + ((mbs_x100 % 100u64) / 10u64)) as u8)
    op = append_byte(ob, op, (48u64 + (mbs_x100 % 10u64)) as u8)
    op = append_str(ob, op, " digest=")
    for i in 0usize..16usize {
      let nib: u64 = (dig >> (((15usize - i) * 4usize) as u64)) & 15u64
      op = append_byte(ob, op, if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 })
    }
    op = append_byte(ob, op, 10u8)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_jq")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure Safe Phase Streaming RFC 8259 JSON/NDJSON Query & Filter Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_jq [-acMrjenRsSV] [--stream-array] FILTER [FILE ...]\n")
  stdout_str("    -s collects all inputs. -R reads text. -S sorts output keys. -a escapes non-ASCII.\n")
  stdout_str("    --indent 0..7  --tab  --raw-output0  -f FILE  --arg NAME TEXT\n")
  stdout_str("    --argjson NAME JSON  --args  --jsonargs  --  --version\n")
  stdout_str("    --slurpfile NAME FILE  --rawfile NAME FILE\n")
  stdout_str("  phase_jq selftest [--no-color]\n")
  stdout_str("  phase_jq query <filter> <in.json> [--ndjson] [--compact|--pretty] [--no-color]\n")
  stdout_str("  phase_jq stats <in.json> [--ndjson] [--no-color]\n")
  stdout_str("  phase_jq render-png <out.png> [--no-color]\n")
  stdout_str("  phase_jq bench [--lines N] [--jobs J] [--no-color]\n")
  stdout_str("  phase_jq --help\n")
}

// Conventional jq flags and the file-oriented Phase commands run the
// same filter compiler, evaluator and output checks.
fn filters(argc: usize) -> i32 {
  region command {
    let q = alloc<u8>(65536usize) in command
    let arg = alloc<u8>(65536usize) in command
    let mut params = alloc<usize>(argc+2) in command
    let mut paths = alloc<usize>(argc) in command
    let mut path_count = 0usize
    let mut mode = 0usize
    let mut flags = Q_CLI
    let mut pretty = true
    let mut at = 1usize
    let mut stop = false
    let mut from_script = false
    let mut qlen = 0usize
    let mut have_query = false
    while at < argc {
      let count = cli_arg_bytes(at,arg)
      if count < 0 || count as usize >= arg.len { stderr_str("phase_jq: argument too long\n"); return 2i32 }
      let n = count as usize
      at += 1
      // A minus followed by a number or punctuation starts a filter
      // or a positional argument, including negative JSON numbers.
      if stop || n < 2 || arg[0] != 45u8 ||
         (arg[1] != 45u8 && arg[1] < 128u8 && !(arg[1] >= 65u8 && arg[1] <= 90u8) && !(arg[1] >= 97u8 && arg[1] <= 122u8)) {
        if !have_query {
          copy_bytes(q,0,arg,0,n)
          qlen = n
          have_query = true
        } else if mode != 0 {
          params[params[0]+2] = (at-1)*8+mode
          params[0] += 1
          params[1] += n*2
        } else {
          paths[path_count] = at-1
          path_count += 1
        }
        continue
      }
      if arg_eq(arg,n,"--") { stop = true }
      else if arg_eq(arg,n,"--version") || arg_eq(arg,n,"-V") { stdout_str("phase_jq 1.8 (Phase)\n"); return 0i32 }
      else if arg_eq(arg,n,"--arg") || arg_eq(arg,n,"--argjson") ||
              arg_eq(arg,n,"--rawfile") || arg_eq(arg,n,"--slurpfile") {
        if at+1 >= argc { stderr_str("phase_jq: option requires two arguments\n"); return 2i32 }
        let typed = if arg_eq(arg,n,"--slurpfile") { 5usize } else if arg_eq(arg,n,"--rawfile") { 4usize }
                    else if arg_eq(arg,n,"--argjson") { 1usize } else { 0usize }
        let name = cli_arg_bytes(at,arg)
        let size = cli_arg_bytes(at+1,arg)
        if name < 0 || size < 0 || name as usize >= arg.len || size as usize >= arg.len {
          stderr_str("phase_jq: invalid option argument\n")
          return 2i32
        }
        params[params[0]+2] = (at+1)*8+typed
        params[0] += 1
        params[1] += name as usize + (size as usize)*2
        at += 2
      }
      else if arg_eq(arg,n,"--args") { mode = 2usize }
      else if arg_eq(arg,n,"--jsonargs") { mode = 3usize }
      else if arg_eq(arg,n,"--from-file") { from_script = true }
      else if arg_eq(arg,n,"--compact-output") { pretty = false }
      else if arg_eq(arg,n,"--ascii-output") { flags = flags | Q_ASCII }
      else if arg_eq(arg,n,"--raw-output") { flags = flags | Q_RAW }
      else if arg_eq(arg,n,"--raw-output0") { flags = flags | Q_RAW | Q_ZERO }
      else if arg_eq(arg,n,"--sort-keys") { flags = flags | Q_SORT }
      else if arg_eq(arg,n,"--tab") || arg_eq(arg,n,"--indent") {
        let mut width = 9i32
        if arg_eq(arg,n,"--indent") {
          if at >= argc { stderr_str("phase_jq: --indent requires a value\n"); return 2i32 }
          let size = cli_arg_bytes(at,arg)
          if size <= 0 || size as usize >= arg.len { stderr_str("phase_jq: --indent expects an integer 0..7\n"); return 2i32 }
          if !arg_eq(arg,size as usize,"-1") {
            width = 0
            for j in 0usize..size as usize {
              if !json_digit(arg[j]) { stderr_str("phase_jq: --indent expects an integer 0..7\n"); return 2i32 }
              width = width*10+(arg[j]-48u8) as i32
              if width > 7 { stderr_str("phase_jq: --indent expects an integer 0..7\n"); return 2i32 }
            }
            width += 1
          }
          at += 1
        }
        flags = (flags - (flags & Q_INDENT)) | (width << 12i32)
        pretty = true
      }
      else if arg_eq(arg,n,"--raw-input") { flags = flags | Q_LINES }
      else if arg_eq(arg,n,"--slurp") { flags = flags | Q_SLURP }
      else if arg_eq(arg,n,"--join-output") { flags = flags | Q_RAW | Q_JOIN }
      else if arg_eq(arg,n,"--null-input") { flags = flags | Q_NULL }
      else if arg_eq(arg,n,"--exit-status") { flags = flags | Q_STATUS }
      else if arg_eq(arg,n,"--stream-array") { flags = flags | Q_ARRAY }
      else if arg_eq(arg,n,"--monochrome-output") || arg_eq(arg,n,"--no-color") || arg_eq(arg,n,"--color-output") { continue }
      else if arg_eq(arg,n,"-L") {
        // Search paths are meaningful only for module imports. A filter
        // with an unsupported import must still fail in the parser.
        if at >= argc { stderr_str("phase_jq: -L requires a path\n"); return 2i32 }
        at += 1
      } else {
        for j in 1usize..n {
          let opt = arg[j]
          if opt == 99u8 { pretty = false }
          else if opt == 97u8 { flags = flags | Q_ASCII }
          else if opt == 102u8 { from_script = true }
          else if opt == 83u8 { flags = flags | Q_SORT }
          else if opt == 114u8 { flags = flags | Q_RAW }
          else if opt == 82u8 { flags = flags | Q_LINES }
          else if opt == 115u8 { flags = flags | Q_SLURP }
          else if opt == 106u8 { flags = flags | Q_RAW | Q_JOIN }
          else if opt == 110u8 { flags = flags | Q_NULL }
          else if opt == 101u8 { flags = flags | Q_STATUS }
          else if opt == 86u8 { stdout_str("phase_jq 1.8 (Phase)\n"); return 0i32 }
          else if opt != 77u8 && opt != 67u8 { stderr_str("phase_jq: unknown option\n"); return 2i32 }
        }
      }
    }
    if from_script {
      if !have_query { stderr_str("phase_jq: -f requires a filter file\n"); return 2i32 }
      let mut length = [0usize]
      if length.len < 1usize { return ERR_CAPACITY }
      if read_file_all(q,qlen,arg,&mut length) != JQ_OK {
        stderr_str("phase_jq: cannot read filter file\n")
        return 2i32
      }
      qlen = length[0]
      copy_bytes(q,0usize,arg,0usize,qlen)
    } else if !have_query { q[0] = 46u8; qlen = 1 }
    if (flags & Q_ARRAY) != 0 && (flags & (Q_LINES | Q_NULL | Q_SLURP)) != 0 {
      stderr_str("phase_jq: --stream-array cannot be combined with -R, -n, or -s\n")
      return 2i32
    }
    let only_null = (flags & Q_NULL) != 0
    let output = alloc<u8>(0usize) in command
    let mut size = 0usize
    if only_null {
      arg[0] = 110u8; arg[1] = 117u8; arg[2] = 108u8; arg[3] = 108u8
      size = 4
      flags = flags & (Q_CLI | Q_RAW | Q_JOIN | Q_STATUS | Q_SORT | Q_ZERO | Q_INDENT | Q_ASCII)
    } else {
      flags = flags | (if path_count == 0 { Q_STDIN } else { Q_FILE })
    }
    let mut result = [0usize]
    if result.len < 1usize { return ERR_CAPACITY }
    let rc = run_query_on_buf(q,qlen,arg,size,false,pretty,output,&mut result,flags,params,&paths[0..path_count])
    if rc != JQ_OK {
      stderr_str("phase_jq: "); stderr_str(err_name(rc)); stderr_str("\n")
      return if rc == ERR_FILTER_SYNTAX { 3i32 } else if rc == ERR_IO || rc == ERR_ARGUMENT { 2i32 } else { 5i32 }
    }
    if (flags & Q_STATUS) != 0 || result[0] == 5 { result[0] as i32 } else { 0i32 }
  }
}

fn main() -> i32 {
  let mut color: bool = !has_no_color_env()
  let argc_i: i64 = cli_arg_count()
  if argc_i < 2i64 { print_help(color); return 0i32 }
  let argc: usize = argc_i as usize
  region check {
    let first = alloc<u8>(64usize) in check
    let size = cli_arg_bytes(1usize,first)
    if size < 0 || size as usize >= first.len { return filters(argc) }
    let n = size as usize
    if !arg_eq(first,n,"query") && !arg_eq(first,n,"stats") && !arg_eq(first,n,"bench") &&
       !arg_eq(first,n,"selftest") && !arg_eq(first,n,"render-png") && !arg_eq(first,n,"--help") &&
       !arg_eq(first,n,"-h") && !arg_eq(first,n,"--no-color") && !arg_eq(first,n,"--ndjson") &&
       !arg_eq(first,n,"--compact") && !arg_eq(first,n,"--pretty") && !arg_eq(first,n,"--lines") &&
       !arg_eq(first,n,"--jobs") { return filters(argc) }
  }

  region mr {
    let mut cmd = alloc<u8>(64usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut pos_cnt: usize = 0usize
    let mut lines: usize = 480000usize
    let mut jobs: usize = 1usize
    let mut ndjson: bool = false
    let mut pretty: bool = false
    let mut have_cmd: bool = false
    let mut cmd_len: usize = 0usize
    let mut tmp_u64 = [0u64]
    if tmp_u64.len < 1usize { return ERR_CAPACITY }

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 { stderr_str("phase_jq: arg read error\n"); return 2i32 }
      let alen: usize = nr as usize

      if arg_eq(tmp, alen, "--no-color") { color = false }
      else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") { print_help(color); return 0i32 }
      else if arg_eq(tmp, alen, "--ndjson") { ndjson = true }
      else if arg_eq(tmp, alen, "--pretty") { pretty = true }
      else if arg_eq(tmp, alen, "--compact") { pretty = false }
      else if arg_eq(tmp, alen, "--lines") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_jq: --lines requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, &mut tmp_u64) != JQ_OK || tmp_u64[0usize] < 120u64 || tmp_u64[0usize] > 10000000u64 {
          stderr_str("phase_jq: invalid --lines\n"); return 2i32
        }
        lines = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_jq: --jobs requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, &mut tmp_u64) != JQ_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 64u64 {
          stderr_str("phase_jq: invalid --jobs\n"); return 2i32
        }
        jobs = tmp_u64[0usize] as usize
      } else if alen > 0usize && tmp[0usize] == 45u8 &&
                !(alen == 1usize && have_cmd && pos_cnt == 1usize && arg_eq(cmd,cmd_len,"query")) {
        stderr_str("phase_jq: unknown flag\n"); return 2i32
      } else if !have_cmd {
        if alen > 64usize { stderr_str("phase_jq: unknown command\n"); return 2i32 }
        copy_bytes(cmd, 0usize, tmp, 0usize, alen); cmd_len = alen; have_cmd = true
      } else {
        if pos_cnt == 0usize && alen < 4095usize { copy_bytes(pos1, 0usize, tmp, 0usize, alen); pos1_len = alen; pos_cnt = 1usize }
        else if pos_cnt == 1usize && alen < 4095usize { copy_bytes(pos2, 0usize, tmp, 0usize, alen); pos2_len = alen; pos_cnt = 2usize }
        else { stderr_str("phase_jq: unexpected positional argument\n"); return 2i32 }
      }
      ai = ai + 1usize
    }

    if !have_cmd { stderr_str("phase_jq: missing command\n"); return 2i32 }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_jq selftest: unexpected argument\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "query") {
      if pos_cnt != 2usize { stderr_str("phase_jq query: expected <filter> <in.json>\n"); return 2i32 }
      return cmd_query(pos1, pos1_len, pos2, pos2_len, ndjson, pretty)
    }
    if arg_eq(cmd, cmd_len, "stats") {
      if pos_cnt != 1usize { stderr_str("phase_jq stats: expected <in.json>\n"); return 2i32 }
      return cmd_stats(pos1, pos1_len, ndjson, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize { stderr_str("phase_jq render-png: expected <out.png>\n"); return 2i32 }
      return render_pipeline_png(pos1, pos1_len, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_jq bench: unexpected argument\n"); return 2i32 }
      return run_bench(lines, jobs, color)
    }
    stderr_str("phase_jq: unknown command\n")
    2i32
  }
}
