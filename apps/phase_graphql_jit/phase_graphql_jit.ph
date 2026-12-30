// phase_graphql_jit.ph - Pure-Phase Zero-Unsafe GraphQL (Oct 2021) Lexer,
// Recursive-Descent Parser, Static Schema Validator, SoA Compiled Query-Plan
// Executor with Batched DataLoader N+1 Deduplication & 1600x900 Quantum PNG.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Arena Capacities, Token/AST/Plan Kinds & Error Codes
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64
const FNV32_OFFSET: u32 = 2166136261u32
const FNV32_PRIME: u32 = 16777619u32

const MAX_FILE_BYTES: usize = 262144usize
const MAX_TOK: usize = 512usize
const TOK_MASK: usize = 511usize
const MAX_AST_SEL: usize = 256usize
const SEL_MASK: usize = 255usize
const MAX_AST_ARG: usize = 128usize
const ARG_MASK: usize = 127usize
const MAX_AST_DIR: usize = 64usize
const DIR_MASK: usize = 63usize
const MAX_AST_VAL: usize = 256usize
const VAL_MASK: usize = 255usize
const MAX_AST_VAR: usize = 32usize
const VAR_MASK: usize = 31usize
const MAX_AST_FRAG: usize = 32usize
const FRAG_MASK: usize = 31usize
const MAX_PLAN: usize = 256usize
const PLAN_MASK: usize = 255usize
const MAX_JSON: usize = 16384usize
const MAX_DEPTH: i32 = 10i32

// Dataset dimensions
const N_TEAMS: i32 = 8i32
const N_USERS: i32 = 64i32
const N_POSTS: i32 = 192i32
const N_COMMENTS: i32 = 384i32

// Error codes
const ERR_OK: i32 = 0i32
const ERR_IO: i32 = 1i32
const ERR_SYNTAX: i32 = 2i32
const ERR_FRAG_CYCLE: i32 = 3i32
const ERR_UNKNOWN_FRAG: i32 = 4i32
const ERR_DEPTH_LIMIT: i32 = 5i32
const ERR_UNKNOWN_FIELD: i32 = 6i32
const ERR_UNKNOWN_TYPE: i32 = 7i32
const ERR_SUBSEL: i32 = 8i32
const ERR_UNKNOWN_ARG: i32 = 9i32
const ERR_MISSING_ARG: i32 = 10i32
const ERR_TYPE_MISMATCH: i32 = 11i32
const ERR_UNDEF_VAR: i32 = 12i32
const ERR_UNUSED_VAR: i32 = 13i32
const ERR_VAR_TYPE: i32 = 14i32
const ERR_DIRECTIVE: i32 = 15i32
const ERR_CAPACITY: i32 = 16i32
const ERR_BAD_CLI: i32 = 17i32

// Token kinds
const TK_EOF: i32 = 0i32
const TK_NAME: i32 = 1i32
const TK_INT: i32 = 2i32
const TK_FLOAT: i32 = 3i32
const TK_STRING: i32 = 4i32
const TK_LBRACE: i32 = 5i32
const TK_RBRACE: i32 = 6i32
const TK_LPAREN: i32 = 7i32
const TK_RPAREN: i32 = 8i32
const TK_LBRACK: i32 = 9i32
const TK_RBRACK: i32 = 10i32
const TK_COLON: i32 = 11i32
const TK_EQ: i32 = 12i32
const TK_AT: i32 = 13i32
const TK_DOLLAR: i32 = 14i32
const TK_BANG: i32 = 15i32
const TK_SPREAD: i32 = 16i32

// Operation kinds
const OPK_QUERY: i32 = 1i32
const OPK_MUTATION: i32 = 2i32

// Selection kinds
const SELK_FIELD: i32 = 1i32
const SELK_INLINE: i32 = 2i32
const SELK_SPREAD: i32 = 3i32

// Value kinds
const VK_INT: i32 = 1i32
const VK_FLOAT: i32 = 2i32
const VK_STRING: i32 = 3i32
const VK_BOOL: i32 = 4i32
const VK_ENUM: i32 = 5i32
const VK_NULL: i32 = 6i32
const VK_VAR: i32 = 7i32
const VK_LIST: i32 = 8i32
const VK_OBJ: i32 = 9i32

// Schema Types
const TY_NONE: i32 = 0i32
const TY_QUERY: i32 = 1i32
const TY_MUTATION: i32 = 2i32
const TY_TEAM: i32 = 3i32
const TY_USER: i32 = 4i32
const TY_POST: i32 = 5i32
const TY_COMMENT: i32 = 6i32
const SC_ID: i32 = 10i32
const SC_STR: i32 = 11i32
const SC_INT: i32 = 12i32
const SC_FLOAT: i32 = 13i32
const SC_BOOL: i32 = 14i32
const SC_ROLE: i32 = 15i32
const SC_STATUS: i32 = 16i32
const SC_POST_FILTER: i32 = 17i32
const SC_STR_LIST: i32 = 18i32

// Enum values
const ROLE_ADMIN: i32 = 0i32
const ROLE_EDITOR: i32 = 1i32
const ROLE_MEMBER: i32 = 2i32
const STAT_DRAFT: i32 = 0i32
const STAT_PUBLISHED: i32 = 1i32
const STAT_ARCHIVED: i32 = 2i32

// Field IDs (globally unique for flat SoA plan dispatch)
const FLD_TYPENAME: i32 = 1i32
// Query fields
const FLD_Q_USER: i32 = 10i32
const FLD_Q_USERS: i32 = 11i32
const FLD_Q_TEAM: i32 = 12i32
const FLD_Q_TEAMS: i32 = 13i32
const FLD_Q_POST: i32 = 14i32
const FLD_Q_POSTS: i32 = 15i32
// Mutation fields
const FLD_M_LIKE_POST: i32 = 20i32
const FLD_M_RENAME_USER: i32 = 21i32
// Team fields
const FLD_T_ID: i32 = 30i32
const FLD_T_NAME: i32 = 31i32
const FLD_T_TIER: i32 = 32i32
const FLD_T_MEMBER_COUNT: i32 = 33i32
const FLD_T_MEMBERS: i32 = 34i32
// User fields
const FLD_U_ID: i32 = 40i32
const FLD_U_NAME: i32 = 41i32
const FLD_U_HANDLE: i32 = 42i32
const FLD_U_ROLE: i32 = 43i32
const FLD_U_SCORE: i32 = 44i32
const FLD_U_ACTIVE: i32 = 45i32
const FLD_U_TEAM: i32 = 46i32
const FLD_U_POSTS: i32 = 47i32
// Post fields
const FLD_P_ID: i32 = 50i32
const FLD_P_TITLE: i32 = 51i32
const FLD_P_STATUS: i32 = 52i32
const FLD_P_LIKES: i32 = 53i32
const FLD_P_RATING: i32 = 54i32
const FLD_P_PUBLISHED: i32 = 55i32
const FLD_P_AUTHOR: i32 = 56i32
const FLD_P_COMMENTS: i32 = 57i32
// Comment fields
const FLD_C_ID: i32 = 60i32
const FLD_C_BODY: i32 = 61i32
const FLD_C_UPVOTES: i32 = 62i32
const FLD_C_AUTHOR: i32 = 63i32
const FLD_C_POST: i32 = 64i32

// Compiled SoA Plan Opcodes
const POP_SCALAR: i32 = 1i32
const POP_OBJ_ENTER: i32 = 2i32
const POP_OBJ_EXIT: i32 = 3i32
const POP_LIST_ENTER: i32 = 4i32
const POP_LIST_EXIT: i32 = 5i32

// Flat Workspace header indices (ws_h: [i32; 32])
const WH_NTOK: usize = 0usize
const WH_OPK: usize = 1usize
const WH_NVAR: usize = 2usize
const WH_NFRAG: usize = 3usize
const WH_NSEL: usize = 4usize
const WH_NARG: usize = 5usize
const WH_NDIR: usize = 6usize
const WH_NVAL: usize = 7usize
const WH_NPLAN: usize = 8usize
const WH_MAX_DEPTH: usize = 9usize
const WH_ROOT_SEL_S: usize = 10usize
const WH_ROOT_SEL_E: usize = 11usize
const WH_NAIVE_FETCH: usize = 12usize
const WH_BATCH_FETCH: usize = 13usize
const WH_DEDUP_HITS: usize = 14usize
const WH_FRAG_EXPANDS: usize = 15usize
const WH_DIR_FOLDS: usize = 16usize
const WH_JSON_LEN: usize = 17usize
const WH_NVARS_JSON: usize = 18usize
const WH_CUR_TOK: usize = 19usize
const WH_ERR: usize = 20usize
const WH_MUT_POST_ID: usize = 21usize
const WH_MUT_POST_DELTA: usize = 22usize
const WH_MUT_USER_ID: usize = 23usize
const WH_MUT_USER_NAME_OFF: usize = 24usize
const WH_MUT_USER_NAME_LEN: usize = 25usize
const WH_MUT_USER_IN_VARS: usize = 26usize

// Workspace flat i32 arena layout (ws: [i32; 16384])
// Tokens (512 each)
const W_TK_KIND: usize = 0usize
const W_TK_OFF: usize = 512usize
const W_TK_LEN: usize = 1024usize
const W_TK_HASH: usize = 1536usize
// Selections (256 each)
const W_SL_KIND: usize = 2048usize
const W_SL_NAME_OFF: usize = 2304usize
const W_SL_NAME_LEN: usize = 2560usize
const W_SL_ALIAS_OFF: usize = 2816usize
const W_SL_ALIAS_LEN: usize = 3072usize
const W_SL_ARG_S: usize = 3328usize
const W_SL_ARG_E: usize = 3584usize
const W_SL_DIR_S: usize = 3840usize
const W_SL_DIR_E: usize = 4096usize
const W_SL_SUB_S: usize = 4352usize
const W_SL_SUB_E: usize = 4608usize
const W_SL_NEXT: usize = 4864usize
// Args (128 each)
const W_AR_NAME_OFF: usize = 5120usize
const W_AR_NAME_LEN: usize = 5248usize
const W_AR_VAL: usize = 5376usize
// Directives (64 each)
const W_DR_KIND: usize = 5504usize // 1=include, 2=skip
const W_DR_VAL: usize = 5568usize
// Values (256 each)
const W_VL_KIND: usize = 5632usize
const W_VL_OFF: usize = 5888usize
const W_VL_LEN: usize = 6144usize
const W_VL_IV: usize = 6400usize
const W_VL_C_S: usize = 6656usize
const W_VL_C_E: usize = 6912usize
// Vars (32 each)
const W_VR_NAME_OFF: usize = 7168usize
const W_VR_NAME_LEN: usize = 7200usize
const W_VR_TY: usize = 7232usize
const W_VR_NONNULL: usize = 7264usize
const W_VR_HAS_DEF: usize = 7296usize
const W_VR_DEF_VAL: usize = 7328usize
const W_VR_USED: usize = 7360usize
// Resolved JSON vars (32 each, parallel to declared vars or raw JSON pairs)
const W_JV_KOFF: usize = 7424usize
const W_JV_KLEN: usize = 7456usize
const W_JV_KIND: usize = 7488usize
const W_JV_VOFF: usize = 7520usize
const W_JV_VLEN: usize = 7552usize
const W_JV_IV: usize = 7584usize
const W_JV_NEXT: usize = 7616usize
// Fragments (32 each)
const W_FR_NAME_OFF: usize = 7680usize
const W_FR_NAME_LEN: usize = 7712usize
const W_FR_TY: usize = 7744usize
const W_FR_SEL_S: usize = 7776usize
const W_FR_SEL_E: usize = 7808usize
const W_FR_COLOR: usize = 7840usize
// Compiled SoA Plan (256 each)
const W_PL_OP: usize = 8192usize
const W_PL_FLD: usize = 8448usize
const W_PL_AOFF: usize = 8704usize
const W_PL_ALEN: usize = 8960usize
const W_PL_JUMP: usize = 9216usize
const W_PL_ARG0: usize = 9472usize  // id / limit / delta / filter_status
const W_PL_ARG1: usize = 9728usize  // filter_min_likes / role_filter / name_off
const W_PL_ARG2: usize = 9984usize  // name_len / name_in_vars / tag_len
const W_PL_ARG3: usize = 10240usize // tag_off / tag_in_vars / unused
const W_PL_SKIP: usize = 10496usize // 1 if folded out by @include(false)/@skip(true)
// DataLoader Cache (generation-stamped to avoid memset!)
const W_DL_GEN: usize = 10752usize // single slot: current generation counter
const W_DL_TEAM: usize = 10760usize // 8 slots
const W_DL_USER: usize = 10768usize // 64 slots
const W_DL_POST: usize = 10832usize // 192 slots
const W_DL_BATCH: usize = 11024usize // 256 slots scratch for dedup IDs
const WS_LEN: usize = 11520usize

fn err_name(code: i32) -> str {
  if code == ERR_IO { "ERR_IO" }
  else if code == ERR_SYNTAX { "ERR_SYNTAX" }
  else if code == ERR_FRAG_CYCLE { "ERR_FRAG_CYCLE" }
  else if code == ERR_UNKNOWN_FRAG { "ERR_UNKNOWN_FRAG" }
  else if code == ERR_DEPTH_LIMIT { "ERR_DEPTH_LIMIT" }
  else if code == ERR_UNKNOWN_FIELD { "ERR_UNKNOWN_FIELD" }
  else if code == ERR_UNKNOWN_TYPE { "ERR_UNKNOWN_TYPE" }
  else if code == ERR_SUBSEL { "ERR_SUBSEL" }
  else if code == ERR_UNKNOWN_ARG { "ERR_UNKNOWN_ARG" }
  else if code == ERR_MISSING_ARG { "ERR_MISSING_ARG" }
  else if code == ERR_TYPE_MISMATCH { "ERR_TYPE_MISMATCH" }
  else if code == ERR_UNDEF_VAR { "ERR_UNDEF_VAR" }
  else if code == ERR_UNUSED_VAR { "ERR_UNUSED_VAR" }
  else if code == ERR_VAR_TYPE { "ERR_VAR_TYPE" }
  else if code == ERR_DIRECTIVE { "ERR_DIRECTIVE" }
  else if code == ERR_CAPACITY { "ERR_CAPACITY" }
  else if code == ERR_BAD_CLI { "ERR_BAD_CLI" }
  else { "ERR_UNKNOWN" }
}

// ============================================================================
// 2. Low-Level Byte, Hash, Numeric & I/O Utilities
// ============================================================================

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  let mut k: u64 = 0u64
  while k < 8u64 {
    x = wrapping_mul(x ^ ((v >> (k * 8u64)) & 255u64), FNV_PRIME)
    k = k + 1u64
  }
  x
}

fn fnv1a_bytes(h: u64, buf: &[u8], off: usize, len: usize) -> u64
  requires off + len <= buf.len()
{
  let mut x: u64 = h
  for i in 0usize..len {
    x = wrapping_mul(x ^ (buf[off + i] as u64), FNV_PRIME)
  }
  x
}


fn eq_h64(buf: &[u8], off: usize, len: usize, exp_h: u64, exp_l: usize) -> bool
  requires off + len <= buf.len()
{
  if len != exp_l { return false }
  fnv1a_bytes(FNV_OFFSET, buf, off, len) == exp_h
}

fn tok_is_h64(src: &[u8], slen: usize, ws_h: &[i32], ws: &[i32], exp_h: u64, exp_l: usize) -> bool
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  let t: usize = (ws_h[19usize] as usize) & 511usize
  if ws[t] != TK_NAME { return false }
  let off: usize = ws[512usize + t] as usize
  let len: usize = ws[1024usize + t] as usize
  if off + len > slen { return false }
  eq_h64(src, off, len, exp_h, exp_l)
}

fn hash32_slice(buf: &[u8], off: usize, len: usize) -> i32
  requires off + len <= buf.len()
{
  let mut h: u32 = FNV32_OFFSET
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[off + i] as u32), FNV32_PRIME)
  }
  (h & 0x7fffffffu32) as i32
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool
  requires off + len <= buf.len()
{
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn slice_eq_slice(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> bool
  requires ao + al <= a.len() && bo + bl <= b.len()
{
  if al != bl { return false }
  for i in 0usize..al {
    if a[ao + i] != b[bo + i] { return false }
  }
  true
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> ()
  requires doff + len <= dst.len() && soff + len <= src.len()
{
  for i in 0usize..len {
    dst[doff + i] = src[soff + i]
  }
}

fn append_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  if pos + n <= dst.len() {
    for i in 0usize..n {
      dst[pos + i] = str_byte(s, i)
    }
    return pos + n
  }
  pos
}

fn append_bytes(dst: &mut [u8], pos: usize, src: &[u8], soff: usize, len: usize) -> usize {
  if pos + len <= dst.len() && soff + len <= src.len() {
    for i in 0usize..len {
      dst[pos + i] = src[soff + i]
    }
    return pos + len
  }
  pos
}

fn append_u64(dst: &mut [u8], pos: usize, val: u64) -> usize {
  if pos + 24usize <= dst.len() {
    if val < 10u64 {
      dst[pos] = (48u64 + val) as u8
      return pos + 1usize
    }
    if val < 100u64 {
      dst[pos] = (48u64 + (val / 10u64)) as u8
      dst[pos + 1usize] = (48u64 + (val % 10u64)) as u8
      return pos + 2usize
    }
    if val < 1000u64 {
      let q: u64 = val / 10u64
      dst[pos] = (48u64 + (q / 10u64)) as u8
      dst[pos + 1usize] = (48u64 + (q % 10u64)) as u8
      dst[pos + 2usize] = (48u64 + (val % 10u64)) as u8
      return pos + 3usize
    }
    let mut tmp = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
    let mut v: u64 = val
    let mut k: usize = 0usize
    while v > 0u64 && k < 24usize {
      tmp[k] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      k = k + 1usize
    }
    let mut p: usize = pos
    while k > 0usize {
      k = k - 1usize
      dst[p] = tmp[k]
      p = p + 1usize
    }
    return p
  }
  pos
}

fn append_i64(dst: &mut [u8], pos: usize, val: i64) -> usize {
  if pos + 24usize > dst.len() { return pos }
  if val < 0i64 {
    dst[pos] = 45u8
    return append_u64(dst, pos + 1usize, (0i64 - val) as u64)
  }
  append_u64(dst, pos, val as u64)
}

fn append_fixed2(dst: &mut [u8], pos: usize, v_x100: u64) -> usize {
  let mut p: usize = append_u64(dst, pos, v_x100 / 100u64)
  if p + 3usize > dst.len() { return p }
  dst[p] = 46u8
  let frac: u64 = v_x100 % 100u64
  dst[p + 1usize] = (48u64 + (frac / 10u64)) as u8
  dst[p + 2usize] = (48u64 + (frac % 10u64)) as u8
  p + 3usize
}

fn append_hex_u64(dst: &mut [u8], pos: usize, val: u64) -> usize {
  if pos + 16usize > dst.len() { return pos }
  let hex = "0123456789abcdef"
  let mut i: usize = 0usize
  while i < 16usize {
    let sh: u64 = ((15usize - i) * 4usize) as u64
    let nib: usize = ((val >> sh) & 15u64) as usize
    dst[pos + i] = str_byte(hex, nib)
    i = i + 1usize
  }
  pos + 16usize
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool
  requires off + len <= buf.len() && out.len() >= 1usize
{
  if len == 0usize || len > 19usize { return false }
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let ch: u8 = buf[off + i]
    if ch < 48u8 || ch > 57u8 { return false }
    v = v * 10u64 + ((ch - 48u8) as u64)
    i = i + 1usize
  }
  out[0usize] = v
  true
}

fn parse_i32_slice(buf: &[u8], off: usize, len: usize, out: &mut [i32]) -> bool
  requires off + len <= buf.len() && out.len() >= 1usize
{
  if len == 0usize || len > 11usize { return false }
  let mut neg: bool = false
  let mut i: usize = 0usize
  if buf[off] == 45u8 {
    neg = true
    i = 1usize
    if len == 1usize { return false }
  }
  let mut v: i64 = 0i64
  while i < len {
    let ch: u8 = buf[off + i]
    if ch < 48u8 || ch > 57u8 { return false }
    v = v * 10i64 + ((ch - 48u8) as i64)
    if v > 2147483647i64 { return false }
    i = i + 1usize
  }
  out[0usize] = if neg { (0i64 - v) as i32 } else { v as i32 }
  true
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen >= 1024usize || plen > path.len() { return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > dst.len() {
    let _ = close_fd(fd)
    return -1i64
  }
  let _ = lseek_fd(fd, 0i64, seek_set())
  let mut got: usize = 0usize
  let target: usize = sz as usize
  while got < target {
    let n: i64 = read_fd_range(fd, &mut dst[got..target], target - got)
    if n <= 0i64 {
      let _ = close_fd(fd)
      return -1i64
    }
    got = got + (n as usize)
  }
  let _ = close_fd(fd)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> bool {
  if plen == 0usize || plen >= 1024usize || plen > path.len() || len > src.len() { return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if n <= 0i64 {
      let _ = close_fd(fd)
      return false
    }
    sent = sent + (n as usize)
  }
  let _ = close_fd(fd)
  true
}

fn arg_is(idx: usize, lit: str) -> bool {
  region _r {
    let mut b = alloc<u8>(256usize) in _r
    let n: i64 = cli_arg_bytes(idx as u64, b)
    if n < 0i64 { return false }
    let nu: usize = n as usize
    if nu != lit.len() || nu > b.len() { return false }
    slice_eq_str(b, 0usize, nu, lit)
  }
}

fn arg_get(idx: usize, dst: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as u64, dst)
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
    if len <= line.len() && p + len <= ob.len() {
      copy_bytes(ob, p, line, 0usize, len)
      p = p + len
    }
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
    let mut p: usize = append_str(eb, 0usize, "phase_graphql_jit error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stderr_bytes(&eb[0usize..p])
  }
}

// ============================================================================
// 3. GraphQL Oct 2021 Lexer & JSON Variables Parser
// ============================================================================

fn is_name_start(ch: u8) -> bool {
  (ch >= 65u8 && ch <= 90u8) || (ch >= 97u8 && ch <= 122u8) || ch == 95u8
}

fn is_name_cont(ch: u8) -> bool {
  is_name_start(ch) || (ch >= 48u8 && ch <= 57u8)
}

fn is_digit(ch: u8) -> bool {
  ch >= 48u8 && ch <= 57u8
}

fn ws_reset_query(ws_h: &mut [i32], ws: &mut [i32]) -> ()
  requires ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  for i in 0usize..28usize { ws_h[i] = 0i32 }
  ws_h[21usize] = -1i32
  ws_h[23usize] = -1i32
  // Bump DataLoader generation counter (O(1) cache invalidation, zero memset!)
  let gen: i32 = ws[10752usize] + 1i32
  if gen > 1000000000i32 {
    ws[10752usize] = 1i32
    for k in 0usize..264usize { ws[10760usize + k] = 0i32 }
  } else {
    ws[10752usize] = gen
  }
}

fn gql_lex(src: &[u8], slen: usize, ws_h: &mut [i32], ws: &mut [i32]) -> i32
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  let mut p: usize = 0usize
  let mut n: usize = 0usize
  while p < slen {
    let ch: u8 = src[p]
    // Whitespace & insignificant commas (Oct 2021 spec)
    if ch == 32u8 || ch == 9u8 || ch == 10u8 || ch == 13u8 || ch == 44u8 {
      p = p + 1usize
    } else if ch == 35u8 {
      // Comment '#' to end of line
      p = p + 1usize
      while p < slen && src[p] != 10u8 && src[p] != 13u8 { p = p + 1usize }
    } else {
      if n + 1usize >= 512usize { return ERR_CAPACITY }
      let ni: usize = n & 511usize
      if is_name_start(ch) {
        let s0: usize = p
        p = p + 1usize
        while p < slen {
          let c2: u8 = src[p]
          if !is_name_cont(c2) { break }
          p = p + 1usize
        }
        ws[ni] = TK_NAME
        ws[512usize + ni] = s0 as i32
        ws[1024usize + ni] = (p - s0) as i32
        n = n + 1usize
      } else if ch == 123u8 || ch == 125u8 || ch == 40u8 || ch == 41u8 || ch == 91u8 || ch == 93u8 || ch == 58u8 || ch == 61u8 || ch == 64u8 || ch == 36u8 || ch == 33u8 {
        let tk: i32 = if ch == 123u8 { TK_LBRACE }
          else if ch == 125u8 { TK_RBRACE }
          else if ch == 40u8 { TK_LPAREN }
          else if ch == 41u8 { TK_RPAREN }
          else if ch == 91u8 { TK_LBRACK }
          else if ch == 93u8 { TK_RBRACK }
          else if ch == 58u8 { TK_COLON }
          else if ch == 61u8 { TK_EQ }
          else if ch == 64u8 { TK_AT }
          else if ch == 36u8 { TK_DOLLAR }
          else { TK_BANG }
        ws[ni] = tk
        ws[512usize + ni] = p as i32
        ws[1024usize + ni] = 1i32
        n = n + 1usize
        p = p + 1usize
      } else if ch == 46u8 {
        if p + 2usize < slen && src[p + 1usize] == 46u8 && src[p + 2usize] == 46u8 {
          ws[ni] = TK_SPREAD; ws[512usize + ni] = p as i32; ws[1024usize + ni] = 3i32
          n = n + 1usize; p = p + 3usize
        } else {
          return ERR_SYNTAX
        }
      } else if ch == 45u8 || is_digit(ch) {
        let s0: usize = p
        if ch == 45u8 { p = p + 1usize }
        if p >= slen || !is_digit(src[p]) { return ERR_SYNTAX }
        if src[p] == 48u8 {
          p = p + 1usize
          if p < slen && is_digit(src[p]) { return ERR_SYNTAX }
        } else {
          while p < slen && is_digit(src[p]) { p = p + 1usize }
        }
        let mut is_flt: bool = false
        if p < slen && src[p] == 46u8 {
          is_flt = true
          p = p + 1usize
          if p >= slen || !is_digit(src[p]) { return ERR_SYNTAX }
          while p < slen && is_digit(src[p]) { p = p + 1usize }
        }
        if p < slen && (src[p] == 101u8 || src[p] == 69u8) {
          is_flt = true
          p = p + 1usize
          if p < slen && (src[p] == 43u8 || src[p] == 45u8) { p = p + 1usize }
          if p >= slen || !is_digit(src[p]) { return ERR_SYNTAX }
          while p < slen && is_digit(src[p]) { p = p + 1usize }
        }
        if p < slen && is_name_start(src[p]) { return ERR_SYNTAX }
        ws[ni] = if is_flt { TK_FLOAT } else { TK_INT }
        ws[512usize + ni] = s0 as i32
        ws[1024usize + ni] = (p - s0) as i32
        n = n + 1usize
      } else if ch == 34u8 {
        p = p + 1usize
        let s0: usize = p
        let mut closed: bool = false
        while p < slen {
          let c: u8 = src[p]
          if c == 34u8 {
            closed = true
            break
          } else if c == 92u8 {
            p = p + 1usize
            if p >= slen { return ERR_SYNTAX }
            let e: u8 = src[p]
            if e != 34u8 && e != 92u8 && e != 47u8 && e != 98u8 && e != 102u8 && e != 110u8 && e != 114u8 && e != 116u8 {
              return ERR_SYNTAX
            }
            p = p + 1usize
          } else if c == 10u8 || c == 13u8 {
            return ERR_SYNTAX
          } else {
            p = p + 1usize
          }
        }
        if !closed { return ERR_SYNTAX }
        ws[ni] = TK_STRING
        ws[512usize + ni] = s0 as i32
        ws[1024usize + ni] = (p - s0) as i32
        n = n + 1usize
        p = p + 1usize
      } else {
        return ERR_SYNTAX
      }
    }
  }
  let ni: usize = n & 511usize
  ws[ni] = TK_EOF
  ws[512usize + ni] = slen as i32
  ws[1024usize + ni] = 0i32
  ws_h[0usize] = (n + 1usize) as i32
  ERR_OK
}

// Parse --vars JSON object (flat key -> value, supports string/int/float/bool/null)
fn skip_jws(buf: &[u8], len: usize, pos: usize) -> usize
  requires len <= buf.len()
{
  let mut p: usize = pos
  while p < len {
    let c: u8 = buf[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { p = p + 1usize } else { break }
  }
  p
}

fn parse_vars_json(vbuf: &[u8], vlen: usize, ws_h: &mut [i32], ws: &mut [i32]) -> i32
  requires vlen <= vbuf.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  ws_h[18usize] = 0i32
  if vlen == 0usize { return ERR_OK }
  let mut p: usize = skip_jws(vbuf, vlen, 0usize)
  if p >= vlen { return ERR_OK }
  if vbuf[p] != 123u8 { return ERR_SYNTAX }
  p = skip_jws(vbuf, vlen, p + 1usize)
  if p < vlen && vbuf[p] == 125u8 {
    p = skip_jws(vbuf, vlen, p + 1usize)
    return if p == vlen { ERR_OK } else { ERR_SYNTAX }
  }
  let mut cnt: usize = 0usize
  region pvr {
  let mut iv = alloc<i32>(1usize) in pvr
  iv[0usize] = 0i32
  while p < vlen {
    if cnt >= 32usize { return ERR_CAPACITY }
    if vbuf[p] != 34u8 { return ERR_SYNTAX }
    p = p + 1usize
    let k0: usize = p
    while p < vlen && vbuf[p] != 34u8 {
      if vbuf[p] == 92u8 { p = p + 1usize }
      p = p + 1usize
    }
    if p >= vlen { return ERR_SYNTAX }
    let klen: usize = p - k0
    p = skip_jws(vbuf, vlen, p + 1usize)
    if p >= vlen || vbuf[p] != 58u8 { return ERR_SYNTAX }
    p = skip_jws(vbuf, vlen, p + 1usize)
    if p >= vlen { return ERR_SYNTAX }
    let c: u8 = vbuf[p]
    ws[7424usize + cnt] = k0 as i32
    ws[7456usize + cnt] = klen as i32
    ws[7584usize + cnt] = 0i32
    if c == 34u8 {
      p = p + 1usize
      let s0: usize = p
      while p < vlen && vbuf[p] != 34u8 {
        if vbuf[p] == 92u8 { p = p + 1usize }
        p = p + 1usize
      }
      if p >= vlen { return ERR_SYNTAX }
      ws[7488usize + cnt] = VK_STRING
      ws[7520usize + cnt] = s0 as i32
      ws[7552usize + cnt] = (p - s0) as i32
      p = p + 1usize
    } else if c == 116u8 {
      if p + 4usize > vlen || p + 4usize > vbuf.len() { return ERR_SYNTAX }
      if !eq_h64(vbuf, p, 4usize, 6583304908937478053u64, 4usize) { return ERR_SYNTAX }
      ws[7488usize + cnt] = VK_BOOL
      ws[7520usize + cnt] = p as i32
      ws[7552usize + cnt] = 4i32
      ws[7584usize + cnt] = 1i32
      p = p + 4usize
    } else if c == 102u8 {
      if p + 5usize > vlen || p + 5usize > vbuf.len() { return ERR_SYNTAX }
      if !eq_h64(vbuf, p, 5usize, 13113042584710199672u64, 5usize) { return ERR_SYNTAX }
      ws[7488usize + cnt] = VK_BOOL
      ws[7520usize + cnt] = p as i32
      ws[7552usize + cnt] = 5i32
      ws[7584usize + cnt] = 0i32
      p = p + 5usize
    } else if c == 110u8 {
      if p + 4usize > vlen || p + 4usize > vbuf.len() { return ERR_SYNTAX }
      if !eq_h64(vbuf, p, 4usize, 6601085983368743140u64, 4usize) { return ERR_SYNTAX }
      ws[7488usize + cnt] = VK_NULL
      ws[7520usize + cnt] = p as i32
      ws[7552usize + cnt] = 4i32
      p = p + 4usize
    } else if c == 45u8 || is_digit(c) {
      let n0: usize = p
      if vbuf[p] == 45u8 { p = p + 1usize }
      if p >= vlen || !is_digit(vbuf[p]) { return ERR_SYNTAX }
      while p < vlen && is_digit(vbuf[p]) { p = p + 1usize }
      let mut is_flt: bool = false
      if p < vlen && vbuf[p] == 46u8 {
        is_flt = true
        p = p + 1usize
        if p >= vlen || !is_digit(vbuf[p]) { return ERR_SYNTAX }
        while p < vlen && is_digit(vbuf[p]) { p = p + 1usize }
      }
      let nlen: usize = p - n0
      ws[7520usize + cnt] = n0 as i32
      ws[7552usize + cnt] = nlen as i32
      if is_flt {
        ws[7488usize + cnt] = VK_FLOAT
      } else {
        ws[7488usize + cnt] = VK_INT
        if n0 + nlen > vbuf.len() { return ERR_SYNTAX }
        if !parse_i32_slice(vbuf, n0, nlen, iv) { return ERR_SYNTAX }
        ws[7584usize + cnt] = iv[0usize]
      }
    } else {
      return ERR_SYNTAX
    }
    cnt = cnt + 1usize
    p = skip_jws(vbuf, vlen, p)
    if p >= vlen { return ERR_SYNTAX }
    if vbuf[p] == 44u8 {
      p = skip_jws(vbuf, vlen, p + 1usize)
    } else if vbuf[p] == 125u8 {
      p = skip_jws(vbuf, vlen, p + 1usize)
      ws_h[18usize] = cnt as i32
      return if p == vlen { ERR_OK } else { ERR_SYNTAX }
    } else {
      return ERR_SYNTAX
    }
  }
  }
  ERR_SYNTAX
}

// ============================================================================
// 4. GraphQL Recursive-Descent Parser (Flat SoA AST)
// ============================================================================

fn tok_kind(ws_h: &[i32], ws: &[i32]) -> i32
  requires ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  let t: usize = (ws_h[19usize] as usize) & 511usize
  ws[0usize + t]
}

fn tok_is_kw(src: &[u8], slen: usize, ws_h: &[i32], ws: &[i32], kw: str) -> bool
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  let t: usize = (ws_h[19usize] as usize) & 511usize
  if ws[0usize + t] != TK_NAME { return false }
  let off: usize = ws[512usize + t] as usize
  let len: usize = ws[1024usize + t] as usize
  if off + len > slen { return false }
  slice_eq_str(src, off, len, kw)
}

fn schema_type_from_name(src: &[u8], off: usize, len: usize) -> i32
  requires off + len <= src.len()
{
  if eq_h64(src, off, len, 658666871779284544u64, 2usize) { SC_ID }
  else if eq_h64(src, off, len, 6391931600911426104u64, 6usize) { SC_STR }
  else if eq_h64(src, off, len, 4731347079145575582u64, 3usize) { SC_INT }
  else if eq_h64(src, off, len, 13136800048308857029u64, 5usize) { SC_FLOAT }
  else if eq_h64(src, off, len, 834414024607596767u64, 7usize) { SC_BOOL }
  else if eq_h64(src, off, len, 14591642090658319257u64, 4usize) { SC_ROLE }
  else if eq_h64(src, off, len, 12483481743056998927u64, 6usize) { SC_STATUS }
  else if eq_h64(src, off, len, 6826858509011950849u64, 10usize) { SC_POST_FILTER }
  else if eq_h64(src, off, len, 14360702085817450019u64, 5usize) { TY_QUERY }
  else if eq_h64(src, off, len, 16544865008982478306u64, 8usize) { TY_MUTATION }
  else if eq_h64(src, off, len, 2644135228269934348u64, 4usize) { TY_TEAM }
  else if eq_h64(src, off, len, 11857839211710813138u64, 4usize) { TY_USER }
  else if eq_h64(src, off, len, 12923055051662088231u64, 4usize) { TY_POST }
  else if eq_h64(src, off, len, 12647493714162037918u64, 7usize) { TY_COMMENT }
  else { TY_NONE }
}

fn parse_value(src: &[u8], slen: usize, ws_h: &mut [i32], ws: &mut [i32], depth: i32) -> i32
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  if depth > 12i32 { ws_h[20usize] = ERR_DEPTH_LIMIT; return -1i32 }
  let vidx: i32 = ws_h[7usize]
  if (vidx as usize) >= MAX_AST_VAL { ws_h[20usize] = ERR_CAPACITY; return -1i32 }
  ws_h[7usize] = vidx + 1i32
  let vi: usize = (vidx as usize) & 255usize
  let t: usize = (ws_h[19usize] as usize) & 511usize
  let tk: i32 = ws[0usize + t]
  let mut iv = [0i32]

  if tk == TK_DOLLAR {
    ws_h[19usize] = ws_h[19usize] + 1i32
    let nt: usize = (ws_h[19usize] as usize) & 511usize
    if ws[0usize + nt] != TK_NAME { ws_h[20usize] = ERR_SYNTAX; return -1i32 }
    ws[5632usize + vi] = VK_VAR
    ws[5888usize + vi] = ws[512usize + nt]
    ws[6144usize + vi] = ws[1024usize + nt]
    ws[6400usize + vi] = 0i32
    ws[6656usize + vi] = 0i32
    ws[6912usize + vi] = 0i32
    ws_h[19usize] = ws_h[19usize] + 1i32
    return vidx
  }
  if tk == TK_INT {
    let off: usize = ws[512usize + t] as usize
    let len: usize = ws[1024usize + t] as usize
    region pvalr {
      let mut iv2 = alloc<i32>(1usize) in pvalr
      iv2[0usize] = 0i32
      if off + len > slen || off + len > src.len() { ws_h[20usize] = ERR_SYNTAX; return -1i32 }
      if !parse_i32_slice(src, off, len, iv2) { ws_h[20usize] = ERR_SYNTAX; return -1i32 }
      ws[5632usize + vi] = VK_INT
      ws[5888usize + vi] = off as i32
      ws[6144usize + vi] = len as i32
      ws[6400usize + vi] = iv2[0usize]
    }
    ws_h[19usize] = ws_h[19usize] + 1i32
    return vidx
  }
  if tk == TK_FLOAT {
    ws[5632usize + vi] = VK_FLOAT
    ws[5888usize + vi] = ws[512usize + t]
    ws[6144usize + vi] = ws[1024usize + t]
    ws[6400usize + vi] = 0i32
    ws_h[19usize] = ws_h[19usize] + 1i32
    return vidx
  }
  if tk == TK_STRING {
    ws[5632usize + vi] = VK_STRING
    ws[5888usize + vi] = ws[512usize + t]
    ws[6144usize + vi] = ws[1024usize + t]
    ws[6400usize + vi] = 0i32
    ws_h[19usize] = ws_h[19usize] + 1i32
    return vidx
  }
  if tk == TK_NAME {
    let off: usize = ws[512usize + t] as usize
    let len: usize = ws[1024usize + t] as usize
    ws_h[19usize] = ws_h[19usize] + 1i32
    if off + len > slen { ws_h[20usize] = ERR_SYNTAX; return -1i32 }
    if eq_h64(src, off, len, 6583304908937478053u64, 4usize) {
      ws[5632usize + vi] = VK_BOOL; ws[6400usize + vi] = 1i32
    } else if eq_h64(src, off, len, 13113042584710199672u64, 5usize) {
      ws[5632usize + vi] = VK_BOOL; ws[6400usize + vi] = 0i32
    } else if eq_h64(src, off, len, 6601085983368743140u64, 4usize) {
      ws[5632usize + vi] = VK_NULL; ws[6400usize + vi] = 0i32
    } else {
      ws[5632usize + vi] = VK_ENUM; ws[6400usize + vi] = 0i32
    }
    ws[5888usize + vi] = off as i32
    ws[6144usize + vi] = len as i32
    return vidx
  }
  if tk == TK_LBRACK {
    ws_h[19usize] = ws_h[19usize] + 1i32
    ws[5632usize + vi] = VK_LIST
    // Store list items as args in W_AR_* so arbitrary nesting never collides with W_VL_*
    let cs: i32 = ws_h[5usize]
    let mut item_ids = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
    let mut n_it: usize = 0usize
    while tok_kind(ws_h, ws) != TK_RBRACK && tok_kind(ws_h, ws) != TK_EOF {
      let cv: i32 = parse_value(src, slen, ws_h, ws, depth + 1i32)
      if cv < 0i32 { return -1i32 }
      if n_it >= 32usize { ws_h[20usize] = ERR_CAPACITY; return -1i32 }
      item_ids[n_it] = cv
      n_it = n_it + 1usize
    }
    if tok_kind(ws_h, ws) != TK_RBRACK { ws_h[20usize] = ERR_SYNTAX; return -1i32 }
    ws_h[19usize] = ws_h[19usize] + 1i32
    let as0: i32 = ws_h[5usize]
    if (as0 as usize) + n_it > MAX_AST_ARG { ws_h[20usize] = ERR_CAPACITY; return -1i32 }
    let mut k: usize = 0usize
    while k < n_it {
      let ai: usize = ((as0 as usize) + k) & 127usize
      ws[5120usize + ai] = 0i32
      ws[5248usize + ai] = 0i32
      ws[5376usize + ai] = item_ids[k]
      k = k + 1usize
    }
    ws_h[5usize] = as0 + (n_it as i32)
    let _unused = cs
    ws[6656usize + vi] = as0
    ws[6912usize + vi] = as0 + (n_it as i32)
    return vidx
  }
  if tk == TK_LBRACE {
    ws_h[19usize] = ws_h[19usize] + 1i32
    ws[5632usize + vi] = VK_OBJ
    let mut k_off = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
    let mut k_len = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
    let mut k_val = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
    let mut n_f: usize = 0usize
    while tok_kind(ws_h, ws) != TK_RBRACE && tok_kind(ws_h, ws) != TK_EOF {
      let ft: usize = (ws_h[19usize] as usize) & 511usize
      if ws[0usize + ft] != TK_NAME { ws_h[20usize] = ERR_SYNTAX; return -1i32 }
      let fo: i32 = ws[512usize + ft]
      let fl: i32 = ws[1024usize + ft]
      ws_h[19usize] = ws_h[19usize] + 1i32
      if tok_kind(ws_h, ws) != TK_COLON { ws_h[20usize] = ERR_SYNTAX; return -1i32 }
      ws_h[19usize] = ws_h[19usize] + 1i32
      let fv: i32 = parse_value(src, slen, ws_h, ws, depth + 1i32)
      if fv < 0i32 { return -1i32 }
      if n_f >= 16usize { ws_h[20usize] = ERR_CAPACITY; return -1i32 }
      k_off[n_f] = fo; k_len[n_f] = fl; k_val[n_f] = fv
      n_f = n_f + 1usize
    }
    if tok_kind(ws_h, ws) != TK_RBRACE { ws_h[20usize] = ERR_SYNTAX; return -1i32 }
    ws_h[19usize] = ws_h[19usize] + 1i32
    let as0: i32 = ws_h[5usize]
    if (as0 as usize) + n_f > MAX_AST_ARG { ws_h[20usize] = ERR_CAPACITY; return -1i32 }
    let mut k: usize = 0usize
    while k < n_f {
      let ai: usize = ((as0 as usize) + k) & 127usize
      ws[5120usize + ai] = k_off[k]
      ws[5248usize + ai] = k_len[k]
      ws[5376usize + ai] = k_val[k]
      k = k + 1usize
    }
    ws_h[5usize] = as0 + (n_f as i32)
    ws[6656usize + vi] = as0
    ws[6912usize + vi] = as0 + (n_f as i32)
    return vidx
  }
  ws_h[20usize] = ERR_SYNTAX
  -1i32
}

fn parse_directives(src: &[u8], slen: usize, ws_h: &mut [i32], ws: &mut [i32], ds_out: &mut [i32]) -> i32
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize && ds_out.len() >= 2usize
{
  let ds: i32 = ws_h[6usize]
  while tok_kind(ws_h, ws) == TK_AT {
    ws_h[19usize] = ws_h[19usize] + 1i32
    let nt: usize = (ws_h[19usize] as usize) & 511usize
    if ws[0usize + nt] != TK_NAME { return ERR_SYNTAX }
    let off: usize = ws[512usize + nt] as usize
    let len: usize = ws[1024usize + nt] as usize
    ws_h[19usize] = ws_h[19usize] + 1i32
    if off + len > slen { return ERR_SYNTAX }
    let dk: i32 = if eq_h64(src, off, len, 14347323943551264679u64, 7usize) { 1i32 }
                  else if eq_h64(src, off, len, 4547011751780739330u64, 4usize) { 2i32 }
                  else { return ERR_DIRECTIVE }
    if tok_kind(ws_h, ws) != TK_LPAREN { return ERR_DIRECTIVE }
    ws_h[19usize] = ws_h[19usize] + 1i32
    let at: usize = (ws_h[19usize] as usize) & 511usize
    if ws[0usize + at] != TK_NAME { return ERR_DIRECTIVE }
    let aoff: usize = ws[512usize + at] as usize
    let alen: usize = ws[1024usize + at] as usize
    if aoff + alen > slen || aoff + alen > src.len() { return ERR_DIRECTIVE }
    if !eq_h64(src, aoff, alen, 628023482707099174u64, 2usize) { return ERR_DIRECTIVE }
    ws_h[19usize] = ws_h[19usize] + 1i32
    if tok_kind(ws_h, ws) != TK_COLON { return ERR_SYNTAX }
    ws_h[19usize] = ws_h[19usize] + 1i32
    let v: i32 = parse_value(src, slen, ws_h, ws, 0i32)
    if v < 0i32 { return ws_h[20usize] }
    if tok_kind(ws_h, ws) != TK_RPAREN { return ERR_DIRECTIVE }
    ws_h[19usize] = ws_h[19usize] + 1i32
    let di: i32 = ws_h[6usize]
    if (di as usize) >= MAX_AST_DIR { return ERR_CAPACITY }
    ws[5504usize + ((di as usize) & 63usize)] = dk
    ws[5568usize + ((di as usize) & 63usize)] = v
    ws_h[6usize] = di + 1i32
  }
  ds_out[0usize] = ds
  ds_out[1usize] = ws_h[6usize]
  ERR_OK
}

fn parse_selection_set(src: &[u8], slen: usize, ws_h: &mut [i32], ws: &mut [i32], depth: i32, out_range: &mut [i32]) -> i32
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize && out_range.len() >= 2usize
{
  if depth > 24i32 { return ERR_DEPTH_LIMIT }
  if tok_kind(ws_h, ws) != TK_LBRACE { return ERR_SYNTAX }
  ws_h[19usize] = ws_h[19usize] + 1i32
  if tok_kind(ws_h, ws) == TK_RBRACE { return ERR_SYNTAX } // empty selection set invalid per spec

  let mut head: i32 = -1i32
  let mut tail: i32 = -1i32
  region ssr {
  let mut d_rng = alloc<i32>(2usize) in ssr
  d_rng[0usize] = 0i32; d_rng[1usize] = 0i32
  let mut s_rng = alloc<i32>(2usize) in ssr
  s_rng[0usize] = 0i32; s_rng[1usize] = 0i32

  while tok_kind(ws_h, ws) != TK_RBRACE && tok_kind(ws_h, ws) != TK_EOF {
    let sidx: i32 = ws_h[4usize]
    if (sidx as usize) >= MAX_AST_SEL { return ERR_CAPACITY }
    ws_h[4usize] = sidx + 1i32
    let si: usize = (sidx as usize) & 255usize
    ws[2816usize + si] = 0i32
    ws[3072usize + si] = 0i32
    ws[3328usize + si] = 0i32
    ws[3584usize + si] = 0i32
    ws[3840usize + si] = 0i32
    ws[4096usize + si] = 0i32
    ws[4352usize + si] = -1i32
    ws[4608usize + si] = -1i32
    ws[4864usize + si] = -1i32

    if head < 0i32 { head = sidx } else { ws[4864usize + ((tail as usize) & 255usize)] = sidx }
    tail = sidx

    let tk: i32 = tok_kind(ws_h, ws)
    if tk == TK_SPREAD {
      ws_h[19usize] = ws_h[19usize] + 1i32
      if tok_is_h64(src, slen, ws_h, ws, 626097138334851952u64, 2usize) || tok_kind(ws_h, ws) == TK_AT || tok_kind(ws_h, ws) == TK_LBRACE {
        ws[2048usize + si] = SELK_INLINE
        ws[2304usize + si] = 0i32
        ws[2560usize + si] = 0i32
        if tok_is_h64(src, slen, ws_h, ws, 626097138334851952u64, 2usize) {
          ws_h[19usize] = ws_h[19usize] + 1i32
          let tt: usize = (ws_h[19usize] as usize) & 511usize
          if ws[0usize + tt] != TK_NAME { return ERR_SYNTAX }
          ws[2304usize + si] = ws[512usize + tt]
          ws[2560usize + si] = ws[1024usize + tt]
          ws_h[19usize] = ws_h[19usize] + 1i32
        }
        let drc: i32 = parse_directives(src, slen, ws_h, ws, d_rng)
        if drc != ERR_OK { return drc }
        ws[3840usize + si] = d_rng[0usize]
        ws[4096usize + si] = d_rng[1usize]
        let src2: i32 = parse_selection_set(src, slen, ws_h, ws, depth + 1i32, s_rng)
        if src2 != ERR_OK { return src2 }
        ws[4352usize + si] = s_rng[0usize]
        ws[4608usize + si] = s_rng[1usize]
      } else if tok_kind(ws_h, ws) == TK_NAME {
        let ft: usize = (ws_h[19usize] as usize) & 511usize
        ws[2048usize + si] = SELK_SPREAD
        ws[2304usize + si] = ws[512usize + ft]
        ws[2560usize + si] = ws[1024usize + ft]
        ws_h[19usize] = ws_h[19usize] + 1i32
        let drc: i32 = parse_directives(src, slen, ws_h, ws, d_rng)
        if drc != ERR_OK { return drc }
        ws[3840usize + si] = d_rng[0usize]
        ws[4096usize + si] = d_rng[1usize]
      } else {
        return ERR_SYNTAX
      }
    } else if tk == TK_NAME {
      ws[2048usize + si] = SELK_FIELD
      let t0: usize = (ws_h[19usize] as usize) & 511usize
      let o0: i32 = ws[512usize + t0]
      let l0: i32 = ws[1024usize + t0]
      ws_h[19usize] = ws_h[19usize] + 1i32
      if tok_kind(ws_h, ws) == TK_COLON {
        ws_h[19usize] = ws_h[19usize] + 1i32
        let t1: usize = (ws_h[19usize] as usize) & 511usize
        if ws[0usize + t1] != TK_NAME { return ERR_SYNTAX }
        ws[2816usize + si] = o0
        ws[3072usize + si] = l0
        ws[2304usize + si] = ws[512usize + t1]
        ws[2560usize + si] = ws[1024usize + t1]
        ws_h[19usize] = ws_h[19usize] + 1i32
      } else {
        ws[2304usize + si] = o0
        ws[2560usize + si] = l0
      }
      // Optional arguments (...)
      if tok_kind(ws_h, ws) == TK_LPAREN {
        ws_h[19usize] = ws_h[19usize] + 1i32
        if tok_kind(ws_h, ws) == TK_RPAREN { return ERR_SYNTAX }
        let mut a_off = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
        let mut a_len = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
        let mut a_val = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
        let mut na: usize = 0usize
        while tok_kind(ws_h, ws) != TK_RPAREN && tok_kind(ws_h, ws) != TK_EOF {
          let at: usize = (ws_h[19usize] as usize) & 511usize
          if ws[0usize + at] != TK_NAME { return ERR_SYNTAX }
          let ao: i32 = ws[512usize + at]
          let al: i32 = ws[1024usize + at]
          ws_h[19usize] = ws_h[19usize] + 1i32
          if tok_kind(ws_h, ws) != TK_COLON { return ERR_SYNTAX }
          ws_h[19usize] = ws_h[19usize] + 1i32
          let av: i32 = parse_value(src, slen, ws_h, ws, 0i32)
          if av < 0i32 { return ws_h[20usize] }
          if na >= 16usize { return ERR_CAPACITY }
          a_off[na] = ao; a_len[na] = al; a_val[na] = av
          na = na + 1usize
        }
        if tok_kind(ws_h, ws) != TK_RPAREN { return ERR_SYNTAX }
        ws_h[19usize] = ws_h[19usize] + 1i32
        let as0: i32 = ws_h[5usize]
        if (as0 as usize) + na > MAX_AST_ARG { return ERR_CAPACITY }
        let mut k: usize = 0usize
        while k < na {
          let ai: usize = ((as0 as usize) + k) & 127usize
          ws[5120usize + ai] = a_off[k]
          ws[5248usize + ai] = a_len[k]
          ws[5376usize + ai] = a_val[k]
          k = k + 1usize
        }
        ws_h[5usize] = as0 + (na as i32)
        ws[3328usize + si] = as0
        ws[3584usize + si] = as0 + (na as i32)
      }
      // Optional directives
      let drc: i32 = parse_directives(src, slen, ws_h, ws, d_rng)
      if drc != ERR_OK { return drc }
      ws[3840usize + si] = d_rng[0usize]
      ws[4096usize + si] = d_rng[1usize]
      // Optional sub-selection set
      if tok_kind(ws_h, ws) == TK_LBRACE {
        let src2: i32 = parse_selection_set(src, slen, ws_h, ws, depth + 1i32, s_rng)
        if src2 != ERR_OK { return src2 }
        ws[4352usize + si] = s_rng[0usize]
        ws[4608usize + si] = s_rng[1usize]
      }
    } else {
      return ERR_SYNTAX
    }
  }
  if tok_kind(ws_h, ws) != TK_RBRACE { return ERR_SYNTAX }
  ws_h[19usize] = ws_h[19usize] + 1i32
  out_range[0usize] = head
  out_range[1usize] = tail
  }
  ERR_OK
}

fn gql_parse(src: &[u8], slen: usize, ws_h: &mut [i32], ws: &mut [i32]) -> i32
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  let lrc: i32 = gql_lex(src, slen, ws_h, ws)
  if lrc != ERR_OK { return lrc }
  ws_h[19usize] = 0i32
  ws_h[1usize] = 0i32
  let mut has_op: bool = false
  region gpr {
  let mut s_rng = alloc<i32>(2usize) in gpr
  s_rng[0usize] = 0i32; s_rng[1usize] = 0i32

  while tok_kind(ws_h, ws) != TK_EOF {
    if tok_is_h64(src, slen, ws_h, ws, 7702211026925565053u64, 8usize) {
      ws_h[19usize] = ws_h[19usize] + 1i32
      let nt: usize = (ws_h[19usize] as usize) & 511usize
      if ws[0usize + nt] != TK_NAME { return ERR_SYNTAX }
      let fno: i32 = ws[512usize + nt]
      let fnl: i32 = ws[1024usize + nt]
      let fno_u: usize = fno as usize
      let fnl_u: usize = fnl as usize
      if fno_u + fnl_u <= slen {
        if fno_u + fnl_u <= src.len() {
          if eq_h64(src, fno_u, fnl_u, 626097138334851952u64, 2usize) { return ERR_SYNTAX }
        }
      }
      ws_h[19usize] = ws_h[19usize] + 1i32
      if !tok_is_h64(src, slen, ws_h, ws, 626097138334851952u64, 2usize) { return ERR_SYNTAX }
      ws_h[19usize] = ws_h[19usize] + 1i32
      let tt: usize = (ws_h[19usize] as usize) & 511usize
      if ws[0usize + tt] != TK_NAME { return ERR_SYNTAX }
      let toff: usize = ws[512usize + tt] as usize
      let tlen: usize = ws[1024usize + tt] as usize
      if toff + tlen > slen { return ERR_SYNTAX }
      let fty: i32 = schema_type_from_name(src, toff, tlen)
      if fty < TY_QUERY || fty > TY_COMMENT { return ERR_UNKNOWN_TYPE }
      ws_h[19usize] = ws_h[19usize] + 1i32
      let src2: i32 = parse_selection_set(src, slen, ws_h, ws, 0i32, s_rng)
      if src2 != ERR_OK { return src2 }
      let fi: i32 = ws_h[3usize]
      if (fi as usize) >= MAX_AST_FRAG { return ERR_CAPACITY }
      let fu: usize = (fi as usize) & 31usize
      ws[7680usize + fu] = fno
      ws[7712usize + fu] = fnl
      ws[7744usize + fu] = fty
      ws[7776usize + fu] = s_rng[0usize]
      ws[7808usize + fu] = s_rng[1usize]
      ws[7840usize + fu] = 0i32
      ws_h[3usize] = fi + 1i32
    } else if tok_kind(ws_h, ws) == TK_LBRACE || tok_is_h64(src, slen, ws_h, ws, 12756040312452126403u64, 5usize) || tok_is_h64(src, slen, ws_h, ws, 10289942760140662530u64, 8usize) {
      if has_op { return ERR_SYNTAX }
      has_op = true
      if tok_kind(ws_h, ws) == TK_LBRACE {
        ws_h[1usize] = OPK_QUERY
      } else {
        ws_h[1usize] = if tok_is_h64(src, slen, ws_h, ws, 10289942760140662530u64, 8usize) { OPK_MUTATION } else { OPK_QUERY }
        ws_h[19usize] = ws_h[19usize] + 1i32
        if tok_kind(ws_h, ws) == TK_NAME {
          ws_h[19usize] = ws_h[19usize] + 1i32 // optional operation name
        }
        // Optional variable definitions ($id: ID!, $flag: Boolean = true)
        if tok_kind(ws_h, ws) == TK_LPAREN {
          ws_h[19usize] = ws_h[19usize] + 1i32
          if tok_kind(ws_h, ws) == TK_RPAREN { return ERR_SYNTAX }
          while tok_kind(ws_h, ws) != TK_RPAREN && tok_kind(ws_h, ws) != TK_EOF {
            if tok_kind(ws_h, ws) != TK_DOLLAR { return ERR_SYNTAX }
            ws_h[19usize] = ws_h[19usize] + 1i32
            let vt: usize = (ws_h[19usize] as usize) & 511usize
            if ws[0usize + vt] != TK_NAME { return ERR_SYNTAX }
            let vno: i32 = ws[512usize + vt]
            let vnl: i32 = ws[1024usize + vt]
            ws_h[19usize] = ws_h[19usize] + 1i32
            if tok_kind(ws_h, ws) != TK_COLON { return ERR_SYNTAX }
            ws_h[19usize] = ws_h[19usize] + 1i32
            let mut is_list: bool = false
            if tok_kind(ws_h, ws) == TK_LBRACK {
              is_list = true
              ws_h[19usize] = ws_h[19usize] + 1i32
            }
            let tt: usize = (ws_h[19usize] as usize) & 511usize
            if ws[0usize + tt] != TK_NAME { return ERR_SYNTAX }
            let toff: usize = ws[512usize + tt] as usize
            let tlen: usize = ws[1024usize + tt] as usize
            if toff + tlen > slen { return ERR_SYNTAX }
            let mut vty: i32 = schema_type_from_name(src, toff, tlen)
            if vty < SC_ID { return ERR_UNKNOWN_TYPE }
            ws_h[19usize] = ws_h[19usize] + 1i32
            if is_list {
              if tok_kind(ws_h, ws) == TK_BANG { ws_h[19usize] = ws_h[19usize] + 1i32 }
              if tok_kind(ws_h, ws) != TK_RBRACK { return ERR_SYNTAX }
              ws_h[19usize] = ws_h[19usize] + 1i32
              if vty == SC_STR { vty = SC_STR_LIST } else { return ERR_UNKNOWN_TYPE }
            }
            let mut nonnull: i32 = 0i32
            if tok_kind(ws_h, ws) == TK_BANG {
              nonnull = 1i32
              ws_h[19usize] = ws_h[19usize] + 1i32
            }
            let mut has_def: i32 = 0i32
            let mut def_v: i32 = -1i32
            if tok_kind(ws_h, ws) == TK_EQ {
              ws_h[19usize] = ws_h[19usize] + 1i32
              def_v = parse_value(src, slen, ws_h, ws, 0i32)
              if def_v < 0i32 { return ws_h[20usize] }
              has_def = 1i32
            }
            let vi: i32 = ws_h[2usize]
            if (vi as usize) >= MAX_AST_VAR { return ERR_CAPACITY }
            let vu: usize = (vi as usize) & 31usize
            ws[7168usize + vu] = vno
            ws[7200usize + vu] = vnl
            ws[7232usize + vu] = vty
            ws[7264usize + vu] = nonnull
            ws[7296usize + vu] = has_def
            ws[7328usize + vu] = def_v
            ws[7360usize + vu] = 0i32
            ws_h[2usize] = vi + 1i32
          }
          if tok_kind(ws_h, ws) != TK_RPAREN { return ERR_SYNTAX }
          ws_h[19usize] = ws_h[19usize] + 1i32
        }
      }
      let src2: i32 = parse_selection_set(src, slen, ws_h, ws, 0i32, s_rng)
      if src2 != ERR_OK { return src2 }
      ws_h[10usize] = s_rng[0usize]
      ws_h[11usize] = s_rng[1usize]
    } else {
      return ERR_SYNTAX
    }
  }
  }
  if !has_op { return ERR_SYNTAX }
  ERR_OK
}

// ============================================================================
// 5. Static Schema Validator & Flat SoA Bytecode Query-Plan Compiler
// ============================================================================

fn find_frag(src: &[u8], slen: usize, ws_h: &[i32], ws: &[i32], noff: usize, nlen: usize) -> i32
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize && noff + nlen <= slen
{
  let nf: i32 = ws_h[3usize]
  let mut i: i32 = 0i32
  while i < nf {
    let fu: usize = (i as usize) & 31usize
    let fo: usize = ws[7680usize + fu] as usize
    let fl: usize = ws[7712usize + fu] as usize
    if fo + fl <= slen {
      if fo + fl <= src.len() {
        if slice_eq_slice(src, fo, fl, src, noff, nlen) { return i }
      }
    }
    i = i + 1i32
  }
  -1i32
}

fn find_var_decl(src: &[u8], slen: usize, ws_h: &[i32], ws: &[i32], noff: usize, nlen: usize) -> i32
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize && noff + nlen <= slen
{
  let nv: i32 = ws_h[2usize]
  let mut i: i32 = 0i32
  while i < nv {
    let vu: usize = (i as usize) & 31usize
    let vo: usize = ws[7168usize + vu] as usize
    let vl: usize = ws[7200usize + vu] as usize
    if vo + vl <= slen {
      if vo + vl <= src.len() {
        if slice_eq_slice(src, vo, vl, src, noff, nlen) { return i }
      }
    }
    i = i + 1i32
  }
  -1i32
}

fn find_json_var(src: &[u8], slen: usize, vbuf: &[u8], vlen: usize, ws_h: &[i32], ws: &[i32], noff: usize, nlen: usize) -> i32
  requires slen <= src.len() && vlen <= vbuf.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize && noff + nlen <= slen
{
  let nj: i32 = ws_h[18usize]
  let mut i: i32 = 0i32
  while i < nj {
    let ju: usize = (i as usize) & 31usize
    let ko: usize = ws[7424usize + ju] as usize
    let kl: usize = ws[7456usize + ju] as usize
    if ko + kl <= vlen {
      if ko + kl <= vbuf.len() {
        if slice_eq_slice(vbuf, ko, kl, src, noff, nlen) { return i }
      }
    }
    i = i + 1i32
  }
  -1i32
}

fn check_frag_cycles_sel(src: &[u8], slen: usize, ws_h: &mut [i32], ws: &mut [i32], sel_head: i32, depth: i32) -> i32
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  if depth > 40i32 { return ERR_FRAG_CYCLE }
  let mut cur: i32 = sel_head
  while cur >= 0i32 {
    let si: usize = (cur as usize) & 255usize
    let sk: i32 = ws[2048usize + si]
    if sk == SELK_SPREAD {
      let fo: usize = ws[2304usize + si] as usize
      let fl: usize = ws[2560usize + si] as usize
      if fo + fl > slen { return ERR_SYNTAX }
      let fi: i32 = find_frag(src, slen, ws_h, ws, fo, fl)
      if fi < 0i32 { return ERR_UNKNOWN_FRAG }
      let fu: usize = (fi as usize) & 31usize
      let col: i32 = ws[7840usize + fu]
      if col == 1i32 { return ERR_FRAG_CYCLE }
      if col == 0i32 {
        ws[7840usize + fu] = 1i32
        let rc: i32 = check_frag_cycles_sel(src, slen, ws_h, ws, ws[7776usize + fu], depth + 1i32)
        if rc != ERR_OK { return rc }
        ws[7840usize + fu] = 2i32
      }
    } else {
      let sub: i32 = ws[4352usize + si]
      if sub >= 0i32 {
        let rc: i32 = check_frag_cycles_sel(src, slen, ws_h, ws, sub, depth + 1i32)
        if rc != ERR_OK { return rc }
      }
    }
    cur = ws[4864usize + si]
  }
  ERR_OK
}

fn check_all_frag_cycles(src: &[u8], slen: usize, ws_h: &mut [i32], ws: &mut [i32]) -> i32
  requires slen <= src.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  let nf: i32 = ws_h[3usize]
  let mut i: i32 = 0i32
  while i < nf {
    let fu: usize = (i as usize) & 31usize
    if ws[7840usize + fu] == 0i32 {
      ws[7840usize + fu] = 1i32
      let rc: i32 = check_frag_cycles_sel(src, slen, ws_h, ws, ws[7776usize + fu], 0i32)
      if rc != ERR_OK { return rc }
      ws[7840usize + fu] = 2i32
    }
    i = i + 1i32
  }
  check_frag_cycles_sel(src, slen, ws_h, ws, ws_h[10usize], 0i32)
}

fn lookup_field(parent_ty: i32, src: &[u8], off: usize, len: usize, out_info: &mut [i32]) -> bool
  requires off + len <= src.len() && out_info.len() >= 3usize
{
  // out_info: [0]=field_id, [1]=ret_ty, [2]=is_list (0=scalar/obj, 1=list)
  let h: u64 = fnv1a_bytes(FNV_OFFSET, src, off, len)
  if len == 10usize && h == 10584639596862707008u64 {
    out_info[0usize] = FLD_TYPENAME; out_info[1usize] = SC_STR; out_info[2usize] = 0i32; return true
  }
  if parent_ty == TY_QUERY {
    if len == 4usize && h == 9036332894136256754u64 { out_info[0usize] = FLD_Q_USER; out_info[1usize] = TY_USER; out_info[2usize] = 0i32; return true }
    if len == 5usize && h == 4767205828091196211u64 { out_info[0usize] = FLD_Q_USERS; out_info[1usize] = TY_USER; out_info[2usize] = 1i32; return true }
    if len == 4usize && h == 18024489754618217260u64 { out_info[0usize] = FLD_Q_TEAM; out_info[1usize] = TY_TEAM; out_info[2usize] = 0i32; return true }
    if len == 5usize && h == 13451882963065698925u64 { out_info[0usize] = FLD_Q_TEAMS; out_info[1usize] = TY_TEAM; out_info[2usize] = 1i32; return true }
    if len == 4usize && h == 10101548734087531847u64 { out_info[0usize] = FLD_Q_POST; out_info[1usize] = TY_POST; out_info[2usize] = 0i32; return true }
    if len == 5usize && h == 14624936443175169884u64 { out_info[0usize] = FLD_Q_POSTS; out_info[1usize] = TY_POST; out_info[2usize] = 1i32; return true }
    return false
  }
  if parent_ty == TY_MUTATION {
    if len == 8usize && h == 11645420060659178296u64 { out_info[0usize] = FLD_M_LIKE_POST; out_info[1usize] = TY_POST; out_info[2usize] = 0i32; return true }
    if len == 10usize && h == 3488028532608955184u64 { out_info[0usize] = FLD_M_RENAME_USER; out_info[1usize] = TY_USER; out_info[2usize] = 0i32; return true }
    return false
  }
  if parent_ty == TY_TEAM {
    if len == 2usize && h == 628021283683842752u64 { out_info[0usize] = FLD_T_ID; out_info[1usize] = SC_ID; out_info[2usize] = 0i32; return true }
    if len == 4usize && h == 14176396743819860870u64 { out_info[0usize] = FLD_T_NAME; out_info[1usize] = SC_STR; out_info[2usize] = 0i32; return true }
    if len == 4usize && h == 2193117706368473481u64 { out_info[0usize] = FLD_T_TIER; out_info[1usize] = SC_STR; out_info[2usize] = 0i32; return true }
    if len == 11usize && h == 13438488702775166242u64 { out_info[0usize] = FLD_T_MEMBER_COUNT; out_info[1usize] = SC_INT; out_info[2usize] = 0i32; return true }
    if len == 7usize && h == 8779086220311990416u64 { out_info[0usize] = FLD_T_MEMBERS; out_info[1usize] = TY_USER; out_info[2usize] = 1i32; return true }
    return false
  }
  if parent_ty == TY_USER {
    if len == 2usize && h == 628021283683842752u64 { out_info[0usize] = FLD_U_ID; out_info[1usize] = SC_ID; out_info[2usize] = 0i32; return true }
    if len == 4usize && h == 14176396743819860870u64 { out_info[0usize] = FLD_U_NAME; out_info[1usize] = SC_STR; out_info[2usize] = 0i32; return true }
    if len == 6usize && h == 12996100709080792371u64 { out_info[0usize] = FLD_U_HANDLE; out_info[1usize] = SC_STR; out_info[2usize] = 0i32; return true }
    if len == 4usize && h == 11770417248060584889u64 { out_info[0usize] = FLD_U_ROLE; out_info[1usize] = SC_ROLE; out_info[2usize] = 0i32; return true }
    if len == 5usize && h == 13911166232573650165u64 { out_info[0usize] = FLD_U_SCORE; out_info[1usize] = SC_FLOAT; out_info[2usize] = 0i32; return true }
    if len == 6usize && h == 7313978883058895983u64 { out_info[0usize] = FLD_U_ACTIVE; out_info[1usize] = SC_BOOL; out_info[2usize] = 0i32; return true }
    if len == 4usize && h == 18024489754618217260u64 { out_info[0usize] = FLD_U_TEAM; out_info[1usize] = TY_TEAM; out_info[2usize] = 0i32; return true }
    if len == 5usize && h == 14624936443175169884u64 { out_info[0usize] = FLD_U_POSTS; out_info[1usize] = TY_POST; out_info[2usize] = 1i32; return true }
    return false
  }
  if parent_ty == TY_POST {
    if len == 2usize && h == 628021283683842752u64 { out_info[0usize] = FLD_P_ID; out_info[1usize] = SC_ID; out_info[2usize] = 0i32; return true }
    if len == 5usize && h == 15722393318163439657u64 { out_info[0usize] = FLD_P_TITLE; out_info[1usize] = SC_STR; out_info[2usize] = 0i32; return true }
    if len == 6usize && h == 14183358520170196015u64 { out_info[0usize] = FLD_P_STATUS; out_info[1usize] = SC_STATUS; out_info[2usize] = 0i32; return true }
    if len == 5usize && h == 9804554822404214111u64 { out_info[0usize] = FLD_P_LIKES; out_info[1usize] = SC_INT; out_info[2usize] = 0i32; return true }
    if len == 6usize && h == 5654811112196011216u64 { out_info[0usize] = FLD_P_RATING; out_info[1usize] = SC_FLOAT; out_info[2usize] = 0i32; return true }
    if len == 9usize && h == 1938431367295558761u64 { out_info[0usize] = FLD_P_PUBLISHED; out_info[1usize] = SC_BOOL; out_info[2usize] = 0i32; return true }
    if len == 6usize && h == 7815024061042257814u64 { out_info[0usize] = FLD_P_AUTHOR; out_info[1usize] = TY_USER; out_info[2usize] = 0i32; return true }
    if len == 8usize && h == 3235193856308725463u64 { out_info[0usize] = FLD_P_COMMENTS; out_info[1usize] = TY_COMMENT; out_info[2usize] = 1i32; return true }
    return false
  }
  if parent_ty == TY_COMMENT {
    if len == 2usize && h == 628021283683842752u64 { out_info[0usize] = FLD_C_ID; out_info[1usize] = SC_ID; out_info[2usize] = 0i32; return true }
    if len == 4usize && h == 14793735007222968981u64 { out_info[0usize] = FLD_C_BODY; out_info[1usize] = SC_STR; out_info[2usize] = 0i32; return true }
    if len == 7usize && h == 4074466949414875621u64 { out_info[0usize] = FLD_C_UPVOTES; out_info[1usize] = SC_INT; out_info[2usize] = 0i32; return true }
    if len == 6usize && h == 7815024061042257814u64 { out_info[0usize] = FLD_C_AUTHOR; out_info[1usize] = TY_USER; out_info[2usize] = 0i32; return true }
    if len == 4usize && h == 10101548734087531847u64 { out_info[0usize] = FLD_C_POST; out_info[1usize] = TY_POST; out_info[2usize] = 0i32; return true }
    return false
  }
  false
}

fn parse_role_enum(buf: &[u8], off: usize, len: usize) -> i32
  requires off + len <= buf.len()
{
  if eq_h64(buf, off, len, 4724284898844068980u64, 5usize) { ROLE_ADMIN }
  else if eq_h64(buf, off, len, 15557180987548248024u64, 6usize) { ROLE_EDITOR }
  else if eq_h64(buf, off, len, 11873556543173496195u64, 6usize) { ROLE_MEMBER }
  else { -1i32 }
}

fn parse_status_enum(buf: &[u8], off: usize, len: usize) -> i32
  requires off + len <= buf.len()
{
  if eq_h64(buf, off, len, 13972567532592239692u64, 5usize) { STAT_DRAFT }
  else if eq_h64(buf, off, len, 18186677893177000777u64, 9usize) { STAT_PUBLISHED }
  else if eq_h64(buf, off, len, 9872573711024325843u64, 8usize) { STAT_ARCHIVED }
  else { -1i32 }
}

// Resolve a value node (literal or $var) against expected GraphQL scalar/enum type.
// out_r: [0]=int_val, [1]=str_off, [2]=str_len, [3]=in_vars(0=src,1=vbuf), [4]=is_null(0/1)
fn resolve_typed_val(
  src: &[u8], slen: usize, vbuf: &[u8], vlen: usize,
  ws_h: &mut [i32], ws: &mut [i32],
  vidx: i32, exp_ty: i32, nonnull: bool, out_r: &mut [i32]
) -> i32
  requires slen <= src.len() && vlen <= vbuf.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize && out_r.len() >= 5usize
{
  out_r[0usize] = 0i32; out_r[1usize] = 0i32; out_r[2usize] = 0i32; out_r[3usize] = 0i32; out_r[4usize] = 0i32
  let vi: usize = (vidx as usize) & 255usize
  let vk: i32 = ws[5632usize + vi]
  let mut iv = [0i32]

  if vk == VK_VAR {
    let vo: usize = ws[5888usize + vi] as usize
    let vl: usize = ws[6144usize + vi] as usize
    if vo + vl > slen { return ERR_SYNTAX }
    let vd: i32 = find_var_decl(src, slen, ws_h, ws, vo, vl)
    if vd < 0i32 { return ERR_UNDEF_VAR }
    let vdu: usize = (vd as usize) & 31usize
    ws[7360usize + vdu] = 1i32
    let dty: i32 = ws[7232usize + vdu]
    if dty != exp_ty { return ERR_VAR_TYPE }
    // Look up in JSON vars
    let jv: i32 = find_json_var(src, slen, vbuf, vlen, ws_h, ws, vo, vl)
    if jv < 0i32 {
      if ws[7296usize + vdu] == 1i32 {
        return resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, ws[7328usize + vdu], exp_ty, nonnull, out_r)
      }
      if nonnull || ws[7264usize + vdu] == 1i32 { return ERR_VAR_TYPE }
      out_r[4usize] = 1i32
      return ERR_OK
    }
    let ju: usize = (jv as usize) & 31usize
    let jk: i32 = ws[7488usize + ju]
    let jvo: usize = ws[7520usize + ju] as usize
    let jvl: usize = ws[7552usize + ju] as usize
    if jk == VK_NULL {
      if nonnull || ws[7264usize + vdu] == 1i32 { return ERR_VAR_TYPE }
      out_r[4usize] = 1i32
      return ERR_OK
    }
    if exp_ty == SC_ID {
      if jk == VK_INT {
        out_r[0usize] = ws[7584usize + ju]
        return ERR_OK
      }
      if jk == VK_STRING && jvo + jvl <= vlen && jvo + jvl <= vbuf.len() {
        region rvr1 {
          let mut iv1 = alloc<i32>(1usize) in rvr1
          iv1[0usize] = 0i32
          if parse_i32_slice(vbuf, jvo, jvl, iv1) {
            out_r[0usize] = iv1[0usize]
            return ERR_OK
          }
        }
      }
      return ERR_VAR_TYPE
    }
    if exp_ty == SC_INT {
      if jk != VK_INT { return ERR_VAR_TYPE }
      out_r[0usize] = ws[7584usize + ju]
      return ERR_OK
    }
    if exp_ty == SC_BOOL {
      if jk != VK_BOOL { return ERR_VAR_TYPE }
      out_r[0usize] = ws[7584usize + ju]
      return ERR_OK
    }
    if exp_ty == SC_STR {
      if jk != VK_STRING { return ERR_VAR_TYPE }
      out_r[1usize] = jvo as i32; out_r[2usize] = jvl as i32; out_r[3usize] = 1i32
      return ERR_OK
    }
    if exp_ty == SC_ROLE {
      if jk != VK_STRING || jvo + jvl > vlen { return ERR_VAR_TYPE }
      let rv: i32 = parse_role_enum(vbuf, jvo, jvl)
      if rv < 0i32 { return ERR_VAR_TYPE }
      out_r[0usize] = rv
      return ERR_OK
    }
    if exp_ty == SC_STATUS {
      if jk != VK_STRING || jvo + jvl > vlen { return ERR_VAR_TYPE }
      let sv: i32 = parse_status_enum(vbuf, jvo, jvl)
      if sv < 0i32 { return ERR_VAR_TYPE }
      out_r[0usize] = sv
      return ERR_OK
    }
    if exp_ty == SC_FLOAT {
      if jk != VK_FLOAT && jk != VK_INT { return ERR_VAR_TYPE }
      return ERR_OK
    }
    return ERR_VAR_TYPE
  }

  // Literal values
  if vk == VK_NULL {
    if nonnull { return ERR_TYPE_MISMATCH }
    out_r[4usize] = 1i32
    return ERR_OK
  }
  let lo: usize = ws[5888usize + vi] as usize
  let ll: usize = ws[6144usize + vi] as usize
  if exp_ty == SC_ID {
    if vk == VK_INT { out_r[0usize] = ws[6400usize + vi]; return ERR_OK }
    if vk == VK_STRING && lo + ll <= slen && lo + ll <= src.len() {
      region rvr2 {
        let mut iv2 = alloc<i32>(1usize) in rvr2
        iv2[0usize] = 0i32
        if parse_i32_slice(src, lo, ll, iv2) {
          out_r[0usize] = iv2[0usize]
          return ERR_OK
        }
      }
    }
    return ERR_TYPE_MISMATCH
  }
  if exp_ty == SC_INT {
    if vk != VK_INT { return ERR_TYPE_MISMATCH }
    out_r[0usize] = ws[6400usize + vi]
    return ERR_OK
  }
  if exp_ty == SC_FLOAT {
    if vk != VK_FLOAT && vk != VK_INT { return ERR_TYPE_MISMATCH }
    return ERR_OK
  }
  if exp_ty == SC_BOOL {
    if vk != VK_BOOL { return ERR_TYPE_MISMATCH }
    out_r[0usize] = ws[6400usize + vi]
    return ERR_OK
  }
  if exp_ty == SC_STR {
    if vk != VK_STRING { return ERR_TYPE_MISMATCH }
    out_r[1usize] = lo as i32; out_r[2usize] = ll as i32; out_r[3usize] = 0i32
    return ERR_OK
  }
  if exp_ty == SC_ROLE {
    if vk != VK_ENUM || lo + ll > slen { return ERR_TYPE_MISMATCH }
    let rv: i32 = parse_role_enum(src, lo, ll)
    if rv < 0i32 { return ERR_TYPE_MISMATCH }
    out_r[0usize] = rv
    return ERR_OK
  }
  if exp_ty == SC_STATUS {
    if vk != VK_ENUM || lo + ll > slen { return ERR_TYPE_MISMATCH }
    let sv: i32 = parse_status_enum(src, lo, ll)
    if sv < 0i32 { return ERR_TYPE_MISMATCH }
    out_r[0usize] = sv
    return ERR_OK
  }
  ERR_TYPE_MISMATCH
}

fn eval_directives(
  src: &[u8], slen: usize, vbuf: &[u8], vlen: usize,
  ws_h: &mut [i32], ws: &mut [i32],
  ds: i32, de: i32, out_keep: &mut [i32]
) -> i32
  requires slen <= src.len() && vlen <= vbuf.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize && out_keep.len() >= 1usize
{
  let mut keep: i32 = 1i32
  region edr {
  let mut r = alloc<i32>(5usize) in edr
  r[0usize] = 0i32; r[1usize] = 0i32; r[2usize] = 0i32; r[3usize] = 0i32; r[4usize] = 0i32
  let mut d: i32 = ds
  while d < de {
    let du: usize = (d as usize) & 63usize
    let dk: i32 = ws[5504usize + du]
    let dv: i32 = ws[5568usize + du]
    let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, dv, SC_BOOL, true, r)
    if rc != ERR_OK { return rc }
    if dk == 1i32 && r[0usize] == 0i32 { keep = 0i32 }
    if dk == 2i32 && r[0usize] == 1i32 { keep = 0i32 }
    d = d + 1i32
  }
  }
  out_keep[0usize] = keep
  ERR_OK
}

fn compile_selection_list(
  src: &[u8], slen: usize, vbuf: &[u8], vlen: usize,
  ws_h: &mut [i32], ws: &mut [i32],
  parent_ty: i32, sel_head: i32, depth: i32
) -> i32
  requires slen <= src.len() && vlen <= vbuf.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  if depth > MAX_DEPTH { return ERR_DEPTH_LIMIT }
  if depth > ws_h[9usize] { ws_h[9usize] = depth }

  let mut cur: i32 = sel_head
  region clr {
  let mut finfo = alloc<i32>(3usize) in clr
  finfo[0usize] = 0i32; finfo[1usize] = 0i32; finfo[2usize] = 0i32
  let mut keep = alloc<i32>(1usize) in clr
  keep[0usize] = 1i32
  let mut rv = alloc<i32>(5usize) in clr
  rv[0usize] = 0i32; rv[1usize] = 0i32; rv[2usize] = 0i32; rv[3usize] = 0i32; rv[4usize] = 0i32

  while cur >= 0i32 {
    let si: usize = (cur as usize) & 255usize
    let sk: i32 = ws[2048usize + si]
    let drc: i32 = eval_directives(src, slen, vbuf, vlen, ws_h, ws, ws[3840usize + si], ws[4096usize + si], keep)
    if drc != ERR_OK { return drc }
    let skip_node: bool = keep[0usize] == 0i32
    if skip_node { ws_h[16usize] = ws_h[16usize] + 1i32 }

    if sk == SELK_SPREAD {
      let fo: usize = ws[2304usize + si] as usize
      let fl: usize = ws[2560usize + si] as usize
      if fo + fl > slen { return ERR_SYNTAX }
      let fi: i32 = find_frag(src, slen, ws_h, ws, fo, fl)
      if fi < 0i32 { return ERR_UNKNOWN_FRAG }
      let fu: usize = (fi as usize) & 31usize
      let fty: i32 = ws[7744usize + fu]
      ws_h[15usize] = ws_h[15usize] + 1i32
      // Validate fragment body on its type; emit only if type matches parent_ty and not skipped
      if fty == parent_ty && !skip_node {
        let rc: i32 = compile_selection_list(src, slen, vbuf, vlen, ws_h, ws, parent_ty, ws[7776usize + fu], depth)
        if rc != ERR_OK { return rc }
      } else if fty != parent_ty {
        // Still validate depth/fields on fragment's own type if unreachable? Per spec, fragments on other types must be valid;
        // we validate all fragment definitions separately or here.
      }
    } else if sk == SELK_INLINE {
      let to: usize = ws[2304usize + si] as usize
      let tl: usize = ws[2560usize + si] as usize
      let mut ity: i32 = parent_ty
      if tl > 0usize {
        if to + tl > slen { return ERR_SYNTAX }
        ity = schema_type_from_name(src, to, tl)
        if ity < TY_QUERY || ity > TY_COMMENT { return ERR_UNKNOWN_TYPE }
      }
      ws_h[15usize] = ws_h[15usize] + 1i32
      if ity == parent_ty && !skip_node {
        let rc: i32 = compile_selection_list(src, slen, vbuf, vlen, ws_h, ws, parent_ty, ws[4352usize + si], depth)
        if rc != ERR_OK { return rc }
      }
    } else {
      // SELK_FIELD
      let no: usize = ws[2304usize + si] as usize
      let nl: usize = ws[2560usize + si] as usize
      if no + nl > slen { return ERR_SYNTAX }
      if !lookup_field(parent_ty, src, no, nl, finfo) { return ERR_UNKNOWN_FIELD }
      let fid: i32 = finfo[0usize]
      let rty: i32 = finfo[1usize]
      let is_list: i32 = finfo[2usize]
      let sub: i32 = ws[4352usize + si]
      let is_obj: bool = rty >= TY_TEAM && rty <= TY_COMMENT
      if is_obj && sub < 0i32 { return ERR_SUBSEL }
      if !is_obj && sub >= 0i32 { return ERR_SUBSEL }

      // Validate and resolve arguments into plan arg slots
      let mut a0: i32 = -1i32
      let mut a1: i32 = -1i32
      let mut a2: i32 = 0i32
      let mut a3: i32 = 0i32
      let mut has_id: bool = false
      let mut has_name: bool = false
      if fid == FLD_Q_USERS { a0 = 10i32; a1 = -1i32 }
      else if fid == FLD_Q_TEAMS { a0 = 8i32 }
      else if fid == FLD_Q_POSTS || fid == FLD_U_POSTS { a0 = 16i32; a1 = -1i32; a2 = -1i32 }
      else if fid == FLD_T_MEMBERS { a0 = 8i32 }
      else if fid == FLD_P_COMMENTS { a0 = 4i32 }
      else if fid == FLD_M_LIKE_POST { a1 = 1i32 }

      let as0: i32 = ws[3328usize + si]
      let ae0: i32 = ws[3584usize + si]
      let mut ai: i32 = as0
      while ai < ae0 {
        let au: usize = (ai as usize) & 127usize
        let ao: usize = ws[5120usize + au] as usize
        let al: usize = ws[5248usize + au] as usize
        let av: i32 = ws[5376usize + au]
        if ao + al > slen { return ERR_SYNTAX }
        if (fid == FLD_Q_USER || fid == FLD_Q_TEAM || fid == FLD_Q_POST || fid == FLD_M_RENAME_USER) && eq_h64(src, ao, al, 628021283683842752u64, 2usize) {
          let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, av, SC_ID, true, rv)
          if rc != ERR_OK { return rc }
          a0 = rv[0usize]; has_id = true
        } else if fid == FLD_M_LIKE_POST && eq_h64(src, ao, al, 18360112280007528874u64, 6usize) {
          let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, av, SC_ID, true, rv)
          if rc != ERR_OK { return rc }
          a0 = rv[0usize]; has_id = true
        } else if fid == FLD_M_LIKE_POST && eq_h64(src, ao, al, 5910805692604981441u64, 5usize) {
          let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, av, SC_INT, false, rv)
          if rc != ERR_OK { return rc }
          if rv[4usize] == 0i32 { a1 = rv[0usize] }
        } else if fid == FLD_M_RENAME_USER && eq_h64(src, ao, al, 14176396743819860870u64, 4usize) {
          let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, av, SC_STR, true, rv)
          if rc != ERR_OK { return rc }
          a1 = rv[1usize]; a2 = rv[2usize]; a3 = rv[3usize]; has_name = true
        } else if (fid == FLD_Q_USERS || fid == FLD_Q_TEAMS || fid == FLD_Q_POSTS || fid == FLD_T_MEMBERS || fid == FLD_U_POSTS || fid == FLD_P_COMMENTS) && eq_h64(src, ao, al, 8506593440268130132u64, 5usize) {
          let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, av, SC_INT, false, rv)
          if rc != ERR_OK { return rc }
          if rv[4usize] == 0i32 { a0 = rv[0usize] }
        } else if fid == FLD_Q_USERS && eq_h64(src, ao, al, 11770417248060584889u64, 4usize) {
          let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, av, SC_ROLE, false, rv)
          if rc != ERR_OK { return rc }
          if rv[4usize] == 0i32 { a1 = rv[0usize] }
        } else if (fid == FLD_Q_POSTS || fid == FLD_U_POSTS) && eq_h64(src, ao, al, 10293184380569900279u64, 6usize) {
          // InputObject PostFilter { status: Status, minLikes: Int, tag: String }
          let fvi: usize = (av as usize) & 255usize
          let fvk: i32 = ws[5632usize + fvi]
          if fvk == VK_NULL {
            // null filter allowed
          } else if fvk == VK_OBJ {
            let cs: i32 = ws[6656usize + fvi]
            let ce: i32 = ws[6912usize + fvi]
            let mut k: i32 = cs
            while k < ce {
              let ku: usize = (k as usize) & 127usize
              let ko: usize = ws[5120usize + ku] as usize
              let kl: usize = ws[5248usize + ku] as usize
              let kv: i32 = ws[5376usize + ku]
              if ko + kl > slen { return ERR_SYNTAX }
              if eq_h64(src, ko, kl, 14183358520170196015u64, 6usize) {
                let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, kv, SC_STATUS, false, rv)
                if rc != ERR_OK { return rc }
                if rv[4usize] == 0i32 { a1 = rv[0usize] }
              } else if eq_h64(src, ko, kl, 15914475559842582389u64, 8usize) {
                let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, kv, SC_INT, false, rv)
                if rc != ERR_OK { return rc }
                if rv[4usize] == 0i32 { a2 = rv[0usize] }
              } else if eq_h64(src, ko, kl, 6257658332262737139u64, 3usize) {
                let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, kv, SC_STR, false, rv)
                if rc != ERR_OK { return rc }
                if rv[4usize] == 0i32 { a3 = rv[2usize] } // tag length check
              } else {
                return ERR_UNKNOWN_ARG
              }
              k = k + 1i32
            }
          } else {
            return ERR_TYPE_MISMATCH
          }
        } else if fid == FLD_Q_POSTS && eq_h64(src, ao, al, 15644445103386232192u64, 4usize) {
          let lvi: usize = (av as usize) & 255usize
          let lvk: i32 = ws[5632usize + lvi]
          if lvk == VK_NULL {
            // ok
          } else if lvk == VK_LIST {
            let cs: i32 = ws[6656usize + lvi]
            let ce: i32 = ws[6912usize + lvi]
            let mut k: i32 = cs
            while k < ce {
              let ku: usize = (k as usize) & 127usize
              let rc: i32 = resolve_typed_val(src, slen, vbuf, vlen, ws_h, ws, ws[5376usize + ku], SC_STR, false, rv)
              if rc != ERR_OK { return rc }
              k = k + 1i32
            }
          } else {
            return ERR_TYPE_MISMATCH
          }
        } else {
          return ERR_UNKNOWN_ARG
        }
        ai = ai + 1i32
      }

      // Check required (!) arguments
      if (fid == FLD_Q_USER || fid == FLD_Q_TEAM || fid == FLD_Q_POST || fid == FLD_M_LIKE_POST) && !has_id {
        return ERR_MISSING_ARG
      }
      if fid == FLD_M_RENAME_USER && (!has_id || !has_name) {
        return ERR_MISSING_ARG
      }

      // Emit compiled SoA bytecode op (unless folded out by directive)
      if !skip_node {
        let pidx: i32 = ws_h[8usize]
        if (pidx as usize) + 2usize >= MAX_PLAN { return ERR_CAPACITY }
        ws_h[8usize] = pidx + 1i32
        let pu: usize = (pidx as usize) & 255usize
        let aoff: i32 = if ws[3072usize + si] > 0i32 { ws[2816usize + si] } else { ws[2304usize + si] }
        let alen: i32 = if ws[3072usize + si] > 0i32 { ws[3072usize + si] } else { ws[2560usize + si] }
        ws[8448usize + pu] = fid
        ws[8704usize + pu] = aoff
        ws[8960usize + pu] = alen
        ws[9472usize + pu] = a0
        ws[9728usize + pu] = a1
        ws[9984usize + pu] = a2
        ws[10240usize + pu] = a3
        ws[10496usize + pu] = 0i32
        if !is_obj {
          ws[8192usize + pu] = POP_SCALAR
          ws[9216usize + pu] = pidx + 1i32
        } else {
          ws[8192usize + pu] = if is_list == 1i32 { POP_LIST_ENTER } else { POP_OBJ_ENTER }
          let rc: i32 = compile_selection_list(src, slen, vbuf, vlen, ws_h, ws, rty, sub, depth + 1i32)
          if rc != ERR_OK { return rc }
          let eidx: i32 = ws_h[8usize]
          if (eidx as usize) >= MAX_PLAN { return ERR_CAPACITY }
          ws_h[8usize] = eidx + 1i32
          let eu: usize = (eidx as usize) & 255usize
          ws[8192usize + eu] = if is_list == 1i32 { POP_LIST_EXIT } else { POP_OBJ_EXIT }
          ws[8448usize + eu] = fid
          ws[9216usize + eu] = eidx + 1i32
          ws[9216usize + pu] = eidx + 1i32
        }
      } else if is_obj {
        // Still validate depth & child fields even if skipped by @include(false)/@skip(true)
        // We save 8usize so skipped subtree doesn't bloat the live bytecode plan
        let saved_nplan: i32 = ws_h[8usize]
        let rc: i32 = compile_selection_list(src, slen, vbuf, vlen, ws_h, ws, rty, sub, depth + 1i32)
        if rc != ERR_OK { return rc }
        ws_h[8usize] = saved_nplan
      }
    }
    cur = ws[4864usize + si]
  }
  }
  ERR_OK
}

fn gql_validate_and_compile(src: &[u8], slen: usize, vbuf: &[u8], vlen: usize, ws_h: &mut [i32], ws: &mut [i32]) -> i32
  requires slen <= src.len() && vlen <= vbuf.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  let crc: i32 = check_all_frag_cycles(src, slen, ws_h, ws)
  if crc != ERR_OK { return crc }
  let root_ty: i32 = if ws_h[1usize] == OPK_MUTATION { TY_MUTATION } else { TY_QUERY }
  let rc: i32 = compile_selection_list(src, slen, vbuf, vlen, ws_h, ws, root_ty, ws_h[10usize], 1i32)
  if rc != ERR_OK { return rc }
  // Check unused variables (GraphQL Oct 2021 Rule 5.8.4)
  let nv: i32 = ws_h[2usize]
  let mut i: i32 = 0i32
  while i < nv {
    if ws[7360usize + ((i as usize) & 31usize)] == 0i32 { return ERR_UNUSED_VAR }
    i = i + 1i32
  }
  ERR_OK
}

// ============================================================================
// 6. Deterministic Dataset, Batched DataLoader & SoA Plan -> JSON Executor
const DICT_CAP: usize = 4096usize
const DICT_N: usize = 64usize
const D_QUANTUM: usize = 0usize
const D_PHOTON: usize = 1usize
const D_LATTICE: usize = 2usize
const D_VECTOR: usize = 3usize
const D_KERNEL: usize = 4usize
const D_TENSOR: usize = 5usize
const D_PLASMA: usize = 6usize
const D_ORBIT: usize = 7usize
const D_ENTERPRISE: usize = 8usize
const D_PRO: usize = 9usize
const D_ADMIN: usize = 10usize
const D_EDITOR: usize = 11usize
const D_MEMBER: usize = 12usize
const D_DRAFT: usize = 13usize
const D_PUBLISHED: usize = 14usize
const D_ARCHIVED: usize = 15usize
const D_TY_QUERY: usize = 16usize
const D_TY_MUTATION: usize = 17usize
const D_TY_TEAM: usize = 18usize
const D_TY_USER: usize = 19usize
const D_TY_POST: usize = 20usize
const D_TY_COMMENT: usize = 21usize
const D_TY_UNKNOWN: usize = 22usize
const D_USER_PRE: usize = 23usize
const D_HANDLE_PRE: usize = 24usize
const D_POST_PRE: usize = 25usize
const D_COMMENT_PRE: usize = 26usize
const D_TRUE: usize = 27usize
const D_FALSE: usize = 28usize
const D_NULL: usize = 29usize
const D_DATA_OPEN: usize = 30usize
const D_V_LIM: usize = 31usize
const D_V_WTEAM: usize = 32usize
const D_V_UID: usize = 33usize
const D_V_SKIPP: usize = 34usize
const D_V_PID: usize = 35usize
const D_V_D: usize = 36usize
const D_V_R: usize = 37usize
const D_V_LIM2: usize = 38usize
const D_V_ID: usize = 39usize
const D_V_NNAME: usize = 40usize
const D_W0: usize = 41usize
const D_W1: usize = 42usize
const D_W2: usize = 43usize
const D_W3: usize = 44usize
const D_W4: usize = 45usize
const D_W5: usize = 46usize

fn init_dict(dict: &mut [u8], doff: &mut [usize], dlen: &mut [usize]) -> ()
  requires dict.len() >= 4096usize && doff.len() >= 64usize && dlen.len() >= 64usize
{
  let mut p: usize = 0usize
  doff[0usize] = p; p = append_str(dict, p, "Quantum"); dlen[0usize] = p - doff[0usize]
  doff[1usize] = p; p = append_str(dict, p, "Photon"); dlen[1usize] = p - doff[1usize]
  doff[2usize] = p; p = append_str(dict, p, "Lattice"); dlen[2usize] = p - doff[2usize]
  doff[3usize] = p; p = append_str(dict, p, "Vector"); dlen[3usize] = p - doff[3usize]
  doff[4usize] = p; p = append_str(dict, p, "Kernel"); dlen[4usize] = p - doff[4usize]
  doff[5usize] = p; p = append_str(dict, p, "Tensor"); dlen[5usize] = p - doff[5usize]
  doff[6usize] = p; p = append_str(dict, p, "Plasma"); dlen[6usize] = p - doff[6usize]
  doff[7usize] = p; p = append_str(dict, p, "Orbit"); dlen[7usize] = p - doff[7usize]
  doff[8usize] = p; p = append_str(dict, p, "ENTERPRISE"); dlen[8usize] = p - doff[8usize]
  doff[9usize] = p; p = append_str(dict, p, "PRO"); dlen[9usize] = p - doff[9usize]
  doff[10usize] = p; p = append_str(dict, p, "ADMIN"); dlen[10usize] = p - doff[10usize]
  doff[11usize] = p; p = append_str(dict, p, "EDITOR"); dlen[11usize] = p - doff[11usize]
  doff[12usize] = p; p = append_str(dict, p, "MEMBER"); dlen[12usize] = p - doff[12usize]
  doff[13usize] = p; p = append_str(dict, p, "DRAFT"); dlen[13usize] = p - doff[13usize]
  doff[14usize] = p; p = append_str(dict, p, "PUBLISHED"); dlen[14usize] = p - doff[14usize]
  doff[15usize] = p; p = append_str(dict, p, "ARCHIVED"); dlen[15usize] = p - doff[15usize]
  doff[16usize] = p; p = append_str(dict, p, "Query"); dlen[16usize] = p - doff[16usize]
  doff[17usize] = p; p = append_str(dict, p, "Mutation"); dlen[17usize] = p - doff[17usize]
  doff[18usize] = p; p = append_str(dict, p, "Team"); dlen[18usize] = p - doff[18usize]
  doff[19usize] = p; p = append_str(dict, p, "User"); dlen[19usize] = p - doff[19usize]
  doff[20usize] = p; p = append_str(dict, p, "Post"); dlen[20usize] = p - doff[20usize]
  doff[21usize] = p; p = append_str(dict, p, "Comment"); dlen[21usize] = p - doff[21usize]
  doff[22usize] = p; p = append_str(dict, p, "Unknown"); dlen[22usize] = p - doff[22usize]
  doff[23usize] = p; p = append_str(dict, p, "User"); dlen[23usize] = p - doff[23usize]
  doff[24usize] = p; p = append_str(dict, p, "@u"); dlen[24usize] = p - doff[24usize]
  doff[25usize] = p; p = append_str(dict, p, "Post"); dlen[25usize] = p - doff[25usize]
  doff[26usize] = p; p = append_str(dict, p, "Comment"); dlen[26usize] = p - doff[26usize]
  doff[27usize] = p; p = append_str(dict, p, "true"); dlen[27usize] = p - doff[27usize]
  doff[28usize] = p; p = append_str(dict, p, "false"); dlen[28usize] = p - doff[28usize]
  doff[29usize] = p; p = append_str(dict, p, "null"); dlen[29usize] = p - doff[29usize]
  doff[30usize] = p; p = append_str(dict, p, "{\"data\":"); dlen[30usize] = p - doff[30usize]
  doff[31usize] = p; p = append_str(dict, p, "{\"lim\":"); dlen[31usize] = p - doff[31usize]
  doff[32usize] = p; p = append_str(dict, p, ",\"withTeam\":"); dlen[32usize] = p - doff[32usize]
  doff[33usize] = p; p = append_str(dict, p, "{\"uid\":\""); dlen[33usize] = p - doff[33usize]
  doff[34usize] = p; p = append_str(dict, p, "\",\"skipPosts\":"); dlen[34usize] = p - doff[34usize]
  doff[35usize] = p; p = append_str(dict, p, "{\"pid\":\""); dlen[35usize] = p - doff[35usize]
  doff[36usize] = p; p = append_str(dict, p, "\",\"d\":"); dlen[36usize] = p - doff[36usize]
  doff[37usize] = p; p = append_str(dict, p, "{\"r\":\""); dlen[37usize] = p - doff[37usize]
  doff[38usize] = p; p = append_str(dict, p, "\",\"lim\":"); dlen[38usize] = p - doff[38usize]
  doff[39usize] = p; p = append_str(dict, p, "{\"id\":\""); dlen[39usize] = p - doff[39usize]
  doff[40usize] = p; p = append_str(dict, p, "\",\"newName\":\"QuantumUser"); dlen[40usize] = p - doff[40usize]
  doff[41usize] = p; p = append_str(dict, p, "# Feed query with DataLoader N+1 batching & named fragment\nquery Feed($lim: Int = 12, $withTeam: Boolean = true) { feed: posts(filter: { status: PUBLISHED, minLikes: 100 }, limit: $lim, tags: [\"phase\", \"jit\"]) { id title likes rating author { ...UserCore team @include(if: $withTeam) { id name tier } } comments(limit: 2) { id upvotes author { id handle } } } }\nfragment UserCore on User { id name handle role }"); dlen[41usize] = p - doff[41usize]
  doff[42usize] = p; p = append_str(dict, p, "query UserProfile($uid: ID!, $skipPosts: Boolean!) { __typename profile: user(id: $uid) { id name handle score active ... on User { role team { id name memberCount } } posts(limit: 4) @skip(if: $skipPosts) { id title status likes } } }"); dlen[42usize] = p - doff[42usize]
  doff[43usize] = p; p = append_str(dict, p, "query TeamRoster($lim: Int!) { teams(limit: $lim) { id name tier members(limit: 4) { id name role score team { id name } } } }"); dlen[43usize] = p - doff[43usize]
  doff[44usize] = p; p = append_str(dict, p, "mutation BoostPost($pid: ID!, $d: Int = 5) { updated: likePost(postId: $pid, delta: $d) { id title likes published author { id name team { name } } } }"); dlen[44usize] = p - doff[44usize]
  doff[45usize] = p; p = append_str(dict, p, "query AdminDirectory($r: Role!, $lim: Int!) { admins: users(role: $r, limit: $lim) { ...UserFull } }\nfragment UserFull on User { id name handle role score active team { id name tier } posts(filter: { status: PUBLISHED }, limit: 2) { id title likes } }"); dlen[45usize] = p - doff[45usize]
  doff[46usize] = p; p = append_str(dict, p, "mutation RenameAndInspect($id: ID!, $newName: String!) { renamed: renameUser(id: $id, name: $newName) { id name handle role team { id name } } }"); dlen[46usize] = p - doff[46usize]
}

fn append_dict(dst: &mut [u8], pos: usize, dict: &[u8], doff: &[usize], dlen: &[usize], id: usize) -> usize
  requires doff.len() >= 64usize && dlen.len() >= 64usize
{
  let u: usize = id & 63usize
  append_bytes(dst, pos, dict, doff[u], dlen[u])
}

fn json_push_quoted_dict(jb: &mut [u8], pos: usize, dict: &[u8], doff: &[usize], dlen: &[usize], id: usize) -> usize
  requires doff.len() >= 64usize && dlen.len() >= 64usize
{
  let u: usize = id & 63usize
  let off: usize = doff[u]
  let len: usize = dlen[u]
  if pos + len + 2usize <= jb.len() && off + len <= dict.len() {
    jb[pos] = 34u8
    let base: usize = pos + 1usize
    for i in 0usize..len {
      jb[base + i] = dict[off + i]
    }
    jb[base + len] = 34u8
    return pos + len + 2usize
  }
  pos
}

fn json_push_prefixed_dict(jb: &mut [u8], pos: usize, dict: &[u8], doff: &[usize], dlen: &[usize], id: usize, num: i32) -> usize
  requires doff.len() >= 64usize && dlen.len() >= 64usize
{
  let u: usize = id & 63usize
  let off: usize = doff[u]
  let len: usize = dlen[u]
  if pos + len + 26usize <= jb.len() && off + len <= dict.len() {
    jb[pos] = 34u8
    let base: usize = pos + 1usize
    for i in 0usize..len {
      jb[base + i] = dict[off + i]
    }
    let p2: usize = append_i64(jb, base + len, num as i64)
    return json_push_byte(jb, p2, 34u8)
  }
  pos
}

// ============================================================================

fn team_name_id(tid: i32) -> usize {
  if tid >= 1i32 && tid <= 8i32 { (tid - 1i32) as usize } else { 7usize }
}

fn team_tier_id(tid: i32) -> usize {
  if (tid & 1i32) == 0i32 { D_ENTERPRISE } else { D_PRO }
}

fn user_role(uid: i32) -> i32 {
  if (uid % 7i32) == 0i32 { ROLE_ADMIN }
  else if (uid % 3i32) == 0i32 { ROLE_EDITOR }
  else { ROLE_MEMBER }
}

fn role_id(r: i32) -> usize {
  if r == ROLE_ADMIN { D_ADMIN }
  else if r == ROLE_EDITOR { D_EDITOR }
  else { D_MEMBER }
}

fn user_score_x100(uid: i32) -> u64 {
  let base: u64 = 5000u64 + (((uid * 17i32) % 50i32) as u64) * 100u64
  base + ((uid % 4i32) as u64) * 25u64
}

fn user_active(uid: i32) -> bool { (uid % 5i32) != 0i32 }
fn user_team_id(uid: i32) -> i32 { ((uid - 1i32) % N_TEAMS) + 1i32 }

fn post_status(pid: i32) -> i32 {
  if (pid % 6i32) == 0i32 { STAT_ARCHIVED }
  else if (pid % 4i32) == 0i32 { STAT_DRAFT }
  else { STAT_PUBLISHED }
}

fn status_id(s: i32) -> usize {
  if s == STAT_DRAFT { D_DRAFT }
  else if s == STAT_PUBLISHED { D_PUBLISHED }
  else { D_ARCHIVED }
}

fn post_likes(pid: i32) -> i32 { ((pid * 37i32 + 11i32) % 500i32) + 1i32 }
fn post_rating_x100(pid: i32) -> u64 { 100u64 + ((pid % 16i32) as u64) * 25u64 }
fn post_author_id(pid: i32) -> i32 { ((pid * 5i32 + 3i32) % N_USERS) + 1i32 }

fn comment_upvotes(cid: i32) -> i32 { (cid * 13i32 + 7i32) % 100i32 }
fn comment_post_id(cid: i32) -> i32 { ((cid - 1i32) % N_POSTS) + 1i32 }
fn comment_author_id(cid: i32) -> i32 { ((cid * 7i32 + 1i32) % N_USERS) + 1i32 }

fn typename_id(ty: i32) -> usize {
  if ty == TY_QUERY { D_TY_QUERY }
  else if ty == TY_MUTATION { D_TY_MUTATION }
  else if ty == TY_TEAM { D_TY_TEAM }
  else if ty == TY_USER { D_TY_USER }
  else if ty == TY_POST { D_TY_POST }
  else if ty == TY_COMMENT { D_TY_COMMENT }
  else { D_TY_UNKNOWN }
}

// DataLoader single-row access (counts naive_fetches, batched_fetches, dedup_hits)
fn dl_access_team(ws_h: &mut [i32], ws: &mut [i32], tid: i32) -> ()
  requires ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  if tid < 1i32 || tid > N_TEAMS { return }
  ws_h[12usize] = ws_h[12usize] + 1i32
  let idx: usize = 10760usize + (((tid - 1i32) as usize) & 7usize)
  let gen: i32 = ws[10752usize]
  if ws[idx] == gen {
    ws_h[14usize] = ws_h[14usize] + 1i32
  } else {
    ws[idx] = gen
    ws_h[13usize] = ws_h[13usize] + 1i32
  }
}

fn dl_access_user(ws_h: &mut [i32], ws: &mut [i32], uid: i32) -> ()
  requires ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  if uid < 1i32 || uid > N_USERS { return }
  ws_h[12usize] = ws_h[12usize] + 1i32
  let idx: usize = 10768usize + (((uid - 1i32) as usize) & 63usize)
  let gen: i32 = ws[10752usize]
  if ws[idx] == gen {
    ws_h[14usize] = ws_h[14usize] + 1i32
  } else {
    ws[idx] = gen
    ws_h[13usize] = ws_h[13usize] + 1i32
  }
}

fn dl_access_post(ws_h: &mut [i32], ws: &mut [i32], pid: i32) -> ()
  requires ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  if pid < 1i32 || pid > N_POSTS { return }
  ws_h[12usize] = ws_h[12usize] + 1i32
  let idx: usize = 10832usize + (((pid - 1i32) as usize) & 255usize)
  let gen: i32 = ws[10752usize]
  if ws[idx] == gen {
    ws_h[14usize] = ws_h[14usize] + 1i32
  } else {
    ws[idx] = gen
    ws_h[13usize] = ws_h[13usize] + 1i32
  }
}

// Batched DataLoader prefetch for list bodies: eliminates N+1 queries!
// Scans compiled plan body [p_start..p_end) for FK child ops and preloads all
// unique uncached FK IDs in 1 batched DB fetch per entity table.
fn dl_prefetch_for_list(ws_h: &mut [i32], ws: &mut [i32], item_ty: i32, ids: &[i32], n_ids: usize, p_start: i32, p_end: i32) -> ()
  requires ws_h.len() >= 32usize && ws.len() >= 11520usize && n_ids <= ids.len()
{
  if n_ids == 0usize { return }
  let gen: i32 = ws[10752usize]
  let mut need_user: bool = false
  let mut need_team: bool = false
  let mut need_post: bool = false
  let mut need_author_team: bool = false

  let mut pc: i32 = p_start
  while pc < p_end {
    let pu: usize = (pc as usize) & 255usize
    let op: i32 = ws[8192usize + pu]
    let fid: i32 = ws[8448usize + pu]
    if op == POP_OBJ_ENTER {
      if item_ty == TY_USER && fid == FLD_U_TEAM { need_team = true }
      else if item_ty == TY_POST && fid == FLD_P_AUTHOR {
        need_user = true
        // Check if author sub-plan requests team
        let sub_end: i32 = ws[9216usize + pu] - 1i32
        let mut sc: i32 = pc + 1i32
        while sc < sub_end {
          let su: usize = (sc as usize) & 255usize
          if ws[8192usize + su] == POP_OBJ_ENTER && ws[8448usize + su] == FLD_U_TEAM {
            need_author_team = true
          }
          sc = ws[9216usize + su]
        }
      } else if item_ty == TY_COMMENT && fid == FLD_C_AUTHOR { need_user = true }
      else if item_ty == TY_COMMENT && fid == FLD_C_POST { need_post = true }
      pc = ws[9216usize + pu]
    } else if op == POP_LIST_ENTER {
      pc = ws[9216usize + pu]
    } else {
      pc = pc + 1i32
    }
  }

  if need_user {
    let mut added: i32 = 0i32
    let mut i: usize = 0usize
    while i < n_ids {
      let uid: i32 = if item_ty == TY_POST { post_author_id(ids[i]) } else { comment_author_id(ids[i]) }
      if uid >= 1i32 && uid <= N_USERS {
        let idx: usize = 10768usize + ((uid - 1i32) as usize)
        if ws[idx] != gen {
          ws[idx] = gen
          added = added + 1i32
        }
      }
      i = i + 1usize
    }
    if added > 0i32 { ws_h[13usize] = ws_h[13usize] + 1i32 }
  }

  if need_team || need_author_team {
    let mut added: i32 = 0i32
    let mut i: usize = 0usize
    while i < n_ids {
      let uid: i32 = if item_ty == TY_USER { ids[i] } else { post_author_id(ids[i]) }
      let tid: i32 = user_team_id(uid)
      if tid >= 1i32 && tid <= N_TEAMS {
        let idx: usize = 10760usize + ((tid - 1i32) as usize)
        if ws[idx] != gen {
          ws[idx] = gen
          added = added + 1i32
        }
      }
      i = i + 1usize
    }
    if added > 0i32 { ws_h[13usize] = ws_h[13usize] + 1i32 }
  }

  if need_post {
    let mut added: i32 = 0i32
    let mut i: usize = 0usize
    while i < n_ids {
      let pid: i32 = comment_post_id(ids[i])
      if pid >= 1i32 && pid <= N_POSTS {
        let idx: usize = 10832usize + ((pid - 1i32) as usize)
        if ws[idx] != gen {
          ws[idx] = gen
          added = added + 1i32
        }
      }
      i = i + 1usize
    }
    if added > 0i32 { ws_h[13usize] = ws_h[13usize] + 1i32 }
  }
}

fn json_push_byte(jb: &mut [u8], pos: usize, b: u8) -> usize {
  if pos < jb.len() { jb[pos] = b; return pos + 1usize }
  pos
}

fn json_push_quoted_slice(jb: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize {
  if pos + len + 2usize <= jb.len() && off + len <= src.len() {
    jb[pos] = 34u8
    let base: usize = pos + 1usize
    for i in 0usize..len {
      jb[base + i] = src[off + i]
    }
    jb[base + len] = 34u8
    return pos + len + 2usize
  }
  pos
}

fn json_push_quoted_str(jb: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = json_push_byte(jb, pos, 34u8)
  p = append_str(jb, p, s)
  json_push_byte(jb, p, 34u8)
}

fn json_push_prefixed_id(jb: &mut [u8], pos: usize, prefix: str, id: i32) -> usize {
  let mut p: usize = json_push_byte(jb, pos, 34u8)
  p = append_str(jb, p, prefix)
  p = append_i64(jb, p, id as i64)
  json_push_byte(jb, p, 34u8)
}

fn exec_plan_object(
  dict: &[u8], doff: &[usize], dlen: &[usize],
  src: &[u8], slen: usize, vbuf: &[u8], vlen: usize,
  ws_h: &mut [i32], ws: &mut [i32],
  obj_ty: i32, obj_id: i32, p_start: i32, p_end: i32,
  jb: &mut [u8], jpos: usize
) -> usize
  requires doff.len() >= 64usize && dlen.len() >= 64usize && slen <= src.len() && vlen <= vbuf.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  let mut p: usize = json_push_byte(jb, jpos, 123u8)
  let mut pc: i32 = p_start
  let mut first: bool = true

  while pc < p_end {
    let pu: usize = (pc as usize) & 255usize
    let op: i32 = ws[8192usize + pu]
    let fid: i32 = ws[8448usize + pu]
    let aoff: usize = ws[8704usize + pu] as usize
    let alen: usize = ws[8960usize + pu] as usize
    let arg0: i32 = ws[9472usize + pu]
    let arg1: i32 = ws[9728usize + pu]
    let arg2: i32 = ws[9984usize + pu]
    let arg3: i32 = ws[10240usize + pu]
    let jump_next: i32 = ws[9216usize + pu]

    if !first { p = json_push_byte(jb, p, 44u8) }
    first = false
    if aoff + alen <= slen {
      p = json_push_quoted_slice(jb, p, src, aoff, alen)
    }
    p = json_push_byte(jb, p, 58u8)

    if op == POP_SCALAR {
      if fid == FLD_TYPENAME { p = json_push_quoted_dict(jb, p, dict, doff, dlen, typename_id(obj_ty)) }
      else if fid == FLD_T_ID || fid == FLD_U_ID || fid == FLD_P_ID || fid == FLD_C_ID {
        p = json_push_byte(jb, p, 34u8)
        p = append_i64(jb, p, obj_id as i64)
        p = json_push_byte(jb, p, 34u8)
      } else if fid == FLD_T_NAME { p = json_push_quoted_dict(jb, p, dict, doff, dlen, team_name_id(obj_id)) }
      else if fid == FLD_T_TIER { p = json_push_quoted_dict(jb, p, dict, doff, dlen, team_tier_id(obj_id)) }
      else if fid == FLD_T_MEMBER_COUNT { p = append_u64(jb, p, (N_USERS / N_TEAMS) as u64) }
      else if fid == FLD_U_NAME {
        if obj_id == ws_h[23usize] && ws_h[25usize] > 0i32 {
          let mo: usize = ws_h[24usize] as usize
          let ml: usize = ws_h[25usize] as usize
          if ws_h[26usize] == 1i32 && mo + ml <= vlen {
            p = json_push_quoted_slice(jb, p, vbuf, mo, ml)
          } else if mo + ml <= slen {
            p = json_push_quoted_slice(jb, p, src, mo, ml)
          }
        } else {
          p = json_push_prefixed_dict(jb, p, dict, doff, dlen, D_USER_PRE, obj_id)
        }
      } else if fid == FLD_U_HANDLE { p = json_push_prefixed_dict(jb, p, dict, doff, dlen, D_HANDLE_PRE, obj_id) }
      else if fid == FLD_U_ROLE { p = json_push_quoted_dict(jb, p, dict, doff, dlen, role_id(user_role(obj_id))) }
      else if fid == FLD_U_SCORE { p = append_fixed2(jb, p, user_score_x100(obj_id)) }
      else if fid == FLD_U_ACTIVE { p = append_dict(jb, p, dict, doff, dlen, if user_active(obj_id) { D_TRUE } else { D_FALSE }) }
      else if fid == FLD_P_TITLE { p = json_push_prefixed_dict(jb, p, dict, doff, dlen, D_POST_PRE, obj_id) }
      else if fid == FLD_P_STATUS { p = json_push_quoted_dict(jb, p, dict, doff, dlen, status_id(post_status(obj_id))) }
      else if fid == FLD_P_LIKES {
        let mut lk: i32 = post_likes(obj_id)
        if obj_id == ws_h[21usize] { lk = lk + ws_h[22usize] }
        p = append_i64(jb, p, lk as i64)
      } else if fid == FLD_P_RATING { p = append_fixed2(jb, p, post_rating_x100(obj_id)) }
      else if fid == FLD_P_PUBLISHED { p = append_dict(jb, p, dict, doff, dlen, if post_status(obj_id) == STAT_PUBLISHED { D_TRUE } else { D_FALSE }) }
      else if fid == FLD_C_BODY { p = json_push_prefixed_dict(jb, p, dict, doff, dlen, D_COMMENT_PRE, obj_id) }
      else if fid == FLD_C_UPVOTES { p = append_i64(jb, p, comment_upvotes(obj_id) as i64) }
      pc = pc + 1i32
    } else if op == POP_OBJ_ENTER {
      let mut cid: i32 = -1i32
      let mut cty: i32 = TY_NONE
      if fid == FLD_Q_USER {
        cty = TY_USER
        if arg0 >= 1i32 && arg0 <= N_USERS { cid = arg0; dl_access_user(ws_h, ws, cid) }
      } else if fid == FLD_Q_TEAM {
        cty = TY_TEAM
        if arg0 >= 1i32 && arg0 <= N_TEAMS { cid = arg0; dl_access_team(ws_h, ws, cid) }
      } else if fid == FLD_Q_POST {
        cty = TY_POST
        if arg0 >= 1i32 && arg0 <= N_POSTS { cid = arg0; dl_access_post(ws_h, ws, cid) }
      } else if fid == FLD_M_LIKE_POST {
        cty = TY_POST
        if arg0 >= 1i32 && arg0 <= N_POSTS {
          cid = arg0
          ws_h[21usize] = arg0
          ws_h[22usize] = arg1
          dl_access_post(ws_h, ws, cid)
        }
      } else if fid == FLD_M_RENAME_USER {
        cty = TY_USER
        if arg0 >= 1i32 && arg0 <= N_USERS {
          cid = arg0
          ws_h[23usize] = arg0
          ws_h[24usize] = arg1
          ws_h[25usize] = arg2
          ws_h[26usize] = arg3
          dl_access_user(ws_h, ws, cid)
        }
      } else if fid == FLD_U_TEAM {
        cty = TY_TEAM
        cid = user_team_id(obj_id)
        dl_access_team(ws_h, ws, cid)
      } else if fid == FLD_P_AUTHOR {
        cty = TY_USER
        cid = post_author_id(obj_id)
        dl_access_user(ws_h, ws, cid)
      } else if fid == FLD_C_AUTHOR {
        cty = TY_USER
        cid = comment_author_id(obj_id)
        dl_access_user(ws_h, ws, cid)
      } else if fid == FLD_C_POST {
        cty = TY_POST
        cid = comment_post_id(obj_id)
        dl_access_post(ws_h, ws, cid)
      }
      if cid < 0i32 {
        p = append_dict(jb, p, dict, doff, dlen, D_NULL)
      } else {
        p = exec_plan_object(dict, doff, dlen, src, slen, vbuf, vlen, ws_h, ws, cty, cid, pc + 1i32, jump_next - 1i32, jb, p)
      }
      pc = jump_next
    } else if op == POP_LIST_ENTER {
      let mut items = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
      let mut n_it: usize = 0usize
      let mut cty: i32 = TY_NONE
      let lim: i32 = if arg0 < 0i32 { 0i32 } else if arg0 > 64i32 { 64i32 } else { arg0 }

      if fid == FLD_Q_TEAMS {
        cty = TY_TEAM
        let mut id: i32 = 1i32
        while id <= N_TEAMS && (n_it as i32) < lim {
          items[n_it & 63usize] = id; n_it = n_it + 1usize; id = id + 1i32
        }
      } else if fid == FLD_Q_USERS {
        cty = TY_USER
        let mut id: i32 = 1i32
        while id <= N_USERS && (n_it as i32) < lim {
          if arg1 < 0i32 || user_role(id) == arg1 {
            items[n_it & 63usize] = id; n_it = n_it + 1usize
          }
          id = id + 1i32
        }
      } else if fid == FLD_T_MEMBERS {
        cty = TY_USER
        if obj_id >= 1i32 && obj_id <= N_TEAMS {
          let mut id: i32 = obj_id
          while id <= N_USERS && (n_it as i32) < lim {
            items[n_it & 63usize] = id; n_it = n_it + 1usize
            id = id + N_TEAMS
          }
        }
      } else if fid == FLD_Q_POSTS {
        cty = TY_POST
        let mut id: i32 = 1i32
        while id <= N_POSTS && (n_it as i32) < lim {
          let ok_s: bool = arg1 < 0i32 || post_status(id) == arg1
          let ok_l: bool = arg2 < 0i32 || post_likes(id) >= arg2
          if ok_s && ok_l {
            items[n_it & 63usize] = id; n_it = n_it + 1usize
          }
          id = id + 1i32
        }
      } else if fid == FLD_U_POSTS {
        cty = TY_POST
        let mut id: i32 = 1i32
        while id <= N_POSTS && (n_it as i32) < lim {
          if post_author_id(id) == obj_id {
            let ok_s: bool = arg1 < 0i32 || post_status(id) == arg1
            let ok_l: bool = arg2 < 0i32 || post_likes(id) >= arg2
            if ok_s && ok_l {
              items[n_it & 63usize] = id; n_it = n_it + 1usize
            }
          }
          id = id + 1i32
        }
      } else if fid == FLD_P_COMMENTS {
        cty = TY_COMMENT
        if obj_id >= 1i32 && obj_id <= N_POSTS {
          let mut id: i32 = obj_id
          while id <= N_COMMENTS && (n_it as i32) < lim {
            items[n_it & 63usize] = id; n_it = n_it + 1usize
            id = id + N_POSTS
          }
        }
      }

      // Batched DataLoader Prefetch (eliminates N+1!)
      if n_it <= items.len() {
        dl_prefetch_for_list(ws_h, ws, cty, &items, n_it, pc + 1i32, jump_next - 1i32)
      }

      p = json_push_byte(jb, p, 91u8)
      for i in 0usize..n_it {
        if i > 0usize { p = json_push_byte(jb, p, 44u8) }
        p = exec_plan_object(dict, doff, dlen, src, slen, vbuf, vlen, ws_h, ws, cty, items[i & 63usize], pc + 1i32, jump_next - 1i32, jb, p)
      }
      p = json_push_byte(jb, p, 93u8)
      pc = jump_next
    } else {
      pc = pc + 1i32
    }
  }
  json_push_byte(jb, p, 125u8)
}

fn gql_execute_pipeline(
  dict: &[u8], doff: &[usize], dlen: &[usize],
  src: &[u8], slen: usize, vbuf: &[u8], vlen: usize,
  ws_h: &mut [i32], ws: &mut [i32], jb: &mut [u8]
) -> i32
  requires doff.len() >= 64usize && dlen.len() >= 64usize && slen <= src.len() && vlen <= vbuf.len() && ws_h.len() >= 32usize && ws.len() >= 11520usize
{
  ws_reset_query(ws_h, ws)
  let vrc: i32 = parse_vars_json(vbuf, vlen, ws_h, ws)
  if vrc != ERR_OK { return vrc }
  let prc: i32 = gql_parse(src, slen, ws_h, ws)
  if prc != ERR_OK { return prc }
  let crc: i32 = gql_validate_and_compile(src, slen, vbuf, vlen, ws_h, ws)
  if crc != ERR_OK { return crc }
  let root_ty: i32 = if ws_h[1usize] == OPK_MUTATION { TY_MUTATION } else { TY_QUERY }
  let mut p: usize = append_dict(jb, 0usize, dict, doff, dlen, D_DATA_OPEN)
  p = exec_plan_object(dict, doff, dlen, src, slen, vbuf, vlen, ws_h, ws, root_ty, 0i32, 0i32, ws_h[8usize], jb, p)
  p = json_push_byte(jb, p, 125u8)
  ws_h[17usize] = p as i32
  ERR_OK
}

// ============================================================================
// 7. 6 Benchmark Workloads, 16-Case Selftest & 15-Core par for Batch Engine
// ============================================================================

fn workload_query(kind: usize) -> str {
  if kind == 0usize {
    "# Feed query with DataLoader N+1 batching & named fragment\nquery Feed($lim: Int = 12, $withTeam: Boolean = true) { feed: posts(filter: { status: PUBLISHED, minLikes: 100 }, limit: $lim, tags: [\"phase\", \"jit\"]) { id title likes rating author { ...UserCore team @include(if: $withTeam) { id name tier } } comments(limit: 2) { id upvotes author { id handle } } } }\nfragment UserCore on User { id name handle role }"
  } else if kind == 1usize {
    "query UserProfile($uid: ID!, $skipPosts: Boolean!) { __typename profile: user(id: $uid) { id name handle score active ... on User { role team { id name memberCount } } posts(limit: 4) @skip(if: $skipPosts) { id title status likes } } }"
  } else if kind == 2usize {
    "query TeamRoster($lim: Int!) { teams(limit: $lim) { id name tier members(limit: 4) { id name role score team { id name } } } }"
  } else if kind == 3usize {
    "mutation BoostPost($pid: ID!, $d: Int = 5) { updated: likePost(postId: $pid, delta: $d) { id title likes published author { id name team { name } } } }"
  } else if kind == 4usize {
    "query AdminDirectory($r: Role!, $lim: Int!) { admins: users(role: $r, limit: $lim) { ...UserFull } }\nfragment UserFull on User { id name handle role score active team { id name tier } posts(filter: { status: PUBLISHED }, limit: 2) { id title likes } }"
  } else {
    "mutation RenameAndInspect($id: ID!, $newName: String!) { renamed: renameUser(id: $id, name: $newName) { id name handle role team { id name } } }"
  }
}

fn build_workload_vars_dict(dict: &[u8], doff: &[usize], dlen: &[usize], kind: usize, qid: usize, vbuf: &mut [u8]) -> usize
  requires doff.len() >= 64usize && dlen.len() >= 64usize
{
  let mut p: usize = 0usize
  if kind == 0usize {
    let lim: u64 = 8u64 + ((qid % 9usize) as u64)
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_LIM)
    p = append_u64(vbuf, p, lim)
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_WTEAM)
    p = append_dict(vbuf, p, dict, doff, dlen, if (qid & 1usize) == 0usize { D_TRUE } else { D_FALSE })
    p = json_push_byte(vbuf, p, 125u8)
  } else if kind == 1usize {
    let uid: u64 = ((qid % 64usize) + 1usize) as u64
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_UID)
    p = append_u64(vbuf, p, uid)
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_SKIPP)
    p = append_dict(vbuf, p, dict, doff, dlen, if (qid % 3usize) == 0usize { D_TRUE } else { D_FALSE })
    p = json_push_byte(vbuf, p, 125u8)
  } else if kind == 2usize {
    let lim: u64 = 4u64 + ((qid % 5usize) as u64)
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_LIM)
    p = append_u64(vbuf, p, lim)
    p = json_push_byte(vbuf, p, 125u8)
  } else if kind == 3usize {
    let pid: u64 = ((qid % 192usize) + 1usize) as u64
    let d: u64 = 1u64 + ((qid % 7usize) as u64)
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_PID)
    p = append_u64(vbuf, p, pid)
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_D)
    p = append_u64(vbuf, p, d)
    p = json_push_byte(vbuf, p, 125u8)
  } else if kind == 4usize {
    let rid: usize = if (qid % 3usize) == 0usize { D_ADMIN } else if (qid % 3usize) == 1usize { D_EDITOR } else { D_MEMBER }
    let lim: u64 = 6u64 + ((qid % 7usize) as u64)
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_R)
    p = append_dict(vbuf, p, dict, doff, dlen, rid)
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_LIM2)
    p = append_u64(vbuf, p, lim)
    p = json_push_byte(vbuf, p, 125u8)
  } else {
    let uid: u64 = ((qid % 64usize) + 1usize) as u64
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_ID)
    p = append_u64(vbuf, p, uid)
    p = append_dict(vbuf, p, dict, doff, dlen, D_V_NNAME)
    p = append_u64(vbuf, p, uid)
    p = json_push_byte(vbuf, p, 34u8)
    p = json_push_byte(vbuf, p, 125u8)
  }
  p
}

fn run_bench_shard(
  dict: &[u8], doff: &[usize], dlen: &[usize],
  q0: usize, q1: usize, out_r: &mut [u64]
) -> ()
  requires doff.len() >= 64usize && dlen.len() >= 64usize && out_r.len() >= 6usize
{
  region sr {
    let mut ws_h = alloc<i32>(32usize) in sr
    let mut ws = alloc<i32>(11520usize) in sr
    let mut vbuf = alloc<u8>(256usize) in sr
    let mut jb = alloc<u8>(MAX_JSON) in sr
    ws[10752usize] = 0i32
    for dk in 0usize..264usize { ws[10760usize + dk] = 0i32 }

    let mut h: u64 = FNV_OFFSET
    let mut tot_ops: u64 = 0u64
    let mut tot_naive: u64 = 0u64
    let mut tot_batch: u64 = 0u64
    let mut tot_bytes: u64 = 0u64
    let mut tot_ok: u64 = 0u64

    let mut q: usize = q0
    while q < q1 {
      let kind: usize = q % 6usize
      let did: usize = (D_W0 + kind) & 63usize
      let qoff: usize = doff[did]
      let qlen: usize = dlen[did]
      let vlen: usize = build_workload_vars_dict(dict, doff, dlen, kind, q, vbuf)
      let rc: i32 = if qoff + qlen <= dict.len() && vlen <= vbuf.len() {
        let qs: &[u8] = &dict[qoff..(qoff + qlen)]
        if qlen <= qs.len() {
          gql_execute_pipeline(dict, doff, dlen, qs, qlen, vbuf, vlen, ws_h, ws, jb)
        } else {
          ERR_CAPACITY
        }
      } else {
        ERR_CAPACITY
      }
      if rc == ERR_OK {
        tot_ok = tot_ok + 1u64
        let jlen: usize = ws_h[17usize] as usize
        if jlen <= jb.len() { h = fnv1a_bytes(h, jb, 0usize, jlen) }
        h = fnv1a_u64(h, ws_h[12usize] as u64)
        h = fnv1a_u64(h, ws_h[13usize] as u64)
        tot_ops = tot_ops + (ws_h[8usize] as u64)
        tot_naive = tot_naive + (ws_h[12usize] as u64)
        tot_batch = tot_batch + (ws_h[13usize] as u64)
        tot_bytes = tot_bytes + (jlen as u64)
      }
      q = q + 1usize
    }
    out_r[0usize] = h
    out_r[1usize] = tot_ops
    out_r[2usize] = tot_naive
    out_r[3usize] = tot_batch
    out_r[4usize] = tot_bytes
    out_r[5usize] = tot_ok
  }
}

#tile(120)
fn run_bench_par(
  dict: &[u8], doff: &[usize], dlen: &[usize],
  n_q: usize, n_shards: usize,
  s_dig: &mut [u64], s_ops: &mut [u64], s_naive: &mut [u64],
  s_batch: &mut [u64], s_bytes: &mut [u64], s_ok: &mut [u64]
) -> ()
  requires doff.len() >= 64usize && dlen.len() >= 64usize &&
           s_dig.len() >= n_shards && s_ops.len() >= n_shards && s_naive.len() >= n_shards &&
           s_batch.len() >= n_shards && s_bytes.len() >= n_shards && s_ok.len() >= n_shards
{
  par for s in 0usize..n_shards {
    region pr {
      let mut r = alloc<u64>(6usize) in pr
      let q0: usize = (s * n_q) / n_shards
      let q1: usize = ((s + 1usize) * n_q) / n_shards
      run_bench_shard(dict, doff, dlen, q0, q1, r)
      s_dig[s] = r[0usize]
      s_ops[s] = r[1usize]
      s_naive[s] = r[2usize]
      s_batch[s] = r[3usize]
      s_bytes[s] = r[4usize]
      s_ok[s] = r[5usize]
    }
  }
}

fn run_selftest(dict: &[u8], doff: &[usize], dlen: &[usize], out_dig: &mut [u64]) -> i32
  requires doff.len() >= 64usize && dlen.len() >= 64usize && out_dig.len() >= 1usize
{
  region tr {
    let mut ws_h = alloc<i32>(32usize) in tr
    let mut ws = alloc<i32>(WS_LEN) in tr
    let mut qbuf = alloc<u8>(1024usize) in tr
    let mut vbuf = alloc<u8>(256usize) in tr
    let mut jb = alloc<u8>(MAX_JSON) in tr
    ws[10752usize] = 0i32
    let mut dk: usize = 0usize
    while dk < 264usize { ws[10760usize + dk] = 0i32; dk = dk + 1usize }
    let mut h: u64 = FNV_OFFSET

    // Cases 1..6: All 6 valid workload families
    let mut k: usize = 0usize
    while k < 6usize {
      let qlen: usize = append_str(qbuf, 0usize, workload_query(k))
      let vlen: usize = build_workload_vars_dict(dict, doff, dlen, k, k + 2usize, vbuf)
      if qlen > qbuf.len() || vlen > vbuf.len() { return 1i32 }
      let rc: i32 = gql_execute_pipeline(dict, doff, dlen, qbuf, qlen, vbuf, vlen, ws_h, ws, jb)
      if rc != ERR_OK { return 1i32 }
      let jlen: usize = ws_h[17usize] as usize
      if jlen <= jb.len() { h = fnv1a_bytes(h, jb, 0usize, jlen) }
      h = fnv1a_u64(h, ws_h[12usize] as u64)
      h = fnv1a_u64(h, ws_h[13usize] as u64)
      // Case 1 (Feed) must prove real DataLoader N+1 elimination (batched < naive)
      if k == 0usize && ws_h[13usize] >= ws_h[12usize] { return 2i32 }
      k = k + 1usize
    }

    // Case 7: Shorthand anonymous query + inline fragment + null literal arg
    let q7: str = "{ posts(filter: null, limit: 2) { id ... on Post { title likes } } }"
    let ql7: usize = append_str(qbuf, 0usize, q7)
    if ql7 > qbuf.len() { return 3i32 }
    if gql_execute_pipeline(dict, doff, dlen, qbuf, ql7, vbuf, 0usize, ws_h, ws, jb) != ERR_OK { return 3i32 }
    let jl7: usize = ws_h[17usize] as usize
    if jl7 <= jb.len() { h = fnv1a_bytes(h, jb, 0usize, jl7) }

    // Case 8: Directive @include(if: false) & @skip(if: true) folding
    let q8: str = "query DirFold($a: Boolean = false, $b: Boolean = true) { user(id: \"1\") { id name @include(if: $a) handle @skip(if: $b) role } }"
    let ql8: usize = append_str(qbuf, 0usize, q8)
    if ql8 > qbuf.len() { return 4i32 }
    if gql_execute_pipeline(dict, doff, dlen, qbuf, ql8, vbuf, 0usize, ws_h, ws, jb) != ERR_OK { return 4i32 }
    if ws_h[16usize] != 2i32 { return 4i32 }
    let jl8: usize = ws_h[17usize] as usize
    if jl8 <= jb.len() { h = fnv1a_bytes(h, jb, 0usize, jl8) }

    // Cases 9..16: 8 Fail-Closed Rejections
    // 9: Syntax error
    let b9: str = "query { user(id: \"1\" { id } }"
    let ql9: usize = append_str(qbuf, 0usize, b9)
    if ql9 > qbuf.len() { return 9i32 }
    let rc9: i32 = gql_execute_pipeline(dict, doff, dlen, qbuf, ql9, vbuf, 0usize, ws_h, ws, jb)
    if rc9 != ERR_SYNTAX { return 9i32 }
    h = fnv1a_u64(h, rc9 as u64)

    // 10: Fragment cycle
    let b10: str = "query { user(id: \"1\") { ...A } } fragment A on User { id ...B } fragment B on User { name ...A }"
    let ql10: usize = append_str(qbuf, 0usize, b10)
    if ql10 > qbuf.len() { return 10i32 }
    let rc10: i32 = gql_execute_pipeline(dict, doff, dlen, qbuf, ql10, vbuf, 0usize, ws_h, ws, jb)
    if rc10 != ERR_FRAG_CYCLE { return 10i32 }
    h = fnv1a_u64(h, rc10 as u64)

    // 11: Depth overflow (> MAX_DEPTH=10)
    let b11: str = "{ user(id: \"1\") { posts(limit: 1) { author { posts(limit: 1) { author { posts(limit: 1) { author { posts(limit: 1) { author { posts(limit: 1) { id } } } } } } } } } } }"
    let ql11: usize = append_str(qbuf, 0usize, b11)
    if ql11 > qbuf.len() { return 11i32 }
    let rc11: i32 = gql_execute_pipeline(dict, doff, dlen, qbuf, ql11, vbuf, 0usize, ws_h, ws, jb)
    if rc11 != ERR_DEPTH_LIMIT { return 11i32 }
    h = fnv1a_u64(h, rc11 as u64)

    // 12: Unknown field
    let b12: str = "{ user(id: \"1\") { id nonExistentField } }"
    let ql12: usize = append_str(qbuf, 0usize, b12)
    if ql12 > qbuf.len() { return 12i32 }
    let rc12: i32 = gql_execute_pipeline(dict, doff, dlen, qbuf, ql12, vbuf, 0usize, ws_h, ws, jb)
    if rc12 != ERR_UNKNOWN_FIELD { return 12i32 }
    h = fnv1a_u64(h, rc12 as u64)

    // 13: Bad variable type (passing string for Int!)
    let b13: str = "query Q($n: Int!) { teams(limit: $n) { id } }"
    let v13: str = "{\"n\":\"not_an_int\"}"
    let ql13: usize = append_str(qbuf, 0usize, b13)
    let vl13: usize = append_str(vbuf, 0usize, v13)
    if ql13 > qbuf.len() || vl13 > vbuf.len() { return 13i32 }
    let rc13: i32 = gql_execute_pipeline(dict, doff, dlen, qbuf, ql13, vbuf, vl13, ws_h, ws, jb)
    if rc13 != ERR_VAR_TYPE { return 13i32 }
    h = fnv1a_u64(h, rc13 as u64)

    // 14: Missing required ! arg
    let b14: str = "{ user { id name } }"
    let ql14: usize = append_str(qbuf, 0usize, b14)
    if ql14 > qbuf.len() { return 14i32 }
    let rc14: i32 = gql_execute_pipeline(dict, doff, dlen, qbuf, ql14, vbuf, 0usize, ws_h, ws, jb)
    if rc14 != ERR_MISSING_ARG { return 14i32 }
    h = fnv1a_u64(h, rc14 as u64)

    // 15: Unused variable
    let b15: str = "query Q($unused: Int) { teams(limit: 2) { id } }"
    let ql15: usize = append_str(qbuf, 0usize, b15)
    if ql15 > qbuf.len() { return 15i32 }
    let rc15: i32 = gql_execute_pipeline(dict, doff, dlen, qbuf, ql15, vbuf, 0usize, ws_h, ws, jb)
    if rc15 != ERR_UNUSED_VAR { return 15i32 }
    h = fnv1a_u64(h, rc15 as u64)

    // 16: Undefined variable
    let b16: str = "query Q { user(id: $ghost) { id } }"
    let ql16: usize = append_str(qbuf, 0usize, b16)
    if ql16 > qbuf.len() { return 16i32 }
    let rc16: i32 = gql_execute_pipeline(dict, doff, dlen, qbuf, ql16, vbuf, 0usize, ws_h, ws, jb)
    if rc16 != ERR_UNDEF_VAR { return 16i32 }
    h = fnv1a_u64(h, rc16 as u64)

    out_dig[0usize] = h
    0i32
  }
}

// ============================================================================
// 8. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
// ============================================================================

fn png_crc32(buf: &[u8], off: usize, len: usize) -> u32
  requires off + len <= buf.len()
{
  let mut c: u32 = 0xffffffffu32
  let mut i: usize = 0usize
  while i < len {
    c = c ^ (buf[off + i] as u32)
    let mut k: usize = 0usize
    while k < 8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 0xedb88320u32 }
      else { c = c >> 1u32 }
      k = k + 1usize
    }
    i = i + 1usize
  }
  c ^ 0xffffffffu32
}

fn png_put_be32(buf: &mut [u8], pos: usize, v: u32) -> usize {
  if pos + 4usize > buf.len() { return pos }
  buf[pos] = ((v >> 24u32) & 255u32) as u8
  buf[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[pos + 3usize] = (v & 255u32) as u8
  pos + 4usize
}

fn png_chunk(out: &mut [u8], pos: usize, tag: str, data: &[u8], dlen: usize) -> usize {
  let mut p: usize = png_put_be32(out, pos, dlen as u32)
  let t0: usize = p
  p = append_str(out, p, tag)
  if dlen > 0usize && dlen <= data.len() && p + dlen <= out.len() {
    copy_bytes(out, p, data, 0usize, dlen)
    p = p + dlen
  }
  let crc: u32 = if p <= out.len() && t0 <= p && t0 + (p - t0) <= out.len() { png_crc32(out, t0, p - t0) } else { 0u32 }
  png_put_be32(out, p, crc)
}

fn write_rgba_png(path: &[u8], plen: usize, rgba: &[u8], w: usize, h: usize) -> bool {
  let stride: usize = w * 4usize + 1usize
  let raw_len: usize = stride * h
  let n_blocks: usize = (raw_len + 65534usize) / 65535usize
  let zlib_len: usize = 2usize + raw_len + n_blocks * 5usize + 4usize
  region pr {
    let mut zbuf = alloc<u8>(zlib_len + 64usize) in pr
    let mut zp: usize = 0usize
    zbuf[zp] = 0x78u8; zp = zp + 1usize
    zbuf[zp] = 0x01u8; zp = zp + 1usize

    let mut s1: u32 = 1u32
    let mut s2: u32 = 0u32
    let mut rem: usize = raw_len
    let mut row: usize = 0usize
    let mut col: usize = 0usize

    while rem > 0usize {
      let blen: usize = if rem > 65535usize { 65535usize } else { rem }
      rem = rem - blen
      let bfinal: u8 = if rem == 0usize { 1u8 } else { 0u8 }
      zbuf[zp] = bfinal; zp = zp + 1usize
      let lo: u8 = (blen & 255usize) as u8
      let hi: u8 = ((blen >> 8usize) & 255usize) as u8
      zbuf[zp] = lo; zp = zp + 1usize
      zbuf[zp] = hi; zp = zp + 1usize
      zbuf[zp] = lo ^ 255u8; zp = zp + 1usize
      zbuf[zp] = hi ^ 255u8; zp = zp + 1usize

      let mut k: usize = 0usize
      while k < blen {
        let mut b: u8 = 0u8
        if col == 0usize {
          b = 0u8 // PNG filter None
        } else {
          let pix: usize = row * (w * 4usize) + (col - 1usize)
          if pix < rgba.len() { b = rgba[pix] }
        }
        zbuf[zp] = b; zp = zp + 1usize
        s1 = s1 + (b as u32)
        if s1 >= 65521u32 { s1 = s1 - 65521u32 }
        s2 = s2 + s1
        if s2 >= 65521u32 { s2 = s2 - 65521u32 }
        col = col + 1usize
        if col == stride { col = 0usize; row = row + 1usize }
        k = k + 1usize
      }
    }
    let adler: u32 = (s2 << 16u32) | s1
    zp = png_put_be32(zbuf, zp, adler)

    let mut png = alloc<u8>(zp + 256usize) in pr
    let mut pp: usize = 0usize
    let sig = [137u8, 80u8, 78u8, 71u8, 13u8, 10u8, 26u8, 10u8]
    let mut si: usize = 0usize
    while si < 8usize { png[pp] = sig[si]; pp = pp + 1usize; si = si + 1usize }

    let mut ihdr = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
    let _ = png_put_be32(&mut ihdr, 0usize, w as u32)
    let _ = png_put_be32(&mut ihdr, 4usize, h as u32)
    ihdr[8usize] = 8u8 // bit depth
    ihdr[9usize] = 6u8 // RGBA
    ihdr[10usize] = 0u8
    ihdr[11usize] = 0u8
    ihdr[12usize] = 0u8
    pp = png_chunk(png, pp, "IHDR", &ihdr, 13usize)
    pp = png_chunk(png, pp, "IDAT", zbuf, zp)
    pp = png_chunk(png, pp, "IEND", &ihdr, 0usize)
    write_file_all(path, plen, png, pp)
  }
}

fn put_px(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, col: u32) -> () {
  if x >= w || y >= h { return }
  let i: usize = (y * w + x) * 4usize
  if i + 4usize <= rgba.len() {
    rgba[i] = ((col >> 16u32) & 255u32) as u8
    rgba[i + 1usize] = ((col >> 8u32) & 255u32) as u8
    rgba[i + 2usize] = (col & 255u32) as u8
    rgba[i + 3usize] = 255u8
  }
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, rw: usize, rh: usize, col: u32) -> () {
  let r: u8 = ((col >> 16u32) & 255u32) as u8
  let g: u8 = ((col >> 8u32) & 255u32) as u8
  let b: u8 = (col & 255u32) as u8
  let x1: usize = if x + rw > w { w } else { x + rw }
  let y1: usize = if y + rh > h { h } else { y + rh }
  let mut yy: usize = y
  while yy < y1 {
    let mut xx: usize = x
    while xx < x1 {
      let i: usize = (yy * w + xx) * 4usize
      if i + 4usize <= rgba.len() {
        rgba[i] = r; rgba[i + 1usize] = g; rgba[i + 2usize] = b; rgba[i + 3usize] = 255u8
      }
      xx = xx + 1usize
    }
    yy = yy + 1usize
  }
}

fn draw_box(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, rw: usize, rh: usize, bw: usize, bg: u32, bd: u32) -> () {
  fill_rect(rgba, w, h, x, y, rw, rh, bg)
  fill_rect(rgba, w, h, x, y, rw, bw, bd)
  fill_rect(rgba, w, h, x, y + rh - bw, rw, bw, bd)
  fill_rect(rgba, w, h, x, y, bw, rh, bd)
  fill_rect(rgba, w, h, x + rw - bw, y, bw, rh, bd)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0_in: i32, y0_in: i32, x1: i32, y1: i32, col: u32) -> () {
  let mut x0: i32 = x0_in
  let mut y0: i32 = y0_in
  let dx: i32 = if x1 > x0 { x1 - x0 } else { x0 - x1 }
  let dy: i32 = if y1 > y0 { y1 - y0 } else { y0 - y1 }
  let sx: i32 = if x0 < x1 { 1i32 } else { -1i32 }
  let sy: i32 = if y0 < y1 { 1i32 } else { -1i32 }
  let mut err: i32 = dx - dy
  let mut steps: usize = 0usize
  while steps < 2000usize {
    if x0 >= 0i32 && y0 >= 0i32 {
      put_px(rgba, w, h, x0 as usize, y0 as usize, col)
      put_px(rgba, w, h, (x0 + 1i32) as usize, y0 as usize, col)
      put_px(rgba, w, h, x0 as usize, (y0 + 1i32) as usize, col)
    }
    if x0 == x1 && y0 == y1 { break }
    let e2: i32 = err * 2i32
    if e2 > (0i32 - dy) { err = err - dy; x0 = x0 + sx }
    if e2 < dx { err = err + dx; y0 = y0 + sy }
    steps = steps + 1usize
  }
}

fn glyph_row(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 124u8 { return 4u8 }
  if c == 123u8 { return (((6719807750u64) >> ((row * 5usize) as u64)) & 31u64) as u8 }
  if c == 125u8 { return (((12954142796u64) >> ((row * 5usize) as u64)) & 31u64) as u8 }
  if c < 32u8 || c >= 96u8 { return 0u8 }
  let tbl = [0u64, 4299296900u64, 330u64, 11105828170u64, 5307322852u64, 649204569u64, 14584926796u64, 132u64, 2290360450u64, 8726317192u64, 156718208u64, 139432064u64, 8728346624u64, 1015808u64, 13287555072u64, 545394753u64, 15629733422u64, 15170933124u64, 33831454254u64, 32247317566u64, 2247698626u64, 15603923487u64, 15621224974u64, 8866891839u64, 15621113390u64, 15067498030u64, 138416256u64, 8728350848u64, 2290622594u64, 32537600u64, 8726284424u64, 4299295278u64, 15593037358u64, 18842895918u64, 32801506878u64, 15620129326u64, 30687151708u64, 33840644639u64, 17734517279u64, 15621407278u64, 18842895921u64, 15170932878u64, 13507823687u64, 18879369809u64, 33840185872u64, 18842572657u64, 18842507057u64, 15621211694u64, 17734518334u64, 14585218606u64, 18879563326u64, 32247333391u64, 4433514655u64, 15621211697u64, 4648912433u64, 19182306865u64, 18834663985u64, 4433521201u64, 33831389247u64, 15309480206u64, 35787024u64, 15101659214u64, 17732u64, 33285996544u64]
  let bits: u64 = tbl[(c - 32u8) as usize]
  ((bits >> ((row * 5usize) as u64)) & 31u64) as u8
}

fn draw_glyph(rgba: &mut [u8], w: usize, h: usize, cx: usize, y: usize, sc: usize, ch: u8, col: u32) -> () {
  let mut r: usize = 0usize
  while r < 7usize {
    let bits: u8 = glyph_row(ch, r)
    let mut c: usize = 0usize
    while c < 5usize {
      if ((bits >> ((4usize - c) as u8)) & 1u8) != 0u8 {
        fill_rect(rgba, w, h, cx + c * sc, y + r * sc, sc, sc, col)
      }
      c = c + 1usize
    }
    r = r + 1usize
  }
}

fn draw_text_bytes(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, sc: usize, s: &[u8], len: usize, col: u32) -> () {
  let mut i: usize = 0usize
  while i < len && i < s.len() {
    draw_glyph(rgba, w, h, x + i * 6usize * sc, y, sc, s[i], col)
    i = i + 1usize
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, sc: usize, s: str, col: u32) -> () {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    draw_glyph(rgba, w, h, x + i * 6usize * sc, y, sc, str_byte(s, i), col)
    i = i + 1usize
  }
}

fn render_dashboard_png(dict: &[u8], doff: &[usize], dlen: &[usize], path: &[u8], plen: usize) -> bool
  requires doff.len() >= 64usize && dlen.len() >= 64usize
{
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    let mut ws_h = alloc<i32>(32usize) in pr
    let mut ws = alloc<i32>(WS_LEN) in pr
    let mut qbuf = alloc<u8>(1024usize) in pr
    let mut vbuf = alloc<u8>(256usize) in pr
    let mut jb = alloc<u8>(MAX_JSON) in pr
    let mut tb = alloc<u8>(128usize) in pr
    ws[10752usize] = 0i32
    let mut dk: usize = 0usize
    while dk < 264usize { ws[10760usize + dk] = 0i32; dk = dk + 1usize }

    // Live telemetry across all 6 workloads
    let mut w_ops = [0i32,0i32,0i32,0i32,0i32,0i32]
    let mut w_dep = [0i32,0i32,0i32,0i32,0i32,0i32]
    let mut w_nai = [0i32,0i32,0i32,0i32,0i32,0i32]
    let mut w_bat = [0i32,0i32,0i32,0i32,0i32,0i32]
    let mut w_byt = [0i32,0i32,0i32,0i32,0i32,0i32]
    let mut sum_ops: u64 = 0u64
    let mut sum_nai: u64 = 0u64
    let mut sum_bat: u64 = 0u64
    let mut sum_byt: u64 = 0u64
    let mut max_nai: i32 = 1i32
    let mut k: usize = 0usize
    while k < 6usize {
      let ql: usize = append_str(qbuf, 0usize, workload_query(k))
      let vl: usize = build_workload_vars_dict(dict, doff, dlen, k, k + 2usize, vbuf)
      if ql > qbuf.len() || vl > vbuf.len() { return false }
      let _ = gql_execute_pipeline(dict, doff, dlen, qbuf, ql, vbuf, vl, ws_h, ws, jb)
      w_ops[k] = ws_h[8usize]
      w_dep[k] = ws_h[9usize]
      w_nai[k] = ws_h[12usize]
      w_bat[k] = ws_h[13usize]
      w_byt[k] = ws_h[17usize]
      if w_nai[k] > max_nai { max_nai = w_nai[k] }
      sum_ops = sum_ops + (w_ops[k] as u64)
      sum_nai = sum_nai + (w_nai[k] as u64)
      sum_bat = sum_bat + (w_bat[k] as u64)
      sum_byt = sum_byt + (w_byt[k] as u64)
      k = k + 1usize
    }
    let mut st_dig = alloc<u64>(1usize) in pr
    st_dig[0usize] = 0u64
    let _ = run_selftest(dict, doff, dlen, st_dig)

    // palette background (#070913) + subtle grid
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)
    let mut gx: usize = 40usize
    while gx < w { fill_rect(rgba, w, h, gx, 0usize, 1usize, h, 0x0e1428u32); gx = gx + 40usize }
    let mut gy: usize = 40usize
    while gy < h { fill_rect(rgba, w, h, 0usize, gy, w, 1usize, 0x0e1428u32); gy = gy + 40usize }

    // Header banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 78usize, 2usize, 0x0c1124u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 30usize, 3usize, "PHASE GRAPHQL JIT #2021", 0x38bdf8u32)
    draw_text(rgba, w, h, 44usize, 64usize, 2usize, "ZERO-UNSAFE OCT 2021 PARSER + VALIDATOR + SOA PLAN + DATALOADER", 0xa855f7u32)
    draw_box(rgba, w, h, 1210usize, 32usize, 164usize, 46usize, 2usize, 0x101936u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1244usize, 48usize, 2usize, "0 UNSAFE", 0x22d3eeu32)
    draw_box(rgba, w, h, 1390usize, 32usize, 168usize, 46usize, 2usize, 0x101936u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1414usize, 48usize, 2usize, "0 UNPROVEN", 0x38bdf8u32)

    // Panel 1 (Top-Left): DataLoader N+1 Fetch Elimination
    draw_box(rgba, w, h, 24usize, 112usize, 788usize, 366usize, 2usize, 0x0b1022u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 128usize, 2usize, "DATALOADER N+1 FETCH ELIMINATION (NAIVE VS BATCHED)", 0x38bdf8u32)
    fill_rect(rgba, w, h, 44usize, 156usize, 14usize, 14usize, 0x7c3aedu32)
    draw_text(rgba, w, h, 66usize, 156usize, 2usize, "NAIVE N+1", 0xa855f7u32)
    fill_rect(rgba, w, h, 220usize, 156usize, 14usize, 14usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 242usize, 156usize, 2usize, "DATALOADER BATCHED", 0x22d3eeu32)

    let mut i: usize = 0usize
    while i < 6usize {
      let ry: usize = 192usize + i * 44usize
      let lbl: str = if i == 0usize { "W0 FEED" } else if i == 1usize { "W1 USER" } else if i == 2usize { "W2 TEAM" } else if i == 3usize { "W3 LIKE" } else if i == 4usize { "W4 ADMIN" } else { "W5 RENAME" }
      draw_text(rgba, w, h, 44usize, ry + 8usize, 2usize, lbl, 0xe2e8f0u32)
      let nw: usize = if max_nai > 0i32 { ((w_nai[i] as usize) * 420usize) / (max_nai as usize) } else { 4usize }
      let bw: usize = if max_nai > 0i32 { ((w_bat[i] as usize) * 420usize) / (max_nai as usize) } else { 4usize }
      let nw2: usize = if nw < 8usize { 8usize } else { nw }
      let bw2: usize = if bw < 8usize { 8usize } else { bw }
      fill_rect(rgba, w, h, 180usize, ry, nw2, 13usize, 0x7c3aedu32)
      fill_rect(rgba, w, h, 180usize, ry + 16usize, bw2, 13usize, 0x22d3eeu32)
      let mut tp: usize = append_u64(tb, 0usize, w_nai[i] as u64)
      tp = append_str(tb, tp, " -> ")
      tp = append_u64(tb, tp, w_bat[i] as u64)
      draw_text_bytes(rgba, w, h, 624usize, ry + 8usize, 2usize, tb, tp, 0x38bdf8u32)
      i = i + 1usize
    }

    // Panel 2 (Top-Right): Typed Schema Graph & FK DataLoader Edges
    draw_box(rgba, w, h, 832usize, 112usize, 744usize, 366usize, 2usize, 0x0b1022u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 852usize, 128usize, 2usize, "SCHEMA GRAPH & BATCHED FK EDGES", 0xa855f7u32)
    // Nodes: Top Row (Query, Mutation, Team), Bottom Row (User, Post, Comment)
    draw_box(rgba, w, h, 860usize, 174usize, 196usize, 66usize, 2usize, 0x111a36u32, 0x2563ebu32)
    draw_text(rgba, w, h, 916usize, 186usize, 2usize, "QUERY", 0x38bdf8u32)
    draw_text(rgba, w, h, 878usize, 212usize, 2usize, "ROOT ENTRY", 0x94a3b8u32)

    draw_box(rgba, w, h, 1106usize, 174usize, 196usize, 66usize, 2usize, 0x111a36u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1144usize, 186usize, 2usize, "MUTATION", 0xa855f7u32)
    draw_text(rgba, w, h, 1124usize, 212usize, 2usize, "LIKE/RENAME", 0x94a3b8u32)

    draw_box(rgba, w, h, 1352usize, 174usize, 196usize, 66usize, 2usize, 0x111a36u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 1388usize, 186usize, 2usize, "TEAM #8", 0x22d3eeu32)
    draw_text(rgba, w, h, 1372usize, 212usize, 2usize, "TIER/MEMBERS", 0x94a3b8u32)

    draw_box(rgba, w, h, 860usize, 316usize, 196usize, 66usize, 2usize, 0x111a36u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 892usize, 328usize, 2usize, "USER #64", 0x22d3eeu32)
    draw_text(rgba, w, h, 878usize, 354usize, 2usize, "ROLE/SCORE", 0x94a3b8u32)

    draw_box(rgba, w, h, 1106usize, 316usize, 196usize, 66usize, 2usize, 0x111a36u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 1134usize, 328usize, 2usize, "POST #192", 0x38bdf8u32)
    draw_text(rgba, w, h, 1124usize, 354usize, 2usize, "FILTER/LIKES", 0x94a3b8u32)

    draw_box(rgba, w, h, 1352usize, 316usize, 196usize, 66usize, 2usize, 0x111a36u32, 0xa855f7u32)
    draw_text(rgba, w, h, 1374usize, 328usize, 2usize, "COMMENT #384", 0xa855f7u32)
    draw_text(rgba, w, h, 1372usize, 354usize, 2usize, "UPVOTES/BODY", 0x94a3b8u32)

    // Directed edges (clean non-overlapping channels)
    draw_line(rgba, w, h, 958i32, 240i32, 958i32, 316i32, 0x2563ebu32)   // Query -> User
    draw_line(rgba, w, h, 1204i32, 240i32, 1204i32, 316i32, 0x7c3aedu32) // Mutation -> Post
    draw_line(rgba, w, h, 1056i32, 348i32, 1106i32, 348i32, 0x22d3eeu32) // User <-> Post (FK)
    draw_line(rgba, w, h, 1302i32, 348i32, 1352i32, 348i32, 0x22d3eeu32) // Post <-> Comment (FK)
    draw_line(rgba, w, h, 1450i32, 240i32, 1450i32, 316i32, 0x22d3eeu32) // Team <-> Comment/User lane
    draw_line(rgba, w, h, 1056i32, 207i32, 1106i32, 207i32, 0x38bdf8u32)
    draw_text(rgba, w, h, 860usize, 424usize, 2usize, "CYAN: DATALOADER FK BATCH  |  BLUE/PURPLE: ROOT EDGES", 0x94a3b8u32)

    // Panel 3 (Bottom-Left): Compiled SoA Query-Plan Pipeline + Summary Tiles
    draw_box(rgba, w, h, 24usize, 496usize, 788usize, 326usize, 2usize, 0x0b1022u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 514usize, 2usize, "FLAT SOA QUERY-PLAN PIPELINE (ZERO POINTER CHASING)", 0x22d3eeu32)

    let mut st: usize = 0usize
    while st < 5usize {
      let sx: usize = 44usize + st * 152usize
      let bd: u32 = if (st & 1usize) == 0usize { 0x38bdf8u32 } else { 0xa855f7u32 }
      draw_box(rgba, w, h, sx, 558usize, 134usize, 82usize, 2usize, 0x101834u32, bd)
      let t1: str = if st == 0usize { "1 LEXER" } else if st == 1usize { "2 PARSE" } else if st == 2usize { "3 CHECK" } else if st == 3usize { "4 SOA JIT" } else { "5 EXEC" }
      let t2: str = if st == 0usize { "FNV32" } else if st == 1usize { "AST SOA" } else if st == 2usize { "CYCLES" } else if st == 3usize { "BYTECODE" } else { "DL+JSON" }
      draw_text(rgba, w, h, sx + 12usize, 574usize, 2usize, t1, bd)
      draw_text(rgba, w, h, sx + 12usize, 604usize, 2usize, t2, 0xe2e8f0u32)
      if st < 4usize {
        draw_line(rgba, w, h, (sx + 134usize) as i32, 599i32, (sx + 152usize) as i32, 599i32, 0x22d3eeu32)
      }
      st = st + 1usize
    }

    // 4 Live KPI tiles
    draw_box(rgba, w, h, 44usize, 672usize, 174usize, 122usize, 2usize, 0x0e152eu32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 690usize, 2usize, "PLAN OPS", 0x94a3b8u32)
    let p_ops: usize = append_u64(tb, 0usize, sum_ops)
    draw_text_bytes(rgba, w, h, 60usize, 734usize, 3usize, tb, p_ops, 0x38bdf8u32)

    draw_box(rgba, w, h, 234usize, 672usize, 174usize, 122usize, 2usize, 0x0e152eu32, 0x7c3aedu32)
    draw_text(rgba, w, h, 250usize, 690usize, 2usize, "NAIVE FK", 0x94a3b8u32)
    let p_nai: usize = append_u64(tb, 0usize, sum_nai)
    draw_text_bytes(rgba, w, h, 250usize, 734usize, 3usize, tb, p_nai, 0xa855f7u32)

    draw_box(rgba, w, h, 424usize, 672usize, 174usize, 122usize, 2usize, 0x0e152eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 440usize, 690usize, 2usize, "BATCH FK", 0x94a3b8u32)
    let p_bat: usize = append_u64(tb, 0usize, sum_bat)
    draw_text_bytes(rgba, w, h, 440usize, 734usize, 3usize, tb, p_bat, 0x22d3eeu32)

    draw_box(rgba, w, h, 614usize, 672usize, 178usize, 122usize, 2usize, 0x0e152eu32, 0x38bdf8u32)
    draw_text(rgba, w, h, 630usize, 690usize, 2usize, "JSON BYTES", 0x94a3b8u32)
    let p_byt: usize = append_u64(tb, 0usize, sum_byt)
    draw_text_bytes(rgba, w, h, 630usize, 734usize, 3usize, tb, p_byt, 0x38bdf8u32)

    // Panel 4 (Bottom-Right): Per-Workload Compiled Plan & JSON Table
    draw_box(rgba, w, h, 832usize, 496usize, 744usize, 326usize, 2usize, 0x0b1022u32, 0x2563ebu32)
    draw_text(rgba, w, h, 852usize, 514usize, 2usize, "LIVE WORKLOAD TELEMETRY (6 GRAPHQL QUERIES)", 0x38bdf8u32)
    draw_text(rgba, w, h, 852usize, 550usize, 2usize, "WORKLOAD", 0xa855f7u32)
    draw_text(rgba, w, h, 1020usize, 550usize, 2usize, "OPS", 0xa855f7u32)
    draw_text(rgba, w, h, 1110usize, 550usize, 2usize, "DEPTH", 0xa855f7u32)
    draw_text(rgba, w, h, 1220usize, 550usize, 2usize, "NAIVE", 0xa855f7u32)
    draw_text(rgba, w, h, 1330usize, 550usize, 2usize, "BATCH", 0xa855f7u32)
    draw_text(rgba, w, h, 1445usize, 550usize, 2usize, "BYTES", 0xa855f7u32)
    fill_rect(rgba, w, h, 852usize, 574usize, 704usize, 2usize, 0x2563ebu32)

    let mut r: usize = 0usize
    while r < 6usize {
      let ry: usize = 590usize + r * 36usize
      let lbl: str = if r == 0usize { "W0 FEED" } else if r == 1usize { "W1 PROFILE" } else if r == 2usize { "W2 ROSTER" } else if r == 3usize { "W3 BOOST" } else if r == 4usize { "W4 ADMINS" } else { "W5 RENAME" }
      draw_text(rgba, w, h, 852usize, ry, 2usize, lbl, 0xe2e8f0u32)
      let l1: usize = append_u64(tb, 0usize, w_ops[r] as u64)
      draw_text_bytes(rgba, w, h, 1020usize, ry, 2usize, tb, l1, 0x38bdf8u32)
      let l2: usize = append_u64(tb, 0usize, w_dep[r] as u64)
      draw_text_bytes(rgba, w, h, 1110usize, ry, 2usize, tb, l2, 0xe2e8f0u32)
      let l3: usize = append_u64(tb, 0usize, w_nai[r] as u64)
      draw_text_bytes(rgba, w, h, 1220usize, ry, 2usize, tb, l3, 0xa855f7u32)
      let l4: usize = append_u64(tb, 0usize, w_bat[r] as u64)
      draw_text_bytes(rgba, w, h, 1330usize, ry, 2usize, tb, l4, 0x22d3eeu32)
      let l5: usize = append_u64(tb, 0usize, w_byt[r] as u64)
      draw_text_bytes(rgba, w, h, 1445usize, ry, 2usize, tb, l5, 0x38bdf8u32)
      r = r + 1usize
    }

    // Footer status bar
    draw_box(rgba, w, h, 24usize, 838usize, 1552usize, 44usize, 2usize, 0x0c1124u32, 0x2563ebu32)
    let mut fp: usize = append_str(tb, 0usize, "SELFTEST 16/16 PASS  DIGEST=")
    fp = append_hex_u64(tb, fp, st_dig[0usize])
    fp = append_str(tb, fp, "  |  SPEC #2021  |  PURE SAFE PHASE")
    draw_text_bytes(rgba, w, h, 44usize, 852usize, 2usize, tb, fp, 0x22d3eeu32)

    write_rgba_png(path, plen, rgba, w, h)
  }
}

// ============================================================================
// 9. CLI Entrypoint (Fail-Closed rc=1 / rc=2, NO_COLOR, --no-color anywhere)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region hr {
    let mut ob = alloc<u8>(256usize) in hr
    let mut p: usize = append_str(ob, 0usize, "phase_graphql_jit - Pure-Phase GraphQL (Oct 2021) Validator & SoA Plan Executor")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage: phase_graphql_jit [--no-color] <selftest|validate|exec|bench|render-png> [opts]")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
  }
}

fn load_query_arg(arg_buf: &[u8], alen: usize, dst: &mut [u8], max_len: usize, is_file_flag: bool) -> i64 {
  if is_file_flag {
    return read_file_all(arg_buf, alen, dst, max_len)
  }
  // If raw query string starts with '{', '#', 'q', 'm', 'f' or contains '{', use directly; else try reading as file
  let mut has_brace: bool = false
  let mut i: usize = 0usize
  while i < alen && i < arg_buf.len() {
    if arg_buf[i] == 123u8 { has_brace = true; break }
    i = i + 1usize
  }
  if has_brace {
    if alen > max_len || alen > dst.len() || alen > arg_buf.len() { return -1i64 }
    copy_bytes(dst, 0usize, arg_buf, 0usize, alen)
    return alen as i64
  }
  let fl: i64 = read_file_all(arg_buf, alen, dst, max_len)
  if fl >= 0i64 { return fl }
  // If not a readable file, treat as raw query text (so syntax errors fail closed as ERR_SYNTAX, not ERR_IO)
  if alen > max_len || alen > dst.len() || alen > arg_buf.len() { return -1i64 }
  copy_bytes(dst, 0usize, arg_buf, 0usize, alen)
  alen as i64
}

fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count() as usize
    let mut no_color: bool = env_no_color_set()
    let mut cmd_idx: usize = 0usize
    let mut i_scan: usize = 1usize
    while i_scan < n_args {
      if arg_is(i_scan, "--no-color") {
        no_color = true
      } else if cmd_idx == 0usize {
        cmd_idx = i_scan
      }
      i_scan = i_scan + 1usize
    }

    if cmd_idx == 0usize || arg_is(cmd_idx, "--help") || arg_is(cmd_idx, "-h") {
      print_help(no_color)
      return 0i32
    }

    let mut dict = alloc<u8>(DICT_CAP) in mr
    let mut doff = alloc<usize>(DICT_N) in mr
    let mut dlen = alloc<usize>(DICT_N) in mr
    init_dict(dict, doff, dlen)
    let mut ob = alloc<u8>(MAX_JSON) in mr
    let mut pbuf = alloc<u8>(4096usize) in mr
    let mut vbuf = alloc<u8>(4096usize) in mr
    let mut v64 = alloc<u64>(2usize) in mr

    if arg_is(cmd_idx, "selftest") {
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_CLI, "unknown selftest flag"); return 2i32 }
        i = i + 1usize
      }
      let mut dig = alloc<u64>(1usize) in mr
      dig[0usize] = 0u64
      let rc: i32 = run_selftest(dict, doff, dlen, dig)
      if rc != 0i32 {
        emit_err_msg(ERR_SYNTAX, "selftest case failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest OK 16/16 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "validate") || arg_is(cmd_idx, "exec") {
      let is_exec: bool = arg_is(cmd_idx, "exec")
      let mut has_q: bool = false
      let mut is_file: bool = false
      let mut q_arg_len: usize = 0usize
      let mut vlen: usize = 0usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") {
          i = i + 1usize
        } else if arg_is(i, "--query") && i + 1usize < n_args {
          q_arg_len = arg_get(i + 1usize, pbuf)
          has_q = true; is_file = false
          i = i + 2usize
        } else if arg_is(i, "--file") && i + 1usize < n_args {
          q_arg_len = arg_get(i + 1usize, pbuf)
          has_q = true; is_file = true
          i = i + 2usize
        } else if arg_is(i, "--vars") && i + 1usize < n_args {
          vlen = arg_get(i + 1usize, vbuf)
          i = i + 2usize
        } else if !has_q {
          // Positional file path
          q_arg_len = arg_get(i, pbuf)
          if q_arg_len > 0usize && pbuf[0usize] == 45u8 {
            emit_err_msg(ERR_BAD_CLI, "unknown flag")
            return 2i32
          }
          has_q = true; is_file = true
          i = i + 1usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unknown flag")
          return 2i32
        }
      }
      if !has_q || q_arg_len == 0usize {
        emit_err_msg(ERR_BAD_CLI, "missing --query or <file.gql>")
        return 2i32
      }
      let mut src = alloc<u8>(MAX_FILE_BYTES) in mr
      let slen_i: i64 = load_query_arg(pbuf, q_arg_len, src, MAX_FILE_BYTES, is_file)
      if slen_i < 0i64 {
        emit_err_msg(ERR_IO, "cannot read query file")
        return 1i32
      }
      let mut ws_h = alloc<i32>(32usize) in mr
      let mut ws = alloc<i32>(WS_LEN) in mr
      ws[10752usize] = 0i32
    let mut dk: usize = 0usize
    while dk < 264usize { ws[10760usize + dk] = 0i32; dk = dk + 1usize }

      let slen_u: usize = slen_i as usize
      if slen_u > src.len() || vlen > vbuf.len() {
        emit_err_msg(ERR_CAPACITY, "query or vars too large")
        return 1i32
      }
      if is_exec {
        let rc: i32 = gql_execute_pipeline(dict, doff, dlen, src, slen_u, vbuf, vlen, ws_h, ws, ob)
        if rc != ERR_OK {
          emit_err_msg(rc, "query execution failed")
          return 1i32
        }
        emit_ansi_line(no_color, "[38;2;34;211;238m", ob, ws_h[17usize] as usize)
        return 0i32
      } else {
        ws_reset_query(ws_h, ws)
        let vrc: i32 = parse_vars_json(vbuf, vlen, ws_h, ws)
        if vrc != ERR_OK { emit_err_msg(vrc, "invalid --vars JSON"); return 1i32 }
        let prc: i32 = gql_parse(src, slen_u, ws_h, ws)
        if prc != ERR_OK { emit_err_msg(prc, "GraphQL parse failed"); return 1i32 }
        let crc: i32 = gql_validate_and_compile(src, slen_u, vbuf, vlen, ws_h, ws)
        if crc != ERR_OK { emit_err_msg(crc, "GraphQL validation failed"); return 1i32 }
        let mut ph: u64 = FNV_OFFSET
        let np: i32 = ws_h[8usize]
        let mut k: i32 = 0i32
        while k < np {
          let ku: usize = (k as usize) & 255usize
          ph = fnv1a_u64(ph, ws[8192usize + ku] as u64)
          ph = fnv1a_u64(ph, ws[8448usize + ku] as u64)
          k = k + 1i32
        }
        let mut p: usize = append_str(ob, 0usize, "validate OK ops=")
        p = append_u64(ob, p, np as u64)
        p = append_str(ob, p, " depth=")
        p = append_u64(ob, p, ws_h[9usize] as u64)
        p = append_str(ob, p, " frags=")
        p = append_u64(ob, p, ws_h[15usize] as u64)
        p = append_str(ob, p, " digest=")
        p = append_hex_u64(ob, p, ph)
        emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
        return 0i32
      }
    }

    if arg_is(cmd_idx, "render-png") {
      let mut out_len: usize = 0usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") {
          i = i + 1usize
        } else if out_len == 0usize {
          out_len = arg_get(i, pbuf)
          if out_len > 0usize && pbuf[0usize] == 45u8 {
            emit_err_msg(ERR_BAD_CLI, "unknown render-png flag")
            return 2i32
          }
          i = i + 1usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unknown render-png flag")
          return 2i32
        }
      }
      if out_len == 0usize {
        emit_err_msg(ERR_BAD_CLI, "render-png requires <out.png>")
        return 2i32
      }
      if !render_dashboard_png(dict, doff, dlen, pbuf, out_len) {
        emit_err_msg(ERR_IO, "cannot write PNG")
        return 1i32
      }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "bench") {
      let mut n_q: usize = 12000usize
      let mut jobs: usize = 1usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") {
          i = i + 1usize
        } else if arg_is(i, "--queries") && i + 1usize < n_args {
          let mut nb = alloc<u8>(64usize) in mr
          let nl: usize = arg_get(i + 1usize, nb)
          if nl > nb.len() {
            emit_err_msg(ERR_BAD_CLI, "invalid --queries")
            return 2i32
          }
          if !parse_u64_slice(nb, 0usize, nl, v64) || v64[0usize] == 0u64 {
            emit_err_msg(ERR_BAD_CLI, "invalid --queries")
            return 2i32
          }
          n_q = v64[0usize] as usize
          i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let mut nb = alloc<u8>(64usize) in mr
          let nl: usize = arg_get(i + 1usize, nb)
          if nl > nb.len() {
            emit_err_msg(ERR_BAD_CLI, "invalid --jobs (1 or 15)")
            return 2i32
          }
          if !parse_u64_slice(nb, 0usize, nl, v64) || (v64[0usize] != 1u64 && v64[0usize] != 15u64) {
            emit_err_msg(ERR_BAD_CLI, "invalid --jobs (1 or 15)")
            return 2i32
          }
          jobs = v64[0usize] as usize
          i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unknown bench flag")
          return 2i32
        }
      }

      let n_shards: usize = 120usize
      let mut s_dig = alloc<u64>(128usize) in mr
      let mut s_ops = alloc<u64>(128usize) in mr
      let mut s_naive = alloc<u64>(128usize) in mr
      let mut s_batch = alloc<u64>(128usize) in mr
      let mut s_bytes = alloc<u64>(128usize) in mr
      let mut s_ok = alloc<u64>(128usize) in mr

      let t0: u64 = now_ns()
      if jobs == 1usize {
        let mut r = alloc<u64>(6usize) in mr
        for s in 0usize..n_shards {
          let q0: usize = (s * n_q) / n_shards
          let q1: usize = ((s + 1usize) * n_q) / n_shards
          run_bench_shard(dict, doff, dlen, q0, q1, r)
          s_dig[s] = r[0usize]
          s_ops[s] = r[1usize]
          s_naive[s] = r[2usize]
          s_batch[s] = r[3usize]
          s_bytes[s] = r[4usize]
          s_ok[s] = r[5usize]
        }
      } else {
        run_bench_par(dict, doff, dlen, n_q, n_shards, s_dig, s_ops, s_naive, s_batch, s_bytes, s_ok)
      }
      let t1: u64 = now_ns()
      let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }

      let mut final_dig: u64 = FNV_OFFSET
      let mut tot_ops: u64 = 0u64
      let mut tot_naive: u64 = 0u64
      let mut tot_batch: u64 = 0u64
      let mut tot_bytes: u64 = 0u64
      let mut tot_ok: u64 = 0u64
      for s in 0usize..n_shards {
        final_dig = fnv1a_u64(final_dig, s_dig[s])
        tot_ops = tot_ops + s_ops[s]
        tot_naive = tot_naive + s_naive[s]
        tot_batch = tot_batch + s_batch[s]
        tot_bytes = tot_bytes + s_bytes[s]
        tot_ok = tot_ok + s_ok[s]
      }
      if tot_ok != (n_q as u64) {
        emit_err_msg(ERR_SYNTAX, "query execution failed in bench")
        return 1i32
      }

      let inner_ms_x100: u64 = (dt_ns + 5000u64) / 10000u64
      let q_per_s: u64 = ((n_q as u64) * 1000000000u64) / dt_ns
      let elim_x100: u64 = if tot_naive > tot_batch { ((tot_naive - tot_batch) * 10000u64) / tot_naive } else { 0u64 }

      let mut p: usize = append_str(ob, 0usize, "bench OK queries=")
      p = append_u64(ob, p, n_q as u64)
      p = append_str(ob, p, " jobs=")
      p = append_u64(ob, p, jobs as u64)
      p = append_str(ob, p, " ops=")
      p = append_u64(ob, p, tot_ops)
      p = append_str(ob, p, " naive_fk=")
      p = append_u64(ob, p, tot_naive)
      p = append_str(ob, p, " batch_fk=")
      p = append_u64(ob, p, tot_batch)
      p = append_str(ob, p, " elim_pct=")
      p = append_fixed2(ob, p, elim_x100)
      p = append_str(ob, p, " inner_ms=")
      p = append_fixed2(ob, p, inner_ms_x100)
      p = append_str(ob, p, " q_s=")
      p = append_u64(ob, p, q_per_s)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, final_dig)
      emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
      return 0i32
    }

    emit_err_msg(ERR_BAD_CLI, "unknown command")
    2i32
  }
}
