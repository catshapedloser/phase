// phase_lsp.ph - Pure-Phase Zero-Unsafe LSP 3.17 JSON-RPC 2.0 Framing Engine
// + Balanced AVL Piece-Table Rope Text Buffer + Semantic-Token Delta Encoder
// + Incremental Diagnostic Span Mapper.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.

use std::env::env_is_nonempty;
use std::fs::{open_ro, lseek_fd, seek_end, read_fd_range, close_fd};

// ============================================================================
// 1. Constants & Error Codes
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const OK: i32 = 0i32
const ERR_CAPACITY: i32 = -1i32
const ERR_FRAMING: i32 = -2i32
const ERR_FRAME_TOO_LARGE: i32 = -3i32
const ERR_TRUNCATED: i32 = -4i32
const ERR_JSON: i32 = -5i32
const ERR_RPC_VERSION: i32 = -6i32
const ERR_UTF8: i32 = -7i32
const ERR_UTF16_POS: i32 = -8i32
const ERR_RANGE_OOB: i32 = -9i32
const ERR_RANGE_INVERTED: i32 = -10i32
const ERR_NUL_BYTE: i32 = -11i32
const ERR_IO: i32 = -12i32
const ERR_DOC_NOT_FOUND: i32 = -13i32
const ERR_SHUTDOWN_ORDER: i32 = -14i32
const ERR_DELTA_MISMATCH: i32 = -15i32

const MAX_FRAME_BYTES: usize = 4194304usize
const MAX_HEADER_BYTES: usize = 4096usize
const MAX_PIECE_CHUNK: usize = 256usize
const MAX_UNDO_OPS: usize = 16384usize
const MAX_DIAGS: usize = 256usize
const MAX_SEM_TOKENS: usize = 16384usize

// Rope node layout (flat parallel arrays, index 0 = null sentinel):
//   rn_left[i], rn_right[i]: u32
//   rn_h[i]: u32 (height)
//   rn_off[i], rn_len[i]: u32 (slice into append-only text_buf)
//   rn_own_lines[i], rn_own_u16[i]: u32
//   rn_sub_bytes[i], rn_sub_lines[i], rn_sub_u16[i]: u32
//   rcfg[0] = root, rcfg[1] = node_count, rcfg[2] = node_cap,
//   rcfg[3] = text_len, rcfg[4] = text_cap, rcfg[5] = last_err

const RCFG_ROOT: usize = 0usize
const RCFG_NODES: usize = 1usize
const RCFG_NODE_CAP: usize = 2usize
const RCFG_TEXT_LEN: usize = 3usize
const RCFG_TEXT_CAP: usize = 4usize
const RCFG_ERR: usize = 5usize

// Undo stack record stride = 5 u32s: [pos, del_off, del_len, ins_off, ins_len]
// ucfg[0] = undo_len, ucfg[1] = redo_len, ucfg[2] = del_buf_len, ucfg[3] = del_buf_cap
const UCFG_UNDO: usize = 0usize
const UCFG_REDO: usize = 1usize
const UCFG_DBUF_LEN: usize = 2usize
const UCFG_DBUF_CAP: usize = 3usize

// Diagnostic record stride = 4 u32s: [start_byte, end_byte, code, active(0/1)]
const DIAG_STRIDE: usize = 4usize

// JSON-RPC / LSP method codes
const METH_UNKNOWN: i32 = 0i32
const METH_INITIALIZE: i32 = 1i32
const METH_DID_OPEN: i32 = 2i32
const METH_DID_CHANGE: i32 = 3i32
const METH_SEM_FULL: i32 = 4i32
const METH_SEM_DELTA: i32 = 5i32
const METH_HOVER: i32 = 6i32
const METH_SHUTDOWN: i32 = 7i32
const METH_EXIT: i32 = 8i32

// Semantic token types (LSP legend indices)
const TOK_KEYWORD: u32 = 0u32
const TOK_TYPE: u32 = 1u32
const TOK_FUNC: u32 = 2u32
const TOK_VAR: u32 = 3u32
const TOK_NUMBER: u32 = 4u32
const TOK_STRING: u32 = 5u32
const TOK_COMMENT: u32 = 6u32
const TOK_OPERATOR: u32 = 7u32

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_FRAMING { return "ERR_FRAMING" }
  if rc == ERR_FRAME_TOO_LARGE { return "ERR_FRAME_TOO_LARGE" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_JSON { return "ERR_JSON" }
  if rc == ERR_RPC_VERSION { return "ERR_RPC_VERSION" }
  if rc == ERR_UTF8 { return "ERR_UTF8" }
  if rc == ERR_UTF16_POS { return "ERR_UTF16_POS" }
  if rc == ERR_RANGE_OOB { return "ERR_RANGE_OOB" }
  if rc == ERR_RANGE_INVERTED { return "ERR_RANGE_INVERTED" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_DOC_NOT_FOUND { return "ERR_DOC_NOT_FOUND" }
  if rc == ERR_SHUTDOWN_ORDER { return "ERR_SHUTDOWN_ORDER" }
  if rc == ERR_DELTA_MISMATCH { return "ERR_DELTA_MISMATCH" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Pure Byte, UTF-8 / UTF-16, Hash, and PRNG Helpers
// ============================================================================

fn splitmix64_mix(x_in: u64) -> u64 {
  let mut z: u64 = x_in
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn rng_next(st: &mut [u64]) -> u64
  requires st.len() >= 1usize
{
  st[0usize] = wrapping_add(st[0usize], 11400714819323198485u64)
  splitmix64_mix(st[0usize])
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  wrapping_mul(h ^ v, FNV_PRIME)
}

fn fnv1a_u32(h: u64, v: u32) -> u64 {
  wrapping_mul(h ^ (v as u64), FNV_PRIME)
}

fn fnv1a_u8(h: u64, v: u8) -> u64 {
  wrapping_mul(h ^ (v as u64), FNV_PRIME)
}

fn fnv1a_bytes(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..len {
    h = fnv1a_u8(h, buf[off + i])
  }
  h
}

fn copy_u8(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  let mut i: usize = 0usize
  while i + 4usize <= n {
    let w: u32 = load_le32(src, soff + i)
    store_le32(dst, doff + i, w)
    i = i + 4usize
  }
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

const LIT_COUNT: usize = 112usize
const LIT_FN: usize = 0usize
const LIT_LET: usize = 1usize
const LIT_MUT: usize = 2usize
const LIT_IF: usize = 3usize
const LIT_ELSE: usize = 4usize
const LIT_WHILE: usize = 5usize
const LIT_FOR: usize = 6usize
const LIT_RETURN: usize = 7usize
const LIT_CONST: usize = 8usize
const LIT_STRUCT: usize = 9usize
const LIT_REGION: usize = 10usize
const LIT_PAR: usize = 11usize
const LIT_U8: usize = 12usize
const LIT_U16: usize = 13usize
const LIT_U32: usize = 14usize
const LIT_U64: usize = 15usize
const LIT_I32: usize = 16usize
const LIT_I64: usize = 17usize
const LIT_USIZE: usize = 18usize
const LIT_BOOL: usize = 19usize
const LIT_STR: usize = 20usize
const LIT_F64: usize = 21usize
const LIT_HDR_CL: usize = 22usize
const LIT_HDR_CT: usize = 23usize
const LIT_TRUE: usize = 24usize
const LIT_FALSE: usize = 25usize
const LIT_NULL: usize = 26usize
const LIT_LINE: usize = 27usize
const LIT_CHARACTER: usize = 28usize
const LIT_START: usize = 29usize
const LIT_END: usize = 30usize
const LIT_CL_PREFIX: usize = 31usize
const LIT_JSONRPC: usize = 32usize
const LIT_RPC20: usize = 33usize
const LIT_ID: usize = 34usize
const LIT_METHOD: usize = 35usize
const LIT_PARAMS: usize = 36usize
const LIT_M_INIT: usize = 37usize
const LIT_M_OPEN: usize = 38usize
const LIT_M_CHANGE: usize = 39usize
const LIT_M_SEMFULL: usize = 40usize
const LIT_M_SEMDELTA: usize = 41usize
const LIT_M_HOVER: usize = 42usize
const LIT_M_SHUTDOWN: usize = 43usize
const LIT_M_EXIT: usize = 44usize
const LIT_TEXTDOC: usize = 45usize
const LIT_URI: usize = 46usize
const LIT_VERSION: usize = 47usize
const LIT_TEXT: usize = 48usize
const LIT_CHANGES: usize = 49usize
const LIT_RANGE: usize = 50usize
const LIT_POSITION: usize = 51usize
const LIT_R_ID_PRE: usize = 52usize
const LIT_R_INIT_SUF: usize = 53usize
const LIT_R_NULL_SUF: usize = 54usize
const LIT_R_PUB_PRE: usize = 55usize
const LIT_R_PUB_MID: usize = 56usize
const LIT_R_PUB_SUF: usize = 57usize
const LIT_R_SEM_PRE: usize = 58usize
const LIT_R_SEM_DATA: usize = 59usize
const LIT_R_SEM_END: usize = 60usize
const LIT_R_DEL_EDITS: usize = 61usize
const LIT_R_DEL_START: usize = 62usize
const LIT_R_DEL_DELCNT: usize = 63usize
const LIT_R_DEL_DATA: usize = 64usize
const LIT_R_DEL_ITEM_END: usize = 65usize
const LIT_R_HOV_PRE: usize = 66usize
const LIT_R_HOV_SUF: usize = 67usize
const LIT_SNIP_0: usize = 68usize
const LIT_SNIP_1: usize = 69usize
const LIT_SNIP_2: usize = 70usize
const LIT_SNIP_3: usize = 71usize
const LIT_SNIP_5: usize = 72usize
const LIT_SNIP_6: usize = 73usize
const LIT_SNIP_8: usize = 74usize
const LIT_SNIP_9: usize = 75usize
const LIT_SNIP_10: usize = 76usize
const LIT_SNIP_11: usize = 77usize
const LIT_SNIP_12: usize = 78usize
const LIT_SNIP_13: usize = 79usize
const LIT_SNIP_14: usize = 80usize
const LIT_SNIP_CMT_PRE: usize = 81usize
const LIT_SNIP_CMT_OK: usize = 82usize
const LIT_SNIP_CMT_DEL: usize = 83usize
const LIT_B_INIT_REQ: usize = 84usize
const LIT_B_DOC_HDR: usize = 85usize
const LIT_B_DOC_CMT: usize = 86usize
const LIT_B_DOC_U16: usize = 87usize
const LIT_B_DOC_LINE: usize = 88usize
const LIT_B_DOC_LINE_E: usize = 89usize
const LIT_B_DOC_RET: usize = 90usize
const LIT_B_OPEN_PRE: usize = 91usize
const LIT_B_OPEN_MID: usize = 92usize
const LIT_B_OPEN_SUF: usize = 93usize
const LIT_B_SEMFULL_REQ: usize = 94usize
const LIT_B_CHG_PRE: usize = 95usize
const LIT_B_CHG_VER: usize = 96usize
const LIT_B_CHG_SL: usize = 97usize
const LIT_B_CHG_SC: usize = 98usize
const LIT_B_CHG_EL: usize = 99usize
const LIT_B_CHG_TXT: usize = 100usize
const LIT_B_CHG_END: usize = 101usize
const LIT_B_SDEL_MID: usize = 102usize
const LIT_B_SDEL_END: usize = 103usize
const LIT_B_HOV_END: usize = 104usize
const LIT_B_SD_END: usize = 105usize
const LIT_B_EXIT_REQ: usize = 106usize

fn init_lit_table(lt: &mut [u8], lmeta: &mut [usize]) -> () {
  let packed: str = "fn|let|mut|if|else|while|for|return|const|struct|region|par|u8|u16|u32|u64|i32|i64|usize|bool|str|f64|Content-Length|Content-Type|true|false|null|line|character|start|end|Content-Length: |jsonrpc|2.0|id|method|params|initialize|textDocument/didOpen|textDocument/didChange|textDocument/semanticTokens/full|textDocument/semanticTokens/full/delta|textDocument/hover|shutdown|exit|textDocument|uri|version|text|contentChanges|range|position|{\"jsonrpc\":\"2.0\",\"id\":|,\"result\":{\"capabilities\":{\"textDocumentSync\":2,\"hoverProvider\":true,\"semanticTokensProvider\":{\"legend\":{\"tokenTypes\":[\"keyword\",\"type\",\"function\",\"variable\",\"number\",\"string\",\"comment\",\"operator\"],\"tokenModifiers\":[\"declaration\",\"readonly\"]},\"full\":{\"delta\":true}}}}}|,\"result\":null}|{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{\"uri\":\"|\",\"version\":|,\"diagnostics\":[]}}|,\"result\":{\"resultId\":\"|\",\"data\":[|]}}|\",\"edits\":[|{\"start\":|,\"deleteCount\":|,\"data\":[|]}|,\"result\":{\"contents\":{\"kind\":\"plaintext\",\"value\":\"sym:|\"}}}|let v: u32 = 42u32\n|acc = acc + 1u32\n|if acc > 10u32 { acc = 0u32 }\n|fn step(a: u32) -> u32 { a + 7u32 }\n|const LIM: u32 = 99u32\n|let s: str = \"lsp\"\n|x + 3u32|bar(x)|return acc\n|mut y: i64 = 12i64\n|while x < 5u32 { x = x + 1u32 }\n|0u32|/* edit */ |// | ok\n| delta\n|{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}|fn doc_main(x: u32) -> u32 {\n|  // | utf16\n|  let mut acc: u32 = |u32\n|  return acc\n}\n|{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{\"textDocument\":{\"uri\":\"file:///doc_|.ph\",\"version\":1,\"text\":\"|\"}}}|{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"textDocument/semanticTokens/full\",\"params\":{}}|{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{\"textDocument\":{\"uri\":\"file:///doc_|.ph\",\"version\":|},\"contentChanges\":[{\"range\":{\"start\":{\"line\":|,\"character\":|},\"end\":{\"line\":|}},\"text\":\"|\"}]}}|,\"method\":\"textDocument/semanticTokens/full/delta\",\"params\":{\"previousResultId\":\"|\"}}|,\"method\":\"textDocument/hover\",\"params\":{\"position\":{\"line\":0,\"character\":0}}}|,\"method\":\"shutdown\"}|{\"jsonrpc\":\"2.0\",\"method\":\"exit\"}|"
  let plen: usize = packed.len()
  let mut i: usize = 0usize
  let mut out: usize = 0usize
  let mut start: usize = 0usize
  let mut id: usize = 0usize
  while i < plen {
    let b: u8 = str_byte(packed, i)
    if b == 124u8 {
      lmeta[id * 2usize] = start
      lmeta[id * 2usize + 1usize] = out - start
      start = out
      id = id + 1usize
    } else {
      lt[out] = b
      out = out + 1usize
    }
    i = i + 1usize
  }
}

fn copy_lit(dst: &mut [u8], doff: usize, lt: &[u8], lmeta: &[usize], id: usize) -> usize {
  let loff: usize = lmeta[id * 2usize]
  let n: usize = lmeta[id * 2usize + 1usize]
  copy_u8(dst, doff, lt, loff, n)
  n
}

fn bytes_eq_lit(buf: &[u8], off: usize, len: usize, lt: &[u8], lmeta: &[usize], id: usize) -> bool {
  let n: usize = lmeta[id * 2usize + 1usize]
  if len != n { return false }
  bytes_eq(buf, off, lt, lmeta[id * 2usize], n)
}

fn bytes_eq_ci_lit(buf: &[u8], off: usize, len: usize, lt: &[u8], lmeta: &[usize], id: usize) -> bool {
  let n: usize = lmeta[id * 2usize + 1usize]
  if len != n { return false }
  let loff: usize = lmeta[id * 2usize]
  let mut i: usize = 0usize
  while i < n {
    if ascii_lower(buf[off + i]) != ascii_lower(lt[loff + i]) { return false }
    i = i + 1usize
  }
  true
}

fn copy_str(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    dst[doff + i] = str_byte(s, i)
  }
  n
}

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool
  requires off + len <= buf.len()
{
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn bytes_eq(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool {
  for i in 0usize..len {
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn ascii_lower(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 { b + 32u8 } else { b }
}

fn bytes_eq_ci_str(buf: &[u8], off: usize, len: usize, s: str) -> bool
  requires off + len <= buf.len()
{
  if len != s.len() { return false }
  for i in 0usize..len {
    if ascii_lower(buf[off + i]) != ascii_lower(str_byte(s, i)) { return false }
  }
  true
}

// Strict UTF-8 validation (no NULs, no overlongs, no surrogates, <= U+10FFFF).
// Returns OK or ERR_NUL_BYTE / ERR_UTF8.
fn validate_utf8_no_nul(buf: &[u8], off: usize, len: usize) -> i32 {
  let mut i: usize = 0usize
  while i < len {
    let b0: u8 = buf[off + i]
    if b0 == 0u8 { return ERR_NUL_BYTE }
    if b0 < 128u8 {
      i = i + 1usize
    } else if b0 >= 194u8 && b0 <= 223u8 {
      if i + 1usize >= len { return ERR_UTF8 }
      let b1: u8 = buf[off + i + 1usize]
      if (b1 & 192u8) != 128u8 { return ERR_UTF8 }
      i = i + 2usize
    } else if b0 >= 224u8 && b0 <= 239u8 {
      if i + 2usize >= len { return ERR_UTF8 }
      let b1: u8 = buf[off + i + 1usize]
      let b2: u8 = buf[off + i + 2usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return ERR_UTF8 }
      if b0 == 224u8 && b1 < 160u8 { return ERR_UTF8 }
      if b0 == 237u8 && b1 >= 160u8 { return ERR_UTF8 } // UTF-16 surrogates
      i = i + 3usize
    } else if b0 >= 240u8 && b0 <= 244u8 {
      if i + 3usize >= len { return ERR_UTF8 }
      let b1: u8 = buf[off + i + 1usize]
      let b2: u8 = buf[off + i + 2usize]
      let b3: u8 = buf[off + i + 3usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 {
        return ERR_UTF8
      }
      if b0 == 240u8 && b1 < 144u8 { return ERR_UTF8 }
      if b0 == 244u8 && b1 > 143u8 { return ERR_UTF8 }
      i = i + 4usize
    } else {
      return ERR_UTF8
    }
  }
  OK
}

// Compute (lines, utf16_units) packed into u64: (lines << 32) | u16_units.
fn count_lines_and_u16_packed(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut lines: u32 = 0u32
  let mut u16c: u32 = 0u32
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let w: u32 = load_le32(buf, off + i)
    if (w & 2155905152u32) == 0u32 { // all 4 bytes ASCII
      let x: u32 = w ^ 168430090u32 // 0x0a0a0a0a
      let has_nl: u32 = wrapping_sub(x, 16843009u32) & (!x) & 2155905152u32
      if has_nl != 0u32 {
        if (w & 255u32) == 10u32 { lines = lines + 1u32 }
        if ((w >> 8u32) & 255u32) == 10u32 { lines = lines + 1u32 }
        if ((w >> 16u32) & 255u32) == 10u32 { lines = lines + 1u32 }
        if (w >> 24u32) == 10u32 { lines = lines + 1u32 }
      }
      u16c = u16c + 4u32
      i = i + 4usize
    } else {
      let b: u8 = buf[off + i]
      if b < 128u8 {
        if b == 10u8 { lines = lines + 1u32 }
        u16c = u16c + 1u32
        i = i + 1usize
      } else if (b & 224u8) == 192u8 {
        u16c = u16c + 1u32
        i = i + 2usize
      } else if (b & 240u8) == 224u8 {
        u16c = u16c + 1u32
        i = i + 3usize
      } else if (b & 248u8) == 240u8 {
        u16c = u16c + 2u32
        i = i + 4usize
      } else {
        i = i + 1usize
      }
    }
  }
  while i < len {
    let b: u8 = buf[off + i]
    if b < 128u8 {
      if b == 10u8 { lines = lines + 1u32 }
      u16c = u16c + 1u32
      i = i + 1usize
    } else if (b & 224u8) == 192u8 {
      u16c = u16c + 1u32
      i = i + 2usize
    } else if (b & 240u8) == 224u8 {
      u16c = u16c + 1u32
      i = i + 3usize
    } else if (b & 248u8) == 240u8 {
      u16c = u16c + 2u32
      i = i + 4usize
    } else {
      i = i + 1usize
    }
  }
  ((lines as u64) << 32u64) | (u16c as u64)
}

// ============================================================================
// 3. Stdout/Stderr, ANSI Color, CLI, and File I/O Helpers
// ============================================================================

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  let blen: usize = buf.len()
  if val < 10u64 {
    if off < blen { buf[off] = (48u64 + val) as u8 }
    return 1usize
  }
  if val < 100u64 {
    let v: u32 = val as u32
    let d0: u32 = v / 10u32
    let d1: u32 = v - d0 * 10u32
    if off + 1usize < blen {
      buf[off] = (48u32 + d0) as u8
      buf[off + 1usize] = (48u32 + d1) as u8
    }
    return 2usize
  }
  if val < 1000u64 {
    let v: u32 = val as u32
    let d0: u32 = v / 100u32
    let rem: u32 = v - d0 * 100u32
    let d1: u32 = rem / 10u32
    let d2: u32 = rem - d1 * 10u32
    if off + 2usize < blen {
      buf[off] = (48u32 + d0) as u8
      buf[off + 1usize] = (48u32 + d1) as u8
      buf[off + 2usize] = (48u32 + d2) as u8
    }
    return 3usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 {
    n = n + 1usize
    tmp = tmp / 10u64
  }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if off + i < blen { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
  }
  n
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

fn stdout_bytes(buf: &[u8], len: usize) -> () {
  if len == 0usize { return }
  let _w: i64 = write_stdout_bytes(&buf[0usize..len])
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

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  stdout_u64(hundredths / 100u64)
  let frac: u64 = hundredths % 100u64
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return -1i64 }
    if v > 1000000000000u64 { return -1i64 }
    v = v * 10u64 + ((b - 48u8) as u64)
  }
  v as i64
}

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn file_size_of(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _c: i32 = close_fd(fd)
  sz
}

fn read_file_exact(path_z: &[u8], out: &mut [u8], need: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || need > out.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut got: usize = 0usize
  while got < need && need <= out.len() {
    let chunk: usize = if (need - got) > 67108864usize { 67108864usize } else { need - got }
    let n: i64 = read_fd_range(fd, &mut out[got..(got + chunk)], chunk)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -1i64 }
  got as i64
}

// ============================================================================
// 4. Balanced AVL Piece-Table Rope (O(log N) Insert/Delete/Slice/Line/UTF-16)
// ============================================================================

fn max_u32(a: u32, b: u32) -> u32 {
  if a > b { a } else { b }
}

fn rope_init(rcfg: &mut [u32], node_cap: u32, text_cap: u32,
             rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
             rn_off: &mut [u32], rn_len: &mut [u32],
             rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
             rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> ()
  requires rcfg.len() >= 6usize
  requires rn_left.len() >= 1usize
  requires rn_right.len() >= 1usize
  requires rn_h.len() >= 1usize
  requires rn_off.len() >= 1usize
  requires rn_len.len() >= 1usize
  requires rn_own_lines.len() >= 1usize
  requires rn_own_u16.len() >= 1usize
  requires rn_sub_bytes.len() >= 1usize
  requires rn_sub_lines.len() >= 1usize
  requires rn_sub_u16.len() >= 1usize
{
  rcfg[0usize] = 0u32
  rcfg[1usize] = 1u32 // index 0 is null sentinel
  rcfg[2usize] = node_cap
  rcfg[3usize] = 0u32
  rcfg[4usize] = text_cap
  rcfg[5usize] = 0u32
  rn_left[0usize] = 0u32
  rn_right[0usize] = 0u32
  rn_h[0usize] = 0u32
  rn_off[0usize] = 0u32
  rn_len[0usize] = 0u32
  rn_own_lines[0usize] = 0u32
  rn_own_u16[0usize] = 0u32
  rn_sub_bytes[0usize] = 0u32
  rn_sub_lines[0usize] = 0u32
  rn_sub_u16[0usize] = 0u32
}

fn rope_pull(idx: u32,
             rn_left: &[u32], rn_right: &[u32], rn_h: &mut [u32],
             rn_len: &[u32], rn_own_lines: &[u32], rn_own_u16: &[u32],
             rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> () {
  if idx == 0u32 { return }
  let i: usize = idx as usize
  let l: usize = rn_left[i] as usize
  let r: usize = rn_right[i] as usize
  rn_h[i] = 1u32 + max_u32(rn_h[l], rn_h[r])
  rn_sub_bytes[i] = rn_sub_bytes[l] + rn_len[i] + rn_sub_bytes[r]
  rn_sub_lines[i] = rn_sub_lines[l] + rn_own_lines[i] + rn_sub_lines[r]
  rn_sub_u16[i] = rn_sub_u16[l] + rn_own_u16[i] + rn_sub_u16[r]
}

fn rope_new_node(rcfg: &mut [u32], off: u32, len: u32, lines: u32, u16c: u32,
                 rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                 rn_off: &mut [u32], rn_len: &mut [u32],
                 rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
                 rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> u32
  requires rcfg.len() >= 6usize
{
  let id: u32 = rcfg[1usize]
  if id >= rcfg[2usize] {
    rcfg[5usize] = 1u32
    return 0u32
  }
  rcfg[1usize] = id + 1u32
  let i: usize = id as usize
  rn_left[i] = 0u32
  rn_right[i] = 0u32
  rn_h[i] = 1u32
  rn_off[i] = off
  rn_len[i] = len
  rn_own_lines[i] = lines
  rn_own_u16[i] = u16c
  rn_sub_bytes[i] = len
  rn_sub_lines[i] = lines
  rn_sub_u16[i] = u16c
  id
}

fn rope_rot_right(y: u32,
                  rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                  rn_len: &[u32], rn_own_lines: &[u32], rn_own_u16: &[u32],
                  rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> u32 {
  let x: u32 = rn_left[y as usize]
  let t2: u32 = rn_right[x as usize]
  rn_right[x as usize] = y
  rn_left[y as usize] = t2
  rope_pull(y, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  rope_pull(x, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  x
}

fn rope_rot_left(x: u32,
                 rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                 rn_len: &[u32], rn_own_lines: &[u32], rn_own_u16: &[u32],
                 rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> u32 {
  let y: u32 = rn_right[x as usize]
  let t2: u32 = rn_left[y as usize]
  rn_left[y as usize] = x
  rn_right[x as usize] = t2
  rope_pull(x, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  rope_pull(y, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  y
}

fn rope_balance(n: u32,
                rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                rn_len: &[u32], rn_own_lines: &[u32], rn_own_u16: &[u32],
                rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> u32 {
  if n == 0u32 { return 0u32 }
  rope_pull(n, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  let l: u32 = rn_left[n as usize]
  let r: u32 = rn_right[n as usize]
  let hl: u32 = rn_h[l as usize]
  let hr: u32 = rn_h[r as usize]
  if hl > hr + 1u32 {
    let ll: u32 = rn_left[l as usize]
    let lr: u32 = rn_right[l as usize]
    if rn_h[lr as usize] > rn_h[ll as usize] {
      rn_left[n as usize] = rope_rot_left(l, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    }
    return rope_rot_right(n, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  }
  if hr > hl + 1u32 {
    let rl: u32 = rn_left[r as usize]
    let rr: u32 = rn_right[r as usize]
    if rn_h[rl as usize] > rn_h[rr as usize] {
      rn_right[n as usize] = rope_rot_right(r, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    }
    return rope_rot_left(n, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  }
  n
}

// AVL join with explicit middle node k (O(|h(a) - h(b)|)).
fn rope_join_with(a: u32, k: u32, b: u32,
                  rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                  rn_len: &[u32], rn_own_lines: &[u32], rn_own_u16: &[u32],
                  rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> u32 {
  let ha: u32 = rn_h[a as usize]
  let hb: u32 = rn_h[b as usize]
  if ha > hb + 1u32 {
    let ar: u32 = rn_right[a as usize]
    rn_right[a as usize] = rope_join_with(ar, k, b, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    return rope_balance(a, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  }
  if hb > ha + 1u32 {
    let bl: u32 = rn_left[b as usize]
    rn_left[b as usize] = rope_join_with(a, k, bl, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    return rope_balance(b, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  }
  rn_left[k as usize] = a
  rn_right[k as usize] = b
  rope_pull(k, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  k
}

// Detach the rightmost node from a non-empty tree. Returns ((new_tree as u64) << 32) | detached.
fn rope_pop_max(n: u32,
                rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                rn_len: &[u32], rn_own_lines: &[u32], rn_own_u16: &[u32],
                rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> u64 {
  let r: u32 = rn_right[n as usize]
  if r == 0u32 {
    let l: u32 = rn_left[n as usize]
    rn_left[n as usize] = 0u32
    rn_right[n as usize] = 0u32
    rope_pull(n, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    return ((l as u64) << 32u64) | (n as u64)
  }
  let res: u64 = rope_pop_max(r, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  let nr: u32 = (res >> 32u64) as u32
  let det: u32 = (res & 4294967295u64) as u32
  rn_right[n as usize] = nr
  let nb: u32 = rope_balance(n, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  ((nb as u64) << 32u64) | (det as u64)
}

fn rope_join(a: u32, b: u32,
             rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
             rn_len: &[u32], rn_own_lines: &[u32], rn_own_u16: &[u32],
             rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> u32 {
  if a == 0u32 { return b }
  if b == 0u32 { return a }
  let res: u64 = rope_pop_max(a, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  let a2: u32 = (res >> 32u64) as u32
  let det: u32 = (res & 4294967295u64) as u32
  rope_join_with(a2, det, b, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
}

// Split tree n at byte offset pos (0 <= pos <= sub_bytes[n]).
// Returns ((left_root as u64) << 32) | (right_root as u64).
fn rope_split(n: u32, pos: u32,
              rcfg: &mut [u32], text_buf: &[u8],
              rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
              rn_off: &mut [u32], rn_len: &mut [u32],
              rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
              rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> u64
  requires rcfg.len() >= 6usize
{
  if n == 0u32 { return 0u64 }
  let l: u32 = rn_left[n as usize]
  let r: u32 = rn_right[n as usize]
  let l_bytes: u32 = rn_sub_bytes[l as usize]
  let self_len: u32 = rn_len[n as usize]

  if pos < l_bytes {
    let sp: u64 = rope_split(l, pos, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let sl: u32 = (sp >> 32u64) as u32
    let sr: u32 = (sp & 4294967295u64) as u32
    rn_left[n as usize] = 0u32
    rn_right[n as usize] = 0u32
    let nr: u32 = rope_join_with(sr, n, r, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    return ((sl as u64) << 32u64) | (nr as u64)
  }

  if pos == l_bytes {
    rn_left[n as usize] = 0u32
    rn_right[n as usize] = 0u32
    let nr: u32 = rope_join_with(0u32, n, r, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    return ((l as u64) << 32u64) | (nr as u64)
  }

  if pos >= l_bytes + self_len {
    if pos == l_bytes + self_len {
      rn_left[n as usize] = 0u32
      rn_right[n as usize] = 0u32
      let nl: u32 = rope_join_with(l, n, 0u32, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
      return ((nl as u64) << 32u64) | (r as u64)
    }
    let sp: u64 = rope_split(r, pos - l_bytes - self_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let sl: u32 = (sp >> 32u64) as u32
    let sr: u32 = (sp & 4294967295u64) as u32
    rn_left[n as usize] = 0u32
    rn_right[n as usize] = 0u32
    let nl: u32 = rope_join_with(l, n, sl, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    return ((nl as u64) << 32u64) | (sr as u64)
  }

  // pos falls strictly inside this piece: split piece into [0..cut) and [cut..self_len)
  let cut: u32 = pos - l_bytes
  let orig_off: u32 = rn_off[n as usize]
  let orig_lines: u32 = rn_own_lines[n as usize]
  let orig_u16: u32 = rn_own_u16[n as usize]
  let r_len: u32 = self_len - cut

  let mut l_lines: u32 = 0u32
  let mut l_u16: u32 = 0u32
  let mut r_lines: u32 = 0u32
  let mut r_u16: u32 = 0u32
  if cut <= r_len {
    let lu: u64 = count_lines_and_u16_packed(text_buf, orig_off as usize, cut as usize)
    l_lines = (lu >> 32u64) as u32
    l_u16 = (lu & 4294967295u64) as u32
    r_lines = orig_lines - l_lines
    r_u16 = orig_u16 - l_u16
  } else {
    let lu: u64 = count_lines_and_u16_packed(text_buf, (orig_off + cut) as usize, r_len as usize)
    r_lines = (lu >> 32u64) as u32
    r_u16 = (lu & 4294967295u64) as u32
    l_lines = orig_lines - r_lines
    l_u16 = orig_u16 - r_u16
  }

  rn_left[n as usize] = 0u32
  rn_right[n as usize] = 0u32
  rn_len[n as usize] = cut
  rn_own_lines[n as usize] = l_lines
  rn_own_u16[n as usize] = l_u16
  rope_pull(n, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)

  let rn2: u32 = rope_new_node(rcfg, orig_off + cut, r_len, r_lines, r_u16,
                               rn_left, rn_right, rn_h, rn_off, rn_len,
                               rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  let nl: u32 = rope_join_with(l, n, 0u32, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  let nr: u32 = if rn2 == 0u32 { r } else {
    rope_join_with(0u32, rn2, r, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  }
  ((nl as u64) << 32u64) | (nr as u64)
}

// Shared helper: append src[off..off+len) into text_buf and insert piece nodes between cur_l and cur_r.
fn rope_append_and_insert_between(cur_l_in: u32, cur_r: u32, src: &[u8], off: usize, len: usize,
                                  rcfg: &mut [u32], text_buf: &mut [u8],
                                  rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                                  rn_off: &mut [u32], rn_len: &mut [u32],
                                  rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
                                  rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> i32
  requires rcfg.len() >= 6usize
{
  let tlen: usize = rcfg[3usize] as usize
  let tcap: usize = rcfg[4usize] as usize
  if tlen + len > tcap { return ERR_CAPACITY }
  copy_u8(text_buf, tlen, src, off, len)
  rcfg[3usize] = (tlen + len) as u32

  let mut cur_l: u32 = cur_l_in
  let mut p: usize = 0usize
  while p < len {
    let mut end_p: usize = p + MAX_PIECE_CHUNK
    if end_p > len { end_p = len }
    while end_p < len && (text_buf[tlen + end_p] & 192u8) == 128u8 {
      end_p = end_p + 1usize
    }
    let clen: usize = end_p - p
    let lu: u64 = count_lines_and_u16_packed(text_buf, tlen + p, clen)
    let nd: u32 = rope_new_node(rcfg, (tlen + p) as u32, clen as u32, (lu >> 32u64) as u32, (lu & 4294967295u64) as u32,
                                rn_left, rn_right, rn_h, rn_off, rn_len,
                                rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if nd == 0u32 { return ERR_CAPACITY }
    if end_p == len {
      rcfg[0usize] = rope_join_with(cur_l, nd, cur_r, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
      return OK
    }
    cur_l = rope_join_with(cur_l, nd, 0u32, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    p = end_p
  }
  rcfg[0usize] = rope_join(cur_l, cur_r, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  OK
}

// Insert valid UTF-8 bytes [off..off+len) at byte_pos in O(log N). Zero region allocs!
fn rope_insert_bytes(byte_pos: u32, src: &[u8], off: usize, len: usize,
                     rcfg: &mut [u32], text_buf: &mut [u8],
                     rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                     rn_off: &mut [u32], rn_len: &mut [u32],
                     rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
                     rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> i32
  requires rcfg.len() >= 6usize
{
  if len == 0usize { return OK }
  let root: u32 = rcfg[0usize]
  let total: u32 = rn_sub_bytes[root as usize]
  if byte_pos > total { return ERR_RANGE_OOB }
  let tlen: usize = rcfg[3usize] as usize
  let tcap: usize = rcfg[4usize] as usize
  if tlen + len > tcap { return ERR_CAPACITY }

  let sp: u64 = rope_split(root, byte_pos, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  if rcfg[5usize] != 0u32 { return ERR_CAPACITY }
  let cur_l: u32 = (sp >> 32u64) as u32
  let cur_r: u32 = (sp & 4294967295u64) as u32
  rope_append_and_insert_between(cur_l, cur_r, src, off, len, rcfg, text_buf,
                                 rn_left, rn_right, rn_h, rn_off, rn_len,
                                 rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
}

// Delete [start_byte..end_byte) in O(log N). Zero region allocs!
fn rope_delete_bytes(start_byte: u32, end_byte: u32,
                     rcfg: &mut [u32], text_buf: &[u8],
                     rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                     rn_off: &mut [u32], rn_len: &mut [u32],
                     rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
                     rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32]) -> i32
  requires rcfg.len() >= 6usize
{
  if start_byte > end_byte { return ERR_RANGE_INVERTED }
  let root: u32 = rcfg[0usize]
  let total: u32 = rn_sub_bytes[root as usize]
  if end_byte > total { return ERR_RANGE_OOB }
  if start_byte == end_byte { return OK }

  let sp1: u64 = rope_split(root, start_byte, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  if rcfg[5usize] != 0u32 { return ERR_CAPACITY }
  let l1: u32 = (sp1 >> 32u64) as u32
  let r1: u32 = (sp1 & 4294967295u64) as u32
  let sp2: u64 = rope_split(r1, end_byte - start_byte, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  if rcfg[5usize] != 0u32 { return ERR_CAPACITY }
  let r2: u32 = (sp2 & 4294967295u64) as u32
  rcfg[0usize] = rope_join(l1, r2, rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  OK
}

// Slice [start_byte..end_byte) into out[out_pos..]. Returns new out_pos. Zero region allocs!
fn rope_slice_rec(n: u32, start_b: u32, end_b: u32, out: &mut [u8], out_pos_in: usize,
                  text_buf: &[u8], rn_left: &[u32], rn_right: &[u32],
                  rn_off: &[u32], rn_len: &[u32], rn_sub_bytes: &[u32]) -> usize {
  if n == 0u32 || start_b >= end_b { return out_pos_in }
  let mut wp: usize = out_pos_in
  let l: u32 = rn_left[n as usize]
  let r: u32 = rn_right[n as usize]
  let lb: u32 = rn_sub_bytes[l as usize]
  let slen: u32 = rn_len[n as usize]
  if start_b < lb {
    let lend: u32 = if end_b < lb { end_b } else { lb }
    wp = rope_slice_rec(l, start_b, lend, out, wp, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
  }
  let ms: u32 = if start_b > lb { start_b - lb } else { 0u32 }
  let me: u32 = if end_b > lb {
    let d: u32 = end_b - lb
    if d > slen { slen } else { d }
  } else { 0u32 }
  if ms < me {
    let cnt: usize = (me - ms) as usize
    copy_u8(out, wp, text_buf, (rn_off[n as usize] + ms) as usize, cnt)
    wp = wp + cnt
  }
  if end_b > lb + slen {
    let rs: u32 = if start_b > lb + slen { start_b - lb - slen } else { 0u32 }
    let re: u32 = end_b - lb - slen
    wp = rope_slice_rec(r, rs, re, out, wp, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
  }
  wp
}

fn rope_slice(start_b: u32, end_b: u32, out: &mut [u8], out_off: usize,
              rcfg: &[u32], text_buf: &[u8], rn_left: &[u32], rn_right: &[u32],
              rn_off: &[u32], rn_len: &[u32], rn_sub_bytes: &[u32]) -> i64
  requires rcfg.len() >= 6usize
{
  if start_b > end_b { return ERR_RANGE_INVERTED as i64 }
  let root: u32 = rcfg[0usize]
  let total: u32 = rn_sub_bytes[root as usize]
  if end_b > total { return ERR_RANGE_OOB as i64 }
  let need: usize = (end_b - start_b) as usize
  if out_off + need > out.len() { return ERR_CAPACITY as i64 }
  let end_wp: usize = rope_slice_rec(root, start_b, end_b, out, out_off, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
  (end_wp - out_off) as i64
}

// O(log N): convert 0-based line number to starting byte offset of that line.
// Returns ERR_RANGE_OOB if line > total_lines.
fn rope_line_to_offset(line: u32, rcfg: &[u32], text_buf: &[u8],
                       rn_left: &[u32], rn_right: &[u32], rn_off: &[u32], rn_len: &[u32],
                       rn_own_lines: &[u32], rn_sub_bytes: &[u32], rn_sub_lines: &[u32]) -> i64
  requires rcfg.len() >= 6usize
{
  let root: u32 = rcfg[0usize]
  if line == 0u32 { return 0i64 }
  let total_lines: u32 = rn_sub_lines[root as usize]
  if line > total_lines { return ERR_RANGE_OOB as i64 }

  // Find byte right after the `line`-th '\n' (1-indexed)
  let mut need: u32 = line
  let mut cur: u32 = root
  let mut acc_bytes: u32 = 0u32
  while cur != 0u32 {
    let l: u32 = rn_left[cur as usize]
    let ll: u32 = rn_sub_lines[l as usize]
    if need <= ll {
      cur = l
    } else {
      acc_bytes = acc_bytes + rn_sub_bytes[l as usize]
      need = need - ll
      let ol: u32 = rn_own_lines[cur as usize]
      if need <= ol {
        // Scan inside this bounded piece for the `need`-th '\n'
        let poff: usize = rn_off[cur as usize] as usize
        let plen: usize = rn_len[cur as usize] as usize
        let mut i: usize = 0usize
        let mut seen: u32 = 0u32
        while i + 4usize <= plen {
          let w: u32 = load_le32(text_buf, poff + i)
          let x: u32 = w ^ 168430090u32 // 0x0a0a0a0a
          let has_nl: u32 = wrapping_sub(x, 16843009u32) & (!x) & 2155905152u32 // 0x01010101, 0x80808080
          if has_nl == 0u32 {
            i = i + 4usize
          } else {
            let mut j: usize = 0usize
            while j < 4usize {
              if text_buf[poff + i + j] == 10u8 {
                seen = seen + 1u32
                if seen == need {
                  return (acc_bytes + ((i + j) as u32) + 1u32) as i64
                }
              }
              j = j + 1usize
            }
            i = i + 4usize
          }
        }
        while i < plen {
          if text_buf[poff + i] == 10u8 {
            seen = seen + 1u32
            if seen == need {
              return (acc_bytes + (i as u32) + 1u32) as i64
            }
          }
          i = i + 1usize
        }
        return ERR_RANGE_OOB as i64
      }
      acc_bytes = acc_bytes + rn_len[cur as usize]
      need = need - ol
      cur = rn_right[cur as usize]
    }
  }
  ERR_RANGE_OOB as i64
}

// O(log N): convert byte_offset to packed ((lines_before as i64) << 31) | (u16_before as i64).
// Negative return value is an error code. Zero region allocs!
fn rope_offset_prefix_packed(byte_off: u32,
                             rcfg: &[u32], text_buf: &[u8],
                             rn_left: &[u32], rn_right: &[u32], rn_off: &[u32], rn_len: &[u32],
                             rn_own_lines: &[u32], rn_own_u16: &[u32],
                             rn_sub_bytes: &[u32], rn_sub_lines: &[u32], rn_sub_u16: &[u32]) -> i64
  requires rcfg.len() >= 6usize
{
  let root: u32 = rcfg[0usize]
  let total: u32 = rn_sub_bytes[root as usize]
  if byte_off > total { return ERR_RANGE_OOB as i64 }
  if byte_off == total {
    return ((rn_sub_lines[root as usize] as i64) << 31i64) | (rn_sub_u16[root as usize] as i64)
  }

  let mut rem: u32 = byte_off
  let mut cur: u32 = root
  let mut acc_l: u32 = 0u32
  let mut acc_u16: u32 = 0u32
  while cur != 0u32 {
    let l: u32 = rn_left[cur as usize]
    let lb: u32 = rn_sub_bytes[l as usize]
    if rem < lb {
      cur = l
    } else {
      acc_l = acc_l + rn_sub_lines[l as usize]
      acc_u16 = acc_u16 + rn_sub_u16[l as usize]
      rem = rem - lb
      let slen: u32 = rn_len[cur as usize]
      if rem < slen {
        let poff: usize = rn_off[cur as usize] as usize
        let target: usize = rem as usize
        if (text_buf[poff + target] & 192u8) == 128u8 { return ERR_UTF8 as i64 }
        let mut i: usize = 0usize
        while i < target {
          let b: u8 = text_buf[poff + i]
          if b < 128u8 {
            if b == 10u8 { acc_l = acc_l + 1u32 }
            acc_u16 = acc_u16 + 1u32
            i = i + 1usize
          } else if (b & 224u8) == 192u8 {
            acc_u16 = acc_u16 + 1u32
            i = i + 2usize
          } else if (b & 240u8) == 224u8 {
            acc_u16 = acc_u16 + 1u32
            i = i + 3usize
          } else {
            acc_u16 = acc_u16 + 2u32
            i = i + 4usize
          }
        }
        return ((acc_l as i64) << 31i64) | (acc_u16 as i64)
      }
      acc_l = acc_l + rn_own_lines[cur as usize]
      acc_u16 = acc_u16 + rn_own_u16[cur as usize]
      rem = rem - slen
      cur = rn_right[cur as usize]
    }
  }
  ((acc_l as i64) << 31i64) | (acc_u16 as i64)
}

// O(log N): convert global UTF-16 code-unit offset -> byte offset.
// Fails closed if u16_off > total_u16 or lands in the middle of a surrogate pair!
fn rope_u16_to_byte(u16_off: u32, rcfg: &[u32], text_buf: &[u8],
                    rn_left: &[u32], rn_right: &[u32], rn_off: &[u32], rn_len: &[u32],
                    rn_own_u16: &[u32], rn_sub_bytes: &[u32], rn_sub_u16: &[u32]) -> i64
  requires rcfg.len() >= 6usize
{
  let root: u32 = rcfg[0usize]
  let total_u16: u32 = rn_sub_u16[root as usize]
  if u16_off > total_u16 { return ERR_UTF16_POS as i64 }
  if u16_off == total_u16 { return rn_sub_bytes[root as usize] as i64 }

  let mut rem: u32 = u16_off
  let mut cur: u32 = root
  let mut acc_b: u32 = 0u32
  while cur != 0u32 {
    let l: u32 = rn_left[cur as usize]
    let lu: u32 = rn_sub_u16[l as usize]
    if rem < lu {
      cur = l
    } else {
      acc_b = acc_b + rn_sub_bytes[l as usize]
      rem = rem - lu
      let ou: u32 = rn_own_u16[cur as usize]
      if rem < ou {
        let poff: usize = rn_off[cur as usize] as usize
        let plen: usize = rn_len[cur as usize] as usize
        let mut i: usize = 0usize
        let mut seen: u32 = 0u32
        while i < plen {
          if seen == rem { return (acc_b + (i as u32)) as i64 }
          let b: u8 = text_buf[poff + i]
          let step_u16: u32 = if (b & 248u8) == 240u8 { 2u32 } else { 1u32 }
          let step_b: usize = if b < 128u8 { 1usize }
            else if (b & 224u8) == 192u8 { 2usize }
            else if (b & 240u8) == 224u8 { 3usize }
            else { 4usize }
          if seen + step_u16 > rem {
            // Landed strictly inside a 2-unit UTF-16 surrogate pair!
            return ERR_UTF16_POS as i64
          }
          seen = seen + step_u16
          i = i + step_b
        }
        if seen == rem { return (acc_b + (plen as u32)) as i64 }
        return ERR_UTF16_POS as i64
      }
      acc_b = acc_b + rn_len[cur as usize]
      rem = rem - ou
      cur = rn_right[cur as usize]
    }
  }
  ERR_UTF16_POS as i64
}

// O(log N): convert LSP (line, utf16_col) -> exact byte offset.
// Validates line <= total_lines, utf16_col <= line's UTF-16 length (excluding '\n'),
// and rejects mid-surrogate UTF-16 positions.
fn rope_lsp_pos_to_offset(line: u32, utf16_col: u32,
                          rcfg: &[u32], text_buf: &[u8],
                          rn_left: &[u32], rn_right: &[u32], rn_off: &[u32], rn_len: &[u32],
                          rn_own_lines: &[u32], rn_own_u16: &[u32],
                          rn_sub_bytes: &[u32], rn_sub_lines: &[u32], rn_sub_u16: &[u32]) -> i64
  requires rcfg.len() >= 6usize
{
  let line_start_i: i64 = rope_line_to_offset(line, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_sub_bytes, rn_sub_lines)
  if line_start_i < 0i64 { return line_start_i }
  let line_start: u32 = line_start_i as u32
  if utf16_col == 0u32 { return line_start as i64 }

  let root: u32 = rcfg[0usize]
  let total_lines: u32 = rn_sub_lines[root as usize]
  let line_end_b: u32 = if line < total_lines {
    let next_start: i64 = rope_line_to_offset(line + 1u32, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_sub_bytes, rn_sub_lines)
    if next_start <= 0i64 { return ERR_RANGE_OOB as i64 }
    (next_start as u32) - 1u32 // exclude '\n'
  } else {
    rn_sub_bytes[root as usize]
  }

  let p_start: i64 = rope_offset_prefix_packed(line_start, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  if p_start < 0i64 { return p_start }
  let p_end: i64 = rope_offset_prefix_packed(line_end_b, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  if p_end < 0i64 { return p_end }
  let start_u16: u32 = (p_start & 2147483647i64) as u32
  let end_u16: u32 = (p_end & 2147483647i64) as u32
  let line_u16_len: u32 = end_u16 - start_u16
  if utf16_col > line_u16_len { return ERR_UTF16_POS as i64 }
  rope_u16_to_byte(start_u16 + utf16_col, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_u16, rn_sub_bytes, rn_sub_u16)
}

// O(log N): convert byte_offset -> LSP (line, utf16_col) written to out2. Zero region allocs!
fn rope_offset_to_lsp_pos(byte_off: u32, out2: &mut [u32],
                          rcfg: &[u32], text_buf: &[u8],
                          rn_left: &[u32], rn_right: &[u32], rn_off: &[u32], rn_len: &[u32],
                          rn_own_lines: &[u32], rn_own_u16: &[u32],
                          rn_sub_bytes: &[u32], rn_sub_lines: &[u32], rn_sub_u16: &[u32]) -> i32
  requires rcfg.len() >= 6usize
  requires out2.len() >= 2usize
{
  let p_cur: i64 = rope_offset_prefix_packed(byte_off, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  if p_cur < 0i64 { return p_cur as i32 }
  let line: u32 = (p_cur >> 31i64) as u32
  let cur_u16: u32 = (p_cur & 2147483647i64) as u32
  let line_start_i: i64 = rope_line_to_offset(line, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_sub_bytes, rn_sub_lines)
  if line_start_i < 0i64 { return ERR_RANGE_OOB }
  let p_ls: i64 = rope_offset_prefix_packed(line_start_i as u32, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
  if p_ls < 0i64 { return p_ls as i32 }
  let ls_u16: u32 = (p_ls & 2147483647i64) as u32
  out2[0usize] = line
  out2[1usize] = cur_u16 - ls_u16
  OK
}

// Verify AVL balance invariant (|h(L) - h(R)| <= 1) and subtree summaries.
fn rope_check_avl(n: u32, rn_left: &[u32], rn_right: &[u32], rn_h: &[u32],
                  rn_len: &[u32], rn_own_lines: &[u32], rn_own_u16: &[u32],
                  rn_sub_bytes: &[u32], rn_sub_lines: &[u32], rn_sub_u16: &[u32]) -> bool {
  if n == 0u32 { return true }
  let i: usize = n as usize
  let l: usize = rn_left[i] as usize
  let r: usize = rn_right[i] as usize
  if !rope_check_avl(rn_left[i], rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16) { return false }
  if !rope_check_avl(rn_right[i], rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16) { return false }
  let hl: u32 = rn_h[l]
  let hr: u32 = rn_h[r]
  if hl > hr + 1u32 || hr > hl + 1u32 { return false }
  if rn_h[i] != 1u32 + max_u32(hl, hr) { return false }
  if rn_sub_bytes[i] != rn_sub_bytes[l] + rn_len[i] + rn_sub_bytes[r] { return false }
  if rn_sub_lines[i] != rn_sub_lines[l] + rn_own_lines[i] + rn_sub_lines[r] { return false }
  if rn_sub_u16[i] != rn_sub_u16[l] + rn_own_u16[i] + rn_sub_u16[r] { return false }
  true
}

// ============================================================================
// 5. Undo / Redo Snapshot History Stack
// ============================================================================

fn undo_init(ucfg: &mut [u32], del_buf_cap: u32) -> ()
  requires ucfg.len() >= 4usize
{
  ucfg[0usize] = 0u32
  ucfg[1usize] = 0u32
  ucfg[2usize] = 0u32
  ucfg[3usize] = del_buf_cap
}

// Record an edit replacing [start_b..end_b) with ins[ins_off..ins_off+ins_len)
// BEFORE applying the edit to the rope, then apply the edit.
fn rope_apply_edit_with_undo(start_b: u32, end_b: u32, ins: &[u8], ins_off: usize, ins_len: usize,
                             rcfg: &mut [u32], text_buf: &mut [u8],
                             rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                             rn_off: &mut [u32], rn_len: &mut [u32],
                             rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
                             rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32],
                             ucfg: &mut [u32], undo_rec: &mut [u32], redo_rec: &mut [u32],
                             del_buf: &mut [u8], record_undo: bool) -> i32
  requires rcfg.len() >= 6usize
  requires ucfg.len() >= 4usize
{
  if start_b > end_b { return ERR_RANGE_INVERTED }
  let total: u32 = rn_sub_bytes[rcfg[0usize] as usize]
  if end_b > total { return ERR_RANGE_OOB }
  let del_len: u32 = end_b - start_b
  let mut saved_del_off: u32 = 0u32
  let mut saved_ins_off: u32 = 0u32

  if record_undo {
    let ulen: usize = ucfg[0usize] as usize
    if ulen >= MAX_UNDO_OPS { return ERR_CAPACITY }
    let dlen: usize = ucfg[2usize] as usize
    let dcap: usize = ucfg[3usize] as usize
    if dlen + (del_len as usize) + ins_len > dcap { return ERR_CAPACITY }
    saved_del_off = dlen as u32
    if del_len > 0u32 {
      let sres: i64 = rope_slice(start_b, end_b, del_buf, dlen, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
      if sres < 0i64 { return sres as i32 }
    }
    saved_ins_off = (dlen + (del_len as usize)) as u32
    if ins_len > 0usize {
      copy_u8(del_buf, saved_ins_off as usize, ins, ins_off, ins_len)
    }
    ucfg[2usize] = (dlen + (del_len as usize) + ins_len) as u32
    let base: usize = ulen * 5usize
    undo_rec[base] = start_b
    undo_rec[base + 1usize] = saved_del_off
    undo_rec[base + 2usize] = del_len
    undo_rec[base + 3usize] = saved_ins_off
    undo_rec[base + 4usize] = ins_len as u32
    ucfg[0usize] = (ulen + 1usize) as u32
    ucfg[1usize] = 0u32
  }

  if del_len > 0u32 && ins_len > 0usize {
    let root: u32 = rcfg[0usize]
    let sp1: u64 = rope_split(root, start_b, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if rcfg[5usize] != 0u32 { return ERR_CAPACITY }
    let cur_l: u32 = (sp1 >> 32u64) as u32
    let r1: u32 = (sp1 & 4294967295u64) as u32
    let sp2: u64 = rope_split(r1, del_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if rcfg[5usize] != 0u32 { return ERR_CAPACITY }
    let r2: u32 = (sp2 & 4294967295u64) as u32
    let irc: i32 = rope_append_and_insert_between(cur_l, r2, ins, ins_off, ins_len, rcfg, text_buf,
                                                  rn_left, rn_right, rn_h, rn_off, rn_len,
                                                  rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if irc != OK { return irc }
    let _unused_redo: u32 = redo_rec[0usize]
    return OK
  }
  if del_len > 0u32 {
    let drc: i32 = rope_delete_bytes(start_b, end_b, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if drc != OK { return drc }
  }
  if ins_len > 0usize {
    let irc: i32 = rope_insert_bytes(start_b, ins, ins_off, ins_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if irc != OK { return irc }
  }
  let _unused_redo: u32 = redo_rec[0usize]
  OK
}

fn rope_undo(rcfg: &mut [u32], text_buf: &mut [u8],
             rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
             rn_off: &mut [u32], rn_len: &mut [u32],
             rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
             rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32],
             ucfg: &mut [u32], undo_rec: &mut [u32], redo_rec: &mut [u32],
             del_buf: &[u8]) -> i32
  requires rcfg.len() >= 6usize
  requires ucfg.len() >= 4usize
{
  let ulen: usize = ucfg[0usize] as usize
  if ulen == 0usize { return ERR_RANGE_OOB }
  let rlen: usize = ucfg[1usize] as usize
  if rlen >= MAX_UNDO_OPS { return ERR_CAPACITY }

  let ubase: usize = (ulen - 1usize) * 5usize
  let pos: u32 = undo_rec[ubase]
  let del_off: u32 = undo_rec[ubase + 1usize]
  let del_len: u32 = undo_rec[ubase + 2usize]
  let ins_off: u32 = undo_rec[ubase + 3usize]
  let ins_len: u32 = undo_rec[ubase + 4usize]

  if ins_len > 0u32 {
    let drc: i32 = rope_delete_bytes(pos, pos + ins_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if drc != OK { return drc }
  }
  if del_len > 0u32 {
    let irc: i32 = rope_insert_bytes(pos, del_buf, del_off as usize, del_len as usize, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if irc != OK { return irc }
  }

  let rbase: usize = rlen * 5usize
  redo_rec[rbase] = pos
  redo_rec[rbase + 1usize] = del_off
  redo_rec[rbase + 2usize] = del_len
  redo_rec[rbase + 3usize] = ins_off
  redo_rec[rbase + 4usize] = ins_len
  ucfg[0usize] = (ulen - 1usize) as u32
  ucfg[1usize] = (rlen + 1usize) as u32
  OK
}

fn rope_redo(rcfg: &mut [u32], text_buf: &mut [u8],
             rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
             rn_off: &mut [u32], rn_len: &mut [u32],
             rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
             rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32],
             ucfg: &mut [u32], undo_rec: &mut [u32], redo_rec: &mut [u32],
             del_buf: &[u8]) -> i32
  requires rcfg.len() >= 6usize
  requires ucfg.len() >= 4usize
{
  let rlen: usize = ucfg[1usize] as usize
  if rlen == 0usize { return ERR_RANGE_OOB }
  let ulen: usize = ucfg[0usize] as usize
  if ulen >= MAX_UNDO_OPS { return ERR_CAPACITY }

  let rbase: usize = (rlen - 1usize) * 5usize
  let pos: u32 = redo_rec[rbase]
  let del_off: u32 = redo_rec[rbase + 1usize]
  let del_len: u32 = redo_rec[rbase + 2usize]
  let ins_off: u32 = redo_rec[rbase + 3usize]
  let ins_len: u32 = redo_rec[rbase + 4usize]

  if del_len > 0u32 {
    let drc: i32 = rope_delete_bytes(pos, pos + del_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if drc != OK { return drc }
  }
  if ins_len > 0u32 {
    let irc: i32 = rope_insert_bytes(pos, del_buf, ins_off as usize, ins_len as usize, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if irc != OK { return irc }
  }

  let ubase: usize = ulen * 5usize
  undo_rec[ubase] = pos
  undo_rec[ubase + 1usize] = del_off
  undo_rec[ubase + 2usize] = del_len
  undo_rec[ubase + 3usize] = ins_off
  undo_rec[ubase + 4usize] = ins_len
  ucfg[1usize] = (rlen - 1usize) as u32
  ucfg[0usize] = (ulen + 1usize) as u32
  OK
}

// ============================================================================
// 6. Incremental Diagnostic Span Mapper
// ============================================================================

fn diag_add(diags: &mut [u32], dcount: &mut [u32], start_b: u32, end_b: u32, code: u32) -> i32
  requires dcount.len() >= 1usize
  requires diags.len() >= MAX_DIAGS * DIAG_STRIDE
{
  let n: usize = dcount[0usize] as usize
  if n >= MAX_DIAGS { return ERR_CAPACITY }
  let base: usize = n * DIAG_STRIDE
  diags[base] = start_b
  diags[base + 1usize] = end_b
  diags[base + 2usize] = code
  diags[base + 3usize] = 1u32
  dcount[0usize] = (n + 1usize) as u32
  OK
}

// Adjust all active diagnostic spans after replacing [edit_s..edit_e) with ins_len bytes.
fn diag_adjust_edit(diags: &mut [u32], dcount: u32, edit_s: u32, edit_e: u32, ins_len: u32) -> () {
  let del_len: u32 = edit_e - edit_s
  let n: usize = dcount as usize
  for i in 0usize..n {
    let base: usize = i * DIAG_STRIDE
    if diags[base + 3usize] != 0u32 {
      let s: u32 = diags[base]
      let e: u32 = diags[base + 1usize]
      if e <= edit_s {
        // Strictly before edit: unchanged
      } else if s >= edit_e {
        // Strictly after edit: shift by (ins_len - del_len)
        diags[base] = s + ins_len - del_len
        diags[base + 1usize] = e + ins_len - del_len
      } else if edit_s <= s && edit_e >= e {
        // Edit completely covers span: drop
        diags[base + 3usize] = 0u32
      } else if edit_s >= s && edit_e <= e {
        // Edit strictly inside span: expand or shrink
        let ne: u32 = e + ins_len - del_len
        if ne <= s {
          diags[base + 3usize] = 0u32
        } else {
          diags[base + 1usize] = ne
        }
      } else if edit_s < s {
        // Partial overlap on left boundary
        let ns: u32 = edit_s + ins_len
        let ne: u32 = e + ins_len - del_len
        if ne <= ns {
          diags[base + 3usize] = 0u32
        } else {
          diags[base] = ns
          diags[base + 1usize] = ne
        }
      } else {
        // Partial overlap on right boundary (edit_s > s && edit_e > e)
        let ne: u32 = edit_s
        if ne <= s {
          diags[base + 3usize] = 0u32
        } else {
          diags[base + 1usize] = ne
        }
      }
    }
  }
}

fn diag_digest(diags: &[u32], dcount: u32) -> u64 {
  let mut h: u64 = FNV_OFFSET
  let n: usize = dcount as usize
  for i in 0usize..n {
    let base: usize = i * DIAG_STRIDE
    if diags[base + 3usize] != 0u32 {
      h = fnv1a_u32(h, diags[base])
      h = fnv1a_u32(h, diags[base + 1usize])
      h = fnv1a_u32(h, diags[base + 2usize])
    }
  }
  h
}

// ============================================================================
// 7. LSP 3.17 Semantic Token Lexer + Minimal Delta Encoder + Reconstructor
// ============================================================================

fn is_ident_start(b: u8) -> bool {
  (b >= 65u8 && b <= 90u8) || (b >= 97u8 && b <= 122u8) || b == 95u8
}

fn is_ident_cont(b: u8) -> bool {
  is_ident_start(b) || (b >= 48u8 && b <= 57u8)
}

fn is_digit(b: u8) -> bool {
  b >= 48u8 && b <= 57u8
}

fn classify_ident(buf: &[u8], off: usize, len: usize, lt: &[u8], lmeta: &[usize]) -> u32
  requires off + len <= buf.len()
{
  if len < 2usize || len > 6usize { return TOK_VAR }
  let b0: u8 = buf[off]
  if len == 2usize {
    if b0 == 102u8 && buf[off + 1usize] == 110u8 { return TOK_KEYWORD } // fn
    if b0 == 105u8 && buf[off + 1usize] == 102u8 { return TOK_KEYWORD } // if
    if b0 == 117u8 && buf[off + 1usize] == 56u8 { return TOK_TYPE }     // u8
    return TOK_VAR
  }
  if len == 3usize {
    if b0 == 108u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_LET) { return TOK_KEYWORD }
    if b0 == 109u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_MUT) { return TOK_KEYWORD }
    if b0 == 102u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_FOR) { return TOK_KEYWORD }
    if b0 == 112u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_PAR) { return TOK_KEYWORD }
    if b0 == 117u8 {
      let b1: u8 = buf[off + 1usize]
      let b2: u8 = buf[off + 2usize]
      if b1 == 49u8 && b2 == 54u8 { return TOK_TYPE } // u16
      if b1 == 51u8 && b2 == 50u8 { return TOK_TYPE } // u32
      if b1 == 54u8 && b2 == 52u8 { return TOK_TYPE } // u64
    }
    if b0 == 105u8 {
      let b1: u8 = buf[off + 1usize]
      let b2: u8 = buf[off + 2usize]
      if b1 == 51u8 && b2 == 50u8 { return TOK_TYPE } // i32
      if b1 == 54u8 && b2 == 52u8 { return TOK_TYPE } // i64
    }
    if b0 == 115u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_STR) { return TOK_TYPE }
    if b0 == 102u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_F64) { return TOK_TYPE }
    return TOK_VAR
  }
  if len == 4usize {
    if b0 == 101u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_ELSE) { return TOK_KEYWORD }
    if b0 == 98u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_BOOL) { return TOK_TYPE }
    return TOK_VAR
  }
  if len == 5usize {
    if b0 == 119u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_WHILE) { return TOK_KEYWORD }
    if b0 == 99u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_CONST) { return TOK_KEYWORD }
    if b0 == 117u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_USIZE) { return TOK_TYPE }
    return TOK_VAR
  }
  // len == 6
  if b0 == 114u8 && (bytes_eq_lit(buf, off, len, lt, lmeta, LIT_RETURN) || bytes_eq_lit(buf, off, len, lt, lmeta, LIT_REGION)) {
    return TOK_KEYWORD
  }
  if b0 == 115u8 && bytes_eq_lit(buf, off, len, lt, lmeta, LIT_STRUCT) { return TOK_KEYWORD }
  TOK_VAR
}

// Compute LSP 3.17 semanticTokens/full relative-encoded u32 array (5 ints per token):
//   [deltaLine, deltaStartChar_utf16, length_utf16, tokenType, tokenModifiers]
// Returns total u32 count (5 * num_tokens) or negative error code.
fn compute_semantic_tokens(src: &[u8], len: usize, out_data: &mut [u32], cap_u32: usize,
                           lt: &[u8], lmeta: &[usize]) -> i64
  requires len <= src.len()
  requires cap_u32 <= out_data.len()
{
  let mut line: u32 = 0u32
  let mut col_u16: u32 = 0u32
  let mut prev_line: u32 = 0u32
  let mut prev_col: u32 = 0u32
  let mut out_n: usize = 0usize
  let mut i: usize = 0usize

  while i < len {
    let b: u8 = src[i]
    if b == 10u8 {
      line = line + 1u32
      col_u16 = 0u32
      i = i + 1usize
    } else if b == 32u8 || b == 9u8 || b == 13u8 {
      col_u16 = col_u16 + 1u32
      i = i + 1usize
    } else if b == 47u8 && i + 1usize < len && src[i + 1usize] == 47u8 {
      // Line comment // ... until '\n'
      let start_col: u32 = col_u16
      let mut tok_u16: u32 = 0u32
      while i < len && src[i] != 10u8 {
        let cb: u8 = src[i]
        if cb < 128u8 {
          tok_u16 = tok_u16 + 1u32
          i = i + 1usize
        } else if (cb & 224u8) == 192u8 {
          tok_u16 = tok_u16 + 1u32
          i = i + 2usize
        } else if (cb & 240u8) == 224u8 {
          tok_u16 = tok_u16 + 1u32
          i = i + 3usize
        } else {
          tok_u16 = tok_u16 + 2u32
          i = i + 4usize
        }
      }
      if out_n + 5usize > cap_u32 || out_n + 5usize > out_data.len() { return ERR_CAPACITY as i64 }
      let dline: u32 = line - prev_line
      let dcol: u32 = if dline == 0u32 { start_col - prev_col } else { start_col }
      out_data[out_n] = dline
      out_data[out_n + 1usize] = dcol
      out_data[out_n + 2usize] = tok_u16
      out_data[out_n + 3usize] = TOK_COMMENT
      out_data[out_n + 4usize] = 0u32
      out_n = out_n + 5usize
      prev_line = line
      prev_col = start_col
      col_u16 = start_col + tok_u16
    } else if b == 34u8 {
      // String literal "..." on single line
      let start_col: u32 = col_u16
      let mut tok_u16: u32 = 1u32
      i = i + 1usize
      while i < len && src[i] != 10u8 {
        let cb: u8 = src[i]
        if cb == 92u8 && i + 1usize < len && src[i + 1usize] != 10u8 {
          tok_u16 = tok_u16 + 2u32
          i = i + 2usize
        } else if cb == 34u8 {
          tok_u16 = tok_u16 + 1u32
          i = i + 1usize
          break
        } else if cb < 128u8 {
          tok_u16 = tok_u16 + 1u32
          i = i + 1usize
        } else if (cb & 224u8) == 192u8 {
          tok_u16 = tok_u16 + 1u32
          i = i + 2usize
        } else if (cb & 240u8) == 224u8 {
          tok_u16 = tok_u16 + 1u32
          i = i + 3usize
        } else {
          tok_u16 = tok_u16 + 2u32
          i = i + 4usize
        }
      }
      if out_n + 5usize > cap_u32 || out_n + 5usize > out_data.len() { return ERR_CAPACITY as i64 }
      let dline: u32 = line - prev_line
      let dcol: u32 = if dline == 0u32 { start_col - prev_col } else { start_col }
      out_data[out_n] = dline
      out_data[out_n + 1usize] = dcol
      out_data[out_n + 2usize] = tok_u16
      out_data[out_n + 3usize] = TOK_STRING
      out_data[out_n + 4usize] = 0u32
      out_n = out_n + 5usize
      prev_line = line
      prev_col = start_col
      col_u16 = start_col + tok_u16
    } else if is_ident_start(b) {
      let start_i: usize = i
      let start_col: u32 = col_u16
      while i < len && is_ident_cont(src[i]) {
        i = i + 1usize
      }
      let ilen: usize = i - start_i
      if start_i + ilen > len { return ERR_CAPACITY as i64 }
      let mut ttype: u32 = classify_ident(src, start_i, ilen, lt, lmeta)
      let mut tmod: u32 = 0u32
      if ttype == TOK_VAR && i < len && src[i] == 40u8 {
        ttype = TOK_FUNC
      }
      if ttype == TOK_KEYWORD && bytes_eq_lit(src, start_i, ilen, lt, lmeta, LIT_CONST) {
        tmod = 2u32 // readonly
      }
      if out_n + 5usize > cap_u32 || out_n + 5usize > out_data.len() { return ERR_CAPACITY as i64 }
      let dline: u32 = line - prev_line
      let dcol: u32 = if dline == 0u32 { start_col - prev_col } else { start_col }
      out_data[out_n] = dline
      out_data[out_n + 1usize] = dcol
      out_data[out_n + 2usize] = ilen as u32
      out_data[out_n + 3usize] = ttype
      out_data[out_n + 4usize] = tmod
      out_n = out_n + 5usize
      prev_line = line
      prev_col = start_col
      col_u16 = start_col + (ilen as u32)
    } else if is_digit(b) {
      let start_i: usize = i
      let start_col: u32 = col_u16
      while i < len && (is_digit(src[i]) || is_ident_start(src[i])) {
        i = i + 1usize
      }
      let ilen: usize = i - start_i
      if out_n + 5usize > cap_u32 || out_n + 5usize > out_data.len() { return ERR_CAPACITY as i64 }
      let dline: u32 = line - prev_line
      let dcol: u32 = if dline == 0u32 { start_col - prev_col } else { start_col }
      out_data[out_n] = dline
      out_data[out_n + 1usize] = dcol
      out_data[out_n + 2usize] = ilen as u32
      out_data[out_n + 3usize] = TOK_NUMBER
      out_data[out_n + 4usize] = 0u32
      out_n = out_n + 5usize
      prev_line = line
      prev_col = start_col
      col_u16 = start_col + (ilen as u32)
    } else if b == 43u8 || b == 45u8 || b == 42u8 || b == 61u8 || b == 60u8 || b == 62u8 || b == 33u8 {
      let start_col: u32 = col_u16
      let mut olen: u32 = 1u32
      if i + 1usize < len && (src[i + 1usize] == 61u8 || src[i + 1usize] == 62u8) {
        olen = 2u32
      }
      if out_n + 5usize > cap_u32 || out_n + 5usize > out_data.len() { return ERR_CAPACITY as i64 }
      let dline: u32 = line - prev_line
      let dcol: u32 = if dline == 0u32 { start_col - prev_col } else { start_col }
      out_data[out_n] = dline
      out_data[out_n + 1usize] = dcol
      out_data[out_n + 2usize] = olen
      out_data[out_n + 3usize] = TOK_OPERATOR
      out_data[out_n + 4usize] = 0u32
      out_n = out_n + 5usize
      prev_line = line
      prev_col = start_col
      col_u16 = start_col + olen
      i = i + (olen as usize)
    } else {
      // Other punctuation or UTF-8 char
      if b < 128u8 {
        col_u16 = col_u16 + 1u32
        i = i + 1usize
      } else if (b & 224u8) == 192u8 {
        col_u16 = col_u16 + 1u32
        i = i + 2usize
      } else if (b & 240u8) == 224u8 {
        col_u16 = col_u16 + 1u32
        i = i + 3usize
      } else {
        col_u16 = col_u16 + 2u32
        i = i + 4usize
      }
    }
  }
  out_n as i64
}

// Compute minimal single-edit LSP 3.17 semanticTokens/full/delta between prev[0..prev_len]
// and cur[0..cur_len].
// Writes meta[0] = has_edit (0 or 1), meta[1] = start, meta[2] = deleteCount, meta[3] = insertLen.
// Writes inserted u32 elements into delta_data[0..insertLen].
fn compute_semantic_delta(prev: &[u32], prev_len: usize, cur: &[u32], cur_len: usize,
                          meta: &mut [u32], delta_data: &mut [u32]) -> i32 {
  let mut pref: usize = 0usize
  let min_len: usize = if prev_len < cur_len { prev_len } else { cur_len }
  while pref < min_len && prev[pref] == cur[pref] {
    pref = pref + 1usize
  }
  if pref == prev_len && pref == cur_len {
    meta[0usize] = 0u32
    meta[1usize] = 0u32
    meta[2usize] = 0u32
    meta[3usize] = 0u32
    return OK
  }
  let mut suf: usize = 0usize
  let max_suf_p: usize = prev_len - pref
  let max_suf_c: usize = cur_len - pref
  let max_suf: usize = if max_suf_p < max_suf_c { max_suf_p } else { max_suf_c }
  while suf < max_suf && prev[prev_len - 1usize - suf] == cur[cur_len - 1usize - suf] {
    suf = suf + 1usize
  }
  let del_cnt: usize = prev_len - pref - suf
  let ins_cnt: usize = cur_len - pref - suf
  if ins_cnt > delta_data.len() { return ERR_CAPACITY }
  let mut k: usize = 0usize
  while k < ins_cnt {
    delta_data[k] = cur[pref + k]
    k = k + 1usize
  }
  meta[0usize] = 1u32
  meta[1usize] = pref as u32
  meta[2usize] = del_cnt as u32
  meta[3usize] = ins_cnt as u32
  OK
}

// Apply semanticTokens/full/delta to prev[0..prev_len] -> out[0..new_len].
// Returns new_len or negative error.
fn apply_semantic_delta(prev: &[u32], prev_len: usize, meta: &[u32], delta_data: &[u32],
                        out: &mut [u32]) -> i64 {
  if meta[0usize] == 0u32 {
    if prev_len > out.len() { return ERR_CAPACITY as i64 }
    let mut i: usize = 0usize
    while i < prev_len {
      out[i] = prev[i]
      i = i + 1usize
    }
    return prev_len as i64
  }
  let start: usize = meta[1usize] as usize
  let del_cnt: usize = meta[2usize] as usize
  let ins_cnt: usize = meta[3usize] as usize
  if start + del_cnt > prev_len { return ERR_RANGE_OOB as i64 }
  let tail_len: usize = prev_len - start - del_cnt
  let new_len: usize = start + ins_cnt + tail_len
  if new_len > out.len() { return ERR_CAPACITY as i64 }
  let mut i: usize = 0usize
  while i < start {
    out[i] = prev[i]
    i = i + 1usize
  }
  let mut j: usize = 0usize
  while j < ins_cnt {
    out[start + j] = delta_data[j]
    j = j + 1usize
  }
  let mut k: usize = 0usize
  while k < tail_len {
    out[start + ins_cnt + k] = prev[start + del_cnt + k]
    k = k + 1usize
  }
  new_len as i64
}

// ============================================================================
// 8. Streaming Content-Length Framer + Strict JSON-RPC 2.0 Codec + LSP Engine
// ============================================================================

// Framer state in fstate[0..4]:
//   fstate[0] = mode (0 = reading headers, 1 = reading body)
//   fstate[1] = hdr_len
//   fstate[2] = body_expected
//   fstate[3] = body_got
fn framer_init(fstate: &mut [usize]) -> ()
  requires fstate.len() >= 4usize
{
  fstate[0usize] = 0usize
  fstate[1usize] = 0usize
  fstate[2usize] = 0usize
  fstate[3usize] = 0usize
}

// Parse header block hdr[0..hlen] (ending right before \r\n\r\n).
// Requires valid Content-Length header <= MAX_FRAME_BYTES, no duplicate conflicting Content-Length,
// no NUL bytes. Returns parsed Content-Length (>= 0) or negative error.
fn parse_lsp_headers(hdr: &[u8], hlen: usize, lt: &[u8], lmeta: &[usize]) -> i64
  requires hlen <= hdr.len()
{
  let mut saw_cl: bool = false
  let mut cl_val: u64 = 0u64
  let mut i: usize = 0usize
  while i < hlen {
    let line_start: usize = i
    while i < hlen && hdr[i] != 13u8 {
      if hdr[i] == 0u8 { return ERR_NUL_BYTE as i64 }
      if hdr[i] == 10u8 { return ERR_FRAMING as i64 } // bare LF without CR
      i = i + 1usize
    }
    let line_end: usize = i
    if i + 1usize >= hlen || hdr[i + 1usize] != 10u8 { return ERR_FRAMING as i64 }
    i = i + 2usize
    if line_end == line_start { break }

    // Find ':'
    let mut colon: usize = line_start
    while colon < line_end && hdr[colon] != 58u8 {
      colon = colon + 1usize
    }
    if colon >= line_end { return ERR_FRAMING as i64 }
    let name_len: usize = colon - line_start
    let is_cl: bool = if name_len == 14usize {
      if load_le32(hdr, line_start) == 1953394499u32 &&
         load_le32(hdr, line_start + 4usize) == 762605157u32 &&
         load_le32(hdr, line_start + 8usize) == 1735288140u32 &&
         hdr[line_start + 12usize] == 116u8 && hdr[line_start + 13usize] == 104u8 {
        true
      } else {
        bytes_eq_ci_lit(hdr, line_start, name_len, lt, lmeta, LIT_HDR_CL)
      }
    } else { false }
    if is_cl {
      let mut vs: usize = colon + 1usize
      while vs < line_end && (hdr[vs] == 32u8 || hdr[vs] == 9u8) { vs = vs + 1usize }
      let mut ve: usize = line_end
      while ve > vs && (hdr[ve - 1usize] == 32u8 || hdr[ve - 1usize] == 9u8) { ve = ve - 1usize }
      if vs >= ve { return ERR_FRAMING as i64 }
      let mut v: u64 = 0u64
      let mut k: usize = vs
      while k < ve {
        let b: u8 = hdr[k]
        if b < 48u8 || b > 57u8 { return ERR_FRAMING as i64 }
        if v > (MAX_FRAME_BYTES as u64) { return ERR_FRAME_TOO_LARGE as i64 }
        v = v * 10u64 + ((b - 48u8) as u64)
        k = k + 1usize
      }
      if v > (MAX_FRAME_BYTES as u64) { return ERR_FRAME_TOO_LARGE as i64 }
      if saw_cl && cl_val != v { return ERR_FRAMING as i64 }
      saw_cl = true
      cl_val = v
    } else if name_len == 12usize && bytes_eq_ci_lit(hdr, line_start, name_len, lt, lmeta, LIT_HDR_CT) {
      // Optional LSP 3.17 header, accepted
    } else {
      return ERR_FRAMING as i64
    }
  }
  if !saw_cl { return ERR_FRAMING as i64 }
  cl_val as i64
}

// Feed chunk[c_off..c_off+c_len) into streaming framer.
// Writes consumed bytes into consumed[0].
// Returns: 1 = complete frame ready in body_buf[0..fstate[2]], 0 = need more bytes, < 0 = error.
fn framer_feed(chunk: &[u8], c_off: usize, c_len: usize, consumed: &mut [usize],
               fstate: &mut [usize], hdr_buf: &mut [u8], body_buf: &mut [u8],
               lt: &[u8], lmeta: &[usize]) -> i32
  requires c_off + c_len <= chunk.len()
  requires consumed.len() >= 1usize
  requires fstate.len() >= 4usize
  requires hdr_buf.len() >= MAX_HEADER_BYTES
{
  let body_cap: usize = body_buf.len()
  let mut p: usize = 0usize
  while p < c_len {
    if fstate[0usize] == 0usize {
      let b: u8 = chunk[c_off + p]
      if b == 0u8 { consumed[0usize] = p; return ERR_NUL_BYTE }
      let hl: usize = fstate[1usize]
      if hl >= MAX_HEADER_BYTES { consumed[0usize] = p; return ERR_FRAMING }
      hdr_buf[hl] = b
      let n: usize = hl + 1usize
      fstate[1usize] = n
      p = p + 1usize
      if b == 10u8 && n >= 4usize && hdr_buf[n - 2usize] == 13u8 &&
         hdr_buf[n - 3usize] == 10u8 && hdr_buf[n - 4usize] == 13u8 {
        if n - 2usize > hdr_buf.len() { consumed[0usize] = p; return ERR_FRAMING }
        let cl: i64 = parse_lsp_headers(hdr_buf, n - 2usize, lt, lmeta)
        if cl < 0i64 { consumed[0usize] = p; return cl as i32 }
        let need: usize = cl as usize
        if need == 0usize { consumed[0usize] = p; return ERR_FRAMING }
        if need > body_cap { consumed[0usize] = p; return ERR_FRAME_TOO_LARGE }
        fstate[0usize] = 1usize
        fstate[1usize] = 0usize
        fstate[2usize] = need
        fstate[3usize] = 0usize
      }
    } else {
      let need: usize = fstate[2usize]
      let got: usize = fstate[3usize]
      let rem_body: usize = need - got
      let rem_in: usize = c_len - p
      let take: usize = if rem_in < rem_body { rem_in } else { rem_body }
      let mut k: usize = 0usize
      while k + 4usize <= take {
        let w: u32 = load_le32(chunk, c_off + p + k)
        let has_zero: u32 = wrapping_sub(w, 16843009u32) & (!w) & 2155905152u32
        if has_zero != 0u32 {
          let mut j: usize = 0usize
          while j < 4usize {
            let b: u8 = chunk[c_off + p + k + j]
            if b == 0u8 { consumed[0usize] = p + k + j; return ERR_NUL_BYTE }
            body_buf[got + k + j] = b
            j = j + 1usize
          }
          break
        }
        store_le32(body_buf, got + k, w)
        k = k + 4usize
      }
      while k < take {
        let b: u8 = chunk[c_off + p + k]
        if b == 0u8 { consumed[0usize] = p + k; return ERR_NUL_BYTE }
        body_buf[got + k] = b
        k = k + 1usize
      }
      fstate[3usize] = got + take
      p = p + take
      if fstate[3usize] == need {
        fstate[0usize] = 0usize
        consumed[0usize] = p
        return 1i32
      }
    }
  }
  consumed[0usize] = p
  0i32
}

// ============================================================================
// Strict JSON Value Scanner & Extractor (RFC 8259 + UTF-16 Surrogate Escapes)
// ============================================================================

fn json_skip_ws(buf: &[u8], len: usize, p_in: usize) -> usize
  requires len <= buf.len()
{
  if p_in < len && buf[p_in] > 32u8 { return p_in }
  let mut p: usize = p_in
  while p < len {
    let b: u8 = buf[p]
    if b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8 {
      p = p + 1usize
    } else {
      break
    }
  }
  p
}

fn hex_val(b: u8) -> i32 {
  if b >= 48u8 && b <= 57u8 { return (b - 48u8) as i32 }
  if b >= 65u8 && b <= 70u8 { return (b - 55u8) as i32 }
  if b >= 97u8 && b <= 102u8 { return (b - 87u8) as i32 }
  -1i32
}

fn parse_hex4(buf: &[u8], off: usize, len: usize) -> i32
  requires len <= buf.len()
{
  if off + 4usize > len { return -1i32 }
  let h0: i32 = hex_val(buf[off])
  let h1: i32 = hex_val(buf[off + 1usize])
  let h2: i32 = hex_val(buf[off + 2usize])
  let h3: i32 = hex_val(buf[off + 3usize])
  if h0 < 0i32 || h1 < 0i32 || h2 < 0i32 || h3 < 0i32 { return -1i32 }
  (h0 << 12i32) | (h1 << 8i32) | (h2 << 4i32) | h3
}

fn encode_utf8_cp(cp: u32, out: &mut [u8], pos: usize) -> i64 {
  if cp == 0u32 { return ERR_NUL_BYTE as i64 }
  if cp < 128u32 {
    if pos + 1usize > out.len() { return ERR_CAPACITY as i64 }
    out[pos] = cp as u8
    return 1i64
  }
  if cp < 2048u32 {
    if pos + 2usize > out.len() { return ERR_CAPACITY as i64 }
    out[pos] = (192u32 | (cp >> 6u32)) as u8
    out[pos + 1usize] = (128u32 | (cp & 63u32)) as u8
    return 2i64
  }
  if cp < 65536u32 {
    if cp >= 55296u32 && cp <= 57343u32 { return ERR_UTF8 as i64 }
    if pos + 3usize > out.len() { return ERR_CAPACITY as i64 }
    out[pos] = (224u32 | (cp >> 12u32)) as u8
    out[pos + 1usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
    out[pos + 2usize] = (128u32 | (cp & 63u32)) as u8
    return 3i64
  }
  if cp <= 1114111u32 {
    if pos + 4usize > out.len() { return ERR_CAPACITY as i64 }
    out[pos] = (240u32 | (cp >> 18u32)) as u8
    out[pos + 1usize] = (128u32 | ((cp >> 12u32) & 63u32)) as u8
    out[pos + 2usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
    out[pos + 3usize] = (128u32 | (cp & 63u32)) as u8
    return 4i64
  }
  ERR_UTF8 as i64
}

// Parse JSON string starting at buf[p_in] == '"', writing unescaped UTF-8 bytes
// into out[out_off..]. Writes end_pos (after closing '"') into end_out[0] and
// decoded_len into end_out[1]. Returns OK or negative error.
fn json_parse_string(buf: &[u8], len: usize, p_in: usize, out: &mut [u8], out_off: usize,
                     end_out: &mut [usize]) -> i32
  requires len <= buf.len()
{
  if p_in >= len || buf[p_in] != 34u8 { return ERR_JSON }
  let out_cap: usize = out.len()
  let mut p: usize = p_in + 1usize
  let mut wp: usize = out_off
  let mut high_bits: u8 = 0u8
  while p < len {
    let b: u8 = buf[p]
    if b == 34u8 {
      let dlen: usize = wp - out_off
      if (high_bits & 128u8) != 0u8 {
        let vrc: i32 = validate_utf8_no_nul(out, out_off, dlen)
        if vrc != OK { return vrc }
      }
      end_out[0usize] = p + 1usize
      end_out[1usize] = dlen
      return OK
    }
    if b < 32u8 { return ERR_JSON }
    if b == 92u8 {
      p = p + 1usize
      if p >= len { return ERR_TRUNCATED }
      let esc: u8 = buf[p]
      if esc == 34u8 {
        if wp >= out_cap { return ERR_CAPACITY }
        out[wp] = 34u8; wp = wp + 1usize; p = p + 1usize
      } else if esc == 92u8 {
        if wp >= out_cap { return ERR_CAPACITY }
        out[wp] = 92u8; wp = wp + 1usize; p = p + 1usize
      } else if esc == 47u8 {
        if wp >= out_cap { return ERR_CAPACITY }
        out[wp] = 47u8; wp = wp + 1usize; p = p + 1usize
      } else if esc == 98u8 {
        if wp >= out_cap { return ERR_CAPACITY }
        out[wp] = 8u8; wp = wp + 1usize; p = p + 1usize
      } else if esc == 102u8 {
        if wp >= out_cap { return ERR_CAPACITY }
        out[wp] = 12u8; wp = wp + 1usize; p = p + 1usize
      } else if esc == 110u8 {
        if wp >= out_cap { return ERR_CAPACITY }
        out[wp] = 10u8; wp = wp + 1usize; p = p + 1usize
      } else if esc == 114u8 {
        if wp >= out_cap { return ERR_CAPACITY }
        out[wp] = 13u8; wp = wp + 1usize; p = p + 1usize
      } else if esc == 116u8 {
        if wp >= out_cap { return ERR_CAPACITY }
        out[wp] = 9u8; wp = wp + 1usize; p = p + 1usize
      } else if esc == 117u8 {
        let u1: i32 = parse_hex4(buf, p + 1usize, len)
        if u1 < 0i32 { return ERR_JSON }
        p = p + 5usize
        let mut cp: u32 = u1 as u32
        if cp >= 55296u32 && cp <= 56319u32 {
          // High surrogate: must be followed by \uXXXX low surrogate
          if p + 6usize > len || buf[p] != 92u8 || buf[p + 1usize] != 117u8 { return ERR_UTF8 }
          let u2: i32 = parse_hex4(buf, p + 2usize, len)
          if u2 < 56320i32 || u2 > 57343i32 { return ERR_UTF8 }
          p = p + 6usize
          cp = 65536u32 + ((cp - 55296u32) << 10u32) + ((u2 as u32) - 56320u32)
        } else if cp >= 56320u32 && cp <= 57343u32 {
          return ERR_UTF8
        }
        let nb: i64 = encode_utf8_cp(cp, out, wp)
        if nb < 0i64 { return nb as i32 }
        wp = wp + (nb as usize)
      } else {
        return ERR_JSON
      }
    } else {
      if wp >= out_cap { return ERR_CAPACITY }
      high_bits = high_bits | b
      out[wp] = b
      wp = wp + 1usize
      p = p + 1usize
    }
  }
  ERR_TRUNCATED
}

// Parse non-negative integer at buf[p_in..]. Writes end_pos to end_out[0] and value to val_out[0].
fn json_parse_u64(buf: &[u8], len: usize, p_in: usize, end_out: &mut [usize], val_out: &mut [u64]) -> i32
  requires len <= buf.len()
{
  if p_in >= len { return ERR_JSON }
  let b0: u8 = buf[p_in]
  if b0 < 48u8 || b0 > 57u8 { return ERR_JSON }
  let mut v: u64 = (b0 - 48u8) as u64
  let mut p: usize = p_in + 1usize
  if p >= len || buf[p] < 48u8 || buf[p] > 57u8 {
    end_out[0usize] = p
    val_out[0usize] = v
    return OK
  }
  while p < len {
    let b: u8 = buf[p]
    if b < 48u8 || b > 57u8 { break }
    if v > 1000000000000u64 { return ERR_JSON }
    v = v * 10u64 + ((b - 48u8) as u64)
    p = p + 1usize
  }
  end_out[0usize] = p
  val_out[0usize] = v
  OK
}

// Skip any valid JSON value starting at buf[p_in..]. Returns end_pos or negative error.
fn json_skip_value(buf: &[u8], len: usize, p_in: usize, depth: u32) -> i64
  requires len <= buf.len()
{
  if depth > 32u32 { return ERR_JSON as i64 }
  let p0: usize = json_skip_ws(buf, len, p_in)
  if p0 >= len { return ERR_TRUNCATED as i64 }
  let b: u8 = buf[p0]
  if b == 34u8 {
    let mut p: usize = p0 + 1usize
    while p < len {
      let c: u8 = buf[p]
      if c == 34u8 { return (p + 1usize) as i64 }
      if c < 32u8 { return ERR_JSON as i64 }
      if c == 92u8 {
        p = p + 2usize
        if p > len { return ERR_TRUNCATED as i64 }
      } else {
        p = p + 1usize
      }
    }
    return ERR_TRUNCATED as i64
  }
  if b == 123u8 {
    let mut p: usize = json_skip_ws(buf, len, p0 + 1usize)
    if p >= len { return ERR_TRUNCATED as i64 }
    if buf[p] == 125u8 { return (p + 1usize) as i64 }
    while p < len {
      p = json_skip_ws(buf, len, p)
      if p >= len || buf[p] != 34u8 { return ERR_JSON as i64 }
      let ke: i64 = json_skip_value(buf, len, p, depth + 1u32)
      if ke < 0i64 { return ke }
      p = json_skip_ws(buf, len, ke as usize)
      if p >= len || buf[p] != 58u8 { return ERR_JSON as i64 }
      let ve: i64 = json_skip_value(buf, len, p + 1usize, depth + 1u32)
      if ve < 0i64 { return ve }
      p = json_skip_ws(buf, len, ve as usize)
      if p >= len { return ERR_TRUNCATED as i64 }
      if buf[p] == 125u8 { return (p + 1usize) as i64 }
      if buf[p] != 44u8 { return ERR_JSON as i64 }
      p = p + 1usize
    }
    return ERR_TRUNCATED as i64
  }
  if b == 91u8 {
    let mut p: usize = json_skip_ws(buf, len, p0 + 1usize)
    if p >= len { return ERR_TRUNCATED as i64 }
    if buf[p] == 93u8 { return (p + 1usize) as i64 }
    while p < len {
      let ve: i64 = json_skip_value(buf, len, p, depth + 1u32)
      if ve < 0i64 { return ve }
      p = json_skip_ws(buf, len, ve as usize)
      if p >= len { return ERR_TRUNCATED as i64 }
      if buf[p] == 93u8 { return (p + 1usize) as i64 }
      if buf[p] != 44u8 { return ERR_JSON as i64 }
      p = p + 1usize
    }
    return ERR_TRUNCATED as i64
  }
  if b == 116u8 {
    if p0 + 4usize <= len && buf[p0] == 116u8 && buf[p0 + 1usize] == 114u8 && buf[p0 + 2usize] == 117u8 && buf[p0 + 3usize] == 101u8 { return (p0 + 4usize) as i64 }
    return ERR_JSON as i64
  }
  if b == 102u8 {
    if p0 + 5usize <= len && buf[p0] == 102u8 && buf[p0 + 1usize] == 97u8 && buf[p0 + 2usize] == 108u8 && buf[p0 + 3usize] == 115u8 && buf[p0 + 4usize] == 101u8 { return (p0 + 5usize) as i64 }
    return ERR_JSON as i64
  }
  if b == 110u8 {
    if p0 + 4usize <= len && buf[p0] == 110u8 && buf[p0 + 1usize] == 117u8 && buf[p0 + 2usize] == 108u8 && buf[p0 + 3usize] == 108u8 { return (p0 + 4usize) as i64 }
    return ERR_JSON as i64
  }
  if b == 45u8 || is_digit(b) {
    let mut p: usize = p0
    if buf[p] == 45u8 { p = p + 1usize }
    if p >= len || !is_digit(buf[p]) { return ERR_JSON as i64 }
    while p < len && is_digit(buf[p]) { p = p + 1usize }
    if p < len && buf[p] == 46u8 {
      p = p + 1usize
      if p >= len || !is_digit(buf[p]) { return ERR_JSON as i64 }
      while p < len && is_digit(buf[p]) { p = p + 1usize }
    }
    if p < len && (buf[p] == 101u8 || buf[p] == 69u8) {
      p = p + 1usize
      if p < len && (buf[p] == 43u8 || buf[p] == 45u8) { p = p + 1usize }
      if p >= len || !is_digit(buf[p]) { return ERR_JSON as i64 }
      while p < len && is_digit(buf[p]) { p = p + 1usize }
    }
    return p as i64
  }
  ERR_JSON as i64
}

// Fast-scan an unescaped ASCII JSON key starting at buf[p_in] == '"'.
// Returns >= 0 key length (with scr_sz[end_idx] = pos after closing '"', scr_sz[end_idx+1] = key_start)
// or -1 if fallback to json_parse_string is needed (escape or non-ASCII or malformed).
fn json_scan_ascii_key(buf: &[u8], len: usize, p_in: usize, out_end: &mut [usize]) -> i32
  requires len <= buf.len()
{
  if p_in >= len || buf[p_in] != 34u8 { return -1i32 }
  let mut p: usize = p_in + 1usize
  while p < len {
    let b: u8 = buf[p]
    if b == 34u8 {
      out_end[0usize] = p + 1usize
      out_end[1usize] = p_in + 1usize
      return (p - (p_in + 1usize)) as i32
    }
    if b < 32u8 || b == 92u8 || b >= 128u8 { return -1i32 }
    p = p + 1usize
  }
  -1i32
}

// Parse a JSON object `{"line": L, "character": C}` starting at p_in.
// Writes [line, character] to scr_u32[pos_off..pos_off+2], end_pos to scr_sz[4]. Zero region allocs!
fn json_parse_lsp_position(buf: &[u8], len: usize, p_in: usize, pos_off: usize,
                           scr_u8: &mut [u8], scr_sz: &mut [usize], scr_u64: &mut [u64], scr_u32: &mut [u32],
                           lt: &[u8], lmeta: &[usize]) -> i32
  requires len <= buf.len()
  requires scr_u8.len() >= 896usize
  requires scr_sz.len() >= 8usize
  requires scr_u64.len() >= 2usize
  requires pos_off + 2usize <= scr_u32.len()
{
  let mut p: usize = json_skip_ws(buf, len, p_in)
  if p >= len || buf[p] != 123u8 { return ERR_JSON }
  p = json_skip_ws(buf, len, p + 1usize)
  let mut got_l: bool = false
  let mut got_c: bool = false
  while p < len {
    if buf[p] == 125u8 {
      if !got_l || !got_c { return ERR_JSON }
      scr_sz[4usize] = p + 1usize
      return OK
    }
    let fast_kl: i32 = json_scan_ascii_key(buf, len, p, &mut scr_sz[4usize..6usize])
    let mut kbuf_off: usize = 0usize
    let mut klen: usize = 0usize
    let mut use_buf: bool = false
    if fast_kl >= 0i32 {
      use_buf = true
      kbuf_off = scr_sz[5usize]
      klen = fast_kl as usize
    } else {
      let krc: i32 = json_parse_string(buf, len, p, &mut scr_u8[256usize..320usize], 0usize, &mut scr_sz[4usize..6usize])
      if krc != OK { return krc }
      klen = scr_sz[5usize]
    }
    p = json_skip_ws(buf, len, scr_sz[4usize])
    if p >= len || buf[p] != 58u8 { return ERR_JSON }
    p = json_skip_ws(buf, len, p + 1usize)
    let is_line: bool = if klen == 4usize {
      if use_buf { load_le32(buf, kbuf_off) == 1701734764u32 }
      else { bytes_eq_lit(scr_u8, 256usize, klen, lt, lmeta, LIT_LINE) }
    } else { false }
    let is_char: bool = if klen == 9usize {
      if use_buf { load_le32(buf, kbuf_off) == 1918986339u32 && bytes_eq_lit(buf, kbuf_off, klen, lt, lmeta, LIT_CHARACTER) }
      else { bytes_eq_lit(scr_u8, 256usize, klen, lt, lmeta, LIT_CHARACTER) }
    } else { false }
    if is_line {
      let nrc: i32 = json_parse_u64(buf, len, p, &mut scr_sz[4usize..6usize], &mut scr_u64[1usize..2usize])
      if nrc != OK { return nrc }
      scr_u32[pos_off] = scr_u64[1usize] as u32
      got_l = true
      p = scr_sz[4usize]
    } else if is_char {
      let nrc: i32 = json_parse_u64(buf, len, p, &mut scr_sz[4usize..6usize], &mut scr_u64[1usize..2usize])
      if nrc != OK { return nrc }
      scr_u32[pos_off + 1usize] = scr_u64[1usize] as u32
      got_c = true
      p = scr_sz[4usize]
    } else {
      let se: i64 = json_skip_value(buf, len, p, 0u32)
      if se < 0i64 { return se as i32 }
      p = se as usize
    }
    p = json_skip_ws(buf, len, p)
    if p < len && buf[p] == 44u8 { p = json_skip_ws(buf, len, p + 1usize) }
  }
  ERR_TRUNCATED
}

// Parse a JSON object `{"start": {...}, "end": {...}}` -> scr_u32[0..4] = [sL, sC, eL, eC], end_pos -> scr_sz[2].
fn json_parse_lsp_range(buf: &[u8], len: usize, p_in: usize,
                        scr_u8: &mut [u8], scr_sz: &mut [usize], scr_u64: &mut [u64], scr_u32: &mut [u32],
                        lt: &[u8], lmeta: &[usize]) -> i32
  requires len <= buf.len()
  requires scr_u8.len() >= 896usize
  requires scr_sz.len() >= 8usize
  requires scr_u64.len() >= 2usize
  requires scr_u32.len() >= 4usize
{
  let mut p: usize = json_skip_ws(buf, len, p_in)
  if p >= len || buf[p] != 123u8 { return ERR_JSON }
  p = json_skip_ws(buf, len, p + 1usize)
  let mut got_s: bool = false
  let mut got_e: bool = false
  while p < len {
    if buf[p] == 125u8 {
      if !got_s || !got_e { return ERR_JSON }
      scr_sz[2usize] = p + 1usize
      return OK
    }
    let fast_kl: i32 = json_scan_ascii_key(buf, len, p, &mut scr_sz[2usize..4usize])
    let mut kbuf_off: usize = 0usize
    let mut klen: usize = 0usize
    let mut use_buf: bool = false
    if fast_kl >= 0i32 {
      use_buf = true
      kbuf_off = scr_sz[3usize]
      klen = fast_kl as usize
    } else {
      let krc: i32 = json_parse_string(buf, len, p, &mut scr_u8[192usize..256usize], 0usize, &mut scr_sz[2usize..4usize])
      if krc != OK { return krc }
      klen = scr_sz[3usize]
    }
    p = json_skip_ws(buf, len, scr_sz[2usize])
    if p >= len || buf[p] != 58u8 { return ERR_JSON }
    p = json_skip_ws(buf, len, p + 1usize)
    let is_start: bool = if klen == 5usize {
      if use_buf { load_le32(buf, kbuf_off) == 1918989427u32 && buf[kbuf_off + 4usize] == 116u8 }
      else { bytes_eq_lit(scr_u8, 192usize, klen, lt, lmeta, LIT_START) }
    } else { false }
    let is_end: bool = if klen == 3usize {
      if use_buf { buf[kbuf_off] == 101u8 && buf[kbuf_off + 1usize] == 110u8 && buf[kbuf_off + 2usize] == 100u8 }
      else { bytes_eq_lit(scr_u8, 192usize, klen, lt, lmeta, LIT_END) }
    } else { false }
    if is_start {
      let prc: i32 = json_parse_lsp_position(buf, len, p, 0usize, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
      if prc != OK { return prc }
      got_s = true
      p = scr_sz[4usize]
    } else if is_end {
      let prc: i32 = json_parse_lsp_position(buf, len, p, 2usize, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
      if prc != OK { return prc }
      got_e = true
      p = scr_sz[4usize]
    } else {
      let se: i64 = json_skip_value(buf, len, p, 0u32)
      if se < 0i64 { return se as i32 }
      p = se as usize
    }
    p = json_skip_ws(buf, len, p)
    if p < len && buf[p] == 44u8 { p = json_skip_ws(buf, len, p + 1usize) }
  }
  ERR_TRUNCATED
}

// Wrap JSON payload `body[0..blen]` in `Content-Length: <blen>\r\n\r\n<body>` into out[out_off..].
// Returns total framed length or negative error.
fn lsp_frame_write(body: &[u8], blen: usize, out: &mut [u8], out_off: usize,
                   lt: &[u8], lmeta: &[usize]) -> i64 {
  if out_off + 32usize + blen > out.len() { return ERR_CAPACITY as i64 }
  let mut p: usize = out_off
  p = p + copy_lit(out, p, lt, lmeta, LIT_CL_PREFIX)
  p = p + write_u64_dec(out, p, blen as u64)
  out[p] = 13u8; out[p + 1usize] = 10u8
  out[p + 2usize] = 13u8; out[p + 3usize] = 10u8
  p = p + 4usize
  copy_u8(out, p, body, 0usize, blen)
  p = p + blen
  (p - out_off) as i64
}

// Session state flags in sstate[0..8]:
//   sstate[0] = doc_open (0/1)
//   sstate[1] = doc_version
//   sstate[2] = shutdown_called (0/1)
//   sstate[3] = exited (0/1)
//   sstate[4] = sem_result_id (u64)
//   sstate[5] = prev_sem_len (u64)
//   sstate[6] = frames_processed (u64)
//   sstate[7] = deltas_processed (u64)
// Parse and apply `textDocument/didChange` params object starting at json_buf[params_off..json_len].
// Returns end offset (immediately after closing '}') on success, or negative error code.
fn lsp_apply_did_change_params(json_buf: &[u8], json_len: usize, params_off: usize,
                               sstate: &mut [u64], doc_uri: &[u8], doc_uri_len: &[usize],
                               rcfg: &mut [u32], text_buf: &mut [u8],
                               rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                               rn_off: &mut [u32], rn_len: &mut [u32],
                               rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
                               rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32],
                               ucfg: &mut [u32], undo_rec: &mut [u32], redo_rec: &mut [u32], del_buf: &mut [u8],
                               record_undo: bool,
                               diags: &mut [u32], dcount: &[u32],
                               tmp_str: &mut [u8],
                               scr_u8: &mut [u8], scr_sz: &mut [usize], scr_u64: &mut [u64], scr_u32: &mut [u32],
                               lt: &[u8], lmeta: &[usize]) -> i64
  requires json_len <= json_buf.len()
  requires sstate.len() >= 8usize
  requires doc_uri_len.len() >= 1usize
  requires rcfg.len() >= 6usize
  requires ucfg.len() >= 4usize
  requires dcount.len() >= 1usize
  requires scr_u8.len() >= 896usize
  requires scr_sz.len() >= 8usize
  requires scr_u64.len() >= 2usize
  requires scr_u32.len() >= 12usize
{
  if sstate[0usize] == 0u64 { return ERR_DOC_NOT_FOUND as i64 }
  let mut pp: usize = json_skip_ws(json_buf, json_len, params_off)
  if pp >= json_len || json_buf[pp] != 123u8 { return ERR_JSON as i64 }
  pp = json_skip_ws(json_buf, json_len, pp + 1usize)
  let mut ver: u64 = sstate[1usize]
  let mut got_changes: bool = false

  while pp < json_len && json_buf[pp] != 125u8 {
    let fkl: i32 = json_scan_ascii_key(json_buf, json_len, pp, &mut scr_sz[0usize..2usize])
    let mut kbuf_off: usize = 0usize
    let mut klen: usize = 0usize
    let mut use_buf: bool = false
    if fkl >= 0i32 {
      use_buf = true
      kbuf_off = scr_sz[1usize]
      klen = fkl as usize
    } else {
      let krc: i32 = json_parse_string(json_buf, json_len, pp, &mut scr_u8[0usize..64usize], 0usize, &mut scr_sz[0usize..2usize])
      if krc != OK { return krc as i64 }
      klen = scr_sz[1usize]
    }
    pp = json_skip_ws(json_buf, json_len, scr_sz[0usize])
    if pp >= json_len || json_buf[pp] != 58u8 { return ERR_JSON as i64 }
    pp = json_skip_ws(json_buf, json_len, pp + 1usize)

    let is_td: bool = if klen == 12usize {
      if use_buf {
        load_le32(json_buf, kbuf_off) == 1954047348u32 &&
        load_le32(json_buf, kbuf_off + 4usize) == 1969450820u32 &&
        load_le32(json_buf, kbuf_off + 8usize) == 1953391981u32
      } else { bytes_eq_lit(scr_u8, 0usize, klen, lt, lmeta, LIT_TEXTDOC) }
    } else { false }
    let is_chg: bool = if klen == 14usize {
      if use_buf {
        load_le32(json_buf, kbuf_off) == 1953394531u32 &&
        load_le32(json_buf, kbuf_off + 4usize) == 1131703909u32 &&
        load_le32(json_buf, kbuf_off + 8usize) == 1735287144u32 &&
        json_buf[kbuf_off + 12usize] == 101u8 && json_buf[kbuf_off + 13usize] == 115u8
      } else { bytes_eq_lit(scr_u8, 0usize, klen, lt, lmeta, LIT_CHANGES) }
    } else { false }

    if is_td {
      if pp >= json_len || json_buf[pp] != 123u8 { return ERR_JSON as i64 }
      pp = json_skip_ws(json_buf, json_len, pp + 1usize)
      while pp < json_len && json_buf[pp] != 125u8 {
        let tfkl: i32 = json_scan_ascii_key(json_buf, json_len, pp, &mut scr_sz[0usize..2usize])
        let mut tkoff: usize = 0usize
        let mut tklen: usize = 0usize
        let mut tuse: bool = false
        if tfkl >= 0i32 {
          tuse = true
          tkoff = scr_sz[1usize]
          tklen = tfkl as usize
        } else {
          let tkrc: i32 = json_parse_string(json_buf, json_len, pp, &mut scr_u8[0usize..64usize], 0usize, &mut scr_sz[0usize..2usize])
          if tkrc != OK { return tkrc as i64 }
          tklen = scr_sz[1usize]
        }
        pp = json_skip_ws(json_buf, json_len, scr_sz[0usize])
        if pp >= json_len || json_buf[pp] != 58u8 { return ERR_JSON as i64 }
        pp = json_skip_ws(json_buf, json_len, pp + 1usize)
        let is_uri: bool = if tklen == 3usize {
          if tuse { json_buf[tkoff] == 117u8 && json_buf[tkoff + 1usize] == 114u8 && json_buf[tkoff + 2usize] == 105u8 }
          else { bytes_eq_lit(scr_u8, 0usize, tklen, lt, lmeta, LIT_URI) }
        } else { false }
        let is_ver: bool = if tklen == 7usize {
          if tuse {
            load_le32(json_buf, tkoff) == 1936876918u32 &&
            json_buf[tkoff + 4usize] == 105u8 && json_buf[tkoff + 5usize] == 111u8 && json_buf[tkoff + 6usize] == 110u8
          } else { bytes_eq_lit(scr_u8, 0usize, tklen, lt, lmeta, LIT_VERSION) }
        } else { false }
        if is_uri {
          let urc: i32 = json_parse_string(json_buf, json_len, pp, &mut scr_u8[64usize..192usize], 0usize, &mut scr_sz[0usize..2usize])
          if urc != OK { return urc as i64 }
          if scr_sz[1usize] != doc_uri_len[0usize] || !bytes_eq(scr_u8, 64usize, doc_uri, 0usize, scr_sz[1usize]) {
            return ERR_DOC_NOT_FOUND as i64
          }
          pp = scr_sz[0usize]
        } else if is_ver {
          let vrc: i32 = json_parse_u64(json_buf, json_len, pp, &mut scr_sz[0usize..2usize], &mut scr_u64[0usize..1usize])
          if vrc != OK { return vrc as i64 }
          ver = scr_u64[0usize]
          pp = scr_sz[0usize]
        } else {
          let se: i64 = json_skip_value(json_buf, json_len, pp, 0u32)
          if se < 0i64 { return se }
          pp = se as usize
        }
        pp = json_skip_ws(json_buf, json_len, pp)
        if pp < json_len && json_buf[pp] == 44u8 { pp = json_skip_ws(json_buf, json_len, pp + 1usize) }
      }
      if pp >= json_len || json_buf[pp] != 125u8 { return ERR_TRUNCATED as i64 }
      pp = pp + 1usize
    } else if is_chg {
      got_changes = true
      if pp >= json_len || json_buf[pp] != 91u8 { return ERR_JSON as i64 }
      pp = json_skip_ws(json_buf, json_len, pp + 1usize)
      while pp < json_len && json_buf[pp] != 93u8 {
        if json_buf[pp] != 123u8 { return ERR_JSON as i64 }
        pp = json_skip_ws(json_buf, json_len, pp + 1usize)
        let mut has_range: bool = false
        let mut has_text: bool = false
        let mut ins_len: usize = 0usize
        while pp < json_len && json_buf[pp] != 125u8 {
          let cfkl: i32 = json_scan_ascii_key(json_buf, json_len, pp, &mut scr_sz[0usize..2usize])
          let mut ckoff: usize = 0usize
          let mut cklen: usize = 0usize
          let mut cuse: bool = false
          if cfkl >= 0i32 {
            cuse = true
            ckoff = scr_sz[1usize]
            cklen = cfkl as usize
          } else {
            let ckrc: i32 = json_parse_string(json_buf, json_len, pp, &mut scr_u8[0usize..64usize], 0usize, &mut scr_sz[0usize..2usize])
            if ckrc != OK { return ckrc as i64 }
            cklen = scr_sz[1usize]
          }
          pp = json_skip_ws(json_buf, json_len, scr_sz[0usize])
          if pp >= json_len || json_buf[pp] != 58u8 { return ERR_JSON as i64 }
          pp = json_skip_ws(json_buf, json_len, pp + 1usize)
          let is_range: bool = if cklen == 5usize {
            if cuse { load_le32(json_buf, ckoff) == 1735287154u32 && json_buf[ckoff + 4usize] == 101u8 }
            else { bytes_eq_lit(scr_u8, 0usize, cklen, lt, lmeta, LIT_RANGE) }
          } else { false }
          let is_text: bool = if cklen == 4usize {
            if cuse { load_le32(json_buf, ckoff) == 1954047348u32 }
            else { bytes_eq_lit(scr_u8, 0usize, cklen, lt, lmeta, LIT_TEXT) }
          } else { false }
          if is_range {
            let rrc: i32 = json_parse_lsp_range(json_buf, json_len, pp, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
            if rrc != OK { return rrc as i64 }
            has_range = true
            pp = scr_sz[2usize]
          } else if is_text {
            let trc: i32 = json_parse_string(json_buf, json_len, pp, tmp_str, 0usize, &mut scr_sz[0usize..2usize])
            if trc != OK { return trc as i64 }
            ins_len = scr_sz[1usize]
            has_text = true
            pp = scr_sz[0usize]
          } else {
            let se: i64 = json_skip_value(json_buf, json_len, pp, 0u32)
            if se < 0i64 { return se }
            pp = se as usize
          }
          pp = json_skip_ws(json_buf, json_len, pp)
          if pp < json_len && json_buf[pp] == 44u8 { pp = json_skip_ws(json_buf, json_len, pp + 1usize) }
        }
        if pp >= json_len || json_buf[pp] != 125u8 { return ERR_TRUNCATED as i64 }
        pp = pp + 1usize
        if !has_text { return ERR_JSON as i64 }

        let mut sb: u32 = 0u32
        let mut eb: u32 = rn_sub_bytes[rcfg[0usize] as usize]
        if has_range {
          if scr_u32[0usize] > scr_u32[2usize] || (scr_u32[0usize] == scr_u32[2usize] && scr_u32[1usize] > scr_u32[3usize]) {
            return ERR_RANGE_INVERTED as i64
          }
          let s_off: i64 = rope_lsp_pos_to_offset(scr_u32[0usize], scr_u32[1usize], rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
          if s_off < 0i64 { return s_off }
          let e_off: i64 = rope_lsp_pos_to_offset(scr_u32[2usize], scr_u32[3usize], rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
          if e_off < 0i64 { return e_off }
          if s_off > e_off { return ERR_RANGE_INVERTED as i64 }
          sb = s_off as u32
          eb = e_off as u32
        }

        let erc: i32 = rope_apply_edit_with_undo(sb, eb, tmp_str, 0usize, ins_len,
                                                 rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                                 rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                                 ucfg, undo_rec, redo_rec, del_buf, record_undo)
        if erc != OK { return erc as i64 }
        diag_adjust_edit(diags, dcount[0usize], sb, eb, ins_len as u32)

        pp = json_skip_ws(json_buf, json_len, pp)
        if pp < json_len && json_buf[pp] == 44u8 { pp = json_skip_ws(json_buf, json_len, pp + 1usize) }
      }
      if pp >= json_len || json_buf[pp] != 93u8 { return ERR_TRUNCATED as i64 }
      pp = pp + 1usize
    } else {
      let se: i64 = json_skip_value(json_buf, json_len, pp, 0u32)
      if se < 0i64 { return se }
      pp = se as usize
    }
    pp = json_skip_ws(json_buf, json_len, pp)
    if pp < json_len && json_buf[pp] == 44u8 { pp = json_skip_ws(json_buf, json_len, pp + 1usize) }
  }
  if pp >= json_len || json_buf[pp] != 125u8 { return ERR_TRUNCATED as i64 }
  if !got_changes { return ERR_JSON as i64 }
  sstate[1usize] = ver
  (pp + 1usize) as i64
}

fn lsp_dispatch_message(json_buf: &[u8], json_len: usize,
                        resp_out: &mut [u8], resp_len_out: &mut [usize],
                        sstate: &mut [u64], doc_uri: &mut [u8], doc_uri_len: &mut [usize],
                        rcfg: &mut [u32], text_buf: &mut [u8],
                        rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                        rn_off: &mut [u32], rn_len: &mut [u32],
                        rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
                        rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32],
                        ucfg: &mut [u32], undo_rec: &mut [u32], redo_rec: &mut [u32], del_buf: &mut [u8],
                        record_undo: bool,
                        diags: &mut [u32], dcount: &mut [u32],
                        prev_sem: &mut [u32], cur_sem: &mut [u32],
                        delta_data: &mut [u32], recon_sem: &mut [u32],
                        mat_buf: &mut [u8], tmp_str: &mut [u8],
                        scr_u8: &mut [u8], scr_sz: &mut [usize], scr_u64: &mut [u64], scr_u32: &mut [u32],
                        lt: &[u8], lmeta: &[usize]) -> i32
  requires json_len <= json_buf.len()
  requires resp_len_out.len() >= 1usize
  requires sstate.len() >= 8usize
  requires doc_uri_len.len() >= 1usize
  requires rcfg.len() >= 6usize
  requires ucfg.len() >= 4usize
  requires dcount.len() >= 1usize
  requires scr_u8.len() >= 896usize
  requires scr_sz.len() >= 8usize
  requires scr_u64.len() >= 2usize
  requires scr_u32.len() >= 12usize
{
  resp_len_out[0usize] = 0usize
  let mut p: usize = json_skip_ws(json_buf, json_len, 0usize)
  if p >= json_len || json_buf[p] != 123u8 { return ERR_JSON }
  p = json_skip_ws(json_buf, json_len, p + 1usize)

  let mut saw_rpc20: bool = false
  let mut has_id: bool = false
  let mut req_id: u64 = 0u64
  let mut meth: i32 = METH_UNKNOWN
  let mut params_off: usize = 0usize
  let mut params_end: usize = 0usize
  let mut has_params: bool = false
  let mut applied_change_inline: bool = false

  while p < json_len {
    if json_buf[p] == 125u8 {
      p = json_skip_ws(json_buf, json_len, p + 1usize)
      if p != json_len { return ERR_JSON }
      break
    }
    let fkl: i32 = json_scan_ascii_key(json_buf, json_len, p, &mut scr_sz[0usize..2usize])
    let mut kbuf_off: usize = 0usize
    let mut klen: usize = 0usize
    let mut use_buf: bool = false
    if fkl >= 0i32 {
      use_buf = true
      kbuf_off = scr_sz[1usize]
      klen = fkl as usize
    } else {
      let krc: i32 = json_parse_string(json_buf, json_len, p, &mut scr_u8[0usize..64usize], 0usize, &mut scr_sz[0usize..2usize])
      if krc != OK { return krc }
      klen = scr_sz[1usize]
    }
    p = json_skip_ws(json_buf, json_len, scr_sz[0usize])
    if p >= json_len || json_buf[p] != 58u8 { return ERR_JSON }
    p = json_skip_ws(json_buf, json_len, p + 1usize)

    let is_rpc: bool = if klen == 7usize {
      if use_buf {
        load_le32(json_buf, kbuf_off) == 1852797802u32 &&
        json_buf[kbuf_off + 4usize] == 114u8 && json_buf[kbuf_off + 5usize] == 112u8 && json_buf[kbuf_off + 6usize] == 99u8
      } else { bytes_eq_lit(scr_u8, 0usize, klen, lt, lmeta, LIT_JSONRPC) }
    } else { false }
    let is_id: bool = if klen == 2usize {
      if use_buf { json_buf[kbuf_off] == 105u8 && json_buf[kbuf_off + 1usize] == 100u8 }
      else { bytes_eq_lit(scr_u8, 0usize, klen, lt, lmeta, LIT_ID) }
    } else { false }
    let is_meth: bool = if klen == 6usize {
      if use_buf {
        load_le32(json_buf, kbuf_off) == 1752458605u32 &&
        json_buf[kbuf_off + 4usize] == 111u8 && json_buf[kbuf_off + 5usize] == 100u8
      } else { bytes_eq_lit(scr_u8, 0usize, klen, lt, lmeta, LIT_METHOD) }
    } else { false }
    let is_params: bool = if klen == 6usize && !is_meth {
      if use_buf {
        load_le32(json_buf, kbuf_off) == 1634886000u32 &&
        json_buf[kbuf_off + 4usize] == 109u8 && json_buf[kbuf_off + 5usize] == 115u8
      } else { bytes_eq_lit(scr_u8, 0usize, klen, lt, lmeta, LIT_PARAMS) }
    } else { false }

    if is_rpc {
      let vrc: i32 = json_parse_string(json_buf, json_len, p, &mut scr_u8[64usize..192usize], 0usize, &mut scr_sz[0usize..2usize])
      if vrc != OK { return vrc }
      if !bytes_eq_lit(scr_u8, 64usize, scr_sz[1usize], lt, lmeta, LIT_RPC20) { return ERR_RPC_VERSION }
      saw_rpc20 = true
      p = scr_sz[0usize]
    } else if is_id {
      let nrc: i32 = json_parse_u64(json_buf, json_len, p, &mut scr_sz[0usize..2usize], &mut scr_u64[0usize..1usize])
      if nrc != OK { return nrc }
      has_id = true
      req_id = scr_u64[0usize]
      p = scr_sz[0usize]
    } else if is_meth {
      let vrc: i32 = json_parse_string(json_buf, json_len, p, &mut scr_u8[64usize..192usize], 0usize, &mut scr_sz[0usize..2usize])
      if vrc != OK { return vrc }
      let mlen: usize = scr_sz[1usize]
      if bytes_eq_lit(scr_u8, 64usize, mlen, lt, lmeta, LIT_M_CHANGE) { meth = METH_DID_CHANGE }
      else if bytes_eq_lit(scr_u8, 64usize, mlen, lt, lmeta, LIT_M_SEMDELTA) { meth = METH_SEM_DELTA }
      else if bytes_eq_lit(scr_u8, 64usize, mlen, lt, lmeta, LIT_M_OPEN) { meth = METH_DID_OPEN }
      else if bytes_eq_lit(scr_u8, 64usize, mlen, lt, lmeta, LIT_M_SEMFULL) { meth = METH_SEM_FULL }
      else if bytes_eq_lit(scr_u8, 64usize, mlen, lt, lmeta, LIT_M_INIT) { meth = METH_INITIALIZE }
      else if bytes_eq_lit(scr_u8, 64usize, mlen, lt, lmeta, LIT_M_HOVER) { meth = METH_HOVER }
      else if bytes_eq_lit(scr_u8, 64usize, mlen, lt, lmeta, LIT_M_SHUTDOWN) { meth = METH_SHUTDOWN }
      else if bytes_eq_lit(scr_u8, 64usize, mlen, lt, lmeta, LIT_M_EXIT) { meth = METH_EXIT }
      else { meth = METH_UNKNOWN }
      p = scr_sz[0usize]
    } else if is_params {
      params_off = p
      if saw_rpc20 && meth == METH_DID_CHANGE {
        let pe: i64 = lsp_apply_did_change_params(json_buf, json_len, p, sstate, doc_uri, doc_uri_len,
                                                  rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                                  rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                                  ucfg, undo_rec, redo_rec, del_buf, record_undo,
                                                  diags, dcount, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
        if pe < 0i64 { return pe as i32 }
        params_end = pe as usize
        if params_end > json_len { return ERR_JSON }
        has_params = true
        applied_change_inline = true
        p = params_end
      } else {
        let se: i64 = json_skip_value(json_buf, json_len, p, 0u32)
        if se < 0i64 { return se as i32 }
        params_end = se as usize
        if params_end > json_len { return ERR_JSON }
        has_params = true
        p = params_end
      }
    } else {
      let se: i64 = json_skip_value(json_buf, json_len, p, 0u32)
      if se < 0i64 { return se as i32 }
      p = se as usize
    }

    p = json_skip_ws(json_buf, json_len, p)
    if p >= json_len { return ERR_TRUNCATED }
    if json_buf[p] == 44u8 {
      p = json_skip_ws(json_buf, json_len, p + 1usize)
    } else if json_buf[p] != 125u8 {
      return ERR_JSON
    }
  }

  if !saw_rpc20 { return ERR_RPC_VERSION }
  sstate[6usize] = sstate[6usize] + 1u64

  // Dispatch by method
  if meth == METH_INITIALIZE {
    if !has_id { return ERR_JSON }
    let mut wp: usize = 0usize
    wp = wp + copy_lit(&mut scr_u8[320usize..832usize], wp, lt, lmeta, LIT_R_ID_PRE)
    wp = wp + write_u64_dec(&mut scr_u8[320usize..832usize], wp, req_id)
    wp = wp + copy_lit(&mut scr_u8[320usize..832usize], wp, lt, lmeta, LIT_R_INIT_SUF)
    let flen: i64 = lsp_frame_write(&scr_u8[320usize..832usize], wp, resp_out, 0usize, lt, lmeta)
    if flen < 0i64 { return flen as i32 }
    resp_len_out[0usize] = flen as usize
    return OK
  }

  if meth == METH_SHUTDOWN {
    if !has_id { return ERR_JSON }
    sstate[2usize] = 1u64
    let mut wp: usize = 0usize
    wp = wp + copy_lit(&mut scr_u8[320usize..832usize], wp, lt, lmeta, LIT_R_ID_PRE)
    wp = wp + write_u64_dec(&mut scr_u8[320usize..832usize], wp, req_id)
    wp = wp + copy_lit(&mut scr_u8[320usize..832usize], wp, lt, lmeta, LIT_R_NULL_SUF)
    let flen: i64 = lsp_frame_write(&scr_u8[320usize..832usize], wp, resp_out, 0usize, lt, lmeta)
    if flen < 0i64 { return flen as i32 }
    resp_len_out[0usize] = flen as usize
    return OK
  }

  if meth == METH_EXIT {
    if sstate[2usize] == 0u64 { return ERR_SHUTDOWN_ORDER }
    sstate[3usize] = 1u64
    return OK
  }

  if meth == METH_DID_OPEN {
    if !has_params { return ERR_JSON }
    if params_end > json_len { return ERR_JSON }
    let mut pp: usize = json_skip_ws(json_buf, params_end, params_off)
    if pp >= params_end || json_buf[pp] != 123u8 { return ERR_JSON }
    pp = json_skip_ws(json_buf, params_end, pp + 1usize)
    let mut got_td: bool = false
    let mut ver: u64 = 0u64
    let mut tlen_parsed: usize = 0usize
    let mut got_text: bool = false
    let mut got_uri: bool = false

    while pp < params_end && json_buf[pp] != 125u8 {
      let krc: i32 = json_parse_string(json_buf, params_end, pp, &mut scr_u8[0usize..64usize], 0usize, &mut scr_sz[0usize..2usize])
      if krc != OK { return krc }
      let klen: usize = scr_sz[1usize]
      pp = json_skip_ws(json_buf, params_end, scr_sz[0usize])
      if pp >= params_end || json_buf[pp] != 58u8 { return ERR_JSON }
      pp = json_skip_ws(json_buf, params_end, pp + 1usize)
      if bytes_eq_lit(scr_u8, 0usize, klen, lt, lmeta, LIT_TEXTDOC) {
        got_td = true
        if pp >= params_end || json_buf[pp] != 123u8 { return ERR_JSON }
        pp = json_skip_ws(json_buf, params_end, pp + 1usize)
        while pp < params_end && json_buf[pp] != 125u8 {
          let tkrc: i32 = json_parse_string(json_buf, params_end, pp, &mut scr_u8[0usize..64usize], 0usize, &mut scr_sz[0usize..2usize])
          if tkrc != OK { return tkrc }
          let tklen: usize = scr_sz[1usize]
          pp = json_skip_ws(json_buf, params_end, scr_sz[0usize])
          if pp >= params_end || json_buf[pp] != 58u8 { return ERR_JSON }
          pp = json_skip_ws(json_buf, params_end, pp + 1usize)
          if bytes_eq_lit(scr_u8, 0usize, tklen, lt, lmeta, LIT_URI) {
            let urc: i32 = json_parse_string(json_buf, params_end, pp, doc_uri, 0usize, &mut scr_sz[0usize..2usize])
            if urc != OK { return urc }
            doc_uri_len[0usize] = scr_sz[1usize]
            got_uri = true
            pp = scr_sz[0usize]
          } else if bytes_eq_lit(scr_u8, 0usize, tklen, lt, lmeta, LIT_VERSION) {
            let vrc: i32 = json_parse_u64(json_buf, params_end, pp, &mut scr_sz[0usize..2usize], &mut scr_u64[0usize..1usize])
            if vrc != OK { return vrc }
            ver = scr_u64[0usize]
            pp = scr_sz[0usize]
          } else if bytes_eq_lit(scr_u8, 0usize, tklen, lt, lmeta, LIT_TEXT) {
            let trc: i32 = json_parse_string(json_buf, params_end, pp, tmp_str, 0usize, &mut scr_sz[0usize..2usize])
            if trc != OK { return trc }
            tlen_parsed = scr_sz[1usize]
            got_text = true
            pp = scr_sz[0usize]
          } else {
            let se: i64 = json_skip_value(json_buf, params_end, pp, 0u32)
            if se < 0i64 { return se as i32 }
            pp = se as usize
          }
          pp = json_skip_ws(json_buf, params_end, pp)
          if pp < params_end && json_buf[pp] == 44u8 { pp = json_skip_ws(json_buf, params_end, pp + 1usize) }
        }
        if pp < params_end && json_buf[pp] == 125u8 { pp = pp + 1usize }
      } else {
        let se: i64 = json_skip_value(json_buf, params_end, pp, 0u32)
        if se < 0i64 { return se as i32 }
        pp = se as usize
      }
      pp = json_skip_ws(json_buf, params_end, pp)
      if pp < params_end && json_buf[pp] == 44u8 { pp = json_skip_ws(json_buf, params_end, pp + 1usize) }
    }
    if !got_td || !got_uri || !got_text { return ERR_JSON }

    rcfg[0usize] = 0u32
    rcfg[1usize] = 1u32
    rcfg[3usize] = 0u32
    rcfg[5usize] = 0u32
    ucfg[0usize] = 0u32
    ucfg[1usize] = 0u32
    ucfg[2usize] = 0u32
    dcount[0usize] = 0u32

    let irc: i32 = rope_insert_bytes(0u32, tmp_str, 0usize, tlen_parsed, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if irc != OK { return irc }
    sstate[0usize] = 1u64
    sstate[1usize] = ver
    sstate[5usize] = 0u64

    let mut wp: usize = 0usize
    wp = wp + copy_lit(&mut scr_u8[320usize..832usize], wp, lt, lmeta, LIT_R_PUB_PRE)
    copy_u8(&mut scr_u8[320usize..832usize], wp, doc_uri, 0usize, doc_uri_len[0usize])
    wp = wp + doc_uri_len[0usize]
    wp = wp + copy_lit(&mut scr_u8[320usize..832usize], wp, lt, lmeta, LIT_R_PUB_MID)
    wp = wp + write_u64_dec(&mut scr_u8[320usize..832usize], wp, ver)
    wp = wp + copy_lit(&mut scr_u8[320usize..832usize], wp, lt, lmeta, LIT_R_PUB_SUF)
    let flen: i64 = lsp_frame_write(&scr_u8[320usize..832usize], wp, resp_out, 0usize, lt, lmeta)
    if flen < 0i64 { return flen as i32 }
    resp_len_out[0usize] = flen as usize
    return OK
  }

  if meth == METH_DID_CHANGE {
    if applied_change_inline { return OK }
    if sstate[0usize] == 0u64 { return ERR_DOC_NOT_FOUND }
    if !has_params { return ERR_JSON }
    if params_end > json_len { return ERR_JSON }
    let pe: i64 = lsp_apply_did_change_params(json_buf, params_end, params_off, sstate, doc_uri, doc_uri_len,
                                              rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                              rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                              ucfg, undo_rec, redo_rec, del_buf, record_undo,
                                              diags, dcount, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if pe < 0i64 { return pe as i32 }
    return OK
  }

  if meth == METH_SEM_FULL {
    if sstate[0usize] == 0u64 { return ERR_DOC_NOT_FOUND }
    if !has_id { return ERR_JSON }
    let total: u32 = rn_sub_bytes[rcfg[0usize] as usize]
    let mlen: i64 = rope_slice(0u32, total, mat_buf, 0usize, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
    if mlen < 0i64 { return mlen as i32 }
    if (mlen as usize) > mat_buf.len() { return ERR_CAPACITY }
    if cur_sem.len() < MAX_SEM_TOKENS { return ERR_CAPACITY }
    let ntok: i64 = compute_semantic_tokens(mat_buf, mlen as usize, cur_sem, MAX_SEM_TOKENS, lt, lmeta)
    if ntok < 0i64 { return ntok as i32 }
    let nt: usize = ntok as usize
    let mut i: usize = 0usize
    while i < nt {
      prev_sem[i] = cur_sem[i]
      i = i + 1usize
    }
    sstate[4usize] = sstate[4usize] + 1u64
    sstate[5usize] = nt as u64

    let mut wp: usize = 0usize
    wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_ID_PRE)
    wp = wp + write_u64_dec(tmp_str, wp, req_id)
    wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_SEM_PRE)
    wp = wp + write_u64_dec(tmp_str, wp, sstate[4usize])
    wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_SEM_DATA)
    let mut k: usize = 0usize
    while k < nt {
      if wp + 16usize > tmp_str.len() { return ERR_CAPACITY }
      if k > 0usize { tmp_str[wp] = 44u8; wp = wp + 1usize }
      wp = wp + write_u64_dec(tmp_str, wp, cur_sem[k] as u64)
      k = k + 1usize
    }
    wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_SEM_END)
    let flen: i64 = lsp_frame_write(tmp_str, wp, resp_out, 0usize, lt, lmeta)
    if flen < 0i64 { return flen as i32 }
    resp_len_out[0usize] = flen as usize
    return OK
  }

  if meth == METH_SEM_DELTA {
    if sstate[0usize] == 0u64 { return ERR_DOC_NOT_FOUND }
    if !has_id { return ERR_JSON }
    let total: u32 = rn_sub_bytes[rcfg[0usize] as usize]
    let mlen: i64 = rope_slice(0u32, total, mat_buf, 0usize, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
    if mlen < 0i64 { return mlen as i32 }
    if (mlen as usize) > mat_buf.len() { return ERR_CAPACITY }
    if cur_sem.len() < MAX_SEM_TOKENS { return ERR_CAPACITY }
    let ntok: i64 = compute_semantic_tokens(mat_buf, mlen as usize, cur_sem, MAX_SEM_TOKENS, lt, lmeta)
    if ntok < 0i64 { return ntok as i32 }
    let nt: usize = ntok as usize
    let prev_n: usize = sstate[5usize] as usize

    let drc: i32 = compute_semantic_delta(prev_sem, prev_n, cur_sem, nt, &mut scr_u32[6usize..10usize], delta_data)
    if drc != OK { return drc }

    let rlen: i64 = apply_semantic_delta(prev_sem, prev_n, &scr_u32[6usize..10usize], delta_data, recon_sem)
    if rlen != ntok { return ERR_DELTA_MISMATCH }
    let mut vi: usize = 0usize
    while vi < nt {
      if recon_sem[vi] != cur_sem[vi] { return ERR_DELTA_MISMATCH }
      prev_sem[vi] = cur_sem[vi]
      vi = vi + 1usize
    }
    sstate[4usize] = sstate[4usize] + 1u64
    sstate[5usize] = nt as u64
    sstate[7usize] = sstate[7usize] + 1u64

    let mut wp: usize = 0usize
    wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_ID_PRE)
    wp = wp + write_u64_dec(tmp_str, wp, req_id)
    wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_SEM_PRE)
    wp = wp + write_u64_dec(tmp_str, wp, sstate[4usize])
    wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_DEL_EDITS)
    if scr_u32[6usize] != 0u32 {
      wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_DEL_START)
      wp = wp + write_u64_dec(tmp_str, wp, scr_u32[7usize] as u64)
      wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_DEL_DELCNT)
      wp = wp + write_u64_dec(tmp_str, wp, scr_u32[8usize] as u64)
      wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_DEL_DATA)
      let ins_n: usize = scr_u32[9usize] as usize
      let mut k: usize = 0usize
      while k < ins_n {
        if wp + 16usize > tmp_str.len() { return ERR_CAPACITY }
        if k > 0usize { tmp_str[wp] = 44u8; wp = wp + 1usize }
        wp = wp + write_u64_dec(tmp_str, wp, delta_data[k] as u64)
        k = k + 1usize
      }
      wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_DEL_ITEM_END)
    }
    wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_SEM_END)
    let flen: i64 = lsp_frame_write(tmp_str, wp, resp_out, 0usize, lt, lmeta)
    if flen < 0i64 { return flen as i32 }
    resp_len_out[0usize] = flen as usize
    return OK
  }

  if meth == METH_HOVER {
    if sstate[0usize] == 0u64 { return ERR_DOC_NOT_FOUND }
    if !has_id || !has_params { return ERR_JSON }
    if params_end > json_len { return ERR_JSON }
    let mut pp: usize = json_skip_ws(json_buf, params_end, params_off)
    if pp >= params_end || json_buf[pp] != 123u8 { return ERR_JSON }
    pp = json_skip_ws(json_buf, params_end, pp + 1usize)
    let mut got_pos: bool = false
    while pp < params_end && json_buf[pp] != 125u8 {
      let krc: i32 = json_parse_string(json_buf, params_end, pp, &mut scr_u8[0usize..64usize], 0usize, &mut scr_sz[0usize..2usize])
      if krc != OK { return krc }
      let klen: usize = scr_sz[1usize]
      pp = json_skip_ws(json_buf, params_end, scr_sz[0usize])
      if pp >= params_end || json_buf[pp] != 58u8 { return ERR_JSON }
      pp = json_skip_ws(json_buf, params_end, pp + 1usize)
      if bytes_eq_lit(scr_u8, 0usize, klen, lt, lmeta, LIT_POSITION) {
        let prc: i32 = json_parse_lsp_position(json_buf, params_end, pp, 10usize, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
        if prc != OK { return prc }
        got_pos = true
        pp = scr_sz[4usize]
      } else {
        let se: i64 = json_skip_value(json_buf, params_end, pp, 0u32)
        if se < 0i64 { return se as i32 }
        pp = se as usize
      }
      pp = json_skip_ws(json_buf, params_end, pp)
      if pp < params_end && json_buf[pp] == 44u8 { pp = json_skip_ws(json_buf, params_end, pp + 1usize) }
    }
    if !got_pos { return ERR_JSON }
    let boff: i64 = rope_lsp_pos_to_offset(scr_u32[10usize], scr_u32[11usize], rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if boff < 0i64 { return boff as i32 }

    let total: u32 = rn_sub_bytes[rcfg[0usize] as usize]
    let win_s: u32 = if (boff as u32) > 32u32 { (boff as u32) - 32u32 } else { 0u32 }
    let win_e: u32 = if (boff as u32) + 32u32 < total { (boff as u32) + 32u32 } else { total }
    let wlen_i: i64 = rope_slice(win_s, win_e, &mut scr_u8[832usize..896usize], 0usize, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
    if wlen_i < 0i64 { return wlen_i as i32 }
    let wlen: usize = wlen_i as usize
    let cur_i: usize = ((boff as u32) - win_s) as usize

    let mut wp: usize = 0usize
    wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_ID_PRE)
    wp = wp + write_u64_dec(tmp_str, wp, req_id)
    if cur_i < wlen && is_ident_cont(scr_u8[832usize + cur_i]) {
      let mut s_i: usize = cur_i
      while s_i > 0usize && is_ident_cont(scr_u8[832usize + s_i - 1usize]) { s_i = s_i - 1usize }
      let mut e_i: usize = cur_i
      while e_i < wlen && is_ident_cont(scr_u8[832usize + e_i]) { e_i = e_i + 1usize }
      wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_HOV_PRE)
      copy_u8(tmp_str, wp, scr_u8, 832usize + s_i, e_i - s_i)
      wp = wp + (e_i - s_i)
      wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_HOV_SUF)
    } else {
      wp = wp + copy_lit(tmp_str, wp, lt, lmeta, LIT_R_NULL_SUF)
    }
    let flen: i64 = lsp_frame_write(tmp_str, wp, resp_out, 0usize, lt, lmeta)
    if flen < 0i64 { return flen as i32 }
    resp_len_out[0usize] = flen as usize
    return OK
  }

  ERR_JSON
}

// ============================================================================
// 9. Deterministic Multi-Document Live LSP Benchmark & Session Runner
// ============================================================================

fn write_json_escaped(dst: &mut [u8], off: usize, src: &[u8], slen: usize) -> usize {
  let mut wp: usize = off
  for i in 0usize..slen {
    let b: u8 = src[i]
    if b == 10u8 {
      dst[wp] = 92u8; dst[wp + 1usize] = 110u8; wp = wp + 2usize
    } else if b == 13u8 {
      dst[wp] = 92u8; dst[wp + 1usize] = 114u8; wp = wp + 2usize
    } else if b == 9u8 {
      dst[wp] = 92u8; dst[wp + 1usize] = 116u8; wp = wp + 2usize
    } else if b == 34u8 {
      dst[wp] = 92u8; dst[wp + 1usize] = 34u8; wp = wp + 2usize
    } else if b == 92u8 {
      dst[wp] = 92u8; dst[wp + 1usize] = 92u8; wp = wp + 2usize
    } else {
      dst[wp] = b; wp = wp + 1usize
    }
  }
  wp - off
}

fn fill_snippet(idx: usize, out: &mut [u8], lt: &[u8], lmeta: &[usize]) -> usize
  requires out.len() >= 64usize
{
  let m: usize = idx & 15usize
  if m == 0usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_0) }
  if m == 1usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_1) }
  if m == 2usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_2) }
  if m == 3usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_3) }
  if m == 4usize {
    let mut p: usize = copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_CMT_PRE)
    out[p] = 240u8; out[p + 1usize] = 159u8; out[p + 2usize] = 154u8; out[p + 3usize] = 128u8
    p = p + 4usize
    p = p + copy_lit(out, p, lt, lmeta, LIT_SNIP_CMT_OK)
    return p
  }
  if m == 5usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_5) }
  if m == 6usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_6) }
  if m == 7usize {
    let mut p: usize = copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_CMT_PRE)
    out[p] = 226u8; out[p + 1usize] = 134u8; out[p + 2usize] = 146u8
    p = p + 3usize
    p = p + copy_lit(out, p, lt, lmeta, LIT_SNIP_CMT_DEL)
    return p
  }
  if m == 8usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_8) }
  if m == 9usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_9) }
  if m == 10usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_10) }
  if m == 11usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_11) }
  if m == 12usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_12) }
  if m == 13usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_13) }
  if m == 14usize { return copy_lit(out, 0usize, lt, lmeta, LIT_SNIP_14) }
  0usize // pure delete
}

// Feed a complete framed message (possibly split into chunks of chunk_sz bytes)
// through framer_feed + lsp_dispatch_message.
fn stream_one_frame(frame: &[u8], flen: usize, chunk_sz: usize,
                    fstate: &mut [usize], hdr_buf: &mut [u8], body_buf: &mut [u8],
                    resp_out: &mut [u8], resp_len_out: &mut [usize],
                    sstate: &mut [u64], doc_uri: &mut [u8], doc_uri_len: &mut [usize],
                    rcfg: &mut [u32], text_buf: &mut [u8],
                    rn_left: &mut [u32], rn_right: &mut [u32], rn_h: &mut [u32],
                    rn_off: &mut [u32], rn_len: &mut [u32],
                    rn_own_lines: &mut [u32], rn_own_u16: &mut [u32],
                    rn_sub_bytes: &mut [u32], rn_sub_lines: &mut [u32], rn_sub_u16: &mut [u32],
                    ucfg: &mut [u32], undo_rec: &mut [u32], redo_rec: &mut [u32], del_buf: &mut [u8],
                    record_undo: bool,
                    diags: &mut [u32], dcount: &mut [u32],
                    prev_sem: &mut [u32], cur_sem: &mut [u32],
                    delta_data: &mut [u32], recon_sem: &mut [u32],
                    mat_buf: &mut [u8], tmp_str: &mut [u8],
                    scr_u8: &mut [u8], scr_sz: &mut [usize], scr_u64: &mut [u64], scr_u32: &mut [u32],
                    lt: &[u8], lmeta: &[usize]) -> i32
  requires flen <= frame.len()
  requires fstate.len() >= 4usize
  requires hdr_buf.len() >= MAX_HEADER_BYTES
  requires resp_len_out.len() >= 1usize
  requires sstate.len() >= 8usize
  requires doc_uri_len.len() >= 1usize
  requires rcfg.len() >= 6usize
  requires ucfg.len() >= 4usize
  requires dcount.len() >= 1usize
  requires scr_u8.len() >= 896usize
  requires scr_sz.len() >= 8usize
  requires scr_u64.len() >= 2usize
  requires scr_u32.len() >= 12usize
{
  let mut p: usize = 0usize
  let mut got_frame: bool = false
  region cr {
    let mut cons1 = alloc<usize>(1usize) in cr
    while p < flen {
      let step: usize = if flen - p < chunk_sz { flen - p } else { chunk_sz }
      if p + step > flen { return ERR_FRAMING }
      let frc: i32 = framer_feed(frame, p, step, cons1, fstate, hdr_buf, body_buf, lt, lmeta)
      scr_sz[6usize] = cons1[0usize]
      if frc < 0i32 { return frc }
      p = p + cons1[0usize]
      if frc == 1i32 {
        got_frame = true
        let bl: usize = fstate[2usize]
        if bl > body_buf.len() { return ERR_FRAME_TOO_LARGE }
        let drc: i32 = lsp_dispatch_message(body_buf, bl, resp_out, resp_len_out,
                                            sstate, doc_uri, doc_uri_len,
                                            rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                            rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                            ucfg, undo_rec, redo_rec, del_buf, record_undo,
                                            diags, dcount, prev_sem, cur_sem, delta_data, recon_sem,
                                            mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
        if drc != OK { return drc }
      }
    }
  }
  if !got_frame { return ERR_TRUNCATED }
  OK
}

// Run one complete multi-edit LSP document session.
// Writes [doc_digest, frames_processed, deltas_processed] into out3.
fn run_doc_session(doc_id: usize, n_edits: usize, out3: &mut [u64], lt: &[u8], lmeta: &[usize]) -> i32
  requires out3.len() >= 3usize
{
  let node_cap: usize = n_edits * 4usize + 512usize
  if node_cap < 1usize { return ERR_CAPACITY }
  let text_cap: usize = n_edits * 40usize + 65536usize

  region wr {
    let mut rcfg = alloc<u32>(6usize) in wr
    let mut text_buf = alloc<u8>(text_cap) in wr
    let mut rn_left = alloc<u32>(node_cap) in wr
    let mut rn_right = alloc<u32>(node_cap) in wr
    let mut rn_h = alloc<u32>(node_cap) in wr
    let mut rn_off = alloc<u32>(node_cap) in wr
    let mut rn_len = alloc<u32>(node_cap) in wr
    let mut rn_own_lines = alloc<u32>(node_cap) in wr
    let mut rn_own_u16 = alloc<u32>(node_cap) in wr
    let mut rn_sub_bytes = alloc<u32>(node_cap) in wr
    let mut rn_sub_lines = alloc<u32>(node_cap) in wr
    let mut rn_sub_u16 = alloc<u32>(node_cap) in wr
    rope_init(rcfg, node_cap as u32, text_cap as u32, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)

    let mut ucfg = alloc<u32>(4usize) in wr
    let mut undo_rec = alloc<u32>(16usize) in wr
    let mut redo_rec = alloc<u32>(16usize) in wr
    let mut del_buf = alloc<u8>(64usize) in wr
    undo_init(ucfg, 64u32)

    let mut diags = alloc<u32>(MAX_DIAGS * DIAG_STRIDE) in wr
    let mut dcount = alloc<u32>(1usize) in wr
    dcount[0usize] = 0u32

    let mut prev_sem = alloc<u32>(MAX_SEM_TOKENS) in wr
    let mut cur_sem = alloc<u32>(MAX_SEM_TOKENS) in wr
    let mut delta_data = alloc<u32>(MAX_SEM_TOKENS) in wr
    let mut recon_sem = alloc<u32>(MAX_SEM_TOKENS) in wr

    let mut fstate = alloc<usize>(4usize) in wr
    framer_init(fstate)
    let mut hdr_buf = alloc<u8>(MAX_HEADER_BYTES) in wr
    let mut body_buf = alloc<u8>(65536usize) in wr
    let mut resp_out = alloc<u8>(131072usize) in wr
    let mut resp_len = alloc<usize>(1usize) in wr
    let mut mat_buf = alloc<u8>(65536usize) in wr
    let mut tmp_str = alloc<u8>(131072usize) in wr
    let mut frame_buf = alloc<u8>(65536usize) in wr
    let mut json_tmp = alloc<u8>(32768usize) in wr
    let mut doc_uri = alloc<u8>(128usize) in wr
    let mut doc_uri_len = alloc<usize>(1usize) in wr
    let mut sstate = alloc<u64>(8usize) in wr
    for si in 0usize..8usize { sstate[si] = 0u64 }
    let mut scr_u8 = alloc<u8>(1024usize) in wr
    let mut scr_sz = alloc<usize>(16usize) in wr
    let mut scr_u64 = alloc<u64>(4usize) in wr
    let mut scr_u32 = alloc<u32>(16usize) in wr

    let mut rng = alloc<u64>(1usize) in wr
    rng[0usize] = splitmix64_mix(5784947119539573584u64 ^ (wrapping_mul(doc_id as u64, 11400714819323198485u64)))
    let mut digest: u64 = FNV_OFFSET

    // 1. initialize
    let mut wp: usize = copy_lit(json_tmp, 0usize, lt, lmeta, LIT_B_INIT_REQ)
    let mut fl: i64 = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if fl < 0i64 { return fl as i32 }
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let mut rc: i32 = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                       sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                       rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                       ucfg, undo_rec, redo_rec, del_buf, false,
                                       diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc != OK { return rc }
    digest = fnv1a_bytes(digest, resp_out, 0usize, resp_len[0usize])

    // 2. didOpen with multi-line + UTF-8 emoji/BMP document
    let mut init_txt = alloc<u8>(2048usize) in wr
    let mut itlen: usize = 0usize
    itlen = itlen + copy_lit(init_txt, itlen, lt, lmeta, LIT_B_DOC_HDR)
    itlen = itlen + copy_lit(init_txt, itlen, lt, lmeta, LIT_B_DOC_CMT)
    init_txt[itlen] = 240u8; init_txt[itlen + 1usize] = 159u8; init_txt[itlen + 2usize] = 154u8; init_txt[itlen + 3usize] = 128u8
    itlen = itlen + 4usize
    init_txt[itlen] = 32u8; itlen = itlen + 1usize
    init_txt[itlen] = 226u8; init_txt[itlen + 1usize] = 134u8; init_txt[itlen + 2usize] = 146u8
    itlen = itlen + 3usize
    itlen = itlen + copy_lit(init_txt, itlen, lt, lmeta, LIT_B_DOC_U16)
    for li in 0usize..12usize {
      itlen = itlen + copy_lit(init_txt, itlen, lt, lmeta, LIT_B_DOC_LINE)
      itlen = itlen + write_u64_dec(init_txt, itlen, (li + doc_id) as u64)
      itlen = itlen + copy_lit(init_txt, itlen, lt, lmeta, LIT_B_DOC_LINE_E)
    }
    itlen = itlen + copy_lit(init_txt, itlen, lt, lmeta, LIT_B_DOC_RET)

    wp = 0usize
    wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_OPEN_PRE)
    wp = wp + write_u64_dec(json_tmp, wp, doc_id as u64)
    wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_OPEN_MID)
    wp = wp + write_json_escaped(json_tmp, wp, init_txt, itlen)
    wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_OPEN_SUF)
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if fl < 0i64 { return fl as i32 }
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    rc = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                          sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                          rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                          ucfg, undo_rec, redo_rec, del_buf, false,
                          diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc != OK { return rc }

    // Seed 8 diagnostics across initial document
    for di in 0usize..8usize {
      let ds: u32 = (di * 32usize) as u32
      let _da: i32 = diag_add(diags, dcount, ds, ds + 12u32, (100usize + di) as u32)
    }

    // 3. Initial semanticTokens/full
    wp = copy_lit(json_tmp, 0usize, lt, lmeta, LIT_B_SEMFULL_REQ)
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if fl < 0i64 { return fl as i32 }
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    rc = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                          sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                          rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                          ucfg, undo_rec, redo_rec, del_buf, false,
                          diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc != OK { return rc }
    digest = fnv1a_bytes(digest, resp_out, 0usize, resp_len[0usize])

    // 4. Stream n_edits incremental didChange frames + periodic semanticTokens/full/delta
    let mut snip = alloc<u8>(64usize) in wr
    let mut pos_s = alloc<u32>(2usize) in wr
    let mut pos_e = alloc<u32>(2usize) in wr
    let mut req_id: u64 = 3u64

    let mut ei: usize = 0usize
    while ei < n_edits {
      let rv: u64 = rng_next(rng)
      let total_b: u32 = rn_sub_bytes[rcfg[0usize] as usize]
      let total_l: u32 = rn_sub_lines[rcfg[0usize] as usize]

      // Pick valid line start and end line start (always valid UTF-8 boundaries!)
      let s_line: u32 = if total_l > 0u32 { ((rv as u32) % total_l) } else { 0u32 }
      let mut e_line: u32 = s_line
      let mut snip_len: usize = 0usize

      if total_b > 2400u32 {
        // Delete 1-2 lines to keep document bounded like a live edited source file
        e_line = if s_line + 1u32 <= total_l { s_line + 1u32 } else { total_l }
        snip_len = 0usize
      } else if total_b < 300u32 {
        // Pure insert
        snip_len = fill_snippet(((rv >> 16u64) as usize) % 14usize, snip, lt, lmeta)
      } else {
        let mode: u64 = (rv >> 8u64) & 3u64
        if mode == 0u64 && s_line < total_l {
          // Replace 1 line
          e_line = s_line + 1u32
          snip_len = fill_snippet((rv >> 16u64) as usize, snip, lt, lmeta)
        } else {
          // Insert at line start
          snip_len = fill_snippet(((rv >> 16u64) as usize) % 15usize, snip, lt, lmeta)
        }
      }

      pos_s[0usize] = s_line
      pos_s[1usize] = 0u32
      pos_e[0usize] = e_line
      pos_e[1usize] = 0u32

      wp = 0usize
      wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_CHG_PRE)
      wp = wp + write_u64_dec(json_tmp, wp, doc_id as u64)
      wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_CHG_VER)
      wp = wp + write_u64_dec(json_tmp, wp, (ei + 2usize) as u64)
      wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_CHG_SL)
      wp = wp + write_u64_dec(json_tmp, wp, pos_s[0usize] as u64)
      wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_CHG_SC)
      wp = wp + write_u64_dec(json_tmp, wp, pos_s[1usize] as u64)
      wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_CHG_EL)
      wp = wp + write_u64_dec(json_tmp, wp, pos_e[0usize] as u64)
      wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_CHG_SC)
      wp = wp + write_u64_dec(json_tmp, wp, pos_e[1usize] as u64)
      wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_CHG_TXT)
      wp = wp + write_json_escaped(json_tmp, wp, snip, snip_len)
      wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_CHG_END)

      fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
      if fl < 0i64 { return fl as i32 }
      if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
      rc = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                            sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                            rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                            ucfg, undo_rec, redo_rec, del_buf, false,
                            diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
      if rc != OK { return rc }

      // Every 100 edits, run semanticTokens/full/delta + verify exact reconstruction
      if ((ei + 1usize) % 100usize) == 0usize {
        wp = 0usize
        wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_R_ID_PRE)
        wp = wp + write_u64_dec(json_tmp, wp, req_id)
        wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_SDEL_MID)
        wp = wp + write_u64_dec(json_tmp, wp, sstate[4usize])
        wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_SDEL_END)
        req_id = req_id + 1u64
        fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
        if fl < 0i64 { return fl as i32 }
        if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
        rc = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                              sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                              rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                              ucfg, undo_rec, redo_rec, del_buf, false,
                              diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
        if rc != OK { return rc }
        digest = fnv1a_bytes(digest, resp_out, 0usize, resp_len[0usize])
      }

      ei = ei + 1usize
    }

    // 5. Final hover + shutdown + exit
    wp = 0usize
    wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_R_ID_PRE)
    wp = wp + write_u64_dec(json_tmp, wp, req_id)
    wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_HOV_END)
    req_id = req_id + 1u64
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if fl < 0i64 { return fl as i32 }
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    rc = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                          sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                          rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                          ucfg, undo_rec, redo_rec, del_buf, false,
                          diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc != OK { return rc }
    digest = fnv1a_bytes(digest, resp_out, 0usize, resp_len[0usize])

    wp = 0usize
    wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_R_ID_PRE)
    wp = wp + write_u64_dec(json_tmp, wp, req_id)
    wp = wp + copy_lit(json_tmp, wp, lt, lmeta, LIT_B_SD_END)
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if fl < 0i64 { return fl as i32 }
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    rc = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                          sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                          rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                          ucfg, undo_rec, redo_rec, del_buf, false,
                          diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc != OK { return rc }

    wp = copy_lit(json_tmp, 0usize, lt, lmeta, LIT_B_EXIT_REQ)
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if fl < 0i64 { return fl as i32 }
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    rc = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                          sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                          rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                          ucfg, undo_rec, redo_rec, del_buf, false,
                          diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc != OK { return rc }

    // Materialize final rope text and fold into digest
    let fin_b: u32 = rn_sub_bytes[rcfg[0usize] as usize]
    let mlen: i64 = rope_slice(0u32, fin_b, mat_buf, 0usize, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
    if mlen < 0i64 { return mlen as i32 }
    digest = fnv1a_bytes(digest, mat_buf, 0usize, mlen as usize)
    digest = fnv1a_u64(digest, diag_digest(diags, dcount[0usize]))
    digest = fnv1a_u32(digest, rn_sub_lines[rcfg[0usize] as usize])
    digest = fnv1a_u32(digest, rn_sub_u16[rcfg[0usize] as usize])
    digest = fnv1a_u64(digest, sstate[6usize])
    digest = fnv1a_u64(digest, sstate[7usize])

    out3[0usize] = digest
    out3[1usize] = sstate[6usize]
    out3[2usize] = sstate[7usize]
  }
  OK
}

fn run_bench_batch(total_edits: usize, n_docs: usize, jobs: usize, sum: &mut [u64]) -> i32
  requires sum.len() >= 6usize
{
  let base_e: usize = total_edits / n_docs
  let rem_e: usize = total_edits % n_docs

  region br {
    let mut lt = alloc<u8>(8192usize) in br
    let mut lmeta = alloc<usize>(LIT_COUNT * 2usize) in br
    init_lit_table(lt, lmeta)

    let mut doc_dig = alloc<u64>(n_docs) in br
    let mut doc_frm = alloc<u64>(n_docs) in br
    let mut doc_del = alloc<u64>(n_docs) in br
    let mut doc_rc = alloc<i32>(n_docs) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut o3 = alloc<u64>(3usize) in br
      for d in 0usize..n_docs {
        let ed: usize = base_e + (if d < rem_e { 1usize } else { 0usize })
        let rc: i32 = run_doc_session(d, ed, o3, lt, lmeta)
        doc_rc[d] = rc
        doc_dig[d] = o3[0usize]
        doc_frm[d] = o3[1usize]
        doc_del[d] = o3[2usize]
      }
    } else {
      #tile(64, 64)
      par for d in 0usize..n_docs {
        region pr {
          let mut o3 = alloc<u64>(3usize) in pr
          let ed: usize = base_e + (if d < rem_e { 1usize } else { 0usize })
          let rc: i32 = run_doc_session(d, ed, o3, lt, lmeta)
          doc_rc[d] = rc
          doc_dig[d] = o3[0usize]
          doc_frm[d] = o3[1usize]
          doc_del[d] = o3[2usize]
        }
      }
    }
    let t1: u64 = now_ns()

    let mut batch_dig: u64 = FNV_OFFSET
    let mut tot_frm: u64 = 0u64
    let mut tot_del: u64 = 0u64
    for d in 0usize..n_docs {
      if doc_rc[d] != OK { return doc_rc[d] }
      batch_dig = fnv1a_u64(batch_dig, doc_dig[d])
      tot_frm = tot_frm + doc_frm[d]
      tot_del = tot_del + doc_del[d]
    }
    sum[0usize] = total_edits as u64
    sum[1usize] = n_docs as u64
    sum[2usize] = tot_frm
    sum[3usize] = tot_del
    sum[4usize] = batch_dig
    sum[5usize] = t1 - t0
  }
  OK
}

// ============================================================================
// 10. 28-Case Selftest Suite (Oracle, Chunk Framing, UTF-16, Undo, Delta, Fail-Closed)
// ============================================================================

fn flat_apply_edit(buf: &mut [u8], cur_len: usize, cap: usize, s: usize, e: usize, ins: &[u8], ilen: usize) -> i64 {
  let dlen: usize = e - s
  let new_len: usize = cur_len - dlen + ilen
  if new_len > cap { return -1i64 }
  let tail: usize = cur_len - e
  if ilen > dlen {
    let shift: usize = ilen - dlen
    let mut i: usize = tail
    while i > 0usize {
      i = i - 1usize
      buf[e + shift + i] = buf[e + i]
    }
  } else if ilen < dlen {
    let mut i: usize = 0usize
    while i < tail {
      buf[s + ilen + i] = buf[e + i]
      i = i + 1usize
    }
  }
  copy_u8(buf, s, ins, 0usize, ilen)
  new_len as i64
}

fn run_selftest(color: bool) -> i32 {
  let mut passed: u64 = 0u64
  let mut failed: u64 = 0u64
  let mut dig: u64 = FNV_OFFSET

  region tr {
    let mut lt = alloc<u8>(8192usize) in tr
    let mut lmeta = alloc<usize>(LIT_COUNT * 2usize) in tr
    init_lit_table(lt, lmeta)

    let node_cap: usize = 40000usize
    let text_cap: usize = 524288usize
    let mut rcfg = alloc<u32>(6usize) in tr
    let mut text_buf = alloc<u8>(text_cap) in tr
    let mut rn_left = alloc<u32>(node_cap) in tr
    let mut rn_right = alloc<u32>(node_cap) in tr
    let mut rn_h = alloc<u32>(node_cap) in tr
    let mut rn_off = alloc<u32>(node_cap) in tr
    let mut rn_len = alloc<u32>(node_cap) in tr
    let mut rn_own_lines = alloc<u32>(node_cap) in tr
    let mut rn_own_u16 = alloc<u32>(node_cap) in tr
    let mut rn_sub_bytes = alloc<u32>(node_cap) in tr
    let mut rn_sub_lines = alloc<u32>(node_cap) in tr
    let mut rn_sub_u16 = alloc<u32>(node_cap) in tr

    let mut ucfg = alloc<u32>(4usize) in tr
    let mut undo_rec = alloc<u32>(MAX_UNDO_OPS * 5usize) in tr
    let mut redo_rec = alloc<u32>(MAX_UNDO_OPS * 5usize) in tr
    let mut del_buf = alloc<u8>(131072usize) in tr

    let mut diags = alloc<u32>(MAX_DIAGS * DIAG_STRIDE) in tr
    let mut dcount = alloc<u32>(1usize) in tr

    let mut prev_sem = alloc<u32>(MAX_SEM_TOKENS) in tr
    let mut cur_sem = alloc<u32>(MAX_SEM_TOKENS) in tr
    let mut delta_data = alloc<u32>(MAX_SEM_TOKENS) in tr
    let mut recon_sem = alloc<u32>(MAX_SEM_TOKENS) in tr

    let mut fstate = alloc<usize>(4usize) in tr
    let mut hdr_buf = alloc<u8>(MAX_HEADER_BYTES) in tr
    let mut body_buf = alloc<u8>(65536usize) in tr
    let mut resp_out = alloc<u8>(65536usize) in tr
    let mut resp_len = alloc<usize>(1usize) in tr
    let mut mat_buf = alloc<u8>(65536usize) in tr
    let mut tmp_str = alloc<u8>(65536usize) in tr
    let mut frame_buf = alloc<u8>(65536usize) in tr
    let mut json_tmp = alloc<u8>(32768usize) in tr
    let mut doc_uri = alloc<u8>(128usize) in tr
    let mut doc_uri_len = alloc<usize>(1usize) in tr
    let mut sstate = alloc<u64>(8usize) in tr
    let mut scr_u8 = alloc<u8>(1024usize) in tr
    let mut scr_sz = alloc<usize>(16usize) in tr
    let mut scr_u64 = alloc<u64>(4usize) in tr
    let mut scr_u32 = alloc<u32>(16usize) in tr

    // --- Cases 1-3: Chunk-split Content-Length framing at 1B, 3B, 7B boundaries ---
    let mut csz_arr = alloc<usize>(3usize) in tr
    csz_arr[0usize] = 1usize
    csz_arr[1usize] = 3usize
    csz_arr[2usize] = 7usize
    for ci in 0usize..3usize {
      rope_init(rcfg, node_cap as u32, text_cap as u32, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
      undo_init(ucfg, 131072u32)
      framer_init(fstate)
      for si in 0usize..8usize { sstate[si] = 0u64 }
      dcount[0usize] = 0u32
      let wp: usize = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"initialize\",\"params\":{}}")
      let fl: i64 = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
      if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
      let rc: i32 = stream_one_frame(frame_buf, fl as usize, csz_arr[ci], fstate, hdr_buf, body_buf, resp_out, resp_len,
                                     sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                     rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                     ucfg, undo_rec, redo_rec, del_buf, false,
                                     diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
      if rc == OK && resp_len[0usize] > 40usize {
        passed = passed + 1u64
        dig = fnv1a_bytes(dig, resp_out, 0usize, resp_len[0usize])
      } else {
        failed = failed + 1u64
      }
    }

    // --- Case 4: 10,000-edit Rope vs Flat-String Oracle + AVL Balance Invariant ---
    rope_init(rcfg, node_cap as u32, text_cap as u32, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let mut flat = alloc<u8>(32768usize) in tr
    let mut flat_len: usize = 0usize
    let mut rng = alloc<u64>(1usize) in tr
    rng[0usize] = 12345678901234567u64
    let mut snip = alloc<u8>(64usize) in tr
    let mut oracle_ok: bool = true

    for step in 0usize..10000usize {
      let rv: u64 = rng_next(rng)
      let mut s_pos: usize = if flat_len > 0usize { (rv as usize) % (flat_len + 1usize) } else { 0usize }
      // Snap to UTF-8 char boundary
      while s_pos < flat_len && (flat[s_pos] & 192u8) == 128u8 { s_pos = s_pos + 1usize }
      let mut e_pos: usize = s_pos
      let mut ilen: usize = 0usize
      if flat_len > 3000usize || ((rv >> 8u64) & 3u64) == 0u64 {
        let mut dmax: usize = ((rv >> 16u64) as usize) % 24usize
        if s_pos + dmax > flat_len { dmax = flat_len - s_pos }
        e_pos = s_pos + dmax
        while e_pos < flat_len && (flat[e_pos] & 192u8) == 128u8 { e_pos = e_pos + 1usize }
      }
      if flat_len < 3000usize && ((rv >> 10u64) & 3u64) != 0u64 {
        ilen = fill_snippet((rv >> 24u64) as usize, snip, lt, lmeta)
      }
      let nflen: i64 = flat_apply_edit(flat, flat_len, 32768usize, s_pos, e_pos, snip, ilen)
      if nflen < 0i64 { oracle_ok = false; break }
      flat_len = nflen as usize
      if e_pos > s_pos {
        let drc: i32 = rope_delete_bytes(s_pos as u32, e_pos as u32, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
        if drc != OK { oracle_ok = false; break }
      }
      if ilen > 0usize {
        let irc: i32 = rope_insert_bytes(s_pos as u32, snip, 0usize, ilen, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
        if irc != OK { oracle_ok = false; break }
      }
      if ((step + 1usize) % 1000usize) == 0usize {
        if !rope_check_avl(rcfg[0usize], rn_left, rn_right, rn_h, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16) {
          oracle_ok = false; break
        }
        let mlen: i64 = rope_slice(0u32, rn_sub_bytes[rcfg[0usize] as usize], mat_buf, 0usize, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
        if mlen != (flat_len as i64) || !bytes_eq(mat_buf, 0usize, flat, 0usize, flat_len) {
          oracle_ok = false; break
        }
      }
    }
    if oracle_ok && rn_h[rcfg[0usize] as usize] <= 24u32 {
      passed = passed + 1u64
      dig = fnv1a_bytes(dig, flat, 0usize, flat_len)
    } else {
      failed = failed + 1u64
    }

    // --- Cases 5-7: Exact UTF-16 LSP positions with BMP + 4-byte emoji surrogate pairs ---
    // Line 0: "a" + U+1F600 (4B UTF-8, 2 UTF-16) + U+2192 (3B UTF-8, 1 UTF-16) + "z\n"
    // UTF-16 cols on line 0: 'a'=0, emoji=1..3, arrow=3, 'z'=4, end=5
    // Byte offsets on line 0: 'a'=0, emoji=1..5, arrow=5..8, 'z'=8, '\n'=9
    // Line 1: "hi" (byte 10..12)
    rope_init(rcfg, node_cap as u32, text_cap as u32, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let mut ubuf = alloc<u8>(32usize) in tr
    ubuf[0usize] = 97u8 // 'a'
    ubuf[1usize] = 240u8; ubuf[2usize] = 159u8; ubuf[3usize] = 152u8; ubuf[4usize] = 128u8 // U+1F600
    ubuf[5usize] = 226u8; ubuf[6usize] = 134u8; ubuf[7usize] = 146u8 // U+2192
    ubuf[8usize] = 122u8 // 'z'
    ubuf[9usize] = 10u8  // '\n'
    ubuf[10usize] = 104u8; ubuf[11usize] = 105u8 // "hi"
    let _ui: i32 = rope_insert_bytes(0u32, ubuf, 0usize, 12usize, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)

    // Case 5: lsp_pos_to_offset for emoji/BMP/line1
    let o_a: i64 = rope_lsp_pos_to_offset(0u32, 0u32, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let o_em: i64 = rope_lsp_pos_to_offset(0u32, 1u32, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let o_arr: i64 = rope_lsp_pos_to_offset(0u32, 3u32, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let o_z: i64 = rope_lsp_pos_to_offset(0u32, 4u32, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let o_l1: i64 = rope_lsp_pos_to_offset(1u32, 2u32, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if o_a == 0i64 && o_em == 1i64 && o_arr == 5i64 && o_z == 8i64 && o_l1 == 12i64 {
      passed = passed + 1u64
      dig = fnv1a_u64(dig, 501u64)
    } else {
      failed = failed + 1u64
    }

    // Case 6: offset_to_lsp_pos roundtrip
    let mut lp2 = alloc<u32>(2usize) in tr
    let r_arr: i32 = rope_offset_to_lsp_pos(5u32, lp2, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let r_z_ok: bool = (r_arr == OK && lp2[0usize] == 0u32 && lp2[1usize] == 3u32)
    let r_hi: i32 = rope_offset_to_lsp_pos(11u32, lp2, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if r_z_ok && r_hi == OK && lp2[0usize] == 1u32 && lp2[1usize] == 1u32 {
      passed = passed + 1u64
      dig = fnv1a_u64(dig, 601u64)
    } else {
      failed = failed + 1u64
    }

    // Case 7: Reject mid-surrogate UTF-16 col (col=2 inside emoji) & mid-UTF-8 byte offset (byte=2)
    let o_mid_sur: i64 = rope_lsp_pos_to_offset(0u32, 2u32, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    let r_mid_u8: i32 = rope_offset_to_lsp_pos(2u32, lp2, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    if o_mid_sur == (ERR_UTF16_POS as i64) && r_mid_u8 == ERR_UTF8 {
      passed = passed + 1u64
      dig = fnv1a_u64(dig, 701u64)
    } else {
      failed = failed + 1u64
    }

    // --- Cases 8-9: Undo / Redo exact snapshot stack ---
    rope_init(rcfg, node_cap as u32, text_cap as u32, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    undo_init(ucfg, 131072u32)
    let mut s0 = alloc<u8>(64usize) in tr
    let l0: usize = copy_str(s0, 0usize, "hello world")
    let _e0: i32 = rope_apply_edit_with_undo(0u32, 0u32, s0, 0usize, l0, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16, ucfg, undo_rec, redo_rec, del_buf, true)
    let l1: usize = copy_str(s0, 0usize, "phase")
    let _e1: i32 = rope_apply_edit_with_undo(6u32, 11u32, s0, 0usize, l1, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16, ucfg, undo_rec, redo_rec, del_buf, true)
    let l2: usize = copy_str(s0, 0usize, "!")
    let _e2: i32 = rope_apply_edit_with_undo(11u32, 11u32, s0, 0usize, l2, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16, ucfg, undo_rec, redo_rec, del_buf, true)

    // Undo twice -> "hello world"
    let _u1: i32 = rope_undo(rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16, ucfg, undo_rec, redo_rec, del_buf)
    let _u2: i32 = rope_undo(rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16, ucfg, undo_rec, redo_rec, del_buf)
    let m_u: i64 = rope_slice(0u32, rn_sub_bytes[rcfg[0usize] as usize], mat_buf, 0usize, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
    if m_u == 11i64 && bytes_eq_str(mat_buf, 0usize, 11usize, "hello world") {
      passed = passed + 1u64
      dig = fnv1a_bytes(dig, mat_buf, 0usize, 11usize)
    } else {
      failed = failed + 1u64
    }

    // Redo twice -> "hello phase!"
    let _r1: i32 = rope_redo(rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16, ucfg, undo_rec, redo_rec, del_buf)
    let _r2: i32 = rope_redo(rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16, ucfg, undo_rec, redo_rec, del_buf)
    let m_r: i64 = rope_slice(0u32, rn_sub_bytes[rcfg[0usize] as usize], mat_buf, 0usize, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
    if m_r == 12i64 && bytes_eq_str(mat_buf, 0usize, 12usize, "hello phase!") {
      passed = passed + 1u64
      dig = fnv1a_bytes(dig, mat_buf, 0usize, 12usize)
    } else {
      failed = failed + 1u64
    }

    // --- Cases 10-11: Semantic-token full + minimal delta exact reconstruction ---
    let p_len: usize = copy_str(mat_buf, 0usize, "fn foo(x: u32) -> u32 {\n  let y: u32 = x + 1u32\n  return y\n}\n")
    if p_len > mat_buf.len() { return ERR_CAPACITY }
    let n_p: i64 = compute_semantic_tokens(mat_buf, p_len, prev_sem, MAX_SEM_TOKENS, lt, lmeta)
    let c_len: usize = copy_str(mat_buf, 0usize, "fn foo(x: u32) -> u32 {\n  let z: u32 = x + 99u32\n  return z\n}\n")
    if c_len > mat_buf.len() { return ERR_CAPACITY }
    let n_c: i64 = compute_semantic_tokens(mat_buf, c_len, cur_sem, MAX_SEM_TOKENS, lt, lmeta)
    let mut dmeta = alloc<u32>(4usize) in tr
    let drc: i32 = compute_semantic_delta(prev_sem, n_p as usize, cur_sem, n_c as usize, dmeta, delta_data)
    let rlen: i64 = apply_semantic_delta(prev_sem, n_p as usize, dmeta, delta_data, recon_sem)
    let mut sem_eq: bool = (drc == OK && rlen == n_c && dmeta[0usize] == 1u32 && dmeta[3usize] < (n_c as u32))
    if sem_eq {
      for si in 0usize..(n_c as usize) {
        if recon_sem[si] != cur_sem[si] { sem_eq = false }
      }
    }
    if sem_eq {
      passed = passed + 1u64
      dig = fnv1a_u32(dig, dmeta[1usize])
      dig = fnv1a_u32(dig, dmeta[2usize])
      dig = fnv1a_u32(dig, dmeta[3usize])
    } else {
      failed = failed + 1u64
    }

    // Case 11: Unchanged document produces empty semantic delta (meta[0] == 0)
    let drc2: i32 = compute_semantic_delta(recon_sem, n_c as usize, cur_sem, n_c as usize, dmeta, delta_data)
    if drc2 == OK && dmeta[0usize] == 0u32 {
      passed = passed + 1u64
      dig = fnv1a_u64(dig, 1101u64)
    } else {
      failed = failed + 1u64
    }

    // --- Cases 12-13: Diagnostic span mapper (before/after/expand/cover-drop/partial) ---
    dcount[0usize] = 0u32
    let _d0: i32 = diag_add(diags, dcount, 0u32, 5u32, 1u32)   // before edit -> [0,5)
    let _d1: i32 = diag_add(diags, dcount, 10u32, 20u32, 2u32) // inside edit -> [10,24)
    let _d2: i32 = diag_add(diags, dcount, 12u32, 15u32, 3u32) // covered by edit -> dropped
    let _d3: i32 = diag_add(diags, dcount, 30u32, 35u32, 4u32) // after edit -> [34,39)
    diag_adjust_edit(diags, dcount[0usize], 11u32, 16u32, 9u32) // del 5, ins 9 => delta +4
    if diags[0usize] == 0u32 && diags[1usize] == 5u32 && diags[3usize] == 1u32 &&
       diags[4usize] == 10u32 && diags[5usize] == 24u32 && diags[7usize] == 1u32 &&
       diags[11usize] == 0u32 &&
       diags[12usize] == 34u32 && diags[13usize] == 39u32 && diags[15usize] == 1u32 {
      passed = passed + 1u64
      dig = fnv1a_u64(dig, diag_digest(diags, dcount[0usize]))
    } else {
      failed = failed + 1u64
    }

    // Case 13: Partial right/left overlap clamping
    dcount[0usize] = 0u32
    let _d4: i32 = diag_add(diags, dcount, 5u32, 15u32, 5u32)  // right overlap [10..20) ins 2 -> [5,10)
    let _d5: i32 = diag_add(diags, dcount, 18u32, 25u32, 6u32) // left overlap [10..20) ins 2 -> [12,17)
    diag_adjust_edit(diags, dcount[0usize], 10u32, 20u32, 2u32)
    if diags[0usize] == 5u32 && diags[1usize] == 10u32 && diags[3usize] == 1u32 &&
       diags[4usize] == 12u32 && diags[5usize] == 17u32 && diags[7usize] == 1u32 {
      passed = passed + 1u64
      dig = fnv1a_u64(dig, diag_digest(diags, dcount[0usize]))
    } else {
      failed = failed + 1u64
    }

    // --- Cases 14-16: Full LSP session (didOpen -> didChange w/ \uD83D\uDE80 escape -> hover -> semDelta -> shutdown -> exit) ---
    rope_init(rcfg, node_cap as u32, text_cap as u32, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)
    undo_init(ucfg, 131072u32)
    framer_init(fstate)
    for si in 0usize..8usize { sstate[si] = 0u64 }
    dcount[0usize] = 0u32

    let mut wp: usize = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{\"textDocument\":{\"uri\":\"file:///t.ph\",\"version\":1,\"text\":\"fn alpha() {\\n  // \\uD83D\\uDE80 hi\\n}\\n\"}}}")
    let mut fl: i64 = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc_open: i32 = stream_one_frame(frame_buf, fl as usize, 5usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                        sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                        rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                        ucfg, undo_rec, redo_rec, del_buf, true,
                                        diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    // Hover on "alpha" at line 0, col 4
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"textDocument/hover\",\"params\":{\"position\":{\"line\":0,\"character\":4}}}")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc_hov: i32 = stream_one_frame(frame_buf, fl as usize, 5usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                       sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                       rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                       ucfg, undo_rec, redo_rec, del_buf, true,
                                       diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc_open == OK && rc_hov == OK && resp_len[0usize] > 20usize {
      passed = passed + 1u64
      dig = fnv1a_bytes(dig, resp_out, 0usize, resp_len[0usize])
    } else {
      failed = failed + 1u64
    }

    // Case 15: didChange after emoji on line 1 (col 7 = "h" of "hi": "// " = 3, emoji = 2, " " = 1 => col 6 is 'h')
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{\"textDocument\":{\"uri\":\"file:///t.ph\",\"version\":2},\"contentChanges\":[{\"range\":{\"start\":{\"line\":1,\"character\":8},\"end\":{\"line\":1,\"character\":10}},\"text\":\"OK\"}]}}")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc_chg: i32 = stream_one_frame(frame_buf, fl as usize, 3usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                       sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                       rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                       ucfg, undo_rec, redo_rec, del_buf, true,
                                       diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    let ml_chg: i64 = rope_slice(0u32, rn_sub_bytes[rcfg[0usize] as usize], mat_buf, 0usize, rcfg, text_buf, rn_left, rn_right, rn_off, rn_len, rn_sub_bytes)
    if rc_chg == OK && ml_chg > 20i64 {
      passed = passed + 1u64
      dig = fnv1a_bytes(dig, mat_buf, 0usize, ml_chg as usize)
    } else {
      failed = failed + 1u64
    }

    // Case 16: exit BEFORE shutdown fails closed (ERR_SHUTDOWN_ORDER), then shutdown + exit succeeds
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"method\":\"exit\"}")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc_ex_early: i32 = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                            sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                            rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                            ucfg, undo_rec, redo_rec, del_buf, false,
                                            diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"shutdown\"}")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc_sd: i32 = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                      sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                      rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                      ucfg, undo_rec, redo_rec, del_buf, false,
                                      diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"method\":\"exit\"}")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc_ex_ok: i32 = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                         sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                         rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                         ucfg, undo_rec, redo_rec, del_buf, false,
                                         diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc_ex_early == ERR_SHUTDOWN_ORDER && rc_sd == OK && rc_ex_ok == OK && sstate[3usize] == 1u64 {
      passed = passed + 1u64
      dig = fnv1a_u64(dig, 1601u64)
    } else {
      failed = failed + 1u64
    }

    // --- Cases 17-28: Fail-Closed Safety Matrix ---
    let mut cons = alloc<usize>(1usize) in tr

    // Case 17: Missing Content-Length header -> ERR_FRAMING
    framer_init(fstate)
    let b17: usize = copy_str(frame_buf, 0usize, "Content-Type: application/json\r\n\r\n{}")
    if b17 > frame_buf.len() { return ERR_CAPACITY }
    let rc17: i32 = framer_feed(frame_buf, 0usize, b17, cons, fstate, hdr_buf, body_buf, lt, lmeta)
    if rc17 == ERR_FRAMING { passed = passed + 1u64; dig = fnv1a_u64(dig, 1701u64) } else { failed = failed + 1u64 }

    // Case 18: Malformed non-numeric Content-Length -> ERR_FRAMING
    framer_init(fstate)
    let b18: usize = copy_str(frame_buf, 0usize, "Content-Length: abc\r\n\r\n{}")
    if b18 > frame_buf.len() { return ERR_CAPACITY }
    let rc18: i32 = framer_feed(frame_buf, 0usize, b18, cons, fstate, hdr_buf, body_buf, lt, lmeta)
    if rc18 == ERR_FRAMING { passed = passed + 1u64; dig = fnv1a_u64(dig, 1801u64) } else { failed = failed + 1u64 }

    // Case 19: Oversized frame bomb (99999999 bytes) -> ERR_FRAME_TOO_LARGE
    framer_init(fstate)
    let b19: usize = copy_str(frame_buf, 0usize, "Content-Length: 99999999\r\n\r\n")
    if b19 > frame_buf.len() { return ERR_CAPACITY }
    let rc19: i32 = framer_feed(frame_buf, 0usize, b19, cons, fstate, hdr_buf, body_buf, lt, lmeta)
    if rc19 == ERR_FRAME_TOO_LARGE { passed = passed + 1u64; dig = fnv1a_u64(dig, 1901u64) } else { failed = failed + 1u64 }

    // Case 20: Truncated frame body -> stream_one_frame returns ERR_TRUNCATED
    framer_init(fstate)
    let b20: usize = copy_str(frame_buf, 0usize, "Content-Length: 50\r\n\r\n{\"jsonrpc\":\"2.0\"")
    if b20 > frame_buf.len() { return ERR_CAPACITY }
    let rc20: i32 = stream_one_frame(frame_buf, b20, b20, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                     sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                     rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                     ucfg, undo_rec, redo_rec, del_buf, false,
                                     diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc20 == ERR_TRUNCATED { passed = passed + 1u64; dig = fnv1a_u64(dig, 2001u64) } else { failed = failed + 1u64 }

    // Case 21: Truncated JSON payload -> ERR_TRUNCATED or ERR_JSON
    framer_init(fstate)
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc21: i32 = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                     sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                     rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                     ucfg, undo_rec, redo_rec, del_buf, false,
                                     diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc21 == ERR_TRUNCATED || rc21 == ERR_JSON { passed = passed + 1u64; dig = fnv1a_u64(dig, 2101u64) } else { failed = failed + 1u64 }

    // Case 22: Unknown JSON-RPC version ("1.0") -> ERR_RPC_VERSION
    framer_init(fstate)
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc22: i32 = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                     sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                     rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                     ucfg, undo_rec, redo_rec, del_buf, false,
                                     diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc22 == ERR_RPC_VERSION { passed = passed + 1u64; dig = fnv1a_u64(dig, 2201u64) } else { failed = failed + 1u64 }

    // Case 23: NUL byte in stream -> ERR_NUL_BYTE
    framer_init(fstate)
    let b23: usize = copy_str(frame_buf, 0usize, "Content-Length: 4\r\n\r\n{a}\n")
    frame_buf[b23 - 2usize] = 0u8
    if b23 > frame_buf.len() { return ERR_CAPACITY }
    let rc23: i32 = framer_feed(frame_buf, 0usize, b23, cons, fstate, hdr_buf, body_buf, lt, lmeta)
    if rc23 == ERR_NUL_BYTE { passed = passed + 1u64; dig = fnv1a_u64(dig, 2301u64) } else { failed = failed + 1u64 }

    // Case 24: Invalid UTF-8 sequence -> ERR_UTF8
    let mut bad_u8 = alloc<u8>(4usize) in tr
    bad_u8[0usize] = 255u8; bad_u8[1usize] = 254u8
    if validate_utf8_no_nul(bad_u8, 0usize, 2usize) == ERR_UTF8 {
      passed = passed + 1u64; dig = fnv1a_u64(dig, 2401u64)
    } else { failed = failed + 1u64 }

    // Case 25: OOB edit range (line 999) -> ERR_RANGE_OOB
    framer_init(fstate)
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{\"textDocument\":{\"uri\":\"file:///t.ph\",\"version\":3},\"contentChanges\":[{\"range\":{\"start\":{\"line\":999,\"character\":0},\"end\":{\"line\":999,\"character\":1}},\"text\":\"x\"}]}}")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc25: i32 = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                     sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                     rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                     ucfg, undo_rec, redo_rec, del_buf, false,
                                     diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc25 == ERR_RANGE_OOB { passed = passed + 1u64; dig = fnv1a_u64(dig, 2501u64) } else { failed = failed + 1u64 }

    // Case 26: Inverted edit range (start > end) -> ERR_RANGE_INVERTED
    framer_init(fstate)
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{\"textDocument\":{\"uri\":\"file:///t.ph\",\"version\":4},\"contentChanges\":[{\"range\":{\"start\":{\"line\":1,\"character\":5},\"end\":{\"line\":1,\"character\":2}},\"text\":\"x\"}]}}")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc26: i32 = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                     sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                     rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                     ucfg, undo_rec, redo_rec, del_buf, false,
                                     diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc26 == ERR_RANGE_INVERTED { passed = passed + 1u64; dig = fnv1a_u64(dig, 2601u64) } else { failed = failed + 1u64 }

    // Case 27: OOB UTF-16 column on valid line -> ERR_UTF16_POS
    framer_init(fstate)
    wp = copy_str(json_tmp, 0usize, "{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{\"textDocument\":{\"uri\":\"file:///t.ph\",\"version\":5},\"contentChanges\":[{\"range\":{\"start\":{\"line\":0,\"character\":0},\"end\":{\"line\":0,\"character\":999}},\"text\":\"x\"}]}}")
    fl = lsp_frame_write(json_tmp, wp, frame_buf, 0usize, lt, lmeta)
    if (fl as usize) > frame_buf.len() { return ERR_CAPACITY }
    let rc27: i32 = stream_one_frame(frame_buf, fl as usize, fl as usize, fstate, hdr_buf, body_buf, resp_out, resp_len,
                                     sstate, doc_uri, doc_uri_len, rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                     rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                     ucfg, undo_rec, redo_rec, del_buf, false,
                                     diags, dcount, prev_sem, cur_sem, delta_data, recon_sem, mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
    if rc27 == ERR_UTF16_POS { passed = passed + 1u64; dig = fnv1a_u64(dig, 2701u64) } else { failed = failed + 1u64 }

    // Case 28: Unpaired UTF-16 surrogate in JSON escape -> ERR_UTF8
    let mut j_bad = alloc<u8>(32usize) in tr
    let jbl: usize = copy_str(j_bad, 0usize, "\"\\uD83D\"")
    let mut eo28 = alloc<usize>(2usize) in tr
    if jbl > j_bad.len() { return ERR_CAPACITY }
    let rc28: i32 = json_parse_string(j_bad, jbl, 0usize, tmp_str, 0usize, eo28)
    if rc28 == ERR_UTF8 { passed = passed + 1u64; dig = fnv1a_u64(dig, 2801u64) } else { failed = failed + 1u64 }
  }

  if failed != 0u64 {
    stderr_str("phase_lsp: selftest failed\n")
    return 1i32
  }
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("SELFTEST PASS")
  stdout_esc(color, "[0m")
  stdout_str(" passed="); stdout_u64(passed)
  stdout_str(" failed="); stdout_u64(failed)
  stdout_str(" digest="); stdout_hex_u64(dig)
  stdout_str("\n")
  0i32
}

// ============================================================================
// 11. File Session Runner & CLI Entry Point
// ============================================================================

fn run_lsp_file(path_z: &[u8], color: bool) -> i32 {
  let fsz_i: i64 = file_size_of(path_z)
  if fsz_i < 0i64 {
    stderr_str("phase_lsp: cannot open file: ERR_IO\n")
    return 1i32
  }
  let fsz: usize = fsz_i as usize
  if fsz == 0usize {
    stderr_str("phase_lsp: empty LSP stream: ERR_TRUNCATED\n")
    return 1i32
  }
  if fsz > 16777216usize {
    stderr_str("phase_lsp: file exceeds 16 MiB cap: ERR_CAPACITY\n")
    return 1i32
  }

  region fr {
    let mut lt = alloc<u8>(8192usize) in fr
    let mut lmeta = alloc<usize>(LIT_COUNT * 2usize) in fr
    init_lit_table(lt, lmeta)

    let mut in_buf = alloc<u8>(fsz) in fr
    if read_file_exact(path_z, in_buf, fsz) < 0i64 {
      stderr_str("phase_lsp: read failed: ERR_IO\n")
      return 1i32
    }
    let node_cap: usize = 65536usize
    let text_cap: usize = 4194304usize
    let mut rcfg = alloc<u32>(6usize) in fr
    let mut text_buf = alloc<u8>(text_cap) in fr
    let mut rn_left = alloc<u32>(node_cap) in fr
    let mut rn_right = alloc<u32>(node_cap) in fr
    let mut rn_h = alloc<u32>(node_cap) in fr
    let mut rn_off = alloc<u32>(node_cap) in fr
    let mut rn_len = alloc<u32>(node_cap) in fr
    let mut rn_own_lines = alloc<u32>(node_cap) in fr
    let mut rn_own_u16 = alloc<u32>(node_cap) in fr
    let mut rn_sub_bytes = alloc<u32>(node_cap) in fr
    let mut rn_sub_lines = alloc<u32>(node_cap) in fr
    let mut rn_sub_u16 = alloc<u32>(node_cap) in fr
    rope_init(rcfg, node_cap as u32, text_cap as u32, rn_left, rn_right, rn_h, rn_off, rn_len, rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16)

    let mut ucfg = alloc<u32>(4usize) in fr
    let mut undo_rec = alloc<u32>(MAX_UNDO_OPS * 5usize) in fr
    let mut redo_rec = alloc<u32>(MAX_UNDO_OPS * 5usize) in fr
    let mut del_buf = alloc<u8>(262144usize) in fr
    undo_init(ucfg, 262144u32)

    let mut diags = alloc<u32>(MAX_DIAGS * DIAG_STRIDE) in fr
    let mut dcount = alloc<u32>(1usize) in fr
    dcount[0usize] = 0u32

    let mut prev_sem = alloc<u32>(MAX_SEM_TOKENS) in fr
    let mut cur_sem = alloc<u32>(MAX_SEM_TOKENS) in fr
    let mut delta_data = alloc<u32>(MAX_SEM_TOKENS) in fr
    let mut recon_sem = alloc<u32>(MAX_SEM_TOKENS) in fr

    let mut fstate = alloc<usize>(4usize) in fr
    framer_init(fstate)
    let mut hdr_buf = alloc<u8>(MAX_HEADER_BYTES) in fr
    let mut body_buf = alloc<u8>(MAX_FRAME_BYTES) in fr
    let mut resp_out = alloc<u8>(262144usize) in fr
    let mut resp_len = alloc<usize>(1usize) in fr
    let mut mat_buf = alloc<u8>(262144usize) in fr
    let mut tmp_str = alloc<u8>(262144usize) in fr
    let mut doc_uri = alloc<u8>(256usize) in fr
    let mut doc_uri_len = alloc<usize>(1usize) in fr
    let mut sstate = alloc<u64>(8usize) in fr
    for si in 0usize..8usize { sstate[si] = 0u64 }
    let mut scr_u8 = alloc<u8>(1024usize) in fr
    let mut scr_sz = alloc<usize>(16usize) in fr
    let mut scr_u64 = alloc<u64>(4usize) in fr
    let mut scr_u32 = alloc<u32>(16usize) in fr

    let mut p: usize = 0usize
    let mut cons = alloc<usize>(1usize) in fr
    let mut digest: u64 = FNV_OFFSET
    while p < fsz {
      let rem_in: usize = fsz - p
      if p + rem_in > in_buf.len() { return ERR_CAPACITY }
      let frc: i32 = framer_feed(in_buf, p, rem_in, cons, fstate, hdr_buf, body_buf, lt, lmeta)
      if frc < 0i32 {
        stderr_str("phase_lsp: stream error: ")
        stderr_str(err_name(frc))
        stderr_str("\n")
        return 1i32
      }
      p = p + cons[0usize]
      if frc == 1i32 {
        let bl: usize = fstate[2usize]
        if bl > body_buf.len() { return ERR_FRAME_TOO_LARGE }
        let drc: i32 = lsp_dispatch_message(body_buf, bl, resp_out, resp_len,
                                            sstate, doc_uri, doc_uri_len,
                                            rcfg, text_buf, rn_left, rn_right, rn_h, rn_off, rn_len,
                                            rn_own_lines, rn_own_u16, rn_sub_bytes, rn_sub_lines, rn_sub_u16,
                                            ucfg, undo_rec, redo_rec, del_buf, true,
                                            diags, dcount, prev_sem, cur_sem, delta_data, recon_sem,
                                            mat_buf, tmp_str, scr_u8, scr_sz, scr_u64, scr_u32, lt, lmeta)
        if drc != OK {
          stderr_str("phase_lsp: dispatch error: ")
          stderr_str(err_name(drc))
          stderr_str("\n")
          return 1i32
        }
        if resp_len[0usize] > 0usize {
          digest = fnv1a_bytes(digest, resp_out, 0usize, resp_len[0usize])
        }
      }
    }
    if fstate[0usize] != 0usize || fstate[1usize] != 0usize {
      stderr_str("phase_lsp: trailing incomplete frame: ERR_TRUNCATED\n")
      return 1i32
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("LSP OK")
    stdout_esc(color, "[0m")
    stdout_str(" frames="); stdout_u64(sstate[6usize])
    stdout_str(" deltas="); stdout_u64(sstate[7usize])
    stdout_str(" bytes="); stdout_u64(rn_sub_bytes[rcfg[0usize] as usize] as u64)
    stdout_str(" lines="); stdout_u64(rn_sub_lines[rcfg[0usize] as usize] as u64)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
  }
  0i32
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_lsp"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase LSP 3.17 Framing Engine + Balanced AVL Rope Text Buffer\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_lsp selftest [--no-color]\n")
  stdout_str("  phase_lsp bench [--edits 211200] [--docs 64] [--jobs 1] [--no-color]\n")
  stdout_str("  phase_lsp run <session.lsp> [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize

    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut n_edits: usize = 211200usize
    let mut n_docs: usize = 64usize
    let mut jobs: usize = 1usize

    let mut ai: usize = 1usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--edits") {
        if ai + 1usize >= argc { stderr_str("phase_lsp: --edits requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 1i64 || v > 5000000i64 { stderr_str("phase_lsp: invalid --edits\n"); return 2i32 }
        n_edits = v as usize
      } else if arg_eq(tmp, n, "--docs") {
        if ai + 1usize >= argc { stderr_str("phase_lsp: --docs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 1i64 || v > 256i64 { stderr_str("phase_lsp: invalid --docs\n"); return 2i32 }
        n_docs = v as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_lsp: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 1i64 || v > 64i64 { stderr_str("phase_lsp: invalid --jobs\n"); return 2i32 }
        jobs = v as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_lsp: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        let cl: usize = if n > 63usize { 63usize } else { n }
        copy_u8(cmd, 0usize, tmp, 0usize, cl)
        cmd_len = cl
      } else if pos1_len == 0usize {
        let pl: usize = if n > 4095usize { 4095usize } else { n }
        copy_u8(pos1, 0usize, tmp, 0usize, pl)
        pos1[pl] = 0u8
        pos1_len = pl
      } else {
        stderr_str("phase_lsp: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      let mut sum = alloc<u64>(6usize) in mr
      let rc: i32 = run_bench_batch(n_edits, n_docs, jobs, sum)
      if rc != OK {
        stderr_str("phase_lsp: bench failed: ")
        stderr_str(err_name(rc))
        stderr_str("\n")
        return 1i32
      }
      let ns: u64 = sum[5usize]
      let eps: u64 = if ns > 0u64 { (sum[0usize] * 1000000000u64) / ns } else { 0u64 }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("BENCH OK")
      stdout_esc(color, "[0m")
      stdout_str(" edits="); stdout_u64(sum[0usize])
      stdout_str(" docs="); stdout_u64(sum[1usize])
      stdout_str(" jobs="); stdout_u64(jobs as u64)
      stdout_str(" frames="); stdout_u64(sum[2usize])
      stdout_str(" deltas="); stdout_u64(sum[3usize])
      stdout_str(" inner_ms="); stdout_fixed2(ns / 10000u64)
      stdout_str(" edits_s="); stdout_u64(eps)
      stdout_str(" digest="); stdout_hex_u64(sum[4usize])
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "run") {
      if pos1_len == 0usize {
        stderr_str("phase_lsp: run requires <session.lsp>\n")
        return 2i32
      }
      return run_lsp_file(pos1, color)
    }

    stderr_str("phase_lsp: unknown command\n")
    2i32
  }
}
