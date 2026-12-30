// phase_ast.ph - Pure-Phase Zero-Unsafe Multi-Language Source Lexer,
// Structural AST/Symbol Extractor, Cross-File Call-Graph Builder,
// and McCabe Cyclomatic Complexity Analyzer for AI Agents.
//
// Languages:
//   0 = Phase  (.ph)
//   1 = Rust   (.rs)
//   2 = C/C++  (.c, .h, .cpp, .hpp)
//   3 = Python (.py)
//   4 = JS/TS  (.js, .ts)
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.

use std::dir::{dir_open, dir_next_entry, dir_close};
use std::env::env_is_nonempty;
use std::fs::{open_ro, lseek_fd, read_fd_range, close_fd, seek_set, seek_end};

fn cstr_prefix_len(buf: &[u8]) -> usize {
  let mut n: usize = 0usize
  while n < buf.len() && buf[n] != 0u8 {
    n = n + 1usize
  }
  n
}

// ============================================================================
// Constants
// ============================================================================

const LANG_PHASE: u8 = 0u8
const LANG_RUST: u8 = 1u8
const LANG_CPP: u8 = 2u8
const LANG_PYTHON: u8 = 3u8
const LANG_JS: u8 = 4u8
const LANG_NONE: u8 = 255u8

const SYM_FN: u8 = 0u8
const SYM_STRUCT: u8 = 1u8
const SYM_CLASS: u8 = 2u8
const SYM_TRAIT: u8 = 3u8
const SYM_IMPL: u8 = 4u8

const TOK_EOF: u8 = 0u8
const TOK_IDENT: u8 = 1u8
const TOK_STR: u8 = 2u8
const TOK_LBRACE: u8 = 3u8
const TOK_RBRACE: u8 = 4u8
const TOK_LPAREN: u8 = 5u8
const TOK_RPAREN: u8 = 6u8
const TOK_SEMI: u8 = 7u8
const TOK_COLON: u8 = 8u8
const TOK_ANDAND: u8 = 9u8
const TOK_OROR: u8 = 10u8
const TOK_QMARK: u8 = 11u8
const TOK_HASH: u8 = 12u8
const TOK_LT: u8 = 13u8
const TOK_GT: u8 = 14u8
const TOK_ARROW: u8 = 15u8
const TOK_COLON2: u8 = 16u8
const TOK_OTHER: u8 = 17u8

const MAX_AMBIGUOUS_DEFS: u32 = 8u32
const NONE_U32: u32 = 4294967295u32

// Precomputed FNV-1a 64-bit keyword hashes (100% pure inside par for)
const KW_IF: u64 = 628023482707099174u64
const KW_ELIF: u64 = 9153970177108736995u64
const KW_ELSE: u64 = 9163537027783908656u64
const KW_FOR: u64 = 15902905282948881040u64
const KW_WHILE: u64 = 14882043299657492846u64
const KW_CASE: u64 = 13068990443679199185u64
const KW_SWITCH: u64 = 11936925801837197745u64
const KW_MATCH: u64 = 14105242855728223222u64
const KW_CATCH: u64 = 13957468038051399532u64
const KW_EXCEPT: u64 = 7962741442650003760u64
const KW_AND: u64 = 16642937081686913670u64
const KW_OR: u64 = 626092740288339108u64
const KW_NOT: u64 = 2403468754648211274u64
const KW_IN: u64 = 628032278800124862u64
const KW_RETURN: u64 = 14251563519059995999u64
const KW_SIZEOF: u64 = 9964885110000857501u64
const KW_ALIGNOF: u64 = 15600459777924611999u64
const KW_DECLTYPE: u64 = 6838187385514890085u64
const KW_TYPEOF: u64 = 7567173545750804672u64
const KW_NEW: u64 = 2393897505926526769u64
const KW_DELETE: u64 = 17581608054750041354u64
const KW_THROW: u64 = 6512173665177928911u64
const KW_YIELD: u64 = 2964518896692351214u64
const KW_AWAIT: u64 = 219225702944552525u64
const KW_ASSERT: u64 = 17914885825359534683u64
const KW_STATIC_ASSERT: u64 = 4085721185880420638u64
const KW_FN: u64 = 619343937915704565u64
const KW_DEF: u64 = 14599009836556477644u64
const KW_FUNCTION: u64 = 155458554138578825u64
const KW_STRUCT: u64 = 14058172984575203104u64
const KW_CLASS: u64 = 15066323702654938015u64
const KW_TRAIT: u64 = 16061960144426656011u64
const KW_IMPL: u64 = 17172646240706999863u64
const KW_ENUM: u64 = 10474992716130377088u64
const KW_UNION: u64 = 5416238596490301492u64
const KW_NAMESPACE: u64 = 15860633372144201120u64
const KW_TEMPLATE: u64 = 3702128624879087435u64
const KW_TYPEDEF: u64 = 16509985740318510052u64
const KW_USING: u64 = 15689622396028117031u64
const KW_OPERATOR: u64 = 6144713031048752221u64
const KW_DO: u64 = 617372513566700692u64
const KW_TRY: u64 = 6272037745333642222u64
const KW_WITH: u64 = 11991686087872398057u64
const KW_SUPER: u64 = 15048506249313613364u64
const KW_THIS: u64 = 2704337836786137153u64
const KW_SELF: u64 = 3249880500923765431u64
const KW_CONSTRUCTOR: u64 = 18025476866593964943u64
const KW_USE: u64 = 5499651717430306356u64
const KW_IMPORT: u64 = 17641444750853282548u64
const KW_FROM: u64 = 9188557619686916277u64
const KW_REQUIRE: u64 = 10607917454750610788u64
const KW_INCLUDE: u64 = 14347323943551264679u64

// ============================================================================
// 1. Low-Level Byte, Hash, and I/O Helpers
// ============================================================================

fn is_upper(b: u8) -> bool { return b >= 65u8 && b <= 90u8 }
fn is_lower(b: u8) -> bool { return b >= 97u8 && b <= 122u8 }
fn is_digit(b: u8) -> bool { return b >= 48u8 && b <= 57u8 }
fn is_ident_start(b: u8) -> bool {
  let lo: u8 = b | 32u8
  return (lo >= 97u8 && lo <= 122u8) || b == 95u8
}
fn is_ident_cont(b: u8) -> bool {
  let lo: u8 = b | 32u8
  return (lo >= 97u8 && lo <= 122u8) || is_digit(b) || b == 95u8
}

fn to_lower(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 { return b + 32u8 }
  return b
}

fn fnv1a_64(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  let blen: usize = buf.len()
  let mut i: usize = 0usize
  while i < len && off + i < blen {
    h = wrapping_mul(h ^ (buf[off + i] as u64), 1099511628211u64)
    i = i + 1usize
  }
  return h
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = wrapping_mul(x ^ (x >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  return z ^ (z >> 31u64)
}

fn mix_u64(acc: u64, v: u64) -> u64 {
  return splitmix64(acc ^ (wrapping_add(v, 11400714819323198485u64)))
}

fn slice_eq_lit(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  let blen: usize = buf.len()
  if off + len > blen { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[off + i] != str_byte(lit, i) { return false }
    i = i + 1usize
  }
  return true
}

fn slice_eq_lit_lower(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  let blen: usize = buf.len()
  if off + len > blen { return false }
  let mut i: usize = 0usize
  while i < len {
    if to_lower(buf[off + i]) != str_byte(lit, i) { return false }
    i = i + 1usize
  }
  return true
}

fn bytes_cmp(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> i32 {
  let m: usize = if al < bl { al } else { bl }
  let alen: usize = a.len()
  let blen: usize = b.len()
  let mut i: usize = 0usize
  while i < m && ao + i < alen && bo + i < blen {
    let ca: u8 = a[ao + i]
    let cb: u8 = b[bo + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
    i = i + 1usize
  }
  if al < bl { return -1i32 }
  if al > bl { return 1i32 }
  return 0i32
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  let blen: usize = buf.len()
  if val == 0u64 {
    if off < blen { buf[off] = 48u8 }
    return 1usize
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
  return n
}

fn stdout_slice(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  let _w: i64 = write_stdout_bytes(&src[off..(off + len)])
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

fn stderr_slice(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  let _w: i64 = write_stderr_bytes(&src[off..(off + len)])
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

fn stdout_json_str(src: &[u8], off: usize, len: usize) -> () {
  stdout_str("\"")
  let slen: usize = src.len()
  region r {
    let mut esc = alloc<u8>(8usize) in r
    let mut i: usize = 0usize
    while i < len && off + i < slen {
      let c: u8 = src[off + i]
      if c == 34u8 {
        stdout_str("\\\"")
      } else if c == 92u8 {
        stdout_str("\\\\")
      } else if c == 10u8 {
        stdout_str("\\n")
      } else if c == 13u8 {
        stdout_str("\\r")
      } else if c == 9u8 {
        stdout_str("\\t")
      } else if c < 32u8 {
        stdout_str(" ")
      } else {
        esc[0usize] = c
        let _w: i64 = write_stdout_bytes(&esc[0usize..1usize])
      }
      i = i + 1usize
    }
  }
  stdout_str("\"")
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn lang_name(lang: u8) -> str {
  if lang == LANG_PHASE { return "phase" }
  if lang == LANG_RUST { return "rust" }
  if lang == LANG_CPP { return "cpp" }
  if lang == LANG_PYTHON { return "python" }
  if lang == LANG_JS { return "js" }
  return "unknown"
}

fn detect_lang(buf: &[u8], off: usize, len: usize) -> u8 {
  if len == 0usize { return LANG_NONE }
  let blen: usize = buf.len()
  let mut dot: usize = len
  let mut i: usize = len
  while i > 0usize {
    i = i - 1usize
    if off + i < blen {
      let c: u8 = buf[off + i]
      if c == 47u8 { break }
      if c == 46u8 { dot = i; break }
    }
  }
  if dot >= len { return LANG_NONE }
  let eo: usize = off + dot
  let el: usize = len - dot
  if slice_eq_lit_lower(buf, eo, el, ".ph") { return LANG_PHASE }
  if slice_eq_lit_lower(buf, eo, el, ".rs") { return LANG_RUST }
  if slice_eq_lit_lower(buf, eo, el, ".c") { return LANG_CPP }
  if slice_eq_lit_lower(buf, eo, el, ".h") { return LANG_CPP }
  if slice_eq_lit_lower(buf, eo, el, ".cpp") { return LANG_CPP }
  if slice_eq_lit_lower(buf, eo, el, ".hpp") { return LANG_CPP }
  if slice_eq_lit_lower(buf, eo, el, ".py") { return LANG_PYTHON }
  if slice_eq_lit_lower(buf, eo, el, ".js") { return LANG_JS }
  if slice_eq_lit_lower(buf, eo, el, ".ts") { return LANG_JS }
  return LANG_NONE
}

fn is_skip_dir(buf: &[u8], off: usize, len: usize) -> bool {
  if len == 0usize { return true }
  if off < buf.len() && buf[off] == 46u8 { return true }
  if slice_eq_lit(buf, off, len, "target") { return true }
  if slice_eq_lit(buf, off, len, "node_modules") { return true }
  if slice_eq_lit(buf, off, len, "build") { return true }
  if slice_eq_lit(buf, off, len, "__pycache__") { return true }
  return false
}

// Returns full path length, or -1 if path exceeds buffer capacity (fail closed).
fn build_full_path(
  root: &[u8], root_len: usize,
  rel: &[u8], rel_off: usize, rel_len: usize,
  out: &mut [u8], cap: usize
) -> i64 {
  let need_sep: usize = if rel_len > 0usize && root_len > 0usize && root_len <= root.len() && root[root_len - 1usize] != 47u8 { 1usize } else { 0usize }
  if root_len + need_sep + rel_len + 1usize > cap { return -1i64 }
  let mut p: usize = 0usize
  let rlen: usize = root.len()
  let mut i: usize = 0usize
  while i < root_len && i < rlen {
    out[p] = root[i]
    p = p + 1usize
    i = i + 1usize
  }
  if rel_len > 0usize {
    if need_sep == 1usize {
      out[p] = 47u8
      p = p + 1usize
    }
    let rellen: usize = rel.len()
    let mut j: usize = 0usize
    while j < rel_len && rel_off + j < rellen {
      out[p] = rel[rel_off + j]
      p = p + 1usize
      j = j + 1usize
    }
  }
  out[p] = 0u8
  return p as i64
}

fn sort_paths_shell(path_pool: &[u8], off: &mut [u32], len: &mut [u32], langs: &mut [u8], n: usize) -> () {
  if n <= 1usize { return () }
  let mut gap: usize = n >> 1usize
  while gap > 0usize {
    let mut i: usize = gap
    while i < n {
      let ko: u32 = off[i]
      let kl: u32 = len[i]
      let kg: u8 = langs[i]
      let mut j: usize = i
      while j >= gap {
        let prev: usize = j - gap
        if bytes_cmp(path_pool, off[prev] as usize, len[prev] as usize, path_pool, ko as usize, kl as usize) > 0i32 {
          off[j] = off[prev]
          len[j] = len[prev]
          langs[j] = langs[prev]
          j = j - gap
        } else {
          break
        }
      }
      off[j] = ko
      len[j] = kl
      langs[j] = kg
      i = i + 1usize
    }
    gap = gap >> 1usize
  }
}

fn discover_files(
  root: &[u8], root_len: usize,
  path_pool: &mut [u8], path_pool_cap: usize,
  doc_path_off: &mut [u32], doc_path_len: &mut [u32], doc_lang: &mut [u8], max_docs: usize,
  is_single_file_out: &mut [u8]
) -> i64 {
  region r_walk {
    let mut root_z = alloc<u8>(4096usize) in r_walk
    let rl: i64 = build_full_path(root, root_len, root, 0usize, 0usize, root_z, 4096usize)
    if rl < 0i64 { return -5i64 }
    let rlen: usize = cstr_prefix_len(root_z)
    let dp0: i64 = dir_open(&root_z[0usize..rlen])
    if dp0 <= 0i64 {
      let fd: i32 = open_ro(&root_z[0usize..rlen])
      if fd < 0i32 { return -1i64 }
      let _cl: i32 = close_fd(fd)
      let lg: u8 = detect_lang(root, 0usize, root_len)
      if lg == LANG_NONE { return -2i64 }
      if max_docs == 0usize || root_len > path_pool_cap { return -3i64 }
      for k in 0usize..root_len { path_pool[k] = root[k] }
      doc_path_off[0usize] = 0u32
      doc_path_len[0usize] = root_len as u32
      doc_lang[0usize] = lg
      is_single_file_out[0usize] = 1u8
      return 1i64
    }
    let _c0: i32 = dir_close(dp0)
    is_single_file_out[0usize] = 0u8

    let max_dirs: usize = 16384usize
    let dpool_cap: usize = 2097152usize
    let mut dpool = alloc<u8>(dpool_cap) in r_walk
    let mut doff = alloc<usize>(max_dirs) in r_walk
    let mut dlen = alloc<usize>(max_dirs) in r_walk
    let mut full_buf = alloc<u8>(4096usize) in r_walk
    let mut name_buf = alloc<u8>(1024usize) in r_walk
    let mut nlen_out = alloc<usize>(1usize) in r_walk
    let mut dtype_out = alloc<u8>(1usize) in r_walk

    let mut dtop: usize = 0usize
    let mut dhead: usize = 0usize
    let mut dtail: usize = 1usize
    doff[0usize] = 0usize
    dlen[0usize] = 0usize

    let mut n_docs: usize = 0usize
    let mut ptop: usize = 0usize

    while dhead < dtail {
      let cur_off: usize = doff[dhead]
      let cur_len: usize = dlen[dhead]
      dhead = dhead + 1usize

      let fl: i64 = build_full_path(root, root_len, dpool, cur_off, cur_len, full_buf, 4096usize)
      if fl < 0i64 { return -5i64 }
      let dp: i64 = dir_open(&full_buf[0usize..(fl as usize)])
      if dp <= 0i64 { return -4i64 }

      while true {
        let rc: i32 = dir_next_entry(dp, name_buf, nlen_out, dtype_out)
        if rc == 0i32 { break }
        if rc == -2i32 { let _cd: i32 = dir_close(dp); return -5i64 }
        if rc < 0i32 { let _cd: i32 = dir_close(dp); return -4i64 }
        let namlen: usize = nlen_out[0usize]
        if namlen == 0usize { continue }
        if namlen >= 1000usize { let _cd: i32 = dir_close(dp); return -5i64 }
        let d_type: u8 = dtype_out[0usize]
        if name_buf[0usize] == 46u8 { continue }
        if d_type != 4u8 && d_type != 8u8 { continue }

        if d_type == 4u8 {
          if is_skip_dir(name_buf, 0usize, namlen) { continue }
          let need: usize = if cur_len == 0usize { namlen } else { cur_len + 1usize + namlen }
          if dtail >= max_dirs || dtop + need > dpool_cap {
            let _cd: i32 = dir_close(dp)
            return -6i64
          }
          let start_o: usize = dtop
          if cur_len > 0usize {
            let mut k: usize = 0usize
            while k < cur_len { dpool[dtop + k] = dpool[cur_off + k]; k = k + 1usize }
            dpool[dtop + cur_len] = 47u8
            dtop = dtop + cur_len + 1usize
          }
          let mut k2: usize = 0usize
          while k2 < namlen { dpool[dtop + k2] = name_buf[k2]; k2 = k2 + 1usize }
          dtop = dtop + namlen
          doff[dtail] = start_o
          dlen[dtail] = need
          dtail = dtail + 1usize
        } else if d_type == 8u8 {
          let lg: u8 = detect_lang(name_buf, 0usize, namlen)
          if lg == LANG_NONE { continue }
          let need: usize = if cur_len == 0usize { namlen } else { cur_len + 1usize + namlen }
          if n_docs >= max_docs || ptop + need > path_pool_cap {
            let _cd: i32 = dir_close(dp)
            return -7i64
          }
          let start_o: usize = ptop
          if cur_len > 0usize {
            let mut k: usize = 0usize
            while k < cur_len { path_pool[ptop + k] = dpool[cur_off + k]; k = k + 1usize }
            path_pool[ptop + cur_len] = 47u8
            ptop = ptop + cur_len + 1usize
          }
          let mut k2: usize = 0usize
          while k2 < namlen { path_pool[ptop + k2] = name_buf[k2]; k2 = k2 + 1usize }
          ptop = ptop + namlen
          doc_path_off[n_docs] = start_o as u32
          doc_path_len[n_docs] = need as u32
          doc_lang[n_docs] = lg
          n_docs = n_docs + 1usize
        }
      }
      let _cd: i32 = dir_close(dp)
    }

    sort_paths_shell(path_pool, doc_path_off, doc_path_len, doc_lang, n_docs)
    return n_docs as i64
  }
}

fn read_file_exact(path_z: &[u8], dst: &mut [u8], off: usize, cap: usize) -> i64 {
  let plen: usize = cstr_prefix_len(path_z)
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let need: usize = sz as usize
  if off > cap || need > cap - off || off + need > dst.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut dst[(off + got)..(off + need)], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -4i64 }
  return got as i64
}

// ============================================================================
// 2. Multi-Language Keyword Classifiers (Pure O(1) Hash Matching)
// ============================================================================

fn is_decision_kw_h(lang: u8, h: u64, len: usize) -> bool {
  if len < 2usize || len > 6usize { return false }
  if h == KW_IF || h == KW_FOR || h == KW_WHILE || h == KW_CASE || h == KW_CATCH { return true }
  if lang == LANG_PYTHON {
    if h == KW_ELIF || h == KW_EXCEPT || h == KW_AND || h == KW_OR { return true }
  }
  return false
}

fn is_non_call_kw_h(h: u64, len: usize) -> bool {
  if len < 2usize || len > 13usize { return false }
  if h == KW_IF || h == KW_ELIF || h == KW_ELSE || h == KW_FOR || h == KW_WHILE { return true }
  if h == KW_SWITCH || h == KW_MATCH || h == KW_CATCH || h == KW_EXCEPT || h == KW_RETURN { return true }
  if h == KW_SIZEOF || h == KW_ALIGNOF || h == KW_DECLTYPE || h == KW_TYPEOF || h == KW_NEW { return true }
  if h == KW_DELETE || h == KW_THROW || h == KW_YIELD || h == KW_AWAIT || h == KW_ASSERT { return true }
  if h == KW_STATIC_ASSERT || h == KW_FN || h == KW_DEF || h == KW_FUNCTION || h == KW_STRUCT { return true }
  if h == KW_CLASS || h == KW_TRAIT || h == KW_IMPL || h == KW_ENUM || h == KW_UNION { return true }
  if h == KW_NAMESPACE || h == KW_TEMPLATE || h == KW_TYPEDEF || h == KW_USING || h == KW_OPERATOR { return true }
  if h == KW_DO || h == KW_TRY || h == KW_WITH || h == KW_IN || h == KW_NOT { return true }
  if h == KW_AND || h == KW_OR || h == KW_SUPER || h == KW_THIS || h == KW_SELF || h == KW_CONSTRUCTOR { return true }
  return false
}

fn is_py_str_prefix(b: u8) -> bool {
  let c: u8 = to_lower(b)
  return c == 114u8 || c == 98u8 || c == 102u8 || c == 117u8
}

// ============================================================================
// 3. Pure Per-File Lexer + Structural AST/Symbol + McCabe + Call-Site Extractor
// ============================================================================
// Packed symbol layout (3 u64s per symbol):
//   sym_pack[idx*3 + 0] = (name_off_rel << 32) | (name_len << 8) | kind
//   sym_pack[idx*3 + 1] = (start_line << 32) | end_line
//   sym_pack[idx*3 + 2] = (cx << 32) | max_depth
//
// Scratch layout in work_u32 (512 u32s):
//   [0..32)    tpl_stack
//   [32..96)   b_sym_idx
//   [96..160)  b_depth
//   [160..224) b_kind
//   [224..288) py_sym_idx
//   [288..352) py_indent
//   [352..416) py_is_fn
//   [416..480) py_nest

fn sym_set(sym_pack: &mut [u64], idx: usize, noff: u32, nlen: u32, kind: u8, sline: u32, eline: u32, cx: u32, dp: u32) -> () {
  let base: usize = idx * 3usize
  if base + 2usize < sym_pack.len() {
    sym_pack[base] = ((noff as u64) << 32u64) | ((nlen as u64) << 8u64) | (kind as u64)
    sym_pack[base + 1usize] = ((sline as u64) << 32u64) | (eline as u64)
    sym_pack[base + 2usize] = ((cx as u64) << 32u64) | (dp as u64)
  }
}

fn sym_set_end(sym_pack: &mut [u64], idx: usize, eline: u32) -> () {
  let base: usize = idx * 3usize + 1usize
  if base < sym_pack.len() {
    let hi: u64 = sym_pack[base] & 18446744069414584320u64
    sym_pack[base] = hi | (eline as u64)
  }
}

fn sym_inc_cx(sym_pack: &mut [u64], idx: usize) -> () {
  let base: usize = idx * 3usize + 2usize
  if base < sym_pack.len() {
    sym_pack[base] = sym_pack[base] + 4294967296u64
  }
}

fn sym_max_depth(sym_pack: &mut [u64], idx: usize, nd: u32) -> () {
  let base: usize = idx * 3usize + 2usize
  if base < sym_pack.len() {
    let cur: u32 = (sym_pack[base] & 4294967295u64) as u32
    if nd > cur {
      let hi: u64 = sym_pack[base] & 18446744069414584320u64
      sym_pack[base] = hi | (nd as u64)
    }
  }
}

// Returns 0 on success, 1 on call_cap overflow, 2 on hash table full (fail closed).
fn call_set_insert(
  ht: &mut [u64], ht_epoch: &mut [u32], epoch: u32, ht_mask: usize,
  out_calls: &mut [u64], out_base: usize, out_cap: usize, out_cnt: &mut usize,
  h: u64
) -> u8
  requires ht.len() >= 4096usize
  requires ht_epoch.len() >= 4096usize
  requires ht_mask == 4095usize
{
  let mut k: u64 = h
  if k == 0u64 { k = 1u64 }
  let mut idx: usize = (k as usize) & ht_mask
  let mut probes: usize = 0usize
  while probes <= ht_mask {
    if ht_epoch[idx] != epoch {
      ht_epoch[idx] = epoch
      ht[idx] = k
      let c: usize = *out_cnt
      if c < out_cap && out_base + c < out_calls.len() {
        out_calls[out_base + c] = k
        *out_cnt = c + 1usize
        return 0u8
      }
      return 1u8
    }
    if ht[idx] == k { return 0u8 }
    idx = (idx + 1usize) & ht_mask
    probes = probes + 1usize
  }
  return 2u8
}

// Pure per-file analyzer (zero region/alloc/FFI inside -> safe inside par for)
// Returns 0 on exact completion, non-zero if sym_cap/call_cap/ht_cap was exceeded.
fn analyze_file_pure(
  buf: &[u8], foff: usize, flen: usize, lang: u8,
  sym_base: usize, sym_cap: usize, sym_pack: &mut [u64],
  call_base: usize, call_cap: usize, out_calls: &mut [u64],
  call_ht: &mut [u64], call_ht_epoch: &mut [u32], epoch: u32,
  work: &mut [u32],
  st_out: &mut [u64], st_base: usize
) -> u64 {
  if flen == 0usize {
    for k in 0usize..8usize { st_out[st_base + k] = 0u64 }
    return 0u64
  }
  if call_ht.len() < 4096usize || call_ht_epoch.len() < 4096usize { return 4u64 }

  let ht_mask: usize = 4095usize
  let end: usize = foff + flen
  let mut pos: usize = foff
  let mut line: u32 = 1u32
  let mut line_has_code: bool = false
  let mut line_has_comment: bool = false
  let mut code_lines: u64 = 0u64
  let mut comment_lines: u64 = 0u64
  let mut blank_lines: u64 = 0u64
  let mut import_count: u64 = 0u64
  let mut sym_cnt: usize = 0usize
  let mut call_cnt: usize = 0usize
  let mut total_call_sites: u64 = 0u64
  let mut overflow_flags: u64 = 0u64

  let mut at_line_start: bool = true
  let mut cur_line_indent: u32 = 0u32
  let mut last_code_line: u32 = 1u32

  let mut tpl_top: usize = 0usize
  let mut in_tpl_resume: bool = false
  let mut b_top: usize = 0usize
  let mut py_top: usize = 0usize
  let mut py_nest_top: usize = 0usize

  let mut brace_depth: u32 = 0u32
  let mut paren_depth: u32 = 0u32

  let mut cur_fn: u32 = NONE_U32
  let mut cur_fn_bdepth: u32 = 0u32

  let mut pstate: u8 = 0u8
  let mut pkind: u8 = SYM_FN
  let mut pname_off: usize = 0usize
  let mut pname_len: usize = 0usize
  let mut pline: u32 = 0u32
  let mut pparen_base: u32 = 0u32
  let mut pangle: u32 = 0u32
  let mut psym_idx: u32 = NONE_U32
  let mut pheader_indent: u32 = 0u32

  let mut prev_tok: u8 = TOK_EOF
  let mut prev_id_len: usize = 0usize
  let mut prev_id_h: u64 = 0u64
  let mut prev_was_decl: bool = false
  let mut py_saw_from: bool = false
  let mut cpp_after_hash: bool = false

  while pos < end || in_tpl_resume {
    let mut tok: u8 = TOK_EOF
    let mut tok_off: usize = pos
    let mut tok_len: usize = 0usize
    let mut tok_h: u64 = 0u64
    let mut tok_line: u32 = line

    if in_tpl_resume {
      in_tpl_resume = false
      line_has_code = true
      while pos < end {
        let c: u8 = buf[pos]
        if c == 92u8 && pos + 1usize < end {
          if buf[pos + 1usize] == 10u8 {
            if line_has_code { code_lines = code_lines + 1u64 }
            else if line_has_comment { comment_lines = comment_lines + 1u64 }
            else { blank_lines = blank_lines + 1u64 }
            line = line + 1u32
            line_has_code = false
            line_has_comment = false
          }
          pos = pos + 2usize
        } else if c == 96u8 {
          pos = pos + 1usize
          break
        } else if c == 36u8 && pos + 1usize < end && buf[pos + 1usize] == 123u8 {
          if tpl_top < 32usize {
            work[tpl_top] = brace_depth
            tpl_top = tpl_top + 1usize
          }
          brace_depth = brace_depth + 1u32
          pos = pos + 2usize
          break
        } else if c == 10u8 {
          if line_has_code { code_lines = code_lines + 1u64 }
          else if line_has_comment { comment_lines = comment_lines + 1u64 }
          else { blank_lines = blank_lines + 1u64 }
          line = line + 1u32
          line_has_code = false
          line_has_comment = false
          pos = pos + 1usize
        } else {
          if c != 32u8 && c != 9u8 && c != 13u8 { line_has_code = true }
          pos = pos + 1usize
        }
      }
      tok = TOK_STR
      tok_line = line
    } else {
      while pos < end {
        let c: u8 = buf[pos]
        if c == 32u8 {
          if at_line_start { cur_line_indent = cur_line_indent + 1u32 }
          pos = pos + 1usize
        } else if c == 9u8 {
          if at_line_start { cur_line_indent = cur_line_indent + 4u32 }
          pos = pos + 1usize
        } else if c == 13u8 {
          pos = pos + 1usize
        } else if c == 10u8 {
          if line_has_code { code_lines = code_lines + 1u64 }
          else if line_has_comment { comment_lines = comment_lines + 1u64 }
          else { blank_lines = blank_lines + 1u64 }
          line = line + 1u32
          line_has_code = false
          line_has_comment = false
          at_line_start = true
          cur_line_indent = 0u32
          py_saw_from = false
          cpp_after_hash = false
          pos = pos + 1usize
        } else if lang == LANG_PYTHON && c == 35u8 {
          line_has_comment = true
          pos = pos + 1usize
          while pos < end && buf[pos] != 10u8 { pos = pos + 1usize }
        } else if lang != LANG_PYTHON && c == 47u8 && pos + 1usize < end && buf[pos + 1usize] == 47u8 {
          line_has_comment = true
          pos = pos + 2usize
          while pos < end && buf[pos] != 10u8 { pos = pos + 1usize }
        } else if lang != LANG_PYTHON && c == 47u8 && pos + 1usize < end && buf[pos + 1usize] == 42u8 {
          line_has_comment = true
          let mut cdepth: u32 = 1u32
          pos = pos + 2usize
          while pos < end && cdepth > 0u32 {
            let cc: u8 = buf[pos]
            if (lang == LANG_PHASE || lang == LANG_RUST) && cc == 47u8 && pos + 1usize < end && buf[pos + 1usize] == 42u8 {
              cdepth = cdepth + 1u32
              line_has_comment = true
              pos = pos + 2usize
            } else if cc == 42u8 && pos + 1usize < end && buf[pos + 1usize] == 47u8 {
              cdepth = cdepth - 1u32
              line_has_comment = true
              pos = pos + 2usize
            } else if cc == 10u8 {
              if line_has_code { code_lines = code_lines + 1u64 }
              else if line_has_comment { comment_lines = comment_lines + 1u64 }
              else { blank_lines = blank_lines + 1u64 }
              line = line + 1u32
              line_has_code = false
              line_has_comment = false
              at_line_start = true
              cur_line_indent = 0u32
              pos = pos + 1usize
            } else {
              if cc != 32u8 && cc != 9u8 && cc != 13u8 { line_has_comment = true }
              pos = pos + 1usize
            }
          }
        } else {
          break
        }
      }

      if pos >= end { break }

      if at_line_start {
        at_line_start = false
        if lang == LANG_PYTHON && paren_depth == 0u32 {
          while py_top > 0usize && work[288usize + py_top - 1usize] >= cur_line_indent {
            py_top = py_top - 1usize
            let sidx: usize = work[224usize + py_top] as usize
            if sidx < sym_cap { sym_set_end(sym_pack, sym_base + sidx, last_code_line) }
            if work[352usize + py_top] == 1u32 {
              cur_fn = NONE_U32
              py_nest_top = 0usize
              let mut k: usize = py_top
              while k > 0usize {
                k = k - 1usize
                if work[352usize + k] == 1u32 { cur_fn = work[224usize + k]; break }
              }
            }
          }
          if cur_fn != NONE_U32 {
            while py_nest_top > 0usize && work[416usize + py_nest_top - 1usize] > cur_line_indent {
              py_nest_top = py_nest_top - 1usize
            }
            if py_nest_top == 0usize || cur_line_indent > work[416usize + py_nest_top - 1usize] {
              if py_nest_top < 64usize {
                work[416usize + py_nest_top] = cur_line_indent
                py_nest_top = py_nest_top + 1usize
              }
            }
            let nd: u32 = if py_nest_top > 1usize { (py_nest_top - 1usize) as u32 } else { 0u32 }
            let fidx: usize = cur_fn as usize
            if fidx < sym_cap { sym_max_depth(sym_pack, sym_base + fidx, nd) }
          }
        }
      }

      line_has_code = true
      last_code_line = line
      tok_off = pos
      tok_line = line
      let c: u8 = buf[pos]
      let mut handled_str: bool = false

      // Rust/Phase raw strings
      if (lang == LANG_RUST || lang == LANG_PHASE) && (c == 114u8 || c == 98u8 || c == 99u8) {
        let mut p2: usize = pos
        if (c == 98u8 || c == 99u8) && p2 + 1usize < end && buf[p2 + 1usize] == 114u8 {
          p2 = p2 + 2usize
        } else if c == 114u8 {
          p2 = p2 + 1usize
        } else {
          p2 = end
        }
        if p2 < end {
          let mut hashes: usize = 0usize
          while p2 < end && buf[p2] == 35u8 { hashes = hashes + 1usize; p2 = p2 + 1usize }
          if p2 < end && buf[p2] == 34u8 {
            handled_str = true
            pos = p2 + 1usize
            while pos < end {
              let sc: u8 = buf[pos]
              if sc == 10u8 {
                if line_has_code { code_lines = code_lines + 1u64 }
                else if line_has_comment { comment_lines = comment_lines + 1u64 }
                else { blank_lines = blank_lines + 1u64 }
                line = line + 1u32
                line_has_code = false
                line_has_comment = false
                pos = pos + 1usize
              } else if sc == 34u8 {
                let mut ok: bool = true
                let mut h: usize = 0usize
                while h < hashes {
                  if pos + 1usize + h >= end || buf[pos + 1usize + h] != 35u8 { ok = false; break }
                  h = h + 1usize
                }
                if ok {
                  pos = pos + 1usize + hashes
                  break
                }
                line_has_code = true
                pos = pos + 1usize
              } else {
                if sc != 32u8 && sc != 9u8 && sc != 13u8 { line_has_code = true }
                pos = pos + 1usize
              }
            }
            tok = TOK_STR
          }
        }
      }

      // C++ raw string R"delim(...)delim"
      if !handled_str && lang == LANG_CPP && c == 82u8 && pos + 1usize < end && buf[pos + 1usize] == 34u8 {
        let dstart: usize = pos + 2usize
        let mut dp2: usize = dstart
        while dp2 < end && dp2 - dstart <= 16usize && buf[dp2] != 40u8 && buf[dp2] != 10u8 && buf[dp2] != 32u8 && buf[dp2] != 9u8 && buf[dp2] != 41u8 {
          dp2 = dp2 + 1usize
        }
        if dp2 < end && buf[dp2] == 40u8 {
          let dlen: usize = dp2 - dstart
          handled_str = true
          pos = dp2 + 1usize
          while pos < end {
            let sc: u8 = buf[pos]
            if sc == 10u8 {
              if line_has_code { code_lines = code_lines + 1u64 }
              else if line_has_comment { comment_lines = comment_lines + 1u64 }
              else { blank_lines = blank_lines + 1u64 }
              line = line + 1u32
              line_has_code = false
              line_has_comment = false
              pos = pos + 1usize
            } else if sc == 41u8 && pos + 1usize + dlen < end && buf[pos + 1usize + dlen] == 34u8 {
              let mut ok: bool = true
              let mut k: usize = 0usize
              while k < dlen {
                if buf[pos + 1usize + k] != buf[dstart + k] { ok = false; break }
                k = k + 1usize
              }
              if ok {
                pos = pos + 2usize + dlen
                break
              }
              line_has_code = true
              pos = pos + 1usize
            } else {
              if sc != 32u8 && sc != 9u8 && sc != 13u8 { line_has_code = true }
              pos = pos + 1usize
            }
          }
          tok = TOK_STR
        }
      }

      // Python strings
      if !handled_str && lang == LANG_PYTHON {
        let mut qp: usize = pos
        if is_py_str_prefix(c) {
          if qp + 1usize < end && (buf[qp + 1usize] == 34u8 || buf[qp + 1usize] == 39u8) {
            qp = qp + 1usize
          } else if qp + 2usize < end && is_py_str_prefix(buf[qp + 1usize]) && (buf[qp + 2usize] == 34u8 || buf[qp + 2usize] == 39u8) {
            qp = qp + 2usize
          }
        }
        if qp < end && (buf[qp] == 34u8 || buf[qp] == 39u8) {
          handled_str = true
          let q: u8 = buf[qp]
          if qp + 2usize < end && buf[qp + 1usize] == q && buf[qp + 2usize] == q {
            pos = qp + 3usize
            while pos < end {
              let sc: u8 = buf[pos]
              if sc == 92u8 && pos + 1usize < end {
                if buf[pos + 1usize] == 10u8 {
                  if line_has_code { code_lines = code_lines + 1u64 }
                  else if line_has_comment { comment_lines = comment_lines + 1u64 }
                  else { blank_lines = blank_lines + 1u64 }
                  line = line + 1u32
                  line_has_code = false
                  line_has_comment = false
                }
                pos = pos + 2usize
              } else if sc == q && pos + 2usize < end && buf[pos + 1usize] == q && buf[pos + 2usize] == q {
                line_has_code = true
                pos = pos + 3usize
                break
              } else if sc == 10u8 {
                if line_has_code { code_lines = code_lines + 1u64 }
                else if line_has_comment { comment_lines = comment_lines + 1u64 }
                else { blank_lines = blank_lines + 1u64 }
                line = line + 1u32
                line_has_code = false
                line_has_comment = false
                pos = pos + 1usize
              } else {
                if sc != 32u8 && sc != 9u8 && sc != 13u8 { line_has_code = true }
                pos = pos + 1usize
              }
            }
          } else {
            pos = qp + 1usize
            while pos < end {
              let sc: u8 = buf[pos]
              if sc == 92u8 && pos + 1usize < end {
                if buf[pos + 1usize] == 10u8 {
                  if line_has_code { code_lines = code_lines + 1u64 }
                  else if line_has_comment { comment_lines = comment_lines + 1u64 }
                  else { blank_lines = blank_lines + 1u64 }
                  line = line + 1u32
                  line_has_code = false
                  line_has_comment = false
                }
                pos = pos + 2usize
              } else if sc == q {
                pos = pos + 1usize
                break
              } else if sc == 10u8 {
                break
              } else {
                pos = pos + 1usize
              }
            }
          }
          tok = TOK_STR
        }
      }

      // JS/TS template literal
      if !handled_str && lang == LANG_JS && c == 96u8 {
        handled_str = true
        pos = pos + 1usize
        while pos < end {
          let sc: u8 = buf[pos]
          if sc == 92u8 && pos + 1usize < end {
            if buf[pos + 1usize] == 10u8 {
              if line_has_code { code_lines = code_lines + 1u64 }
              else if line_has_comment { comment_lines = comment_lines + 1u64 }
              else { blank_lines = blank_lines + 1u64 }
              line = line + 1u32
              line_has_code = false
              line_has_comment = false
            }
            pos = pos + 2usize
          } else if sc == 96u8 {
            pos = pos + 1usize
            break
          } else if sc == 36u8 && pos + 1usize < end && buf[pos + 1usize] == 123u8 {
            if tpl_top < 32usize {
              work[tpl_top] = brace_depth
              tpl_top = tpl_top + 1usize
            }
            brace_depth = brace_depth + 1u32
            pos = pos + 2usize
            break
          } else if sc == 10u8 {
            if line_has_code { code_lines = code_lines + 1u64 }
            else if line_has_comment { comment_lines = comment_lines + 1u64 }
            else { blank_lines = blank_lines + 1u64 }
            line = line + 1u32
            line_has_code = false
            line_has_comment = false
            pos = pos + 1usize
          } else {
            if sc != 32u8 && sc != 9u8 && sc != 13u8 { line_has_code = true }
            pos = pos + 1usize
          }
        }
        tok = TOK_STR
      }

      // Standard "..." string
      if !handled_str && c == 34u8 {
        handled_str = true
        pos = pos + 1usize
        while pos < end {
          let sc: u8 = buf[pos]
          if sc == 92u8 && pos + 1usize < end {
            if buf[pos + 1usize] == 10u8 {
              if line_has_code { code_lines = code_lines + 1u64 }
              else if line_has_comment { comment_lines = comment_lines + 1u64 }
              else { blank_lines = blank_lines + 1u64 }
              line = line + 1u32
              line_has_code = false
              line_has_comment = false
            }
            pos = pos + 2usize
          } else if sc == 34u8 {
            pos = pos + 1usize
            break
          } else if sc == 10u8 {
            if line_has_code { code_lines = code_lines + 1u64 }
            else if line_has_comment { comment_lines = comment_lines + 1u64 }
            else { blank_lines = blank_lines + 1u64 }
            line = line + 1u32
            line_has_code = false
            line_has_comment = false
            pos = pos + 1usize
          } else {
            if sc != 32u8 && sc != 9u8 && sc != 13u8 { line_has_code = true }
            pos = pos + 1usize
          }
        }
        tok = TOK_STR
      }

      // Single-quoted string / char literal / Rust lifetime
      if !handled_str && c == 39u8 {
        if lang == LANG_JS || lang == LANG_CPP {
          handled_str = true
          pos = pos + 1usize
          while pos < end {
            let sc: u8 = buf[pos]
            if sc == 92u8 && pos + 1usize < end {
              pos = pos + 2usize
            } else if sc == 39u8 {
              pos = pos + 1usize
              break
            } else if sc == 10u8 {
              break
            } else {
              pos = pos + 1usize
            }
          }
          tok = TOK_STR
        } else {
          if pos + 1usize < end && buf[pos + 1usize] == 92u8 {
            handled_str = true
            pos = pos + 2usize
            while pos < end && buf[pos] != 39u8 && buf[pos] != 10u8 { pos = pos + 1usize }
            if pos < end && buf[pos] == 39u8 { pos = pos + 1usize }
            tok = TOK_STR
          } else if pos + 2usize < end && buf[pos + 2usize] == 39u8 && buf[pos + 1usize] != 10u8 {
            handled_str = true
            pos = pos + 3usize
            tok = TOK_STR
          }
        }
      }

      if !handled_str {
        if is_ident_start(c) {
          let start: usize = pos
          let mut ih: u64 = wrapping_mul(14695981039346656037u64 ^ (c as u64), 1099511628211u64)
          pos = pos + 1usize
          while pos < end {
            let ic: u8 = buf[pos]
            if !is_ident_cont(ic) { break }
            ih = wrapping_mul(ih ^ (ic as u64), 1099511628211u64)
            pos = pos + 1usize
          }
          tok = TOK_IDENT
          tok_off = start
          tok_len = pos - start
          tok_h = ih
        } else if c == 123u8 {
          tok = TOK_LBRACE; pos = pos + 1usize
        } else if c == 125u8 {
          tok = TOK_RBRACE; pos = pos + 1usize
        } else if c == 40u8 {
          tok = TOK_LPAREN; pos = pos + 1usize
        } else if c == 41u8 {
          tok = TOK_RPAREN; pos = pos + 1usize
        } else if c == 59u8 {
          tok = TOK_SEMI; pos = pos + 1usize
        } else if c == 58u8 {
          if pos + 1usize < end && buf[pos + 1usize] == 58u8 {
            tok = TOK_COLON2; pos = pos + 2usize
          } else {
            tok = TOK_COLON; pos = pos + 1usize
          }
        } else if c == 38u8 && pos + 1usize < end && buf[pos + 1usize] == 38u8 {
          tok = TOK_ANDAND; pos = pos + 2usize
        } else if c == 124u8 && pos + 1usize < end && buf[pos + 1usize] == 124u8 {
          tok = TOK_OROR; pos = pos + 2usize
        } else if c == 63u8 {
          if pos + 1usize < end && (buf[pos + 1usize] == 46u8 || buf[pos + 1usize] == 63u8) {
            tok = TOK_OTHER; pos = pos + 2usize
          } else {
            tok = TOK_QMARK; pos = pos + 1usize
          }
        } else if c == 35u8 {
          tok = TOK_HASH; pos = pos + 1usize
        } else if c == 60u8 {
          tok = TOK_LT; pos = pos + 1usize
        } else if c == 62u8 {
          tok = TOK_GT; pos = pos + 1usize
        } else if c == 45u8 && pos + 1usize < end && buf[pos + 1usize] == 62u8 {
          tok = TOK_ARROW; pos = pos + 2usize
        } else {
          tok = TOK_OTHER; pos = pos + 1usize
        }
      }
    }

    if tok == TOK_EOF { break }

    if tok == TOK_LPAREN && prev_tok == TOK_IDENT && !prev_was_decl && cur_fn != NONE_U32 {
      if !is_non_call_kw_h(prev_id_h, prev_id_len) {
        total_call_sites = total_call_sites + 1u64
        let crc: u8 = call_set_insert(call_ht, call_ht_epoch, epoch, ht_mask, out_calls, call_base, call_cap, &mut call_cnt, prev_id_h)
        if crc == 1u8 { overflow_flags = overflow_flags | 2u64 }
        else if crc == 2u8 { overflow_flags = overflow_flags | 4u64 }
      }
    }
    prev_was_decl = false

    if cur_fn != NONE_U32 {
      let fidx: usize = cur_fn as usize
      if fidx < sym_cap {
        if tok == TOK_IDENT {
          if is_decision_kw_h(lang, tok_h, tok_len) { sym_inc_cx(sym_pack, sym_base + fidx) }
        } else if tok == TOK_ANDAND || tok == TOK_OROR {
          if lang != LANG_PYTHON { sym_inc_cx(sym_pack, sym_base + fidx) }
        } else if tok == TOK_QMARK {
          if lang == LANG_CPP || lang == LANG_JS { sym_inc_cx(sym_pack, sym_base + fidx) }
        }
      }
    }

    if tok == TOK_LPAREN { paren_depth = paren_depth + 1u32 }
    else if tok == TOK_RPAREN { if paren_depth > 0u32 { paren_depth = paren_depth - 1u32 } }

    if lang == LANG_CPP {
      if tok == TOK_HASH {
        cpp_after_hash = true
      } else if cpp_after_hash && tok == TOK_IDENT {
        cpp_after_hash = false
        if tok_h == KW_INCLUDE {
          import_count = import_count + 1u64
          while pos < end && buf[pos] != 10u8 { pos = pos + 1usize }
          prev_tok = TOK_OTHER
          continue
        }
      } else {
        cpp_after_hash = false
      }
    }

    if lang == LANG_PYTHON {
      if pstate == 9u8 {
        if tok == TOK_IDENT {
          prev_was_decl = true
          if sym_cnt < sym_cap {
            let idx: usize = sym_cnt
            let init_cx: u32 = if pkind == SYM_FN { 1u32 } else { 0u32 }
            sym_set(sym_pack, sym_base + idx, (tok_off - foff) as u32, tok_len as u32, pkind, pline, pline, init_cx, 0u32)
            if py_top < 64usize {
              work[224usize + py_top] = idx as u32
              work[288usize + py_top] = pheader_indent
              work[352usize + py_top] = if pkind == SYM_FN { 1u32 } else { 0u32 }
              py_top = py_top + 1usize
            }
            if pkind == SYM_FN {
              cur_fn = idx as u32
              py_nest_top = 0usize
            }
            sym_cnt = sym_cnt + 1usize
          } else {
            overflow_flags = overflow_flags | 1u64
          }
        }
        pstate = 0u8
      } else if tok == TOK_IDENT {
        if tok_h == KW_DEF {
          pstate = 9u8; pkind = SYM_FN; pline = tok_line; pheader_indent = cur_line_indent
        } else if tok_h == KW_CLASS {
          pstate = 9u8; pkind = SYM_CLASS; pline = tok_line; pheader_indent = cur_line_indent
        } else if tok_h == KW_FROM && paren_depth == 0u32 {
          py_saw_from = true
          import_count = import_count + 1u64
        } else if tok_h == KW_IMPORT && paren_depth == 0u32 {
          if !py_saw_from { import_count = import_count + 1u64 }
          py_saw_from = false
        }
      }
      prev_tok = tok
      if tok == TOK_IDENT { prev_id_len = tok_len; prev_id_h = tok_h }
      continue
    }

    if tok == TOK_LBRACE {
      brace_depth = brace_depth + 1u32
      if cur_fn != NONE_U32 {
        let fidx: usize = cur_fn as usize
        let nd: u32 = if brace_depth > cur_fn_bdepth { brace_depth - cur_fn_bdepth } else { 0u32 }
        if fidx < sym_cap { sym_max_depth(sym_pack, sym_base + fidx, nd) }
      }
      if pstate == 2u8 && psym_idx != NONE_U32 {
        if b_top < 64usize {
          work[32usize + b_top] = psym_idx
          work[96usize + b_top] = brace_depth
          work[160usize + b_top] = SYM_FN as u32
          b_top = b_top + 1usize
        }
        if cur_fn == NONE_U32 {
          cur_fn = psym_idx
          cur_fn_bdepth = brace_depth
        }
        pstate = 0u8
        psym_idx = NONE_U32
      } else if pstate == 4u8 && psym_idx != NONE_U32 {
        if b_top < 64usize {
          work[32usize + b_top] = psym_idx
          work[96usize + b_top] = brace_depth
          work[160usize + b_top] = pkind as u32
          b_top = b_top + 1usize
        }
        pstate = 0u8
        psym_idx = NONE_U32
      } else if pstate == 8u8 {
        if sym_cnt < sym_cap {
          let idx: usize = sym_cnt
          sym_set(sym_pack, sym_base + idx, (pname_off - foff) as u32, pname_len as u32, SYM_FN, pline, pline, 1u32, 0u32)
          if b_top < 64usize {
            work[32usize + b_top] = idx as u32
            work[96usize + b_top] = brace_depth
            work[160usize + b_top] = SYM_FN as u32
            b_top = b_top + 1usize
          }
          if cur_fn == NONE_U32 {
            cur_fn = idx as u32
            cur_fn_bdepth = brace_depth
          }
          sym_cnt = sym_cnt + 1usize
        } else {
          overflow_flags = overflow_flags | 1u64
        }
        pstate = 0u8
      }
    } else if tok == TOK_RBRACE {
      if lang == LANG_JS && tpl_top > 0usize && brace_depth == work[tpl_top - 1usize] + 1u32 {
        brace_depth = brace_depth - 1u32
        tpl_top = tpl_top - 1usize
        in_tpl_resume = true
        prev_tok = TOK_OTHER
        continue
      }
      if b_top > 0usize && work[96usize + b_top - 1usize] == brace_depth {
        b_top = b_top - 1usize
        let sidx: usize = work[32usize + b_top] as usize
        if sidx < sym_cap { sym_set_end(sym_pack, sym_base + sidx, tok_line) }
        if cur_fn != NONE_U32 && cur_fn == work[32usize + b_top] {
          cur_fn = NONE_U32
          cur_fn_bdepth = 0u32
        }
      }
      if brace_depth > 0u32 { brace_depth = brace_depth - 1u32 }
      if pstate == 6u8 || pstate == 8u8 { pstate = 0u8 }
    } else if tok == TOK_SEMI {
      if (pstate == 2u8 || pstate == 4u8) && psym_idx != NONE_U32 {
        let sidx: usize = psym_idx as usize
        if sidx < sym_cap { sym_set_end(sym_pack, sym_base + sidx, tok_line) }
        pstate = 0u8
        psym_idx = NONE_U32
      } else if pstate == 6u8 || pstate == 8u8 {
        pstate = 0u8
      }
    } else if pstate == 1u8 {
      if tok == TOK_IDENT {
        prev_was_decl = true
        if sym_cnt < sym_cap {
          let idx: usize = sym_cnt
          sym_set(sym_pack, sym_base + idx, (tok_off - foff) as u32, tok_len as u32, SYM_FN, pline, pline, 1u32, 0u32)
          psym_idx = idx as u32
          sym_cnt = sym_cnt + 1usize
          pstate = 2u8
        } else { overflow_flags = overflow_flags | 1u64; pstate = 0u8 }
      } else { pstate = 0u8 }
    } else if pstate == 3u8 {
      if tok == TOK_IDENT {
        prev_was_decl = true
        if sym_cnt < sym_cap {
          let idx: usize = sym_cnt
          sym_set(sym_pack, sym_base + idx, (tok_off - foff) as u32, tok_len as u32, pkind, pline, pline, 0u32, 0u32)
          psym_idx = idx as u32
          sym_cnt = sym_cnt + 1usize
          pstate = 4u8
        } else { overflow_flags = overflow_flags | 1u64; pstate = 0u8 }
      } else { pstate = 0u8 }
    } else if pstate == 5u8 {
      if tok == TOK_LT {
        pangle = pangle + 1u32
      } else if tok == TOK_GT {
        if pangle > 0u32 { pangle = pangle - 1u32 }
      } else if pangle == 0u32 && tok == TOK_IDENT {
        prev_was_decl = true
        if sym_cnt < sym_cap {
          let idx: usize = sym_cnt
          sym_set(sym_pack, sym_base + idx, (tok_off - foff) as u32, tok_len as u32, SYM_IMPL, pline, pline, 0u32, 0u32)
          psym_idx = idx as u32
          sym_cnt = sym_cnt + 1usize
          pstate = 4u8
        } else { overflow_flags = overflow_flags | 1u64; pstate = 0u8 }
      }
    } else if pstate == 7u8 {
      if tok == TOK_RPAREN && paren_depth == pparen_base { pstate = 8u8 }
    } else if pstate == 6u8 {
      if tok == TOK_LPAREN {
        pparen_base = paren_depth - 1u32
        pstate = 7u8
      } else if tok == TOK_IDENT {
        if !is_non_call_kw_h(tok_h, tok_len) {
          pname_off = tok_off; pname_len = tok_len; pline = tok_line
        } else { pstate = 0u8 }
      } else if tok != TOK_COLON2 { pstate = 0u8 }
    } else if pstate == 0u8 && tok == TOK_IDENT {
      if lang == LANG_PHASE || lang == LANG_RUST {
        if tok_h == KW_FN {
          pstate = 1u8; pkind = SYM_FN; pline = tok_line
        } else if tok_h == KW_STRUCT {
          pstate = 3u8; pkind = SYM_STRUCT; pline = tok_line
        } else if tok_h == KW_TRAIT {
          pstate = 3u8; pkind = SYM_TRAIT; pline = tok_line
        } else if tok_h == KW_IMPL {
          pstate = 5u8; pkind = SYM_IMPL; pline = tok_line; pangle = 0u32
        } else if tok_h == KW_USE && paren_depth == 0u32 {
          import_count = import_count + 1u64
        }
      } else if lang == LANG_JS {
        if tok_h == KW_FUNCTION {
          pstate = 1u8; pkind = SYM_FN; pline = tok_line
        } else if tok_h == KW_CLASS {
          pstate = 3u8; pkind = SYM_CLASS; pline = tok_line
        } else if tok_h == KW_IMPORT && brace_depth == 0u32 {
          import_count = import_count + 1u64
        } else if tok_h == KW_REQUIRE {
          import_count = import_count + 1u64
        } else if cur_fn == NONE_U32 && b_top > 0usize && work[160usize + b_top - 1usize] == (SYM_CLASS as u32) && brace_depth == work[96usize + b_top - 1usize] {
          if !is_non_call_kw_h(tok_h, tok_len) {
            pstate = 6u8; pname_off = tok_off; pname_len = tok_len; pline = tok_line
          }
        }
      } else if lang == LANG_CPP {
        if tok_h == KW_STRUCT && cur_fn == NONE_U32 {
          pstate = 3u8; pkind = SYM_STRUCT; pline = tok_line
        } else if tok_h == KW_CLASS && cur_fn == NONE_U32 {
          pstate = 3u8; pkind = SYM_CLASS; pline = tok_line
        } else if cur_fn == NONE_U32 && brace_depth <= 1u32 && paren_depth == 0u32 {
          if !is_non_call_kw_h(tok_h, tok_len) {
            pstate = 6u8; pname_off = tok_off; pname_len = tok_len; pline = tok_line
          }
        }
      }
    }

    prev_tok = tok
    if tok == TOK_IDENT { prev_id_len = tok_len; prev_id_h = tok_h }
  }

  if buf[end - 1usize] != 10u8 {
    if line_has_code { code_lines = code_lines + 1u64 }
    else if line_has_comment { comment_lines = comment_lines + 1u64 }
    else { blank_lines = blank_lines + 1u64 }
  }

  if lang == LANG_PYTHON {
    while py_top > 0usize {
      py_top = py_top - 1usize
      let sidx: usize = work[224usize + py_top] as usize
      if sidx < sym_cap { sym_set_end(sym_pack, sym_base + sidx, last_code_line) }
    }
  }

  st_out[st_base + 0usize] = code_lines + comment_lines + blank_lines
  st_out[st_base + 1usize] = code_lines
  st_out[st_base + 2usize] = comment_lines
  st_out[st_base + 3usize] = blank_lines
  st_out[st_base + 4usize] = import_count
  st_out[st_base + 5usize] = sym_cnt as u64
  st_out[st_base + 6usize] = call_cnt as u64
  st_out[st_base + 7usize] = total_call_sites
  return overflow_flags
}

// Worker processes files w, w+n_workers, w+2*n_workers, ... into its own disjoint slices.
// Returns 0 on exact completion, non-zero bitmask on any capacity overflow.
fn analyze_worker(
  w: usize, n_workers: usize, n_files: usize,
  file_data: &[u8], file_off: &[usize], file_len: &[usize], doc_lang: &[u8],
  w_sym_cap: usize, w_syms: &mut [u64],
  w_call_cap: usize, w_calls: &mut [u64],
  w_st: &mut [u64],
  call_ht: &mut [u64], call_ht_epoch: &mut [u32], work: &mut [u32]
) -> u64 {
  for i in 0usize..4096usize { call_ht_epoch[i] = 0u32 }
  let mut sym_top: usize = 0usize
  let mut call_top: usize = 0usize
  let mut slot: usize = 0usize
  let mut ovf: u64 = 0u64
  let mut fi: usize = w
  while fi < n_files {
    let st_base: usize = slot * 10usize
    let rem_sym: usize = if sym_top < w_sym_cap { w_sym_cap - sym_top } else { 0usize }
    let rem_call: usize = if call_top < w_call_cap { w_call_cap - call_top } else { 0usize }
    let fovf: u64 = analyze_file_pure(
      file_data, file_off[fi], file_len[fi], doc_lang[fi],
      sym_top, rem_sym, w_syms,
      call_top, rem_call, w_calls,
      call_ht, call_ht_epoch, (slot as u32) + 1u32,
      work, w_st, st_base
    )
    ovf = ovf | fovf
    w_st[st_base + 8usize] = sym_top as u64
    w_st[st_base + 9usize] = call_top as u64
    sym_top = sym_top + (w_st[st_base + 5usize] as usize)
    call_top = call_top + (w_st[st_base + 6usize] as usize)
    slot = slot + 1usize
    fi = fi + n_workers
  }
  return ovf
}

// ============================================================================
// 4. Cross-File Call-Graph Builder & Canonical Digest
// ============================================================================

fn next_pow2(v: usize) -> usize {
  let mut p: usize = 64usize
  while p < v && p < 4194304usize { p = p << 1usize }
  return p
}

fn build_call_graph_and_digest(
  n_files: usize, n_workers: usize, w_max_files: usize, w_sym_cap: usize, w_call_cap: usize,
  file_data: &[u8], file_off: &[usize], file_lang: &[u8],
  all_st: &[u64], all_syms: &[u64], all_calls: &[u64],
  fan_in: &mut [u32], fan_out: &mut [u32],
  out_edges: &mut [u64]
) -> u64 {
  for fi in 0usize..n_files {
    fan_in[fi] = 0u32
    fan_out[fi] = 0u32
  }

  let mut total_fn_defs: usize = 0usize
  for fi in 0usize..n_files {
    let w: usize = fi % n_workers
    let slot: usize = fi / n_workers
    let st_base: usize = (w * w_max_files + slot) * 10usize
    let sc: usize = all_st[st_base + 5usize] as usize
    let sb: usize = w * w_sym_cap + (all_st[st_base + 8usize] as usize)
    for si in 0usize..sc {
      let s0: u64 = all_syms[(sb + si) * 3usize]
      if ((s0 & 255u64) as u8) == SYM_FN { total_fn_defs = total_fn_defs + 1usize }
    }
  }

  let mut resolved_edges: u64 = 0u64

  region r_cg {
    let ht_cap: usize = next_pow2(total_fn_defs * 2usize + 128usize)
    let ht_mask: usize = ht_cap - 1usize
    let mut ht_key = alloc<u64>(ht_cap) in r_cg
    let mut ht_cnt = alloc<u32>(ht_cap) in r_cg
    let mut ht_files = alloc<u32>(ht_cap * 8usize) in r_cg
    for i in 0usize..ht_cap { ht_key[i] = 0u64; ht_cnt[i] = 0u32 }

    for fi in 0usize..n_files {
      let w: usize = fi % n_workers
      let slot: usize = fi / n_workers
      let st_base: usize = (w * w_max_files + slot) * 10usize
      let sc: usize = all_st[st_base + 5usize] as usize
      let sb: usize = w * w_sym_cap + (all_st[st_base + 8usize] as usize)
      let fbase: usize = file_off[fi]
      for si in 0usize..sc {
        let s0: u64 = all_syms[(sb + si) * 3usize]
        if ((s0 & 255u64) as u8) != SYM_FN { continue }
        let noff: usize = fbase + ((s0 >> 32u64) as usize)
        let nlen: usize = ((s0 >> 8u64) & 16777215u64) as usize
        let mut h: u64 = fnv1a_64(file_data, noff, nlen)
        if h == 0u64 { h = 1u64 }
        let mut idx: usize = (h as usize) & ht_mask
        let mut probes: usize = 0usize
        while probes < ht_cap {
          let cur: u64 = ht_key[idx]
          if cur == 0u64 {
            ht_key[idx] = h
            ht_cnt[idx] = 1u32
            ht_files[idx * 8usize] = fi as u32
            break
          }
          if cur == h {
            let c: u32 = ht_cnt[idx]
            let mut dup: bool = false
            let lim: usize = if c < MAX_AMBIGUOUS_DEFS { c as usize } else { MAX_AMBIGUOUS_DEFS as usize }
            for k in 0usize..lim {
              if ht_files[idx * 8usize + k] == (fi as u32) { dup = true; break }
            }
            if !dup {
              if c < MAX_AMBIGUOUS_DEFS {
                ht_files[idx * 8usize + (c as usize)] = fi as u32
              }
              ht_cnt[idx] = c + 1u32
            }
            break
          }
          idx = (idx + 1usize) & ht_mask
          probes = probes + 1usize
        }
      }
    }

    let mut seen_mark = alloc<u32>(n_files + 1usize) in r_cg
    for i in 0usize..(n_files + 1usize) { seen_mark[i] = 0u32 }

    for fi in 0usize..n_files {
      let epoch: u32 = (fi as u32) + 1u32
      let w: usize = fi % n_workers
      let slot: usize = fi / n_workers
      let st_base: usize = (w * w_max_files + slot) * 10usize
      let cc: usize = all_st[st_base + 6usize] as usize
      let cb: usize = w * w_call_cap + (all_st[st_base + 9usize] as usize)
      for ci in 0usize..cc {
        let h: u64 = all_calls[cb + ci]
        let mut idx: usize = (h as usize) & ht_mask
        let mut probes: usize = 0usize
        while probes < ht_cap {
          let cur: u64 = ht_key[idx]
          if cur == 0u64 { break }
          if cur == h {
            let dc: u32 = ht_cnt[idx]
            if dc >= 1u32 && dc <= MAX_AMBIGUOUS_DEFS {
              for k in 0usize..(dc as usize) {
                let dst: usize = ht_files[idx * 8usize + k] as usize
                if dst != fi && seen_mark[dst] != epoch {
                  seen_mark[dst] = epoch
                  fan_out[fi] = fan_out[fi] + 1u32
                  fan_in[dst] = fan_in[dst] + 1u32
                  resolved_edges = resolved_edges + 1u64
                }
              }
            }
            break
          }
          idx = (idx + 1usize) & ht_mask
          probes = probes + 1usize
        }
      }
    }
  }

  out_edges[0usize] = resolved_edges

  let mut dig: u64 = 14695981039346656037u64
  dig = mix_u64(dig, n_files as u64)
  dig = mix_u64(dig, resolved_edges)
  for fi in 0usize..n_files {
    let w: usize = fi % n_workers
    let slot: usize = fi / n_workers
    let st_base: usize = (w * w_max_files + slot) * 10usize
    dig = mix_u64(dig, file_lang[fi] as u64)
    for k in 0usize..8usize {
      dig = mix_u64(dig, all_st[st_base + k])
    }
    dig = mix_u64(dig, ((fan_in[fi] as u64) << 32u64) | (fan_out[fi] as u64))
    let sc: usize = all_st[st_base + 5usize] as usize
    let sb: usize = w * w_sym_cap + (all_st[st_base + 8usize] as usize)
    let fbase: usize = file_off[fi]
    for si in 0usize..sc {
      let s0: u64 = all_syms[(sb + si) * 3usize]
      let s1: u64 = all_syms[(sb + si) * 3usize + 1usize]
      let s2: u64 = all_syms[(sb + si) * 3usize + 2usize]
      let noff: usize = fbase + ((s0 >> 32u64) as usize)
      let nlen: usize = ((s0 >> 8u64) & 16777215u64) as usize
      let skind: u64 = s0 & 255u64
      let sstart: u64 = s1 >> 32u64
      let send: u64 = s1 & 4294967295u64
      let nh: u64 = fnv1a_64(file_data, noff, nlen)
      dig = mix_u64(dig, nh)
      let packed1: u64 = (skind << 48u64) | (sstart << 24u64) | send
      dig = mix_u64(dig, packed1)
      dig = mix_u64(dig, s2)
    }
  }
  return dig
}

// ============================================================================
// 5. Core Pipeline (Scan / Bench) & Output Formatting
// ============================================================================

fn run_pipeline(
  root: &[u8], root_len: usize,
  jobs: usize, top_k: usize, as_json: bool, is_bench: bool, color: bool
) -> i32 {
  region r_main {
    let max_docs: usize = 32768usize
    let path_pool_cap: usize = 4194304usize
    let mut path_pool = alloc<u8>(path_pool_cap) in r_main
    let mut doc_path_off = alloc<u32>(max_docs) in r_main
    let mut doc_path_len = alloc<u32>(max_docs) in r_main
    let mut doc_lang = alloc<u8>(max_docs) in r_main
    let mut is_single = alloc<u8>(1usize) in r_main
    is_single[0usize] = 0u8

    let n_docs_i: i64 = discover_files(
      root, root_len, path_pool, path_pool_cap,
      doc_path_off, doc_path_len, doc_lang, max_docs, is_single
    )
    if n_docs_i < 0i64 {
      stderr_str("phase_ast: cannot open or unsupported path: ")
      stderr_slice(root, 0usize, root_len)
      stderr_str("\n")
      return 1i32
    }
    let n_files: usize = n_docs_i as usize
    if n_files == 0usize {
      stderr_str("phase_ast: no supported source files found under: ")
      stderr_slice(root, 0usize, root_len)
      stderr_str("\n")
      return 1i32
    }

    let mut file_off = alloc<usize>(n_files) in r_main
    let mut file_len = alloc<usize>(n_files) in r_main
    let mut full_buf = alloc<u8>(4096usize) in r_main
    let mut total_bytes: usize = 0usize

    for fi in 0usize..n_files {
      let fl: i64 = if is_single[0usize] == 1u8 {
        build_full_path(root, root_len, path_pool, 0usize, 0usize, full_buf, 4096usize)
      } else {
        build_full_path(
          root, root_len, path_pool, doc_path_off[fi] as usize, doc_path_len[fi] as usize,
          full_buf, 4096usize
        )
      }
      if fl < 0i64 {
        stderr_str("phase_ast: path exceeds 4095 bytes\n")
        return 1i32
      }
      let fd: i32 = open_ro(&full_buf[0usize..(fl as usize)])
      if fd < 0i32 {
        stderr_str("phase_ast: failed to open file: ")
        stderr_slice(path_pool, doc_path_off[fi] as usize, doc_path_len[fi] as usize)
        stderr_str("\n")
        return 1i32
      }
      let sz: i64 = lseek_fd(fd, 0i64, seek_end())
      let _cl: i32 = close_fd(fd)
      if sz < 0i64 {
        stderr_str("phase_ast: failed to stat file\n")
        return 1i32
      }
      file_off[fi] = total_bytes
      file_len[fi] = sz as usize
      total_bytes = total_bytes + (sz as usize)
    }

    let data_cap: usize = if total_bytes > 0usize { total_bytes } else { 1usize }
    let mut file_data = alloc<u8>(data_cap) in r_main

    for fi in 0usize..n_files {
      if file_len[fi] == 0usize { continue }
      let fl: i64 = if is_single[0usize] == 1u8 {
        build_full_path(root, root_len, path_pool, 0usize, 0usize, full_buf, 4096usize)
      } else {
        build_full_path(
          root, root_len, path_pool, doc_path_off[fi] as usize, doc_path_len[fi] as usize,
          full_buf, 4096usize
        )
      }
      if fl < 0i64 {
        stderr_str("phase_ast: path exceeds 4095 bytes\n")
        return 1i32
      }
      let got: i64 = read_file_exact(full_buf, file_data, file_off[fi], data_cap)
      if got != (file_len[fi] as i64) {
        stderr_str("phase_ast: failed to read file: ")
        stderr_slice(path_pool, doc_path_off[fi] as usize, doc_path_len[fi] as usize)
        stderr_str("\n")
        return 1i32
      }
    }

    // Use 120 disjoint shards (8x15 cores) with explicit #tile(120) so GCD work-steals
    // every shard instead of coalescing 64 shards into 16 coarse chunks.
    // Compute exact max_w_bytes per shard so dense single-file inputs never under-allocate.
    let n_workers: usize = if jobs <= 1usize || n_files <= 1usize { 1usize } else { 120usize }
    let mut w_bytes = alloc<usize>(n_workers) in r_main
    for w in 0usize..n_workers { w_bytes[w] = 0usize }
    for fi in 0usize..n_files {
      let w: usize = fi % n_workers
      w_bytes[w] = w_bytes[w] + file_len[fi]
    }
    let mut max_w_bytes: usize = 0usize
    for w in 0usize..n_workers {
      if w_bytes[w] > max_w_bytes { max_w_bytes = w_bytes[w] }
    }

    let w_max_files: usize = (n_files / n_workers) + 1usize
    let w_st_stride: usize = w_max_files * 10usize
    let mut w_sym_cap: usize = (max_w_bytes / 16usize) + 2048usize
    let mut w_call_cap: usize = (max_w_bytes / 12usize) + 4096usize
    // Exact mathematical worst-case bounds (shortest symbol >= 4 B, shortest call >= 3 B)
    let worst_sym_cap: usize = (max_w_bytes / 4usize) + 64usize
    let worst_call_cap: usize = (max_w_bytes / 3usize) + 64usize
    if w_sym_cap > worst_sym_cap { w_sym_cap = worst_sym_cap }
    if w_call_cap > worst_call_cap { w_call_cap = worst_call_cap }

    // Attempt 1 (fast compact slab); if any dense file overflows, retry once at exact worst-case bounds.
    let mut attempt: usize = 0usize
    while attempt < 2usize {
      region r_pass {
        let w_sym_u64_stride: usize = w_sym_cap * 3usize
        let mut all_syms = alloc<u64>(n_workers * w_sym_u64_stride) in r_pass
        let mut all_calls = alloc<u64>(n_workers * w_call_cap) in r_pass
        let mut all_st = alloc<u64>(n_workers * w_st_stride) in r_pass
        let mut all_ht = alloc<u64>(n_workers * 4096usize) in r_pass
        let mut all_epoch = alloc<u32>(n_workers * 4096usize) in r_pass
        let mut all_work = alloc<u32>(n_workers * 512usize) in r_pass
        let mut w_ovf = alloc<u64>(n_workers) in r_pass
        let mut fan_in = alloc<u32>(n_files) in r_pass
        let mut fan_out = alloc<u32>(n_files) in r_pass
        let mut edges_out = alloc<u64>(1usize) in r_pass

        let t0: u64 = now_ns()
        if n_workers <= 1usize {
          w_ovf[0usize] = analyze_worker(
            0usize, 1usize, n_files,
            file_data, file_off, file_len, doc_lang,
            w_sym_cap, &mut all_syms[0usize..w_sym_u64_stride],
            w_call_cap, &mut all_calls[0usize..w_call_cap],
            &mut all_st[0usize..w_st_stride],
            &mut all_ht[0usize..4096usize],
            &mut all_epoch[0usize..4096usize],
            &mut all_work[0usize..512usize]
          )
        } else {
          #tile(120)
          par for w in 0usize..n_workers {
            let mut ovf_res: u64 = 0u64
            for _u in 0usize..1usize {
              ovf_res = analyze_worker(
                w, n_workers, n_files,
                file_data, file_off, file_len, doc_lang,
                w_sym_cap, &mut all_syms[(w * w_sym_u64_stride)..((w + 1usize) * w_sym_u64_stride)],
                w_call_cap, &mut all_calls[(w * w_call_cap)..((w + 1usize) * w_call_cap)],
                &mut all_st[(w * w_st_stride)..((w + 1usize) * w_st_stride)],
                &mut all_ht[(w * 4096usize)..((w + 1usize) * 4096usize)],
                &mut all_epoch[(w * 4096usize)..((w + 1usize) * 4096usize)],
                &mut all_work[(w * 512usize)..((w + 1usize) * 512usize)]
              )
            }
            w_ovf[w] = ovf_res
          }
        }

        let mut any_ovf: u64 = 0u64
        for w in 0usize..n_workers { any_ovf = any_ovf | w_ovf[w] }

        if any_ovf != 0u64 {
          if (any_ovf & 4u64) != 0u64 || attempt == 1usize {
            stderr_str("phase_ast: capacity exceeded (refusing silent truncation)\n")
            return 1i32
          }
          w_sym_cap = worst_sym_cap
          w_call_cap = worst_call_cap
          attempt = attempt + 1usize
          continue
        }

        let digest: u64 = build_call_graph_and_digest(
          n_files, n_workers, w_max_files, w_sym_cap, w_call_cap,
          file_data, file_off, doc_lang, all_st, all_syms, all_calls,
          fan_in, fan_out, edges_out
        )
        let t1: u64 = now_ns()
        let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }

    let mut lang_files = alloc<u64>(5usize) in r_main
    let mut lang_code = alloc<u64>(5usize) in r_main
    let mut lang_comment = alloc<u64>(5usize) in r_main
    let mut lang_blank = alloc<u64>(5usize) in r_main
    let mut lang_syms = alloc<u64>(5usize) in r_main
    let mut kind_cnt = alloc<u64>(5usize) in r_main
    for i in 0usize..5usize {
      lang_files[i] = 0u64; lang_code[i] = 0u64; lang_comment[i] = 0u64
      lang_blank[i] = 0u64; lang_syms[i] = 0u64; kind_cnt[i] = 0u64
    }

    let mut tot_lines: u64 = 0u64
    let mut tot_code: u64 = 0u64
    let mut tot_comment: u64 = 0u64
    let mut tot_blank: u64 = 0u64
    let mut tot_imports: u64 = 0u64
    let mut tot_syms: u64 = 0u64
    let mut tot_calls: u64 = 0u64
    let mut fn_cnt: u64 = 0u64
    let mut sum_cx: u64 = 0u64
    let mut max_cx: u64 = 0u64
    let mut max_depth: u64 = 0u64

    for fi in 0usize..n_files {
      let w: usize = fi % n_workers
      let slot: usize = fi / n_workers
      let st_base: usize = (w * w_max_files + slot) * 10usize
      let lg: usize = doc_lang[fi] as usize
      let tl: u64 = all_st[st_base + 0usize]
      let cl: u64 = all_st[st_base + 1usize]
      let cml: u64 = all_st[st_base + 2usize]
      let bl: u64 = all_st[st_base + 3usize]
      let imp: u64 = all_st[st_base + 4usize]
      let sc: u64 = all_st[st_base + 5usize]
      let tcs: u64 = all_st[st_base + 7usize]
      tot_lines = tot_lines + tl
      tot_code = tot_code + cl
      tot_comment = tot_comment + cml
      tot_blank = tot_blank + bl
      tot_imports = tot_imports + imp
      tot_syms = tot_syms + sc
      tot_calls = tot_calls + tcs
      if lg < 5usize {
        lang_files[lg] = lang_files[lg] + 1u64
        lang_code[lg] = lang_code[lg] + cl
        lang_comment[lg] = lang_comment[lg] + cml
        lang_blank[lg] = lang_blank[lg] + bl
        lang_syms[lg] = lang_syms[lg] + sc
      }
      let sb: usize = w * w_sym_cap + (all_st[st_base + 8usize] as usize)
      for si in 0usize..(sc as usize) {
        let s0: u64 = all_syms[(sb + si) * 3usize]
        let s2: u64 = all_syms[(sb + si) * 3usize + 2usize]
        let sk: usize = (s0 & 255u64) as usize
        if sk < 5usize { kind_cnt[sk] = kind_cnt[sk] + 1u64 }
        if sk == (SYM_FN as usize) {
          fn_cnt = fn_cnt + 1u64
          let cx: u64 = s2 >> 32u64
          let dp: u64 = s2 & 4294967295u64
          sum_cx = sum_cx + cx
          if cx > max_cx { max_cx = cx }
          if dp > max_depth { max_depth = dp }
        }
      }
    }

    if is_bench {
      let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
      let mibs_100: u64 = ((total_bytes as u64) * 95367u64) / dt_ns
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
      stdout_str("PHASE_AST BENCH"); stdout_esc(color, "[0m")
      stdout_str(" files="); stdout_u64(n_files as u64)
      stdout_str(" bytes="); stdout_u64(total_bytes as u64)
      stdout_str(" jobs="); stdout_u64(jobs as u64)
      stdout_str(" code="); stdout_u64(tot_code)
      stdout_str(" comment="); stdout_u64(tot_comment)
      stdout_str(" blank="); stdout_u64(tot_blank)
      stdout_str(" syms="); stdout_u64(tot_syms)
      stdout_str(" fns="); stdout_u64(fn_cnt)
      stdout_str(" imports="); stdout_u64(tot_imports)
      stdout_str(" edges="); stdout_u64(edges_out[0usize])
      stdout_str(" inner_ms="); stdout_fixed2(ms_100)
      stdout_str(" mib_per_sec="); stdout_fixed2(mibs_100)
      stdout_str(" digest="); stdout_hex_u64(digest)
      stdout_str("\n")
      return 0i32
    }

    let k_lim: usize = if top_k > 64usize { 64usize } else { top_k }
    let mut top_fn_fi = alloc<usize>(64usize) in r_main
    let mut top_fn_gs = alloc<usize>(64usize) in r_main
    let mut top_fn_cx = alloc<u32>(64usize) in r_main
    let mut top_fn_dp = alloc<u32>(64usize) in r_main
    let mut top_fn_cnt: usize = 0usize

    for fi in 0usize..n_files {
      let w: usize = fi % n_workers
      let slot: usize = fi / n_workers
      let st_base: usize = (w * w_max_files + slot) * 10usize
      let sc: usize = all_st[st_base + 5usize] as usize
      let sb: usize = w * w_sym_cap + (all_st[st_base + 8usize] as usize)
      for si in 0usize..sc {
        let s0: u64 = all_syms[(sb + si) * 3usize]
        if ((s0 & 255u64) as u8) != SYM_FN { continue }
        let s2: u64 = all_syms[(sb + si) * 3usize + 2usize]
        let cx: u32 = (s2 >> 32u64) as u32
        let dp: u32 = (s2 & 4294967295u64) as u32
        if k_lim == 0usize { continue }
        let mut ins: usize = top_fn_cnt
        while ins > 0usize {
          let prev_cx: u32 = top_fn_cx[ins - 1usize]
          let prev_dp: u32 = top_fn_dp[ins - 1usize]
          if cx > prev_cx || (cx == prev_cx && dp > prev_dp) {
            if ins < k_lim {
              top_fn_fi[ins] = top_fn_fi[ins - 1usize]
              top_fn_gs[ins] = top_fn_gs[ins - 1usize]
              top_fn_cx[ins] = prev_cx
              top_fn_dp[ins] = prev_dp
            }
            ins = ins - 1usize
          } else { break }
        }
        if ins < k_lim {
          top_fn_fi[ins] = fi
          top_fn_gs[ins] = sb + si
          top_fn_cx[ins] = cx
          top_fn_dp[ins] = dp
          if top_fn_cnt < k_lim { top_fn_cnt = top_fn_cnt + 1usize }
        }
      }
    }

    let mut top_hub_fi = alloc<usize>(64usize) in r_main
    let mut top_hub_deg = alloc<u32>(64usize) in r_main
    let mut top_hub_in = alloc<u32>(64usize) in r_main
    let mut top_hub_cnt: usize = 0usize

    for fi in 0usize..n_files {
      let deg: u32 = fan_in[fi] + fan_out[fi]
      if deg == 0u32 || k_lim == 0usize { continue }
      let fin: u32 = fan_in[fi]
      let mut ins: usize = top_hub_cnt
      while ins > 0usize {
        let pdeg: u32 = top_hub_deg[ins - 1usize]
        let pin: u32 = top_hub_in[ins - 1usize]
        if deg > pdeg || (deg == pdeg && fin > pin) {
          if ins < k_lim {
            top_hub_fi[ins] = top_hub_fi[ins - 1usize]
            top_hub_deg[ins] = pdeg
            top_hub_in[ins] = pin
          }
          ins = ins - 1usize
        } else { break }
      }
      if ins < k_lim {
        top_hub_fi[ins] = fi
        top_hub_deg[ins] = deg
        top_hub_in[ins] = fin
        if top_hub_cnt < k_lim { top_hub_cnt = top_hub_cnt + 1usize }
      }
    }

    let avg_cx_100: u64 = if fn_cnt > 0u64 { (sum_cx * 100u64 + (fn_cnt / 2u64)) / fn_cnt } else { 0u64 }

    if as_json {
      stdout_str("{\"files\":"); stdout_u64(n_files as u64)
      stdout_str(",\"bytes\":"); stdout_u64(total_bytes as u64)
      stdout_str(",\"sloc\":{\"total\":"); stdout_u64(tot_lines)
      stdout_str(",\"code\":"); stdout_u64(tot_code)
      stdout_str(",\"comment\":"); stdout_u64(tot_comment)
      stdout_str(",\"blank\":"); stdout_u64(tot_blank)
      stdout_str("},\"symbols\":{\"total\":"); stdout_u64(tot_syms)
      stdout_str(",\"fn\":"); stdout_u64(kind_cnt[0usize])
      stdout_str(",\"struct\":"); stdout_u64(kind_cnt[1usize])
      stdout_str(",\"class\":"); stdout_u64(kind_cnt[2usize])
      stdout_str(",\"trait\":"); stdout_u64(kind_cnt[3usize])
      stdout_str(",\"impl\":"); stdout_u64(kind_cnt[4usize])
      stdout_str("},\"imports\":"); stdout_u64(tot_imports)
      stdout_str(",\"complexity\":{\"max\":"); stdout_u64(max_cx)
      stdout_str(",\"avg\":"); stdout_fixed2(avg_cx_100)
      stdout_str(",\"max_depth\":"); stdout_u64(max_depth)
      stdout_str("},\"call_graph\":{\"call_sites\":"); stdout_u64(tot_calls)
      stdout_str(",\"cross_file_edges\":"); stdout_u64(edges_out[0usize])
      stdout_str("},\"languages\":[")
      let mut first_lg: bool = true
      for lg in 0usize..5usize {
        if lang_files[lg] == 0u64 { continue }
        if !first_lg { stdout_str(",") }
        first_lg = false
        stdout_str("{\"lang\":\""); stdout_str(lang_name(lg as u8))
        stdout_str("\",\"files\":"); stdout_u64(lang_files[lg])
        stdout_str(",\"code\":"); stdout_u64(lang_code[lg])
        stdout_str(",\"comment\":"); stdout_u64(lang_comment[lg])
        stdout_str(",\"blank\":"); stdout_u64(lang_blank[lg])
        stdout_str(",\"symbols\":"); stdout_u64(lang_syms[lg])
        stdout_str("}")
      }
      stdout_str("],\"top_complex\":[")
      for i in 0usize..top_fn_cnt {
        if i > 0usize { stdout_str(",") }
        let fi: usize = top_fn_fi[i]
        let gs: usize = top_fn_gs[i]
        let s0: u64 = all_syms[gs * 3usize]
        let s1: u64 = all_syms[gs * 3usize + 1usize]
        let s2: u64 = all_syms[gs * 3usize + 2usize]
        let fbase: usize = file_off[fi]
        stdout_str("{\"file\":")
        stdout_json_str(path_pool, doc_path_off[fi] as usize, doc_path_len[fi] as usize)
        stdout_str(",\"name\":")
        stdout_json_str(file_data, fbase + ((s0 >> 32u64) as usize), ((s0 >> 8u64) & 16777215u64) as usize)
        stdout_str(",\"start\":"); stdout_u64(s1 >> 32u64)
        stdout_str(",\"end\":"); stdout_u64(s1 & 4294967295u64)
        stdout_str(",\"cx\":"); stdout_u64(s2 >> 32u64)
        stdout_str(",\"depth\":"); stdout_u64(s2 & 4294967295u64)
        stdout_str("}")
      }
      stdout_str("],\"top_hubs\":[")
      for i in 0usize..top_hub_cnt {
        if i > 0usize { stdout_str(",") }
        let fi: usize = top_hub_fi[i]
        stdout_str("{\"file\":")
        stdout_json_str(path_pool, doc_path_off[fi] as usize, doc_path_len[fi] as usize)
        stdout_str(",\"fan_in\":"); stdout_u64(fan_in[fi] as u64)
        stdout_str(",\"fan_out\":"); stdout_u64(fan_out[fi] as u64)
        stdout_str("}")
      }
      stdout_str("],\"digest\":\""); stdout_hex_u64(digest); stdout_str("\"}\n")
    } else {
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
      stdout_str("PHASE_AST SUMMARY"); stdout_esc(color, "[0m")
      stdout_str(" files="); stdout_u64(n_files as u64)
      stdout_str(" bytes="); stdout_u64(total_bytes as u64)
      stdout_str(" sloc="); stdout_u64(tot_code)
      stdout_str(" comment="); stdout_u64(tot_comment)
      stdout_str(" blank="); stdout_u64(tot_blank)
      stdout_str(" syms="); stdout_u64(tot_syms)
      stdout_str(" fns="); stdout_u64(fn_cnt)
      stdout_str(" imports="); stdout_u64(tot_imports)
      stdout_str(" max_cx="); stdout_u64(max_cx)
      stdout_str(" avg_cx="); stdout_fixed2(avg_cx_100)
      stdout_str(" max_depth="); stdout_u64(max_depth)
      stdout_str(" edges="); stdout_u64(edges_out[0usize])
      stdout_str(" digest="); stdout_hex_u64(digest)
      stdout_str("\n")

      stdout_esc(color, "[38;2;56;189;248m")
      stdout_str("Languages:\n"); stdout_esc(color, "[0m")
      for lg in 0usize..5usize {
        if lang_files[lg] == 0u64 { continue }
        stdout_str("  "); stdout_str(lang_name(lg as u8))
        stdout_str(": files="); stdout_u64(lang_files[lg])
        stdout_str(" code="); stdout_u64(lang_code[lg])
        stdout_str(" comment="); stdout_u64(lang_comment[lg])
        stdout_str(" blank="); stdout_u64(lang_blank[lg])
        stdout_str(" syms="); stdout_u64(lang_syms[lg])
        stdout_str("\n")
      }

      if top_fn_cnt > 0usize {
        stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("Top Complex Functions:\n"); stdout_esc(color, "[0m")
        for i in 0usize..top_fn_cnt {
          let fi: usize = top_fn_fi[i]
          let gs: usize = top_fn_gs[i]
          let s0: u64 = all_syms[gs * 3usize]
          let s1: u64 = all_syms[gs * 3usize + 1usize]
          let s2: u64 = all_syms[gs * 3usize + 2usize]
          let fbase: usize = file_off[fi]
          stdout_str("  cx="); stdout_u64(s2 >> 32u64)
          stdout_str(" depth="); stdout_u64(s2 & 4294967295u64)
          stdout_str(" "); stdout_slice(file_data, fbase + ((s0 >> 32u64) as usize), ((s0 >> 8u64) & 16777215u64) as usize)
          stdout_str(" ("); stdout_slice(path_pool, doc_path_off[fi] as usize, doc_path_len[fi] as usize)
          stdout_str(":"); stdout_u64(s1 >> 32u64)
          stdout_str("-"); stdout_u64(s1 & 4294967295u64)
          stdout_str(")\n")
        }
      }

      if top_hub_cnt > 0usize {
        stdout_esc(color, "[38;2;168;85;247m")
        stdout_str("Top Call-Graph Hubs:\n"); stdout_esc(color, "[0m")
        for i in 0usize..top_hub_cnt {
          let fi: usize = top_hub_fi[i]
          stdout_str("  in="); stdout_u64(fan_in[fi] as u64)
          stdout_str(" out="); stdout_u64(fan_out[fi] as u64)
          stdout_str(" "); stdout_slice(path_pool, doc_path_off[fi] as usize, doc_path_len[fi] as usize)
          stdout_str("\n")
        }
      }
    }
    return 0i32
      }
    }
    return 1i32
  }
}

// ============================================================================
// 6. Synthetic Torture Corpus Selftest (All 5 Languages + Cross-File Graph)
// ============================================================================

fn copy_str_into(dst: &mut [u8], off: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { dst[off + i] = str_byte(s, i) }
  return n
}

fn run_selftest(color: bool) -> i32 {
  region r_st {
    let n_files: usize = 5usize
    let mut data = alloc<u8>(8192usize) in r_st
    let mut foff = alloc<usize>(n_files) in r_st
    let mut flen = alloc<usize>(n_files) in r_st
    let mut flang = alloc<u8>(n_files) in r_st
    let mut cursor: usize = 0usize

    // File 0: Phase torture
    foff[0usize] = cursor
    flang[0usize] = LANG_PHASE
    cursor = cursor + copy_str_into(data, cursor, "use core::io;\n")
    cursor = cursor + copy_str_into(data, cursor, "/* outer /* inner fn fake_nested() { if a && b {} } */ still comment */\n")
    cursor = cursor + copy_str_into(data, cursor, "// fn fake_line() { while x {} }\n")
    cursor = cursor + copy_str_into(data, cursor, "\n")
    cursor = cursor + copy_str_into(data, cursor, "struct Node { v: i32 }\n")
    cursor = cursor + copy_str_into(data, cursor, "trait Eval { fn step(x: i32) -> i32; }\n")
    cursor = cursor + copy_str_into(data, cursor, "impl<T> Node {\n")
    cursor = cursor + copy_str_into(data, cursor, "  fn run_ph(a: i32, b: i32) -> i32 {\n")
    cursor = cursor + copy_str_into(data, cursor, "    let s = \"fn fake_str() { if x || y {} } \\\"quoted\\\"\";\n")
    cursor = cursor + copy_str_into(data, cursor, "    let c = '\\'';\n")
    cursor = cursor + copy_str_into(data, cursor, "    if a > 0 && b > 0 {\n")
    cursor = cursor + copy_str_into(data, cursor, "      while a > 1 {\n")
    cursor = cursor + copy_str_into(data, cursor, "        for i in 0..b {\n")
    cursor = cursor + copy_str_into(data, cursor, "          if i == 2 || a == 3 { helper_rs(i); }\n")
    cursor = cursor + copy_str_into(data, cursor, "        }\n")
    cursor = cursor + copy_str_into(data, cursor, "      }\n")
    cursor = cursor + copy_str_into(data, cursor, "    }\n")
    cursor = cursor + copy_str_into(data, cursor, "    return 0\n")
    cursor = cursor + copy_str_into(data, cursor, "  }\n")
    cursor = cursor + copy_str_into(data, cursor, "}\n")
    flen[0usize] = cursor - foff[0usize]

    // File 1: Rust torture
    foff[1usize] = cursor
    flang[1usize] = LANG_RUST
    cursor = cursor + copy_str_into(data, cursor, "use std::fmt;\n")
    cursor = cursor + copy_str_into(data, cursor, "/* c1 /* c2 fn fake_rs() {} */ */\n")
    cursor = cursor + copy_str_into(data, cursor, "fn helper_rs<'a>(x: &'a str) -> usize {\n")
    cursor = cursor + copy_str_into(data, cursor, "  let raw = r#\"fn fake_raw() { if a && b {} }\"#;\n")
    cursor = cursor + copy_str_into(data, cursor, "  let raw2 = br##\"fn fake_raw2() \"# still raw\"##;\n")
    cursor = cursor + copy_str_into(data, cursor, "  if x.len() > 0 || raw.len() > 0 { cpp_calc(1); }\n")
    cursor = cursor + copy_str_into(data, cursor, "  return raw2.len();\n")
    cursor = cursor + copy_str_into(data, cursor, "}\n")
    flen[1usize] = cursor - foff[1usize]

    // File 2: C++ torture
    foff[2usize] = cursor
    flang[2usize] = LANG_CPP
    cursor = cursor + copy_str_into(data, cursor, "#include <vector>\n")
    cursor = cursor + copy_str_into(data, cursor, "#include \"local.h\"\n")
    cursor = cursor + copy_str_into(data, cursor, "class Engine {\n")
    cursor = cursor + copy_str_into(data, cursor, "  int cpp_calc(int x) const {\n")
    cursor = cursor + copy_str_into(data, cursor, "    const char* s = R\"delim(int fake_cpp() { return a ? b : c; })delim\";\n")
    cursor = cursor + copy_str_into(data, cursor, "    return (x > 0 && x < 10) ? (x == 5 ? py_worker(x) : 2) : 0;\n")
    cursor = cursor + copy_str_into(data, cursor, "  }\n")
    cursor = cursor + copy_str_into(data, cursor, "};\n")
    flen[2usize] = cursor - foff[2usize]

    // File 3: Python torture
    foff[3usize] = cursor
    flang[3usize] = LANG_PYTHON
    cursor = cursor + copy_str_into(data, cursor, "import os\n")
    cursor = cursor + copy_str_into(data, cursor, "from sys import argv\n")
    cursor = cursor + copy_str_into(data, cursor, "# def fake_py_comment():\n")
    cursor = cursor + copy_str_into(data, cursor, "class PyRunner:\n")
    cursor = cursor + copy_str_into(data, cursor, "    \"\"\"def fake_doc():\n")
    cursor = cursor + copy_str_into(data, cursor, "    if a and b: pass\n")
    cursor = cursor + copy_str_into(data, cursor, "    \"\"\"\n")
    cursor = cursor + copy_str_into(data, cursor, "    def py_worker(self, n):\n")
    cursor = cursor + copy_str_into(data, cursor, "        s = r\"def fake_raw(): \\\"still\\\"\"\n")
    cursor = cursor + copy_str_into(data, cursor, "        if n > 0 and n < 10:\n")
    cursor = cursor + copy_str_into(data, cursor, "            for i in range(n):\n")
    cursor = cursor + copy_str_into(data, cursor, "                if i == 1 or i == 2:\n")
    cursor = cursor + copy_str_into(data, cursor, "                    js_entry(i)\n")
    cursor = cursor + copy_str_into(data, cursor, "        elif n < 0:\n")
    cursor = cursor + copy_str_into(data, cursor, "            return -1\n")
    cursor = cursor + copy_str_into(data, cursor, "        return 0\n")
    flen[3usize] = cursor - foff[3usize]

    // File 4: JS/TS torture
    foff[4usize] = cursor
    flang[4usize] = LANG_JS
    cursor = cursor + copy_str_into(data, cursor, "import { x } from \"./mod\";\n")
    cursor = cursor + copy_str_into(data, cursor, "class App {\n")
    cursor = cursor + copy_str_into(data, cursor, "  js_entry(v) {\n")
    cursor = cursor + copy_str_into(data, cursor, "    const t = `function fake_tpl() {} ${v > 0 ? run_ph(v, 1) : 0} /* not comment */`;\n")
    cursor = cursor + copy_str_into(data, cursor, "    return v?.ok ?? (v > 1 && v < 9 ? 1 : 0);\n")
    cursor = cursor + copy_str_into(data, cursor, "  }\n")
    cursor = cursor + copy_str_into(data, cursor, "}\n")
    flen[4usize] = cursor - foff[4usize]

    let mut all_syms = alloc<u64>(512usize * 3usize) in r_st
    let mut all_calls = alloc<u64>(512usize) in r_st
    let mut all_st = alloc<u64>(n_files * 10usize) in r_st
    let mut ht = alloc<u64>(4096usize) in r_st
    let mut epoch = alloc<u32>(4096usize) in r_st
    let mut work = alloc<u32>(512usize) in r_st
    let mut fan_in = alloc<u32>(n_files) in r_st
    let mut fan_out = alloc<u32>(n_files) in r_st
    let mut edges_out = alloc<u64>(1usize) in r_st

    let _ovf: u64 = analyze_worker(
      0usize, 1usize, n_files,
      data, foff, flen, flang,
      512usize, all_syms, 512usize, all_calls,
      all_st, ht, epoch, work
    )

    let digest: u64 = build_call_graph_and_digest(
      n_files, 1usize, n_files, 512usize, 512usize,
      data, foff, flang, all_st, all_syms, all_calls,
      fan_in, fan_out, edges_out
    )

    let mut passed: u64 = 0u64
    let total_checks: u64 = 12u64

    // File 0: Phase
    let s0_base: usize = all_st[8usize] as usize
    let ph_run_s1: u64 = all_syms[(s0_base + 4usize) * 3usize + 1usize]
    let ph_run_s2: u64 = all_syms[(s0_base + 4usize) * 3usize + 2usize]
    if all_st[0usize] == 20u64 && all_st[1usize] == 17u64 && all_st[2usize] == 2u64 && all_st[3usize] == 1u64 { passed = passed + 1u64 }
    if all_st[5usize] == 5u64 && all_st[4usize] == 1u64 { passed = passed + 1u64 }
    if (ph_run_s2 >> 32u64) == 7u64 && (ph_run_s2 & 4294967295u64) == 4u64 && (ph_run_s1 >> 32u64) == 8u64 && (ph_run_s1 & 4294967295u64) == 19u64 { passed = passed + 1u64 }

    // File 1: Rust
    let s1_base: usize = all_st[10usize + 8usize] as usize
    let rs_cx: u64 = all_syms[s1_base * 3usize + 2usize] >> 32u64
    if all_st[10usize + 5usize] == 1u64 && rs_cx == 3u64 && all_st[10usize + 4usize] == 1u64 { passed = passed + 1u64 }

    // File 2: C++
    let s2_base: usize = all_st[20usize + 8usize] as usize
    let cpp_cx: u64 = all_syms[(s2_base + 1usize) * 3usize + 2usize] >> 32u64
    if all_st[20usize + 4usize] == 2u64 && all_st[20usize + 5usize] == 2u64 { passed = passed + 1u64 }
    if cpp_cx == 4u64 { passed = passed + 1u64 }

    // File 3: Python
    let s3_base: usize = all_st[30usize + 8usize] as usize
    let py_s2: u64 = all_syms[(s3_base + 1usize) * 3usize + 2usize]
    if all_st[30usize + 4usize] == 2u64 && all_st[30usize + 5usize] == 2u64 { passed = passed + 1u64 }
    if (py_s2 >> 32u64) == 7u64 && (py_s2 & 4294967295u64) == 3u64 { passed = passed + 1u64 }

    // File 4: JS/TS
    let s4_base: usize = all_st[40usize + 8usize] as usize
    let js_cx: u64 = all_syms[(s4_base + 1usize) * 3usize + 2usize] >> 32u64
    if all_st[40usize + 4usize] == 1u64 && all_st[40usize + 5usize] == 2u64 { passed = passed + 1u64 }
    if js_cx == 4u64 { passed = passed + 1u64 }

    // Cross-file 5-cycle
    if edges_out[0usize] == 5u64 { passed = passed + 1u64 }
    let mut all_one: bool = true
    for fi in 0usize..5usize {
      if fan_in[fi] != 1u32 || fan_out[fi] != 1u32 { all_one = false }
    }
    if all_one { passed = passed + 1u64 }

    if passed == total_checks {
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("SELFTEST PASS"); stdout_esc(color, "[0m")
      stdout_str(" passed="); stdout_u64(passed); stdout_str("/"); stdout_u64(total_checks)
      stdout_str(" edges="); stdout_u64(edges_out[0usize])
      stdout_str(" digest="); stdout_hex_u64(digest)
      stdout_str("\n")
      return 0i32
    } else {
      stderr_str("SELFTEST FAIL\n")
      stdout_str("passed="); stdout_u64(passed); stdout_str("/"); stdout_u64(total_checks)
      stdout_str(" ph_sym="); stdout_u64(all_st[5usize])
      stdout_str(" ph_cx="); stdout_u64(ph_run_s2 >> 32u64)
      stdout_str(" ph_dp="); stdout_u64(ph_run_s2 & 4294967295u64)
      stdout_str(" rs_cx="); stdout_u64(rs_cx)
      stdout_str(" cpp_cx="); stdout_u64(cpp_cx)
      stdout_str(" py_cx="); stdout_u64(py_s2 >> 32u64)
      stdout_str(" py_dp="); stdout_u64(py_s2 & 4294967295u64)
      stdout_str(" js_cx="); stdout_u64(js_cx)
      stdout_str(" edges="); stdout_u64(edges_out[0usize])
      stdout_str("\n")
      return 1i32
    }
  }
}

// ============================================================================
// 7. CLI Entrypoint (0=ok, 1=data/path error, 2=CLI usage error)
// ============================================================================

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  return slice_eq_lit(buf, 0usize, len, lit)
}

fn parse_pos_usize(buf: &[u8], len: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut v: i64 = 0i64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10i64 + ((c - 48u8) as i64)
    if v > 1000000i64 { return -1i64 }
  }
  return v
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_ast"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Multi-Language AST, Complexity & Call-Graph Analyzer\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ast scan <path> [--json] [--top N] [--jobs 1|15|par] [--no-color]\n")
  stdout_str("  phase_ast bench <dir> [--jobs 1|15|par] [--no-color]\n")
  stdout_str("  phase_ast selftest [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut target = alloc<u8>(4096usize) in mr
    let mut target_len: usize = 0usize
    let mut jobs: usize = 15usize
    let mut top_k: usize = 10usize
    let mut as_json: bool = false
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let n_i: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if n_i < 0i64 { 0usize } else { n_i as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--json") {
        as_json = true
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_ast: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn_i: i64 = cli_arg_bytes(ai, tmp)
        let vn: usize = if vn_i < 0i64 { 0usize } else { vn_i as usize }
        if arg_eq(tmp, vn, "par") {
          jobs = 15usize
        } else {
          let v: i64 = parse_pos_usize(tmp, vn)
          if v <= 0i64 || v > 256i64 { stderr_str("phase_ast: invalid --jobs\n"); return 2i32 }
          jobs = v as usize
        }
      } else if arg_eq(tmp, n, "--top") {
        if ai + 1usize >= argc { stderr_str("phase_ast: --top requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn_i: i64 = cli_arg_bytes(ai, tmp)
        let vn: usize = if vn_i < 0i64 { 0usize } else { vn_i as usize }
        let v: i64 = parse_pos_usize(tmp, vn)
        if v < 0i64 || v > 64i64 { stderr_str("phase_ast: --top must be 0..64\n"); return 2i32 }
        top_k = v as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_ast: unknown flag: ")
        stderr_slice(tmp, 0usize, n)
        stderr_str("\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_ast: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if target_len == 0usize {
        if n > 4095usize { stderr_str("phase_ast: path too long\n"); return 2i32 }
        for k in 0usize..n { target[k] = tmp[k] }
        target_len = n
      } else {
        stderr_str("phase_ast: unexpected extra argument: ")
        stderr_slice(tmp, 0usize, n)
        stderr_str("\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if target_len > 0usize { stderr_str("phase_ast: selftest takes no path\n"); return 2i32 }
      return run_selftest(color)
    } else if arg_eq(cmd, cmd_len, "scan") {
      if target_len == 0usize { stderr_str("phase_ast: scan requires <path>\n"); return 2i32 }
      return run_pipeline(target, target_len, jobs, top_k, as_json, false, color)
    } else if arg_eq(cmd, cmd_len, "bench") {
      if target_len == 0usize { stderr_str("phase_ast: bench requires <dir>\n"); return 2i32 }
      return run_pipeline(target, target_len, jobs, top_k, false, true, color)
    } else {
      stderr_str("phase_ast: unknown command: ")
      stderr_slice(cmd, 0usize, cmd_len)
      stderr_str("\n")
      return 2i32
    }
  }
}
