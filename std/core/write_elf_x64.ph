// std/core/write_elf_x64.ph: Pure safe Phase Micro-MIR -> static zero-import Linux x86-64 ELF64 writer.
// Emits a completely self-contained ET_EXEC ELF64 binary (single PT_LOAD R|X segment at 0x400000,
// direct Linux syscalls: write=1, exit_group=231) with zero clang, zero ld, zero libc, zero dynamic linker.
// Zero unsafe, zero extern "C", zero raw pointers. Fail-closed on all invalid or unsupported inputs.

use std::core::steps::{
  parse_steps, steps_err_msg, ST_OK,
  TY_UNIT, TY_BOOL, TY_INT, TY_UINT, TY_FLOAT, TY_CHAR, TY_STR,
  TY_PTR, TY_MUT_PTR, TY_SLICE, TY_MUT_SLICE, TY_ARRAY, TY_TUPLE, TY_STRUCT,
  SK_MODULE_OPEN, SK_STRUCT_OPEN, SK_STRUCT_FIELD, SK_EXTERN_FN, SK_FN_ATTR, SK_FN_SIG,
  SK_FN_CONTRACT, SK_FN_OPEN, SK_BLOCK_HDR, SK_CLOSE_BRACE,
  SK_CONST_UNIT, SK_CONST_BOOL, SK_CONST_INT, SK_CONST_UINT, SK_CONST_FLOAT,
  SK_CONST_CHAR, SK_CONST_STR,
  SK_COPY, SK_PHI, SK_SELECT, SK_BINOP, SK_UNOP, SK_CAST,
  SK_SLOT_ALLOC, SK_LOAD, SK_STORE, SK_MAKE_AGG, SK_FIELD_GET, SK_INDEX_GET, SK_INDEX_SET, SK_SLICE_VIEW,
  SK_REGION_ENTER, SK_REGION_EXIT, SK_REGION_ALLOC, SK_PAR_FOR,
  SK_CALL, SK_INTRINSIC, SK_ASSERT, SK_ASSUME_FACT,
  SK_DROP, SK_MARK, SK_GOTO, SK_BRANCH, SK_RETURN, SK_TRAP, SK_UNREACHABLE, SK_BLANK
};

const MAX_FUNCS: usize = 256usize
const MAX_STEPS_TBL: usize = 32768usize
const MAX_TYPES_TBL: usize = 32768usize
const MAX_TEXT_TBL: usize = 1048576usize

// Error codes (returned negated by compile_mir_to_elf_x64).
pub const ELF_ERR_PARSE: i64 = -1i64
pub const ELF_ERR_NO_FUNCTIONS: i64 = -2i64
pub const ELF_ERR_NO_MAIN: i64 = -3i64
pub const ELF_ERR_SYNTAX: i64 = -4i64
pub const ELF_ERR_UNSUPPORTED_OP: i64 = -5i64
pub const ELF_ERR_UNSUPPORTED_TYPE: i64 = -6i64
pub const ELF_ERR_UNKNOWN_VAR: i64 = -7i64
pub const ELF_ERR_UNKNOWN_FN: i64 = -8i64
pub const ELF_ERR_UNKNOWN_BLOCK: i64 = -9i64
pub const ELF_ERR_CAPACITY: i64 = -10i64
pub const ELF_ERR_OUT_FULL: i64 = -11i64

const ELF_BASE_VADDR: u64 = 0x400000u64
const ELF_HDR_SIZE: usize = 64usize
const ELF_PHDR_SIZE: usize = 56usize
const ELF_ENTRY_OFF: usize = 120usize // 64 + 56

// MIR scalar type codes:
//   0 = (), 1 = bool, 2 = char, 3 = i8, 4 = i16, 5 = i32, 6 = i64,
//   7 = u8, 8 = u16, 9 = u32, 10 = u64/usize, 11 = str
const ET_UNIT: i32 = 0i32
const ET_BOOL: i32 = 1i32
const ET_CHAR: i32 = 2i32
const ET_I8: i32 = 3i32
const ET_I16: i32 = 4i32
const ET_I32: i32 = 5i32
const ET_I64: i32 = 6i32
const ET_U8: i32 = 7i32
const ET_U16: i32 = 8i32
const ET_U32: i32 = 9i32
const ET_U64: i32 = 10i32
const ET_STR: i32 = 11i32
const ET_F64: i32 = 12i32
const ET_AGG: i32 = 13i32

const AGG_NONE: u8 = 0u8
const AGG_STRUCT: u8 = 1u8
const AGG_ARRAY: u8 = 2u8
const AGG_TUPLE: u8 = 3u8
const AGG_SLICE: u8 = 4u8

const MAX_STRUCTS: usize = 32usize
const MAX_FIELDS: usize = 256usize

const EMAX_VARS: usize = 2048usize
const EMAX_BBS: usize = 1024usize
const EMAX_FIXUPS: usize = 8192usize
const EMAX_RODATA: usize = 131072usize
const EMAX_CODE: usize = 524288usize
const EMAX_PHIS: usize = 256usize
const EMAX_PHI_EDGES: usize = 4096usize

// Fixup kinds:
//   0 = call/jmp rel32 to user fn index `target`
//   1 = call/jmp rel32 to runtime helper index `target`
//   2 = call/jmp rel32 to local block index `target`
//   3 = abs u64 rodata offset `target` (patched to ELF_BASE_VADDR + code_end + ro_off)
const FIX_FN: i32 = 0i32
const FIX_RT: i32 = 1i32
const FIX_BB: i32 = 2i32
const FIX_RO: i32 = 3i32
const FIX_BSS: i32 = 4i32  // abs u64 bss offset (patched to page-aligned PT_LOAD[1] R|W .bss)

// Runtime helper indices:
const RT_WRITE_FD: i32 = 0i32     // rdi=fd, rsi=buf, rdx=len
const RT_PRINT_I64: i32 = 1i32    // rdi=fd, rsi=val
const RT_PRINT_U64: i32 = 2i32    // rdi=fd, rsi=val
const RT_PRINT_BOOL: i32 = 3i32   // rdi=fd, rsi=val
const RT_PRINT_CHAR: i32 = 4i32   // rdi=fd, rsi=val
const RT_TRAP: i32 = 5i32         // noreturn, writes stderr + exit_group(134)
const RT_PRINT_F64: i32 = 6i32    // rdi=fd, rsi=f64 bits (trimmed up to 6 decimals)
const RT_WRITE_SLICE8_FD: i32 = 7i32 // rdi=fd, rsi=8-byte-strided u8 ptr, rdx=len -> rax=len
const RT_CLI_ARG_BYTES: i32 = 8i32   // rdi=idx, rsi=8-byte-strided dst ptr, rdx=dst len -> rax=copied len
const RT_MMAP_OPEN_RO: i32 = 9i32    // rdi=path_ptr, rsi=path_len -> rax=fd (or negative)
const RT_MMAP_READ_SLICE: i32 = 10i32 // rdi=fd, rsi=off, rdx=dst_ptr, rcx=dst_len -> rax=bytes read
const RT_WRITE_FILE_SLICE8: i32 = 11i32 // rdi=path, rsi=plen, rdx=src(8B-stride), rcx=slen -> rax=bytes or -1
const RT_READ_SLICE8_FD: i32 = 12i32    // rdi=fd, rsi=8-byte-strided dst ptr, rdx=dst len -> rax=bytes read
const RT_OPENAT_STR: i32 = 13i32        // rdi=ptr, rsi=len, rdx=flags, rcx=mode -> rax=fd (or -errno)
const RT_PACK_SLICE8_STR: i32 = 14i32   // rdi=8-byte-strided src ptr, rsi=len -> rax=packed ptr, rdx=len
const RT_FP8_E4M3_DEQUANT: i32 = 15i32  // rdi=src, rsi=slen, rdx=out, rcx=olen, r8=n, r9=scale_bits -> rax=i32
const RT_FP8_E4M3_QUANT: i32 = 16i32    // rdi=src, rsi=slen, rdx=out, rcx=olen, r8=n, r9=scale_bits -> rax=i32
const RT_MMAP_READ_SCALAR: i32 = 17i32  // rdi=fd, rsi=off, rdx=n(1|4|8) -> rax=zero-ext LE value or -1
const RT_READ_STDIN_LINE: i32 = 18i32   // rdi=dst(8B-stride), rsi=len -> rax=stored or -1(EOF)/-7(err)
const RT_MMAP_READ_Q4_K_F32: i32 = 19i32    // rdi=fd, rsi=off, rdx=out(f64*), rcx=out_len -> rax=i64
const RT_MMAP_MATVEC_Q4_K_F32: i32 = 20i32  // rdi=&[fd,off,x,xlen,out,olen,rows,cols] -> rax=i64
const RT_MMAP_MATMUL_Q4_K_F32: i32 = 21i32  // rdi=&[fd,off,x,xlen,out,olen,batch,rows,cols] -> rax=i64
const RT_TENSOR_APPLY_REP_PENALTY_F32: i32 = 22i32    // rdi=&[logits,llen,vlen,rec,rlen,nrec,pen_bits] -> rax=i32
const RT_TENSOR_SAMPLE_TOP_P_F32: i32 = 23i32         // rdi=&[logits,llen,vlen,temp_bits,topk,topp_bits,u01_bits] -> rax=i64
const RT_TENSOR_FLASH_ATTN_DECODE_F32: i32 = 24i32    // rdi=&[q,ql,k,kl,v,vl,o,ol,kvb,seq,nh,nkv,hd] -> rax=i32
const RT_TENSOR_FLASH_ATTN_DECODE_FP8_F32: i32 = 25i32 // rdi=&[q,ql,k,kl,v,vl,o,ol,kvb,seq,nh,nkv,hd,ks,vs] -> rax=i32
const RT_MMAP_READ_F32: i32 = 26i32     // rdi=fd, rsi=off, rdx=dst(8B-stride f64), rcx=len -> rax=count or -1
const RT_TENSOR_MATMUL_F32: i32 = 27i32   // rdi=&[a,al,b,bl,out,ol,m,n,k] -> rax=i32
const RT_COUNT: usize = 28usize

fn elf_err(out_err: &mut [u8], msg: str, code: i64) -> i64 {
  let n: usize = msg.len()
  let mut lim: usize = n
  if lim + 1usize > out_err.len {
    if out_err.len == 0usize { return code }
    lim = out_err.len - 1usize
  }
  let mut i: usize = 0usize
  while i < lim {
    out_err[i] = str_byte(msg, i)
    i += 1usize
  }
  out_err[lim] = 0u8
  code
}

fn ef_is_ws(b: u8) -> bool { b == 32u8 || b == 9u8 || b == 13u8 }
fn ef_is_digit(b: u8) -> bool { b >= 48u8 && b <= 57u8 }
fn ef_is_ident(b: u8) -> bool {
  (b >= 97u8 && b <= 122u8) || (b >= 65u8 && b <= 90u8) || (b >= 48u8 && b <= 57u8) || b == 95u8
}

fn ef_skip_ws(buf: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && ef_is_ws(buf[p]) { p += 1usize }
  p
}

fn ef_eq_str(buf: &[u8], off: usize, end: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if end < off || end - off != n { return false }
  let mut i: usize = 0usize
  while i < n {
    if buf[off + i] != str_byte(lit, i) { return false }
    i += 1usize
  }
  true
}

fn ef_starts_str(buf: &[u8], off: usize, end: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if end < off || end - off < n { return false }
  let mut i: usize = 0usize
  while i < n {
    if buf[off + i] != str_byte(lit, i) { return false }
    i += 1usize
  }
  true
}

fn ef_contains_str(buf: &[u8], off: usize, end: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if n == 0usize { return true }
  if end < off || end - off < n { return false }
  let mut pos: usize = off
  while pos + n <= end {
    let mut i: usize = 0usize
    let mut ok: bool = true
    while i < n {
      if buf[pos + i] != str_byte(lit, i) {
        ok = false
        break
      }
      i += 1usize
    }
    if ok { return true }
    pos += 1usize
  }
  false
}

fn ef_ends_str(buf: &[u8], off: usize, end: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if end < off || end - off < n { return false }
  let start: usize = end - n
  let mut i: usize = 0usize
  while i < n {
    if buf[start + i] != str_byte(lit, i) { return false }
    i += 1usize
  }
  true
}

fn ef_slice_eq(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen { return false }
  let mut i: usize = 0usize
  while i < alen {
    if a[aoff + i] != b[boff + i] { return false }
    i += 1usize
  }
  true
}

fn ef_strip_note(buf: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  let mut last: usize = end
  let mut in_q: bool = false
  let mut qc: u8 = 0u8
  while p < end {
    let c: u8 = buf[p]
    if in_q {
      if c == 92u8 { p += 1usize }
      else if c == qc { in_q = false }
    } else if c == 34u8 || c == 39u8 {
      in_q = true
      qc = c
    } else if c == 64u8 && p > off && buf[p - 1usize] == 32u8 && p + 1usize < end && ef_is_digit(buf[p + 1usize]) {
      let mut q: usize = p + 1usize
      while q < end && ef_is_digit(buf[q]) { q += 1usize }
      if q < end && buf[q] == 58u8 && q + 1usize < end && ef_is_digit(buf[q + 1usize]) {
        q += 1usize
        while q < end && ef_is_digit(buf[q]) { q += 1usize }
        if q == end || buf[q] == 32u8 {
          last = p
        }
      }
    } else if c == 58u8 && p > off && buf[p - 1usize] == 32u8 && p + 1usize < end && ef_is_digit(buf[p + 1usize]) {
      let mut q: usize = p + 1usize
      while q < end && ef_is_digit(buf[q]) { q += 1usize }
      if q == end || buf[q] == 32u8 {
        last = p
      }
    }
    p += 1usize
  }
  while last > off && ef_is_ws(buf[last - 1usize]) { last -= 1usize }
  last
}

fn ef_find_rhs(buf: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && buf[p] != 61u8 { p += 1usize }
  if p >= end { return end }
  ef_skip_ws(buf, p + 1usize, end)
}

fn ef_parse_type(buf: &[u8], off_in: usize, end_in: usize) -> i32 {
  let off: usize = ef_skip_ws(buf, off_in, end_in)
  let mut end: usize = end_in
  // Check slice/ptr/array before stripping trailing interval refinement bracket (e.g. `i64 [0..=_]`).
  if ef_starts_str(buf, off, end, "&[") || ef_starts_str(buf, off, end, "&mut [") || ef_starts_str(buf, off, end, "*") {
    return ET_AGG
  }
  let mut br: usize = off
  while br < end && buf[br] != 91u8 { br += 1usize }
  if br > off && br < end && ef_is_ws(buf[br - 1usize]) { end = br }
  while end > off && ef_is_ws(buf[end - 1usize]) { end -= 1usize }
  if ef_eq_str(buf, off, end, "()") { return ET_UNIT }
  if ef_eq_str(buf, off, end, "bool") { return ET_BOOL }
  if ef_eq_str(buf, off, end, "char") { return ET_CHAR }
  if ef_eq_str(buf, off, end, "i8") { return ET_I8 }
  if ef_eq_str(buf, off, end, "i16") { return ET_I16 }
  if ef_eq_str(buf, off, end, "i32") { return ET_I32 }
  if ef_eq_str(buf, off, end, "i64") || ef_eq_str(buf, off, end, "isize") { return ET_I64 }
  if ef_eq_str(buf, off, end, "u8") { return ET_U8 }
  if ef_eq_str(buf, off, end, "u16") { return ET_U16 }
  if ef_eq_str(buf, off, end, "u32") { return ET_U32 }
  if ef_eq_str(buf, off, end, "u64") || ef_eq_str(buf, off, end, "usize") { return ET_U64 }
  if ef_eq_str(buf, off, end, "f32") || ef_eq_str(buf, off, end, "f64") { return ET_F64 }
  if ef_eq_str(buf, off, end, "str") { return ET_STR }
  if ef_starts_str(buf, off, end, "struct ") || ef_starts_str(buf, off, end, "(") || ef_starts_str(buf, off, end, "[") || ef_starts_str(buf, off, end, "&[") || ef_starts_str(buf, off, end, "&mut [") || ef_starts_str(buf, off, end, "*") {
    return ET_AGG
  }
  -1i32
}

fn ef_parse_f64_bits(src: &[u8], rhs: usize, end: usize) -> u64 {
  let mut p: usize = ef_skip_ws(src, rhs, end)
  if ef_starts_str(src, p, end, "const") { p = ef_skip_ws(src, p + 5usize, end) }
  if ef_starts_str(src, p, end, "float") { p = ef_skip_ws(src, p + 5usize, end) }
  let mut neg: bool = false
  if p < end && src[p] == 45u8 { neg = true; p += 1usize }
  else if p < end && src[p] == 43u8 { p += 1usize }
  let mut int_part: f64 = 0.0f64
  while p < end && ef_is_digit(src[p]) {
    int_part = int_part * 10.0f64 + ((src[p] - 48u8) as f64)
    p += 1usize
  }
  let mut frac_part: f64 = 0.0f64
  let mut scale: f64 = 1.0f64
  if p < end && src[p] == 46u8 {
    p += 1usize
    while p < end && ef_is_digit(src[p]) {
      scale = scale * 10.0f64
      frac_part = frac_part + ((src[p] - 48u8) as f64) / scale
      p += 1usize
    }
  }
  let mut v: f64 = int_part + frac_part
  if p < end && (src[p] == 101u8 || src[p] == 69u8) {
    p += 1usize
    let mut eneg: bool = false
    if p < end && src[p] == 45u8 { eneg = true; p += 1usize }
    else if p < end && src[p] == 43u8 { p += 1usize }
    let mut exp: i32 = 0i32
    while p < end && ef_is_digit(src[p]) {
      exp = exp * 10i32 + ((src[p] - 48u8) as i32)
      p += 1usize
    }
    let mut k: i32 = 0i32
    while k < exp {
      v = if eneg { v / 10.0f64 } else { v * 10.0f64 }
      k += 1i32
    }
  }
  if neg { v = -v }
  bitcast_f64_u64(v)
}

fn ef_is_unsigned(ty: i32) -> bool {
  ty == ET_BOOL || ty == ET_CHAR || ty == ET_U8 || ty == ET_U16 || ty == ET_U32 || ty == ET_U64
}

fn ef_parse_vreg(buf: &[u8], off: usize, end: usize, out_id: &mut [i32]) -> usize {
  let p: usize = ef_skip_ws(buf, off, end)
  if p >= end || buf[p] != 37u8 { return end + 1usize }
  let mut q: usize = p + 1usize
  let mut v: i64 = 0i64
  while q < end && ef_is_digit(buf[q]) {
    if v > 200000000i64 { return end + 1usize }
    v = v * 10i64 + ((buf[q] - 48u8) as i64)
    q += 1usize
  }
  if q == p + 1usize { return end + 1usize }
  out_id[0usize] = v as i32
  q
}

fn ef_parse_bb_num(buf: &[u8], off: usize, end: usize, out_bb: &mut [i32]) -> usize {
  let p: usize = ef_skip_ws(buf, off, end)
  if p + 2usize >= end || buf[p] != 98u8 || buf[p + 1usize] != 98u8 { return end + 1usize }
  let mut q: usize = p + 2usize
  let mut v: i64 = 0i64
  while q < end && ef_is_digit(buf[q]) {
    if v > 200000000i64 { return end + 1usize }
    v = v * 10i64 + ((buf[q] - 48u8) as i64)
    q += 1usize
  }
  if q == p + 2usize { return end + 1usize }
  out_bb[0usize] = v as i32
  q
}

fn ef_parse_i64(buf: &[u8], off: usize, end: usize, out_v: &mut [i64]) -> usize {
  let mut p: usize = ef_skip_ws(buf, off, end)
  let mut neg: bool = false
  if p < end && buf[p] == 45u8 {
    neg = true
    p += 1usize
  }
  let ds: usize = p
  let mut acc: u64 = 0u64
  while p < end && ef_is_digit(buf[p]) {
    let d: u64 = (buf[p] - 48u8) as u64
    if acc > 1844674407370955161u64 { return end + 1usize }
    let next: u64 = acc * 10u64 + d
    if next < acc { return end + 1usize }
    acc = next
    p += 1usize
  }
  if p == ds { return end + 1usize }
  if neg {
    if acc > 9223372036854775808u64 { return end + 1usize }
    if acc == 9223372036854775808u64 {
      out_v[0usize] = (-9223372036854775807i64) - 1i64
    } else {
      out_v[0usize] = 0i64 - (acc as i64)
    }
  } else {
    out_v[0usize] = acc as i64
  }
  p
}

fn ef_hex_val(b: u8) -> i32 {
  if b >= 48u8 && b <= 57u8 { return (b - 48u8) as i32 }
  if b >= 97u8 && b <= 102u8 { return (b - 87u8) as i32 }
  if b >= 65u8 && b <= 70u8 { return (b - 55u8) as i32 }
  -1i32
}

// Decode a MIR double-quoted string literal into rodata bytes. Returns decoded len or -1 on error.
fn ef_decode_str_lit(src: &[u8], off: usize, end: usize, dst: &mut [u8], dst_off: usize) -> i64 {
  let mut p: usize = ef_skip_ws(src, off, end)
  if p >= end || src[p] != 34u8 { return -1i64 }
  p += 1usize
  let mut n: usize = 0usize
  while p < end && src[p] != 34u8 {
    let mut b: u8 = src[p]
    p += 1usize
    if b == 92u8 {
      if p >= end { return -1i64 }
      let e: u8 = src[p]
      p += 1usize
      if e == 110u8 { b = 10u8 }
      else if e == 114u8 { b = 13u8 }
      else if e == 116u8 { b = 9u8 }
      else if e == 48u8 { b = 0u8 }
      else if e == 34u8 { b = 34u8 }
      else if e == 39u8 { b = 39u8 }
      else if e == 92u8 { b = 92u8 }
      else if e == 120u8 && p + 2usize <= end {
        let hi: i32 = ef_hex_val(src[p])
        let lo: i32 = ef_hex_val(src[p + 1usize])
        if hi < 0i32 || lo < 0i32 { return -1i64 }
        b = ((hi << 4i32) | lo) as u8
        p += 2usize
      } else {
        b = e
      }
    }
    if dst_off + n >= dst.len { return -1i64 }
    dst[dst_off + n] = b
    n += 1usize
  }
  if p >= end || src[p] != 34u8 { return -1i64 }
  n as i64
}

fn ef_decode_char_lit(src: &[u8], off: usize, end: usize) -> i64 {
  let mut p: usize = ef_skip_ws(src, off, end)
  if p + 2usize >= end || src[p] != 39u8 { return -1i64 }
  p += 1usize
  let mut v: i64 = src[p] as i64
  if src[p] == 92u8 && p + 1usize < end {
    let e: u8 = src[p + 1usize]
    if e == 110u8 { v = 10i64 }
    else if e == 114u8 { v = 13i64 }
    else if e == 116u8 { v = 9i64 }
    else if e == 48u8 { v = 0i64 }
    else if e == 39u8 { v = 39i64 }
    else if e == 34u8 { v = 34i64 }
    else if e == 92u8 { v = 92i64 }
    else { v = e as i64 }
  }
  v
}

// Low-level little-endian byte emitters.
fn em_u8(code: &mut [u8], pos: &mut [usize], b: u8) -> bool {
  let p: usize = pos[0usize]
  if p >= code.len { return false }
  code[p] = b
  pos[0usize] = p + 1usize
  true
}

fn em_u16_at(buf: &mut [u8], off: usize, v: u16) -> bool {
  if off + 2usize > buf.len { return false }
  buf[off] = (v & 255u16) as u8
  buf[off + 1usize] = ((v >> 8u16) & 255u16) as u8
  true
}

fn em_u32_at(buf: &mut [u8], off: usize, v: u32) -> bool {
  if off + 4usize > buf.len { return false }
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
  true
}

fn em_u64_at(buf: &mut [u8], off: usize, v: u64) -> bool {
  if off + 8usize > buf.len { return false }
  let mut i: usize = 0usize
  while i < 8usize {
    buf[off + i] = ((v >> ((i * 8usize) as u64)) & 255u64) as u8
    i += 1usize
  }
  true
}

fn em_u32(code: &mut [u8], pos: &mut [usize], v: u32) -> bool {
  let p: usize = pos[0usize]
  if !em_u32_at(code, p, v) { return false }
  pos[0usize] = p + 4usize
  true
}

fn em_u64(code: &mut [u8], pos: &mut [usize], v: u64) -> bool {
  let p: usize = pos[0usize]
  if !em_u64_at(code, p, v) { return false }
  pos[0usize] = p + 8usize
  true
}

fn em_add_fix(
  fix_off: &mut [usize], fix_kind: &mut [i32], fix_tgt: &mut [i32],
  fix_cnt: &mut [usize], off: usize, kind: i32, tgt: i32
) -> bool {
  let idx: usize = fix_cnt[0usize]
  if idx >= EMAX_FIXUPS { return false }
  fix_off[idx] = off
  fix_kind[idx] = kind
  fix_tgt[idx] = tgt
  fix_cnt[0usize] = idx + 1usize
  true
}

fn ro_push_bytes(ro: &mut [u8], ro_pos: &mut [usize], s: str) -> i32 {
  let p: usize = ro_pos[0usize]
  let n: usize = s.len()
  if p + n > ro.len { return -1i32 }
  let mut i: usize = 0usize
  while i < n {
    ro[p + i] = str_byte(s, i)
    i += 1usize
  }
  ro_pos[0usize] = p + n
  p as i32
}

// x86-64 frame-slot helpers (every slot is 8 bytes at [rbp - 8*(slot+1)]).
fn em_load_rax_slot(code: &mut [u8], pos: &mut [usize], slot: usize) -> bool {
  let disp: i32 = -(((slot + 1usize) * 8usize) as i32)
  em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x85u8) && em_u32(code, pos, disp as u32)
}

fn em_load_rcx_slot(code: &mut [u8], pos: &mut [usize], slot: usize) -> bool {
  let disp: i32 = -(((slot + 1usize) * 8usize) as i32)
  em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x8du8) && em_u32(code, pos, disp as u32)
}

fn em_load_reg_slot(code: &mut [u8], pos: &mut [usize], reg: u8, slot: usize) -> bool {
  let disp: i32 = -(((slot + 1usize) * 8usize) as i32)
  let rex: u8 = if reg >= 8u8 { 0x4cu8 } else { 0x48u8 }
  let modrm: u8 = 0x85u8 | ((reg & 7u8) << 3u8)
  em_u8(code, pos, rex) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, modrm) && em_u32(code, pos, disp as u32)
}

fn em_store_slot_rax(code: &mut [u8], pos: &mut [usize], slot: usize) -> bool {
  let disp: i32 = -(((slot + 1usize) * 8usize) as i32)
  em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x85u8) && em_u32(code, pos, disp as u32)
}

fn em_store_slot_reg(code: &mut [u8], pos: &mut [usize], slot: usize, reg: u8) -> bool {
  let disp: i32 = -(((slot + 1usize) * 8usize) as i32)
  let rex: u8 = if reg >= 8u8 { 0x4cu8 } else { 0x48u8 }
  let modrm: u8 = 0x85u8 | ((reg & 7u8) << 3u8)
  em_u8(code, pos, rex) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, modrm) && em_u32(code, pos, disp as u32)
}

fn em_movabs_rax(code: &mut [u8], pos: &mut [usize], imm: u64) -> bool {
  em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u64(code, pos, imm)
}

fn em_movabs_reg_ro(
  code: &mut [u8], pos: &mut [usize], reg: u8, ro_off: i32,
  fix_off: &mut [usize], fix_kind: &mut [i32], fix_tgt: &mut [i32], fix_cnt: &mut [usize]
) -> bool {
  let rex: u8 = if reg >= 8u8 { 0x49u8 } else { 0x48u8 }
  let op: u8 = 0xb8u8 + (reg & 7u8)
  if !em_u8(code, pos, rex) || !em_u8(code, pos, op) { return false }
  if !em_add_fix(fix_off, fix_kind, fix_tgt, fix_cnt, pos[0usize], FIX_RO, ro_off) { return false }
  em_u64(code, pos, 0u64)
}

fn em_movabs_reg_imm(code: &mut [u8], pos: &mut [usize], reg: u8, imm: u64) -> bool {
  let rex: u8 = if reg >= 8u8 { 0x49u8 } else { 0x48u8 }
  let op: u8 = 0xb8u8 + (reg & 7u8)
  em_u8(code, pos, rex) && em_u8(code, pos, op) && em_u64(code, pos, imm)
}

fn em_call_fix(
  code: &mut [u8], pos: &mut [usize], kind: i32, tgt: i32,
  fix_off: &mut [usize], fix_kind: &mut [i32], fix_tgt: &mut [i32], fix_cnt: &mut [usize]
) -> bool {
  if !em_u8(code, pos, 0xe8u8) { return false }
  if !em_add_fix(fix_off, fix_kind, fix_tgt, fix_cnt, pos[0usize], kind, tgt) { return false }
  em_u32(code, pos, 0u32)
}

fn em_jmp_bb(
  code: &mut [u8], pos: &mut [usize], bb_idx: i32,
  fix_off: &mut [usize], fix_kind: &mut [i32], fix_tgt: &mut [i32], fix_cnt: &mut [usize]
) -> bool {
  if !em_u8(code, pos, 0xe9u8) { return false }
  if !em_add_fix(fix_off, fix_kind, fix_tgt, fix_cnt, pos[0usize], FIX_BB, bb_idx) { return false }
  em_u32(code, pos, 0u32)
}

fn em_jnz_bb(
  code: &mut [u8], pos: &mut [usize], bb_idx: i32,
  fix_off: &mut [usize], fix_kind: &mut [i32], fix_tgt: &mut [i32], fix_cnt: &mut [usize]
) -> bool {
  if !em_u8(code, pos, 0x48u8) || !em_u8(code, pos, 0x85u8) || !em_u8(code, pos, 0xc0u8) { return false }
  if !em_u8(code, pos, 0x0fu8) || !em_u8(code, pos, 0x85u8) { return false }
  if !em_add_fix(fix_off, fix_kind, fix_tgt, fix_cnt, pos[0usize], FIX_BB, bb_idx) { return false }
  em_u32(code, pos, 0u32)
}

fn em_jz_bb(
  code: &mut [u8], pos: &mut [usize], bb_idx: i32,
  fix_off: &mut [usize], fix_kind: &mut [i32], fix_tgt: &mut [i32], fix_cnt: &mut [usize]
) -> bool {
  if !em_u8(code, pos, 0x48u8) || !em_u8(code, pos, 0x85u8) || !em_u8(code, pos, 0xc0u8) { return false }
  if !em_u8(code, pos, 0x0fu8) || !em_u8(code, pos, 0x84u8) { return false }
  if !em_add_fix(fix_off, fix_kind, fix_tgt, fix_cnt, pos[0usize], FIX_BB, bb_idx) { return false }
  em_u32(code, pos, 0u32)
}

fn ef_arg_reg(i: usize) -> u8 {
  if i == 0usize { return 7u8 } // rdi
  if i == 1usize { return 6u8 } // rsi
  if i == 2usize { return 2u8 } // rdx
  if i == 3usize { return 1u8 } // rcx
  if i == 4usize { return 8u8 } // r8
  9u8                           // r9
}

// Emit built-in Linux x86-64 syscall helpers (zero libc, zero dynamic linker).
fn emit_rt_helpers(
  code: &mut [u8], pos: &mut [usize], rt_offs: &mut [usize],
  ro: &mut [u8], ro_pos: &mut [usize],
  fix_off: &mut [usize], fix_kind: &mut [i32], fix_tgt: &mut [i32], fix_cnt: &mut [usize]
) -> bool {
  // RT_WRITE_FD: rdi=fd, rsi=buf, rdx=len (loops on partial write & EINTR)
  rt_offs[RT_WRITE_FD as usize] = pos[0usize]
  // push rbx; push r12; push r13; mov rbx, rdi; mov r12, rsi; mov r13, rdx
  let mut ok: bool =
    em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfbu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf4u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd5u8)
  let loop_top: usize = pos[0usize]
  // test r13, r13; jz done
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xedu8)
  let jz_done_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8)
  // mov eax, 1; mov rdi, rbx; mov rsi, r12; mov rdx, r13; syscall
  ok = ok &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 1u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xeau8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8)
  // cmp rax, -4 (EINTR); je loop_top
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0xfcu8)
  let je_eintr_rel: i32 = (loop_top as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, (je_eintr_rel & 255i32) as u8)
  // test rax, rax; jle done
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let jle_done_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0x00u8)
  // add r12, rax; sub r13, rax; jmp loop_top
  ok = ok &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc4u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xc5u8)
  let jmp_rel: i32 = (loop_top as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (jmp_rel & 255i32) as u8)
  let w_done: usize = pos[0usize]
  code[jz_done_at + 1usize] = ((w_done - (jz_done_at + 2usize)) & 255usize) as u8
  code[jle_done_at + 1usize] = ((w_done - (jle_done_at + 2usize)) & 255usize) as u8
  // pop r13; pop r12; pop rbx; ret
  ok = ok &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_PRINT_U64: rdi=fd, rsi=u64 val
  rt_offs[RT_PRINT_U64 as usize] = pos[0usize]
  // sub rsp, 32; lea r8, [rsp+32]; mov rax, rsi; mov ecx, 10
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 32u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 32u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) &&
    em_u8(code, pos, 0xb9u8) && em_u32(code, pos, 10u32)
  let u_loop: usize = pos[0usize]
  // xor edx, edx; div rcx; add dl, '0'; dec r8; mov [r8], dl; test rax, rax; jnz u_loop
  ok = ok &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xf1u8) &&
    em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 48u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc8u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let u_rel: i32 = (u_loop as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0x75u8) && em_u8(code, pos, (u_rel & 255i32) as u8)
  // lea rdx, [rsp+32]; sub rdx, r8; mov rsi, r8; call RT_WRITE_FD; add rsp, 32; ret
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 32u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xc2u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc6u8) &&
    em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 32u8) &&
    em_u8(code, pos, 0xc3u8)

  // RT_PRINT_I64: rdi=fd, rsi=i64 val (handles i64::MIN cleanly via unsigned neg!)
  rt_offs[RT_PRINT_I64 as usize] = pos[0usize]
  // test rsi, rsi; jge pos_path
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let jge_pos_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x79u8) && em_u8(code, pos, 0x00u8)
  // push rdi; push rsi; sub rsp, 8; mov byte [rsp], '-'; mov rsi, rsp; mov edx, 1; call RT_WRITE_FD
  // add rsp, 8; pop rsi; pop rdi; neg rsi (wrapping 2's complement -> 9223372036854775808u64 for i64::MIN!)
  ok = ok &&
    em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x56u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 8u8) &&
    em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 45u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 1u32) &&
    em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 8u8) &&
    em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0x5fu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xdeu8)
  let pos_path: usize = pos[0usize]
  code[jge_pos_at + 1usize] = ((pos_path - (jge_pos_at + 2usize)) & 255usize) as u8
  // jmp RT_PRINT_U64 (tail-call!)
  ok = ok && em_u8(code, pos, 0xe9u8) &&
    em_add_fix(fix_off, fix_kind, fix_tgt, fix_cnt, pos[0usize], FIX_RT, RT_PRINT_U64) &&
    em_u32(code, pos, 0u32)

  // RT_PRINT_BOOL: rdi=fd, rsi=bool (0/1)
  let ro_true: i32 = ro_push_bytes(ro, ro_pos, "true")
  let ro_false: i32 = ro_push_bytes(ro, ro_pos, "false")
  if ro_true < 0i32 || ro_false < 0i32 { return false }
  rt_offs[RT_PRINT_BOOL as usize] = pos[0usize]
  // test rsi, rsi; jz b_false
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let jz_bf_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8)
  ok = ok && em_movabs_reg_ro(code, pos, 6u8, ro_true, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 4u32)
  let jmp_bp_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let b_false: usize = pos[0usize]
  code[jz_bf_at + 1usize] = ((b_false - (jz_bf_at + 2usize)) & 255usize) as u8
  ok = ok && em_movabs_reg_ro(code, pos, 6u8, ro_false, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 5u32)
  let b_print: usize = pos[0usize]
  code[jmp_bp_at + 1usize] = ((b_print - (jmp_bp_at + 2usize)) & 255usize) as u8
  ok = ok && em_u8(code, pos, 0xe9u8) &&
    em_add_fix(fix_off, fix_kind, fix_tgt, fix_cnt, pos[0usize], FIX_RT, RT_WRITE_FD) &&
    em_u32(code, pos, 0u32)

  // RT_PRINT_CHAR: rdi=fd, rsi=char byte
  rt_offs[RT_PRINT_CHAR as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 8u8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x24u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 1u32) &&
    em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 8u8) &&
    em_u8(code, pos, 0xc3u8)

  // RT_TRAP: writes "phase runtime trap\n" to fd 2 and exit_group(134)
  let ro_trap: i32 = ro_push_bytes(ro, ro_pos, "phase runtime trap\n")
  if ro_trap < 0i32 { return false }
  rt_offs[RT_TRAP as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0xbfu8) && em_u32(code, pos, 2u32) &&
    em_movabs_reg_ro(code, pos, 6u8, ro_trap, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 19u32) &&
    em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_u8(code, pos, 0xbfu8) && em_u32(code, pos, 134u32) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 231u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8)

  // RT_PRINT_F64: rdi=fd, rsi=IEEE-754 f64 bits (trimmed up to 6 fractional digits)
  let ro_nan: i32 = ro_push_bytes(ro, ro_pos, "NaN")
  let ro_inf: i32 = ro_push_bytes(ro, ro_pos, "inf")
  if ro_nan < 0i32 || ro_inf < 0i32 { return false }
  rt_offs[RT_PRINT_F64 as usize] = pos[0usize]
  // push rbx; push r12; push r13; sub rsp, 16; mov rbx, rdi; mov r12, rsi
  ok = ok &&
    em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 16u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfbu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf4u8)
  // test r12, r12; jns .pos
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xe4u8)
  let jns_fpos_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x79u8) && em_u8(code, pos, 0x00u8)
  // print '-' and clear sign bit
  ok = ok &&
    em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 45u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 1u32) &&
    em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_movabs_rax(code, pos, 0x7fffffffffffffffu64) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0xc4u8)
  let fpos_at: usize = pos[0usize]
  code[jns_fpos_at + 1usize] = ((fpos_at - (jns_fpos_at + 2usize)) & 255usize) as u8
  // Check NaN / inf: exp = (r12 >> 52) & 0x7ff
  ok = ok &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe0u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 52u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x3du8) && em_u32(code, pos, 0x7ffu32)
  let jne_fin_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x00u8)
  ok = ok &&
    em_movabs_rax(code, pos, 0x000fffffffffffffu64) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc4u8)
  let jz_inf_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8)
  // NaN
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) &&
    em_movabs_reg_ro(code, pos, 6u8, ro_nan, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 3u32) &&
    em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt)
  let jmp_nan_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xe9u8) && em_u32(code, pos, 0u32)
  // inf
  let finf_at: usize = pos[0usize]
  code[jz_inf_at + 1usize] = ((finf_at - (jz_inf_at + 2usize)) & 255usize) as u8
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) &&
    em_movabs_reg_ro(code, pos, 6u8, ro_inf, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 3u32) &&
    em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt)
  let jmp_inf_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xe9u8) && em_u32(code, pos, 0u32)
  // Finite: movq xmm0, r12; r13 = trunc(xmm0); frac = xmm0 - f64(r13)
  let ffin_at: usize = pos[0usize]
  code[jne_fin_at + 1usize] = ((ffin_at - (jne_fin_at + 2usize)) & 255usize) as u8
  ok = ok &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc4u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2cu8) && em_u8(code, pos, 0xe8u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xcdu8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xc1u8) &&
    em_movabs_rax(code, pos, 0x412e848000000000u64) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc1u8) &&
    em_movabs_rax(code, pos, 0x3fe0000000000000u64) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2cu8) && em_u8(code, pos, 0xe0u8)
  // if r12 >= 1000000 { r12 -= 1000000; r13 += 1 }
  ok = ok && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfcu8) && em_u32(code, pos, 1000000u32)
  let jl_nocarry_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x00u8)
  ok = ok &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xecu8) && em_u32(code, pos, 1000000u32) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc5u8)
  let fnocarry_at: usize = pos[0usize]
  code[jl_nocarry_at + 1usize] = ((fnocarry_at - (jl_nocarry_at + 2usize)) & 255usize) as u8
  // Print integer part
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xeeu8) &&
    em_call_fix(code, pos, FIX_RT, RT_PRINT_U64, fix_off, fix_kind, fix_tgt, fix_cnt)
  // If frac == 0, done
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xe4u8)
  let jz_fdone_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8)
  // Format '.' + 6 digits in [rsp..rsp+7]
  ok = ok &&
    em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 46u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe0u8) &&
    em_u8(code, pos, 0xb9u8) && em_u32(code, pos, 10u32) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 7u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xb9u8) && em_u32(code, pos, 6u32)
  let fdig_loop: usize = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xf1u8) &&
    em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 48u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc8u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc9u8)
  let fdig_rel: i32 = (fdig_loop as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0x75u8) && em_u8(code, pos, (fdig_rel & 255i32) as u8)
  // Trim trailing '0' bytes
  ok = ok && em_u8(code, pos, 0xbau8) && em_u32(code, pos, 7u32)
  let ftrim_loop: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 2u8)
  let jle_fw_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0x00u8)
  ok = ok && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x14u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 48u8)
  let jne_fw_at: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x00u8)
  ok = ok && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xcau8)
  let ftrim_rel: i32 = (ftrim_loop as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (ftrim_rel & 255i32) as u8)
  let fwrite_at: usize = pos[0usize]
  code[jle_fw_at + 1usize] = ((fwrite_at - (jle_fw_at + 2usize)) & 255usize) as u8
  code[jne_fw_at + 1usize] = ((fwrite_at - (jne_fw_at + 2usize)) & 255usize) as u8
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt)
  let fdone_at: usize = pos[0usize]
  code[jz_fdone_at + 1usize] = ((fdone_at - (jz_fdone_at + 2usize)) & 255usize) as u8
  let _pn: bool = em_u32_at(code, jmp_nan_done + 1usize, ((fdone_at as i32) - ((jmp_nan_done + 5usize) as i32)) as u32)
  let _pi: bool = em_u32_at(code, jmp_inf_done + 1usize, ((fdone_at as i32) - ((jmp_inf_done + 5usize) as i32)) as u32)
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 16u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)
  // RT_WRITE_SLICE8_FD: rdi=fd, rsi=8-byte-strided u8 array ptr, rdx=elem count -> rax=elem count
  // Packs up to 256 bytes at a time onto stack and writes via RT_WRITE_FD.
  rt_offs[RT_WRITE_SLICE8_FD as usize] = pos[0usize]
  // push rbx; push r12; push r13; push r14; push r15; sub rsp, 256
  ok = ok &&
    em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xecu8) && em_u32(code, pos, 256u32) &&
    // mov rbx, rdi; mov r12, rsi; mov r13, rdx; mov r14, rdx
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfbu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf4u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd5u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd6u8)
  let s8_outer: usize = pos[0usize]
  // test r13, r13; jz s8_done
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xedu8)
  let s8_jz_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8)
  // mov r15, r13; cmp r15, 256; jbe +7; mov r15d, 256
  ok = ok &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xefu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xffu8) && em_u32(code, pos, 256u32)
  let s8_jbe: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x76u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xbfu8) && em_u32(code, pos, 256u32)
  code[s8_jbe + 1usize] = ((pos[0usize] - (s8_jbe + 2usize)) & 255usize) as u8
  // xor rcx, rcx
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8)
  let s8_pack: usize = pos[0usize]
  // cmp rcx, r15; jae s8_write
  ok = ok && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xf9u8)
  let s8_jae: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    // mov al, [r12]; mov [rsp + rcx], al; add r12, 8; inc rcx; jmp s8_pack
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) &&
    em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x0cu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x08u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8)
  let s8_jmp_pack: i32 = (s8_pack as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (s8_jmp_pack & 255i32) as u8)
  code[s8_jae + 1usize] = ((pos[0usize] - (s8_jae + 2usize)) & 255usize) as u8
  // mov rdi, rbx; mov rsi, rsp; mov rdx, r15; call RT_WRITE_FD
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfau8) &&
    em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) &&
    // sub r13, r15; jmp s8_outer
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xfdu8)
  let s8_jmp_outer: i32 = (s8_outer as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (s8_jmp_outer & 255i32) as u8)
  code[s8_jz_done + 1usize] = ((pos[0usize] - (s8_jz_done + 2usize)) & 255usize) as u8
  // mov rax, r14; add rsp, 256; pop r15..r12, rbx; ret
  ok = ok &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc4u8) && em_u32(code, pos, 256u32) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_CLI_ARG_BYTES: rdi=arg index, rsi=8-byte-strided u8 dst ptr, rdx=dst len -> rax=copied len
  // Uses callee-saved r15 saved at _start (points to Linux entry [argc, argv0, ...]).
  rt_offs[RT_CLI_ARG_BYTES as usize] = pos[0usize]
  // push rbx
  ok = ok && em_u8(code, pos, 0x53u8)
  // test rdi, rdi; js .cab_zero
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8)
  let cab_js: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x78u8) && em_u8(code, pos, 0x00u8)
  // cmp rdi, [r15]; jae .cab_zero
  ok = ok && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x3bu8) && em_u8(code, pos, 0x3fu8)
  let cab_jae: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8)
  // mov rbx, [r15 + rdi*8 + 8] -> 49 8b 5c ff 08
  ok = ok &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x08u8) &&
    // xor rax, rax
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8)
  let cab_loop: usize = pos[0usize]
  // cmp rax, rdx; jae .cab_done
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd0u8)
  let cab_jdone1: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8)
  // movzx ecx, byte [rbx + rax] -> 0f b6 0c 03
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0x03u8) &&
    // test cl, cl; jz .cab_done
    em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xc9u8)
  let cab_jdone2: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8)
  // mov [rsi + rax*8], rcx -> 48 89 0c c6; inc rax; jmp cab_loop
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xc6u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc0u8)
  let cab_jmp_loop: i32 = (cab_loop as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (cab_jmp_loop & 255i32) as u8)
  let cab_jmp_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let cab_zero: usize = pos[0usize]
  // xor rax, rax
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8)
  let cab_done: usize = pos[0usize]
  code[cab_js + 1usize] = ((cab_zero - (cab_js + 2usize)) & 255usize) as u8
  code[cab_jae + 1usize] = ((cab_zero - (cab_jae + 2usize)) & 255usize) as u8
  code[cab_jdone1 + 1usize] = ((cab_done - (cab_jdone1 + 2usize)) & 255usize) as u8
  code[cab_jdone2 + 1usize] = ((cab_done - (cab_jdone2 + 2usize)) & 255usize) as u8
  code[cab_jmp_done + 1usize] = ((cab_done - (cab_jmp_done + 2usize)) & 255usize) as u8
  // pop rbx; ret
  ok = ok && em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_MMAP_OPEN_RO: rdi=path_ptr, rsi=path_len -> rax=fd (or negative errno / -1 if >=4096)
  rt_offs[RT_MMAP_OPEN_RO as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfeu8) && em_u32(code, pos, 4096u32)
  let jae_open_fail: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8)
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xecu8) && em_u32(code, pos, 4096u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf1u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfeu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0xa4u8) &&
    em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 257u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc7u8) && em_u32(code, pos, 0xffffff9cu32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc4u8) && em_u32(code, pos, 4096u32) &&
    em_u8(code, pos, 0xc3u8)
  let open_fail_at: usize = pos[0usize]
  code[jae_open_fail + 1usize] = ((open_fail_at - (jae_open_fail + 2usize)) & 255usize) as u8
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xffffffffu32) &&
    em_u8(code, pos, 0xc3u8)

  // RT_MMAP_READ_SLICE: rdi=fd, rsi=off, rdx=dst_ptr(8B-stride), rcx=dst_len -> rax=bytes read or -1
  // Uses 512-byte stack chunks and unpacks each byte into 8-byte-strided u8 slots [dst + i*8].
  rt_offs[RT_MMAP_READ_SLICE as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x53u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xecu8) && em_u32(code, pos, 512u32) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfcu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd5u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xceu8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 8u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let mrs_js_err1: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u32(code, pos, 0u32)
  let mrs_chunk_loop: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let mrs_jz_done1: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf3u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfbu8) && em_u32(code, pos, 512u32)
  let mrs_jbe_chunk: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x76u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc3u8) && em_u32(code, pos, 512u32)
  let mrs_have_chunk: usize = pos[0usize]
  code[mrs_jbe_chunk + 1usize] = ((mrs_have_chunk - (mrs_jbe_chunk + 2usize)) & 255usize) as u8
  ok = ok &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdau8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let mrs_js_err2: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u32(code, pos, 0u32)
  let mrs_jz_done2: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8)
  let mrs_unpack: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc1u8)
  let mrs_jae_ud: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x14u8) && em_u8(code, pos, 0x0cu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0xcdu8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8)
  let mrs_jmp_u: i32 = (mrs_unpack as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (mrs_jmp_u & 255i32) as u8)
  let mrs_ud: usize = pos[0usize]
  code[mrs_jae_ud + 1usize] = ((mrs_ud - (mrs_jae_ud + 2usize)) & 255usize) as u8
  ok = ok &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc7u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xc6u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd8u8)
  let mrs_jb_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x00u8)
  let mrs_jmp_c: i32 = (mrs_chunk_loop as i32) - ((pos[0usize] + 5usize) as i32)
  ok = ok && em_u8(code, pos, 0xe9u8) && em_u32(code, pos, mrs_jmp_c as u32)
  let mrs_done: usize = pos[0usize]
  code[mrs_jb_done + 1usize] = ((mrs_done - (mrs_jb_done + 2usize)) & 255usize) as u8
  ok = ok && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf8u8)
  let mrs_jmp_epi: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let mrs_err: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xffffffffu32)
  let mrs_epi: usize = pos[0usize]
  code[mrs_jmp_epi + 1usize] = ((mrs_epi - (mrs_jmp_epi + 2usize)) & 255usize) as u8
  let d_e1: u32 = ((mrs_err as i32) - ((mrs_js_err1 + 6usize) as i32)) as u32
  code[mrs_js_err1 + 2usize] = (d_e1 & 255u32) as u8; code[mrs_js_err1 + 3usize] = ((d_e1 >> 8u32) & 255u32) as u8
  code[mrs_js_err1 + 4usize] = ((d_e1 >> 16u32) & 255u32) as u8; code[mrs_js_err1 + 5usize] = ((d_e1 >> 24u32) & 255u32) as u8
  let d_e2: u32 = ((mrs_err as i32) - ((mrs_js_err2 + 6usize) as i32)) as u32
  code[mrs_js_err2 + 2usize] = (d_e2 & 255u32) as u8; code[mrs_js_err2 + 3usize] = ((d_e2 >> 8u32) & 255u32) as u8
  code[mrs_js_err2 + 4usize] = ((d_e2 >> 16u32) & 255u32) as u8; code[mrs_js_err2 + 5usize] = ((d_e2 >> 24u32) & 255u32) as u8
  let d_d1: u32 = ((mrs_done as i32) - ((mrs_jz_done1 + 6usize) as i32)) as u32
  code[mrs_jz_done1 + 2usize] = (d_d1 & 255u32) as u8; code[mrs_jz_done1 + 3usize] = ((d_d1 >> 8u32) & 255u32) as u8
  code[mrs_jz_done1 + 4usize] = ((d_d1 >> 16u32) & 255u32) as u8; code[mrs_jz_done1 + 5usize] = ((d_d1 >> 24u32) & 255u32) as u8
  let d_d2: u32 = ((mrs_done as i32) - ((mrs_jz_done2 + 6usize) as i32)) as u32
  code[mrs_jz_done2 + 2usize] = (d_d2 & 255u32) as u8; code[mrs_jz_done2 + 3usize] = ((d_d2 >> 8u32) & 255u32) as u8
  code[mrs_jz_done2 + 4usize] = ((d_d2 >> 16u32) & 255u32) as u8; code[mrs_jz_done2 + 5usize] = ((d_d2 >> 24u32) & 255u32) as u8
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc4u8) && em_u32(code, pos, 512u32) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_WRITE_FILE_SLICE8: rdi=path_ptr, rsi=path_len, rdx=src_ptr(8B-stride), rcx=src_len -> rax=bytes or -1
  rt_offs[RT_WRITE_FILE_SLICE8 as usize] = pos[0usize]
  // push rbx, r12, r13, r14, r15, rbp; mov rbp, rsp; sub rsp, 4096
  ok = ok &&
    em_u8(code, pos, 0x53u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) &&
    em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe5u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xecu8) && em_u32(code, pos, 4096u32) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd5u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xceu8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfeu8) && em_u32(code, pos, 4095u32)
  let wf_jae_err: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8)
  let wf_cp: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xf1u8)
  let wf_jae_nul: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x0cu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8)
  let wf_jmp_cp: i32 = (wf_cp as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (wf_jmp_cp & 255i32) as u8)
  let wf_nul: usize = pos[0usize]
  code[wf_jae_nul + 1usize] = ((wf_nul - (wf_jae_nul + 2usize)) & 255usize) as u8
  ok = ok &&
    em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 257u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc7u8) && em_u32(code, pos, 0xffffff9cu32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 0x241u32) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xbau8) && em_u32(code, pos, 0x1a4u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let wf_js_err1: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc4u8)
  let wf_chunk_loop: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let wf_jz_ok: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf3u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfbu8) && em_u32(code, pos, 512u32)
  let wf_jbe: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x76u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc3u8) && em_u32(code, pos, 512u32)
  let wf_hc: usize = pos[0usize]
  code[wf_jbe + 1usize] = ((wf_hc - (wf_jbe + 2usize)) & 255usize) as u8
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8)
  let wf_pk: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd9u8)
  let wf_jae_pd: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0xcdu8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x0cu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8)
  let wf_jmp_pk: i32 = (wf_pk as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (wf_jmp_pk & 255i32) as u8)
  let wf_pd: usize = pos[0usize]
  code[wf_jae_pd + 1usize] = ((wf_pd - (wf_jae_pd + 2usize)) & 255usize) as u8
  ok = ok &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdau8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 1u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let wf_jle_ce: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8eu8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc7u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xc6u8)
  let wf_jmp_cl: i32 = (wf_chunk_loop as i32) - ((pos[0usize] + 5usize) as i32)
  ok = ok && em_u8(code, pos, 0xe9u8) && em_u32(code, pos, wf_jmp_cl as u32)
  let wf_close_ok: usize = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 3u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf8u8)
  let wf_jmp_epi1: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let wf_close_err: usize = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 3u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8)
  let wf_err: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xffffffffu32)
  let wf_epi: usize = pos[0usize]
  code[wf_jmp_epi1 + 1usize] = ((wf_epi - (wf_jmp_epi1 + 2usize)) & 255usize) as u8
  let w_e0: u32 = ((wf_err as i32) - ((wf_jae_err + 6usize) as i32)) as u32
  code[wf_jae_err + 2usize] = (w_e0 & 255u32) as u8; code[wf_jae_err + 3usize] = ((w_e0 >> 8u32) & 255u32) as u8
  code[wf_jae_err + 4usize] = ((w_e0 >> 16u32) & 255u32) as u8; code[wf_jae_err + 5usize] = ((w_e0 >> 24u32) & 255u32) as u8
  let w_e1: u32 = ((wf_err as i32) - ((wf_js_err1 + 6usize) as i32)) as u32
  code[wf_js_err1 + 2usize] = (w_e1 & 255u32) as u8; code[wf_js_err1 + 3usize] = ((w_e1 >> 8u32) & 255u32) as u8
  code[wf_js_err1 + 4usize] = ((w_e1 >> 16u32) & 255u32) as u8; code[wf_js_err1 + 5usize] = ((w_e1 >> 24u32) & 255u32) as u8
  let w_ok: u32 = ((wf_close_ok as i32) - ((wf_jz_ok + 6usize) as i32)) as u32
  code[wf_jz_ok + 2usize] = (w_ok & 255u32) as u8; code[wf_jz_ok + 3usize] = ((w_ok >> 8u32) & 255u32) as u8
  code[wf_jz_ok + 4usize] = ((w_ok >> 16u32) & 255u32) as u8; code[wf_jz_ok + 5usize] = ((w_ok >> 24u32) & 255u32) as u8
  let w_ce: u32 = ((wf_close_err as i32) - ((wf_jle_ce + 6usize) as i32)) as u32
  code[wf_jle_ce + 2usize] = (w_ce & 255u32) as u8; code[wf_jle_ce + 3usize] = ((w_ce >> 8u32) & 255u32) as u8
  code[wf_jle_ce + 4usize] = ((w_ce >> 16u32) & 255u32) as u8; code[wf_jle_ce + 5usize] = ((w_ce >> 24u32) & 255u32) as u8
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xecu8) &&
    em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_READ_SLICE8_FD: rdi=fd, rsi=8-byte-strided u8 dst ptr, rdx=dst cap -> rax=bytes read (or -errno on failure)
  // Reads up to min(dst cap, 256) bytes per call with EINTR retry; unpacks byte i to [rsi + i*8].
  rt_offs[RT_READ_SLICE8_FD as usize] = pos[0usize]
  // push rbx; push r12; push r13; push r14; sub rsp, 256
  ok = ok &&
    em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xecu8) && em_u32(code, pos, 256u32) &&
    // mov rbx, rdi; mov r12, rsi; mov r13, rdx; xor r14, r14 (total read)
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfbu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf4u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd5u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xf6u8)
  // test r13, r13; jz r8_done
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xedu8)
  let r8_jz_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8)
  // cmp r13, 256; jbe +7; mov r13d, 256
  ok = ok && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfdu8) && em_u32(code, pos, 256u32)
  let r8_jbe: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x76u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xbdu8) && em_u32(code, pos, 256u32)
  code[r8_jbe + 1usize] = ((pos[0usize] - (r8_jbe + 2usize)) & 255usize) as u8
  let r8_sys: usize = pos[0usize]
  // xor eax, eax (sys_read=0); mov rdi, rbx; mov rsi, rsp; mov rdx, r13; syscall
  ok = ok &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xeau8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    // cmp rax, -4 (EINTR); je r8_sys
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0xfcu8)
  let r8_eintr: i32 = (r8_sys as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, (r8_eintr & 255i32) as u8) &&
    // test rax, rax; jle r8_ret_rax
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let r8_jle: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0x00u8) &&
    // mov r14, rax; xor rcx, rcx
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc6u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8)
  let r8_unp: usize = pos[0usize]
  // cmp rcx, r14; jae r8_done
  ok = ok && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xf1u8)
  let r8_jae: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    // movzx eax, byte [rsp + rcx]; mov [r12 + rcx*8], rax; inc rcx; jmp r8_unp
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x0cu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xccu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8)
  let r8_jmp_unp: i32 = (r8_unp as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (r8_jmp_unp & 255i32) as u8)
  let r8_done: usize = pos[0usize]
  // mov rax, r14
  ok = ok && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8)
  let r8_ret_rax: usize = pos[0usize]
  code[r8_jz_done + 1usize] = ((r8_done - (r8_jz_done + 2usize)) & 255usize) as u8
  code[r8_jae + 1usize] = ((r8_done - (r8_jae + 2usize)) & 255usize) as u8
  code[r8_jle + 1usize] = ((r8_ret_rax - (r8_jle + 2usize)) & 255usize) as u8
  // add rsp, 256; pop r14; pop r13; pop r12; pop rbx; ret
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc4u8) && em_u32(code, pos, 256u32) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_OPENAT_STR: rdi=path ptr, rsi=path len, rdx=flags, rcx=mode -> rax=fd (or -errno)
  // Copies path to a 4096B stack buffer with trailing NUL, returns -36 (-ENAMETOOLONG) if len >= 4096.
  rt_offs[RT_OPENAT_STR as usize] = pos[0usize]
  // push rbx; push r12; push r13; sub rsp, 4096
  ok = ok &&
    em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xecu8) && em_u32(code, pos, 4096u32) &&
    // cmp rsi, 4096; jae oa_too_long
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfeu8) && em_u32(code, pos, 4096u32)
  let oa_jae: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    // mov r12, rdx (flags); mov r13, rcx (mode); xor rax, rax
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd4u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xcdu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8)
  let oa_cp: usize = pos[0usize]
  // cmp rax, rsi; jae oa_nul
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xf0u8)
  let oa_jnul: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    // mov bl, [rdi + rax]; mov [rsp + rax], bl; inc rax; jmp oa_cp
    em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x07u8) &&
    em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x04u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc0u8)
  let oa_jmp_cp: i32 = (oa_cp as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (oa_jmp_cp & 255i32) as u8)
  let oa_nul: usize = pos[0usize]
  code[oa_jnul + 1usize] = ((oa_nul - (oa_jnul + 2usize)) & 255usize) as u8
  // mov byte [rsp + rax], 0; mov eax, 257 (sys_openat); mov rdi, -100 (AT_FDCWD); mov rsi, rsp; mov rdx, r12; mov r10, r13; syscall
  ok = ok &&
    em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 257u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc7u8) && em_u32(code, pos, 0xffffff9cu32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe2u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xeau8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8)
  let oa_jmp_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let oa_too_long: usize = pos[0usize]
  // mov rax, -36 (-ENAMETOOLONG)
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xffffffdcu32)
  let oa_done: usize = pos[0usize]
  code[oa_jae + 1usize] = ((oa_too_long - (oa_jae + 2usize)) & 255usize) as u8
  code[oa_jmp_done + 1usize] = ((oa_done - (oa_jmp_done + 2usize)) & 255usize) as u8
  // add rsp, 4096; pop r13; pop r12; pop rbx; ret
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc4u8) && em_u32(code, pos, 4096u32) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_PACK_SLICE8_STR: rdi=8-byte-strided src ptr, rsi=len -> rax=packed 1-byte ptr, rdx=len
  rt_offs[RT_PACK_SLICE8_STR as usize] = pos[0usize]
  // push rbx; push r12; push r13
  ok = ok &&
    em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    // test rsi, rsi; jz .empty
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let pk_jz_empty: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8) &&
    // mov r12, rdi; mov r13, rsi
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfcu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf5u8) &&
    // sys_mmap(0, r13, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 9u32) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xeeu8) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 3u32) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xbau8) && em_u32(code, pos, 0x22u32) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xffffffffu32) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    // test rax, rax; jns .ok_mmap; mov eax, 231; mov edi, 134; syscall
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let pk_jns_ok: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x79u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 231u32) &&
    em_u8(code, pos, 0xbfu8) && em_u32(code, pos, 134u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8)
  let pk_ok_mmap: usize = pos[0usize]
  // xor ecx, ecx
  ok = ok && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8)
  let pk_loop: usize = pos[0usize]
  // cmp rcx, r13; jae .ret_ok
  ok = ok && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xe9u8)
  let pk_jae_ret: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    // mov r9b, [r12 + rcx*8]; mov [rax + rcx], r9b; inc rcx; jmp .loop
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xccu8) &&
    em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0x08u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8)
  let pk_jmp_loop: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, ((pk_loop as i64 - (pk_jmp_loop as i64 + 2)) & 255) as u8)
  let pk_ret_ok: usize = pos[0usize]
  // mov rdx, r13; jmp .done
  ok = ok && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xeau8)
  let pk_jmp_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let pk_empty: usize = pos[0usize]
  // xor eax, eax; xor edx, edx
  ok = ok && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8)
  let pk_done: usize = pos[0usize]
  code[pk_jns_ok + 1usize] = ((pk_ok_mmap - (pk_jns_ok + 2usize)) & 255usize) as u8
  code[pk_jae_ret + 1usize] = ((pk_ret_ok - (pk_jae_ret + 2usize)) & 255usize) as u8
  code[pk_jmp_done + 1usize] = ((pk_done - (pk_jmp_done + 2usize)) & 255usize) as u8
  code[pk_jz_empty + 1usize] = ((pk_empty - (pk_jz_empty + 2usize)) & 255usize) as u8
  // pop r13; pop r12; pop rbx; ret
  ok = ok &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_MMAP_READ_SCALAR: rdi=fd, rsi=off, rdx=n(1|4|8) -> rax=zero-ext LE value or -1
  // Stateless: lseek(SEEK_SET=0) + stack read(n) into zeroed 8B slot.
  rt_offs[RT_MMAP_READ_SCALAR as usize] = pos[0usize]
  // push rbx; push r12; sub rsp, 16; test rdi, rdi; js .err
  ok = ok &&
    em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 16u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8)
  let ms_js_fd: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x78u8) && em_u8(code, pos, 0x00u8) &&
    // test rsi, rsi; js .err
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let ms_js_off: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x78u8) && em_u8(code, pos, 0x00u8) &&
    // mov rbx, rdi; mov r12, rdx; mov qword [rsp], 0
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfbu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd4u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u32(code, pos, 0u32) &&
    // sys_lseek(fd=rdi, off=rsi, SEEK_SET=0) -> test rax, rax; js .err
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 8u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let ms_js_seek: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x78u8) && em_u8(code, pos, 0x00u8) &&
    // sys_read(fd=rbx, buf=rsp, count=r12) -> cmp rax, r12; jne .err
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe2u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xe0u8)
  let ms_jne_rd: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x00u8) &&
    // mov rax, [rsp]; jmp .epi
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8)
  let ms_jmp_epi: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let ms_err: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xffffffffu32)
  let ms_epi: usize = pos[0usize]
  code[ms_js_fd + 1usize] = ((ms_err - (ms_js_fd + 2usize)) & 255usize) as u8
  code[ms_js_off + 1usize] = ((ms_err - (ms_js_off + 2usize)) & 255usize) as u8
  code[ms_js_seek + 1usize] = ((ms_err - (ms_js_seek + 2usize)) & 255usize) as u8
  code[ms_jne_rd + 1usize] = ((ms_err - (ms_jne_rd + 2usize)) & 255usize) as u8
  code[ms_jmp_epi + 1usize] = ((ms_epi - (ms_jmp_epi + 2usize)) & 255usize) as u8
  // add rsp, 16; pop r12; pop rbx; ret
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 16u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_READ_STDIN_LINE: rdi=dst(8B-stride), rsi=dst_len -> rax=len (CRLF stripped) or -1(EOF)/-7(err)
  rt_offs[RT_READ_STDIN_LINE as usize] = pos[0usize]
  // push rbx; push r12; push r13; push r14; push r15; sub rsp, 16
  ok = ok &&
    em_u8(code, pos, 0x53u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 16u8) &&
    // r12=rdi, r13=rsi, r14=0 (stored), r15=0 (saw_any)
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfcu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf5u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xf6u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8)
  let rl_loop: usize = pos[0usize]
  // sys_read(0, rsp, 1)
  ok = ok &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 1u32) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    // test rax, rax; js .err; jz .eof_check
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let rl_js_err: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x78u8) && em_u8(code, pos, 0x00u8)
  let rl_jz_eof: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8) &&
    // mov r15, 1; movzx eax, byte [rsp]; cmp al, 10; je .done
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc7u8) && em_u32(code, pos, 1u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) &&
    em_u8(code, pos, 0x3cu8) && em_u8(code, pos, 10u8)
  let rl_je_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8) &&
    // cmp r14, r13; jae .loop_skip; mov [r12 + r14*8], rax; inc r14
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xeeu8)
  let rl_jae_skip: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x4bu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xf4u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc6u8)
  let rl_skip: usize = pos[0usize]
  code[rl_jae_skip + 1usize] = ((rl_skip - (rl_jae_skip + 2usize)) & 255usize) as u8
  let rl_jmp_loop: i32 = (rl_loop as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (rl_jmp_loop & 255i32) as u8)
  let rl_eof_check: usize = pos[0usize]
  // test r15, r15; jz .eof
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8)
  let rl_jz_ret_eof: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8)
  let rl_done: usize = pos[0usize]
  // if r14 > 0 && [r12 + (r14-1)*8] == 13: dec r14
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let rl_jz_ret: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x4bu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0xf4u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 13u8)
  let rl_jne_ret: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xceu8)
  let rl_ret_len: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8)
  let rl_jmp_epi1: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let rl_eof: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xffffffffu32)
  let rl_jmp_epi2: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let rl_err: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xfffffff9u32)
  let rl_epi: usize = pos[0usize]
  code[rl_js_err + 1usize] = ((rl_err - (rl_js_err + 2usize)) & 255usize) as u8
  code[rl_jz_eof + 1usize] = ((rl_eof_check - (rl_jz_eof + 2usize)) & 255usize) as u8
  code[rl_je_done + 1usize] = ((rl_done - (rl_je_done + 2usize)) & 255usize) as u8
  code[rl_jz_ret_eof + 1usize] = ((rl_eof - (rl_jz_ret_eof + 2usize)) & 255usize) as u8
  code[rl_jz_ret + 1usize] = ((rl_ret_len - (rl_jz_ret + 2usize)) & 255usize) as u8
  code[rl_jne_ret + 1usize] = ((rl_ret_len - (rl_jne_ret + 2usize)) & 255usize) as u8
  code[rl_jmp_epi1 + 1usize] = ((rl_epi - (rl_jmp_epi1 + 2usize)) & 255usize) as u8
  code[rl_jmp_epi2 + 1usize] = ((rl_epi - (rl_jmp_epi2 + 2usize)) & 255usize) as u8
  // add rsp, 16; pop r15; pop r14; pop r13; pop r12; pop rbx; ret
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 16u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  // RT_MMAP_READ_F32: rdi=fd, rsi=off, rdx=dst(8B-stride f64 slots), rcx=dst_len -> rax=f32 elems read or -1
  // Guards: fd <= 0, off < 0, off > file_size -> -1. Reads 512B (128 f32) chunks, widens via cvtss2sd.
  rt_offs[RT_MMAP_READ_F32 as usize] = pos[0usize]
  // push rbx; push r12; push r13; push r14; push r15; sub rsp, 512
  ok = ok &&
    em_u8(code, pos, 0x53u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xecu8) && em_u32(code, pos, 512u32) &&
    // test rdi, rdi; jle .err
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8)
  let mf_jle_fd: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8eu8) && em_u32(code, pos, 0u32) &&
    // test rsi, rsi; js .err
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let mf_js_off: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u32(code, pos, 0u32) &&
    // r12=fd, r13=dst, r14=rem, r15=0 (total), rbx=off
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfcu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf3u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd5u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xceu8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) &&
    // size = lseek(fd, 0, SEEK_END=2); if size < 0 || off > size -> err
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xf6u8) &&
    em_u8(code, pos, 0xbau8) && em_u32(code, pos, 2u32) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 8u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let mf_js_sz: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u32(code, pos, 0u32) &&
    // cmp rbx, rax; jg .err
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc3u8)
  let mf_jg_eof: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8fu8) && em_u32(code, pos, 0u32) &&
    // lseek(fd, off, SEEK_SET=0) -> js .err
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdeu8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0xb8u8) && em_u32(code, pos, 8u32) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let mf_js_sk: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u32(code, pos, 0u32)
  let mf_chunk_loop: usize = pos[0usize]
  // test r14, r14; jz .done
  ok = ok && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let mf_jz_done1: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    // rbx = min(r14, 128) * 4 (want_bytes)
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf3u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfbu8) && em_u32(code, pos, 128u32)
  let mf_jbe: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x76u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc3u8) && em_u32(code, pos, 128u32)
  let mf_have_n: usize = pos[0usize]
  code[mf_jbe + 1usize] = ((mf_have_n - (mf_jbe + 2usize)) & 255usize) as u8
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 2u8) &&
    // sys_read(r12, rsp, rbx) -> js .err, jz .done
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdau8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let mf_js_rd: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u32(code, pos, 0u32)
  let mf_jz_done2: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    // rdx = rax (bytes read); rax = rax >> 2 (got_elems); rcx = 0
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc2u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 2u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8)
  let mf_unpack: usize = pos[0usize]
  // cmp rcx, rax; jae .ud
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc1u8)
  let mf_jae_ud: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x00u8) &&
    // movss xmm0, [rsp + rcx*4] (f3 0f 10 04 8c)
    em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x8cu8) &&
    // cvtss2sd xmm0, xmm0 (f3 0f 5a c0)
    em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5au8) && em_u8(code, pos, 0xc0u8) &&
    // movsd [r13 + rcx*8], xmm0 (f2 41 0f 11 44 cd 00)
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0xcdu8) && em_u8(code, pos, 0x00u8) &&
    // inc rcx; jmp .unpack
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8)
  let mf_jmp_u: i32 = (mf_unpack as i32) - ((pos[0usize] + 2usize) as i32)
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, (mf_jmp_u & 255i32) as u8)
  let mf_ud: usize = pos[0usize]
  code[mf_jae_ud + 1usize] = ((mf_ud - (mf_jae_ud + 2usize)) & 255usize) as u8
  // r15 += rax; r13 += rax*8; r14 -= rax; if rdx < rbx: done
  ok = ok &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc7u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xc6u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xdau8)
  let mf_jb_done: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x00u8)
  let mf_jmp_c: i32 = (mf_chunk_loop as i32) - ((pos[0usize] + 5usize) as i32)
  ok = ok && em_u8(code, pos, 0xe9u8) && em_u32(code, pos, mf_jmp_c as u32)
  let mf_done: usize = pos[0usize]
  code[mf_jb_done + 1usize] = ((mf_done - (mf_jb_done + 2usize)) & 255usize) as u8
  ok = ok && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf8u8)
  let mf_jmp_epi: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x00u8)
  let mf_err: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xffffffffu32)
  let mf_epi: usize = pos[0usize]
  code[mf_jmp_epi + 1usize] = ((mf_epi - (mf_jmp_epi + 2usize)) & 255usize) as u8
  let mf_e1: u32 = ((mf_err as i32) - ((mf_jle_fd + 6usize) as i32)) as u32
  code[mf_jle_fd + 2usize] = (mf_e1 & 255u32) as u8; code[mf_jle_fd + 3usize] = ((mf_e1 >> 8u32) & 255u32) as u8
  code[mf_jle_fd + 4usize] = ((mf_e1 >> 16u32) & 255u32) as u8; code[mf_jle_fd + 5usize] = ((mf_e1 >> 24u32) & 255u32) as u8
  let mf_e2: u32 = ((mf_err as i32) - ((mf_js_off + 6usize) as i32)) as u32
  code[mf_js_off + 2usize] = (mf_e2 & 255u32) as u8; code[mf_js_off + 3usize] = ((mf_e2 >> 8u32) & 255u32) as u8
  code[mf_js_off + 4usize] = ((mf_e2 >> 16u32) & 255u32) as u8; code[mf_js_off + 5usize] = ((mf_e2 >> 24u32) & 255u32) as u8
  let mf_e3: u32 = ((mf_err as i32) - ((mf_js_sz + 6usize) as i32)) as u32
  code[mf_js_sz + 2usize] = (mf_e3 & 255u32) as u8; code[mf_js_sz + 3usize] = ((mf_e3 >> 8u32) & 255u32) as u8
  code[mf_js_sz + 4usize] = ((mf_e3 >> 16u32) & 255u32) as u8; code[mf_js_sz + 5usize] = ((mf_e3 >> 24u32) & 255u32) as u8
  let mf_e4: u32 = ((mf_err as i32) - ((mf_jg_eof + 6usize) as i32)) as u32
  code[mf_jg_eof + 2usize] = (mf_e4 & 255u32) as u8; code[mf_jg_eof + 3usize] = ((mf_e4 >> 8u32) & 255u32) as u8
  code[mf_jg_eof + 4usize] = ((mf_e4 >> 16u32) & 255u32) as u8; code[mf_jg_eof + 5usize] = ((mf_e4 >> 24u32) & 255u32) as u8
  let mf_e5: u32 = ((mf_err as i32) - ((mf_js_sk + 6usize) as i32)) as u32
  code[mf_js_sk + 2usize] = (mf_e5 & 255u32) as u8; code[mf_js_sk + 3usize] = ((mf_e5 >> 8u32) & 255u32) as u8
  code[mf_js_sk + 4usize] = ((mf_e5 >> 16u32) & 255u32) as u8; code[mf_js_sk + 5usize] = ((mf_e5 >> 24u32) & 255u32) as u8
  let mf_e6: u32 = ((mf_err as i32) - ((mf_js_rd + 6usize) as i32)) as u32
  code[mf_js_rd + 2usize] = (mf_e6 & 255u32) as u8; code[mf_js_rd + 3usize] = ((mf_e6 >> 8u32) & 255u32) as u8
  code[mf_js_rd + 4usize] = ((mf_e6 >> 16u32) & 255u32) as u8; code[mf_js_rd + 5usize] = ((mf_e6 >> 24u32) & 255u32) as u8
  let mf_d1: u32 = ((mf_done as i32) - ((mf_jz_done1 + 6usize) as i32)) as u32
  code[mf_jz_done1 + 2usize] = (mf_d1 & 255u32) as u8; code[mf_jz_done1 + 3usize] = ((mf_d1 >> 8u32) & 255u32) as u8
  code[mf_jz_done1 + 4usize] = ((mf_d1 >> 16u32) & 255u32) as u8; code[mf_jz_done1 + 5usize] = ((mf_d1 >> 24u32) & 255u32) as u8
  let mf_d2: u32 = ((mf_done as i32) - ((mf_jz_done2 + 6usize) as i32)) as u32
  code[mf_jz_done2 + 2usize] = (mf_d2 & 255u32) as u8; code[mf_jz_done2 + 3usize] = ((mf_d2 >> 8u32) & 255u32) as u8
  code[mf_jz_done2 + 4usize] = ((mf_d2 >> 16u32) & 255u32) as u8; code[mf_jz_done2 + 5usize] = ((mf_d2 >> 24u32) & 255u32) as u8
  // add rsp, 512; pop r15; pop r14; pop r13; pop r12; pop rbx; ret
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc4u8) && em_u32(code, pos, 512u32) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)

  rt_offs[RT_FP8_E4M3_DEQUANT as usize] = pos[0usize]
// RT_FP8_E4M3_DEQUANT (281 bytes)
  ok = ok &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xeeu8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x21u8) &&
    em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x97u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x81u8) &&
    em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc2u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x12u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc8u8) &&
    em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x37u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x16u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xd8u8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xd6u8) &&
    em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc3u8)

  rt_offs[RT_FP8_E4M3_QUANT as usize] = pos[0usize]
  // RT_FP8_E4M3_QUANT (471 bytes)
  ok = ok &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xbbu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xb5u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xacu8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0xabu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0xa2u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8eu8) && em_u8(code, pos, 0x91u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5eu8) &&
    em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x38u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x87u8) && em_u8(code, pos, 0xe3u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x7cu8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xeau8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8cu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbbu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0x50u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x01u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x87u8) && em_u8(code, pos, 0x0eu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xa8u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0x12u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x05u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8fu8) && em_u8(code, pos, 0x50u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8cu8) && em_u8(code, pos, 0x0au8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2du8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xcau8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0xaeu8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc3u8)

  ok = ok && emit_q4k_rt_helpers(code, pos, rt_offs)
  ok = ok && emit_llm_rt_helpers(code, pos, rt_offs)
  ok
}

fn emit_q4k_rt_helpers(code: &mut [u8], pos: &mut [usize], rt_offs: &mut [usize]) -> bool {
  let mut ok: bool = true
  // Pure-Phase position-independent Linux x86-64 Q4_K mmap helpers (zero libc/relocs/rodata).
  // RT_MMAP_READ_Q4_K_F32: rdi=fd, rsi=off, rdx=out(f64*), rcx=out_len -> rax=elements or <0
  rt_offs[RT_MMAP_READ_Q4_K_F32 as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) &&
    em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0x98u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x98u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x92u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x08u8) &&
    em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x02u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x8fu8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x8eu8) &&
    em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x8eu8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8)
  ok = ok &&
    em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0x9bu8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbcu8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x4bu8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x31u8) &&
    em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) &&
    em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0x8fu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x77u8) && em_u8(code, pos, 0x1du8) && em_u8(code, pos, 0x4au8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x2cu8) && em_u8(code, pos, 0xbau8) &&
    em_u8(code, pos, 0x90u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x37u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe0u8)
  ok = ok &&
    em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x26u8) &&
    em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8) &&
    em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xe1u8) &&
    em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x12u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb7u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xe0u8) &&
    em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x34u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0xb7u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0x0au8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x26u8) &&
    em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xe2u8)
  ok = ok &&
    em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x14u8) && em_u8(code, pos, 0x12u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x13u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb7u8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) &&
    em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x77u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe3u8) &&
    em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x3fu8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x5au8) && em_u8(code, pos, 0x40u8) &&
    em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x1cu8) &&
    em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) &&
    em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x54u8)
  ok = ok &&
    em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x8au8) &&
    em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xedu8) &&
    em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x80u8) &&
    em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) &&
    em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) &&
    em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x1cu8) &&
    em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) &&
    em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8)
  ok = ok &&
    em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0xb4u8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xf4u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xb5u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) &&
    em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x39u8) &&
    em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x90u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x4cu8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x0bu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xebu8) &&
    em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x98u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0xc3u8)
  // RT_MMAP_MATVEC_Q4_K_F32: rdi=&[fd,off,x,xlen,out,olen,rows,cols] -> rax=0 or <0
  rt_offs[RT_MMAP_MATVEC_Q4_K_F32 as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x50u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x78u8) &&
    em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) &&
    em_u8(code, pos, 0x68u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x70u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) &&
    em_u8(code, pos, 0x78u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xbau8) &&
    em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x98u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x92u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x08u8) &&
    em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xe4u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x0cu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x15u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8)
  ok = ok &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8) &&
    em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0xd5u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0xd0u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xe7u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x70u8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x77u8) && em_u8(code, pos, 0xa3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xecu8) &&
    em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) &&
    em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x4bu8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x4cu8)
  ok = ok &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0x8fu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x77u8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0x4au8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x2cu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x90u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0xeau8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0xdbu8) &&
    em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x17u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) &&
    em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd0u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe2u8) &&
    em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x26u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x32u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0xf5u8)
  ok = ok &&
    em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb7u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) &&
    em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb7u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x32u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x81u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0x0au8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x83u8) &&
    em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x26u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8) &&
    em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x14u8) && em_u8(code, pos, 0x12u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xe2u8) &&
    em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb7u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8)
  ok = ok &&
    em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x0eu8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x34u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x77u8) &&
    em_u8(code, pos, 0x26u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x35u8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x3fu8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe5u8) &&
    em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xd9u8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xebu8) &&
    em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x54u8)
  ok = ok &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0x02u8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x8au8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x35u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x30u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) &&
    em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0xbcu8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xe7u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) &&
    em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xabu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8)
  ok = ok &&
    em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xf6u8) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xb6u8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) &&
    em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xccu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) &&
    em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x84u8) &&
    em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x48u8)
  ok = ok &&
    em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) &&
    em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x12u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) &&
    em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x4eu8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8)
  // RT_MMAP_MATMUL_Q4_K_F32: rdi=&[fd,off,x,xlen,out,olen,batch,rows,cols] -> rax=0 or <0
  rt_offs[RT_MMAP_MATMUL_Q4_K_F32 as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) &&
    em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x47u8) &&
    em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x77u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x08u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x2bu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xfdu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x67u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x12u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x70u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xc5u8)
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xe5u8) &&
    em_u8(code, pos, 0x70u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x47u8) &&
    em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x70u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x70u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x6cu8) &&
    em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x64u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe7u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x0du8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xcdu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc7u8) &&
    em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x7au8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8)
  ok
}

fn emit_llm_rt_helpers(code: &mut [u8], pos: &mut [usize], rt_offs: &mut [usize]) -> bool {
  let mut ok: bool = true
  // Pure-Phase position-independent Linux x86-64 LLM helpers (zero libc/relocs/rodata).
  rt_offs[RT_TENSOR_APPLY_REP_PENALTY_F32 as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x30u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x37u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xc3u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbbu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x7fu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8fu8) && em_u8(code, pos, 0xa1u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x92u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x0fu8)
  ok = ok &&
    em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x7bu8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x06u8) && em_u8(code, pos, 0x7au8) && em_u8(code, pos, 0x04u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x6au8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x99u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x92u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xfbu8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x4fu8) &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0x75u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0xe8u8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xe3u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd7u8) &&
    em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x9eu8) && em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0xc3u8)
  rt_offs[RT_TENSOR_SAMPLE_TOP_P_F32 as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) &&
    em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x77u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x30u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xf6u8) &&
    em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x9fu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8)
  ok = ok &&
    em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x9fu8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x9fu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x86u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0x4eu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x43u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x18u8) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x43u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) &&
    em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x1fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0xb9u8)
  ok = ok &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfbu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x4au8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x93u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4eu8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x26u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe7u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x24u8) &&
    em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x3cu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0x76u8) &&
    em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) &&
    em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x3cu8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8)
  ok = ok &&
    em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x4fu8) &&
    em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x4au8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x7du8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4du8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x78u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x2cu8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xebu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x86u8) && em_u8(code, pos, 0xb2u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xddu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf8u8) &&
    em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x99u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) &&
    em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x26u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8)
  ok = ok &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x76u8) && em_u8(code, pos, 0x08u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x04u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x1cu8) &&
    em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x3cu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) &&
    em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x29u8) &&
    em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x1bu8) && em_u8(code, pos, 0x4bu8) && em_u8(code, pos, 0x8du8) &&
    em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x36u8) && em_u8(code, pos, 0x4eu8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x3cu8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x78u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0x32u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf8u8) &&
    em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8)
  ok = ok &&
    em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x4eu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0x2bu8) && em_u8(code, pos, 0x76u8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xcau8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x33u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x29u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0x14u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x4eu8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x14u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) &&
    em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xaau8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x64u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0xe7u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x66u8)
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0xe7u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbbu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) &&
    em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x46u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xcdu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xa7u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x2bu8) && em_u8(code, pos, 0x65u8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x15u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbbu8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x2eu8) &&
    em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x3fu8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8)
  ok = ok &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) &&
    em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x06u8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2cu8) &&
    em_u8(code, pos, 0xd5u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0xa0u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0xa0u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x17u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x16u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbcu8) && em_u8(code, pos, 0x11u8) &&
    em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbdu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xa5u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xddu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) &&
    em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x16u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) &&
    em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x2bu8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x03u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x46u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) &&
    em_u8(code, pos, 0x64u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x10u8)
  ok = ok &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xccu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe7u8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) &&
    em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xddu8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) &&
    em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8)
  ok = ok &&
    em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x5au8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x01u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xe9u8) &&
    em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x93u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0xe7u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xf7u8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x9fu8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x15u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0xbbu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x31u8) &&
    em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0xb4u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x50u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) &&
    em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x66u8)
  ok = ok &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x36u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0xf4u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x3cu8) &&
    em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xebu8) &&
    em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x77u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd4u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc2u8)
  ok = ok &&
    em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0xc3u8)
  rt_offs[RT_TENSOR_FLASH_ATTN_DECODE_F32 as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) &&
    em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x50u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) &&
    em_u8(code, pos, 0x77u8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xcau8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc8u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) &&
    em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x39u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x97u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x97u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc8u8) &&
    em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xe3u8) &&
    em_u8(code, pos, 0x70u8) && em_u8(code, pos, 0x15u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8)
  ok = ok &&
    em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x19u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0xc3u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xedu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) &&
    em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xa7u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x93u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x87u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x48u8)
  ok = ok &&
    em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x78u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x51u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xd9u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xddu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x31u8) &&
    em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc3u8) &&
    em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) &&
    em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8)
  ok = ok &&
    em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x4au8) && em_u8(code, pos, 0x8du8) &&
    em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x2cu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0x2cu8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xe0u8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x06u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x2bu8) && em_u8(code, pos, 0x65u8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x15u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8)
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x2eu8) &&
    em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x3fu8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) &&
    em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0x06u8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2cu8) &&
    em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0xa0u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0xa0u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x17u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x16u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbcu8) && em_u8(code, pos, 0x11u8) &&
    em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbdu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xa5u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0xfcu8)
  ok = ok &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x8cu8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x0au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xf5u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xd4u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xb5u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0xfeu8) &&
    em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x2bu8) && em_u8(code, pos, 0x65u8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x15u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc9u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbfu8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8)
  ok = ok &&
    em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x06u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xdbu8) &&
    em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2cu8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x1au8) &&
    em_u8(code, pos, 0xa0u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0xa0u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x17u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0x16u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbcu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) &&
    em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbdu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xa5u8) &&
    em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x7cu8) &&
    em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x0au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8)
  ok = ok &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x4au8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xe7u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x4cu8) &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4du8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8)
  ok = ok &&
    em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd1u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd4u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) &&
    em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd5u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd1u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x15u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x66u8)
  ok = ok &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd7u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd0u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd4u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) &&
    em_u8(code, pos, 0xd5u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc8u8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x7du8) &&
    em_u8(code, pos, 0xfdu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x76u8) && em_u8(code, pos, 0x22u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x64u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8)
  ok = ok &&
    em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x64u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xe8u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xa5u8) && em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0xc3u8) &&
    em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8)
  rt_offs[RT_TENSOR_FLASH_ATTN_DECODE_FP8_F32 as usize] = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x53u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) &&
    em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x50u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) &&
    em_u8(code, pos, 0x67u8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x68u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) &&
    em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x70u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x87u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xf4u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x9fu8) &&
    em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x9fu8) && em_u8(code, pos, 0xc1u8)
  ok = ok &&
    em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x97u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x97u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0x4cu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x70u8) && em_u8(code, pos, 0x15u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x73u8) && em_u8(code, pos, 0x19u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xfeu8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x5bu8) && em_u8(code, pos, 0x41u8) &&
    em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x3fu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x77u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0x30u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x40u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x95u8)
  ok = ok &&
    em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0xd6u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x75u8) &&
    em_u8(code, pos, 0xaeu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x08u8) &&
    em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x9au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x94u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x18u8) &&
    em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x8eu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x47u8) &&
    em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x72u8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x80u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbau8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x0eu8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x51u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0xddu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8)
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x4cu8) &&
    em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x64u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0xcdu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc1u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x20u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x50u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xcbu8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xafu8) && em_u8(code, pos, 0xd4u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x50u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xedu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xfau8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x43u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x4fu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) &&
    em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x03u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x89u8)
  ok = ok &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x09u8) &&
    em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x4au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x1du8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x09u8) &&
    em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x25u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xd2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xfeu8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x64u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5fu8) &&
    em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x06u8)
  ok = ok &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x06u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x40u8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) &&
    em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x82u8) &&
    em_u8(code, pos, 0x2bu8) && em_u8(code, pos, 0x65u8) && em_u8(code, pos, 0x47u8) && em_u8(code, pos, 0x15u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd0u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) &&
    em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x06u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xdcu8)
  ok = ok &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2cu8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0xa0u8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0xa0u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbbu8) && em_u8(code, pos, 0x17u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x16u8) &&
    em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x56u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbdu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) &&
    em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xa5u8) && em_u8(code, pos, 0x3fu8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x28u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8cu8) && em_u8(code, pos, 0x98u8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0xebu8) &&
    em_u8(code, pos, 0x0au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x66u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8)
  ok = ok &&
    em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x82u8) && em_u8(code, pos, 0x2bu8) && em_u8(code, pos, 0x65u8) && em_u8(code, pos, 0x47u8) &&
    em_u8(code, pos, 0x15u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0xefu8) && em_u8(code, pos, 0x39u8) &&
    em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0xbfu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd8u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0xe1u8) && em_u8(code, pos, 0x06u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xe2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xe1u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2cu8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xbeu8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0xa0u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x1au8) && em_u8(code, pos, 0xa0u8)
  ok = ok &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbbu8) && em_u8(code, pos, 0x17u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x16u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x56u8) &&
    em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xbdu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xa5u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xcau8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0x02u8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xfcu8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x04u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x8cu8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x0au8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x7fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x40u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x14u8) && em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) &&
    em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x4eu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0xe2u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xeeu8) &&
    em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe6u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xe0u8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xf1u8)
  ok = ok &&
    em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0x07u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x09u8) &&
    em_u8(code, pos, 0xc9u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x05u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x85u8) &&
    em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0x74u8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0x81u8) && em_u8(code, pos, 0xc6u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0x03u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe6u8) &&
    em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x21u8) && em_u8(code, pos, 0xd3u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x4du8) &&
    em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0xebu8) && em_u8(code, pos, 0x25u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb9u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x60u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xdau8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x7eu8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x09u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xd0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xf8u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x7cu8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x5au8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x54u8)
  ok = ok &&
    em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc2u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0xceu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x38u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xcau8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x64u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x30u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc8u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xdcu8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xfbu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xdfu8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xddu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) &&
    em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0xf2u8)
  ok = ok &&
    em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xdfu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe4u8) &&
    em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) &&
    em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xccu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xcbu8) &&
    em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x88u8) && em_u8(code, pos, 0xfeu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xdbu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2au8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd8u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0xcbu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xe5u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) &&
    em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xddu8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdeu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) &&
    em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdau8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8)
  ok = ok &&
    em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xd9u8) && em_u8(code, pos, 0xf2u8) &&
    em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xdcu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe4u8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xb8u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) &&
    em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf0u8) && em_u8(code, pos, 0x3fu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x6eu8) && em_u8(code, pos, 0xc4u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0xecu8) && em_u8(code, pos, 0xfcu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x2eu8) && em_u8(code, pos, 0xeau8) && em_u8(code, pos, 0x76u8) && em_u8(code, pos, 0x22u8) && em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x6fu8) && em_u8(code, pos, 0xf1u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x5eu8) && em_u8(code, pos, 0xf5u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0xeeu8) && em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x6cu8) && em_u8(code, pos, 0xc5u8) && em_u8(code, pos, 0x00u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc0u8) && em_u8(code, pos, 0x48u8) &&
    em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc3u8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0xe8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x44u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x28u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xcdu8) && em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xcfu8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) &&
    em_u8(code, pos, 0x5cu8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x18u8) && em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd8u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x54u8) && em_u8(code, pos, 0x24u8) && em_u8(code, pos, 0x08u8) && em_u8(code, pos, 0x0fu8) &&
    em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0xfau8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xf6u8) && em_u8(code, pos, 0xe9u8) && em_u8(code, pos, 0x96u8) && em_u8(code, pos, 0xf9u8) && em_u8(code, pos, 0xffu8) &&
    em_u8(code, pos, 0xffu8)

  // RT_TENSOR_MATMUL_F32: rdi=&[a,al,b,bl,out,ol,m,n,k] -> rax=i32
  // 8B-strided f64 slots, SSE2 scalar dot + cvtsd2ss/cvtss2sd rounding, overflow/bounds/null guards.
  rt_offs[RT_TENSOR_MATMUL_F32 as usize] = pos[0usize]
  // push rbx; push rbp; push r12; push r13; push r14; push r15
  ok = ok &&
    em_u8(code, pos, 0x53u8) &&
    em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x54u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x55u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x56u8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x57u8) &&
    // mov rbp, rdi (arg struct ptr)
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xfdu8) &&
    // r8=m=[rbp+0x30], r9=n=[rbp+0x38], r10=k=[rbp+0x40]
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x30u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x38u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x40u8) &&
    // if m == 0 || n == 0 -> return 0
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc0u8)
  let mm_jz_m0: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xc9u8)
  let mm_jz_n0: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    // rcx = m*k (overflow -> -2)
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xe2u8)
  let mm_jo_mk: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x80u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc1u8) &&
    // rbx = k*n (overflow -> -2)
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd0u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xe1u8)
  let mm_jo_kn: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x80u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc3u8) &&
    // r11 = m*n (overflow -> -2)
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xf7u8) && em_u8(code, pos, 0xe1u8)
  let mm_jo_mn: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x80u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xc3u8) &&
    // out=[rbp+0x20], if out==0 -> -1
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x7du8) && em_u8(code, pos, 0x20u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xffu8)
  let mm_jz_out: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    // if out_len < mn -> -2
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0x28u8)
  let mm_jb_ol: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u32(code, pos, 0u32) &&
    // if k == 0 -> zero mn u64s in out, return 0
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8)
  let mm_jnz_k: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x85u8) && em_u32(code, pos, 0u32) &&
    // zero loop: xor eax, eax; mov rcx, r11; rep stosq; jmp .ok
    em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xd9u8) &&
    em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xabu8)
  let mm_jmp_k0_ok: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xe9u8) && em_u32(code, pos, 0u32)
  let mm_has_k: usize = pos[0usize]
  // if a == 0 || b == 0 -> -1
  ok = ok &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x75u8) && em_u8(code, pos, 0x00u8) && // wait, modrm=0x75 disp8=0
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xf6u8)
  let mm_jz_a: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x8bu8) && em_u8(code, pos, 0x55u8) && em_u8(code, pos, 0x10u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x85u8) && em_u8(code, pos, 0xd2u8)
  let mm_jz_b: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x84u8) && em_u32(code, pos, 0u32) &&
    // if a_len < mk || b_len < kn -> -2
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x08u8)
  let mm_jb_al: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u32(code, pos, 0u32) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0x5du8) && em_u8(code, pos, 0x18u8)
  let mm_jb_bl: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u32(code, pos, 0u32) &&
    // Setup triple loop: rsi=a_ptr, rdx=b_ptr, rdi=out_ptr (advancing +8 per elem)
    // r8=m, r9=n, r10=k, r11=n*8 (b row stride), r12=i, r13=j, r14=p
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x89u8) && em_u8(code, pos, 0xcbu8) && // mov r11, r9
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xc1u8) && em_u8(code, pos, 0xe3u8) && em_u8(code, pos, 0x03u8) && // shl r11, 3
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xe4u8) // xor r12d, r12d (i=0)
  let mm_loop_i: usize = pos[0usize]
  // r15 = a + (i*k)*8 (actually we just keep rsi=a_row_ptr and add r10*8 after j loop!)
  ok = ok &&
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xedu8) // xor r13d, r13d (j=0)
  let mm_loop_j: usize = pos[0usize]
  // rbx = b + j*8; r14 = 0 (p=0); xmm0 = 0.0
  ok = ok &&
    em_u8(code, pos, 0x4au8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x1cu8) && em_u8(code, pos, 0xeau8) && // lea rbx, [rdx + r13*8]
    em_u8(code, pos, 0x45u8) && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xf6u8) && // xor r14d, r14d (p=0)
    em_u8(code, pos, 0x66u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x57u8) && em_u8(code, pos, 0xc0u8) // xorpd xmm0, xmm0
  let mm_loop_p: usize = pos[0usize]
  // movsd xmm1, [rsi + r14*8]; mulsd xmm1, [rbx]; addsd xmm0, xmm1; add rbx, r11; inc r14; cmp r14, r10; jb .loop_p
  ok = ok &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x42u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x10u8) && em_u8(code, pos, 0x0cu8) && em_u8(code, pos, 0xf6u8) && // movsd xmm1, [rsi + r14*8]
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x59u8) && em_u8(code, pos, 0x0bu8) && // mulsd xmm1, [rbx]
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x58u8) && em_u8(code, pos, 0xc1u8) && // addsd xmm0, xmm1
    em_u8(code, pos, 0x4cu8) && em_u8(code, pos, 0x01u8) && em_u8(code, pos, 0xdbu8) && // add rbx, r11
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc6u8) && // inc r14
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xd6u8) // cmp r14, r10
  let mm_jb_p: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u32(code, pos, 0u32) &&
    // cvtsd2ss xmm0, xmm0; cvtss2sd xmm0, xmm0; movsd [rdi], xmm0; add rdi, 8
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5au8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0xf3u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x5au8) && em_u8(code, pos, 0xc0u8) &&
    em_u8(code, pos, 0xf2u8) && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x11u8) && em_u8(code, pos, 0x07u8) &&
    em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0x83u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0x08u8) &&
    // inc r13; cmp r13, r9; jb .loop_j
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc5u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xcdu8)
  let mm_jb_j: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u32(code, pos, 0u32) &&
    // rsi += k*8; inc r12; cmp r12, r8; jb .loop_i
    em_u8(code, pos, 0x4au8) && em_u8(code, pos, 0x8du8) && em_u8(code, pos, 0x34u8) && em_u8(code, pos, 0xd6u8) && // lea rsi, [rsi + r10*8]
    em_u8(code, pos, 0x49u8) && em_u8(code, pos, 0xffu8) && em_u8(code, pos, 0xc4u8) &&
    em_u8(code, pos, 0x4du8) && em_u8(code, pos, 0x39u8) && em_u8(code, pos, 0xc4u8)
  let mm_jb_i: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x0fu8) && em_u8(code, pos, 0x82u8) && em_u32(code, pos, 0u32)
  // .ok: xor eax, eax; jmp .epi
  let mm_ok: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x31u8) && em_u8(code, pos, 0xc0u8)
  let mm_jmp_ok: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xe9u8) && em_u32(code, pos, 0u32)
  // .err_m1: mov rax, -1; jmp .epi
  let mm_err_m1: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xffffffffu32)
  let mm_jmp_m1: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0xe9u8) && em_u32(code, pos, 0u32)
  // .err_m2: mov rax, -2
  let mm_err_m2: usize = pos[0usize]
  ok = ok && em_u8(code, pos, 0x48u8) && em_u8(code, pos, 0xc7u8) && em_u8(code, pos, 0xc0u8) && em_u32(code, pos, 0xfffffffeu32)
  // .epi: pop r15; pop r14; pop r13; pop r12; pop rbp; pop rbx; ret
  let mm_epi: usize = pos[0usize]
  ok = ok &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5fu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5eu8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x41u8) && em_u8(code, pos, 0x5cu8) &&
    em_u8(code, pos, 0x5du8) &&
    em_u8(code, pos, 0x5bu8) &&
    em_u8(code, pos, 0xc3u8)
  // Patch relative jumps (jcc rel32 = off+2, jmp rel32 = off+1)
  let mm_jccs = [mm_jz_m0, mm_jz_n0, mm_jo_mk, mm_jo_kn, mm_jo_mn, mm_jz_out, mm_jb_ol, mm_jnz_k, mm_jz_a, mm_jz_b, mm_jb_al, mm_jb_bl, mm_jb_p, mm_jb_j, mm_jb_i]
  let mm_tgts = [mm_ok, mm_ok, mm_err_m2, mm_err_m2, mm_err_m2, mm_err_m1, mm_err_m2, mm_has_k, mm_err_m1, mm_err_m1, mm_err_m2, mm_err_m2, mm_loop_p, mm_loop_j, mm_loop_i]
  for mi in 0usize..15usize {
    let joff: usize = mm_jccs[mi]
    let d: u32 = ((mm_tgts[mi] as i32) - ((joff + 6usize) as i32)) as u32
    code[joff + 2usize] = (d & 255u32) as u8; code[joff + 3usize] = ((d >> 8u32) & 255u32) as u8
    code[joff + 4usize] = ((d >> 16u32) & 255u32) as u8; code[joff + 5usize] = ((d >> 24u32) & 255u32) as u8
  }
  let mm_jmps = [mm_jmp_k0_ok, mm_jmp_ok, mm_jmp_m1]
  let mm_jtgts = [mm_ok, mm_epi, mm_epi]
  for mi in 0usize..3usize {
    let joff: usize = mm_jmps[mi]
    let d: u32 = ((mm_jtgts[mi] as i32) - ((joff + 5usize) as i32)) as u32
    code[joff + 1usize] = (d & 255u32) as u8; code[joff + 2usize] = ((d >> 8u32) & 255u32) as u8
    code[joff + 3usize] = ((d >> 16u32) & 255u32) as u8; code[joff + 4usize] = ((d >> 24u32) & 255u32) as u8
  }
  ok
}

fn em_store_arg_ptr_len_rsp(
  code: &mut [u8], cpos: &mut [usize], slot: usize, agg_k: u8, agg_l: usize,
  off_ptr: u8, off_len: u8, fallback_len_slot: usize
) -> bool {
  let mut ok: bool = em_load_rax_slot(code, cpos, slot)
  if agg_k == AGG_SLICE {
    // Slice descriptor { ptr, len } at [rax], [rax+8]
    ok = ok &&
      em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x8bu8) && em_u8(code, cpos, 0x08u8) &&
      em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x89u8) && em_u8(code, cpos, 0x4cu8) && em_u8(code, cpos, 0x24u8) && em_u8(code, cpos, off_ptr) &&
      em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x8bu8) && em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x08u8) &&
      em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x89u8) && em_u8(code, cpos, 0x4cu8) && em_u8(code, cpos, 0x24u8) && em_u8(code, cpos, off_len)
  } else if agg_l > 0usize {
    // Direct array pointer *[T; N]: ptr in rax, known compile-time len = agg_l
    ok = ok &&
      em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x89u8) && em_u8(code, cpos, 0x44u8) && em_u8(code, cpos, 0x24u8) && em_u8(code, cpos, off_ptr) &&
      em_movabs_rax(code, cpos, agg_l as u64) &&
      em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x89u8) && em_u8(code, cpos, 0x44u8) && em_u8(code, cpos, 0x24u8) && em_u8(code, cpos, off_len)
  } else {
    // Direct array pointer with unknown len: fallback_len_slot
    ok = ok &&
      em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x89u8) && em_u8(code, cpos, 0x44u8) && em_u8(code, cpos, 0x24u8) && em_u8(code, cpos, off_ptr) &&
      em_load_rax_slot(code, cpos, fallback_len_slot) &&
      em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x89u8) && em_u8(code, cpos, 0x44u8) && em_u8(code, cpos, 0x24u8) && em_u8(code, cpos, off_len)
  }
  ok
}

fn em_store_slot_rsp(code: &mut [u8], cpos: &mut [usize], slot: usize, off: u8) -> bool {
  em_load_rax_slot(code, cpos, slot) &&
  em_u8(code, cpos, 0x48u8) && em_u8(code, cpos, 0x89u8) && em_u8(code, cpos, 0x44u8) && em_u8(code, cpos, 0x24u8) && em_u8(code, cpos, off)
}

fn find_var_slot(var_id: &[i32], var_cnt: usize, vid: i32) -> i32 {
  let mut i: usize = 0usize
  while i < var_cnt {
    if var_id[i] == vid { return i as i32 }
    i += 1usize
  }
  -1i32
}

fn find_bb_idx(bb_num: &[i32], bb_cnt: usize, num: i32) -> i32 {
  let mut i: usize = 0usize
  while i < bb_cnt {
    if bb_num[i] == num { return i as i32 }
    i += 1usize
  }
  -1i32
}

fn find_fn_idx(text: &[u8], fn_no: &[usize], fn_nl: &[usize], fn_cnt: usize, q: &[u8], qoff: usize, qlen: usize) -> i32 {
  let mut i: usize = 0usize
  while i < fn_cnt {
    if ef_slice_eq(text, fn_no[i], fn_nl[i], q, qoff, qlen) { return i as i32 }
    i += 1usize
  }
  -1i32
}

fn find_struct_idx(text: &[u8], s_no: &[usize], s_nl: &[usize], s_cnt: usize, q: &[u8], qoff: usize, qlen: usize) -> i32 {
  let mut i: usize = 0usize
  while i < s_cnt {
    if ef_slice_eq(text, s_no[i], s_nl[i], q, qoff, qlen) { return i as i32 }
    i += 1usize
  }
  -1i32
}

fn parse_fn_header(
  src: &[u8], ls: usize, le: usize,
  s_no: &[usize], s_nl: &[usize], s_cnt: usize,
  out_name: &mut [usize],
  p_vid: &mut [i32], p_ty: &mut [i32], p_sid: &mut [i32], p_cnt: &mut [usize],
  out_ret: &mut [i32],
  allow_str_param: bool
) -> i32 {
  let p0: usize = ef_skip_ws(src, ls, le)
  if !ef_starts_str(src, p0, le, "fn ") { return -1i32 }
  let ns: usize = ef_skip_ws(src, p0 + 3usize, le)
  let mut ne: usize = ns
  while ne < le && ef_is_ident(src[ne]) { ne += 1usize }
  if ne == ns { return -1i32 }
  out_name[0usize] = ns
  out_name[1usize] = ne - ns
  let op: usize = ef_skip_ws(src, ne, le)
  if op >= le || src[op] != 40u8 { return -1i32 }
  let mut cp: usize = op + 1usize
  while cp < le && src[cp] != 41u8 { cp += 1usize }
  if cp >= le { return -1i32 }

  p_cnt[0usize] = 0usize
  let mut p: usize = ef_skip_ws(src, op + 1usize, cp)
  let mut vid_tmp: [i32; 1] = [0i32; 1]
  while p < cp {
    if p_cnt[0usize] >= 16usize { return -2i32 } // SysV AMD64: 6 reg args + up to 10 stack args
    while p < cp && src[p] != 37u8 { p += 1usize }
    if p >= cp { break }
    let np: usize = ef_parse_vreg(src, p, cp, &mut vid_tmp)
    if np > cp { return -1i32 }
    let mut colon: usize = np
    while colon < cp && src[colon] != 58u8 { colon += 1usize }
    if colon >= cp { return -1i32 }
    let mut comma: usize = colon + 1usize
    while comma < cp && src[comma] != 44u8 { comma += 1usize }
    let pty: i32 = ef_parse_type(src, colon + 1usize, comma)
    if pty < 0i32 || pty == ET_UNIT || (pty == ET_STR && !allow_str_param) { return -3i32 }
    let pi: usize = p_cnt[0usize]
    p_vid[pi] = vid_tmp[0usize]
    p_ty[pi] = pty
    let mut psid: i32 = -1i32
    let t0: usize = ef_skip_ws(src, colon + 1usize, comma)
    if ef_starts_str(src, t0, comma, "struct ") {
      let sn0: usize = ef_skip_ws(src, t0 + 7usize, comma)
      let mut sn1: usize = sn0
      while sn1 < comma && ef_is_ident(src[sn1]) { sn1 += 1usize }
      psid = find_struct_idx(src, s_no, s_nl, s_cnt, src, sn0, sn1 - sn0)
    } else if ef_starts_str(src, t0, comma, "&[") || ef_starts_str(src, t0, comma, "&mut [") {
      psid = -2i32
    }
    p_sid[pi] = psid
    p_cnt[0usize] = pi + 1usize
    p = if comma < cp { comma + 1usize } else { cp }
  }

  let mut ar: usize = cp + 1usize
  while ar + 1usize < le && !(src[ar] == 45u8 && src[ar + 1usize] == 62u8) { ar += 1usize }
  if ar + 1usize >= le { return -1i32 }
  let rty: i32 = ef_parse_type(src, ar + 2usize, le)
  if rty < 0i32 { return -3i32 }
  out_ret[0usize] = rty
  0i32
}

// Emit edge copies for all PHIs in target block `to_bb` whose incoming edge matches `from_bb`.
fn ef_emit_phi_copies(
  code: &mut [u8], pos: &mut [usize],
  from_bb: i32, to_bb: i32,
  phi_to: &[i32], phi_dst: &[usize], phi_from: &[i32], phi_src: &[usize], phi_cnt: usize,
  scratch_slot: usize
) -> bool {
  let mut dsts: [usize; 32] = [0usize; 32]
  let mut srcs: [usize; 32] = [0usize; 32]
  let mut n: usize = 0usize
  let mut i: usize = 0usize
  while i < phi_cnt {
    if phi_to[i] == to_bb && phi_from[i] == from_bb {
      if n >= 32usize { return false }
      dsts[n] = phi_dst[i]
      srcs[n] = phi_src[i]
      n += 1usize
    }
    i += 1usize
  }
  if n == 0usize { return true }
  if n == 1usize {
    if dsts[0usize] == srcs[0usize] { return true }
    return em_load_rax_slot(code, pos, srcs[0usize]) && em_store_slot_rax(code, pos, dsts[0usize])
  }
  // Simultaneous copy via scratch slots (up to 32 PHIs per block, allocated right after var slots).
  let mut k: usize = 0usize
  while k < n {
    if !em_load_rax_slot(code, pos, srcs[k]) || !em_store_slot_rax(code, pos, scratch_slot + k) {
      return false
    }
    k += 1usize
  }
  k = 0usize
  while k < n {
    if !em_load_rax_slot(code, pos, scratch_slot + k) || !em_store_slot_rax(code, pos, dsts[k]) {
      return false
    }
    k += 1usize
  }
  true
}

fn emit_print_call(
  fd: u32, add_nl: bool,
  arg_slots: &[usize], arg_tys: &[i32], arg_cnt: usize,
  arg_str_off: &[i32], arg_str_len: &[usize], arg_is_str_lit: &[u8],
  code: &mut [u8], pos: &mut [usize],
  ro: &mut [u8], ro_pos: &mut [usize],
  fix_off: &mut [usize], fix_kind: &mut [i32], fix_tgt: &mut [i32], fix_cnt: &mut [usize]
) -> i64 {
  if arg_cnt == 0usize {
    if add_nl {
      let nl_off: i32 = ro_push_bytes(ro, ro_pos, "\n")
      if nl_off < 0i32 { return ELF_ERR_CAPACITY }
      if !em_u8(code, pos, 0xbfu8) || !em_u32(code, pos, fd) ||
         !em_movabs_reg_ro(code, pos, 6u8, nl_off, fix_off, fix_kind, fix_tgt, fix_cnt) ||
         !em_u8(code, pos, 0xbau8) || !em_u32(code, pos, 1u32) ||
         !em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) {
        return ELF_ERR_OUT_FULL
      }
    }
    return 0i64
  }
  if arg_is_str_lit[0usize] == 1u8 {
    let f_off: usize = arg_str_off[0usize] as usize
    let f_len: usize = arg_str_len[0usize]
    let mut ai: usize = 1usize
    let mut i: usize = 0usize
    let mut chunk_s: usize = 0usize
    while i < f_len {
      if i + 1usize < f_len && ro[f_off + i] == 123u8 && ro[f_off + i + 1usize] == 125u8 {
        if i > chunk_s {
          if !em_u8(code, pos, 0xbfu8) || !em_u32(code, pos, fd) ||
             !em_movabs_reg_ro(code, pos, 6u8, (f_off + chunk_s) as i32, fix_off, fix_kind, fix_tgt, fix_cnt) ||
             !em_u8(code, pos, 0xbau8) || !em_u32(code, pos, (i - chunk_s) as u32) ||
             !em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) {
            return ELF_ERR_OUT_FULL
          }
        }
        if ai >= arg_cnt { return ELF_ERR_SYNTAX }
        let aty: i32 = arg_tys[ai]
        let aslot: usize = arg_slots[ai]
        if aty == ET_STR {
          if !em_u8(code, pos, 0xbfu8) || !em_u32(code, pos, fd) ||
             !em_load_reg_slot(code, pos, 6u8, aslot) ||
             !em_load_reg_slot(code, pos, 2u8, aslot + 1usize) ||
             !em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) {
            return ELF_ERR_OUT_FULL
          }
        } else {
          let helper: i32 = if aty == ET_BOOL { RT_PRINT_BOOL }
            else if aty == ET_CHAR { RT_PRINT_CHAR }
            else if aty == ET_F64 { RT_PRINT_F64 }
            else if ef_is_unsigned(aty) { RT_PRINT_U64 }
            else { RT_PRINT_I64 }
          if !em_u8(code, pos, 0xbfu8) || !em_u32(code, pos, fd) ||
             !em_load_reg_slot(code, pos, 6u8, aslot) ||
             !em_call_fix(code, pos, FIX_RT, helper, fix_off, fix_kind, fix_tgt, fix_cnt) {
            return ELF_ERR_OUT_FULL
          }
        }
        ai += 1usize
        i += 2usize
        chunk_s = i
      } else {
        i += 1usize
      }
    }
    if f_len > chunk_s {
      if !em_u8(code, pos, 0xbfu8) || !em_u32(code, pos, fd) ||
         !em_movabs_reg_ro(code, pos, 6u8, (f_off + chunk_s) as i32, fix_off, fix_kind, fix_tgt, fix_cnt) ||
         !em_u8(code, pos, 0xbau8) || !em_u32(code, pos, (f_len - chunk_s) as u32) ||
         !em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) {
        return ELF_ERR_OUT_FULL
      }
    }
  } else {
    let aty: i32 = arg_tys[0usize]
    let aslot: usize = arg_slots[0usize]
    if aty == ET_STR {
      if !em_u8(code, pos, 0xbfu8) || !em_u32(code, pos, fd) ||
         !em_load_reg_slot(code, pos, 6u8, aslot) ||
         !em_load_reg_slot(code, pos, 2u8, aslot + 1usize) ||
         !em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) {
        return ELF_ERR_OUT_FULL
      }
    } else {
      let helper: i32 = if aty == ET_BOOL { RT_PRINT_BOOL }
        else if aty == ET_CHAR { RT_PRINT_CHAR }
        else if aty == ET_F64 { RT_PRINT_F64 }
        else if ef_is_unsigned(aty) { RT_PRINT_U64 }
        else { RT_PRINT_I64 }
      if !em_u8(code, pos, 0xbfu8) || !em_u32(code, pos, fd) ||
         !em_load_reg_slot(code, pos, 6u8, aslot) ||
         !em_call_fix(code, pos, FIX_RT, helper, fix_off, fix_kind, fix_tgt, fix_cnt) {
        return ELF_ERR_OUT_FULL
      }
    }
  }
  if add_nl {
    let nl_off: i32 = ro_push_bytes(ro, ro_pos, "\n")
    if nl_off < 0i32 { return ELF_ERR_CAPACITY }
    if !em_u8(code, pos, 0xbfu8) || !em_u32(code, pos, fd) ||
       !em_movabs_reg_ro(code, pos, 6u8, nl_off, fix_off, fix_kind, fix_tgt, fix_cnt) ||
       !em_u8(code, pos, 0xbau8) || !em_u32(code, pos, 1u32) ||
       !em_call_fix(code, pos, FIX_RT, RT_WRITE_FD, fix_off, fix_kind, fix_tgt, fix_cnt) {
      return ELF_ERR_OUT_FULL
    }
  }
  0i64
}

fn ef_map_step_type(tk: i32, bits: i32) -> i32 {
  if tk == TY_UNIT { return ET_UNIT }
  if tk == TY_BOOL { return ET_BOOL }
  if tk == TY_CHAR { return ET_CHAR }
  if tk == TY_FLOAT { return ET_F64 }
  if tk == TY_STR { return ET_STR }
  if tk == TY_PTR || tk == TY_MUT_PTR || tk == TY_SLICE || tk == TY_MUT_SLICE || tk == TY_ARRAY || tk == TY_TUPLE || tk == TY_STRUCT { return ET_AGG }
  if tk == TY_INT {
    if bits == 8i32 { return ET_I8 }
    if bits == 16i32 { return ET_I16 }
    if bits == 32i32 { return ET_I32 }
    if bits == 64i32 { return ET_I64 }
    return -1i32
  }
  if tk == TY_UINT {
    if bits == 8i32 { return ET_U8 }
    if bits == 16i32 { return ET_U16 }
    if bits == 32i32 { return ET_U32 }
    if bits == 64i32 { return ET_U64 }
    return -1i32
  }
  -1i32
}

pub fn compile_mir_to_elf_x64(mir_src: &[u8], out_elf: &mut [u8], out_err: &mut [u8]) -> i64 {
  if out_err.len > 0usize { out_err[0usize] = 0u8 }
  if mir_src.len == 0usize { return elf_err(out_err, "empty MIR input", ELF_ERR_PARSE) }

  let mut text_buf = tensor<u8>[1048576usize](0u8)
  let mut type_kind = tensor<i32>[32768usize](0i32)
  let mut type_a = tensor<i32>[32768usize](0i32)
  let mut type_b = tensor<i32>[32768usize](0i32)
  let mut type_c = tensor<i32>[32768usize](0i32)
  let mut step_kind = tensor<i32>[32768usize](0i32)
  let mut step_dest = tensor<i32>[32768usize](0i32)
  let mut step_type = tensor<i32>[32768usize](0i32)
  let mut step_fn = tensor<i32>[32768usize](0i32)
  let mut step_block = tensor<i32>[32768usize](0i32)
  let mut step_a = tensor<i32>[32768usize](0i32)
  let mut step_b = tensor<i32>[32768usize](0i32)
  let mut step_c = tensor<i32>[32768usize](0i32)
  let mut step_d = tensor<i32>[32768usize](0i32)
  let mut step_i64 = tensor<i64>[32768usize](0i64)
  let mut step_u64 = tensor<u64>[32768usize](0u64)
  let mut step_flags = tensor<i32>[32768usize](0i32)
  let mut counts = tensor<usize>[16usize](0usize)

  let prc: i32 = parse_steps(
    mir_src,
    text_buf.as_flat_mut(),
    type_kind.as_flat_mut(), type_a.as_flat_mut(), type_b.as_flat_mut(), type_c.as_flat_mut(),
    step_kind.as_flat_mut(), step_dest.as_flat_mut(), step_type.as_flat_mut(),
    step_fn.as_flat_mut(), step_block.as_flat_mut(),
    step_a.as_flat_mut(), step_b.as_flat_mut(),
    step_c.as_flat_mut(), step_d.as_flat_mut(),
    step_i64.as_flat_mut(), step_u64.as_flat_mut(),
    step_flags.as_flat_mut(),
    counts.as_flat_mut()
  )
  if prc != ST_OK {
    return elf_err(out_err, steps_err_msg(prc), ELF_ERR_PARSE)
  }

  let step_cnt: usize = counts[4usize]
  let fn_total: usize = counts[2usize]
  if fn_total == 0usize {
    return elf_err(out_err, "MIR module has no functions", ELF_ERR_NO_FUNCTIONS)
  }
  if fn_total > MAX_FUNCS {
    return elf_err(out_err, "too many functions for elf-x64 writer", ELF_ERR_CAPACITY)
  }

  // Pass 1: collect struct layouts, function signatures, and step spans.
  let mut s_no = tensor<usize>[32usize](0usize)
  let mut s_nl = tensor<usize>[32usize](0usize)
  let mut s_fcnt = tensor<usize>[32usize](0usize)
  let mut s_cnt: usize = 0usize
  let mut f_sid = tensor<i32>[256usize](0i32)
  let mut f_no = tensor<usize>[256usize](0usize)
  let mut f_nl = tensor<usize>[256usize](0usize)
  let mut f_off = tensor<usize>[256usize](0usize)
  let mut f_cnt: usize = 0usize
  let mut cur_sid: i32 = -1i32

  let mut fn_sig_step = tensor<usize>[256usize](0usize)
  let mut fn_body_start = tensor<usize>[256usize](0usize)
  let mut fn_body_end = tensor<usize>[256usize](0usize)
  let mut fn_no = tensor<usize>[256usize](0usize)
  let mut fn_nl = tensor<usize>[256usize](0usize)
  let mut fn_ret = tensor<i32>[256usize](0i32)
  let mut fn_p_cnt = tensor<usize>[256usize](0usize)
  let mut fn_off = tensor<usize>[256usize](0usize)
  let mut fn_bad_sig = tensor<u8>[256usize](0u8)
  let mut fn_used = tensor<u8>[256usize](0u8)
  let mut main_idx: i32 = -1i32

  let mut pv_tmp: [i32; 16] = [0i32; 16]
  let mut pt_tmp: [i32; 16] = [0i32; 16]
  let mut ps_tmp: [i32; 16] = [-1i32; 16]
  let mut pc_tmp: [usize; 1] = [0usize; 1]
  let mut nm_tmp: [usize; 2] = [0usize; 2]
  let mut rt_tmp: [i32; 1] = [0i32; 1]

  let mut has_cli_abi: bool = false
  let mut ci_scan: usize = 0usize
  while ci_scan < step_cnt {
    if step_kind[ci_scan] == SK_CALL {
      let clo: usize = step_a[ci_scan] as usize
      let cle: usize = clo + (step_b[ci_scan] as usize)
      let mut cp_s: usize = clo
      while cp_s + 4usize < cle && !ef_starts_str(text_buf.as_flat(), cp_s, cle, "call ") { cp_s += 1usize }
      if cp_s + 5usize < cle {
        let cn0: usize = ef_skip_ws(text_buf.as_flat(), cp_s + 5usize, cle)
        let mut cn1: usize = cn0
        while cn1 < cle && ef_is_ident(text_buf[cn1]) { cn1 += 1usize }
        if ef_eq_str(text_buf.as_flat(), cn0, cn1, "cli_arg_count") ||
           ef_eq_str(text_buf.as_flat(), cn0, cn1, "write_stdout_bytes") ||
           ef_eq_str(text_buf.as_flat(), cn0, cn1, "write_stderr_bytes") {
          has_cli_abi = true
        }
      }
    }
    ci_scan += 1usize
  }
  let mut fn_cnt: usize = 0usize
  let mut in_fn: bool = false
  let mut in_skip_fn: bool = false
  let mut brace_depth: i32 = 0i32
  let mut si: usize = 0usize
  while si < step_cnt {
    let sk: i32 = step_kind[si]
    if sk == SK_MODULE_OPEN {
      brace_depth = 1i32
    } else if sk == SK_STRUCT_OPEN && brace_depth == 1i32 {
      if s_cnt >= MAX_STRUCTS { return elf_err(out_err, "too many structs for elf-x64 writer", ELF_ERR_CAPACITY) }
      let lo: usize = step_a[si] as usize
      let le: usize = lo + (step_b[si] as usize)
      let mut p: usize = ef_skip_ws(text_buf.as_flat(), lo, le)
      if ef_starts_str(text_buf.as_flat(), p, le, "struct ") { p = ef_skip_ws(text_buf.as_flat(), p + 7usize, le) }
      let ns: usize = p
      while p < le && ef_is_ident(text_buf[p]) { p += 1usize }
      s_no[s_cnt] = ns
      s_nl[s_cnt] = p - ns
      s_fcnt[s_cnt] = 0usize
      cur_sid = s_cnt as i32
      s_cnt += 1usize
      brace_depth = 2i32
    } else if sk == SK_STRUCT_FIELD && cur_sid >= 0i32 && brace_depth == 2i32 {
      if f_cnt >= MAX_FIELDS { return elf_err(out_err, "too many struct fields for elf-x64 writer", ELF_ERR_CAPACITY) }
      let lo: usize = step_a[si] as usize
      let le: usize = lo + (step_b[si] as usize)
      let mut p: usize = ef_skip_ws(text_buf.as_flat(), lo, le)
      let ns: usize = p
      while p < le && ef_is_ident(text_buf[p]) { p += 1usize }
      let csu: usize = cur_sid as usize
      f_sid[f_cnt] = cur_sid
      f_no[f_cnt] = ns
      f_nl[f_cnt] = p - ns
      f_off[f_cnt] = s_fcnt[csu] * 8usize
      s_fcnt[csu] = s_fcnt[csu] + 1usize
      f_cnt += 1usize
    } else if sk == SK_EXTERN_FN {
      return elf_err(out_err, "extern fn not supported by static zero-import elf-x64 writer", ELF_ERR_UNSUPPORTED_OP)
    } else if sk == SK_FN_SIG && brace_depth == 1i32 {
      let lo: usize = step_a[si] as usize
      let le: usize = lo + (step_b[si] as usize)
      let sig_end: usize = ef_strip_note(text_buf.as_flat(), lo, le)
      let mut ar_sk: usize = lo
      while ar_sk + 1usize < sig_end && !(text_buf[ar_sk] == 45u8 && text_buf[ar_sk + 1usize] == 62u8) { ar_sk += 1usize }
      let mut fn_sk0: usize = ef_skip_ws(text_buf.as_flat(), lo, sig_end)
      if ef_starts_str(text_buf.as_flat(), fn_sk0, sig_end, "fn ") { fn_sk0 = ef_skip_ws(text_buf.as_flat(), fn_sk0 + 3usize, sig_end) }
      if ef_starts_str(text_buf.as_flat(), fn_sk0, sig_end, "__phase_std_") ||
         (ar_sk + 1usize < sig_end && ef_starts_str(text_buf.as_flat(), ef_skip_ws(text_buf.as_flat(), ar_sk + 2usize, sig_end), sig_end, "tensor<")) {
        in_skip_fn = true
        si += 1usize
        continue
      }
      let hrc: i32 = parse_fn_header(
        text_buf.as_flat(), lo, sig_end,
        s_no.as_flat(), s_nl.as_flat(), s_cnt,
        &mut nm_tmp, &mut pv_tmp, &mut pt_tmp, &mut ps_tmp, &mut pc_tmp, &mut rt_tmp, has_cli_abi
      )
      if hrc == -2i32 { return elf_err(out_err, "elf-x64 writer supports up to 16 params per fn", ELF_ERR_UNSUPPORTED_OP) }
      if hrc < 0i32 && hrc != -3i32 { return elf_err(out_err, "invalid function header in MIR", ELF_ERR_SYNTAX) }
      if hrc == -3i32 {
        // Fail closed immediately unless the unsupported signature is a tensor<...> auto-prelude helper
        // (which reachability will skip if uncalled, and still reject with -6 if called).
        let mut has_tensor: bool = false
        let mut ti: usize = lo
        while ti + 7usize <= sig_end {
          if ef_starts_str(text_buf.as_flat(), ti, sig_end, "tensor<") {
            has_tensor = true
            break
          }
          ti += 1usize
        }
        if !has_tensor {
          return elf_err(out_err, "unsupported param or return type for elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
        }
        // Still extract function name so reachability can skip unused auto-prelude helpers.
        let mut p_n: usize = ef_skip_ws(text_buf.as_flat(), lo, sig_end)
        if ef_starts_str(text_buf.as_flat(), p_n, sig_end, "fn") { p_n = ef_skip_ws(text_buf.as_flat(), p_n + 2usize, sig_end) }
        let ns_bad: usize = p_n
        while p_n < sig_end && ef_is_ident(text_buf[p_n]) { p_n += 1usize }
        nm_tmp[0usize] = ns_bad
        nm_tmp[1usize] = p_n - ns_bad
        rt_tmp[0usize] = -1i32
        pc_tmp[0usize] = 0usize
        fn_bad_sig[fn_cnt] = 1u8
      } else {
        fn_bad_sig[fn_cnt] = 0u8
      }
      fn_sig_step[fn_cnt] = si
      fn_no[fn_cnt] = nm_tmp[0usize]
      fn_nl[fn_cnt] = nm_tmp[1usize]
      fn_ret[fn_cnt] = rt_tmp[0usize]
      fn_p_cnt[fn_cnt] = pc_tmp[0usize]
      if ef_eq_str(text_buf.as_flat(), fn_no[fn_cnt], fn_no[fn_cnt] + fn_nl[fn_cnt], "main") {
        main_idx = fn_cnt as i32
      }
      in_fn = true
    } else if sk == SK_FN_OPEN && in_skip_fn && brace_depth == 1i32 {
      brace_depth = 2i32
    } else if sk == SK_FN_OPEN && in_fn && brace_depth == 1i32 {
      brace_depth = 2i32
      fn_body_start[fn_cnt] = si + 1usize
    } else if sk == SK_CLOSE_BRACE {
      if brace_depth == 2i32 && cur_sid >= 0i32 {
        cur_sid = -1i32
      } else if brace_depth == 2i32 && in_skip_fn {
        in_skip_fn = false
      } else if brace_depth == 2i32 && in_fn {
        fn_body_end[fn_cnt] = si
        fn_cnt += 1usize
        in_fn = false
      }
      if brace_depth > 0i32 { brace_depth -= 1i32 }
    }
    si += 1usize
  }

  if fn_cnt == 0usize {
    return elf_err(out_err, "MIR module has no complete functions", ELF_ERR_NO_FUNCTIONS)
  }
  if main_idx < 0i32 {
    return elf_err(out_err, "MIR module has no fn main", ELF_ERR_NO_MAIN)
  }

  // Pass 1b: mark functions reachable from main so unused auto-prelude helpers
  // are neither rejected nor emitted into the ELF64 binary.
  fn_used[main_idx as usize] = 1u8
  let mut r_changed: bool = true
  while r_changed {
    r_changed = false
    let mut rfi: usize = 0usize
    while rfi < fn_cnt {
      if fn_used[rfi] != 0u8 {
        let mut rsi: usize = fn_body_start[rfi]
        let rse: usize = fn_body_end[rfi]
        while rsi < rse {
          if step_kind[rsi] == SK_CALL {
            let rlo: usize = step_a[rsi] as usize
            let rle: usize = rlo + (step_b[rsi] as usize)
            let rts: usize = ef_skip_ws(text_buf.as_flat(), rlo, rle)
            let rceq: usize = ef_find_rhs(text_buf.as_flat(), rts, rle)
            let rcs_in: usize = if rceq < rle { rceq } else { rts }
            if ef_starts_str(text_buf.as_flat(), rcs_in, rle, "call") {
              let rcs: usize = ef_skip_ws(text_buf.as_flat(), rcs_in + 4usize, rle)
              let mut rce: usize = rcs
              while rce < rle && ef_is_ident(text_buf[rce]) { rce += 1usize }
              if rce > rcs {
                let rtfi: i32 = find_fn_idx(text_buf.as_flat(), fn_no.as_flat(), fn_nl.as_flat(), fn_cnt, text_buf.as_flat(), rcs, rce - rcs)
                if rtfi >= 0i32 && fn_used[rtfi as usize] == 0u8 {
                  fn_used[rtfi as usize] = 1u8
                  r_changed = true
                }
              }
            }
          } else if step_kind[rsi] == SK_PAR_FOR {
            let rlo: usize = step_a[rsi] as usize
            let rle: usize = rlo + (step_b[rsi] as usize)
            let rme: usize = ef_strip_note(text_buf.as_flat(), rlo, rle)
            let mut rp: usize = ef_skip_ws(text_buf.as_flat(), rlo, rme)
            if ef_starts_str(text_buf.as_flat(), rp, rme, "par_for") { rp = ef_skip_ws(text_buf.as_flat(), rp + 7usize, rme) }
            let mut rv_tmp: [i32; 1] = [0i32; 1]
            let rp1: usize = ef_parse_vreg(text_buf.as_flat(), rp, rme, &mut rv_tmp)
            if rp1 <= rme {
              let mut rp2: usize = ef_skip_ws(text_buf.as_flat(), rp1, rme)
              if rp2 + 2usize <= rme && text_buf[rp2] == 46u8 && text_buf[rp2 + 1usize] == 46u8 { rp2 += 2usize }
              let rp3: usize = ef_parse_vreg(text_buf.as_flat(), rp2, rme, &mut rv_tmp)
              if rp3 <= rme {
                let rcs: usize = ef_skip_ws(text_buf.as_flat(), rp3, rme)
                let mut rce: usize = rcs
                while rce < rme && ef_is_ident(text_buf[rce]) { rce += 1usize }
                if rce > rcs {
                  let rtfi: i32 = find_fn_idx(text_buf.as_flat(), fn_no.as_flat(), fn_nl.as_flat(), fn_cnt, text_buf.as_flat(), rcs, rce - rcs)
                  if rtfi >= 0i32 && fn_used[rtfi as usize] == 0u8 {
                    fn_used[rtfi as usize] = 1u8
                    r_changed = true
                  }
                }
              }
            }
          }
          rsi += 1usize
        }
      }
      rfi += 1usize
    }
  }
  let mut bfi: usize = 0usize
  while bfi < fn_cnt {
    if fn_used[bfi] != 0u8 && fn_bad_sig[bfi] != 0u8 {
      return elf_err(out_err, "unsupported param or return type for elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
    }
    bfi += 1usize
  }

  // Code + rodata + fixup buffers.
  let mut code = tensor<u8>[524288usize](0u8)
  let mut cpos: [usize; 1] = [0usize]
  let mut ro = tensor<u8>[131072usize](0u8)
  let mut rpos: [usize; 1] = [0usize]
  let mut fix_off = tensor<usize>[8192usize](0usize)
  let mut fix_kind = tensor<i32>[8192usize](0i32)
  let mut fix_tgt = tensor<i32>[8192usize](0i32)
  let mut fix_cnt: [usize; 1] = [0usize]
  let mut uses_bss: bool = false
  let mut rt_offs = tensor<usize>[RT_COUNT](0usize)

  // Emit `_start` at code offset 0 (vaddr 0x400078):
  //   xor rbp, rbp; mov r15, rsp; call main; mov edi, eax; mov eax, 231; syscall
  let mut ok: bool =
    em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xedu8) &&
    em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe7u8) &&
    em_call_fix(code.as_flat_mut(), &mut cpos, FIX_FN, main_idx, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
    em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc7u8) &&
    em_u8(code.as_flat_mut(), &mut cpos, 0xb8u8) && em_u32(code.as_flat_mut(), &mut cpos, 231u32) &&
    em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x05u8)
  if !ok { return elf_err(out_err, "code buffer overflow in _start", ELF_ERR_OUT_FULL) }

  if !emit_rt_helpers(
    code.as_flat_mut(), &mut cpos, rt_offs.as_flat_mut(),
    ro.as_flat_mut(), &mut rpos,
    fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt
  ) {
    return elf_err(out_err, "code/rodata overflow in runtime helpers", ELF_ERR_OUT_FULL)
  }

  // Per-function scratch tables.
  let mut var_id = tensor<i32>[2048usize](0i32)
  let mut var_ty = tensor<i32>[2048usize](0i32)
  let mut var_slot = tensor<usize>[2048usize](0usize)
  let mut var_is_slot = tensor<u8>[2048usize](0u8)
  let mut var_str_lit_off = tensor<i32>[2048usize](0i32)
  let mut var_str_lit_len = tensor<usize>[2048usize](0usize)
  let mut var_is_str_lit = tensor<u8>[2048usize](0u8)
  let mut var_struct_id = tensor<i32>[2048usize](-1i32)
  let mut var_agg_kind = tensor<u8>[2048usize](0u8)
  let mut var_agg_len = tensor<usize>[2048usize](0usize)
  let mut bb_num = tensor<i32>[1024usize](0i32)
  let mut bb_step_s = tensor<usize>[1024usize](0usize)
  let mut bb_step_e = tensor<usize>[1024usize](0usize)
  let mut bb_off = tensor<usize>[1024usize](0usize)
  let mut phi_to = tensor<i32>[4096usize](0i32)
  let mut phi_dst = tensor<usize>[4096usize](0usize)
  let mut phi_from = tensor<i32>[4096usize](0i32)
  let mut phi_src = tensor<usize>[4096usize](0usize)

  let mut vid_a: [i32; 1] = [0i32; 1]
  let mut vid_b: [i32; 1] = [0i32; 1]
  let mut vid_c: [i32; 1] = [0i32; 1]
  let mut bb_t1: [i32; 1] = [0i32; 1]
  let mut bb_t2: [i32; 1] = [0i32; 1]

  // Pass 2: emit every function body.
  let mut fi: usize = 0usize
  while fi < fn_cnt {
    if fn_used[fi] == 0u8 {
      fn_off[fi] = 0usize
      fi += 1usize
      continue
    }
    fn_off[fi] = cpos[0usize]
    let sig_si: usize = fn_sig_step[fi]
    let sig_lo: usize = step_a[sig_si] as usize
    let sig_le: usize = sig_lo + (step_b[sig_si] as usize)
    let sig_end: usize = ef_strip_note(text_buf.as_flat(), sig_lo, sig_le)
    let _prc: i32 = parse_fn_header(
      text_buf.as_flat(), sig_lo, sig_end,
      s_no.as_flat(), s_nl.as_flat(), s_cnt,
      &mut nm_tmp, &mut pv_tmp, &mut pt_tmp, &mut ps_tmp, &mut pc_tmp, &mut rt_tmp, has_cli_abi
    )

    let bs: usize = fn_body_start[fi]
    let be: usize = fn_body_end[fi]

    // Collect basic blocks inside this function.
    let mut bb_cnt: usize = 0usize
    let mut s: usize = bs
    while s < be {
      if step_kind[s] == SK_BLOCK_HDR {
        if bb_cnt >= EMAX_BBS { return elf_err(out_err, "too many basic blocks", ELF_ERR_CAPACITY) }
        let lo: usize = step_a[s] as usize
        let le: usize = lo + (step_b[s] as usize)
        let bres: usize = ef_parse_bb_num(text_buf.as_flat(), lo, le, &mut bb_t1)
        if bres > le { return elf_err(out_err, "invalid basic block header", ELF_ERR_SYNTAX) }
        if bb_cnt > 0usize {
          bb_step_e[bb_cnt - 1usize] = s
        }
        bb_num[bb_cnt] = bb_t1[0usize]
        bb_step_s[bb_cnt] = s + 1usize
        bb_step_e[bb_cnt] = be
        bb_off[bb_cnt] = 0usize
        bb_cnt += 1usize
      }
      s += 1usize
    }
    if bb_cnt == 0usize {
      return elf_err(out_err, "function has no basic blocks", ELF_ERR_SYNTAX)
    }

    // Assign frame slots for params + locals (str occupies 2 consecutive 8-byte slots: ptr, len).
    let mut var_cnt: usize = 0usize
    let mut next_slot: usize = 0usize
    let mut pi: usize = 0usize
    while pi < pc_tmp[0usize] {
      if var_cnt >= EMAX_VARS { return elf_err(out_err, "too many locals", ELF_ERR_CAPACITY) }
      var_id[var_cnt] = pv_tmp[pi]
      var_ty[var_cnt] = pt_tmp[pi]
      var_slot[var_cnt] = next_slot
      var_is_slot[var_cnt] = 0u8
      var_is_str_lit[var_cnt] = 0u8
      var_struct_id[var_cnt] = if ps_tmp[pi] >= 0i32 { ps_tmp[pi] } else { -1i32 }
      var_agg_kind[var_cnt] = if ps_tmp[pi] >= 0i32 { AGG_STRUCT } else if ps_tmp[pi] == -2i32 { AGG_SLICE } else { AGG_NONE }
      var_agg_len[var_cnt] = 0usize
      next_slot += if pt_tmp[pi] == ET_STR { 2usize } else { 1usize }
      var_cnt += 1usize
      pi += 1usize
    }

    let mut bi: usize = 0usize
    while bi < bb_cnt {
      s = bb_step_s[bi]
      let se: usize = bb_step_e[bi]
      while s < se {
        let sk: i32 = step_kind[s]
        let dest: i32 = step_dest[s]
        if dest >= 0i32 && sk != SK_STORE && sk != SK_GOTO && sk != SK_BRANCH && sk != SK_RETURN && sk != SK_TRAP && sk != SK_UNREACHABLE && sk != SK_ASSERT && sk != SK_DROP && sk != SK_MARK && sk != SK_ASSUME_FACT && sk != SK_BLANK {
          let lo: usize = step_a[s] as usize
          let le: usize = lo + (step_b[s] as usize)
          let main_end: usize = ef_strip_note(text_buf.as_flat(), lo, le)
          let rhs: usize = ef_find_rhs(text_buf.as_flat(), lo, main_end)
          if find_var_slot(var_id.as_flat(), var_cnt, dest) >= 0i32 {
            return elf_err(out_err, "duplicate SSA register", ELF_ERR_SYNTAX)
          }
          if var_cnt >= EMAX_VARS { return elf_err(out_err, "too many locals", ELF_ERR_CAPACITY) }
          if sk == SK_SLOT_ALLOC {
            let sty: i32 = ef_parse_type(text_buf.as_flat(), rhs + 10usize, main_end)
            if sty <= 0i32 {
              return elf_err(out_err, "unsupported slot_alloc type for elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            var_id[var_cnt] = dest
            var_ty[var_cnt] = sty
            var_slot[var_cnt] = next_slot
            var_is_slot[var_cnt] = 1u8
            var_is_str_lit[var_cnt] = 0u8
            let st_s: usize = ef_skip_ws(text_buf.as_flat(), rhs + 10usize, main_end)
            let slot_is_slice: bool = ef_starts_str(text_buf.as_flat(), st_s, main_end, "&[") || ef_starts_str(text_buf.as_flat(), st_s, main_end, "&mut [")
            var_struct_id[var_cnt] = -1i32
            var_agg_kind[var_cnt] = if slot_is_slice { AGG_SLICE } else { AGG_NONE }
            var_agg_len[var_cnt] = 0usize
            next_slot += if sty == ET_STR { 2usize } else { 1usize }
            var_cnt += 1usize
          } else {
            let tidx: usize = step_type[s] as usize
            let ty: i32 = ef_map_step_type(type_kind[tidx], type_a[tidx])
            if ty < 0i32 {
              return elf_err(out_err, "unsupported local type for elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            if ty != ET_UNIT {
              var_id[var_cnt] = dest
              var_ty[var_cnt] = ty
              var_slot[var_cnt] = next_slot
              var_is_slot[var_cnt] = 0u8
              var_is_str_lit[var_cnt] = 0u8
              var_struct_id[var_cnt] = -1i32
              var_agg_kind[var_cnt] = if type_kind[tidx] == TY_SLICE || type_kind[tidx] == TY_MUT_SLICE { AGG_SLICE } else { AGG_NONE }
              var_agg_len[var_cnt] = 0usize
              next_slot += if ty == ET_STR { 2usize } else { 1usize }
              var_cnt += 1usize
            }
          }
        }
        s += 1usize
      }
      bi += 1usize
    }

    // Reserve 32 scratch slots for simultaneous PHI edge copies, plus inline aggregate arena.
    let scratch_slot: usize = next_slot
    let total_slots: usize = next_slot + 32usize
    let mut agg_bytes_need: usize = 0usize
    let mut abi: usize = 0usize
    while abi < bb_cnt {
      let mut as_i: usize = bb_step_s[abi]
      let as_e: usize = bb_step_e[abi]
      while as_i < as_e {
        if step_kind[as_i] == SK_SLICE_VIEW || step_kind[as_i] == SK_INTRINSIC || step_kind[as_i] == SK_REGION_ALLOC || step_kind[as_i] == SK_PAR_FOR {
          agg_bytes_need += 16usize
        } else if ef_starts_str(text_buf.as_flat(), ef_skip_ws(text_buf.as_flat(), ef_find_rhs(text_buf.as_flat(), step_a[as_i] as usize, ef_strip_note(text_buf.as_flat(), step_a[as_i] as usize, (step_a[as_i] as usize) + (step_b[as_i] as usize))), ef_strip_note(text_buf.as_flat(), step_a[as_i] as usize, (step_a[as_i] as usize) + (step_b[as_i] as usize))), ef_strip_note(text_buf.as_flat(), step_a[as_i] as usize, (step_a[as_i] as usize) + (step_b[as_i] as usize)), "intrinsic \"subslice\"") {
          agg_bytes_need += 16usize
        } else if step_kind[as_i] == SK_MAKE_AGG {
          let alo: usize = step_a[as_i] as usize
          let ale: usize = alo + (step_b[as_i] as usize)
          let ame: usize = ef_strip_note(text_buf.as_flat(), alo, ale)
          let mut ap: usize = ef_skip_ws(text_buf.as_flat(), ef_find_rhs(text_buf.as_flat(), alo, ame), ame)
          if ef_starts_str(text_buf.as_flat(), ap, ame, "make_agg") { ap = ef_skip_ws(text_buf.as_flat(), ap + 8usize, ame) }
          while ap < ame && text_buf[ap] != 40u8 { ap += 1usize }
          let mut acnt_a: usize = 0usize
          while ap < ame && text_buf[ap] != 41u8 {
            if text_buf[ap] == 37u8 { acnt_a += 1usize }
            ap += 1usize
          }
          agg_bytes_need += acnt_a * 8usize
        }
        as_i += 1usize
      }
      abi += 1usize
    }
    let mut agg_cur_bytes: usize = total_slots * 8usize
    let mut frame_bytes: usize = total_slots * 8usize + agg_bytes_need
    if (frame_bytes & 15usize) != 0usize { frame_bytes += (16usize - (frame_bytes & 15usize)) }

    // Collect all PHI edges in this function.
    let mut phi_cnt: usize = 0usize
    bi = 0usize
    while bi < bb_cnt {
      s = bb_step_s[bi]
      let se: usize = bb_step_e[bi]
      while s < se {
        if step_kind[s] == SK_PHI {
          let dest: i32 = step_dest[s]
          let dsi: i32 = find_var_slot(var_id.as_flat(), var_cnt, dest)
          if dsi < 0i32 { return elf_err(out_err, "unknown phi dest", ELF_ERR_UNKNOWN_VAR) }
          let lo: usize = step_a[s] as usize
          let le: usize = lo + (step_b[s] as usize)
          let main_end: usize = ef_strip_note(text_buf.as_flat(), lo, le)
          let mut p: usize = ef_find_rhs(text_buf.as_flat(), lo, main_end)
          while p < main_end && text_buf[p] != 91u8 { p += 1usize }
          if p >= main_end { return elf_err(out_err, "expected '[' in phi", ELF_ERR_SYNTAX) }
          p += 1usize
          while p < main_end && text_buf[p] != 93u8 {
            p = ef_skip_ws(text_buf.as_flat(), p, main_end)
            if p < main_end && text_buf[p] == 93u8 { break }
            let p1: usize = ef_parse_bb_num(text_buf.as_flat(), p, main_end, &mut bb_t1)
            if p1 > main_end { return elf_err(out_err, "invalid phi predecessor block", ELF_ERR_SYNTAX) }
            let p2: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
            if p2 >= main_end || text_buf[p2] != 58u8 { return elf_err(out_err, "expected ':' in phi", ELF_ERR_SYNTAX) }
            let p3: usize = ef_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_a)
            if p3 > main_end { return elf_err(out_err, "invalid phi source register", ELF_ERR_SYNTAX) }
            let from_bi: i32 = find_bb_idx(bb_num.as_flat(), bb_cnt, bb_t1[0usize])
            let ssi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if from_bi < 0i32 || ssi < 0i32 { return elf_err(out_err, "unknown phi edge block or var", ELF_ERR_UNKNOWN_VAR) }
            if phi_cnt >= EMAX_PHI_EDGES { return elf_err(out_err, "too many phi edges", ELF_ERR_CAPACITY) }
            phi_to[phi_cnt] = bi as i32
            phi_dst[phi_cnt] = var_slot[dsi as usize]
            phi_from[phi_cnt] = from_bi
            phi_src[phi_cnt] = var_slot[ssi as usize]
            phi_cnt += 1usize
            if var_ty[dsi as usize] == ET_STR {
              if phi_cnt >= EMAX_PHI_EDGES { return elf_err(out_err, "too many phi edges", ELF_ERR_CAPACITY) }
              phi_to[phi_cnt] = bi as i32
              phi_dst[phi_cnt] = var_slot[dsi as usize] + 1usize
              phi_from[phi_cnt] = from_bi
              phi_src[phi_cnt] = var_slot[ssi as usize] + 1usize
              phi_cnt += 1usize
            }
            p = ef_skip_ws(text_buf.as_flat(), p3, main_end)
            if p < main_end && text_buf[p] == 44u8 { p += 1usize }
          }
        }
        s += 1usize
      }
      bi += 1usize
    }

    // Emit function prologue & spill incoming SysV register args into their frame slots.
    ok = em_u8(code.as_flat_mut(), &mut cpos, 0x55u8) &&
         em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe5u8) &&
         em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x81u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) &&
         em_u32(code.as_flat_mut(), &mut cpos, frame_bytes as u32)
    if !ok { return elf_err(out_err, "code buffer overflow in prologue", ELF_ERR_OUT_FULL) }

    pi = 0usize
    let mut preg_i: usize = 0usize
    while pi < pc_tmp[0usize] {
      if pt_tmp[pi] == ET_STR && preg_i + 1usize < 6usize {
        if !em_store_slot_reg(code.as_flat_mut(), &mut cpos, var_slot[pi], ef_arg_reg(preg_i)) ||
           !em_store_slot_reg(code.as_flat_mut(), &mut cpos, var_slot[pi] + 1usize, ef_arg_reg(preg_i + 1usize)) {
          return elf_err(out_err, "code buffer overflow spilling str param", ELF_ERR_OUT_FULL)
        }
        preg_i += 2usize
      } else if preg_i < 6usize {
        let areg: u8 = ef_arg_reg(preg_i)
        if !em_store_slot_reg(code.as_flat_mut(), &mut cpos, var_slot[pi], areg) {
          return elf_err(out_err, "code buffer overflow spilling param", ELF_ERR_OUT_FULL)
        }
        preg_i += 1usize
      } else {
        let disp: u32 = (16usize + (pi - 6usize) * 8usize) as u32
        let ok_sp: bool = em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) &&
                          em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) &&
                          em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) &&
                          em_u32(code.as_flat_mut(), &mut cpos, disp) &&
                          em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[pi])
        if !ok_sp {
          return elf_err(out_err, "code buffer overflow spilling stack param", ELF_ERR_OUT_FULL)
        }
      }
      pi += 1usize
    }

    let bb_fix_start: usize = fix_cnt[0usize]

    // Emit basic blocks.
    bi = 0usize
    while bi < bb_cnt {
      bb_off[bi] = cpos[0usize]
      s = bb_step_s[bi]
      let se: usize = bb_step_e[bi]
      while s < se {
        let sk: i32 = step_kind[s]
        let dest: i32 = step_dest[s]
        let dsi: i32 = if dest >= 0i32 { find_var_slot(var_id.as_flat(), var_cnt, dest) } else { -1i32 }
        let lo: usize = step_a[s] as usize
        let le: usize = lo + (step_b[s] as usize)
        let main_end: usize = ef_strip_note(text_buf.as_flat(), lo, le)
        let ts: usize = ef_skip_ws(text_buf.as_flat(), lo, main_end)
        let rhs: usize = ef_find_rhs(text_buf.as_flat(), lo, main_end)

        if sk == SK_PHI || sk == SK_SLOT_ALLOC || sk == SK_CONST_UNIT || sk == SK_DROP || sk == SK_MARK || sk == SK_ASSUME_FACT || sk == SK_BLANK {
          // No machine code needed.
        } else if sk == SK_CONST_INT {
          if dsi >= 0i32 {
            let dslot: usize = var_slot[dsi as usize]
            ok = em_movabs_rax(code.as_flat_mut(), &mut cpos, step_i64[s] as u64) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, dslot)
            if !ok { return elf_err(out_err, "code buffer overflow in const int", ELF_ERR_OUT_FULL) }
          }
        } else if sk == SK_CONST_UINT {
          if dsi >= 0i32 {
            let dslot: usize = var_slot[dsi as usize]
            ok = em_movabs_rax(code.as_flat_mut(), &mut cpos, step_u64[s]) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, dslot)
            if !ok { return elf_err(out_err, "code buffer overflow in const uint", ELF_ERR_OUT_FULL) }
          }
        } else if sk == SK_CONST_FLOAT {
          if dsi >= 0i32 {
            let dslot: usize = var_slot[dsi as usize]
            let fbits: u64 = ef_parse_f64_bits(text_buf.as_flat(), rhs, main_end)
            ok = em_movabs_rax(code.as_flat_mut(), &mut cpos, fbits) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, dslot)
            if !ok { return elf_err(out_err, "code buffer overflow in const float", ELF_ERR_OUT_FULL) }
          }
        } else if sk == SK_CONST_BOOL {
          if dsi >= 0i32 {
            let dslot: usize = var_slot[dsi as usize]
            let bv: u64 = if ef_starts_str(text_buf.as_flat(), rhs, main_end, "const true") { 1u64 } else { 0u64 }
            ok = em_movabs_rax(code.as_flat_mut(), &mut cpos, bv) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, dslot)
            if !ok { return elf_err(out_err, "code buffer overflow in const bool", ELF_ERR_OUT_FULL) }
          }
        } else if sk == SK_CONST_CHAR {
          if dsi >= 0i32 {
            let dslot: usize = var_slot[dsi as usize]
            let cv: i64 = ef_decode_char_lit(text_buf.as_flat(), rhs + 11usize, main_end)
            if cv < 0i64 { return elf_err(out_err, "invalid const char", ELF_ERR_SYNTAX) }
            ok = em_movabs_rax(code.as_flat_mut(), &mut cpos, cv as u64) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, dslot)
            if !ok { return elf_err(out_err, "code buffer overflow in const char", ELF_ERR_OUT_FULL) }
          }
        } else if sk == SK_CONST_STR {
          if dsi >= 0i32 {
            let dslot: usize = var_slot[dsi as usize]
            let ro_off: usize = rpos[0usize]
            let slen_i: i64 = ef_decode_str_lit(text_buf.as_flat(), rhs + 10usize, main_end, ro.as_flat_mut(), ro_off)
            if slen_i < 0i64 { return elf_err(out_err, "invalid const str", ELF_ERR_SYNTAX) }
            let slen: usize = slen_i as usize
            rpos[0usize] = ro_off + slen
            var_str_lit_off[dsi as usize] = ro_off as i32
            var_str_lit_len[dsi as usize] = slen
            var_is_str_lit[dsi as usize] = 1u8
            ok = em_movabs_reg_ro(code.as_flat_mut(), &mut cpos, 0u8, ro_off as i32, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, dslot) &&
                 em_movabs_rax(code.as_flat_mut(), &mut cpos, slen as u64) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, dslot + 1usize)
            if !ok { return elf_err(out_err, "code buffer overflow in const str", ELF_ERR_OUT_FULL) }
          }
        } else if sk == SK_COPY || sk == SK_LOAD {
          if dsi >= 0i32 {
            let np: usize = ef_parse_vreg(text_buf.as_flat(), rhs + 4usize, main_end, &mut vid_a)
            if np > main_end { return elf_err(out_err, "invalid copy/load operand", ELF_ERR_SYNTAX) }
            let ssi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if ssi < 0i32 { return elf_err(out_err, "unknown copy/load var", ELF_ERR_UNKNOWN_VAR) }
            if var_ty[dsi as usize] == ET_STR {
              if sk == SK_COPY && var_is_str_lit[ssi as usize] == 1u8 {
                var_is_str_lit[dsi as usize] = 1u8
                var_str_lit_off[dsi as usize] = var_str_lit_off[ssi as usize]
                var_str_lit_len[dsi as usize] = var_str_lit_len[ssi as usize]
              }
              ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[ssi as usize]) &&
                   em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) &&
                   em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[ssi as usize] + 1usize) &&
                   em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize] + 1usize)
            } else {
              ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[ssi as usize]) &&
                   em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize])
            }
            if var_agg_kind[ssi as usize] != AGG_NONE {
              var_agg_kind[dsi as usize] = var_agg_kind[ssi as usize]
              var_struct_id[dsi as usize] = var_struct_id[ssi as usize]
              var_agg_len[dsi as usize] = var_agg_len[ssi as usize]
            }
            if !ok { return elf_err(out_err, "code buffer overflow in copy/load", ELF_ERR_OUT_FULL) }
          }
        } else if sk == SK_STORE {
          let p1: usize = ef_parse_vreg(text_buf.as_flat(), ts + 5usize, main_end, &mut vid_a)
          if p1 > main_end { return elf_err(out_err, "invalid store target", ELF_ERR_SYNTAX) }
          let p2: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return elf_err(out_err, "expected ',' in store", ELF_ERR_SYNTAX) }
          let p3: usize = ef_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          if p3 > main_end { return elf_err(out_err, "invalid store value", ELF_ERR_SYNTAX) }
          let tsi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let vsi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          if tsi < 0i32 || vsi < 0i32 { return elf_err(out_err, "unknown store var", ELF_ERR_UNKNOWN_VAR) }
          if var_is_slot[tsi as usize] != 1u8 { return elf_err(out_err, "store target is not a slot_alloc", ELF_ERR_SYNTAX) }
          if var_ty[tsi as usize] == ET_STR {
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[vsi as usize]) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[tsi as usize]) &&
                 em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[vsi as usize] + 1usize) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[tsi as usize] + 1usize)
          } else {
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[vsi as usize]) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[tsi as usize])
          }
          if var_agg_kind[vsi as usize] != AGG_NONE {
            var_agg_kind[tsi as usize] = var_agg_kind[vsi as usize]
            var_struct_id[tsi as usize] = var_struct_id[vsi as usize]
            var_agg_len[tsi as usize] = var_agg_len[vsi as usize]
          }
          if !ok { return elf_err(out_err, "code buffer overflow in store", ELF_ERR_OUT_FULL) }
        } else if sk == SK_BINOP {
          if dsi < 0i32 { return elf_err(out_err, "binop missing dest", ELF_ERR_SYNTAX) }
          let ops: usize = ef_skip_ws(text_buf.as_flat(), rhs + 5usize, main_end)
          let mut ope: usize = ops
          while ope < main_end && !ef_is_ws(text_buf[ope]) { ope += 1usize }
          let p1: usize = ef_parse_vreg(text_buf.as_flat(), ope, main_end, &mut vid_a)
          if p1 > main_end { return elf_err(out_err, "invalid binop lhs", ELF_ERR_SYNTAX) }
          let p2: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return elf_err(out_err, "expected ',' in binop", ELF_ERR_SYNTAX) }
          let p3: usize = ef_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          if p3 > main_end { return elf_err(out_err, "invalid binop rhs", ELF_ERR_SYNTAX) }
          let lsi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let rsi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          if lsi < 0i32 || rsi < 0i32 { return elf_err(out_err, "unknown binop var", ELF_ERR_UNKNOWN_VAR) }
          let is_u: bool = ef_is_unsigned(var_ty[lsi as usize])
          let is_f: bool = var_ty[lsi as usize] == ET_F64
          ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[lsi as usize]) &&
               em_load_rcx_slot(code.as_flat_mut(), &mut cpos, var_slot[rsi as usize])
          if is_f {
            // movq xmm0, rax; movq xmm1, rcx
            ok = ok &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x6eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x6eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc9u8)
            if ef_eq_str(text_buf.as_flat(), ops, ope, "add") {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0xf2u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x58u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
                   em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x7eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            } else if ef_eq_str(text_buf.as_flat(), ops, ope, "sub") {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0xf2u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x5cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
                   em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x7eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            } else if ef_eq_str(text_buf.as_flat(), ops, ope, "mul") {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0xf2u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x59u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
                   em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x7eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            } else if ef_eq_str(text_buf.as_flat(), ops, ope, "div") {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0xf2u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x5eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
                   em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x7eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            } else if ef_eq_str(text_buf.as_flat(), ops, ope, "eq") || ef_eq_str(text_buf.as_flat(), ops, ope, "ne") ||
                      ef_eq_str(text_buf.as_flat(), ops, ope, "lt") || ef_eq_str(text_buf.as_flat(), ops, ope, "le") ||
                      ef_eq_str(text_buf.as_flat(), ops, ope, "gt") || ef_eq_str(text_buf.as_flat(), ops, ope, "ge") {
              // ucomisd xmm0, xmm1 (or reversed for lt/le so NaN -> false cleanly)
              let is_rev: bool = ef_eq_str(text_buf.as_flat(), ops, ope, "lt") || ef_eq_str(text_buf.as_flat(), ops, ope, "le")
              if is_rev {
                ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x2eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
              } else {
                ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x2eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8)
              }
              if ef_eq_str(text_buf.as_flat(), ops, ope, "eq") {
                ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x94u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
                     em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x9bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
                     em_u8(code.as_flat_mut(), &mut cpos, 0x20u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
              } else if ef_eq_str(text_buf.as_flat(), ops, ope, "ne") {
                ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x95u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
                     em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x9au8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
                     em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
              } else {
                let cc_f: u8 = if ef_eq_str(text_buf.as_flat(), ops, ope, "gt") || ef_eq_str(text_buf.as_flat(), ops, ope, "lt") { 0x97u8 } else { 0x93u8 }
                ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, cc_f) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
              }
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xb6u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            } else {
              return elf_err(out_err, "unsupported float binop for elf-x64 writer", ELF_ERR_UNSUPPORTED_OP)
            }
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "add") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x01u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "sub") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x29u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "mul") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xafu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8)
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "div") || ef_eq_str(text_buf.as_flat(), ops, ope, "rem") || ef_eq_str(text_buf.as_flat(), ops, ope, "mod") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc9u8)
            let jnz_ok_at: usize = cpos[0usize]
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x75u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TRAP, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            code[jnz_ok_at + 1usize] = ((cpos[0usize] - (jnz_ok_at + 2usize)) & 255usize) as u8
            if is_u {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd2u8) &&
                   em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf7u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf1u8)
            } else {
              // Guard signed i64::MIN / -1 so x86-64 idiv never raises SIGFPE (-8).
              let is_rem_op: bool = ef_eq_str(text_buf.as_flat(), ops, ope, "rem") || ef_eq_str(text_buf.as_flat(), ops, ope, "mod")
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xffu8)
              let jne_div1_at: usize = cpos[0usize]
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x75u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8)
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xbau8) && em_u64(code.as_flat_mut(), &mut cpos, 0x8000000000000000u64)
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd0u8)
              let jne_div2_at: usize = cpos[0usize]
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x75u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8)
              if is_rem_op {
                ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
              }
              let jmp_done_at: usize = cpos[0usize]
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0xebu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8)
              let do_idiv_at: usize = cpos[0usize]
              code[jne_div1_at + 1usize] = ((do_idiv_at - (jne_div1_at + 2usize)) & 255usize) as u8
              code[jne_div2_at + 1usize] = ((do_idiv_at - (jne_div2_at + 2usize)) & 255usize) as u8
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x99u8) &&
                   em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf7u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf9u8)
              if is_rem_op {
                ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd0u8)
              }
              code[jmp_done_at + 1usize] = ((cpos[0usize] - (jmp_done_at + 2usize)) & 255usize) as u8
            }
            if is_u && (ef_eq_str(text_buf.as_flat(), ops, ope, "rem") || ef_eq_str(text_buf.as_flat(), ops, ope, "mod")) {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd0u8)
            }
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "bitand") || ef_eq_str(text_buf.as_flat(), ops, ope, "and") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x21u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "bitor") || ef_eq_str(text_buf.as_flat(), ops, ope, "or") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x09u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "bitxor") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "shl") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd3u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe0u8)
            let dty_shl: i32 = var_ty[dsi as usize]
            if dty_shl == ET_U8 {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xb6u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            } else if dty_shl == ET_U16 {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xb7u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            } else if dty_shl == ET_U32 {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            }
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "shr") {
            let sh_op: u8 = if is_u { 0xe8u8 } else { 0xf8u8 }
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd3u8) && em_u8(code.as_flat_mut(), &mut cpos, sh_op)
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "eq") || ef_eq_str(text_buf.as_flat(), ops, ope, "ne") ||
                    ef_eq_str(text_buf.as_flat(), ops, ope, "lt") || ef_eq_str(text_buf.as_flat(), ops, ope, "le") ||
                    ef_eq_str(text_buf.as_flat(), ops, ope, "gt") || ef_eq_str(text_buf.as_flat(), ops, ope, "ge") {
            let cc: u8 = if ef_eq_str(text_buf.as_flat(), ops, ope, "eq") { 0x94u8 }
              else if ef_eq_str(text_buf.as_flat(), ops, ope, "ne") { 0x95u8 }
              else if ef_eq_str(text_buf.as_flat(), ops, ope, "lt") { if is_u { 0x92u8 } else { 0x9cu8 } }
              else if ef_eq_str(text_buf.as_flat(), ops, ope, "le") { if is_u { 0x96u8 } else { 0x9eu8 } }
              else if ef_eq_str(text_buf.as_flat(), ops, ope, "gt") { if is_u { 0x97u8 } else { 0x9fu8 } }
              else { if is_u { 0x93u8 } else { 0x9du8 } }
            ok = ok &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, cc) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xb6u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          } else {
            return elf_err(out_err, "unsupported binop for elf-x64 writer", ELF_ERR_UNSUPPORTED_OP)
          }
          ok = ok && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize])
          if !ok { return elf_err(out_err, "code buffer overflow in binop", ELF_ERR_OUT_FULL) }
        } else if sk == SK_UNOP {
          if dsi < 0i32 { return elf_err(out_err, "unop missing dest", ELF_ERR_SYNTAX) }
          let ops: usize = ef_skip_ws(text_buf.as_flat(), rhs + 4usize, main_end)
          let mut ope: usize = ops
          while ope < main_end && !ef_is_ws(text_buf[ope]) { ope += 1usize }
          let np: usize = ef_parse_vreg(text_buf.as_flat(), ope, main_end, &mut vid_a)
          if np > main_end { return elf_err(out_err, "invalid unop operand", ELF_ERR_SYNTAX) }
          let ssi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if ssi < 0i32 { return elf_err(out_err, "unknown unop var", ELF_ERR_UNKNOWN_VAR) }
          ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[ssi as usize])
          if ef_eq_str(text_buf.as_flat(), ops, ope, "neg") {
            if var_ty[ssi as usize] == ET_F64 {
              ok = ok && em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 1u8, 0x8000000000000000u64) &&
                   em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
            } else {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf7u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd8u8)
            }
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "bitnot") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf7u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd0u8)
          } else if ef_eq_str(text_buf.as_flat(), ops, ope, "not") {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf0u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x01u8)
          } else {
            return elf_err(out_err, "unsupported unop for elf-x64 writer", ELF_ERR_UNSUPPORTED_OP)
          }
          ok = ok && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize])
          if !ok { return elf_err(out_err, "code buffer overflow in unop", ELF_ERR_OUT_FULL) }
        } else if sk == SK_CAST {
          if dsi < 0i32 { return elf_err(out_err, "cast missing dest", ELF_ERR_SYNTAX) }
          let np: usize = ef_parse_vreg(text_buf.as_flat(), rhs + 4usize, main_end, &mut vid_a)
          if np > main_end { return elf_err(out_err, "invalid cast operand", ELF_ERR_SYNTAX) }
          let ssi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if ssi < 0i32 { return elf_err(out_err, "unknown cast var", ELF_ERR_UNKNOWN_VAR) }
          let sty: i32 = var_ty[ssi as usize]
          let dty: i32 = var_ty[dsi as usize]
          if var_agg_kind[ssi as usize] != AGG_NONE {
            var_agg_kind[dsi as usize] = var_agg_kind[ssi as usize]
            var_agg_len[dsi as usize] = var_agg_len[ssi as usize]
          }
          ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[ssi as usize])
          if sty == ET_F64 && dty != ET_F64 && dty != ET_BOOL && dty != ET_STR {
            // movq xmm0, rax; cvttsd2si rax, xmm0
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x6eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0xf2u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x2cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          } else if sty != ET_F64 && sty != ET_STR && dty == ET_F64 {
            // cvtsi2sd xmm0, rax; movq rax, xmm0
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0xf2u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x2au8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x7eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          }
          if dty == ET_I8 {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xbeu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          } else if dty == ET_I16 {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xbfu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          } else if dty == ET_I32 {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x63u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          } else if dty == ET_U8 || dty == ET_CHAR {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xb6u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          } else if dty == ET_U16 {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xb7u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          } else if dty == ET_U32 {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          } else if dty == ET_BOOL {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x95u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xb6u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          }
          ok = ok && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize])
          if var_agg_kind[ssi as usize] != AGG_NONE {
            var_agg_kind[dsi as usize] = var_agg_kind[ssi as usize]
            var_struct_id[dsi as usize] = var_struct_id[ssi as usize]
            var_agg_len[dsi as usize] = var_agg_len[ssi as usize]
          }
          if !ok { return elf_err(out_err, "code buffer overflow in cast", ELF_ERR_OUT_FULL) }
        } else if sk == SK_SELECT {
          if dsi < 0i32 { return elf_err(out_err, "select missing dest", ELF_ERR_SYNTAX) }
          if var_ty[dsi as usize] == ET_STR {
            return elf_err(out_err, "select on str not supported by elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
          }
          let p1: usize = ef_parse_vreg(text_buf.as_flat(), rhs + 6usize, main_end, &mut vid_a)
          let p2: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
          if p1 > main_end || p2 >= main_end || text_buf[p2] != 44u8 { return elf_err(out_err, "invalid select cond", ELF_ERR_SYNTAX) }
          let p3: usize = ef_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          let p4: usize = ef_skip_ws(text_buf.as_flat(), p3, main_end)
          if p3 > main_end || p4 >= main_end || text_buf[p4] != 44u8 { return elf_err(out_err, "invalid select then", ELF_ERR_SYNTAX) }
          let p5: usize = ef_parse_vreg(text_buf.as_flat(), p4 + 1usize, main_end, &mut vid_c)
          if p5 > main_end { return elf_err(out_err, "invalid select else", ELF_ERR_SYNTAX) }
          let csi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let tsi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          let fsi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_c[0usize])
          if csi < 0i32 || tsi < 0i32 || fsi < 0i32 { return elf_err(out_err, "unknown select var", ELF_ERR_UNKNOWN_VAR) }
          ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[csi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
               em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[fsi as usize]) &&
               em_load_rcx_slot(code.as_flat_mut(), &mut cpos, var_slot[tsi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x45u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
               em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize])
          if !ok { return elf_err(out_err, "code buffer overflow in select", ELF_ERR_OUT_FULL) }
        } else if sk == SK_MAKE_AGG {
          if dsi < 0i32 { return elf_err(out_err, "make_agg missing dest", ELF_ERR_SYNTAX) }
          let mut p: usize = ef_skip_ws(text_buf.as_flat(), rhs, main_end)
          if ef_starts_str(text_buf.as_flat(), p, main_end, "make_agg") { p = ef_skip_ws(text_buf.as_flat(), p + 8usize, main_end) }
          let mut ak: u8 = AGG_NONE
          let mut asid: i32 = -1i32
          if ef_starts_str(text_buf.as_flat(), p, main_end, "struct") {
            ak = AGG_STRUCT
            p = ef_skip_ws(text_buf.as_flat(), p + 6usize, main_end)
            let sn0: usize = p
            while p < main_end && ef_is_ident(text_buf[p]) { p += 1usize }
            asid = find_struct_idx(text_buf.as_flat(), s_no.as_flat(), s_nl.as_flat(), s_cnt, text_buf.as_flat(), sn0, p - sn0)
            if asid < 0i32 { return elf_err(out_err, "unknown struct in make_agg", ELF_ERR_UNKNOWN_VAR) }
          } else if ef_starts_str(text_buf.as_flat(), p, main_end, "array") {
            ak = AGG_ARRAY
          } else if ef_starts_str(text_buf.as_flat(), p, main_end, "tuple") {
            ak = AGG_TUPLE
          } else {
            return elf_err(out_err, "unsupported make_agg kind for elf-x64 writer", ELF_ERR_UNSUPPORTED_OP)
          }
          while p < main_end && text_buf[p] != 40u8 { p += 1usize }
          if p >= main_end { return elf_err(out_err, "missing '(' in make_agg", ELF_ERR_SYNTAX) }
          p += 1usize
          let mut acnt_m: usize = 0usize
          let mut cp: usize = p
          while cp < main_end && text_buf[cp] != 41u8 {
            if text_buf[cp] == 37u8 { acnt_m += 1usize }
            cp += 1usize
          }
          let abytes: usize = acnt_m * 8usize
          agg_cur_bytes += abytes
          let disp: i32 = -(agg_cur_bytes as i32)
          // lea rax, [rbp + disp]; mov [rbp - dslot], rax; mov r10, rax
          ok = em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8du8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u32(code.as_flat_mut(), &mut cpos, disp as u32) &&
               em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc2u8)
          let mut ek: usize = 0usize
          while ek < acnt_m {
            let np: usize = ef_parse_vreg(text_buf.as_flat(), p, main_end, &mut vid_a)
            if np > main_end { return elf_err(out_err, "invalid make_agg element", ELF_ERR_SYNTAX) }
            let esi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if esi < 0i32 { return elf_err(out_err, "unknown make_agg element var", ELF_ERR_UNKNOWN_VAR) }
            let eoff: i32 = (ek * 8usize) as i32
            // mov rax, [rbp - eslot]; mov [r10 + eoff], rax
            ok = ok && em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[esi as usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x82u8) && em_u32(code.as_flat_mut(), &mut cpos, eoff as u32)
            p = ef_skip_ws(text_buf.as_flat(), np, main_end)
            if p < main_end && text_buf[p] == 44u8 { p += 1usize }
            ek += 1usize
          }
          var_agg_kind[dsi as usize] = ak
          var_struct_id[dsi as usize] = asid
          var_agg_len[dsi as usize] = acnt_m
          if !ok { return elf_err(out_err, "code buffer overflow in make_agg", ELF_ERR_OUT_FULL) }
        } else if sk == SK_INTRINSIC {
          if dsi < 0i32 { return elf_err(out_err, "intrinsic missing dest", ELF_ERR_SYNTAX) }
          let mut p: usize = ef_skip_ws(text_buf.as_flat(), rhs, main_end)
          while p < main_end && text_buf[p] != 34u8 { p += 1usize }
          if p >= main_end { return elf_err(out_err, "intrinsic missing name", ELF_ERR_SYNTAX) }
          p += 1usize
          let ins: usize = p
          while p < main_end && text_buf[p] != 34u8 { p += 1usize }
          if p >= main_end { return elf_err(out_err, "intrinsic unterminated name", ELF_ERR_SYNTAX) }
          let ine: usize = p
          if !ef_eq_str(text_buf.as_flat(), ins, ine, "subslice") && !ef_eq_str(text_buf.as_flat(), ins, ine, "subslice_mut") {
            return elf_err(out_err, "unsupported intrinsic for elf-x64 writer", ELF_ERR_UNSUPPORTED_OP)
          }
          p = ef_skip_ws(text_buf.as_flat(), p + 1usize, main_end)
          if p >= main_end || text_buf[p] != 40u8 { return elf_err(out_err, "expected '(' in intrinsic", ELF_ERR_SYNTAX) }
          let p1: usize = ef_parse_vreg(text_buf.as_flat(), ef_skip_ws(text_buf.as_flat(), p + 1usize, main_end), main_end, &mut vid_a)
          let p2: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
          if p1 > main_end || p2 >= main_end || text_buf[p2] != 44u8 { return elf_err(out_err, "invalid subslice base", ELF_ERR_SYNTAX) }
          let p3: usize = ef_parse_vreg(text_buf.as_flat(), ef_skip_ws(text_buf.as_flat(), p2 + 1usize, main_end), main_end, &mut vid_b)
          let p4: usize = ef_skip_ws(text_buf.as_flat(), p3, main_end)
          if p3 > main_end || p4 >= main_end || text_buf[p4] != 44u8 { return elf_err(out_err, "invalid subslice lo", ELF_ERR_SYNTAX) }
          let mut vid_c: [i32; 1] = [0i32; 1]
          let p5: usize = ef_parse_vreg(text_buf.as_flat(), ef_skip_ws(text_buf.as_flat(), p4 + 1usize, main_end), main_end, &mut vid_c)
          if p5 > main_end { return elf_err(out_err, "invalid subslice hi", ELF_ERR_SYNTAX) }
          let ssi_b: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let ssi_lo: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          let ssi_hi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_c[0usize])
          if ssi_b < 0i32 || ssi_lo < 0i32 || ssi_hi < 0i32 { return elf_err(out_err, "unknown subslice var", ELF_ERR_UNKNOWN_VAR) }
          agg_cur_bytes += 16usize
          let disp_sub: i32 = -(agg_cur_bytes as i32)
          ok = em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8du8) && em_u8(code.as_flat_mut(), &mut cpos, 0x95u8) && em_u32(code.as_flat_mut(), &mut cpos, disp_sub as u32) &&
               em_store_slot_reg(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize], 10u8) &&
               em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[ssi_b as usize])
          if var_agg_kind[ssi_b as usize] == AGG_SLICE {
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8)
          }
          ok = ok &&
               em_load_rcx_slot(code.as_flat_mut(), &mut cpos, var_slot[ssi_lo as usize]) &&
               em_load_reg_slot(code.as_flat_mut(), &mut cpos, 2u8, var_slot[ssi_hi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8du8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x02u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x29u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xcau8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x52u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
          var_agg_kind[dsi as usize] = AGG_SLICE
          var_struct_id[dsi as usize] = -1i32
          var_agg_len[dsi as usize] = 0usize
          if !ok { return elf_err(out_err, "code buffer overflow in subslice", ELF_ERR_OUT_FULL) }
        } else if sk == SK_SLICE_VIEW {
          if dsi < 0i32 { return elf_err(out_err, "slice_view missing dest", ELF_ERR_SYNTAX) }
          let mut p: usize = ef_skip_ws(text_buf.as_flat(), rhs, main_end)
          if ef_starts_str(text_buf.as_flat(), p, main_end, "slice_view") { p = ef_skip_ws(text_buf.as_flat(), p + 10usize, main_end) }
          let np: usize = ef_parse_vreg(text_buf.as_flat(), p, main_end, &mut vid_a)
          if np > main_end { return elf_err(out_err, "invalid slice_view source", ELF_ERR_SYNTAX) }
          let ssi_v: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if ssi_v < 0i32 { return elf_err(out_err, "unknown slice_view var", ELF_ERR_UNKNOWN_VAR) }
          agg_cur_bytes += 16usize
          let disp_v: i32 = -(agg_cur_bytes as i32)
          // lea r10, [rbp + disp_v]; mov [rbp - dslot], r10
          ok = em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8du8) && em_u8(code.as_flat_mut(), &mut cpos, 0x95u8) && em_u32(code.as_flat_mut(), &mut cpos, disp_v as u32) &&
               em_store_slot_reg(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize], 10u8)
          if var_agg_kind[ssi_v as usize] == AGG_SLICE {
            // Copy existing fat slice header [ptr, len]
            ok = ok && em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[ssi_v as usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0au8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4au8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
          } else {
            // Fixed array: ptr = [rbp - sslot], len = var_agg_len[ssi_v]
            let slen: u64 = var_agg_len[ssi_v as usize] as u64
            ok = ok && em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[ssi_v as usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x02u8) &&
                 em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 0u8, slen) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x42u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
          }
          var_agg_kind[dsi as usize] = AGG_SLICE
          var_struct_id[dsi as usize] = -1i32
          var_agg_len[dsi as usize] = var_agg_len[ssi_v as usize]
          if !ok { return elf_err(out_err, "code buffer overflow in slice_view", ELF_ERR_OUT_FULL) }
        } else if sk == SK_FIELD_GET {
          if dsi < 0i32 { return elf_err(out_err, "field_get missing dest", ELF_ERR_SYNTAX) }
          let mut p: usize = ef_skip_ws(text_buf.as_flat(), rhs, main_end)
          if ef_starts_str(text_buf.as_flat(), p, main_end, "field_get") { p = ef_skip_ws(text_buf.as_flat(), p + 9usize, main_end) }
          let np: usize = ef_parse_vreg(text_buf.as_flat(), p, main_end, &mut vid_a)
          if np > main_end { return elf_err(out_err, "invalid field_get target", ELF_ERR_SYNTAX) }
          let osi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if osi < 0i32 { return elf_err(out_err, "unknown field_get var", ELF_ERR_UNKNOWN_VAR) }
          let mut q: usize = np
          while q < main_end && text_buf[q] != 34u8 { q += 1usize }
          if q >= main_end { return elf_err(out_err, "missing field name in field_get", ELF_ERR_SYNTAX) }
          q += 1usize
          let fns: usize = q
          while q < main_end && text_buf[q] != 34u8 { q += 1usize }
          let fnl: usize = q - fns
          let mut foff: usize = 0usize
          if var_agg_kind[osi as usize] == AGG_SLICE {
            if ef_eq_str(text_buf.as_flat(), fns, fns + fnl, "len") {
              foff = 8usize
            } else if ef_eq_str(text_buf.as_flat(), fns, fns + fnl, "ptr") {
              foff = 0usize
            } else {
              return elf_err(out_err, "unknown slice field in field_get", ELF_ERR_UNKNOWN_VAR)
            }
          } else if var_agg_kind[osi as usize] == AGG_TUPLE {
            let mut tidx_g: usize = 0usize
            let mut ok_d: bool = fnl > 0usize
            let mut di: usize = 0usize
            while di < fnl {
              let ch: u8 = text_buf[fns + di]
              if !ef_is_digit(ch) { ok_d = false; break }
              tidx_g = tidx_g * 10usize + ((ch - 48u8) as usize)
              di += 1usize
            }
            if !ok_d || tidx_g >= var_agg_len[osi as usize] {
              return elf_err(out_err, "invalid tuple field index", ELF_ERR_SYNTAX)
            }
            foff = tidx_g * 8usize
          } else if var_ty[osi as usize] == ET_STR && ef_eq_str(text_buf.as_flat(), fns, fns + fnl, "len") {
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[osi as usize] + 1usize) &&
                 em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize])
            if !ok { return elf_err(out_err, "code buffer overflow in str field_get len", ELF_ERR_OUT_FULL) }
            s += 1usize
            continue
          } else if var_agg_kind[osi as usize] == AGG_SLICE && ef_eq_str(text_buf.as_flat(), fns, fns + fnl, "len") {
            foff = 8usize
          } else {
            let osid: i32 = var_struct_id[osi as usize]
            if osid < 0i32 { return elf_err(out_err, "field_get target is not a struct or tuple", ELF_ERR_UNSUPPORTED_TYPE) }
            let mut found_f: bool = false
            let mut fi_k: usize = 0usize
            while fi_k < f_cnt {
              if f_sid[fi_k] == osid && ef_slice_eq(text_buf.as_flat(), f_no[fi_k], f_nl[fi_k], text_buf.as_flat(), fns, fnl) {
                foff = f_off[fi_k]
                found_f = true
                break
              }
              fi_k += 1usize
            }
            if !found_f { return elf_err(out_err, "unknown struct field in field_get", ELF_ERR_UNKNOWN_VAR) }
          }
          // mov rax, [rbp - oslot]; mov rax, [rax + foff]; mov [rbp - dslot], rax
          ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[osi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x80u8) && em_u32(code.as_flat_mut(), &mut cpos, foff as u32) &&
               em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize])
          if !ok { return elf_err(out_err, "code buffer overflow in field_get", ELF_ERR_OUT_FULL) }
        } else if sk == SK_INDEX_GET {
          if dsi < 0i32 { return elf_err(out_err, "index_get missing dest", ELF_ERR_SYNTAX) }
          let mut p: usize = ef_skip_ws(text_buf.as_flat(), rhs, main_end)
          if ef_starts_str(text_buf.as_flat(), p, main_end, "index_get") { p = ef_skip_ws(text_buf.as_flat(), p + 9usize, main_end) }
          let p1: usize = ef_parse_vreg(text_buf.as_flat(), p, main_end, &mut vid_a)
          if p1 > main_end { return elf_err(out_err, "invalid index_get array", ELF_ERR_SYNTAX) }
          let p2: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return elf_err(out_err, "expected ',' in index_get", ELF_ERR_SYNTAX) }
          let p3: usize = ef_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          if p3 > main_end { return elf_err(out_err, "invalid index_get index", ELF_ERR_SYNTAX) }
          let asi_g: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let isi_g: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          if asi_g < 0i32 || isi_g < 0i32 { return elf_err(out_err, "unknown index_get var", ELF_ERR_UNKNOWN_VAR) }
          if var_agg_kind[asi_g as usize] != AGG_ARRAY && var_agg_kind[asi_g as usize] != AGG_SLICE {
            return elf_err(out_err, "index_get target is not a fixed array", ELF_ERR_UNSUPPORTED_TYPE)
          }
          if var_agg_kind[asi_g as usize] == AGG_SLICE {
            // mov r10, [rbp - aslot]; mov rdx, [r10 + 8]; mov rax, [r10 + 0]; mov rcx, [rbp - islot]; cmp rcx, rdx
            ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 10u8, var_slot[asi_g as usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x52u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x02u8) &&
                 em_load_rcx_slot(code.as_flat_mut(), &mut cpos, var_slot[isi_g as usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd1u8)
          } else {
            let alen: u64 = var_agg_len[asi_g as usize] as u64
            // mov rax, [rbp - aslot]; mov rcx, [rbp - islot]; cmp rcx, alen
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[asi_g as usize]) &&
                 em_load_rcx_slot(code.as_flat_mut(), &mut cpos, var_slot[isi_g as usize]) &&
                 em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 2u8, alen) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd1u8)
          }
          let jb_ok_at: usize = cpos[0usize]
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x72u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
               em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TRAP, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
          code[jb_ok_at + 1usize] = ((cpos[0usize] - (jb_ok_at + 2usize)) & 255usize) as u8
          // mov rax, [rax + rcx*8] -> 48 8b 04 c8
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8) &&
               em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize])
          if !ok { return elf_err(out_err, "code buffer overflow in index_get", ELF_ERR_OUT_FULL) }
        } else if sk == SK_REGION_ENTER || sk == SK_REGION_EXIT {
          // Process-scoped anonymous mmap arenas are reclaimed cleanly on exit_group.
        } else if sk == SK_REGION_ALLOC {
          if dsi < 0i32 { return elf_err(out_err, "region_alloc missing dest", ELF_ERR_SYNTAX) }
          // Syntax: %dst: &mut [T] = region_alloc rN T, %cnt
          let mut comma_ra: usize = rhs
          while comma_ra < main_end && text_buf[comma_ra] != 44u8 { comma_ra += 1usize }
          if comma_ra >= main_end { return elf_err(out_err, "missing ',' in region_alloc", ELF_ERR_SYNTAX) }
          let np_ra: usize = ef_parse_vreg(text_buf.as_flat(), comma_ra + 1usize, main_end, &mut vid_a)
          if np_ra > main_end { return elf_err(out_err, "invalid region_alloc count", ELF_ERR_SYNTAX) }
          let csi_ra: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if csi_ra < 0i32 { return elf_err(out_err, "unknown region_alloc count var", ELF_ERR_UNKNOWN_VAR) }
          // Save count in r11? No, syscall clobbers r11 and rcx! Push count onto stack across syscall.
          // mov rcx, [rbp - cslot]; push rcx
          // mov eax, 9 (sys_mmap); xor edi, edi; mov rsi, rcx; shl rsi, 3; mov edx, 3; mov r10d, 0x22; mov r8, -1; xor r9d, r9d; syscall
          // cmp rax, -4095; jb ok; call RT_TRAP; ok: pop rcx
          ok = em_load_rcx_slot(code.as_flat_mut(), &mut cpos, var_slot[csi_ra as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x51u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0xb8u8) && em_u32(code.as_flat_mut(), &mut cpos, 9u32) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xffu8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xceu8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe6u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x03u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0xbau8) && em_u32(code.as_flat_mut(), &mut cpos, 3u32) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x41u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xbau8) && em_u32(code.as_flat_mut(), &mut cpos, 0x22u32) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc7u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) && em_u32(code.as_flat_mut(), &mut cpos, 0xffffffffu32) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x45u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc9u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x05u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x3du8) && em_u32(code.as_flat_mut(), &mut cpos, 0xfffff001u32)
          let jb_ok_ra: usize = cpos[0usize]
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x72u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
               em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TRAP, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
          code[jb_ok_ra + 1usize] = ((cpos[0usize] - (jb_ok_ra + 2usize)) & 255usize) as u8
          agg_cur_bytes += 16usize
          let disp_ra: i32 = -(agg_cur_bytes as i32)
          // pop rcx; lea r10, [rbp + disp_ra]; mov [r10], rax; mov [r10+8], rcx; mov [rbp - dslot], r10
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x59u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8du8) && em_u8(code.as_flat_mut(), &mut cpos, 0x95u8) && em_u32(code.as_flat_mut(), &mut cpos, disp_ra as u32) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x02u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4au8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
               em_store_slot_reg(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize], 10u8)
          var_agg_kind[dsi as usize] = AGG_SLICE
          var_struct_id[dsi as usize] = -1i32
          var_agg_len[dsi as usize] = 0usize
          if !ok { return elf_err(out_err, "code buffer overflow in region_alloc", ELF_ERR_OUT_FULL) }
        } else if sk == SK_PAR_FOR {
          // Syntax: par_for %lo..%hi body_fn(%a1, %a2, ...)
          let mut p: usize = ef_skip_ws(text_buf.as_flat(), ts, main_end)
          if ef_starts_str(text_buf.as_flat(), p, main_end, "par_for") { p = ef_skip_ws(text_buf.as_flat(), p + 7usize, main_end) }
          let p1: usize = ef_parse_vreg(text_buf.as_flat(), p, main_end, &mut vid_a)
          if p1 > main_end { return elf_err(out_err, "invalid par_for lo", ELF_ERR_SYNTAX) }
          let mut p2: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 + 2usize <= main_end && text_buf[p2] == 46u8 && text_buf[p2 + 1usize] == 46u8 { p2 += 2usize }
          let p3: usize = ef_parse_vreg(text_buf.as_flat(), p2, main_end, &mut vid_b)
          if p3 > main_end { return elf_err(out_err, "invalid par_for hi", ELF_ERR_SYNTAX) }
          let losi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let hisi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          if losi < 0i32 || hisi < 0i32 { return elf_err(out_err, "unknown par_for bound var", ELF_ERR_UNKNOWN_VAR) }
          let cs_pf: usize = ef_skip_ws(text_buf.as_flat(), p3, main_end)
          let mut ce_pf: usize = cs_pf
          while ce_pf < main_end && ef_is_ident(text_buf[ce_pf]) { ce_pf += 1usize }
          let tfi_pf: i32 = find_fn_idx(text_buf.as_flat(), fn_no.as_flat(), fn_nl.as_flat(), fn_cnt, text_buf.as_flat(), cs_pf, ce_pf - cs_pf)
          if tfi_pf < 0i32 { return elf_err(out_err, "unknown par_for body fn", ELF_ERR_UNKNOWN_FN) }
          let mut pf_slots: [usize; 6] = [0usize; 6]
          let mut pf_acnt: usize = 0usize
          let op_pf: usize = ef_skip_ws(text_buf.as_flat(), ce_pf, main_end)
          if op_pf < main_end && text_buf[op_pf] == 40u8 {
            let mut ap_pf: usize = ef_skip_ws(text_buf.as_flat(), op_pf + 1usize, main_end)
            while ap_pf < main_end && text_buf[ap_pf] != 41u8 {
              if pf_acnt >= 5usize { return elf_err(out_err, "par_for supports up to 5 extra args", ELF_ERR_CAPACITY) }
              let np_pf: usize = ef_parse_vreg(text_buf.as_flat(), ap_pf, main_end, &mut vid_c)
              if np_pf > main_end { return elf_err(out_err, "invalid par_for arg", ELF_ERR_SYNTAX) }
              let asi_pf: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_c[0usize])
              if asi_pf < 0i32 { return elf_err(out_err, "unknown par_for arg var", ELF_ERR_UNKNOWN_VAR) }
              pf_slots[pf_acnt] = var_slot[asi_pf as usize]
              pf_acnt += 1usize
              ap_pf = ef_skip_ws(text_buf.as_flat(), np_pf, main_end)
              if ap_pf < main_end && text_buf[ap_pf] == 44u8 { ap_pf = ef_skip_ws(text_buf.as_flat(), ap_pf + 1usize, main_end) }
            }
          }
          agg_cur_bytes += 16usize
          let disp_pf: i32 = -(agg_cur_bytes as i32)
          // Save cur_i at [rbp + disp_pf], hi at [rbp + disp_pf + 8]
          ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[losi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u32(code.as_flat_mut(), &mut cpos, disp_pf as u32) &&
               em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[hisi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u32(code.as_flat_mut(), &mut cpos, (disp_pf + 8i32) as u32)
          let lp_head: usize = cpos[0usize]
          // mov rax, [rbp + disp_pf]; mov rcx, [rbp + disp_pf + 8]; cmp rax, rcx; jae rel32
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u32(code.as_flat_mut(), &mut cpos, disp_pf as u32) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8du8) && em_u32(code.as_flat_mut(), &mut cpos, (disp_pf + 8i32) as u32) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
          let jae_at: usize = cpos[0usize]
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u32(code.as_flat_mut(), &mut cpos, 0u32)
          // mov rdi, rax (arg 0 = loop index)
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc7u8)
          let mut pa_pf: usize = 0usize
          while pa_pf < pf_acnt {
            ok = ok && em_load_reg_slot(code.as_flat_mut(), &mut cpos, ef_arg_reg(pa_pf + 1usize), pf_slots[pa_pf])
            pa_pf += 1usize
          }
          ok = ok && em_call_fix(code.as_flat_mut(), &mut cpos, FIX_FN, tfi_pf, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
          // inc cur_i: mov rax, [rbp + disp_pf]; add rax, 1; mov [rbp + disp_pf], rax; jmp lp_head
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u32(code.as_flat_mut(), &mut cpos, disp_pf as u32) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x01u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u32(code.as_flat_mut(), &mut cpos, disp_pf as u32)
          let jmp_rel: i32 = (lp_head as i32) - ((cpos[0usize] + 5usize) as i32)
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0xe9u8) && em_u32(code.as_flat_mut(), &mut cpos, jmp_rel as u32)
          let jae_rel: i32 = (cpos[0usize] as i32) - ((jae_at + 6usize) as i32)
          let jr_u: u32 = jae_rel as u32
          code[jae_at + 2usize] = (jr_u & 255u32) as u8
          code[jae_at + 3usize] = ((jr_u >> 8u32) & 255u32) as u8
          code[jae_at + 4usize] = ((jr_u >> 16u32) & 255u32) as u8
          code[jae_at + 5usize] = ((jr_u >> 24u32) & 255u32) as u8
          if !ok { return elf_err(out_err, "code buffer overflow in par_for", ELF_ERR_OUT_FULL) }
        } else if sk == SK_INDEX_SET {
          let mut p: usize = ef_skip_ws(text_buf.as_flat(), ts, main_end)
          if ef_starts_str(text_buf.as_flat(), p, main_end, "index_set") { p = ef_skip_ws(text_buf.as_flat(), p + 9usize, main_end) }
          let p1: usize = ef_parse_vreg(text_buf.as_flat(), p, main_end, &mut vid_a)
          if p1 > main_end { return elf_err(out_err, "invalid index_set target", ELF_ERR_SYNTAX) }
          let p2: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
          if p2 >= main_end || text_buf[p2] != 44u8 { return elf_err(out_err, "expected ',' in index_set", ELF_ERR_SYNTAX) }
          let p3: usize = ef_parse_vreg(text_buf.as_flat(), p2 + 1usize, main_end, &mut vid_b)
          if p3 > main_end { return elf_err(out_err, "invalid index_set index", ELF_ERR_SYNTAX) }
          let p4: usize = ef_skip_ws(text_buf.as_flat(), p3, main_end)
          if p4 >= main_end || text_buf[p4] != 44u8 { return elf_err(out_err, "expected second ',' in index_set", ELF_ERR_SYNTAX) }
          let p5: usize = ef_parse_vreg(text_buf.as_flat(), p4 + 1usize, main_end, &mut vid_c)
          if p5 > main_end { return elf_err(out_err, "invalid index_set value", ELF_ERR_SYNTAX) }
          let asi_s: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let isi_s: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          let vsi_s: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_c[0usize])
          if asi_s < 0i32 || isi_s < 0i32 || vsi_s < 0i32 { return elf_err(out_err, "unknown index_set var", ELF_ERR_UNKNOWN_VAR) }
          if var_agg_kind[asi_s as usize] != AGG_ARRAY && var_agg_kind[asi_s as usize] != AGG_SLICE {
            return elf_err(out_err, "index_set target is not a fixed array", ELF_ERR_UNSUPPORTED_TYPE)
          }
          if var_agg_kind[asi_s as usize] == AGG_SLICE {
            // mov r10, [rbp - aslot]; mov rdx, [r10 + 8]; mov rax, [r10 + 0]; mov rcx, [rbp - islot]; cmp rcx, rdx
            ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 10u8, var_slot[asi_s as usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x52u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x02u8) &&
                 em_load_rcx_slot(code.as_flat_mut(), &mut cpos, var_slot[isi_s as usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd1u8)
          } else {
            let alen_s: u64 = var_agg_len[asi_s as usize] as u64
            // Bounds-check idx < alen, trap if OOB, then store val: mov [rax + rcx*8], rdx
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[asi_s as usize]) &&
                 em_load_rcx_slot(code.as_flat_mut(), &mut cpos, var_slot[isi_s as usize]) &&
                 em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 2u8, alen_s) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd1u8)
          }
          let jb_ok_s: usize = cpos[0usize]
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x72u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
               em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TRAP, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
          code[jb_ok_s + 1usize] = ((cpos[0usize] - (jb_ok_s + 2usize)) & 255usize) as u8
          // Load value into rdx (reg 2) and store: mov [rax + rcx*8], rdx -> 48 89 14 c8
          ok = ok && em_load_reg_slot(code.as_flat_mut(), &mut cpos, 2u8, var_slot[vsi_s as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x14u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
          if !ok { return elf_err(out_err, "code buffer overflow in index_set", ELF_ERR_OUT_FULL) }
        } else if sk == SK_CALL {
          let cs: usize = ef_skip_ws(text_buf.as_flat(), if dest >= 0i32 { rhs + 4usize } else { ts + 4usize }, main_end)
          let mut ce: usize = cs
          while ce < main_end && ef_is_ident(text_buf[ce]) { ce += 1usize }
          if ce == cs { return elf_err(out_err, "invalid call callee", ELF_ERR_SYNTAX) }
          let op: usize = ef_skip_ws(text_buf.as_flat(), ce, main_end)
          if op >= main_end || text_buf[op] != 40u8 { return elf_err(out_err, "expected '(' in call", ELF_ERR_SYNTAX) }
          let mut arg_slots: [usize; 16] = [0usize; 16]
          let mut arg_tys: [i32; 16] = [0i32; 16]
          let mut arg_so: [i32; 16] = [0i32; 16]
          let mut arg_sl: [usize; 16] = [0usize; 16]
          let mut arg_is_lit: [u8; 16] = [0u8; 16]
          let mut arg_agg_k: [u8; 16] = [0u8; 16]
          let mut arg_agg_l: [usize; 16] = [0usize; 16]
          let mut acnt: usize = 0usize
          let mut p: usize = ef_skip_ws(text_buf.as_flat(), op + 1usize, main_end)
          while p < main_end && text_buf[p] != 41u8 {
            if acnt >= 16usize { return elf_err(out_err, "too many call args", ELF_ERR_CAPACITY) }
            let np: usize = ef_parse_vreg(text_buf.as_flat(), p, main_end, &mut vid_a)
            if np > main_end { return elf_err(out_err, "invalid call arg", ELF_ERR_SYNTAX) }
            let asi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if asi < 0i32 { return elf_err(out_err, "unknown call arg var", ELF_ERR_UNKNOWN_VAR) }
            arg_slots[acnt] = var_slot[asi as usize]
            arg_tys[acnt] = var_ty[asi as usize]
            arg_so[acnt] = var_str_lit_off[asi as usize]
            arg_sl[acnt] = var_str_lit_len[asi as usize]
            arg_is_lit[acnt] = var_is_str_lit[asi as usize]
            arg_agg_k[acnt] = var_agg_kind[asi as usize]
            arg_agg_l[acnt] = var_agg_len[asi as usize]
            acnt += 1usize
            p = ef_skip_ws(text_buf.as_flat(), np, main_end)
            if p < main_end && text_buf[p] == 44u8 { p = ef_skip_ws(text_buf.as_flat(), p + 1usize, main_end) }
          }
          if ef_eq_str(text_buf.as_flat(), cs, ce, "println") || ef_eq_str(text_buf.as_flat(), cs, ce, "print") ||
             ef_eq_str(text_buf.as_flat(), cs, ce, "eprintln") || ef_eq_str(text_buf.as_flat(), cs, ce, "eprint") ||
             ef_eq_str(text_buf.as_flat(), cs, ce, "print_i64") || ef_eq_str(text_buf.as_flat(), cs, ce, "print_str") || ef_eq_str(text_buf.as_flat(), cs, ce, "print_f64") {
            let fd: u32 = if ef_eq_str(text_buf.as_flat(), cs, ce, "eprintln") || ef_eq_str(text_buf.as_flat(), cs, ce, "eprint") { 2u32 } else { 1u32 }
            let add_nl: bool = ef_eq_str(text_buf.as_flat(), cs, ce, "println") || ef_eq_str(text_buf.as_flat(), cs, ce, "eprintln") ||
                               ef_eq_str(text_buf.as_flat(), cs, ce, "print_i64") || ef_eq_str(text_buf.as_flat(), cs, ce, "print_f64")
            let pr: i64 = emit_print_call(
              fd, add_nl, &arg_slots, &arg_tys, acnt, &arg_so, &arg_sl, &arg_is_lit,
              code.as_flat_mut(), &mut cpos, ro.as_flat_mut(), &mut rpos,
              fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt
            )
            if pr < 0i64 { return elf_err(out_err, "print call emission failed", pr) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "cli_arg_count") {
            if acnt != 0usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            // mov rax, [r15] (argc saved in callee-saved r15 from _start)
            ok = em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x07u8)
            if !ok { return elf_err(out_err, "code buffer overflow in cli_arg_count", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing cli_arg_count", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "cli_arg_bytes") {
            if acnt != 2usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[1usize] != AGG_SLICE {
              return elf_err(out_err, "cli_arg_bytes requires slice dst in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            // rdi=idx, rax=slice ptr -> rsi=[rax], rdx=[rax+8], call RT_CLI_ARG_BYTES
            ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                 em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x30u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x50u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_CLI_ARG_BYTES, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if !ok { return elf_err(out_err, "code buffer overflow in cli_arg_bytes", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing cli_arg_bytes", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "str_byte") {
            if acnt != 2usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_is_lit[0usize] != 0u8 {
              ok = em_movabs_reg_ro(code.as_flat_mut(), &mut cpos, 0u8, arg_so[0usize], fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
                   em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 2u8, arg_sl[0usize] as u64)
            } else if arg_tys[0usize] == ET_STR {
              ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
                   em_load_reg_slot(code.as_flat_mut(), &mut cpos, 2u8, arg_slots[0usize] + 1usize)
            } else {
              return elf_err(out_err, "str_byte requires str arg in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            ok = ok && em_load_rcx_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd1u8)
            let sb_jb: usize = cpos[0usize]
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x72u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TRAP, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            code[sb_jb + 1usize] = ((cpos[0usize] - (sb_jb + 2usize)) & 255usize) as u8
            // movzx eax, byte [rax + rcx] -> 0f b6 04 08
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xb6u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
            if !ok { return elf_err(out_err, "code buffer overflow in str_byte", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing str_byte", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "write_stdout_bytes") || ef_eq_str(text_buf.as_flat(), cs, ce, "write_stderr_bytes") {
            if acnt != 1usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[0usize] != AGG_SLICE {
              return elf_err(out_err, "write_*_bytes requires slice arg in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            let fd: u32 = if ef_eq_str(text_buf.as_flat(), cs, ce, "write_stderr_bytes") { 2u32 } else { 1u32 }
            // Load fat slice pointer ({ ptr, len }) into rax, rsi=[rax], rdx=[rax+8].
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x30u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x50u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0xbfu8) && em_u32(code.as_flat_mut(), &mut cpos, fd) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_WRITE_SLICE8_FD, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if !ok { return elf_err(out_err, "code buffer overflow in write_*_bytes", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing write_*_bytes result", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_open") {
            if acnt != 1usize { return elf_err(out_err, "mmap_open expects 1 arg", ELF_ERR_SYNTAX) }
            let mut ok_m: bool = true
            if arg_tys[0usize] == ET_STR {
              ok_m = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                     em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[0usize] + 1usize)
            } else {
              ok_m = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
                     em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x38u8) &&
                     em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x70u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
            }
            uses_bss = true
            ok_m = ok_m && em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_MMAP_OPEN_RO, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            // If rax >= 0: mov r10, imm64_bss; lock inc qword [r10] (preserves rax)
            ok_m = ok_m &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x78u8) && em_u8(code.as_flat_mut(), &mut cpos, 14u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xbau8)
            if ok_m && fix_cnt[0usize] < EMAX_FIXUPS {
              let fx_i: usize = fix_cnt[0usize]
              fix_off[fx_i] = cpos[0usize]
              fix_kind[fx_i] = FIX_BSS
              fix_tgt[fx_i] = 0i32
              fix_cnt[0usize] = fx_i + 1usize
            } else {
              ok_m = false
            }
            ok_m = ok_m &&
              em_u64(code.as_flat_mut(), &mut cpos, 0u64) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xf0u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xffu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x02u8)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in mmap_open", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "write_bytes") {
            if acnt != 2usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[1usize] != AGG_SLICE {
              return elf_err(out_err, "write_bytes requires slice data in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            if arg_is_lit[0usize] != 0u8 {
              ok = em_movabs_reg_ro(code.as_flat_mut(), &mut cpos, 7u8, arg_so[0usize], fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
                   em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 6u8, arg_sl[0usize] as u64)
            } else if arg_tys[0usize] == ET_STR {
              ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                   em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[0usize] + 1usize)
            } else {
              return elf_err(out_err, "write_bytes requires str path in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            ok = ok && em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x10u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_WRITE_FILE_SLICE8, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if !ok { return elf_err(out_err, "code buffer overflow in write_bytes", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing write_bytes", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_size") {
            if acnt != 1usize { return elf_err(out_err, "mmap_size expects 1 arg", ELF_ERR_SYNTAX) }
            let mut ok_m: bool = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf6u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xbau8) && em_u32(code.as_flat_mut(), &mut cpos, 2u32) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xb8u8) && em_u32(code.as_flat_mut(), &mut cpos, 8u32) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x05u8)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in mmap_size", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_read_slice") {
            if acnt != 3usize { return elf_err(out_err, "mmap_read_slice expects 3 args", ELF_ERR_SYNTAX) }
            if arg_agg_k[2usize] != AGG_SLICE {
              return elf_err(out_err, "mmap_read_slice requires slice dst in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            // sys_lseek(fd, off, SEEK_SET=0) -> test rax, rax; js +rel8 (preserve -errno) -> RT_READ_SLICE8_FD (8B stride)
            ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                 em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[1usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd2u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0xb8u8) && em_u32(code.as_flat_mut(), &mut cpos, 8u32) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x05u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            let mm_js_pos: usize = cpos[0usize]
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x78u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
                 em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                 em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[2usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x30u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x50u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_READ_SLICE8_FD, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if !ok { return elf_err(out_err, "code buffer overflow in mmap_read_slice", ELF_ERR_OUT_FULL) }
            if (cpos[0usize] - (mm_js_pos + 2usize)) > 127usize { return elf_err(out_err, "mmap_read_slice jump overflow", ELF_ERR_OUT_FULL) }
            code.as_flat_mut()[mm_js_pos + 1usize] = (cpos[0usize] - (mm_js_pos + 2usize)) as u8
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing mmap_read_slice", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "stdout_flush") || ef_eq_str(text_buf.as_flat(), cs, ce, "stderr_flush") {
            if acnt != 0usize { return elf_err(out_err, "flush expects 0 args", ELF_ERR_SYNTAX) }
            if dsi >= 0i32 {
              ok = em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
                   em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize])
              if !ok { return elf_err(out_err, "code buffer overflow in flush", ELF_ERR_OUT_FULL) }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "read_stdin_line") {
            if acnt != 1usize { return elf_err(out_err, "read_stdin_line expects 1 arg", ELF_ERR_SYNTAX) }
            if arg_agg_k[0usize] != AGG_SLICE {
              return elf_err(out_err, "read_stdin_line requires slice dst in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x38u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x70u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_READ_STDIN_LINE, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if dsi >= 0i32 { ok = ok && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok { return elf_err(out_err, "code buffer overflow in read_stdin_line", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_read_f32") {
            if acnt != 3usize { return elf_err(out_err, "mmap_read_f32 expects 3 args", ELF_ERR_SYNTAX) }
            if arg_agg_k[2usize] != AGG_SLICE {
              return elf_err(out_err, "mmap_read_f32 requires slice dst in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                 em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[1usize]) &&
                 em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[2usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x10u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_MMAP_READ_F32, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if dsi >= 0i32 { ok = ok && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok { return elf_err(out_err, "code buffer overflow in mmap_read_f32", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_read_u8") {
            if acnt != 2usize { return elf_err(out_err, "mmap_read_u8 expects 2 args", ELF_ERR_SYNTAX) }
            let mut ok_m: bool = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
              em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[1usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xbau8) && em_u32(code.as_flat_mut(), &mut cpos, 1u32) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_MMAP_READ_SCALAR, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in mmap_read_u8", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_read_u32_le") {
            if acnt != 2usize { return elf_err(out_err, "mmap_read_u32_le expects 2 args", ELF_ERR_SYNTAX) }
            let mut ok_m: bool = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
              em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[1usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xbau8) && em_u32(code.as_flat_mut(), &mut cpos, 4u32) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_MMAP_READ_SCALAR, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in mmap_read_u32_le", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_read_i64_le") {
            if acnt != 2usize { return elf_err(out_err, "mmap_read_i64_le expects 2 args", ELF_ERR_SYNTAX) }
            let mut ok_m: bool = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
              em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[1usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xbau8) && em_u32(code.as_flat_mut(), &mut cpos, 8u32) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_MMAP_READ_SCALAR, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in mmap_read_i64_le", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_live_handles") {
            if acnt != 0usize { return elf_err(out_err, "mmap_live_handles expects 0 args", ELF_ERR_SYNTAX) }
            uses_bss = true
            let mut ok_m: bool = em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xbau8)
            if ok_m && fix_cnt[0usize] < EMAX_FIXUPS {
              let fx_i: usize = fix_cnt[0usize]
              fix_off[fx_i] = cpos[0usize]
              fix_kind[fx_i] = FIX_BSS
              fix_tgt[fx_i] = 0i32
              fix_cnt[0usize] = fx_i + 1usize
            } else {
              ok_m = false
            }
            ok_m = ok_m &&
              em_u64(code.as_flat_mut(), &mut cpos, 0u64) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x02u8)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in mmap_live_handles", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_close") {
            if acnt != 1usize { return elf_err(out_err, "mmap_close expects 1 arg", ELF_ERR_SYNTAX) }
            uses_bss = true
            let mut ok_m: bool = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xb8u8) && em_u32(code.as_flat_mut(), &mut cpos, 3u32) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x05u8)
            // If rax == 0: mov r10, imm64_bss; cmp qword [r10], 0; jle +4; lock dec qword [r10] (preserves rax)
            ok_m = ok_m &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x75u8) && em_u8(code.as_flat_mut(), &mut cpos, 20u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xbau8)
            if ok_m && fix_cnt[0usize] < EMAX_FIXUPS {
              let fx_i: usize = fix_cnt[0usize]
              fix_off[fx_i] = cpos[0usize]
              fix_kind[fx_i] = FIX_BSS
              fix_tgt[fx_i] = 0i32
              fix_cnt[0usize] = fx_i + 1usize
            } else {
              ok_m = false
            }
            ok_m = ok_m &&
              em_u64(code.as_flat_mut(), &mut cpos, 0u64) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x3au8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x7eu8) && em_u8(code.as_flat_mut(), &mut cpos, 4u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xf0u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xffu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0au8)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in mmap_close", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "stdout_write_byte") {
            if acnt != 1usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            // mov rax, [slot]; push rax; mov edi, 1; mov rsi, rsp; mov edx, 1; call RT_WRITE_FD; pop rax
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x50u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0xbfu8) && em_u32(code.as_flat_mut(), &mut cpos, 1u32) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe6u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0xbau8) && em_u32(code.as_flat_mut(), &mut cpos, 1u32) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_WRITE_FD, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x58u8)
            if !ok { return elf_err(out_err, "code buffer overflow in stdout_write_byte", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "read_stdin_bytes") {
            if acnt != 1usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[0usize] != AGG_SLICE {
              return elf_err(out_err, "read_stdin_bytes requires slice arg in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            // rax=slice ptr -> rsi=[rax], rdx=[rax+8], edi=0, call RT_READ_SLICE8_FD
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x30u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x50u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xffu8) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_READ_SLICE8_FD, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if !ok { return elf_err(out_err, "code buffer overflow in read_stdin_bytes", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing read_stdin_bytes result", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "ctz64") || ef_eq_str(text_buf.as_flat(), cs, ce, "clz64") {
            if acnt != 1usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            let is_ctz: bool = ef_eq_str(text_buf.as_flat(), cs, ce, "ctz64")
            // mov rcx, [slot]; test rcx, rcx; jnz +7; mov eax, 64; jmp +end
            ok = em_load_rcx_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc9u8)
            let b_jnz: usize = cpos[0usize]
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x75u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0xb8u8) && em_u32(code.as_flat_mut(), &mut cpos, 64u32)
            let b_jmp: usize = cpos[0usize]
            ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0xebu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8)
            code[b_jnz + 1usize] = ((cpos[0usize] - (b_jnz + 2usize)) & 255usize) as u8
            if is_ctz {
              // bsf rax, rcx -> 48 0f bc c1
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xbcu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8)
            } else {
              // bsr rax, rcx; xor rax, 63 -> 48 0f bd c1 48 83 f0 3f
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xbdu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
                   em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf0u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x3fu8)
            }
            code[b_jmp + 1usize] = ((cpos[0usize] - (b_jmp + 2usize)) & 255usize) as u8
            if !ok { return elf_err(out_err, "code buffer overflow in ctz64/clz64", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing ctz64/clz64", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "min") || ef_eq_str(text_buf.as_flat(), cs, ce, "max") {
            if acnt != 2usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            let cmov_op: u8 = if ef_eq_str(text_buf.as_flat(), cs, ce, "min") { 0x4fu8 } else { 0x4cu8 } // cmovg / cmovl
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
                 em_load_rcx_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, cmov_op) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8)
            if !ok { return elf_err(out_err, "code buffer overflow in min/max", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing min/max", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "__phase_std_stop") {
            ok = em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TRAP, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if !ok { return elf_err(out_err, "code buffer overflow in __phase_std_stop", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "open") {
            if acnt != 2usize && acnt != 3usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_is_lit[0usize] != 0u8 {
              ok = em_movabs_reg_ro(code.as_flat_mut(), &mut cpos, 7u8, arg_so[0usize], fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
                   em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 6u8, arg_sl[0usize] as u64)
            } else if arg_tys[0usize] == ET_STR {
              ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                   em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[0usize] + 1usize)
            } else {
              return elf_err(out_err, "open requires str path in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            ok = ok && em_load_reg_slot(code.as_flat_mut(), &mut cpos, 2u8, arg_slots[1usize])
            if acnt == 3usize {
              ok = ok && em_load_reg_slot(code.as_flat_mut(), &mut cpos, 1u8, arg_slots[2usize])
            } else {
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc9u8)
            }
            ok = ok && em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_OPENAT_STR, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if !ok { return elf_err(out_err, "code buffer overflow in open", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing open fd", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "close") {
            if acnt != 1usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            // mov rdi, [slot]; mov eax, 3 (sys_close); syscall
            ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0xb8u8) && em_u32(code.as_flat_mut(), &mut cpos, 3u32) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x05u8)
            if !ok { return elf_err(out_err, "code buffer overflow in close", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing close", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "lseek") {
            if acnt != 3usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            // rdi=fd, rsi=off, rdx=whence; mov eax, 8 (sys_lseek); syscall
            ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                 em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[1usize]) &&
                 em_load_reg_slot(code.as_flat_mut(), &mut cpos, 2u8, arg_slots[2usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0xb8u8) && em_u32(code.as_flat_mut(), &mut cpos, 8u32) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x05u8)
            if !ok { return elf_err(out_err, "code buffer overflow in lseek", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing lseek", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "read") || ef_eq_str(text_buf.as_flat(), cs, ce, "write") {
            if acnt != 3usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[1usize] != AGG_SLICE {
              return elf_err(out_err, "read/write requires slice buf in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            let rt_id: i32 = if ef_eq_str(text_buf.as_flat(), cs, ce, "write") { RT_WRITE_SLICE8_FD } else { RT_READ_SLICE8_FD }
            // rdi=fd, rax=slice ptr -> rsi=[rax], rdx=min([rax+8], count)
            ok = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
                 em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x30u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x50u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
                 em_load_rcx_slot(code.as_flat_mut(), &mut cpos, arg_slots[2usize]) &&
                 // cmp rcx, rdx; cmovb rdx, rcx (48 39 d1 48 0f 42 d1)
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd1u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x42u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd1u8) &&
                 em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, rt_id, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if !ok { return elf_err(out_err, "code buffer overflow in read/write", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing read/write", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "bytes_to_str") {
            if acnt != 1usize && acnt != 2usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[0usize] != AGG_SLICE {
              return elf_err(out_err, "bytes_to_str requires slice arg in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            // Load fat slice pointer ({ ptr, len }) into rax -> rdi=[rax], rsi=[rax+8]
            ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x38u8) &&
                 em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x70u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
            if acnt == 2usize {
              // rcx = requested len; check rcx <= rsi (jbe .ok; call RT_TRAP); rsi = rcx
              ok = ok && em_load_rcx_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
                   em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x39u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf1u8)
              let b2s_jbe: usize = cpos[0usize]
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x76u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
                   em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TRAP, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
              let b2s_ok: usize = cpos[0usize]
              if (b2s_ok - (b2s_jbe + 2usize)) > 127usize { return elf_err(out_err, "bytes_to_str jump overflow", ELF_ERR_OUT_FULL) }
              code.as_flat_mut()[b2s_jbe + 1usize] = (b2s_ok - (b2s_jbe + 2usize)) as u8
              // mov rsi, rcx (48 89 ce)
              ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xceu8)
            }
            ok = ok && em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_PACK_SLICE8_STR, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if !ok { return elf_err(out_err, "code buffer overflow in bytes_to_str", ELF_ERR_OUT_FULL) }
            if dsi >= 0i32 && var_ty[dsi as usize] == ET_STR {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) ||
                 !em_store_slot_reg(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize] + 1usize, 2u8) {
                return elf_err(out_err, "code buffer overflow storing bytes_to_str", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "wrapping_mul") {
            if acnt != 2usize { return elf_err(out_err, "wrapping_mul expects 2 args", ELF_ERR_SYNTAX) }
            let mut ok_m: bool = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
              em_load_rcx_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xafu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in wrapping_mul", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "abs_f32") || ef_eq_str(text_buf.as_flat(), cs, ce, "abs_f64") || ef_eq_str(text_buf.as_flat(), cs, ce, "fabs") {
            if acnt != 1usize { return elf_err(out_err, "abs_f expects 1 arg", ELF_ERR_SYNTAX) }
            // Clear IEEE-754 f64 sign bit (bit 63): shl rax, 1; shr rax, 1
            let mut ok_m: bool = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd1u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe0u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd1u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe8u8)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in abs_f", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "sqrt") || ef_eq_str(text_buf.as_flat(), cs, ce, "sqrt_f32") || ef_eq_str(text_buf.as_flat(), cs, ce, "sqrt_f64") {
            if acnt != 1usize { return elf_err(out_err, "sqrt expects 1 arg", ELF_ERR_SYNTAX) }
            // Hardware SSE2: movq xmm0, rax; sqrtsd xmm0, xmm0; movq rax, xmm0
            let mut ok_m: bool = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x6eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xf2u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x51u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x66u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x7eu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in sqrt", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "fabs") {
            if acnt != 1usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            // Clear IEEE-754 sign bit (bit 63): movabs rcx, 0x7fffffffffffffff; and rax, rcx
            let mut ok_m: bool = em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
              em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 1u8, 0x7fffffffffffffffu64) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x21u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8)
            if dsi >= 0i32 { ok_m = ok_m && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_m { return elf_err(out_err, "code buffer overflow in fabs", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_fp8_e4m3_quant_f32") ||
                    ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_fp8_e4m3_dequant_f32") {
            if acnt != 4usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[0usize] != AGG_SLICE || arg_agg_k[1usize] != AGG_SLICE {
              return elf_err(out_err, "fp8 helper requires slice args in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            let rt_id: i32 = if ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_fp8_e4m3_quant_f32") { RT_FP8_E4M3_QUANT } else { RT_FP8_E4M3_DEQUANT }
            // rdi=[src], rsi=[src+8], rdx=[out], rcx=[out+8], r8=n, r9=scale_bits
            let mut ok_fp8: bool =
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x38u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x70u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x10u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_load_reg_slot(code.as_flat_mut(), &mut cpos, 8u8, arg_slots[2usize]) &&
              em_load_reg_slot(code.as_flat_mut(), &mut cpos, 9u8, arg_slots[3usize]) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, rt_id, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if dsi >= 0i32 { ok_fp8 = ok_fp8 && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_fp8 { return elf_err(out_err, "code buffer overflow in fp8 helper", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_read_q4_k_to_f32") {
            if acnt != 3usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[2usize] != AGG_SLICE {
              return elf_err(out_err, "mmap_read_q4_k_to_f32 requires slice out in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            // rdi=fd, rsi=off, rdx=[out], rcx=[out+8]
            let mut ok_q4: bool =
              em_load_reg_slot(code.as_flat_mut(), &mut cpos, 7u8, arg_slots[0usize]) &&
              em_load_reg_slot(code.as_flat_mut(), &mut cpos, 6u8, arg_slots[1usize]) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[2usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x10u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_MMAP_READ_Q4_K_F32, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
            if dsi >= 0i32 { ok_q4 = ok_q4 && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_q4 { return elf_err(out_err, "code buffer overflow in mmap_read_q4_k_to_f32", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_matvec_q4_k_f32") {
            if acnt != 6usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[2usize] != AGG_SLICE || arg_agg_k[3usize] != AGG_SLICE {
              return elf_err(out_err, "mmap_matvec_q4_k_f32 requires slice x/out in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            // Pack [fd, off, x_ptr, x_len, out_ptr, out_len, rows, cols] on stack
            let mut ok_mv: bool =
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x40u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x44u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[2usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x10u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x18u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[3usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x20u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x28u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[4usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x44u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x30u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[5usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x44u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x38u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe7u8) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_MMAP_MATVEC_Q4_K_F32, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x40u8)
            if dsi >= 0i32 { ok_mv = ok_mv && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_mv { return elf_err(out_err, "code buffer overflow in mmap_matvec_q4_k_f32", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "mmap_matmul_q4_k_f32") {
            if acnt != 7usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            if arg_agg_k[2usize] != AGG_SLICE || arg_agg_k[3usize] != AGG_SLICE {
              return elf_err(out_err, "mmap_matmul_q4_k_f32 requires slice x/out in elf-x64 writer", ELF_ERR_UNSUPPORTED_TYPE)
            }
            // Pack [fd, off, x_ptr, x_len, out_ptr, out_len, batch, rows, cols] on stack (80B aligned)
            let mut ok_mm: bool =
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x50u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[1usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x44u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[2usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x10u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x18u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[3usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x20u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x28u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[4usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x44u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x30u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[5usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x44u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x38u8) &&
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[6usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x44u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x40u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe7u8) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_MMAP_MATMUL_Q4_K_F32, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x50u8)
            if dsi >= 0i32 { ok_mm = ok_mm && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_mm { return elf_err(out_err, "code buffer overflow in mmap_matmul_q4_k_f32", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_apply_rep_penalty_f32") {
            if acnt != 5usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            // [logits, logits_len, vocab_len, recent, recent_len, n_recent, penalty_bits]
            let mut ok_rp: bool =
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x40u8) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[0usize], arg_agg_k[0usize], arg_agg_l[0usize], 0x00u8, 0x08u8, arg_slots[1usize]) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[1usize], 0x10u8) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[2usize], arg_agg_k[2usize], arg_agg_l[2usize], 0x18u8, 0x20u8, arg_slots[3usize]) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[3usize], 0x28u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[4usize], 0x30u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe7u8) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TENSOR_APPLY_REP_PENALTY_F32, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x40u8)
            if dsi >= 0i32 { ok_rp = ok_rp && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_rp { return elf_err(out_err, "code buffer overflow in tensor_apply_rep_penalty_f32", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_sample_top_p_f32") {
            if acnt != 6usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            // [logits, logits_len, vocab_len, temp_bits, top_k, top_p_bits, u01_bits]
            let mut ok_sp: bool =
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x40u8) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[0usize], arg_agg_k[0usize], arg_agg_l[0usize], 0x00u8, 0x08u8, arg_slots[1usize]) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[1usize], 0x10u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[2usize], 0x18u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[3usize], 0x20u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[4usize], 0x28u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[5usize], 0x30u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe7u8) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TENSOR_SAMPLE_TOP_P_F32, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x40u8)
            if dsi >= 0i32 { ok_sp = ok_sp && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_sp { return elf_err(out_err, "code buffer overflow in tensor_sample_top_p_f32", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_flash_attn_decode_f32") ||
                    ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_flash_attn_decode_fp8_f32") {
            let is_fp8: bool = ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_flash_attn_decode_fp8_f32")
            let want_acnt: usize = if is_fp8 { 11usize } else { 9usize }
            if acnt != want_acnt { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            // [q, ql, k, kl, v, vl, out, ol, kv_base, seq_len, n_heads, n_kv_heads, head_dim (, k_scale, v_scale)]
            let rt_fa: i32 = if is_fp8 { RT_TENSOR_FLASH_ATTN_DECODE_FP8_F32 } else { RT_TENSOR_FLASH_ATTN_DECODE_F32 }
            let mut ok_fa: bool =
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x81u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) && em_u32(code.as_flat_mut(), &mut cpos, 128u32) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[0usize], arg_agg_k[0usize], arg_agg_l[0usize], 0x00u8, 0x08u8, arg_slots[3usize]) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[1usize], arg_agg_k[1usize], arg_agg_l[1usize], 0x10u8, 0x18u8, arg_slots[5usize]) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[2usize], arg_agg_k[2usize], arg_agg_l[2usize], 0x20u8, 0x28u8, arg_slots[5usize]) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[3usize], arg_agg_k[3usize], arg_agg_l[3usize], 0x30u8, 0x38u8, arg_slots[6usize]) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[4usize], 0x40u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[5usize], 0x48u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[6usize], 0x50u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[7usize], 0x58u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[8usize], 0x60u8)
            // When q is a fixed array (*[f32; N]) instead of a slice, compute q_len = n_heads * head_dim
            if arg_agg_k[0usize] != AGG_SLICE {
              ok_fa = ok_fa &&
                em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[6usize]) &&
                em_load_rcx_slot(code.as_flat_mut(), &mut cpos, arg_slots[8usize]) &&
                em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xafu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
                em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x44u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
            }
            if is_fp8 {
              ok_fa = ok_fa &&
                em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[9usize], 0x68u8) &&
                em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[10usize], 0x70u8)
            }
            ok_fa = ok_fa &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe7u8) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, rt_fa, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x81u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) && em_u32(code.as_flat_mut(), &mut cpos, 128u32)
            if dsi >= 0i32 { ok_fa = ok_fa && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_fa { return elf_err(out_err, "code buffer overflow in flash_attn_decode", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_matmul_f32") {
            if acnt != 6usize { return elf_err(out_err, "tensor_matmul_f32 expects 6 args", ELF_ERR_SYNTAX) }
            // [a, a_len, b, b_len, out, out_len, m, n, k] (9 u64s, sub rsp 80 for 16B align)
            let mut ok_mm: bool =
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x50u8) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[0usize], arg_agg_k[0usize], arg_agg_l[0usize], 0x00u8, 0x08u8, arg_slots[3usize]) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[1usize], arg_agg_k[1usize], arg_agg_l[1usize], 0x10u8, 0x18u8, arg_slots[5usize]) &&
              em_store_arg_ptr_len_rsp(code.as_flat_mut(), &mut cpos, arg_slots[2usize], arg_agg_k[2usize], arg_agg_l[2usize], 0x20u8, 0x28u8, arg_slots[3usize]) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[3usize], 0x30u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[4usize], 0x38u8) &&
              em_store_slot_rsp(code.as_flat_mut(), &mut cpos, arg_slots[5usize], 0x40u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe7u8) &&
              em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TENSOR_MATMUL_F32, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x50u8)
            if dsi >= 0i32 { ok_mm = ok_mm && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !ok_mm { return elf_err(out_err, "code buffer overflow in tensor_matmul_f32", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_metal_available") ||
                    ef_eq_str(text_buf.as_flat(), cs, ce, "tensor_sme2_available") {
            // Standalone Linux x86-64 ELF64 has neither Apple Metal nor Apple SME2.
            if dsi >= 0i32 {
              if !em_movabs_rax(code.as_flat_mut(), &mut cpos, 0u64) ||
                 !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow emitting cap query", ELF_ERR_OUT_FULL)
              }
            }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "now_ns") {
            // Linux x86-64 clock_gettime(CLOCK_MONOTONIC=1, &ts) syscall 228.
            let mut n_ok: bool =
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x10u8) &&
              em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 0u8, 228u64) &&
              em_movabs_reg_imm(code.as_flat_mut(), &mut cpos, 7u8, 1u64) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe6u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x05u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x69u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) && em_u32(code.as_flat_mut(), &mut cpos, 1000000000u32) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x03u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x44u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x10u8)
            if dsi >= 0i32 { n_ok = n_ok && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !n_ok { return elf_err(out_err, "code buffer overflow emitting now_ns", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "sin") || ef_eq_str(text_buf.as_flat(), cs, ce, "cos") {
            if acnt != 1usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            let op2: u8 = if ef_eq_str(text_buf.as_flat(), cs, ce, "cos") { 0xffu8 } else { 0xfeu8 }
            // x87 hardware fsin (d9 fe) / fcos (d9 ff): zero external deps, zero rodata.
            let mut t_ok: bool =
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xddu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, op2) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xddu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x1cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
            if dsi >= 0i32 { t_ok = t_ok && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !t_ok { return elf_err(out_err, "code buffer overflow emitting sin/cos", ELF_ERR_OUT_FULL) }
          } else if ef_eq_str(text_buf.as_flat(), cs, ce, "exp") || ef_eq_str(text_buf.as_flat(), cs, ce, "tanh") {
            if acnt != 1usize { return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX) }
            let is_tanh: bool = ef_eq_str(text_buf.as_flat(), cs, ce, "tanh")
            // x87 2^(k*x*log2(e)) with no libm/rodata; tanh uses 1 - 2/(exp(2x)+1) (exact at +-Inf, zero NaN).
            let mut e_ok: bool =
              em_load_rax_slot(code.as_flat_mut(), &mut cpos, arg_slots[0usize]) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xddu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8)
            if is_tanh {
              e_ok = e_ok && em_u8(code.as_flat_mut(), &mut cpos, 0xd8u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
            }
            e_ok = e_ok &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xeau8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xdeu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc9u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xfcu8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc9u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xd8u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe1u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf0u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe8u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xdeu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xfdu8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xddu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8)
            if is_tanh {
              e_ok = e_ok &&
                em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe8u8) &&
                em_u8(code.as_flat_mut(), &mut cpos, 0xdeu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) &&
                em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe8u8) &&
                em_u8(code.as_flat_mut(), &mut cpos, 0xd8u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8) &&
                em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc9u8) &&
                em_u8(code.as_flat_mut(), &mut cpos, 0xdeu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xf9u8) &&
                em_u8(code.as_flat_mut(), &mut cpos, 0xd9u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe8u8) &&
                em_u8(code.as_flat_mut(), &mut cpos, 0xdeu8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe1u8)
            }
            e_ok = e_ok &&
              em_u8(code.as_flat_mut(), &mut cpos, 0xddu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x1cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x04u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x24u8) &&
              em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
            if dsi >= 0i32 { e_ok = e_ok && em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) }
            if !e_ok { return elf_err(out_err, "code buffer overflow emitting exp/tanh", ELF_ERR_OUT_FULL) }
          } else if ef_contains_str(text_buf.as_flat(), cs, ce, "_metal_") ||
                    ef_ends_str(text_buf.as_flat(), cs, ce, "_metal") {
            // Apple Metal is unavailable on Linux x86-64 ELF64: return -1 honestly.
            if dsi >= 0i32 {
              if !em_movabs_rax(code.as_flat_mut(), &mut cpos, 0xffffffffffffffffu64) ||
                 !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow emitting metal unavailable", ELF_ERR_OUT_FULL)
              }
            }
          } else {
            let tfi: i32 = find_fn_idx(text_buf.as_flat(), fn_no.as_flat(), fn_nl.as_flat(), fn_cnt, text_buf.as_flat(), cs, ce - cs)
            if tfi < 0i32 { return elf_err(out_err, "unknown callee in elf-x64 writer", ELF_ERR_UNKNOWN_FN) }
            if acnt != fn_p_cnt[tfi as usize] || acnt > 16usize {
              return elf_err(out_err, "call arity mismatch", ELF_ERR_SYNTAX)
            }
            let mut extra_pad: usize = 0usize
            if acnt > 6usize {
              let extra: usize = acnt - 6usize
              if (extra % 2usize) == 1usize {
                extra_pad = 8usize
                let ok_pad: bool = em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) &&
                                   em_u8(code.as_flat_mut(), &mut cpos, 0x83u8) &&
                                   em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) &&
                                   em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
                if !ok_pad {
                  return elf_err(out_err, "code buffer overflow aligning stack args", ELF_ERR_OUT_FULL)
                }
              }
              let mut si_arg: usize = acnt
              while si_arg > 6usize {
                si_arg -= 1usize
                let ok_push: bool = em_load_reg_slot(code.as_flat_mut(), &mut cpos, 0u8, arg_slots[si_arg]) &&
                                    em_u8(code.as_flat_mut(), &mut cpos, 0x50u8)
                if !ok_push {
                  return elf_err(out_err, "code buffer overflow pushing stack arg", ELF_ERR_OUT_FULL)
                }
              }
            }
            let reg_acnt: usize = if acnt < 6usize { acnt } else { 6usize }
            let mut ai: usize = 0usize
            let mut areg_i: usize = 0usize
            while ai < reg_acnt && areg_i < 6usize {
              if arg_tys[ai] == ET_STR && areg_i + 1usize < 6usize {
                if !em_load_reg_slot(code.as_flat_mut(), &mut cpos, ef_arg_reg(areg_i), arg_slots[ai]) ||
                   !em_load_reg_slot(code.as_flat_mut(), &mut cpos, ef_arg_reg(areg_i + 1usize), arg_slots[ai] + 1usize) {
                  return elf_err(out_err, "code buffer overflow loading str call arg", ELF_ERR_OUT_FULL)
                }
                areg_i += 2usize
              } else {
                if !em_load_reg_slot(code.as_flat_mut(), &mut cpos, ef_arg_reg(areg_i), arg_slots[ai]) {
                  return elf_err(out_err, "code buffer overflow loading call arg", ELF_ERR_OUT_FULL)
                }
                areg_i += 1usize
              }
              ai += 1usize
            }
            if !em_call_fix(code.as_flat_mut(), &mut cpos, FIX_FN, tfi, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) {
              return elf_err(out_err, "code buffer overflow emitting call", ELF_ERR_OUT_FULL)
            }
            if acnt > 6usize {
              let pop_bytes: u32 = ((acnt - 6usize) * 8usize + extra_pad) as u32
              let ok_pop: bool = em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) &&
                                 em_u8(code.as_flat_mut(), &mut cpos, 0x81u8) &&
                                 em_u8(code.as_flat_mut(), &mut cpos, 0xc4u8) &&
                                 em_u32(code.as_flat_mut(), &mut cpos, pop_bytes)
              if !ok_pop {
                return elf_err(out_err, "code buffer overflow popping stack args", ELF_ERR_OUT_FULL)
              }
            }
            if dsi >= 0i32 {
              if !em_store_slot_rax(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize]) {
                return elf_err(out_err, "code buffer overflow storing call result", ELF_ERR_OUT_FULL)
              }
              if var_ty[dsi as usize] == ET_STR {
                if !em_store_slot_reg(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize] + 1usize, 2u8) {
                  return elf_err(out_err, "code buffer overflow storing str call len", ELF_ERR_OUT_FULL)
                }
              }
            }
          }
        } else if sk == SK_ASSERT {
          let mut q: usize = ts
          while q < main_end && text_buf[q] != 37u8 { q += 1usize }
          let np: usize = ef_parse_vreg(text_buf.as_flat(), q, main_end, &mut vid_a)
          if np > main_end { return elf_err(out_err, "invalid assert cond", ELF_ERR_SYNTAX) }
          let asi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          if asi < 0i32 { return elf_err(out_err, "unknown assert var", ELF_ERR_UNKNOWN_VAR) }
          ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[asi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          let jnz_ok_at: usize = cpos[0usize]
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x75u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
               em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TRAP, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
          code[jnz_ok_at + 1usize] = ((cpos[0usize] - (jnz_ok_at + 2usize)) & 255usize) as u8
          if !ok { return elf_err(out_err, "code buffer overflow in assert", ELF_ERR_OUT_FULL) }
        } else if sk == SK_TRAP || sk == SK_UNREACHABLE {
          if !em_call_fix(code.as_flat_mut(), &mut cpos, FIX_RT, RT_TRAP, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) {
            return elf_err(out_err, "code buffer overflow in trap", ELF_ERR_OUT_FULL)
          }
        } else if sk == SK_GOTO {
          let p1: usize = ef_parse_bb_num(text_buf.as_flat(), ts + 4usize, main_end, &mut bb_t1)
          if p1 > main_end { return elf_err(out_err, "invalid goto target", ELF_ERR_SYNTAX) }
          let tbi: i32 = find_bb_idx(bb_num.as_flat(), bb_cnt, bb_t1[0usize])
          if tbi < 0i32 { return elf_err(out_err, "unknown goto block", ELF_ERR_UNKNOWN_BLOCK) }
          if !ef_emit_phi_copies(code.as_flat_mut(), &mut cpos, bi as i32, tbi, phi_to.as_flat(), phi_dst.as_flat(), phi_from.as_flat(), phi_src.as_flat(), phi_cnt, scratch_slot) {
            return elf_err(out_err, "phi edge copy overflow", ELF_ERR_CAPACITY)
          }
          if !em_jmp_bb(code.as_flat_mut(), &mut cpos, tbi, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt) {
            return elf_err(out_err, "code buffer overflow in goto", ELF_ERR_OUT_FULL)
          }
        } else if sk == SK_BRANCH {
          let p1: usize = ef_parse_vreg(text_buf.as_flat(), ts + 6usize, main_end, &mut vid_a)
          let p2: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
          if p1 > main_end || p2 >= main_end || text_buf[p2] != 44u8 { return elf_err(out_err, "invalid branch cond", ELF_ERR_SYNTAX) }
          let p3: usize = ef_parse_bb_num(text_buf.as_flat(), p2 + 1usize, main_end, &mut bb_t1)
          let p4: usize = ef_skip_ws(text_buf.as_flat(), p3, main_end)
          if p3 > main_end || p4 >= main_end || text_buf[p4] != 44u8 { return elf_err(out_err, "invalid branch then", ELF_ERR_SYNTAX) }
          let p5: usize = ef_parse_bb_num(text_buf.as_flat(), p4 + 1usize, main_end, &mut bb_t2)
          if p5 > main_end { return elf_err(out_err, "invalid branch else", ELF_ERR_SYNTAX) }
          let csi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let t1: i32 = find_bb_idx(bb_num.as_flat(), bb_cnt, bb_t1[0usize])
          let t2: i32 = find_bb_idx(bb_num.as_flat(), bb_cnt, bb_t2[0usize])
          if csi < 0i32 || t1 < 0i32 || t2 < 0i32 { return elf_err(out_err, "unknown branch var/block", ELF_ERR_UNKNOWN_BLOCK) }
          ok = em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[csi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x85u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          let jz_else_at: usize = cpos[0usize]
          ok = ok && em_u8(code.as_flat_mut(), &mut cpos, 0x0fu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x84u8) && em_u32(code.as_flat_mut(), &mut cpos, 0u32)
          ok = ok && ef_emit_phi_copies(code.as_flat_mut(), &mut cpos, bi as i32, t1, phi_to.as_flat(), phi_dst.as_flat(), phi_from.as_flat(), phi_src.as_flat(), phi_cnt, scratch_slot) &&
               em_jmp_bb(code.as_flat_mut(), &mut cpos, t1, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
          let else_edge: usize = cpos[0usize]
          let rel_e: i32 = (else_edge as i32) - ((jz_else_at + 6usize) as i32)
          let _pe: bool = em_u32_at(code.as_flat_mut(), jz_else_at + 2usize, rel_e as u32)
          ok = ok && ef_emit_phi_copies(code.as_flat_mut(), &mut cpos, bi as i32, t2, phi_to.as_flat(), phi_dst.as_flat(), phi_from.as_flat(), phi_src.as_flat(), phi_cnt, scratch_slot) &&
               em_jmp_bb(code.as_flat_mut(), &mut cpos, t2, fix_off.as_flat_mut(), fix_kind.as_flat_mut(), fix_tgt.as_flat_mut(), &mut fix_cnt)
          if !ok { return elf_err(out_err, "code buffer overflow in branch", ELF_ERR_OUT_FULL) }
        } else if sk == SK_RETURN {
          let rp: usize = ef_skip_ws(text_buf.as_flat(), ts + 6usize, main_end)
          if rp < main_end && text_buf[rp] == 37u8 {
            let np: usize = ef_parse_vreg(text_buf.as_flat(), rp, main_end, &mut vid_a)
            if np > main_end { return elf_err(out_err, "invalid return operand", ELF_ERR_SYNTAX) }
            let rsi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
            if rsi < 0i32 { return elf_err(out_err, "unknown return var", ELF_ERR_UNKNOWN_VAR) }
            if !em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[rsi as usize]) {
              return elf_err(out_err, "code buffer overflow in return", ELF_ERR_OUT_FULL)
            }
            if var_ty[rsi as usize] == ET_STR {
              if !em_load_reg_slot(code.as_flat_mut(), &mut cpos, 2u8, var_slot[rsi as usize] + 1usize) {
                return elf_err(out_err, "code buffer overflow in str return len", ELF_ERR_OUT_FULL)
              }
            }
          } else if (fi as i32) == main_idx {
            // Ensure main() -> () exits with status 0.
            let _z: bool = em_u8(code.as_flat_mut(), &mut cpos, 0x31u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc0u8)
          }
          ok = em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xecu8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x5du8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc3u8)
          if !ok { return elf_err(out_err, "code buffer overflow in epilogue", ELF_ERR_OUT_FULL) }
        } else if dsi >= 0i32 && ef_starts_str(text_buf.as_flat(), ef_skip_ws(text_buf.as_flat(), rhs, main_end), main_end, "intrinsic \"subslice\"") {
          let mut p: usize = ef_skip_ws(text_buf.as_flat(), rhs, main_end)
          while p < main_end && text_buf[p] != 40u8 { p += 1usize }
          if p >= main_end { return elf_err(out_err, "missing '(' in subslice", ELF_ERR_SYNTAX) }
          let p1: usize = ef_parse_vreg(text_buf.as_flat(), ef_skip_ws(text_buf.as_flat(), p + 1usize, main_end), main_end, &mut vid_a)
          if p1 > main_end { return elf_err(out_err, "invalid subslice src", ELF_ERR_SYNTAX) }
          let mut cm1: usize = ef_skip_ws(text_buf.as_flat(), p1, main_end)
          if cm1 >= main_end || text_buf[cm1] != 44u8 { return elf_err(out_err, "missing ',' in subslice", ELF_ERR_SYNTAX) }
          let p2: usize = ef_parse_vreg(text_buf.as_flat(), ef_skip_ws(text_buf.as_flat(), cm1 + 1usize, main_end), main_end, &mut vid_b)
          if p2 > main_end { return elf_err(out_err, "invalid subslice lo", ELF_ERR_SYNTAX) }
          let mut cm2: usize = ef_skip_ws(text_buf.as_flat(), p2, main_end)
          if cm2 >= main_end || text_buf[cm2] != 44u8 { return elf_err(out_err, "missing second ',' in subslice", ELF_ERR_SYNTAX) }
          let p3: usize = ef_parse_vreg(text_buf.as_flat(), ef_skip_ws(text_buf.as_flat(), cm2 + 1usize, main_end), main_end, &mut vid_c)
          if p3 > main_end { return elf_err(out_err, "invalid subslice hi", ELF_ERR_SYNTAX) }
          let s_src: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_a[0usize])
          let s_lo: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_b[0usize])
          let s_hi: i32 = find_var_slot(var_id.as_flat(), var_cnt, vid_c[0usize])
          if s_src < 0i32 || s_lo < 0i32 || s_hi < 0i32 { return elf_err(out_err, "unknown subslice var", ELF_ERR_UNKNOWN_VAR) }
          agg_cur_bytes += 16usize
          let disp_sub: i32 = -(agg_cur_bytes as i32)
          // r10 = &dst_header; rax = [src_ptr]; rcx = lo; rdx = hi; sub rdx, rcx; shl rcx, 3; add rax, rcx; [r10]=rax; [r10+8]=rdx
          ok = em_u8(code.as_flat_mut(), &mut cpos, 0x4cu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8du8) && em_u8(code.as_flat_mut(), &mut cpos, 0x95u8) && em_u32(code.as_flat_mut(), &mut cpos, disp_sub as u32) &&
               em_store_slot_reg(code.as_flat_mut(), &mut cpos, var_slot[dsi as usize], 10u8) &&
               em_load_rax_slot(code.as_flat_mut(), &mut cpos, var_slot[s_src as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x8bu8) && em_u8(code.as_flat_mut(), &mut cpos, 0x00u8) &&
               em_load_reg_slot(code.as_flat_mut(), &mut cpos, 1u8, var_slot[s_lo as usize]) &&
               em_load_reg_slot(code.as_flat_mut(), &mut cpos, 2u8, var_slot[s_hi as usize]) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x29u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xcau8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc1u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xe1u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x03u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x48u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x01u8) && em_u8(code.as_flat_mut(), &mut cpos, 0xc8u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x02u8) &&
               em_u8(code.as_flat_mut(), &mut cpos, 0x49u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x89u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x52u8) && em_u8(code.as_flat_mut(), &mut cpos, 0x08u8)
          var_agg_kind[dsi as usize] = AGG_SLICE
          var_struct_id[dsi as usize] = -1i32
          var_agg_len[dsi as usize] = 0usize
          if !ok { return elf_err(out_err, "code buffer overflow in subslice", ELF_ERR_OUT_FULL) }
        } else {
          return elf_err(out_err, "unsupported MIR opcode for elf-x64 writer", ELF_ERR_UNSUPPORTED_OP)
        }

        s += 1usize
      }
      bi += 1usize
    }

    // Resolve intra-function basic-block branch fixups now.
    let mut fx: usize = bb_fix_start
    while fx < fix_cnt[0usize] {
      if fix_kind[fx] == FIX_BB {
        let at: usize = fix_off[fx]
        let tbi: usize = fix_tgt[fx] as usize
        let rel: i32 = (bb_off[tbi] as i32) - ((at + 4usize) as i32)
        let _p: bool = em_u32_at(code.as_flat_mut(), at, rel as u32)
      }
      fx += 1usize
    }

    fi += 1usize
  }

  // Align rodata right after code on 8-byte boundary.
  while (cpos[0usize] & 7usize) != 0usize {
    if !em_u8(code.as_flat_mut(), &mut cpos, 0x90u8) { return elf_err(out_err, "code buffer overflow aligning rodata", ELF_ERR_OUT_FULL) }
  }
  let code_len: usize = cpos[0usize]
  let ro_len: usize = rpos[0usize]
  let entry_off: usize = if uses_bss { ELF_ENTRY_OFF + 56usize } else { ELF_ENTRY_OFF }
  let total_len: usize = entry_off + code_len + ro_len
  let ro_vaddr_base: u64 = ELF_BASE_VADDR + ((entry_off + code_len) as u64)
  let bss_vaddr_base: u64 = (ELF_BASE_VADDR + (total_len as u64) + 0xfffu64) & (0xfffffffffffff000u64)

  // Resolve all cross-function, runtime helper, rodata, and bss fixups.
  let mut fx: usize = 0usize
  while fx < fix_cnt[0usize] {
    let fk: i32 = fix_kind[fx]
    let at: usize = fix_off[fx]
    if fk == FIX_FN {
      let target_off: usize = fn_off[fix_tgt[fx] as usize]
      let rel: i32 = (target_off as i32) - ((at + 4usize) as i32)
      let _p: bool = em_u32_at(code.as_flat_mut(), at, rel as u32)
    } else if fk == FIX_RT {
      let target_off: usize = rt_offs[fix_tgt[fx] as usize]
      let rel: i32 = (target_off as i32) - ((at + 4usize) as i32)
      let _p: bool = em_u32_at(code.as_flat_mut(), at, rel as u32)
    } else if fk == FIX_RO {
      let abs_addr: u64 = ro_vaddr_base + (fix_tgt[fx] as u64)
      let _p: bool = em_u64_at(code.as_flat_mut(), at, abs_addr)
    } else if fk == FIX_BSS {
      let abs_addr: u64 = bss_vaddr_base + (fix_tgt[fx] as u64)
      let _p: bool = em_u64_at(code.as_flat_mut(), at, abs_addr)
    }
    fx += 1usize
  }

  if total_len > out_elf.len {
    return elf_err(out_err, "output ELF buffer too small", ELF_ERR_OUT_FULL)
  }

  // Zero ELF64 header + program header(s) (120B for 1 PT_LOAD, 176B for 2 PT_LOAD when uses_bss).
  let mut z: usize = 0usize
  while z < entry_off {
    out_elf[z] = 0u8
    z += 1usize
  }

  // Elf64_Ehdr
  out_elf[0usize] = 0x7fu8
  out_elf[1usize] = 0x45u8 // 'E'
  out_elf[2usize] = 0x4cu8 // 'L'
  out_elf[3usize] = 0x46u8 // 'F'
  out_elf[4usize] = 2u8    // ELFCLASS64
  out_elf[5usize] = 1u8    // ELFDATA2LSB
  out_elf[6usize] = 1u8    // EV_CURRENT
  out_elf[7usize] = 0u8    // ELFOSABI_NONE (SysV)
  let phnum: u16 = if uses_bss { 2u16 } else { 1u16 }
  let _e1: bool = em_u16_at(out_elf, 16usize, 2u16)    // e_type = ET_EXEC
  let _e2: bool = em_u16_at(out_elf, 18usize, 62u16)   // e_machine = EM_X86_64
  let _e3: bool = em_u32_at(out_elf, 20usize, 1u32)    // e_version = EV_CURRENT
  let _e4: bool = em_u64_at(out_elf, 24usize, ELF_BASE_VADDR + (entry_off as u64)) // e_entry
  let _e5: bool = em_u64_at(out_elf, 32usize, 64u64)   // e_phoff
  let _e6: bool = em_u16_at(out_elf, 52usize, 64u16)   // e_ehsize
  let _e7: bool = em_u16_at(out_elf, 54usize, 56u16)   // e_phentsize
  let _e8: bool = em_u16_at(out_elf, 56usize, phnum)   // e_phnum (1 or 2)
  let _e9: bool = em_u16_at(out_elf, 58usize, 64u16)   // e_shentsize

  // Elf64_Phdr[0] (PT_LOAD, PF_R | PF_X, vaddr 0x400000, align 0x1000)
  let _p1: bool = em_u32_at(out_elf, 64usize, 1u32)    // p_type = PT_LOAD
  let _p2: bool = em_u32_at(out_elf, 68usize, 5u32)    // p_flags = PF_R | PF_X
  let _p3: bool = em_u64_at(out_elf, 72usize, 0u64)    // p_offset = 0
  let _p4: bool = em_u64_at(out_elf, 80usize, ELF_BASE_VADDR) // p_vaddr
  let _p5: bool = em_u64_at(out_elf, 88usize, ELF_BASE_VADDR) // p_paddr
  let _p6: bool = em_u64_at(out_elf, 96usize, total_len as u64) // p_filesz
  let _p7: bool = em_u64_at(out_elf, 104usize, total_len as u64) // p_memsz
  let _p8: bool = em_u64_at(out_elf, 112usize, 0x1000u64) // p_align

  // Optional Elf64_Phdr[1] (PT_LOAD, PF_R | PF_W, zero-filled .bss page, p_filesz = 0, W^X preserved)
  if uses_bss {
    let _b1: bool = em_u32_at(out_elf, 120usize, 1u32)   // p_type = PT_LOAD
    let _b2: bool = em_u32_at(out_elf, 124usize, 6u32)   // p_flags = PF_R | PF_W
    let _b3: bool = em_u64_at(out_elf, 128usize, 0u64)   // p_offset = 0 (aligned mod 0x1000)
    let _b4: bool = em_u64_at(out_elf, 136usize, bss_vaddr_base) // p_vaddr
    let _b5: bool = em_u64_at(out_elf, 144usize, bss_vaddr_base) // p_paddr
    let _b6: bool = em_u64_at(out_elf, 152usize, 0u64)   // p_filesz = 0 (zero-filled anon page)
    let _b7: bool = em_u64_at(out_elf, 160usize, 0x1000u64) // p_memsz = 4096
    let _b8: bool = em_u64_at(out_elf, 168usize, 0x1000u64) // p_align = 0x1000
  }

  // Copy code + rodata into output buffer.
  let mut ci: usize = 0usize
  while ci < code_len {
    out_elf[entry_off + ci] = code[ci]
    ci += 1usize
  }
  let mut ri: usize = 0usize
  while ri < ro_len {
    out_elf[entry_off + code_len + ri] = ro[ri]
    ri += 1usize
  }

  total_len as i64
}
