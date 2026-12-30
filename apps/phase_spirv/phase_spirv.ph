// phase_spirv.ph
// Pure-Phase zero-unsafe Khronos SPIR-V (1.0..1.6) binary disassembler,
// structural/type/CFG/SSA-dominance static validator, fixpoint constant-folding
// + algebraic-identity + unreachable-block + DCE IR optimizer, deterministic
// roundtrip text assembler, built-in shader corpus, and matched-core benchmark.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Error Codes, SPIR-V Spec Opcodes & Enumerations
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_TRUNCATED: i32 = -2i32
const ERR_BAD_MAGIC: i32 = -3i32
const ERR_BAD_VERSION: i32 = -4i32
const ERR_BAD_BOUND: i32 = -5i32
const ERR_BAD_SCHEMA: i32 = -6i32
const ERR_BAD_WORDCOUNT: i32 = -7i32
const ERR_UNKNOWN_OPCODE: i32 = -8i32
const ERR_BAD_STRING: i32 = -9i32
const ERR_SECTION_ORDER: i32 = -10i32
const ERR_MISSING_MEM_MODEL: i32 = -11i32
const ERR_ID_OUT_OF_BOUND: i32 = -12i32
const ERR_DUP_RESULT_ID: i32 = -13i32
const ERR_UNDEF_ID: i32 = -14i32
const ERR_TYPE_INVALID: i32 = -15i32
const ERR_TYPE_MISMATCH: i32 = -16i32
const ERR_STRUCTURE: i32 = -17i32
const ERR_MISSING_TERMINATOR: i32 = -18i32
const ERR_INST_AFTER_TERM: i32 = -19i32
const ERR_UNCLOSED_FUNC: i32 = -20i32
const ERR_DOMINANCE: i32 = -21i32
const ERR_PHI_INVALID: i32 = -22i32
const ERR_ASM_SYNTAX: i32 = -23i32
const ERR_CAPACITY: i32 = -24i32
const ERR_OPT_INVALID: i32 = -25i32

// SPIR-V header magic numbers
const SPV_MAGIC_LE: u32 = 119734787u32    // 0x07230203
const SPV_MAGIC_BE: u32 = 50471687u32     // 0x03022307
const SPV_VER_1_0: u32 = 65536u32         // 0x00010000
const SPV_VER_1_5: u32 = 66816u32         // 0x00010500
const SPV_VER_1_6: u32 = 67072u32         // 0x00010600
const SPV_GEN_PHASE: u32 = 851979u32      // 0x000d000b

// Official Khronos SPIR-V Opcodes
const OP_NOP: u32 = 0u32
const OP_UNDEF: u32 = 1u32
const OP_SOURCE_CONTINUED: u32 = 2u32
const OP_SOURCE: u32 = 3u32
const OP_SOURCE_EXTENSION: u32 = 4u32
const OP_NAME: u32 = 5u32
const OP_MEMBER_NAME: u32 = 6u32
const OP_STRING: u32 = 7u32
const OP_LINE: u32 = 8u32
const OP_EXTENSION: u32 = 10u32
const OP_EXT_INST_IMPORT: u32 = 11u32
const OP_EXT_INST: u32 = 12u32
const OP_MEMORY_MODEL: u32 = 14u32
const OP_ENTRY_POINT: u32 = 15u32
const OP_EXECUTION_MODE: u32 = 16u32
const OP_CAPABILITY: u32 = 17u32

const OP_TYPE_VOID: u32 = 19u32
const OP_TYPE_BOOL: u32 = 20u32
const OP_TYPE_INT: u32 = 21u32
const OP_TYPE_FLOAT: u32 = 22u32
const OP_TYPE_VECTOR: u32 = 23u32
const OP_TYPE_MATRIX: u32 = 24u32
const OP_TYPE_ARRAY: u32 = 28u32
const OP_TYPE_RUNTIME_ARRAY: u32 = 29u32
const OP_TYPE_STRUCT: u32 = 30u32
const OP_TYPE_POINTER: u32 = 32u32
const OP_TYPE_FUNCTION: u32 = 33u32

const OP_CONSTANT_TRUE: u32 = 41u32
const OP_CONSTANT_FALSE: u32 = 42u32
const OP_CONSTANT: u32 = 43u32
const OP_CONSTANT_COMPOSITE: u32 = 44u32
const OP_CONSTANT_NULL: u32 = 46u32

const OP_FUNCTION: u32 = 54u32
const OP_FUNCTION_PARAMETER: u32 = 55u32
const OP_FUNCTION_END: u32 = 56u32
const OP_FUNCTION_CALL: u32 = 57u32

const OP_VARIABLE: u32 = 59u32
const OP_LOAD: u32 = 61u32
const OP_STORE: u32 = 62u32
const OP_ACCESS_CHAIN: u32 = 65u32

const OP_DECORATE: u32 = 71u32
const OP_MEMBER_DECORATE: u32 = 72u32

const OP_VECTOR_SHUFFLE: u32 = 79u32
const OP_COMPOSITE_CONSTRUCT: u32 = 80u32
const OP_COMPOSITE_EXTRACT: u32 = 81u32
const OP_COMPOSITE_INSERT: u32 = 82u32

const OP_CONVERT_F_TO_S: u32 = 110u32
const OP_CONVERT_S_TO_F: u32 = 111u32
const OP_CONVERT_U_TO_F: u32 = 112u32
const OP_BITCAST: u32 = 124u32

const OP_S_NEGATE: u32 = 126u32
const OP_F_NEGATE: u32 = 127u32
const OP_I_ADD: u32 = 128u32
const OP_F_ADD: u32 = 129u32
const OP_I_SUB: u32 = 130u32
const OP_F_SUB: u32 = 131u32
const OP_I_MUL: u32 = 132u32
const OP_F_MUL: u32 = 133u32
const OP_U_DIV: u32 = 134u32
const OP_S_DIV: u32 = 135u32
const OP_F_DIV: u32 = 136u32
const OP_VECTOR_TIMES_SCALAR: u32 = 142u32
const OP_MATRIX_TIMES_VECTOR: u32 = 145u32
const OP_DOT: u32 = 148u32

const OP_LOGICAL_EQUAL: u32 = 164u32
const OP_LOGICAL_NOT_EQUAL: u32 = 165u32
const OP_LOGICAL_OR: u32 = 166u32
const OP_LOGICAL_AND: u32 = 167u32
const OP_LOGICAL_NOT: u32 = 168u32
const OP_SELECT: u32 = 169u32

const OP_I_EQUAL: u32 = 170u32
const OP_I_NOT_EQUAL: u32 = 171u32
const OP_U_GREATER_THAN: u32 = 172u32
const OP_S_GREATER_THAN: u32 = 173u32
const OP_U_GREATER_THAN_EQUAL: u32 = 174u32
const OP_S_GREATER_THAN_EQUAL: u32 = 175u32
const OP_U_LESS_THAN: u32 = 176u32
const OP_S_LESS_THAN: u32 = 177u32
const OP_U_LESS_THAN_EQUAL: u32 = 178u32
const OP_S_LESS_THAN_EQUAL: u32 = 179u32
const OP_F_ORD_EQUAL: u32 = 180u32
const OP_F_ORD_NOT_EQUAL: u32 = 182u32
const OP_F_ORD_LESS_THAN: u32 = 184u32
const OP_F_ORD_GREATER_THAN: u32 = 186u32
const OP_F_ORD_LESS_THAN_EQUAL: u32 = 188u32
const OP_F_ORD_GREATER_THAN_EQUAL: u32 = 190u32

const OP_SHIFT_RIGHT_LOGICAL: u32 = 194u32
const OP_SHIFT_LEFT_LOGICAL: u32 = 196u32
const OP_BITWISE_OR: u32 = 197u32
const OP_BITWISE_XOR: u32 = 198u32
const OP_BITWISE_AND: u32 = 199u32

const OP_PHI: u32 = 245u32
const OP_LOOP_MERGE: u32 = 246u32
const OP_SELECTION_MERGE: u32 = 247u32
const OP_LABEL: u32 = 248u32
const OP_BRANCH: u32 = 249u32
const OP_BRANCH_CONDITIONAL: u32 = 250u32
const OP_SWITCH: u32 = 251u32
const OP_KILL: u32 = 252u32
const OP_RETURN: u32 = 253u32
const OP_RETURN_VALUE: u32 = 254u32
const OP_UNREACHABLE: u32 = 255u32

// Official SPIR-V Enumerations
const CAP_MATRIX: u32 = 0u32
const CAP_SHADER: u32 = 1u32
const CAP_GEOMETRY: u32 = 2u32
const CAP_TESSELLATION: u32 = 3u32
const CAP_ADDRESSES: u32 = 4u32
const CAP_LINKAGE: u32 = 5u32
const CAP_KERNEL: u32 = 6u32
const CAP_FLOAT64: u32 = 10u32
const CAP_INT64: u32 = 11u32

const ADDR_LOGICAL: u32 = 0u32
const ADDR_PHYSICAL32: u32 = 1u32
const ADDR_PHYSICAL64: u32 = 2u32

const MEM_SIMPLE: u32 = 0u32
const MEM_GLSL450: u32 = 1u32
const MEM_OPENCL: u32 = 2u32
const MEM_VULKAN: u32 = 3u32

const EXEC_VERTEX: u32 = 0u32
const EXEC_TESS_CTRL: u32 = 1u32
const EXEC_TESS_EVAL: u32 = 2u32
const EXEC_GEOMETRY: u32 = 3u32
const EXEC_FRAGMENT: u32 = 4u32
const EXEC_GLCOMPUTE: u32 = 5u32
const EXEC_KERNEL: u32 = 6u32

const EMODE_ORIGIN_UPPER_LEFT: u32 = 7u32
const EMODE_ORIGIN_LOWER_LEFT: u32 = 8u32
const EMODE_LOCAL_SIZE: u32 = 17u32

const SC_UNIFORM_CONSTANT: u32 = 0u32
const SC_INPUT: u32 = 1u32
const SC_UNIFORM: u32 = 2u32
const SC_OUTPUT: u32 = 3u32
const SC_WORKGROUP: u32 = 4u32
const SC_CROSS_WORKGROUP: u32 = 5u32
const SC_PRIVATE: u32 = 6u32
const SC_FUNCTION: u32 = 7u32
const SC_GENERIC: u32 = 8u32
const SC_PUSH_CONSTANT: u32 = 9u32
const SC_STORAGE_BUFFER: u32 = 12u32

const DEC_BLOCK: u32 = 2u32
const DEC_BUFFER_BLOCK: u32 = 3u32
const DEC_ARRAY_STRIDE: u32 = 6u32
const DEC_BUILTIN: u32 = 11u32
const DEC_LOCATION: u32 = 30u32
const DEC_BINDING: u32 = 33u32
const DEC_DESCRIPTOR_SET: u32 = 34u32
const DEC_OFFSET: u32 = 35u32

const BUILTIN_POSITION: u32 = 0u32
const BUILTIN_WORKGROUP_ID: u32 = 26u32
const BUILTIN_LOCAL_INVOCATION_ID: u32 = 27u32
const BUILTIN_GLOBAL_INVOCATION_ID: u32 = 28u32

// GLSL.std.450 instruction numbers
const GLSL_FABS: u32 = 4u32
const GLSL_POW: u32 = 26u32
const GLSL_SQRT: u32 = 31u32
const GLSL_INVERSE_SQRT: u32 = 32u32
const GLSL_FMIN: u32 = 37u32
const GLSL_FMAX: u32 = 40u32
const GLSL_FCLAMP: u32 = 43u32
const GLSL_NORMALIZE: u32 = 69u32
const GLSL_REFLECT: u32 = 71u32

// Definition kinds
const DK_NONE: u8 = 0u8
const DK_EXT_IMPORT: u8 = 1u8
const DK_STRING: u8 = 2u8
const DK_TYPE: u8 = 3u8
const DK_CONST: u8 = 4u8
const DK_GLOBAL_VAR: u8 = 5u8
const DK_FUNC: u8 = 6u8
const DK_PARAM: u8 = 7u8
const DK_LABEL: u8 = 8u8
const DK_LOCAL_VAR: u8 = 9u8
const DK_INST: u8 = 10u8

// Type kinds
const TY_NONE: u8 = 0u8
const TY_VOID: u8 = 1u8
const TY_BOOL: u8 = 2u8
const TY_INT: u8 = 3u8
const TY_FLOAT: u8 = 4u8
const TY_VEC: u8 = 5u8
const TY_MAT: u8 = 6u8
const TY_ARRAY: u8 = 7u8
const TY_RTARRAY: u8 = 8u8
const TY_STRUCT: u8 = 9u8
const TY_PTR: u8 = 10u8
const TY_FUNC: u8 = 11u8

// Constant kinds
const CK_NONE: u8 = 0u8
const CK_BOOL: u8 = 1u8
const CK_INT32: u8 = 2u8
const CK_FLOAT32: u8 = 3u8

// Static caps (fail-closed with ERR_CAPACITY, zero silent truncation)
const MAX_WORDS: usize = 16384usize
const MAX_INSTS: usize = 4096usize
const MAX_BOUND: usize = 4096usize
const MAX_BLOCKS: usize = 256usize
const MAX_FUNCS: usize = 64usize
const MAX_CFG_EDGES: usize = 1024usize
const MAX_TEXT_BYTES: usize = 524288usize
const MAX_FILE_BYTES: usize = 4194304usize
const NONE_U32: u32 = 4294967295u32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// ============================================================================
// 2. Low-Level I/O, ANSI Color (NO_COLOR), Hashing, Formatting
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if rc == ERR_BAD_VERSION { return "ERR_BAD_VERSION" }
  if rc == ERR_BAD_BOUND { return "ERR_BAD_BOUND" }
  if rc == ERR_BAD_SCHEMA { return "ERR_BAD_SCHEMA" }
  if rc == ERR_BAD_WORDCOUNT { return "ERR_BAD_WORDCOUNT" }
  if rc == ERR_UNKNOWN_OPCODE { return "ERR_UNKNOWN_OPCODE" }
  if rc == ERR_BAD_STRING { return "ERR_BAD_STRING" }
  if rc == ERR_SECTION_ORDER { return "ERR_SECTION_ORDER" }
  if rc == ERR_MISSING_MEM_MODEL { return "ERR_MISSING_MEM_MODEL" }
  if rc == ERR_ID_OUT_OF_BOUND { return "ERR_ID_OUT_OF_BOUND" }
  if rc == ERR_DUP_RESULT_ID { return "ERR_DUP_RESULT_ID" }
  if rc == ERR_UNDEF_ID { return "ERR_UNDEF_ID" }
  if rc == ERR_TYPE_INVALID { return "ERR_TYPE_INVALID" }
  if rc == ERR_TYPE_MISMATCH { return "ERR_TYPE_MISMATCH" }
  if rc == ERR_STRUCTURE { return "ERR_STRUCTURE" }
  if rc == ERR_MISSING_TERMINATOR { return "ERR_MISSING_TERMINATOR" }
  if rc == ERR_INST_AFTER_TERM { return "ERR_INST_AFTER_TERM" }
  if rc == ERR_UNCLOSED_FUNC { return "ERR_UNCLOSED_FUNC" }
  if rc == ERR_DOMINANCE { return "ERR_DOMINANCE" }
  if rc == ERR_PHI_INVALID { return "ERR_PHI_INVALID" }
  if rc == ERR_ASM_SYNTAX { return "ERR_ASM_SYNTAX" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_OPT_INVALID { return "ERR_OPT_INVALID" }
  "ERR_UNKNOWN"
}

fn report_err(rc: i32) -> i32 {
  stderr_str("phase_spirv error: "); stderr_str(err_name(rc)); stderr_str("\n")
  1i32
}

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

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> () {
  if len > 0usize && off <= buf.len() && len <= buf.len() - off {
    let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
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

fn fnv1a_u64(seed: u64, val: u64) -> u64 {
  let mut h: u64 = seed
  let mut v: u64 = val
  for _i in 0usize..8usize {
    h = wrapping_mul(h ^ (v & 255u64), FNV_PRIME)
    v = v >> 8u64
  }
  h
}

fn fnv1a_u32(seed: u64, val: u32) -> u64 {
  let mut h: u64 = seed
  h = wrapping_mul(h ^ ((val & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((val >> 8u32) & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((val >> 16u32) & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((val >> 24u32) & 255u32) as u64), FNV_PRIME)
  h
}

fn fnv1a_bytes(seed: u64, buf: &[u8], len: usize) -> u64 {
  let mut h: u64 = seed
  let n: usize = buf.len()
  let lim: usize = if len <= n { len } else { n }
  if n >= 65536usize && lim < 65536usize {
    let mut i: usize = 0usize
    while i + 4usize <= lim {
      h = wrapping_mul(h ^ (buf[i & 65535usize] as u64), FNV_PRIME)
      h = wrapping_mul(h ^ (buf[(i + 1usize) & 65535usize] as u64), FNV_PRIME)
      h = wrapping_mul(h ^ (buf[(i + 2usize) & 65535usize] as u64), FNV_PRIME)
      h = wrapping_mul(h ^ (buf[(i + 3usize) & 65535usize] as u64), FNV_PRIME)
      i = i + 4usize
    }
    while i < lim {
      h = wrapping_mul(h ^ (buf[i & 65535usize] as u64), FNV_PRIME)
      i = i + 1usize
    }
    return h
  }
  for i in 0usize..lim {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
  }
  h
}

fn fnv1a_words(seed: u64, words: &[u32], len: usize) -> u64 {
  let mut h: u64 = seed
  let n: usize = words.len()
  if len <= n {
    for i in 0usize..len {
      h = fnv1a_u32(h, words[i])
    }
  } else {
    for i in 0usize..n {
      h = fnv1a_u32(h, words[i])
    }
  }
  h
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  let cap: usize = buf.len()
  if val < 10u64 {
    if off < cap { buf[off] = (48u64 + val) as u8 }
    return 1usize
  }
  if val < 100u64 {
    if off + 1usize < cap {
      buf[off] = (48u64 + (val / 10u64)) as u8
      buf[off + 1usize] = (48u64 + (val % 10u64)) as u8
    }
    return 2usize
  }
  if val < 1000u64 {
    if off + 2usize < cap {
      buf[off] = (48u64 + (val / 100u64)) as u8
      buf[off + 1usize] = (48u64 + ((val / 10u64) % 10u64)) as u8
      buf[off + 2usize] = (48u64 + (val % 10u64)) as u8
    }
    return 3usize
  }
  let mut n: usize = 0usize
  let mut v: u64 = val
  while v > 0u64 {
    if off + n < cap { buf[off + n] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
    n = n + 1usize
  }
  if off + n <= cap {
    let half: usize = n / 2usize
    for i in 0usize..half {
      let a: usize = off + i
      let b: usize = off + n - 1usize - i
      let tmp: u8 = buf[a]
      buf[a] = buf[b]
      buf[b] = tmp
    }
  }
  n
}

fn hex_nibble(v: u8) -> u8 {
  let x: u8 = v & 15u8
  if x < 10u8 { 48u8 + x } else { 87u8 + x }
}

fn write_hex32(buf: &mut [u8], off: usize, val: u32) -> usize {
  for i in 0usize..8usize {
    let sh: u32 = ((7usize - i) * 4usize) as u32
    let nib: u8 = ((val >> sh) & 15u32) as u8
    if off + i < buf.len() { buf[off + i] = hex_nibble(nib) }
  }
  8usize
}

fn write_hex64(buf: &mut [u8], off: usize, val: u64) -> usize {
  for i in 0usize..16usize {
    let sh: u64 = ((15usize - i) * 4usize) as u64
    let nib: u8 = ((val >> sh) & 15u64) as u8
    if off + i < buf.len() { buf[off + i] = hex_nibble(nib) }
  }
  16usize
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let _n: usize = write_hex64(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_f64_2(v: f64) -> () {
  region r {
    let mut b = alloc<u8>(64usize) in r
    let mut p: usize = 0usize
    let mut x: f64 = v
    if x < 0.0f64 {
      b[p] = 45u8
      p = p + 1usize
      x = 0.0f64 - x
    }
    let scaled: u64 = (x * 100.0f64 + 0.5f64) as u64
    let whole: u64 = scaled / 100u64
    let frac: u64 = scaled % 100u64
    p = p + write_u64_dec(b, p, whole)
    b[p] = 46u8; p = p + 1usize
    b[p] = (48u64 + (frac / 10u64)) as u8; p = p + 1usize
    b[p] = (48u64 + (frac % 10u64)) as u8; p = p + 1usize
    let _w: i64 = write_stdout_bytes(&b[0usize..p])
  }
}

fn buf_push_byte(buf: &mut [u8], pos: &mut [usize], ch: u8) -> bool
  requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  if p >= buf.len() { return false }
  buf[p] = ch
  pos[0usize] = p + 1usize
  true
}

fn fast_u32_dec(buf: &mut [u8], p_in: usize, val: u32) -> usize
  requires buf.len() >= 65536usize
{
  let mut p: usize = p_in
  if val < 10u32 {
    buf[p & 65535usize] = (48u32 + val) as u8
    return p + 1usize
  }
  if val < 100u32 {
    buf[p & 65535usize] = (48u32 + (val / 10u32)) as u8
    buf[(p + 1usize) & 65535usize] = (48u32 + (val % 10u32)) as u8
    return p + 2usize
  }
  if val < 1000u32 {
    let q: u32 = val / 100u32
    let r: u32 = val - q * 100u32
    buf[p & 65535usize] = (48u32 + q) as u8
    buf[(p + 1usize) & 65535usize] = (48u32 + (r / 10u32)) as u8
    buf[(p + 2usize) & 65535usize] = (48u32 + (r % 10u32)) as u8
    return p + 3usize
  }
  let mut n: usize = 0usize
  let mut v: u32 = val
  while v > 0u32 {
    buf[(p + n) & 65535usize] = (48u32 + (v % 10u32)) as u8
    v = v / 10u32
    n = n + 1usize
  }
  let half: usize = n / 2usize
  for i in 0usize..half {
    let a: usize = (p + i) & 65535usize
    let b: usize = (p + n - 1usize - i) & 65535usize
    let tmp: u8 = buf[a]
    buf[a] = buf[b]
    buf[b] = tmp
  }
  p + n
}

fn fast_push_id(buf: &mut [u8], p_in: usize, id: u32) -> usize
  requires buf.len() >= 65536usize
{
  buf[p_in & 65535usize] = 37u8
  fast_u32_dec(buf, p_in + 1usize, id)
}

fn fast_push_slice(dst: &mut [u8], p_in: usize, src: &[u8], off: usize, len: usize) -> usize
  requires dst.len() >= 65536usize
{
  let sn: usize = src.len()
  if off + len > sn { return p_in }
  for i in 0usize..len {
    dst[(p_in + i) & 65535usize] = src[off + i]
  }
  p_in + len
}

fn buf_push_str(buf: &mut [u8], pos: &mut [usize], s: str) -> bool {
  let n: usize = s.len()
  let p: usize = pos[0usize]
  if p + n > buf.len() { return false }
  for i in 0usize..n { buf[p + i] = str_byte(s, i) }
  pos[0usize] = p + n
  true
}

fn buf_push_u64(buf: &mut [u8], pos: &mut [usize], v: u64) -> bool
  requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  if buf.len() >= 65536usize && p < 65512usize && v < 4294967296u64 {
    pos[0usize] = fast_u32_dec(buf, p, v as u32)
    return true
  }
  if p + 24usize > buf.len() { return false }
  let n: usize = write_u64_dec(buf, p, v)
  pos[0usize] = p + n
  true
}

fn buf_push_hex32(buf: &mut [u8], pos: &mut [usize], v: u32) -> bool {
  let p: usize = pos[0usize]
  if p + 10usize > buf.len() { return false }
  buf[p] = 48u8
  buf[p + 1usize] = 120u8
  let _n: usize = write_hex32(buf, p + 2usize, v)
  pos[0usize] = p + 10usize
  true
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() { return false }
  if off + len > buf.len() { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  v as i64
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen >= 4095usize || plen > path.len() { return ERR_IO }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > dst.len() {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let _s: i64 = lseek_fd(fd, 0i64, seek_set())
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want {
    let r: i64 = read_fd_range(fd, &mut dst[got..want], want - got)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  return OK
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], slen: usize) -> i32 {
  if plen == 0usize || plen >= 4095usize || plen > path.len() || slen > src.len() { return ERR_IO }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < slen {
    let w: i64 = write_fd_range(fd, &src[sent..slen], slen - sent)
    if w <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  return OK
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  (buf[off] as u32) |
  ((buf[off + 1usize] as u32) << 8u32) |
  ((buf[off + 2usize] as u32) << 16u32) |
  ((buf[off + 3usize] as u32) << 24u32)
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
  ((buf[off] as u32) << 24u32) |
  ((buf[off + 1usize] as u32) << 16u32) |
  ((buf[off + 2usize] as u32) << 8u32) |
  (buf[off + 3usize] as u32)
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn encode_words_le(words: &[u32], nwords: usize, out_bytes: &mut [u8]) -> usize {
  for i in 0usize..nwords {
    write_u32_le(out_bytes, i * 4usize, words[i])
  }
  nwords * 4usize
}

// Decode raw SPIR-V binary bytes into host u32 words (auto endian-swap BE 0x03022307).
fn decode_spv_bytes(bytes: &[u8], blen: usize, out_words: &mut [u32], out_nwords: &mut [usize]) -> i32
  requires out_words.len() >= 16384usize && out_nwords.len() >= 1usize
{
  if blen < 20usize || (blen % 4usize) != 0usize || blen > bytes.len() { return ERR_TRUNCATED }
  let nw: usize = blen / 4usize
  if nw > 16384usize { return ERR_CAPACITY }
  let m_le: u32 = read_u32_le(bytes, 0usize)
  if m_le == SPV_MAGIC_LE {
    for i in 0usize..nw {
      let bi: usize = i * 4usize
      out_words[i & 16383usize] = (bytes[bi] as u32) |
        ((bytes[bi + 1usize] as u32) << 8u32) |
        ((bytes[bi + 2usize] as u32) << 16u32) |
        ((bytes[bi + 3usize] as u32) << 24u32)
    }
    out_nwords[0usize] = nw
    return OK
  }
  if m_le == SPV_MAGIC_BE {
    for i in 0usize..nw {
      out_words[i] = read_u32_be(bytes, i * 4usize)
    }
    out_nwords[0usize] = nw
    return OK
  }
  ERR_BAD_MAGIC
}

fn f32_is_finite_bits(bits: u32) -> bool {
  ((bits >> 23u32) & 255u32) != 255u32
}

fn f32_is_zero_bits(bits: u32) -> bool {
  (bits & 2147483647u32) == 0u32
}

// ============================================================================
// 3. SPIR-V Opcode Metadata & Symbolic Mnemonic Tables
// ============================================================================

fn op_has_result_type(op: u32) -> bool {
  if op == OP_UNDEF || op == OP_EXT_INST { return true }
  if op == OP_CONSTANT_TRUE || op == OP_CONSTANT_FALSE || op == OP_CONSTANT ||
     op == OP_CONSTANT_COMPOSITE || op == OP_CONSTANT_NULL { return true }
  if op == OP_FUNCTION || op == OP_FUNCTION_PARAMETER || op == OP_FUNCTION_CALL { return true }
  if op == OP_VARIABLE || op == OP_LOAD || op == OP_ACCESS_CHAIN { return true }
  if op == OP_VECTOR_SHUFFLE || op == OP_COMPOSITE_CONSTRUCT ||
     op == OP_COMPOSITE_EXTRACT || op == OP_COMPOSITE_INSERT { return true }
  if op == OP_CONVERT_F_TO_S || op == OP_CONVERT_S_TO_F || op == OP_CONVERT_U_TO_F ||
     op == OP_BITCAST { return true }
  if (op >= OP_S_NEGATE && op <= OP_F_DIV) ||
     op == OP_VECTOR_TIMES_SCALAR || op == OP_MATRIX_TIMES_VECTOR || op == OP_DOT { return true }
  if op >= OP_LOGICAL_EQUAL && op <= OP_S_LESS_THAN_EQUAL { return true }
  if op == OP_F_ORD_EQUAL || op == OP_F_ORD_NOT_EQUAL || op == OP_F_ORD_LESS_THAN ||
     op == OP_F_ORD_GREATER_THAN || op == OP_F_ORD_LESS_THAN_EQUAL || op == OP_F_ORD_GREATER_THAN_EQUAL { return true }
  if op == OP_SHIFT_RIGHT_LOGICAL || op == OP_SHIFT_LEFT_LOGICAL ||
     op == OP_BITWISE_OR || op == OP_BITWISE_XOR || op == OP_BITWISE_AND { return true }
  if op == OP_PHI { return true }
  false
}

fn op_has_result_id(op: u32) -> bool {
  if op_has_result_type(op) { return true }
  if op == OP_STRING || op == OP_EXT_INST_IMPORT || op == OP_LABEL { return true }
  if op == OP_TYPE_VOID || op == OP_TYPE_BOOL || op == OP_TYPE_INT || op == OP_TYPE_FLOAT ||
     op == OP_TYPE_VECTOR || op == OP_TYPE_MATRIX || op == OP_TYPE_ARRAY ||
     op == OP_TYPE_RUNTIME_ARRAY || op == OP_TYPE_STRUCT || op == OP_TYPE_POINTER ||
     op == OP_TYPE_FUNCTION { return true }
  false
}

fn op_is_type(op: u32) -> bool {
  op == OP_TYPE_VOID || op == OP_TYPE_BOOL || op == OP_TYPE_INT || op == OP_TYPE_FLOAT ||
  op == OP_TYPE_VECTOR || op == OP_TYPE_MATRIX || op == OP_TYPE_ARRAY ||
  op == OP_TYPE_RUNTIME_ARRAY || op == OP_TYPE_STRUCT || op == OP_TYPE_POINTER ||
  op == OP_TYPE_FUNCTION
}

fn op_is_const(op: u32) -> bool {
  op == OP_CONSTANT_TRUE || op == OP_CONSTANT_FALSE || op == OP_CONSTANT ||
  op == OP_CONSTANT_COMPOSITE || op == OP_CONSTANT_NULL || op == OP_UNDEF
}

fn op_is_terminator(op: u32) -> bool {
  op == OP_BRANCH || op == OP_BRANCH_CONDITIONAL || op == OP_SWITCH ||
  op == OP_KILL || op == OP_RETURN || op == OP_RETURN_VALUE || op == OP_UNREACHABLE
}

// SPIR-V Spec Section 2.4 logical layout section ID (0..9), or 255 if unknown.
fn op_section(op: u32) -> u8 {
  if op == OP_CAPABILITY { return 0u8 }
  if op == OP_EXTENSION { return 1u8 }
  if op == OP_EXT_INST_IMPORT { return 2u8 }
  if op == OP_MEMORY_MODEL { return 3u8 }
  if op == OP_ENTRY_POINT { return 4u8 }
  if op == OP_EXECUTION_MODE { return 5u8 }
  if op == OP_STRING || op == OP_SOURCE_EXTENSION || op == OP_SOURCE || op == OP_SOURCE_CONTINUED { return 6u8 }
  if op == OP_NAME || op == OP_MEMBER_NAME { return 7u8 }
  if op == OP_DECORATE || op == OP_MEMBER_DECORATE { return 8u8 }
  if op_is_type(op) || op_is_const(op) || op == OP_VARIABLE { return 9u8 }
  if op == OP_FUNCTION || op == OP_FUNCTION_PARAMETER || op == OP_FUNCTION_END ||
     op == OP_LABEL || op == OP_NOP || op == OP_LINE || op == OP_EXT_INST ||
     op == OP_FUNCTION_CALL || op == OP_LOAD || op == OP_STORE || op == OP_ACCESS_CHAIN ||
     op == OP_VECTOR_SHUFFLE || op == OP_COMPOSITE_CONSTRUCT || op == OP_COMPOSITE_EXTRACT ||
     op == OP_COMPOSITE_INSERT || op == OP_CONVERT_F_TO_S || op == OP_CONVERT_S_TO_F ||
     op == OP_CONVERT_U_TO_F || op == OP_BITCAST ||
     (op >= OP_S_NEGATE && op <= OP_F_DIV) ||
     op == OP_VECTOR_TIMES_SCALAR || op == OP_MATRIX_TIMES_VECTOR || op == OP_DOT ||
     (op >= OP_LOGICAL_EQUAL && op <= OP_S_LESS_THAN_EQUAL) ||
     op == OP_F_ORD_EQUAL || op == OP_F_ORD_NOT_EQUAL || op == OP_F_ORD_LESS_THAN ||
     op == OP_F_ORD_GREATER_THAN || op == OP_F_ORD_LESS_THAN_EQUAL || op == OP_F_ORD_GREATER_THAN_EQUAL ||
     op == OP_SHIFT_RIGHT_LOGICAL || op == OP_SHIFT_LEFT_LOGICAL ||
     op == OP_BITWISE_OR || op == OP_BITWISE_XOR || op == OP_BITWISE_AND ||
     op == OP_PHI || op == OP_LOOP_MERGE || op == OP_SELECTION_MERGE ||
     op_is_terminator(op) { return 10u8 }
  255u8
}

// Minimum word count (0 means unknown opcode)
fn op_min_words(op: u32) -> u32 {
  if op == OP_NOP || op == OP_FUNCTION_END || op == OP_KILL || op == OP_RETURN || op == OP_UNREACHABLE { return 1u32 }
  if op == OP_CAPABILITY || op == OP_EXTENSION || op == OP_SOURCE_CONTINUED || op == OP_SOURCE_EXTENSION ||
     op == OP_TYPE_VOID || op == OP_TYPE_BOOL || op == OP_LABEL || op == OP_BRANCH || op == OP_RETURN_VALUE { return 2u32 }
  if op == OP_UNDEF || op == OP_SOURCE || op == OP_NAME || op == OP_STRING || op == OP_EXT_INST_IMPORT ||
     op == OP_MEMORY_MODEL || op == OP_EXECUTION_MODE || op == OP_TYPE_FLOAT || op == OP_TYPE_RUNTIME_ARRAY ||
     op == OP_TYPE_STRUCT || op == OP_TYPE_FUNCTION || op == OP_CONSTANT_TRUE || op == OP_CONSTANT_FALSE ||
     op == OP_CONSTANT_NULL || op == OP_FUNCTION_PARAMETER || op == OP_STORE || op == OP_DECORATE ||
     op == OP_SELECTION_MERGE || op == OP_SWITCH { return 3u32 }
  if op == OP_MEMBER_NAME || op == OP_LINE || op == OP_ENTRY_POINT || op == OP_TYPE_INT ||
     op == OP_TYPE_VECTOR || op == OP_TYPE_MATRIX || op == OP_TYPE_ARRAY || op == OP_TYPE_POINTER ||
     op == OP_CONSTANT || op == OP_CONSTANT_COMPOSITE || op == OP_VARIABLE || op == OP_LOAD ||
     op == OP_ACCESS_CHAIN || op == OP_MEMBER_DECORATE || op == OP_COMPOSITE_CONSTRUCT ||
     op == OP_COMPOSITE_EXTRACT || op == OP_CONVERT_F_TO_S || op == OP_CONVERT_S_TO_F ||
     op == OP_CONVERT_U_TO_F || op == OP_BITCAST || op == OP_S_NEGATE || op == OP_F_NEGATE ||
     op == OP_LOGICAL_NOT || op == OP_LOOP_MERGE || op == OP_BRANCH_CONDITIONAL || op == OP_FUNCTION_CALL { return 4u32 }
  if op == OP_EXT_INST || op == OP_FUNCTION || op == OP_COMPOSITE_INSERT ||
     op == OP_I_ADD || op == OP_F_ADD || op == OP_I_SUB || op == OP_F_SUB ||
     op == OP_I_MUL || op == OP_F_MUL || op == OP_U_DIV || op == OP_S_DIV || op == OP_F_DIV ||
     op == OP_VECTOR_TIMES_SCALAR || op == OP_MATRIX_TIMES_VECTOR || op == OP_DOT ||
     op == OP_LOGICAL_EQUAL || op == OP_LOGICAL_NOT_EQUAL || op == OP_LOGICAL_OR || op == OP_LOGICAL_AND ||
     (op >= OP_I_EQUAL && op <= OP_S_LESS_THAN_EQUAL) ||
     op == OP_F_ORD_EQUAL || op == OP_F_ORD_NOT_EQUAL || op == OP_F_ORD_LESS_THAN ||
     op == OP_F_ORD_GREATER_THAN || op == OP_F_ORD_LESS_THAN_EQUAL || op == OP_F_ORD_GREATER_THAN_EQUAL ||
     op == OP_SHIFT_RIGHT_LOGICAL || op == OP_SHIFT_LEFT_LOGICAL ||
     op == OP_BITWISE_OR || op == OP_BITWISE_XOR || op == OP_BITWISE_AND ||
     op == OP_PHI || op == OP_VECTOR_SHUFFLE { return 5u32 }
  if op == OP_SELECT { return 6u32 }
  0u32
}

// Exact word count for fixed-width ops (0 means variable-width)
fn op_exact_words(op: u32) -> u32 {
  if op == OP_NOP || op == OP_FUNCTION_END || op == OP_KILL || op == OP_RETURN || op == OP_UNREACHABLE { return 1u32 }
  if op == OP_CAPABILITY || op == OP_TYPE_VOID || op == OP_TYPE_BOOL || op == OP_LABEL ||
     op == OP_BRANCH || op == OP_RETURN_VALUE { return 2u32 }
  if op == OP_UNDEF || op == OP_MEMORY_MODEL || op == OP_TYPE_FLOAT || op == OP_TYPE_RUNTIME_ARRAY ||
     op == OP_CONSTANT_TRUE || op == OP_CONSTANT_FALSE || op == OP_CONSTANT_NULL ||
     op == OP_FUNCTION_PARAMETER || op == OP_SELECTION_MERGE { return 3u32 }
  if op == OP_LINE || op == OP_TYPE_INT || op == OP_TYPE_VECTOR || op == OP_TYPE_MATRIX ||
     op == OP_TYPE_ARRAY || op == OP_TYPE_POINTER || op == OP_CONVERT_F_TO_S ||
     op == OP_CONVERT_S_TO_F || op == OP_CONVERT_U_TO_F || op == OP_BITCAST ||
     op == OP_S_NEGATE || op == OP_F_NEGATE || op == OP_LOGICAL_NOT || op == OP_LOOP_MERGE { return 4u32 }
  if op == OP_FUNCTION ||
     op == OP_I_ADD || op == OP_F_ADD || op == OP_I_SUB || op == OP_F_SUB ||
     op == OP_I_MUL || op == OP_F_MUL || op == OP_U_DIV || op == OP_S_DIV || op == OP_F_DIV ||
     op == OP_VECTOR_TIMES_SCALAR || op == OP_MATRIX_TIMES_VECTOR || op == OP_DOT ||
     op == OP_LOGICAL_EQUAL || op == OP_LOGICAL_NOT_EQUAL || op == OP_LOGICAL_OR || op == OP_LOGICAL_AND ||
     (op >= OP_I_EQUAL && op <= OP_S_LESS_THAN_EQUAL) ||
     op == OP_F_ORD_EQUAL || op == OP_F_ORD_NOT_EQUAL || op == OP_F_ORD_LESS_THAN ||
     op == OP_F_ORD_GREATER_THAN || op == OP_F_ORD_LESS_THAN_EQUAL || op == OP_F_ORD_GREATER_THAN_EQUAL ||
     op == OP_SHIFT_RIGHT_LOGICAL || op == OP_SHIFT_LEFT_LOGICAL ||
     op == OP_BITWISE_OR || op == OP_BITWISE_XOR || op == OP_BITWISE_AND { return 5u32 }
  if op == OP_SELECT { return 6u32 }
  0u32
}

// Packed opcode / enum / disasm metadata tables ("<id>:<name>|")
const OPCODE_TABLE: str =
  "0:OpNop|1:OpUndef|2:OpSourceContinued|3:OpSource|4:OpSourceExtension|5:OpName|6:OpMemberName|7:OpString|8:OpLine|10:OpExtension|11:OpExtInstImport|12:OpExtInst|14:OpMemoryModel|15:OpEntryPoint|16:OpExecutionMode|17:OpCapability|19:OpTypeVoid|20:OpTypeBool|21:OpTypeInt|22:OpTypeFloat|23:OpTypeVector|24:OpTypeMatrix|28:OpTypeArray|29:OpTypeRuntimeArray|30:OpTypeStruct|32:OpTypePointer|33:OpTypeFunction|41:OpConstantTrue|42:OpConstantFalse|43:OpConstant|44:OpConstantComposite|46:OpConstantNull|54:OpFunction|55:OpFunctionParameter|56:OpFunctionEnd|57:OpFunctionCall|59:OpVariable|61:OpLoad|62:OpStore|65:OpAccessChain|71:OpDecorate|72:OpMemberDecorate|79:OpVectorShuffle|80:OpCompositeConstruct|81:OpCompositeExtract|82:OpCompositeInsert|110:OpConvertFToS|111:OpConvertSToF|112:OpConvertUToF|124:OpBitcast|126:OpSNegate|127:OpFNegate|128:OpIAdd|129:OpFAdd|130:OpISub|131:OpFSub|132:OpIMul|133:OpFMul|134:OpUDiv|135:OpSDiv|136:OpFDiv|142:OpVectorTimesScalar|145:OpMatrixTimesVector|148:OpDot|164:OpLogicalEqual|165:OpLogicalNotEqual|166:OpLogicalOr|167:OpLogicalAnd|168:OpLogicalNot|169:OpSelect|170:OpIEqual|171:OpINotEqual|172:OpUGreaterThan|173:OpSGreaterThan|174:OpUGreaterThanEqual|175:OpSGreaterThanEqual|176:OpULessThan|177:OpSLessThan|178:OpULessThanEqual|179:OpSLessThanEqual|180:OpFOrdEqual|182:OpFOrdNotEqual|184:OpFOrdLessThan|186:OpFOrdGreaterThan|188:OpFOrdLessThanEqual|190:OpFOrdGreaterThanEqual|194:OpShiftRightLogical|196:OpShiftLeftLogical|197:OpBitwiseOr|198:OpBitwiseXor|199:OpBitwiseAnd|245:OpPhi|246:OpLoopMerge|247:OpSelectionMerge|248:OpLabel|249:OpBranch|250:OpBranchConditional|251:OpSwitch|252:OpKill|253:OpReturn|254:OpReturnValue|255:OpUnreachable|"

const ENUM_TABLE: str =
  "0:None|0:Matrix|1:Shader|2:Geometry|3:Tessellation|4:Addresses|5:Linkage|6:Kernel|10:Float64|11:Int64|0:Logical|1:Physical32|2:Physical64|0:Simple|1:GLSL450|2:OpenCL|3:Vulkan|0:Vertex|1:TessellationControl|2:TessellationEvaluation|4:Fragment|5:GLCompute|7:OriginUpperLeft|8:OriginLowerLeft|17:LocalSize|0:UniformConstant|1:Input|2:Uniform|3:Output|4:Workgroup|5:CrossWorkgroup|6:Private|7:Function|8:Generic|9:PushConstant|12:StorageBuffer|2:Block|3:BufferBlock|6:ArrayStride|11:BuiltIn|30:Location|33:Binding|34:DescriptorSet|35:Offset|0:Position|26:WorkgroupId|27:LocalInvocationId|28:GlobalInvocationId|1:Inline|2:DontInline|4:Pure|8:Const|1:Flatten|2:DontFlatten|1:Unroll|2:DontUnroll|4:FAbs|26:Pow|31:Sqrt|32:InverseSqrt|37:FMin|40:FMax|43:FClamp|69:Normalize|71:Reflect|"

const META_TABLE: str =
  "10:Matrix|11:Shader|12:Geometry|13:Tessellation|14:Addresses|15:Linkage|16:Kernel|20:Float64|21:Int64|24:Logical|25:Physical32|26:Physical64|28:Simple|29:GLSL450|30:OpenCL|31:Vulkan|33:Vertex|34:TessellationControl|35:TessellationEvaluation|36:Geometry|37:Fragment|38:GLCompute|39:Kernel|41:OriginUpperLeft|42:OriginLowerLeft|43:LocalSize|45:UniformConstant|46:Input|47:Uniform|48:Output|49:Workgroup|50:CrossWorkgroup|51:Private|52:Function|53:Generic|54:PushConstant|57:StorageBuffer|59:Block|60:BufferBlock|61:ArrayStride|62:BuiltIn|63:Location|64:Binding|65:DescriptorSet|66:Offset|68:Position|69:WorkgroupId|70:LocalInvocationId|71:GlobalInvocationId|73:None|74:Inline|75:DontInline|76:Pure|77:Const|79:Flatten|80:DontFlatten|83:Unroll|84:DontUnroll|87:FAbs|88:Pow|89:Sqrt|90:InverseSqrt|91:FMin|92:FMax|93:FClamp|94:Normalize|95:Reflect|"

fn tbl_lookup_id(tbl: str, buf: &[u8], off: usize, len: usize) -> u32 {
  let n: usize = tbl.len()
  if len == 0usize || off + len > buf.len() { return NONE_U32 }
  let mut i: usize = 0usize
  while i < n {
    let mut id: u32 = 0u32
    while i < n && str_byte(tbl, i) != 58u8 {
      id = id * 10u32 + ((str_byte(tbl, i) - 48u8) as u32)
      i = i + 1usize
    }
    if i >= n { break }
    i = i + 1usize
    let start: usize = i
    while i < n && str_byte(tbl, i) != 124u8 { i = i + 1usize }
    if i - start == len {
      let mut eq: bool = true
      for k in 0usize..len {
        if buf[off + k] != str_byte(tbl, start + k) { eq = false; break }
      }
      if eq { return id }
    }
    i = i + 1usize
  }
  NONE_U32
}

fn tbl_init_slots(tbl: str, dt_buf: &mut [u8], dt_pos: &mut [usize], offs: &mut [u32], lens: &mut [u32]) -> () {
  let n: usize = tbl.len()
  let mut i: usize = 0usize
  while i < n {
    let mut id: usize = 0usize
    while i < n && str_byte(tbl, i) != 58u8 {
      id = id * 10usize + ((str_byte(tbl, i) - 48u8) as usize)
      i = i + 1usize
    }
    if i >= n { break }
    i = i + 1usize
    let start: usize = i
    while i < n && str_byte(tbl, i) != 124u8 { i = i + 1usize }
    let slen: usize = i - start
    let p: usize = dt_pos[0usize]
    if id < offs.len() && id < lens.len() && p + slen <= dt_buf.len() {
      for k in 0usize..slen { dt_buf[p + k] = str_byte(tbl, start + k) }
      offs[id] = p as u32
      lens[id] = slen as u32
      dt_pos[0usize] = p + slen
    }
    i = i + 1usize
  }
}

fn lookup_opcode(buf: &[u8], off: usize, len: usize) -> u32 {
  if len < 5usize { return NONE_U32 }
  tbl_lookup_id(OPCODE_TABLE, buf, off, len)
}

fn lookup_enum_word(buf: &[u8], off: usize, len: usize) -> u32 {
  tbl_lookup_id(ENUM_TABLE, buf, off, len)
}

// Validate a NUL-terminated SPIR-V literal string starting at words[start..end].
// Returns number of words consumed (>0), or 0 if malformed.
fn spv_string_words(words: &[u32], start: usize, end: usize) -> usize {
  if start >= end { return 0usize }
  let mut wi: usize = start
  while wi < end {
    let w: u32 = words[wi]
    let b0: u32 = w & 255u32
    let b1: u32 = (w >> 8u32) & 255u32
    let b2: u32 = (w >> 16u32) & 255u32
    let b3: u32 = (w >> 24u32) & 255u32
    if b0 == 0u32 {
      if b1 != 0u32 || b2 != 0u32 || b3 != 0u32 { return 0usize }
      return (wi - start) + 1usize
    }
    if b1 == 0u32 {
      if b2 != 0u32 || b3 != 0u32 { return 0usize }
      return (wi - start) + 1usize
    }
    if b2 == 0u32 {
      if b3 != 0u32 { return 0usize }
      return (wi - start) + 1usize
    }
    if b3 == 0u32 {
      return (wi - start) + 1usize
    }
    wi = wi + 1usize
  }
  0usize
}

// ============================================================================
// 4. Full Khronos SPIR-V Static Validator (Layout, Types, CFG, SSA Dominance)
// ============================================================================

fn dom_intersect(idom_rpo: &[u32], b1_in: u32, b2_in: u32) -> u32
  requires idom_rpo.len() >= 256usize
{
  let mut f1: u32 = b1_in
  let mut f2: u32 = b2_in
  while f1 != f2 {
    while f1 > f2 { f1 = idom_rpo[(f1 & 255u32) as usize] }
    while f2 > f1 { f2 = idom_rpo[(f2 & 255u32) as usize] }
  }
  f1
}

fn rpo_dominates(idom_rpo: &[u32], r_def: u32, r_use: u32) -> bool
  requires idom_rpo.len() >= 256usize
{
  if r_def == NONE_U32 || r_use == NONE_U32 { return false }
  if r_def == r_use { return true }
  if r_def > r_use { return false }
  let mut cur: u32 = r_use
  while cur > r_def {
    let nxt: u32 = idom_rpo[(cur & 255u32) as usize]
    if nxt == NONE_U32 || nxt >= cur { return false }
    cur = nxt
  }
  cur == r_def
}

fn is_int_or_ivec(ty_kind: &[u8], ty_sub: &[u32], t: u32) -> bool
  requires ty_kind.len() >= 4096usize && ty_sub.len() >= 4096usize
{
  let ti: usize = (t & 4095u32) as usize
  let k: u8 = ty_kind[ti]
  if k == TY_INT { return true }
  if k == TY_VEC {
    let sub: u32 = ty_sub[ti]
    return ty_kind[(sub & 4095u32) as usize] == TY_INT
  }
  false
}

fn is_float_or_fvec(ty_kind: &[u8], ty_sub: &[u32], t: u32) -> bool
  requires ty_kind.len() >= 4096usize && ty_sub.len() >= 4096usize
{
  let ti: usize = (t & 4095u32) as usize
  let k: u8 = ty_kind[ti]
  if k == TY_FLOAT { return true }
  if k == TY_VEC {
    let sub: u32 = ty_sub[ti]
    return ty_kind[(sub & 4095u32) as usize] == TY_FLOAT
  }
  false
}

fn is_bool_or_bvec(ty_kind: &[u8], ty_sub: &[u32], t: u32) -> bool
  requires ty_kind.len() >= 4096usize && ty_sub.len() >= 4096usize
{
  let ti: usize = (t & 4095u32) as usize
  let k: u8 = ty_kind[ti]
  if k == TY_BOOL { return true }
  if k == TY_VEC {
    let sub: u32 = ty_sub[ti]
    return ty_kind[(sub & 4095u32) as usize] == TY_BOOL
  }
  false
}

// Check that result_type is Bool (if operand is scalar) or Vec(Bool, N) (if operand is Vec(_, N)).
fn cmp_result_matches(ty_kind: &[u8], ty_sub: &[u32], ty_aux: &[u32], res_t: u32, op_t: u32) -> bool
  requires ty_kind.len() >= 4096usize && ty_sub.len() >= 4096usize && ty_aux.len() >= 4096usize
{
  let ri: usize = (res_t & 4095u32) as usize
  let oi: usize = (op_t & 4095u32) as usize
  if ty_kind[oi] == TY_VEC {
    if ty_kind[ri] != TY_VEC { return false }
    if ty_aux[ri] != ty_aux[oi] { return false }
    return ty_kind[(ty_sub[ri] & 4095u32) as usize] == TY_BOOL
  }
  ty_kind[ri] == TY_BOOL
}

// Check SSA dominance for a single non-phi operand ID used at (cur_func, cur_blk, cur_inst_idx).
fn check_ssa_use(
  use_id: u32, bound: u32,
  cur_func: u32, cur_blk: u32, cur_inst_idx: u32,
  def_kind: &[u8], id_func: &[u32], id_block: &[u32], id_pos: &[u32],
  rpo_num: &[u32], idom_rpo: &[u32]
) -> i32
  requires def_kind.len() >= 4096usize && id_func.len() >= 4096usize && id_block.len() >= 4096usize && id_pos.len() >= 4096usize && rpo_num.len() >= 256usize && idom_rpo.len() >= 256usize
{
  if use_id == 0u32 || use_id >= bound { return ERR_ID_OUT_OF_BOUND }
  let ui: usize = (use_id & 4095u32) as usize
  let dk: u8 = def_kind[ui]
  if dk == DK_NONE { return ERR_UNDEF_ID }
  // Module-scope constants, global vars, functions, types, ext imports dominate everything
  if dk == DK_CONST || dk == DK_GLOBAL_VAR || dk == DK_FUNC ||
     dk == DK_EXT_IMPORT || dk == DK_STRING || dk == DK_TYPE { return OK }
  // Function parameter dominates the whole function it belongs to
  if dk == DK_PARAM {
    if id_func[ui] != cur_func { return ERR_DOMINANCE }
    return OK
  }
  if dk == DK_LOCAL_VAR || dk == DK_INST {
    if id_func[ui] != cur_func { return ERR_DOMINANCE }
    let def_blk: u32 = id_block[ui]
    if def_blk == cur_blk {
      if id_pos[ui] >= cur_inst_idx { return ERR_DOMINANCE }
      return OK
    }
    if !rpo_dominates(idom_rpo, rpo_num[(def_blk & 255u32) as usize], rpo_num[(cur_blk & 255u32) as usize]) {
      return ERR_DOMINANCE
    }
    return OK
  }
  ERR_TYPE_MISMATCH
}

fn check_val_id(id: u32, bound: u32, def_kind: &[u8]) -> i32
  requires def_kind.len() >= 4096usize
{
  if id == 0u32 || id >= bound { return ERR_ID_OUT_OF_BOUND }
  let dk: u8 = def_kind[(id & 4095u32) as usize]
  if dk == DK_NONE { return ERR_UNDEF_ID }
  if dk == DK_CONST || dk == DK_GLOBAL_VAR || dk == DK_PARAM ||
     dk == DK_LOCAL_VAR || dk == DK_INST { return OK }
  ERR_TYPE_MISMATCH
}

// Full SPIR-V static validator using caller-provided flat scratch buffers (zero heap churn).
// Scratch sizes required:
//   inst_off, inst_len: MAX_INSTS
//   def_kind, ty_kind, const_kind: MAX_BOUND
//   id_type, id_inst, id_func, id_block, id_pos, ty_sub, ty_aux, const_val, func_ty_id: MAX_BOUND
//   blk_label_id, blk_start, blk_end, blk_term_inst, blk_pred_cnt, blk_succ_cnt,
//   blk_pred_head, blk_succ_head, rpo_num, rpo_order, idom_rpo, dfs_blk, dfs_si, dfs_vis: MAX_BLOCKS
//   cfg_succ, cfg_pred: MAX_CFG_EDGES
//   fn_start, fn_end, fn_id: MAX_FUNCS
// out_stats[0..8]: [version, bound, ninsts, nfuncs, total_blocks, reach_blocks, ntypes, nconsts]
fn spv_validate_arena(
  words: &[u32], nwords: usize,
  inst_off: &mut [u32], inst_len: &mut [u32],
  def_kind: &mut [u8], id_type: &mut [u32], id_inst: &mut [u32],
  id_func: &mut [u32], id_block: &mut [u32], id_pos: &mut [u32],
  ty_kind: &mut [u8], ty_sub: &mut [u32], ty_aux: &mut [u32],
  const_kind: &mut [u8], const_val: &mut [u32], func_ty_id: &mut [u32],
  blk_label_id: &mut [u32], blk_start: &mut [u32], blk_end: &mut [u32],
  blk_term_inst: &mut [u32], blk_succ_head: &mut [u32], blk_succ_cnt: &mut [u32],
  blk_pred_head: &mut [u32], blk_pred_cnt: &mut [u32], blk_pred_cur: &mut [u32],
  cfg_succ: &mut [u32], cfg_pred: &mut [u32],
  rpo_num: &mut [u32], rpo_order: &mut [u32], idom_rpo: &mut [u32],
  dfs_blk: &mut [u32], dfs_si: &mut [u32], dfs_vis: &mut [u8],
  fn_start: &mut [u32], fn_end: &mut [u32], fn_id: &mut [u32],
  out_stats: &mut [u64]
) -> i32
  requires words.len() >= 16384usize && inst_off.len() >= 4096usize && inst_len.len() >= 4096usize && def_kind.len() >= 4096usize && id_type.len() >= 4096usize && id_inst.len() >= 4096usize && id_func.len() >= 4096usize && id_block.len() >= 4096usize && id_pos.len() >= 4096usize && ty_kind.len() >= 4096usize && ty_sub.len() >= 4096usize && ty_aux.len() >= 4096usize && const_kind.len() >= 4096usize && const_val.len() >= 4096usize && func_ty_id.len() >= 4096usize && blk_label_id.len() >= 256usize && blk_start.len() >= 256usize && blk_end.len() >= 256usize && blk_term_inst.len() >= 256usize && blk_succ_head.len() >= 256usize && blk_succ_cnt.len() >= 256usize && blk_pred_head.len() >= 256usize && blk_pred_cnt.len() >= 256usize && blk_pred_cur.len() >= 256usize && cfg_succ.len() >= 1024usize && cfg_pred.len() >= 1024usize && rpo_num.len() >= 256usize && rpo_order.len() >= 256usize && idom_rpo.len() >= 256usize && dfs_blk.len() >= 256usize && dfs_si.len() >= 256usize && dfs_vis.len() >= 256usize && fn_start.len() >= 64usize && fn_end.len() >= 64usize && fn_id.len() >= 64usize && out_stats.len() >= 8usize
{
  if nwords < 5usize || nwords > words.len() || nwords > 16384usize { return ERR_TRUNCATED }
  if words[(0usize) & 16383usize] != SPV_MAGIC_LE { return ERR_BAD_MAGIC }
  let ver: u32 = words[(1usize) & 16383usize]
  let major: u32 = (ver >> 16u32) & 255u32
  let minor: u32 = (ver >> 8u32) & 255u32
  if (ver & 4278190335u32) != 0u32 || major != 1u32 || minor > 6u32 { return ERR_BAD_VERSION }
  let bound: u32 = words[(3usize) & 16383usize]
  if bound == 0u32 { return ERR_BAD_BOUND }
  if (bound as usize) > 4096usize { return ERR_CAPACITY }
  if words[(4usize) & 16383usize] != 0u32 { return ERR_BAD_SCHEMA }

  let bu: usize = bound as usize
  if bu <= 4096usize {
    for i in 0usize..bu {
      def_kind[(i) & 4095usize] = DK_NONE
      id_type[(i) & 4095usize] = 0u32
      id_inst[(i) & 4095usize] = NONE_U32
      id_func[(i) & 4095usize] = NONE_U32
      id_block[(i) & 4095usize] = NONE_U32
      id_pos[(i) & 4095usize] = NONE_U32
      ty_kind[(i) & 4095usize] = TY_NONE
      ty_sub[(i) & 4095usize] = 0u32
      ty_aux[(i) & 4095usize] = 0u32
      const_kind[(i) & 4095usize] = CK_NONE
      const_val[(i) & 4095usize] = 0u32
      func_ty_id[(i) & 4095usize] = 0u32
    }
  }

  // Pass 1: Frame instructions, check section ordering, function/block structure,
  // unique result IDs, and populate ID definition tables.
  let mut pos: usize = 5usize
  let mut ninsts: usize = 0usize
  let mut cur_sec: u8 = 0u8
  let mut mem_model_cnt: u32 = 0u32
  let mut in_func: bool = false
  let mut in_block: bool = false
  let mut saw_term: bool = false
  let mut seen_non_param: bool = false
  let mut seen_non_phi: bool = false
  let mut seen_non_local_var: bool = false
  let mut cur_fn_idx: usize = 0usize
  let mut cur_blk_in_fn: u32 = 0u32
  let mut nfuncs: usize = 0usize
  let mut ntypes: u64 = 0u64
  let mut nconsts: u64 = 0u64
  let mut total_blocks: u64 = 0u64

  while pos < nwords {
    if ninsts >= MAX_INSTS { return ERR_CAPACITY }
    let hdr: u32 = words[(pos) & 16383usize]
    let wc: u32 = hdr >> 16u32
    let op: u32 = hdr & 65535u32
    if wc == 0u32 { return ERR_BAD_WORDCOUNT }
    if pos + (wc as usize) > nwords { return ERR_TRUNCATED }

    let min_w: u32 = op_min_words(op)
    if min_w == 0u32 { return ERR_UNKNOWN_OPCODE }
    if wc < min_w { return ERR_BAD_WORDCOUNT }
    let ex_w: u32 = op_exact_words(op)
    if ex_w != 0u32 && wc != ex_w { return ERR_BAD_WORDCOUNT }

    let sec: u8 = op_section(op)
    if sec == 255u8 { return ERR_UNKNOWN_OPCODE }

    // Special case: OpVariable can appear in Section 9 (global) OR inside function entry block (Function SC)
    if op == OP_VARIABLE {
      if wc != 4u32 && wc != 5u32 { return ERR_BAD_WORDCOUNT }
      if !in_func {
        if cur_sec > 9u8 { return ERR_SECTION_ORDER }
        cur_sec = 9u8
        if words[(pos + 3usize) & 16383usize] == SC_FUNCTION { return ERR_STRUCTURE }
      } else {
        if !in_block || saw_term { return ERR_STRUCTURE }
        if cur_blk_in_fn != 0u32 { return ERR_STRUCTURE }
        if seen_non_local_var { return ERR_STRUCTURE }
        if words[(pos + 3usize) & 16383usize] != SC_FUNCTION { return ERR_STRUCTURE }
      }
    } else if !in_func {
      if sec == 10u8 {
        if op != OP_FUNCTION { return ERR_SECTION_ORDER }
        if cur_sec > 10u8 { return ERR_SECTION_ORDER }
        cur_sec = 10u8
      } else {
        if sec < cur_sec { return ERR_SECTION_ORDER }
        cur_sec = sec
      }
      if op == OP_MEMORY_MODEL {
        mem_model_cnt = mem_model_cnt + 1u32
        if mem_model_cnt > 1u32 { return ERR_SECTION_ORDER }
      }
    } else {
      // Inside a function body: only Section 10 ops (and OpVariable handled above) allowed
      if sec != 10u8 { return ERR_SECTION_ORDER }
      if op == OP_FUNCTION { return ERR_UNCLOSED_FUNC }
    }

    // String literal validation for string-bearing opcodes
    let iend: usize = pos + (wc as usize)
    if op == OP_EXTENSION || op == OP_SOURCE_EXTENSION || op == OP_SOURCE_CONTINUED {
      let sw: usize = spv_string_words(words, pos + 1usize, iend)
      if sw == 0usize || (pos + 1usize + sw) != iend { return ERR_BAD_STRING }
    } else if op == OP_EXT_INST_IMPORT || op == OP_STRING || op == OP_NAME {
      let sw: usize = spv_string_words(words, pos + 2usize, iend)
      if sw == 0usize || (pos + 2usize + sw) != iend { return ERR_BAD_STRING }
    } else if op == OP_MEMBER_NAME {
      let sw: usize = spv_string_words(words, pos + 3usize, iend)
      if sw == 0usize || (pos + 3usize + sw) != iend { return ERR_BAD_STRING }
    } else if op == OP_ENTRY_POINT {
      let sw: usize = spv_string_words(words, pos + 3usize, iend)
      if sw == 0usize { return ERR_BAD_STRING }
    }

    // Function & basic block state machine
    if op == OP_FUNCTION {
      if nfuncs >= MAX_FUNCS { return ERR_CAPACITY }
      in_func = true
      in_block = false
      saw_term = false
      seen_non_param = false
      cur_fn_idx = nfuncs
      fn_start[(nfuncs) & 63usize] = ninsts as u32
      fn_id[(nfuncs) & 63usize] = words[(pos + 2usize) & 16383usize]
      cur_blk_in_fn = 0u32
      nfuncs = nfuncs + 1usize
    } else if op == OP_FUNCTION_PARAMETER {
      if !in_func || seen_non_param || in_block { return ERR_STRUCTURE }
    } else if op == OP_LABEL {
      if !in_func { return ERR_STRUCTURE }
      if in_block && !saw_term { return ERR_MISSING_TERMINATOR }
      if in_block {
        cur_blk_in_fn = cur_blk_in_fn + 1u32
      } else {
        cur_blk_in_fn = 0u32
      }
      if (cur_blk_in_fn as usize) >= MAX_BLOCKS { return ERR_CAPACITY }
      in_block = true
      saw_term = false
      seen_non_param = true
      seen_non_phi = false
      seen_non_local_var = false
      total_blocks = total_blocks + 1u64
    } else if op == OP_FUNCTION_END {
      if !in_func { return ERR_STRUCTURE }
      if in_block && !saw_term { return ERR_MISSING_TERMINATOR }
      fn_end[(cur_fn_idx) & 63usize] = ninsts as u32
      in_func = false
      in_block = false
      saw_term = false
    } else if in_func {
      if !in_block { return ERR_STRUCTURE }
      if saw_term { return ERR_INST_AFTER_TERM }
      if op == OP_PHI {
        if seen_non_phi { return ERR_PHI_INVALID }
        if ((wc - 3u32) % 2u32) != 0u32 { return ERR_BAD_WORDCOUNT }
      } else if op != OP_LINE && op != OP_NOP {
        seen_non_phi = true
      }
      if op != OP_VARIABLE && op != OP_LINE && op != OP_NOP {
        seen_non_local_var = true
      }
      if op_is_terminator(op) {
        saw_term = true
      }
    }

    // Record instruction bounds
    inst_off[(ninsts) & 4095usize] = pos as u32
    inst_len[(ninsts) & 4095usize] = wc

    // Register Result ID and check bounds & uniqueness
    if op_has_result_id(op) {
      let has_rt: bool = op_has_result_type(op)
      let res_id: u32 = if has_rt { words[(pos + 2usize) & 16383usize] } else { words[(pos + 1usize) & 16383usize] }
      if res_id == 0u32 || res_id >= bound { return ERR_ID_OUT_OF_BOUND }
      if def_kind[(res_id as usize) & 4095usize] != DK_NONE { return ERR_DUP_RESULT_ID }
      if has_rt {
        let rt: u32 = words[(pos + 1usize) & 16383usize]
        if rt == 0u32 || rt >= bound { return ERR_ID_OUT_OF_BOUND }
        id_type[(res_id as usize) & 4095usize] = rt
      }
      id_inst[(res_id as usize) & 4095usize] = ninsts as u32
      id_pos[(res_id as usize) & 4095usize] = ninsts as u32
      if op == OP_EXT_INST_IMPORT {
        def_kind[(res_id as usize) & 4095usize] = DK_EXT_IMPORT
      } else if op == OP_STRING {
        def_kind[(res_id as usize) & 4095usize] = DK_STRING
      } else if op_is_type(op) {
        def_kind[(res_id as usize) & 4095usize] = DK_TYPE
        ntypes = ntypes + 1u64
      } else if op_is_const(op) {
        def_kind[(res_id as usize) & 4095usize] = DK_CONST
        nconsts = nconsts + 1u64
      } else if op == OP_VARIABLE {
        if in_func {
          def_kind[(res_id as usize) & 4095usize] = DK_LOCAL_VAR
          id_func[(res_id as usize) & 4095usize] = cur_fn_idx as u32
          id_block[(res_id as usize) & 4095usize] = cur_blk_in_fn
        } else {
          def_kind[(res_id as usize) & 4095usize] = DK_GLOBAL_VAR
        }
      } else if op == OP_FUNCTION {
        def_kind[(res_id as usize) & 4095usize] = DK_FUNC
        func_ty_id[(res_id as usize) & 4095usize] = words[(pos + 4usize) & 16383usize]
      } else if op == OP_FUNCTION_PARAMETER {
        def_kind[(res_id as usize) & 4095usize] = DK_PARAM
        id_func[(res_id as usize) & 4095usize] = cur_fn_idx as u32
      } else if op == OP_LABEL {
        def_kind[(res_id as usize) & 4095usize] = DK_LABEL
        id_func[(res_id as usize) & 4095usize] = cur_fn_idx as u32
        id_block[(res_id as usize) & 4095usize] = cur_blk_in_fn
      } else {
        def_kind[(res_id as usize) & 4095usize] = DK_INST
        id_func[(res_id as usize) & 4095usize] = cur_fn_idx as u32
        id_block[(res_id as usize) & 4095usize] = cur_blk_in_fn
      }
    }

    ninsts = ninsts + 1usize
    pos = iend
  }

  if in_func { return ERR_UNCLOSED_FUNC }
  if mem_model_cnt != 1u32 { return ERR_MISSING_MEM_MODEL }

  // Pass 2: Validate Section 0..9 declarations (types, constants, global vars, entry points, annotations).
  for ii in 0usize..ninsts {
    let off: usize = inst_off[(ii) & 4095usize] as usize
    let wc: usize = inst_len[(ii) & 4095usize] as usize
    let op: u32 = words[(off) & 16383usize] & 65535u32

    if op == OP_MEMORY_MODEL {
      let am: u32 = words[(off + 1usize) & 16383usize]
      let mm: u32 = words[(off + 2usize) & 16383usize]
      if am > 2u32 && am != 5348u32 { return ERR_STRUCTURE }
      if mm > 3u32 { return ERR_STRUCTURE }
    } else if op == OP_ENTRY_POINT {
      let ep: u32 = words[(off + 2usize) & 16383usize]
      if ep == 0u32 || ep >= bound { return ERR_ID_OUT_OF_BOUND }
      if def_kind[(ep as usize) & 4095usize] != DK_FUNC { return ERR_STRUCTURE }
      let sw: usize = spv_string_words(words, off + 3usize, off + wc)
      let mut k: usize = off + 3usize + sw
      while k < off + wc {
        let iface: u32 = words[(k) & 16383usize]
        if iface == 0u32 || iface >= bound { return ERR_ID_OUT_OF_BOUND }
        if def_kind[(iface as usize) & 4095usize] != DK_GLOBAL_VAR { return ERR_STRUCTURE }
        k = k + 1usize
      }
    } else if op == OP_EXECUTION_MODE {
      let ep: u32 = words[(off + 1usize) & 16383usize]
      if ep == 0u32 || ep >= bound { return ERR_ID_OUT_OF_BOUND }
      if def_kind[(ep as usize) & 4095usize] != DK_FUNC { return ERR_STRUCTURE }
    } else if op == OP_NAME || op == OP_MEMBER_NAME || op == OP_DECORATE || op == OP_MEMBER_DECORATE {
      let tgt: u32 = words[(off + 1usize) & 16383usize]
      if tgt == 0u32 || tgt >= bound { return ERR_ID_OUT_OF_BOUND }
      if def_kind[(tgt as usize) & 4095usize] == DK_NONE { return ERR_UNDEF_ID }
      if op == OP_MEMBER_NAME || op == OP_MEMBER_DECORATE {
        if def_kind[(tgt as usize) & 4095usize] != DK_TYPE { return ERR_TYPE_MISMATCH }
      }
    } else if op == OP_TYPE_VOID {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      ty_kind[(tid) & 4095usize] = TY_VOID
    } else if op == OP_TYPE_BOOL {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      ty_kind[(tid) & 4095usize] = TY_BOOL
    } else if op == OP_TYPE_INT {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      let w: u32 = words[(off + 2usize) & 16383usize]
      let sg: u32 = words[(off + 3usize) & 16383usize]
      if (w != 8u32 && w != 16u32 && w != 32u32 && w != 64u32) || sg > 1u32 { return ERR_TYPE_INVALID }
      ty_kind[(tid) & 4095usize] = TY_INT
      ty_sub[(tid) & 4095usize] = w
      ty_aux[(tid) & 4095usize] = sg
    } else if op == OP_TYPE_FLOAT {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      let w: u32 = words[(off + 2usize) & 16383usize]
      if w != 16u32 && w != 32u32 && w != 64u32 { return ERR_TYPE_INVALID }
      ty_kind[(tid) & 4095usize] = TY_FLOAT
      ty_sub[(tid) & 4095usize] = w
    } else if op == OP_TYPE_VECTOR {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      let ct: u32 = words[(off + 2usize) & 16383usize]
      let cnt: u32 = words[(off + 3usize) & 16383usize]
      if ct == 0u32 || ct >= bound { return ERR_ID_OUT_OF_BOUND }
      let ck: u8 = ty_kind[(ct as usize) & 4095usize]
      if ck != TY_BOOL && ck != TY_INT && ck != TY_FLOAT { return ERR_TYPE_INVALID }
      if cnt < 2u32 || cnt > 4u32 { return ERR_TYPE_INVALID }
      ty_kind[(tid) & 4095usize] = TY_VEC
      ty_sub[(tid) & 4095usize] = ct
      ty_aux[(tid) & 4095usize] = cnt
    } else if op == OP_TYPE_MATRIX {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      let col_t: u32 = words[(off + 2usize) & 16383usize]
      let cols: u32 = words[(off + 3usize) & 16383usize]
      if col_t == 0u32 || col_t >= bound { return ERR_ID_OUT_OF_BOUND }
      if ty_kind[(col_t as usize) & 4095usize] != TY_VEC { return ERR_TYPE_INVALID }
      if ty_kind[(ty_sub[(col_t as usize) & 4095usize] as usize) & 4095usize] != TY_FLOAT { return ERR_TYPE_INVALID }
      if cols < 2u32 || cols > 4u32 { return ERR_TYPE_INVALID }
      ty_kind[(tid) & 4095usize] = TY_MAT
      ty_sub[(tid) & 4095usize] = col_t
      ty_aux[(tid) & 4095usize] = cols
    } else if op == OP_TYPE_ARRAY {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      let el_t: u32 = words[(off + 2usize) & 16383usize]
      let len_id: u32 = words[(off + 3usize) & 16383usize]
      if el_t == 0u32 || el_t >= bound || len_id == 0u32 || len_id >= bound { return ERR_ID_OUT_OF_BOUND }
      if ty_kind[(el_t as usize) & 4095usize] == TY_NONE || ty_kind[(el_t as usize) & 4095usize] == TY_VOID { return ERR_TYPE_INVALID }
      if const_kind[(len_id as usize) & 4095usize] != CK_INT32 || const_val[(len_id as usize) & 4095usize] == 0u32 { return ERR_TYPE_INVALID }
      ty_kind[(tid) & 4095usize] = TY_ARRAY
      ty_sub[(tid) & 4095usize] = el_t
      ty_aux[(tid) & 4095usize] = const_val[(len_id as usize) & 4095usize]
    } else if op == OP_TYPE_RUNTIME_ARRAY {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      let el_t: u32 = words[(off + 2usize) & 16383usize]
      if el_t == 0u32 || el_t >= bound { return ERR_ID_OUT_OF_BOUND }
      if ty_kind[(el_t as usize) & 4095usize] == TY_NONE || ty_kind[(el_t as usize) & 4095usize] == TY_VOID { return ERR_TYPE_INVALID }
      ty_kind[(tid) & 4095usize] = TY_RTARRAY
      ty_sub[(tid) & 4095usize] = el_t
    } else if op == OP_TYPE_STRUCT {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      let nmem: usize = wc - 2usize
      for m in 0usize..nmem {
        let mt: u32 = words[(off + 2usize + m) & 16383usize]
        if mt == 0u32 || mt >= bound { return ERR_ID_OUT_OF_BOUND }
        if ty_kind[(mt as usize) & 4095usize] == TY_NONE || ty_kind[(mt as usize) & 4095usize] == TY_VOID { return ERR_TYPE_INVALID }
      }
      ty_kind[(tid) & 4095usize] = TY_STRUCT
      ty_aux[(tid) & 4095usize] = nmem as u32
    } else if op == OP_TYPE_POINTER {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      let sc: u32 = words[(off + 2usize) & 16383usize]
      let pt: u32 = words[(off + 3usize) & 16383usize]
      if pt == 0u32 || pt >= bound { return ERR_ID_OUT_OF_BOUND }
      if ty_kind[(pt as usize) & 4095usize] == TY_NONE { return ERR_TYPE_INVALID }
      ty_kind[(tid) & 4095usize] = TY_PTR
      ty_sub[(tid) & 4095usize] = pt
      ty_aux[(tid) & 4095usize] = sc
    } else if op == OP_TYPE_FUNCTION {
      let tid: usize = words[(off + 1usize) & 16383usize] as usize
      let rt: u32 = words[(off + 2usize) & 16383usize]
      if rt == 0u32 || rt >= bound { return ERR_ID_OUT_OF_BOUND }
      if ty_kind[(rt as usize) & 4095usize] == TY_NONE { return ERR_TYPE_INVALID }
      let np: usize = wc - 3usize
      for p in 0usize..np {
        let pt: u32 = words[(off + 3usize + p) & 16383usize]
        if pt == 0u32 || pt >= bound { return ERR_ID_OUT_OF_BOUND }
        if ty_kind[(pt as usize) & 4095usize] == TY_NONE || ty_kind[(pt as usize) & 4095usize] == TY_VOID { return ERR_TYPE_INVALID }
      }
      ty_kind[(tid) & 4095usize] = TY_FUNC
      ty_sub[(tid) & 4095usize] = rt
      ty_aux[(tid) & 4095usize] = np as u32
    } else if op == OP_CONSTANT_TRUE || op == OP_CONSTANT_FALSE {
      let rt: u32 = words[(off + 1usize) & 16383usize]
      let cid: usize = words[(off + 2usize) & 16383usize] as usize
      if ty_kind[(rt as usize) & 4095usize] != TY_BOOL { return ERR_TYPE_MISMATCH }
      const_kind[(cid) & 4095usize] = CK_BOOL
      const_val[(cid) & 4095usize] = if op == OP_CONSTANT_TRUE { 1u32 } else { 0u32 }
    } else if op == OP_CONSTANT {
      let rt: u32 = words[(off + 1usize) & 16383usize]
      let cid: usize = words[(off + 2usize) & 16383usize] as usize
      let tk: u8 = ty_kind[(rt as usize) & 4095usize]
      if tk != TY_INT && tk != TY_FLOAT { return ERR_TYPE_MISMATCH }
      let bw: u32 = ty_sub[(rt as usize) & 4095usize]
      let need_w: usize = if bw == 64u32 { 5usize } else { 4usize }
      if wc != need_w { return ERR_BAD_WORDCOUNT }
      if bw == 32u32 {
        const_kind[(cid) & 4095usize] = if tk == TY_INT { CK_INT32 } else { CK_FLOAT32 }
        const_val[(cid) & 4095usize] = words[(off + 3usize) & 16383usize]
      }
    } else if op == OP_CONSTANT_COMPOSITE {
      let rt: u32 = words[(off + 1usize) & 16383usize]
      let tk: u8 = ty_kind[(rt as usize) & 4095usize]
      let nc: usize = wc - 3usize
      if tk == TY_VEC {
        if nc != (ty_aux[(rt as usize) & 4095usize] as usize) { return ERR_TYPE_MISMATCH }
        let ct: u32 = ty_sub[(rt as usize) & 4095usize]
        for c in 0usize..nc {
          let cid: u32 = words[(off + 3usize + c) & 16383usize]
          if cid == 0u32 || cid >= bound { return ERR_ID_OUT_OF_BOUND }
          if def_kind[(cid as usize) & 4095usize] != DK_CONST || id_type[(cid as usize) & 4095usize] != ct { return ERR_TYPE_MISMATCH }
        }
      } else if tk == TY_MAT {
        if nc != (ty_aux[(rt as usize) & 4095usize] as usize) { return ERR_TYPE_MISMATCH }
        let col_t: u32 = ty_sub[(rt as usize) & 4095usize]
        for c in 0usize..nc {
          let cid: u32 = words[(off + 3usize + c) & 16383usize]
          if cid == 0u32 || cid >= bound { return ERR_ID_OUT_OF_BOUND }
          if def_kind[(cid as usize) & 4095usize] != DK_CONST || id_type[(cid as usize) & 4095usize] != col_t { return ERR_TYPE_MISMATCH }
        }
      } else if tk == TY_ARRAY {
        if nc != (ty_aux[(rt as usize) & 4095usize] as usize) { return ERR_TYPE_MISMATCH }
        let el_t: u32 = ty_sub[(rt as usize) & 4095usize]
        for c in 0usize..nc {
          let cid: u32 = words[(off + 3usize + c) & 16383usize]
          if cid == 0u32 || cid >= bound { return ERR_ID_OUT_OF_BOUND }
          if def_kind[(cid as usize) & 4095usize] != DK_CONST || id_type[(cid as usize) & 4095usize] != el_t { return ERR_TYPE_MISMATCH }
        }
      } else if tk == TY_STRUCT {
        if nc != (ty_aux[(rt as usize) & 4095usize] as usize) { return ERR_TYPE_MISMATCH }
        let st_off: usize = inst_off[(id_inst[(rt as usize) & 4095usize] as usize) & 4095usize] as usize
        for c in 0usize..nc {
          let cid: u32 = words[(off + 3usize + c) & 16383usize]
          if cid == 0u32 || cid >= bound { return ERR_ID_OUT_OF_BOUND }
          let mt: u32 = words[(st_off + 2usize + c) & 16383usize]
          if def_kind[(cid as usize) & 4095usize] != DK_CONST || id_type[(cid as usize) & 4095usize] != mt { return ERR_TYPE_MISMATCH }
        }
      } else {
        return ERR_TYPE_MISMATCH
      }
    } else if op == OP_CONSTANT_NULL || op == OP_UNDEF {
      let rt: u32 = words[(off + 1usize) & 16383usize]
      if ty_kind[(rt as usize) & 4095usize] == TY_NONE || ty_kind[(rt as usize) & 4095usize] == TY_VOID { return ERR_TYPE_MISMATCH }
    } else if op == OP_VARIABLE {
      let rt: u32 = words[(off + 1usize) & 16383usize]
      let sc: u32 = words[(off + 3usize) & 16383usize]
      if ty_kind[(rt as usize) & 4095usize] != TY_PTR { return ERR_TYPE_MISMATCH }
      if ty_aux[(rt as usize) & 4095usize] != sc { return ERR_TYPE_MISMATCH }
      if wc == 5usize {
        let init_id: u32 = words[(off + 4usize) & 16383usize]
        if init_id == 0u32 || init_id >= bound { return ERR_ID_OUT_OF_BOUND }
        if def_kind[(init_id as usize) & 4095usize] != DK_CONST && def_kind[(init_id as usize) & 4095usize] != DK_GLOBAL_VAR {
          return ERR_TYPE_MISMATCH
        }
        if id_type[(init_id as usize) & 4095usize] != ty_sub[(rt as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
      }
    }
  }

  // Verify OpEntryPoint functions have void() signature
  for ii in 0usize..ninsts {
    let off: usize = inst_off[(ii) & 4095usize] as usize
    let op: u32 = words[(off) & 16383usize] & 65535u32
    if op == OP_ENTRY_POINT {
      let ep: u32 = words[(off + 2usize) & 16383usize]
      let fty: u32 = func_ty_id[(ep as usize) & 4095usize]
      if fty == 0u32 || fty >= bound || ty_kind[(fty as usize) & 4095usize] != TY_FUNC { return ERR_TYPE_MISMATCH }
      if ty_kind[(ty_sub[(fty as usize) & 4095usize] as usize) & 4095usize] != TY_VOID || ty_aux[(fty as usize) & 4095usize] != 0u32 {
        return ERR_TYPE_MISMATCH
      }
    }
  }

  // Pass 3: Per-function CFG construction, Reachability, Cooper-Harvey-Kennedy
  // Dominator Tree, exact SSA dominance verification, and instruction type checking.
  let mut reach_blocks_total: u64 = 0u64
  for fi in 0usize..nfuncs {
    let f_beg: usize = fn_start[(fi) & 63usize] as usize
    let f_end: usize = fn_end[(fi) & 63usize] as usize
    let f_off: usize = inst_off[(f_beg) & 4095usize] as usize
    let f_ret_t: u32 = words[(f_off + 1usize) & 16383usize]
    let f_ty: u32 = words[(f_off + 4usize) & 16383usize]
    if f_ty == 0u32 || f_ty >= bound || ty_kind[(f_ty as usize) & 4095usize] != TY_FUNC { return ERR_TYPE_MISMATCH }
    if ty_sub[(f_ty as usize) & 4095usize] != f_ret_t { return ERR_TYPE_MISMATCH }
    let expect_np: usize = ty_aux[(f_ty as usize) & 4095usize] as usize
    let fty_off: usize = inst_off[(id_inst[(f_ty as usize) & 4095usize] as usize) & 4095usize] as usize

    // Count parameters & collect basic blocks
    let mut param_idx: usize = 0usize
    let mut nb: usize = 0usize
    for ii in (f_beg + 1usize)..f_end {
      let off: usize = inst_off[(ii) & 4095usize] as usize
      let op: u32 = words[(off) & 16383usize] & 65535u32
      if op == OP_FUNCTION_PARAMETER {
        if param_idx >= expect_np { return ERR_TYPE_MISMATCH }
        let p_rt: u32 = words[(off + 1usize) & 16383usize]
        if p_rt != words[(fty_off + 3usize + param_idx) & 16383usize] { return ERR_TYPE_MISMATCH }
        param_idx = param_idx + 1usize
      } else if op == OP_LABEL {
        if nb >= MAX_BLOCKS { return ERR_CAPACITY }
        if nb > 0usize { blk_end[(nb - 1usize) & 255usize] = ii as u32 }
        blk_label_id[(nb) & 255usize] = words[(off + 1usize) & 16383usize]
        blk_start[(nb) & 255usize] = ii as u32
        blk_term_inst[(nb) & 255usize] = NONE_U32
        blk_succ_cnt[(nb) & 255usize] = 0u32
        blk_pred_cnt[(nb) & 255usize] = 0u32
        nb = nb + 1usize
      } else if op_is_terminator(op) {
        if nb == 0usize { return ERR_STRUCTURE }
        blk_term_inst[(nb - 1usize) & 255usize] = ii as u32
      }
    }
    if param_idx != expect_np { return ERR_TYPE_MISMATCH }
    if nb == 0usize { continue } // Function declaration (no body)
    blk_end[(nb - 1usize) & 255usize] = f_end as u32

    // Build CFG successor list and count predecessors
    let mut n_edges: usize = 0usize
    for b in 0usize..nb {
      let ti: u32 = blk_term_inst[(b) & 255usize]
      if ti == NONE_U32 { return ERR_MISSING_TERMINATOR }
      let toff: usize = inst_off[(ti as usize) & 4095usize] as usize
      let twc: usize = inst_len[(ti as usize) & 4095usize] as usize
      let top: u32 = words[(toff) & 16383usize] & 65535u32
      blk_succ_head[(b) & 255usize] = n_edges as u32
      let mut sc: u32 = 0u32
      if top == OP_BRANCH {
        let tgt: u32 = words[(toff + 1usize) & 16383usize]
        if tgt == 0u32 || tgt >= bound || def_kind[(tgt as usize) & 4095usize] != DK_LABEL || id_func[(tgt as usize) & 4095usize] != (fi as u32) {
          return ERR_STRUCTURE
        }
        let tb: u32 = id_block[(tgt as usize) & 4095usize]
        if tb == 0u32 { return ERR_STRUCTURE } // Entry block cannot be branch target
        if n_edges >= MAX_CFG_EDGES { return ERR_CAPACITY }
        cfg_succ[(n_edges) & 1023usize] = tb
        blk_pred_cnt[(tb as usize) & 255usize] = blk_pred_cnt[(tb as usize) & 255usize] + 1u32
        n_edges = n_edges + 1usize
        sc = 1u32
      } else if top == OP_BRANCH_CONDITIONAL {
        if twc != 4usize && twc != 6usize { return ERR_BAD_WORDCOUNT }
        let t1: u32 = words[(toff + 2usize) & 16383usize]
        let t2: u32 = words[(toff + 3usize) & 16383usize]
        if t1 == 0u32 || t1 >= bound || def_kind[(t1 as usize) & 4095usize] != DK_LABEL || id_func[(t1 as usize) & 4095usize] != (fi as u32) {
          return ERR_STRUCTURE
        }
        if t2 == 0u32 || t2 >= bound || def_kind[(t2 as usize) & 4095usize] != DK_LABEL || id_func[(t2 as usize) & 4095usize] != (fi as u32) {
          return ERR_STRUCTURE
        }
        let b1: u32 = id_block[(t1 as usize) & 4095usize]
        let b2: u32 = id_block[(t2 as usize) & 4095usize]
        if b1 == 0u32 || b2 == 0u32 { return ERR_STRUCTURE }
        if n_edges + 2usize > MAX_CFG_EDGES { return ERR_CAPACITY }
        cfg_succ[(n_edges) & 1023usize] = b1
        blk_pred_cnt[(b1 as usize) & 255usize] = blk_pred_cnt[(b1 as usize) & 255usize] + 1u32
        n_edges = n_edges + 1usize
        sc = sc + 1u32
        if b2 != b1 {
          cfg_succ[(n_edges) & 1023usize] = b2
          blk_pred_cnt[(b2 as usize) & 255usize] = blk_pred_cnt[(b2 as usize) & 255usize] + 1u32
          n_edges = n_edges + 1usize
          sc = sc + 1u32
        }
      } else if top == OP_SWITCH {
        if ((twc - 3usize) % 2usize) != 0usize { return ERR_BAD_WORDCOUNT }
        let def_t: u32 = words[(toff + 2usize) & 16383usize]
        if def_t == 0u32 || def_t >= bound || def_kind[(def_t as usize) & 4095usize] != DK_LABEL || id_func[(def_t as usize) & 4095usize] != (fi as u32) {
          return ERR_STRUCTURE
        }
        let db: u32 = id_block[(def_t as usize) & 4095usize]
        if db == 0u32 { return ERR_STRUCTURE }
        if n_edges >= MAX_CFG_EDGES { return ERR_CAPACITY }
        cfg_succ[(n_edges) & 1023usize] = db
        blk_pred_cnt[(db as usize) & 255usize] = blk_pred_cnt[(db as usize) & 255usize] + 1u32
        n_edges = n_edges + 1usize
        sc = sc + 1u32
        let mut k: usize = 3usize
        while k < twc {
          let ct: u32 = words[(toff + k + 1usize) & 16383usize]
          if ct == 0u32 || ct >= bound || def_kind[(ct as usize) & 4095usize] != DK_LABEL || id_func[(ct as usize) & 4095usize] != (fi as u32) {
            return ERR_STRUCTURE
          }
          let cb: u32 = id_block[(ct as usize) & 4095usize]
          if cb == 0u32 { return ERR_STRUCTURE }
          let mut dup: bool = false
          for e in 0usize..(sc as usize) {
            if cfg_succ[((blk_succ_head[(b) & 255usize] as usize) + e) & 1023usize] == cb { dup = true; break }
          }
          if !dup {
            if n_edges >= MAX_CFG_EDGES { return ERR_CAPACITY }
            cfg_succ[(n_edges) & 1023usize] = cb
            blk_pred_cnt[(cb as usize) & 255usize] = blk_pred_cnt[(cb as usize) & 255usize] + 1u32
            n_edges = n_edges + 1usize
            sc = sc + 1u32
          }
          k = k + 2usize
        }
      }
      blk_succ_cnt[(b) & 255usize] = sc
    }

    // Build CSR predecessor lists
    let mut p_off: u32 = 0u32
    for b in 0usize..nb {
      blk_pred_head[(b) & 255usize] = p_off
      blk_pred_cur[(b) & 255usize] = p_off
      p_off = p_off + blk_pred_cnt[(b) & 255usize]
    }
    for b in 0usize..nb {
      let sh: usize = blk_succ_head[(b) & 255usize] as usize
      let sc: usize = blk_succ_cnt[(b) & 255usize] as usize
      for e in 0usize..sc {
        let dst: usize = cfg_succ[(sh + e) & 1023usize] as usize
        let idx: usize = blk_pred_cur[(dst) & 255usize] as usize
        cfg_pred[(idx) & 1023usize] = b as u32
        blk_pred_cur[(dst) & 255usize] = blk_pred_cur[(dst) & 255usize] + 1u32
      }
    }

    // Iterative DFS postorder from entry block 0 -> RPO reachability
    for b in 0usize..nb {
      dfs_vis[(b) & 255usize] = 0u8
      rpo_num[(b) & 255usize] = NONE_U32
      idom_rpo[(b) & 255usize] = NONE_U32
    }
    let mut sp: usize = 0usize
    let mut post_n: usize = 0usize
    dfs_vis[0usize] = 1u8
    dfs_blk[0usize] = 0u32
    dfs_si[0usize] = 0u32
    sp = 1usize
    while sp > 0usize {
      let top_i: usize = sp - 1usize
      let ub: usize = dfs_blk[(top_i) & 255usize] as usize
      let si: u32 = dfs_si[(top_i) & 255usize]
      if si < blk_succ_cnt[(ub) & 255usize] {
        dfs_si[(top_i) & 255usize] = si + 1u32
        let nxt: usize = cfg_succ[((blk_succ_head[(ub) & 255usize] + si) as usize) & 1023usize] as usize
        if dfs_vis[(nxt) & 255usize] == 0u8 {
          dfs_vis[(nxt) & 255usize] = 1u8
          dfs_blk[(sp) & 255usize] = nxt as u32
          dfs_si[(sp) & 255usize] = 0u32
          sp = sp + 1usize
        }
      } else {
        rpo_order[(post_n) & 255usize] = ub as u32 // temporarily stores postorder
        post_n = post_n + 1usize
        sp = sp - 1usize
      }
    }
    // Reverse postorder in place
    let nreach: usize = post_n
    reach_blocks_total = reach_blocks_total + (nreach as u64)
    for i in 0usize..(nreach / 2usize) {
      let j: usize = nreach - 1usize - i
      let tmp: u32 = rpo_order[(i) & 255usize]
      rpo_order[(i) & 255usize] = rpo_order[(j) & 255usize]
      rpo_order[(j) & 255usize] = tmp
    }
    for r in 0usize..nreach {
      rpo_num[(rpo_order[(r) & 255usize] as usize) & 255usize] = r as u32
    }

    // Cooper-Harvey-Kennedy iterative dominator tree in RPO coordinates
    idom_rpo[0usize] = 0u32
    let mut changed: bool = true
    while changed {
      changed = false
      for r in 1usize..nreach {
        let b: usize = rpo_order[(r) & 255usize] as usize
        let ph: usize = blk_pred_head[(b) & 255usize] as usize
        let pc: usize = blk_pred_cnt[(b) & 255usize] as usize
        let mut new_idom: u32 = NONE_U32
        for k in 0usize..pc {
          let pb: usize = cfg_pred[(ph + k) & 1023usize] as usize
          let rp: u32 = rpo_num[(pb) & 255usize]
          if rp != NONE_U32 && idom_rpo[(rp as usize) & 255usize] != NONE_U32 {
            if new_idom == NONE_U32 {
              new_idom = rp
            } else {
              new_idom = dom_intersect(idom_rpo, rp, new_idom)
            }
          }
        }
        if new_idom != NONE_U32 && idom_rpo[(r) & 255usize] != new_idom {
          idom_rpo[(r) & 255usize] = new_idom
          changed = true
        }
      }
    }

    // Validate every instruction inside every basic block of this function:
    //   - Operand bounds & definedness
    //   - Exact SSA dominance (for reachable blocks)
    //   - Full type-matching
    for b in 0usize..nb {
      let b_reach: bool = rpo_num[(b) & 255usize] != NONE_U32
      let b_beg: usize = (blk_start[(b) & 255usize] as usize) + 1usize
      let b_end: usize = blk_end[(b) & 255usize] as usize
      for ii in b_beg..b_end {
        let off: usize = inst_off[(ii) & 4095usize] as usize
        let wc: usize = inst_len[(ii) & 4095usize] as usize
        let op: u32 = words[(off) & 16383usize] & 65535u32

        if op == OP_NOP || op == OP_LINE || op == OP_VARIABLE ||
           op == OP_KILL || op == OP_UNREACHABLE || op == OP_BRANCH {
          continue
        }
        if op == OP_SELECTION_MERGE || op == OP_LOOP_MERGE {
          let mblk: u32 = words[(off + 1usize) & 16383usize]
          if mblk == 0u32 || mblk >= bound || def_kind[(mblk as usize) & 4095usize] != DK_LABEL || id_func[(mblk as usize) & 4095usize] != (fi as u32) {
            return ERR_STRUCTURE
          }
          if op == OP_LOOP_MERGE {
            let cblk: u32 = words[(off + 2usize) & 16383usize]
            if cblk == 0u32 || cblk >= bound || def_kind[(cblk as usize) & 4095usize] != DK_LABEL || id_func[(cblk as usize) & 4095usize] != (fi as u32) {
              return ERR_STRUCTURE
            }
          }
          // Must immediately precede the block's branch terminator
          if (ii + 1usize) != (blk_term_inst[(b) & 255usize] as usize) { return ERR_STRUCTURE }
          continue
        }
        if op == OP_RETURN {
          if ty_kind[(f_ret_t as usize) & 4095usize] != TY_VOID { return ERR_TYPE_MISMATCH }
          continue
        }
        if op == OP_RETURN_VALUE {
          if ty_kind[(f_ret_t as usize) & 4095usize] == TY_VOID { return ERR_TYPE_MISMATCH }
          let v: u32 = words[(off + 1usize) & 16383usize]
          let vc: i32 = check_val_id(v, bound, def_kind)
          if vc != OK { return vc }
          if b_reach {
            let dc: i32 = check_ssa_use(v, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if dc != OK { return dc }
          }
          if id_type[(v as usize) & 4095usize] != f_ret_t { return ERR_TYPE_MISMATCH }
          continue
        }
        if op == OP_BRANCH_CONDITIONAL {
          let cond: u32 = words[(off + 1usize) & 16383usize]
          let vc: i32 = check_val_id(cond, bound, def_kind)
          if vc != OK { return vc }
          if b_reach {
            let dc: i32 = check_ssa_use(cond, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if dc != OK { return dc }
          }
          if ty_kind[(id_type[(cond as usize) & 4095usize] as usize) & 4095usize] != TY_BOOL { return ERR_TYPE_MISMATCH }
          continue
        }
        if op == OP_SWITCH {
          let sel: u32 = words[(off + 1usize) & 16383usize]
          let vc: i32 = check_val_id(sel, bound, def_kind)
          if vc != OK { return vc }
          if b_reach {
            let dc: i32 = check_ssa_use(sel, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if dc != OK { return dc }
          }
          if ty_kind[(id_type[(sel as usize) & 4095usize] as usize) & 4095usize] != TY_INT { return ERR_TYPE_MISMATCH }
          continue
        }
        if op == OP_STORE {
          if wc != 3usize && wc != 4usize { return ERR_BAD_WORDCOUNT }
          let ptr: u32 = words[(off + 1usize) & 16383usize]
          let obj: u32 = words[(off + 2usize) & 16383usize]
          let c1: i32 = check_val_id(ptr, bound, def_kind)
          if c1 != OK { return c1 }
          let c2: i32 = check_val_id(obj, bound, def_kind)
          if c2 != OK { return c2 }
          if b_reach {
            let d1: i32 = check_ssa_use(ptr, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d1 != OK { return d1 }
            let d2: i32 = check_ssa_use(obj, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d2 != OK { return d2 }
          }
          let pt: u32 = id_type[(ptr as usize) & 4095usize]
          if ty_kind[(pt as usize) & 4095usize] != TY_PTR { return ERR_TYPE_MISMATCH }
          if id_type[(obj as usize) & 4095usize] != ty_sub[(pt as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
          continue
        }

        // All remaining instructions produce a ResultType (words[(off+1) & 16383usize]) and ResultId (words[(off+2) & 16383usize])
        let res_t: u32 = words[(off + 1usize) & 16383usize]
        if ty_kind[(res_t as usize) & 4095usize] == TY_NONE || ty_kind[(res_t as usize) & 4095usize] == TY_VOID {
          if op != OP_FUNCTION_CALL { return ERR_TYPE_MISMATCH }
        }

        if op == OP_PHI {
          let npairs: usize = (wc - 3usize) / 2usize
          if npairs == 0usize { return ERR_PHI_INVALID }
          let ph: usize = blk_pred_head[(b) & 255usize] as usize
          let pc: usize = blk_pred_cnt[(b) & 255usize] as usize
          // Check every incoming (val, parent) pair
          for k in 0usize..npairs {
            let val_id: u32 = words[(off + 3usize + k * 2usize) & 16383usize]
            let par_lbl: u32 = words[(off + 4usize + k * 2usize) & 16383usize]
            let vc: i32 = check_val_id(val_id, bound, def_kind)
            if vc != OK { return vc }
            if id_type[(val_id as usize) & 4095usize] != res_t { return ERR_TYPE_MISMATCH }
            if par_lbl == 0u32 || par_lbl >= bound || def_kind[(par_lbl as usize) & 4095usize] != DK_LABEL || id_func[(par_lbl as usize) & 4095usize] != (fi as u32) {
              return ERR_PHI_INVALID
            }
            let pb: u32 = id_block[(par_lbl as usize) & 4095usize]
            // Parent must be an actual CFG predecessor of b
            let mut is_pred: bool = false
            for pe in 0usize..pc {
              if cfg_pred[(ph + pe) & 1023usize] == pb { is_pred = true; break }
            }
            if !is_pred { return ERR_PHI_INVALID }
            // If parent block is reachable, val_id must dominate parent block!
            if b_reach && rpo_num[(pb as usize) & 255usize] != NONE_U32 {
              let vdk: u8 = def_kind[(val_id as usize) & 4095usize]
              if vdk == DK_LOCAL_VAR || vdk == DK_INST {
                if id_func[(val_id as usize) & 4095usize] != (fi as u32) { return ERR_DOMINANCE }
                let db: u32 = id_block[(val_id as usize) & 4095usize]
                if db != pb && !rpo_dominates(idom_rpo, rpo_num[(db as usize) & 255usize], rpo_num[(pb as usize) & 255usize]) {
                  return ERR_DOMINANCE
                }
              } else if vdk == DK_PARAM {
                if id_func[(val_id as usize) & 4095usize] != (fi as u32) { return ERR_DOMINANCE }
              }
            }
          }
          // Every reachable CFG predecessor of b must appear in OpPhi
          if b_reach {
            for pe in 0usize..pc {
              let pb: u32 = cfg_pred[(ph + pe) & 1023usize]
              if rpo_num[(pb as usize) & 255usize] == NONE_U32 { continue }
              let need_lbl: u32 = blk_label_id[(pb as usize) & 255usize]
              let mut found: bool = false
              for k in 0usize..npairs {
                if words[(off + 4usize + k * 2usize) & 16383usize] == need_lbl { found = true; break }
              }
              if !found { return ERR_PHI_INVALID }
            }
          }
          continue
        }

        if op == OP_LOAD {
          if wc != 4usize && wc != 5usize { return ERR_BAD_WORDCOUNT }
          let ptr: u32 = words[(off + 3usize) & 16383usize]
          let c1: i32 = check_val_id(ptr, bound, def_kind)
          if c1 != OK { return c1 }
          if b_reach {
            let d1: i32 = check_ssa_use(ptr, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d1 != OK { return d1 }
          }
          let pt: u32 = id_type[(ptr as usize) & 4095usize]
          if ty_kind[(pt as usize) & 4095usize] != TY_PTR { return ERR_TYPE_MISMATCH }
          if ty_sub[(pt as usize) & 4095usize] != res_t { return ERR_TYPE_MISMATCH }
          continue
        }

        if op == OP_ACCESS_CHAIN {
          if ty_kind[(res_t as usize) & 4095usize] != TY_PTR { return ERR_TYPE_MISMATCH }
          let base: u32 = words[(off + 3usize) & 16383usize]
          let c1: i32 = check_val_id(base, bound, def_kind)
          if c1 != OK { return c1 }
          if b_reach {
            let d1: i32 = check_ssa_use(base, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d1 != OK { return d1 }
          }
          let bpt: u32 = id_type[(base as usize) & 4095usize]
          if ty_kind[(bpt as usize) & 4095usize] != TY_PTR { return ERR_TYPE_MISMATCH }
          if ty_aux[(bpt as usize) & 4095usize] != ty_aux[(res_t as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
          let mut cur_t: u32 = ty_sub[(bpt as usize) & 4095usize]
          for k in 4usize..wc {
            let idx_id: u32 = words[(off + k) & 16383usize]
            let ci: i32 = check_val_id(idx_id, bound, def_kind)
            if ci != OK { return ci }
            if b_reach {
              let di: i32 = check_ssa_use(idx_id, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
              if di != OK { return di }
            }
            if ty_kind[(id_type[(idx_id as usize) & 4095usize] as usize) & 4095usize] != TY_INT { return ERR_TYPE_MISMATCH }
            let ck: u8 = ty_kind[(cur_t as usize) & 4095usize]
            if ck == TY_STRUCT {
              if const_kind[(idx_id as usize) & 4095usize] != CK_INT32 { return ERR_TYPE_MISMATCH }
              let midx: u32 = const_val[(idx_id as usize) & 4095usize]
              if midx >= ty_aux[(cur_t as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
              let st_off: usize = inst_off[(id_inst[(cur_t as usize) & 4095usize] as usize) & 4095usize] as usize
              cur_t = words[(st_off + 2usize + (midx as usize)) & 16383usize]
            } else if ck == TY_ARRAY || ck == TY_RTARRAY || ck == TY_VEC || ck == TY_MAT {
              cur_t = ty_sub[(cur_t as usize) & 4095usize]
            } else {
              return ERR_TYPE_MISMATCH
            }
          }
          if cur_t != ty_sub[(res_t as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
          continue
        }

        if op == OP_COMPOSITE_CONSTRUCT {
          let tk: u8 = ty_kind[(res_t as usize) & 4095usize]
          let nc: usize = wc - 3usize
          if tk == TY_VEC {
            let mut total_comps: u32 = 0u32
            let sc_t: u32 = ty_sub[(res_t as usize) & 4095usize]
            for c in 0usize..nc {
              let cid: u32 = words[(off + 3usize + c) & 16383usize]
              let cc: i32 = check_val_id(cid, bound, def_kind)
              if cc != OK { return cc }
              if b_reach {
                let dc: i32 = check_ssa_use(cid, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
                if dc != OK { return dc }
              }
              let ct: u32 = id_type[(cid as usize) & 4095usize]
              if ct == sc_t {
                total_comps = total_comps + 1u32
              } else if ty_kind[(ct as usize) & 4095usize] == TY_VEC && ty_sub[(ct as usize) & 4095usize] == sc_t {
                total_comps = total_comps + ty_aux[(ct as usize) & 4095usize]
              } else {
                return ERR_TYPE_MISMATCH
              }
            }
            if total_comps != ty_aux[(res_t as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
          } else if tk == TY_MAT || tk == TY_ARRAY {
            if nc != (ty_aux[(res_t as usize) & 4095usize] as usize) { return ERR_TYPE_MISMATCH }
            let sub_t: u32 = ty_sub[(res_t as usize) & 4095usize]
            for c in 0usize..nc {
              let cid: u32 = words[(off + 3usize + c) & 16383usize]
              let cc: i32 = check_val_id(cid, bound, def_kind)
              if cc != OK { return cc }
              if b_reach {
                let dc: i32 = check_ssa_use(cid, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
                if dc != OK { return dc }
              }
              if id_type[(cid as usize) & 4095usize] != sub_t { return ERR_TYPE_MISMATCH }
            }
          } else if tk == TY_STRUCT {
            if nc != (ty_aux[(res_t as usize) & 4095usize] as usize) { return ERR_TYPE_MISMATCH }
            let st_off: usize = inst_off[(id_inst[(res_t as usize) & 4095usize] as usize) & 4095usize] as usize
            for c in 0usize..nc {
              let cid: u32 = words[(off + 3usize + c) & 16383usize]
              let cc: i32 = check_val_id(cid, bound, def_kind)
              if cc != OK { return cc }
              if b_reach {
                let dc: i32 = check_ssa_use(cid, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
                if dc != OK { return dc }
              }
              if id_type[(cid as usize) & 4095usize] != words[(st_off + 2usize + c) & 16383usize] { return ERR_TYPE_MISMATCH }
            }
          } else {
            return ERR_TYPE_MISMATCH
          }
          continue
        }

        if op == OP_COMPOSITE_EXTRACT {
          let comp: u32 = words[(off + 3usize) & 16383usize]
          let cc: i32 = check_val_id(comp, bound, def_kind)
          if cc != OK { return cc }
          if b_reach {
            let dc: i32 = check_ssa_use(comp, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if dc != OK { return dc }
          }
          let mut cur_t: u32 = id_type[(comp as usize) & 4095usize]
          for k in 4usize..wc {
            let idx_lit: u32 = words[(off + k) & 16383usize]
            let ck: u8 = ty_kind[(cur_t as usize) & 4095usize]
            if ck == TY_STRUCT {
              if idx_lit >= ty_aux[(cur_t as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
              let st_off: usize = inst_off[(id_inst[(cur_t as usize) & 4095usize] as usize) & 4095usize] as usize
              cur_t = words[(st_off + 2usize + (idx_lit as usize)) & 16383usize]
            } else if ck == TY_VEC || ck == TY_MAT || ck == TY_ARRAY {
              if idx_lit >= ty_aux[(cur_t as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
              cur_t = ty_sub[(cur_t as usize) & 4095usize]
            } else {
              return ERR_TYPE_MISMATCH
            }
          }
          if cur_t != res_t { return ERR_TYPE_MISMATCH }
          continue
        }

        if op == OP_COMPOSITE_INSERT {
          let obj: u32 = words[(off + 3usize) & 16383usize]
          let comp: u32 = words[(off + 4usize) & 16383usize]
          let c1: i32 = check_val_id(obj, bound, def_kind)
          if c1 != OK { return c1 }
          let c2: i32 = check_val_id(comp, bound, def_kind)
          if c2 != OK { return c2 }
          if b_reach {
            let d1: i32 = check_ssa_use(obj, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d1 != OK { return d1 }
            let d2: i32 = check_ssa_use(comp, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d2 != OK { return d2 }
          }
          if id_type[(comp as usize) & 4095usize] != res_t { return ERR_TYPE_MISMATCH }
          let mut cur_t: u32 = res_t
          for k in 5usize..wc {
            let idx_lit: u32 = words[(off + k) & 16383usize]
            let ck: u8 = ty_kind[(cur_t as usize) & 4095usize]
            if ck == TY_STRUCT {
              if idx_lit >= ty_aux[(cur_t as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
              let st_off: usize = inst_off[(id_inst[(cur_t as usize) & 4095usize] as usize) & 4095usize] as usize
              cur_t = words[(st_off + 2usize + (idx_lit as usize)) & 16383usize]
            } else if ck == TY_VEC || ck == TY_MAT || ck == TY_ARRAY {
              if idx_lit >= ty_aux[(cur_t as usize) & 4095usize] { return ERR_TYPE_MISMATCH }
              cur_t = ty_sub[(cur_t as usize) & 4095usize]
            } else {
              return ERR_TYPE_MISMATCH
            }
          }
          if id_type[(obj as usize) & 4095usize] != cur_t { return ERR_TYPE_MISMATCH }
          continue
        }

        if op == OP_VECTOR_SHUFFLE {
          if ty_kind[(res_t as usize) & 4095usize] != TY_VEC { return ERR_TYPE_MISMATCH }
          let v1: u32 = words[(off + 3usize) & 16383usize]
          let v2: u32 = words[(off + 4usize) & 16383usize]
          let c1: i32 = check_val_id(v1, bound, def_kind)
          if c1 != OK { return c1 }
          let c2: i32 = check_val_id(v2, bound, def_kind)
          if c2 != OK { return c2 }
          if b_reach {
            let d1: i32 = check_ssa_use(v1, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d1 != OK { return d1 }
            let d2: i32 = check_ssa_use(v2, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d2 != OK { return d2 }
          }
          let t1: u32 = id_type[(v1 as usize) & 4095usize]
          let t2: u32 = id_type[(v2 as usize) & 4095usize]
          if ty_kind[(t1 as usize) & 4095usize] != TY_VEC || ty_kind[(t2 as usize) & 4095usize] != TY_VEC { return ERR_TYPE_MISMATCH }
          if ty_sub[(t1 as usize) & 4095usize] != ty_sub[(res_t as usize) & 4095usize] || ty_sub[(t2 as usize) & 4095usize] != ty_sub[(res_t as usize) & 4095usize] {
            return ERR_TYPE_MISMATCH
          }
          let nc: usize = wc - 5usize
          if nc != (ty_aux[(res_t as usize) & 4095usize] as usize) { return ERR_TYPE_MISMATCH }
          let max_idx: u32 = ty_aux[(t1 as usize) & 4095usize] + ty_aux[(t2 as usize) & 4095usize]
          for k in 0usize..nc {
            let comp_i: u32 = words[(off + 5usize + k) & 16383usize]
            if comp_i != NONE_U32 && comp_i >= max_idx { return ERR_TYPE_MISMATCH }
          }
          continue
        }

        if op == OP_FUNCTION_CALL {
          let fn_tgt: u32 = words[(off + 3usize) & 16383usize]
          if fn_tgt == 0u32 || fn_tgt >= bound || def_kind[(fn_tgt as usize) & 4095usize] != DK_FUNC { return ERR_UNDEF_ID }
          let fty: u32 = func_ty_id[(fn_tgt as usize) & 4095usize]
          if ty_sub[(fty as usize) & 4095usize] != res_t { return ERR_TYPE_MISMATCH }
          let nargs: usize = wc - 4usize
          if nargs != (ty_aux[(fty as usize) & 4095usize] as usize) { return ERR_TYPE_MISMATCH }
          let ftoff: usize = inst_off[(id_inst[(fty as usize) & 4095usize] as usize) & 4095usize] as usize
          for a in 0usize..nargs {
            let aid: u32 = words[(off + 4usize + a) & 16383usize]
            let ca: i32 = check_val_id(aid, bound, def_kind)
            if ca != OK { return ca }
            if b_reach {
              let da: i32 = check_ssa_use(aid, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
              if da != OK { return da }
            }
            if id_type[(aid as usize) & 4095usize] != words[(ftoff + 3usize + a) & 16383usize] { return ERR_TYPE_MISMATCH }
          }
          continue
        }

        if op == OP_EXT_INST {
          let set_id: u32 = words[(off + 3usize) & 16383usize]
          if set_id == 0u32 || set_id >= bound || def_kind[(set_id as usize) & 4095usize] != DK_EXT_IMPORT { return ERR_UNDEF_ID }
          let ext_op: u32 = words[(off + 4usize) & 16383usize]
          for k in 5usize..wc {
            let oid: u32 = words[(off + k) & 16383usize]
            let co: i32 = check_val_id(oid, bound, def_kind)
            if co != OK { return co }
            if b_reach {
              let do_rc: i32 = check_ssa_use(oid, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
              if do_rc != OK { return do_rc }
            }
          }
          // Type-check common GLSL.std.450 float ops
          if ext_op == GLSL_SQRT || ext_op == GLSL_INVERSE_SQRT || ext_op == GLSL_FABS || ext_op == GLSL_NORMALIZE {
            if wc != 6usize { return ERR_BAD_WORDCOUNT }
            if !is_float_or_fvec(ty_kind, ty_sub, res_t) { return ERR_TYPE_MISMATCH }
            if id_type[(words[(off + 5usize) & 16383usize] as usize) & 4095usize] != res_t { return ERR_TYPE_MISMATCH }
          } else if ext_op == GLSL_FMIN || ext_op == GLSL_FMAX || ext_op == GLSL_POW || ext_op == GLSL_REFLECT {
            if wc != 7usize { return ERR_BAD_WORDCOUNT }
            if !is_float_or_fvec(ty_kind, ty_sub, res_t) { return ERR_TYPE_MISMATCH }
            if id_type[(words[(off + 5usize) & 16383usize] as usize) & 4095usize] != res_t || id_type[(words[(off + 6usize) & 16383usize] as usize) & 4095usize] != res_t {
              return ERR_TYPE_MISMATCH
            }
          } else if ext_op == GLSL_FCLAMP {
            if wc != 8usize { return ERR_BAD_WORDCOUNT }
            if !is_float_or_fvec(ty_kind, ty_sub, res_t) { return ERR_TYPE_MISMATCH }
            if id_type[(words[(off + 5usize) & 16383usize] as usize) & 4095usize] != res_t ||
               id_type[(words[(off + 6usize) & 16383usize] as usize) & 4095usize] != res_t ||
               id_type[(words[(off + 7usize) & 16383usize] as usize) & 4095usize] != res_t { return ERR_TYPE_MISMATCH }
          }
          continue
        }

        // Unary ops (4 words: hdr, res_t, res_id, a)
        if op == OP_S_NEGATE || op == OP_F_NEGATE || op == OP_LOGICAL_NOT ||
           op == OP_CONVERT_F_TO_S || op == OP_CONVERT_S_TO_F || op == OP_CONVERT_U_TO_F || op == OP_BITCAST {
          let a: u32 = words[(off + 3usize) & 16383usize]
          let c1: i32 = check_val_id(a, bound, def_kind)
          if c1 != OK { return c1 }
          if b_reach {
            let d1: i32 = check_ssa_use(a, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d1 != OK { return d1 }
          }
          let ta: u32 = id_type[(a as usize) & 4095usize]
          if op == OP_S_NEGATE {
            if !is_int_or_ivec(ty_kind, ty_sub, res_t) || ta != res_t { return ERR_TYPE_MISMATCH }
          } else if op == OP_F_NEGATE {
            if !is_float_or_fvec(ty_kind, ty_sub, res_t) || ta != res_t { return ERR_TYPE_MISMATCH }
          } else if op == OP_LOGICAL_NOT {
            if !is_bool_or_bvec(ty_kind, ty_sub, res_t) || ta != res_t { return ERR_TYPE_MISMATCH }
          } else if op == OP_CONVERT_F_TO_S {
            if !is_int_or_ivec(ty_kind, ty_sub, res_t) || !is_float_or_fvec(ty_kind, ty_sub, ta) { return ERR_TYPE_MISMATCH }
          } else if op == OP_CONVERT_S_TO_F || op == OP_CONVERT_U_TO_F {
            if !is_float_or_fvec(ty_kind, ty_sub, res_t) || !is_int_or_ivec(ty_kind, ty_sub, ta) { return ERR_TYPE_MISMATCH }
          }
          continue
        }

        // OpSelect (6 words: hdr, res_t, res_id, cond, o1, o2)
        if op == OP_SELECT {
          let cond: u32 = words[(off + 3usize) & 16383usize]
          let o1: u32 = words[(off + 4usize) & 16383usize]
          let o2: u32 = words[(off + 5usize) & 16383usize]
          let c0: i32 = check_val_id(cond, bound, def_kind)
          if c0 != OK { return c0 }
          let c1: i32 = check_val_id(o1, bound, def_kind)
          if c1 != OK { return c1 }
          let c2: i32 = check_val_id(o2, bound, def_kind)
          if c2 != OK { return c2 }
          if b_reach {
            let d0: i32 = check_ssa_use(cond, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d0 != OK { return d0 }
            let d1: i32 = check_ssa_use(o1, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d1 != OK { return d1 }
            let d2: i32 = check_ssa_use(o2, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
            if d2 != OK { return d2 }
          }
          if id_type[(o1 as usize) & 4095usize] != res_t || id_type[(o2 as usize) & 4095usize] != res_t { return ERR_TYPE_MISMATCH }
          let ct: u32 = id_type[(cond as usize) & 4095usize]
          if ty_kind[(ct as usize) & 4095usize] != TY_BOOL && !cmp_result_matches(ty_kind, ty_sub, ty_aux, ct, res_t) {
            return ERR_TYPE_MISMATCH
          }
          continue
        }

        // Binary arithmetic, logical, relational, bitwise, linear-algebra ops (5 words)
        let a: u32 = words[(off + 3usize) & 16383usize]
        let bv: u32 = words[(off + 4usize) & 16383usize]
        let c1: i32 = check_val_id(a, bound, def_kind)
        if c1 != OK { return c1 }
        let c2: i32 = check_val_id(bv, bound, def_kind)
        if c2 != OK { return c2 }
        if b_reach {
          let d1: i32 = check_ssa_use(a, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
          if d1 != OK { return d1 }
          let d2: i32 = check_ssa_use(bv, bound, fi as u32, b as u32, ii as u32, def_kind, id_func, id_block, id_pos, rpo_num, idom_rpo)
          if d2 != OK { return d2 }
        }
        let ta: u32 = id_type[(a as usize) & 4095usize]
        let tb: u32 = id_type[(bv as usize) & 4095usize]

        if op == OP_I_ADD || op == OP_I_SUB || op == OP_I_MUL || op == OP_U_DIV || op == OP_S_DIV ||
           op == OP_SHIFT_RIGHT_LOGICAL || op == OP_SHIFT_LEFT_LOGICAL ||
           op == OP_BITWISE_OR || op == OP_BITWISE_XOR || op == OP_BITWISE_AND {
          if !is_int_or_ivec(ty_kind, ty_sub, res_t) { return ERR_TYPE_MISMATCH }
          if ta != res_t || tb != res_t { return ERR_TYPE_MISMATCH }
        } else if op == OP_F_ADD || op == OP_F_SUB || op == OP_F_MUL || op == OP_F_DIV {
          if !is_float_or_fvec(ty_kind, ty_sub, res_t) { return ERR_TYPE_MISMATCH }
          if ta != res_t || tb != res_t { return ERR_TYPE_MISMATCH }
        } else if op == OP_VECTOR_TIMES_SCALAR {
          if ty_kind[(res_t as usize) & 4095usize] != TY_VEC { return ERR_TYPE_MISMATCH }
          let sc_t: u32 = ty_sub[(res_t as usize) & 4095usize]
          if ty_kind[(sc_t as usize) & 4095usize] != TY_FLOAT { return ERR_TYPE_MISMATCH }
          if ta != res_t || tb != sc_t { return ERR_TYPE_MISMATCH }
        } else if op == OP_MATRIX_TIMES_VECTOR {
          if ty_kind[(ta as usize) & 4095usize] != TY_MAT { return ERR_TYPE_MISMATCH }
          let col_t: u32 = ty_sub[(ta as usize) & 4095usize]
          let ncols: u32 = ty_aux[(ta as usize) & 4095usize]
          if res_t != col_t { return ERR_TYPE_MISMATCH }
          if ty_kind[(tb as usize) & 4095usize] != TY_VEC || ty_sub[(tb as usize) & 4095usize] != ty_sub[(col_t as usize) & 4095usize] || ty_aux[(tb as usize) & 4095usize] != ncols {
            return ERR_TYPE_MISMATCH
          }
        } else if op == OP_DOT {
          if ty_kind[(res_t as usize) & 4095usize] != TY_FLOAT { return ERR_TYPE_MISMATCH }
          if ty_kind[(ta as usize) & 4095usize] != TY_VEC || ta != tb || ty_sub[(ta as usize) & 4095usize] != res_t {
            return ERR_TYPE_MISMATCH
          }
        } else if op == OP_LOGICAL_EQUAL || op == OP_LOGICAL_NOT_EQUAL || op == OP_LOGICAL_OR || op == OP_LOGICAL_AND {
          if !is_bool_or_bvec(ty_kind, ty_sub, res_t) { return ERR_TYPE_MISMATCH }
          if ta != res_t || tb != res_t { return ERR_TYPE_MISMATCH }
        } else if op >= OP_I_EQUAL && op <= OP_S_LESS_THAN_EQUAL {
          if !is_int_or_ivec(ty_kind, ty_sub, ta) || ta != tb { return ERR_TYPE_MISMATCH }
          if !cmp_result_matches(ty_kind, ty_sub, ty_aux, res_t, ta) { return ERR_TYPE_MISMATCH }
        } else if op == OP_F_ORD_EQUAL || op == OP_F_ORD_NOT_EQUAL || op == OP_F_ORD_LESS_THAN ||
                  op == OP_F_ORD_GREATER_THAN || op == OP_F_ORD_LESS_THAN_EQUAL || op == OP_F_ORD_GREATER_THAN_EQUAL {
          if !is_float_or_fvec(ty_kind, ty_sub, ta) || ta != tb { return ERR_TYPE_MISMATCH }
          if !cmp_result_matches(ty_kind, ty_sub, ty_aux, res_t, ta) { return ERR_TYPE_MISMATCH }
        } else {
          return ERR_UNKNOWN_OPCODE
        }
      }
    }
  }

  out_stats[0usize] = ver as u64
  out_stats[1usize] = bound as u64
  out_stats[2usize] = ninsts as u64
  out_stats[3usize] = nfuncs as u64
  out_stats[4usize] = total_blocks
  out_stats[5usize] = reach_blocks_total
  out_stats[6usize] = ntypes
  out_stats[7usize] = nconsts
  OK
}

fn spv_validate(words: &[u32], nwords: usize, out_stats: &mut [u64]) -> i32
  requires words.len() >= 16384usize && out_stats.len() >= 8usize
{
  region vr {
    let mut inst_off = alloc<u32>(MAX_INSTS) in vr
    let mut inst_len = alloc<u32>(MAX_INSTS) in vr
    let mut def_kind = alloc<u8>(MAX_BOUND) in vr
    let mut id_type = alloc<u32>(MAX_BOUND) in vr
    let mut id_inst = alloc<u32>(MAX_BOUND) in vr
    let mut id_func = alloc<u32>(MAX_BOUND) in vr
    let mut id_block = alloc<u32>(MAX_BOUND) in vr
    let mut id_pos = alloc<u32>(MAX_BOUND) in vr
    let mut ty_kind = alloc<u8>(MAX_BOUND) in vr
    let mut ty_sub = alloc<u32>(MAX_BOUND) in vr
    let mut ty_aux = alloc<u32>(MAX_BOUND) in vr
    let mut const_kind = alloc<u8>(MAX_BOUND) in vr
    let mut const_val = alloc<u32>(MAX_BOUND) in vr
    let mut func_ty_id = alloc<u32>(MAX_BOUND) in vr
    let mut blk_label_id = alloc<u32>(MAX_BLOCKS) in vr
    let mut blk_start = alloc<u32>(MAX_BLOCKS) in vr
    let mut blk_end = alloc<u32>(MAX_BLOCKS) in vr
    let mut blk_term_inst = alloc<u32>(MAX_BLOCKS) in vr
    let mut blk_succ_head = alloc<u32>(MAX_BLOCKS) in vr
    let mut blk_succ_cnt = alloc<u32>(MAX_BLOCKS) in vr
    let mut blk_pred_head = alloc<u32>(MAX_BLOCKS) in vr
    let mut blk_pred_cnt = alloc<u32>(MAX_BLOCKS) in vr
    let mut blk_pred_cur = alloc<u32>(MAX_BLOCKS) in vr
    let mut cfg_succ = alloc<u32>(MAX_CFG_EDGES) in vr
    let mut cfg_pred = alloc<u32>(MAX_CFG_EDGES) in vr
    let mut rpo_num = alloc<u32>(MAX_BLOCKS) in vr
    let mut rpo_order = alloc<u32>(MAX_BLOCKS) in vr
    let mut idom_rpo = alloc<u32>(MAX_BLOCKS) in vr
    let mut dfs_blk = alloc<u32>(MAX_BLOCKS) in vr
    let mut dfs_si = alloc<u32>(MAX_BLOCKS) in vr
    let mut dfs_vis = alloc<u8>(MAX_BLOCKS) in vr
    let mut fn_start = alloc<u32>(MAX_FUNCS) in vr
    let mut fn_end = alloc<u32>(MAX_FUNCS) in vr
    let mut fn_id = alloc<u32>(MAX_FUNCS) in vr
    return spv_validate_arena(
      words, nwords,
      inst_off, inst_len, def_kind, id_type, id_inst, id_func, id_block, id_pos,
      ty_kind, ty_sub, ty_aux, const_kind, const_val, func_ty_id,
      blk_label_id, blk_start, blk_end, blk_term_inst,
      blk_succ_head, blk_succ_cnt, blk_pred_head, blk_pred_cnt, blk_pred_cur,
      cfg_succ, cfg_pred, rpo_num, rpo_order, idom_rpo, dfs_blk, dfs_si, dfs_vis,
      fn_start, fn_end, fn_id, out_stats)
  }
}

// ============================================================================
// 5. Deterministic Disassembler (disasm) & Roundtrip Assembler (asm)
// ============================================================================

fn disasm_push_string_lit(words: &[u32], start: usize, end: usize, out: &mut [u8], pos: &mut [usize]) -> usize
  requires pos.len() >= 1usize
{
  if !buf_push_byte(out, pos, 34u8) { return 0usize }
  let mut wi: usize = start
  let mut done: bool = false
  while wi < end && !done {
    let w: u32 = words[wi]
    for bi in 0usize..4usize {
      let ch: u8 = ((w >> ((bi * 8usize) as u32)) & 255u32) as u8
      if ch == 0u8 {
        done = true
        break
      }
      if ch == 34u8 || ch == 92u8 {
        if !buf_push_byte(out, pos, 92u8) { return 0usize }
      }
      if !buf_push_byte(out, pos, ch) { return 0usize }
    }
    wi = wi + 1usize
  }
  if !buf_push_byte(out, pos, 34u8) { return 0usize }
  wi - start
}

fn disasm_push_id(id: u32, out: &mut [u8], pos: &mut [usize]) -> bool
  requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  if out.len() >= 65536usize && p < 65520usize {
    pos[0usize] = fast_push_id(out, p, id)
    return true
  }
  if !buf_push_byte(out, pos, 37u8) { return false }
  buf_push_u64(out, pos, id as u64)
}

fn buf_push_slice(dst: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) -> bool
  requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  if dst.len() >= 65536usize && p + len < 65536usize && off + len <= src.len() {
    for i in 0usize..len { dst[(p + i) & 65535usize] = src[off + i] }
    pos[0usize] = p + len
    return true
  }
  if p + len > dst.len() || off + len > src.len() { return false }
  for i in 0usize..len { dst[p + i] = src[off + i] }
  pos[0usize] = p + len
  true
}

fn dt_add(dt_buf: &mut [u8], dt_pos: &mut [usize], s: str, offs: &mut [u32], lens: &mut [u32], idx: usize) -> () {
  let p: usize = dt_pos[0usize]
  let n: usize = s.len()
  for i in 0usize..n { dt_buf[p + i] = str_byte(s, i) }
  offs[idx] = p as u32
  lens[idx] = n as u32
  dt_pos[0usize] = p + n
}

// DisasmTable misc slot indices
const DT_HDR0: usize = 0usize
const DT_HDR1: usize = 1usize
const DT_HDR2: usize = 2usize
const DT_HDR3: usize = 3usize
const DT_EQ: usize = 4usize
const DT_OP_UNK: usize = 5usize
// Caps: 10..22, Addr: 24..27, Mem: 28..32, ExecM: 33..40, EMode: 41..44,
// SC: 45..58, Dec: 59..67, BuiltIn: 68..72, FnC: 73..78, SelC: 79..82, LoopC: 83..86, GLSL: 87..96

fn init_disasm_table(
  dt_buf: &mut [u8],
  dt_op_off: &mut [u32], dt_op_len: &mut [u32],
  dt_m_off: &mut [u32], dt_m_len: &mut [u32]
) -> () {
  for i in 0usize..256usize { dt_op_off[i] = 0u32; dt_op_len[i] = 0u32 }
  for i in 0usize..128usize { dt_m_off[i] = 0u32; dt_m_len[i] = 0u32 }
  region ir {
    let mut dp = alloc<usize>(1usize) in ir
    dp[0usize] = 0usize
    dt_add(dt_buf, dp, "; SPIR-V\n; Version: ", dt_m_off, dt_m_len, DT_HDR0)
    dt_add(dt_buf, dp, "\n; Generator: ", dt_m_off, dt_m_len, DT_HDR1)
    dt_add(dt_buf, dp, "\n; Bound: ", dt_m_off, dt_m_len, DT_HDR2)
    dt_add(dt_buf, dp, "\n; Schema: ", dt_m_off, dt_m_len, DT_HDR3)
    dt_add(dt_buf, dp, " = ", dt_m_off, dt_m_len, DT_EQ)
    dt_add(dt_buf, dp, "OpUnknown", dt_m_off, dt_m_len, DT_OP_UNK)
    tbl_init_slots(OPCODE_TABLE, dt_buf, dp, dt_op_off, dt_op_len)
    tbl_init_slots(META_TABLE, dt_buf, dp, dt_m_off, dt_m_len)
  }
}

fn dt_push_slot(out: &mut [u8], pos: &mut [usize], dt_buf: &[u8], offs: &[u32], lens: &[u32], idx: usize) -> bool
  requires pos.len() >= 1usize
{
  buf_push_slice(out, pos, dt_buf, offs[idx] as usize, lens[idx] as usize)
}

fn dt_push_enum_slot(out: &mut [u8], pos: &mut [usize], dt_buf: &[u8], offs: &[u32], lens: &[u32], idx: usize, raw: u32) -> bool
  requires pos.len() >= 1usize
{
  if idx < 128usize && lens[idx] > 0u32 {
    return buf_push_slice(out, pos, dt_buf, offs[idx] as usize, lens[idx] as usize)
  }
  buf_push_u64(out, pos, raw as u64)
}

fn dec_to_slot(v: u32) -> usize {
  if v == DEC_BLOCK { return 59usize }
  if v == DEC_BUFFER_BLOCK { return 60usize }
  if v == DEC_ARRAY_STRIDE { return 61usize }
  if v == DEC_BUILTIN { return 62usize }
  if v == DEC_LOCATION { return 63usize }
  if v == DEC_BINDING { return 64usize }
  if v == DEC_DESCRIPTOR_SET { return 65usize }
  if v == DEC_OFFSET { return 66usize }
  127usize
}

fn builtin_to_slot(v: u32) -> usize {
  if v == BUILTIN_POSITION { return 68usize }
  if v == BUILTIN_WORKGROUP_ID { return 69usize }
  if v == BUILTIN_LOCAL_INVOCATION_ID { return 70usize }
  if v == BUILTIN_GLOBAL_INVOCATION_ID { return 71usize }
  127usize
}

fn emode_to_slot(v: u32) -> usize {
  if v == EMODE_ORIGIN_UPPER_LEFT { return 41usize }
  if v == EMODE_ORIGIN_LOWER_LEFT { return 42usize }
  if v == EMODE_LOCAL_SIZE { return 43usize }
  127usize
}

fn fn_ctrl_to_slot(v: u32) -> usize {
  if v == 0u32 { return 73usize }
  if v == 1u32 { return 74usize }
  if v == 2u32 { return 75usize }
  if v == 4u32 { return 76usize }
  if v == 8u32 { return 77usize }
  127usize
}

fn sel_ctrl_to_slot(v: u32) -> usize {
  if v == 0u32 { return 73usize }
  if v == 1u32 { return 79usize }
  if v == 2u32 { return 80usize }
  127usize
}

fn loop_ctrl_to_slot(v: u32) -> usize {
  if v == 0u32 { return 73usize }
  if v == 1u32 { return 83usize }
  if v == 2u32 { return 84usize }
  127usize
}

fn glsl_to_slot(v: u32) -> usize {
  if v == GLSL_FABS { return 87usize }
  if v == GLSL_POW { return 88usize }
  if v == GLSL_SQRT { return 89usize }
  if v == GLSL_INVERSE_SQRT { return 90usize }
  if v == GLSL_FMIN { return 91usize }
  if v == GLSL_FMAX { return 92usize }
  if v == GLSL_FCLAMP { return 93usize }
  if v == GLSL_NORMALIZE { return 94usize }
  if v == GLSL_REFLECT { return 95usize }
  127usize
}

// Pure O(1)-table disassembler (zero str_byte calls; safe for 15-core `par for`!).
fn spv_disasm_table(
  words: &[u32], nwords: usize,
  ty_is_float: &mut [u8],
  dt_buf: &[u8], dt_op_off: &[u32], dt_op_len: &[u32],
  dt_m_off: &[u32], dt_m_len: &[u32],
  out: &mut [u8], out_len: &mut [usize]
) -> i32
  requires words.len() >= 16384usize && ty_is_float.len() >= 4096usize && dt_op_off.len() >= 256usize && dt_op_len.len() >= 256usize && dt_m_off.len() >= 128usize && dt_m_len.len() >= 128usize && out_len.len() >= 1usize
{
  if nwords < 5usize || nwords > words.len() { return ERR_TRUNCATED }
  if words[(0usize) & 16383usize] != SPV_MAGIC_LE { return ERR_BAD_MAGIC }
  let ver: u32 = words[(1usize) & 16383usize]
  let major: u32 = (ver >> 16u32) & 255u32
  let minor: u32 = (ver >> 8u32) & 255u32
  let gen: u32 = words[(2usize) & 16383usize]
  let bound: u32 = words[(3usize) & 16383usize]
  let schema: u32 = words[(4usize) & 16383usize]
  if (bound as usize) > MAX_BOUND { return ERR_CAPACITY }
  let bu: usize = bound as usize
  for i in 0usize..bu { ty_is_float[(i) & 4095usize] = 0u8 }

  out_len[0usize] = 0usize
  if !dt_push_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, DT_HDR0) { return ERR_CAPACITY }
  if !buf_push_u64(out, out_len, major as u64) { return ERR_CAPACITY }
  if !buf_push_byte(out, out_len, 46u8) { return ERR_CAPACITY }
  if !buf_push_u64(out, out_len, minor as u64) { return ERR_CAPACITY }
  if !dt_push_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, DT_HDR1) { return ERR_CAPACITY }
  if !buf_push_hex32(out, out_len, gen) { return ERR_CAPACITY }
  if !dt_push_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, DT_HDR2) { return ERR_CAPACITY }
  if !buf_push_u64(out, out_len, bound as u64) { return ERR_CAPACITY }
  if !dt_push_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, DT_HDR3) { return ERR_CAPACITY }
  if !buf_push_u64(out, out_len, schema as u64) { return ERR_CAPACITY }
  if !buf_push_byte(out, out_len, 10u8) { return ERR_CAPACITY }

  let mut wi: usize = 5usize
  while wi < nwords {
    let hdr: u32 = words[(wi) & 16383usize]
    let wc: usize = (hdr >> 16u32) as usize
    let op: u32 = hdr & 65535u32
    if wc == 0usize || wi + wc > nwords { return ERR_TRUNCATED }

    if op == OP_TYPE_FLOAT && wc >= 3usize {
      let tid: u32 = words[(wi + 1usize) & 16383usize]
      if tid < bound { ty_is_float[(tid as usize) & 4095usize] = 1u8 }
    }

    let has_rt: bool = op_has_result_type(op)
    let has_rid: bool = op_has_result_id(op)
    let mut op_start: usize = 1usize

    if has_rid {
      let rid: u32 = if has_rt { words[(wi + 2usize) & 16383usize] } else { words[(wi + 1usize) & 16383usize] }
      if !disasm_push_id(rid, out, out_len) { return ERR_CAPACITY }
      if !dt_push_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, DT_EQ) { return ERR_CAPACITY }
      if op < 256u32 && dt_op_len[(op as usize) & 255usize] > 0u32 {
        if !dt_push_slot(out, out_len, dt_buf, dt_op_off, dt_op_len, op as usize) { return ERR_CAPACITY }
      } else {
        if !dt_push_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, DT_OP_UNK) { return ERR_CAPACITY }
      }
      if has_rt {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
        op_start = 3usize
      } else {
        op_start = 2usize
      }
    } else {
      if op < 256u32 && dt_op_len[(op as usize) & 255usize] > 0u32 {
        if !dt_push_slot(out, out_len, dt_buf, dt_op_off, dt_op_len, op as usize) { return ERR_CAPACITY }
      } else {
        if !dt_push_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, DT_OP_UNK) { return ERR_CAPACITY }
      }
    }

    if op == OP_CAPABILITY {
      let v: u32 = words[(wi + 1usize) & 16383usize]
      let sl: usize = if v < 12u32 { 10usize + (v as usize) } else { 127usize }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, sl, v) { return ERR_CAPACITY }
    } else if op == OP_EXTENSION || op == OP_SOURCE_EXTENSION || op == OP_SOURCE_CONTINUED {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      let _sw: usize = disasm_push_string_lit(words, wi + 1usize, wi + wc, out, out_len)
    } else if op == OP_EXT_INST_IMPORT || op == OP_STRING {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      let _sw: usize = disasm_push_string_lit(words, wi + 2usize, wi + wc, out, out_len)
    } else if op == OP_MEMORY_MODEL {
      let a: u32 = words[(wi + 1usize) & 16383usize]
      let m: u32 = words[(wi + 2usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, if a < 3u32 { 24usize + (a as usize) } else { 127usize }, a) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, if m < 4u32 { 28usize + (m as usize) } else { 127usize }, m) { return ERR_CAPACITY }
    } else if op == OP_ENTRY_POINT {
      let em: u32 = words[(wi + 1usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, if em < 7u32 { 33usize + (em as usize) } else { 127usize }, em) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 2usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      let sw: usize = disasm_push_string_lit(words, wi + 3usize, wi + wc, out, out_len)
      for k in (3usize + sw)..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !disasm_push_id(words[(wi + k) & 16383usize], out, out_len) { return ERR_CAPACITY }
      }
    } else if op == OP_EXECUTION_MODE {
      let em: u32 = words[(wi + 2usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, emode_to_slot(em), em) { return ERR_CAPACITY }
      for k in 3usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
      }
    } else if op == OP_NAME {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      let _sw: usize = disasm_push_string_lit(words, wi + 2usize, wi + wc, out, out_len)
    } else if op == OP_MEMBER_NAME {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !buf_push_u64(out, out_len, words[(wi + 2usize) & 16383usize] as u64) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      let _sw: usize = disasm_push_string_lit(words, wi + 3usize, wi + wc, out, out_len)
    } else if op == OP_SOURCE {
      for k in 1usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if k == 3usize {
          if !disasm_push_id(words[(wi + k) & 16383usize], out, out_len) { return ERR_CAPACITY }
        } else {
          if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
        }
      }
    } else if op == OP_LINE {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !buf_push_u64(out, out_len, words[(wi + 2usize) & 16383usize] as u64) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !buf_push_u64(out, out_len, words[(wi + 3usize) & 16383usize] as u64) { return ERR_CAPACITY }
    } else if op == OP_DECORATE {
      let dec: u32 = words[(wi + 2usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, dec_to_slot(dec), dec) { return ERR_CAPACITY }
      for k in 3usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if dec == DEC_BUILTIN && k == 3usize {
          let bv: u32 = words[(wi + k) & 16383usize]
          if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, builtin_to_slot(bv), bv) { return ERR_CAPACITY }
        } else {
          if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
        }
      }
    } else if op == OP_MEMBER_DECORATE {
      let dec: u32 = words[(wi + 3usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !buf_push_u64(out, out_len, words[(wi + 2usize) & 16383usize] as u64) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, dec_to_slot(dec), dec) { return ERR_CAPACITY }
      for k in 4usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
      }
    } else if op == OP_TYPE_INT {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !buf_push_u64(out, out_len, words[(wi + 2usize) & 16383usize] as u64) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !buf_push_u64(out, out_len, words[(wi + 3usize) & 16383usize] as u64) { return ERR_CAPACITY }
    } else if op == OP_TYPE_FLOAT {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !buf_push_u64(out, out_len, words[(wi + 2usize) & 16383usize] as u64) { return ERR_CAPACITY }
    } else if op == OP_TYPE_VECTOR || op == OP_TYPE_MATRIX {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 2usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !buf_push_u64(out, out_len, words[(wi + 3usize) & 16383usize] as u64) { return ERR_CAPACITY }
    } else if op == OP_TYPE_POINTER {
      let sc: u32 = words[(wi + 2usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, if sc < 13u32 { 45usize + (sc as usize) } else { 127usize }, sc) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 3usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
    } else if op == OP_CONSTANT {
      let rt: u32 = words[(wi + 1usize) & 16383usize]
      let is_flt: bool = rt < bound && ty_is_float[(rt as usize) & 4095usize] != 0u8
      for k in 3usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if is_flt || wc > 4usize {
          if !buf_push_hex32(out, out_len, words[(wi + k) & 16383usize]) { return ERR_CAPACITY }
        } else {
          if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
        }
      }
    } else if op == OP_FUNCTION {
      let fc: u32 = words[(wi + 3usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, fn_ctrl_to_slot(fc), fc) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 4usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
    } else if op == OP_VARIABLE {
      let sc: u32 = words[(wi + 3usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, if sc < 13u32 { 45usize + (sc as usize) } else { 127usize }, sc) { return ERR_CAPACITY }
      if wc == 5usize {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !disasm_push_id(words[(wi + 4usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      }
    } else if op == OP_LOAD {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 3usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if wc == 5usize {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !buf_push_u64(out, out_len, words[(wi + 4usize) & 16383usize] as u64) { return ERR_CAPACITY }
      }
    } else if op == OP_STORE {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 2usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if wc == 4usize {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !buf_push_u64(out, out_len, words[(wi + 3usize) & 16383usize] as u64) { return ERR_CAPACITY }
      }
    } else if op == OP_COMPOSITE_EXTRACT {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 3usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      for k in 4usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
      }
    } else if op == OP_COMPOSITE_INSERT {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 3usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 4usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      for k in 5usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
      }
    } else if op == OP_VECTOR_SHUFFLE {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 3usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 4usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      for k in 5usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
      }
    } else if op == OP_EXT_INST {
      let gv: u32 = words[(wi + 4usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 3usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, glsl_to_slot(gv), gv) { return ERR_CAPACITY }
      for k in 5usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !disasm_push_id(words[(wi + k) & 16383usize], out, out_len) { return ERR_CAPACITY }
      }
    } else if op == OP_SELECTION_MERGE {
      let sc: u32 = words[(wi + 2usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, sel_ctrl_to_slot(sc), sc) { return ERR_CAPACITY }
    } else if op == OP_LOOP_MERGE {
      let lc: u32 = words[(wi + 3usize) & 16383usize]
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 2usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !dt_push_enum_slot(out, out_len, dt_buf, dt_m_off, dt_m_len, loop_ctrl_to_slot(lc), lc) { return ERR_CAPACITY }
    } else if op == OP_BRANCH_CONDITIONAL {
      for k in 1usize..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if k <= 3usize {
          if !disasm_push_id(words[(wi + k) & 16383usize], out, out_len) { return ERR_CAPACITY }
        } else {
          if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
        }
      }
    } else if op == OP_SWITCH {
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
      if !disasm_push_id(words[(wi + 2usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
      let mut k: usize = 3usize
      while k + 1usize < wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !buf_push_u64(out, out_len, words[(wi + k) & 16383usize] as u64) { return ERR_CAPACITY }
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !disasm_push_id(words[(wi + k + 1usize) & 16383usize], out, out_len) { return ERR_CAPACITY }
        k = k + 2usize
      }
    } else {
      for k in op_start..wc {
        if !buf_push_byte(out, out_len, 32u8) { return ERR_CAPACITY }
        if !disasm_push_id(words[(wi + k) & 16383usize], out, out_len) { return ERR_CAPACITY }
      }
    }

    if !buf_push_byte(out, out_len, 10u8) { return ERR_CAPACITY }
    wi = wi + wc
  }

  OK
}

fn spv_disasm(words: &[u32], nwords: usize, out: &mut [u8], out_len: &mut [usize]) -> i32
  requires words.len() >= 16384usize && out_len.len() >= 1usize
{
  region dr {
    let mut ty_is_float = alloc<u8>(MAX_BOUND) in dr
    let mut dt_buf = alloc<u8>(4096usize) in dr
    let mut dt_op_off = alloc<u32>(256usize) in dr
    let mut dt_op_len = alloc<u32>(256usize) in dr
    let mut dt_m_off = alloc<u32>(128usize) in dr
    let mut dt_m_len = alloc<u32>(128usize) in dr
    init_disasm_table(dt_buf, dt_op_off, dt_op_len, dt_m_off, dt_m_len)
    return spv_disasm_table(words, nwords, ty_is_float, dt_buf, dt_op_off, dt_op_len, dt_m_off, dt_m_len, out, out_len)
  }
}

// Context-aware enum lookup (resolves Geometry Cap=2 vs ExecModel=3, etc.)
fn lookup_enum_ctx(op: u32, buf: &[u8], off: usize, len: usize) -> u32 {
  if op == OP_ENTRY_POINT && slice_eq_str(buf, off, len, "Geometry") { return EXEC_GEOMETRY }
  lookup_enum_word(buf, off, len)
}

fn parse_hex_u32(buf: &[u8], off: usize, len: usize, ok_out: &mut [u8]) -> u32 {
  if len < 3usize || buf[off] != 48u8 || (buf[off + 1usize] != 120u8 && buf[off + 1usize] != 88u8) {
    ok_out[0usize] = 0u8
    return 0u32
  }
  if len > 10usize { ok_out[0usize] = 0u8; return 0u32 }
  let mut v: u32 = 0u32
  for i in 2usize..len {
    let c: u8 = buf[off + i]
    let mut d: u32 = 0u32
    if c >= 48u8 && c <= 57u8 { d = (c - 48u8) as u32 }
    else if c >= 97u8 && c <= 102u8 { d = (c - 87u8) as u32 }
    else if c >= 65u8 && c <= 70u8 { d = (c - 55u8) as u32 }
    else { ok_out[0usize] = 0u8; return 0u32 }
    v = (v << 4u32) | d
  }
  ok_out[0usize] = 1u8
  v
}

fn parse_dec_u32(buf: &[u8], off: usize, len: usize, ok_out: &mut [u8]) -> u32 {
  if len == 0usize || len > 11usize { ok_out[0usize] = 0u8; return 0u32 }
  let mut neg: bool = false
  let mut i: usize = 0usize
  if buf[off] == 45u8 {
    neg = true
    i = 1usize
    if len == 1usize { ok_out[0usize] = 0u8; return 0u32 }
  }
  let mut v: u64 = 0u64
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { ok_out[0usize] = 0u8; return 0u32 }
    v = v * 10u64 + ((c - 48u8) as u64)
    if v > 4294967295u64 { ok_out[0usize] = 0u8; return 0u32 }
    i = i + 1usize
  }
  ok_out[0usize] = 1u8
  if neg { return (0u32 - (v as u32)) }
  v as u32
}

fn parse_f32_lit(buf: &[u8], off: usize, len: usize, ok_out: &mut [u8]) -> u32 {
  if len == 0usize { ok_out[0usize] = 0u8; return 0u32 }
  let mut neg: bool = false
  let mut i: usize = 0usize
  if buf[off] == 45u8 { neg = true; i = 1usize }
  if i >= len { ok_out[0usize] = 0u8; return 0u32 }
  let mut int_part: f64 = 0.0f64
  let mut frac_part: f64 = 0.0f64
  let mut frac_scale: f64 = 1.0f64
  let mut saw_dot: bool = false
  let mut saw_digit: bool = false
  while i < len {
    let c: u8 = buf[off + i]
    if c == 46u8 {
      if saw_dot { ok_out[0usize] = 0u8; return 0u32 }
      saw_dot = true
    } else if c >= 48u8 && c <= 57u8 {
      saw_digit = true
      let d: f64 = ((c - 48u8) as u64) as f64
      if !saw_dot {
        int_part = int_part * 10.0f64 + d
      } else {
        frac_scale = frac_scale * 10.0f64
        frac_part = frac_part + d / frac_scale
      }
    } else {
      ok_out[0usize] = 0u8
      return 0u32
    }
    i = i + 1usize
  }
  if !saw_digit || !saw_dot { ok_out[0usize] = 0u8; return 0u32 }
  let mut v: f64 = int_part + frac_part
  if neg { v = 0.0f64 - v }
  ok_out[0usize] = 1u8
  bitcast_f32_u32(v as f32)
}

fn is_ws(c: u8) -> bool {
  c == 32u8 || c == 9u8 || c == 13u8
}

// Assemble canonical (or hand-written) SPIR-V assembly text into exact LE u32 words.
fn spv_asm(src: &[u8], slen: usize, out_words: &mut [u32], out_nwords: &mut [usize]) -> i32 {
  if slen > src.len() { return ERR_ASM_SYNTAX }
  // Reject embedded NUL bytes
  for i in 0usize..slen {
    if src[i] == 0u8 { return ERR_ASM_SYNTAX }
  }
  region ar {
    let mut ver: u32 = SPV_VER_1_5
    let mut gen: u32 = SPV_GEN_PHASE
    let mut hdr_bound: u32 = 0u32
    let mut schema: u32 = 0u32
    let mut max_id: u32 = 0u32
    let mut nw: usize = 5usize
    let mut ok_flag = alloc<u8>(1usize) in ar
    let mut op_words = alloc<u32>(256usize) in ar
    let mut str_tmp = alloc<u8>(1024usize) in ar

    let mut p: usize = 0usize
    while p < slen {
      // Find end of line
      let lstart: usize = p
      while p < slen && src[p] != 10u8 { p = p + 1usize }
      let lend: usize = p
      if p < slen && src[p] == 10u8 { p = p + 1usize }

      // Skip leading whitespace
      let mut q: usize = lstart
      while q < lend && is_ws(src[q]) { q = q + 1usize }
      if q >= lend { continue }

      // Header comment metadata parsing
      if src[q] == 59u8 {
        q = q + 1usize
        while q < lend && is_ws(src[q]) { q = q + 1usize }
        let rem: usize = lend - q
        if rem >= 9usize && slice_eq_str(src, q, 8usize, "Version:") {
          let mut k: usize = q + 8usize
          while k < lend && is_ws(src[k]) { k = k + 1usize }
          let dot_start: usize = k
          while k < lend && src[k] != 46u8 && !is_ws(src[k]) { k = k + 1usize }
          let maj: u32 = parse_dec_u32(src, dot_start, k - dot_start, ok_flag)
          if ok_flag[0usize] == 0u8 || k >= lend || src[k] != 46u8 { return ERR_ASM_SYNTAX }
          k = k + 1usize
          let min_start: usize = k
          while k < lend && !is_ws(src[k]) { k = k + 1usize }
          let minv: u32 = parse_dec_u32(src, min_start, k - min_start, ok_flag)
          if ok_flag[0usize] == 0u8 || maj > 255u32 || minv > 255u32 { return ERR_ASM_SYNTAX }
          ver = (maj << 16u32) | (minv << 8u32)
        } else if rem >= 11usize && slice_eq_str(src, q, 10usize, "Generator:") {
          let mut k: usize = q + 10usize
          while k < lend && is_ws(src[k]) { k = k + 1usize }
          let vs: usize = k
          while k < lend && !is_ws(src[k]) { k = k + 1usize }
          if k > vs + 2usize && src[vs] == 48u8 && (src[vs + 1usize] == 120u8 || src[vs + 1usize] == 88u8) {
            gen = parse_hex_u32(src, vs, k - vs, ok_flag)
          } else {
            gen = parse_dec_u32(src, vs, k - vs, ok_flag)
          }
          if ok_flag[0usize] == 0u8 { return ERR_ASM_SYNTAX }
        } else if rem >= 7usize && slice_eq_str(src, q, 6usize, "Bound:") {
          let mut k: usize = q + 6usize
          while k < lend && is_ws(src[k]) { k = k + 1usize }
          let vs: usize = k
          while k < lend && !is_ws(src[k]) { k = k + 1usize }
          hdr_bound = parse_dec_u32(src, vs, k - vs, ok_flag)
          if ok_flag[0usize] == 0u8 { return ERR_ASM_SYNTAX }
        } else if rem >= 8usize && slice_eq_str(src, q, 7usize, "Schema:") {
          let mut k: usize = q + 7usize
          while k < lend && is_ws(src[k]) { k = k + 1usize }
          let vs: usize = k
          while k < lend && !is_ws(src[k]) { k = k + 1usize }
          schema = parse_dec_u32(src, vs, k - vs, ok_flag)
          if ok_flag[0usize] == 0u8 { return ERR_ASM_SYNTAX }
        }
        continue
      }

      // Parse instruction line: optional "%id =" then OpName then operands (until ';' or EOL)
      let mut has_lhs: bool = false
      let mut lhs_id: u32 = 0u32
      if src[q] == 37u8 {
        has_lhs = true
        let id_s: usize = q + 1usize
        let mut k: usize = id_s
        while k < lend && !is_ws(src[k]) && src[k] != 61u8 { k = k + 1usize }
        lhs_id = parse_dec_u32(src, id_s, k - id_s, ok_flag)
        if ok_flag[0usize] == 0u8 || lhs_id == 0u32 { return ERR_ASM_SYNTAX }
        if lhs_id > max_id { max_id = lhs_id }
        q = k
        while q < lend && is_ws(src[q]) { q = q + 1usize }
        if q >= lend || src[q] != 61u8 { return ERR_ASM_SYNTAX }
        q = q + 1usize
        while q < lend && is_ws(src[q]) { q = q + 1usize }
      }

      // Read opcode name
      let op_s: usize = q
      while q < lend && !is_ws(src[q]) && src[q] != 59u8 { q = q + 1usize }
      let op_len: usize = q - op_s
      let op: u32 = lookup_opcode(src, op_s, op_len)
      if op == NONE_U32 { return ERR_ASM_SYNTAX }

      let need_rid: bool = op_has_result_id(op)
      let need_rt: bool = op_has_result_type(op)
      if has_lhs != need_rid { return ERR_ASM_SYNTAX }

      // Parse operands into op_words[0..nops]
      let mut nops: usize = 0usize
      while q < lend {
        while q < lend && is_ws(src[q]) { q = q + 1usize }
        if q >= lend || src[q] == 59u8 { break }

        if src[q] == 34u8 {
          // Quoted string literal -> NUL-terminated zero-padded 32-bit words
          q = q + 1usize
          let mut sl: usize = 0usize
          let mut closed: bool = false
          while q < lend {
            let c: u8 = src[q]
            if c == 34u8 {
              q = q + 1usize
              closed = true
              break
            }
            if c == 92u8 {
              if q + 1usize >= lend { return ERR_ASM_SYNTAX }
              q = q + 1usize
              if sl >= 1020usize { return ERR_CAPACITY }
              str_tmp[sl] = src[q]
              sl = sl + 1usize
              q = q + 1usize
            } else {
              if sl >= 1020usize { return ERR_CAPACITY }
              str_tmp[sl] = c
              sl = sl + 1usize
              q = q + 1usize
            }
          }
          if !closed { return ERR_ASM_SYNTAX }
          let nsw: usize = (sl / 4usize) + 1usize
          if nops + nsw > 256usize { return ERR_CAPACITY }
          for wi in 0usize..nsw {
            let mut w: u32 = 0u32
            for bi in 0usize..4usize {
              let idx: usize = wi * 4usize + bi
              if idx < sl {
                w = w | ((str_tmp[idx] as u32) << ((bi * 8usize) as u32))
              }
            }
            op_words[nops] = w
            nops = nops + 1usize
          }
        } else if src[q] == 37u8 {
          // %id token
          let ts: usize = q + 1usize
          let mut k: usize = ts
          while k < lend && !is_ws(src[k]) && src[k] != 59u8 { k = k + 1usize }
          let idv: u32 = parse_dec_u32(src, ts, k - ts, ok_flag)
          if ok_flag[0usize] == 0u8 || idv == 0u32 { return ERR_ASM_SYNTAX }
          if idv > max_id { max_id = idv }
          if nops >= 256usize { return ERR_CAPACITY }
          op_words[nops] = idv
          nops = nops + 1usize
          q = k
        } else {
          // Hex, float, integer, or symbolic enum
          let ts: usize = q
          let mut k: usize = ts
          while k < lend && !is_ws(src[k]) && src[k] != 59u8 { k = k + 1usize }
          let tl: usize = k - ts
          let mut val: u32 = 0u32
          let mut parsed: bool = false
          if tl >= 3usize && src[ts] == 48u8 && (src[ts + 1usize] == 120u8 || src[ts + 1usize] == 88u8) {
            val = parse_hex_u32(src, ts, tl, ok_flag)
            parsed = ok_flag[0usize] != 0u8
          } else {
            let mut has_dot: bool = false
            for j in 0usize..tl { if src[ts + j] == 46u8 { has_dot = true; break } }
            if has_dot {
              val = parse_f32_lit(src, ts, tl, ok_flag)
              parsed = ok_flag[0usize] != 0u8
            } else {
              val = parse_dec_u32(src, ts, tl, ok_flag)
              parsed = ok_flag[0usize] != 0u8
              if !parsed {
                val = lookup_enum_ctx(op, src, ts, tl)
                parsed = val != NONE_U32
              }
            }
          }
          if !parsed { return ERR_ASM_SYNTAX }
          if nops >= 256usize { return ERR_CAPACITY }
          op_words[nops] = val
          nops = nops + 1usize
          q = k
        }
      }

      // Assemble instruction words with lhs_id placed in its official SPIR-V slot
      let wc: usize = 1usize + nops + (if need_rid { 1usize } else { 0usize })
      if nw + wc > out_words.len() || nw + wc > MAX_WORDS { return ERR_CAPACITY }
      if need_rt && nops == 0usize { return ERR_ASM_SYNTAX }
      out_words[nw] = ((wc as u32) << 16u32) | op
      if need_rid {
        if need_rt {
          out_words[nw + 1usize] = op_words[0usize]
          out_words[nw + 2usize] = lhs_id
          for k in 1usize..nops {
            out_words[nw + 2usize + k] = op_words[k]
          }
        } else {
          out_words[nw + 1usize] = lhs_id
          for k in 0usize..nops {
            out_words[nw + 2usize + k] = op_words[k]
          }
        }
      } else {
        for k in 0usize..nops {
          out_words[nw + 1usize + k] = op_words[k]
        }
      }
      nw = nw + wc
    }

    let final_bound: u32 = if hdr_bound > max_id { hdr_bound } else { max_id + 1u32 }
    out_words[0usize] = SPV_MAGIC_LE
    out_words[1usize] = ver
    out_words[2usize] = gen
    out_words[3usize] = final_bound
    out_words[4usize] = schema
    out_nwords[0usize] = nw
    return OK
  }
}

// ============================================================================
// 6. Real Fixpoint SPIR-V IR Optimizer (Const-Fold, Identities, CFG, DCE)
// ============================================================================

fn opt_resolve(replace_id: &[u32], id_in: u32) -> u32
  requires replace_id.len() >= 4096usize
{
  let mut cur: u32 = id_in
  let mut steps: usize = 0usize
  while steps < 32usize {
    if (cur as usize) >= 4096usize { break }
    let nxt: u32 = replace_id[cur as usize]
    if nxt == 0u32 || nxt == cur { break }
    cur = nxt
    steps = steps + 1usize
  }
  cur
}

fn opt_rewrite_inst_uses(wbuf: &mut [u32], off: usize, wc: usize, replace_id: &[u32]) -> bool
  requires replace_id.len() >= 4096usize && wbuf.len() >= 16384usize
{
  if off >= 16384usize || wc == 0usize || off + wc > 16384usize { return false }
  let op: u32 = wbuf[off] & 65535u32
  if op == OP_PHI {
    let mut changed: bool = false
    let mut k: usize = 3usize
    while k + 1usize < wc {
      let idx: usize = (off + k) & 16383usize
      let old_v: u32 = wbuf[idx]
      let new_v: u32 = opt_resolve(replace_id, old_v)
      if new_v != old_v { wbuf[idx] = new_v; changed = true }
      k = k + 2usize
    }
    return changed
  }
  let mut k_lo: usize = wc
  let mut k_hi: usize = wc
  if op == OP_RETURN_VALUE || op == OP_BRANCH_CONDITIONAL || op == OP_SWITCH {
    k_lo = 1usize; k_hi = 2usize
  } else if op == OP_STORE {
    k_lo = 1usize; k_hi = 3usize
  } else if op == OP_LOAD || op == OP_COMPOSITE_EXTRACT ||
            op == OP_S_NEGATE || op == OP_F_NEGATE || op == OP_LOGICAL_NOT ||
            op == OP_CONVERT_F_TO_S || op == OP_CONVERT_S_TO_F || op == OP_CONVERT_U_TO_F || op == OP_BITCAST {
    k_lo = 3usize; k_hi = 4usize
  } else if op == OP_COMPOSITE_INSERT || op == OP_VECTOR_SHUFFLE ||
            (op >= OP_I_ADD && op <= OP_F_DIV) ||
            op == OP_VECTOR_TIMES_SCALAR || op == OP_MATRIX_TIMES_VECTOR || op == OP_DOT ||
            op == OP_LOGICAL_EQUAL || op == OP_LOGICAL_NOT_EQUAL || op == OP_LOGICAL_OR || op == OP_LOGICAL_AND ||
            (op >= OP_I_EQUAL && op <= OP_S_LESS_THAN_EQUAL) ||
            op == OP_F_ORD_EQUAL || op == OP_F_ORD_NOT_EQUAL || op == OP_F_ORD_LESS_THAN ||
            op == OP_F_ORD_GREATER_THAN || op == OP_F_ORD_LESS_THAN_EQUAL || op == OP_F_ORD_GREATER_THAN_EQUAL ||
            op == OP_SHIFT_RIGHT_LOGICAL || op == OP_SHIFT_LEFT_LOGICAL ||
            op == OP_BITWISE_OR || op == OP_BITWISE_XOR || op == OP_BITWISE_AND {
    k_lo = 3usize; k_hi = 5usize
  } else if op == OP_SELECT {
    k_lo = 3usize; k_hi = 6usize
  } else if op == OP_ACCESS_CHAIN || op == OP_COMPOSITE_CONSTRUCT {
    k_lo = 3usize
  } else if op == OP_FUNCTION_CALL {
    k_lo = 4usize
  } else if op == OP_EXT_INST {
    k_lo = 5usize
  } else {
    return false
  }
  let lim: usize = if k_hi <= wc { k_hi } else { wc }
  let mut changed: bool = false
  let mut k: usize = k_lo
  while k < lim {
    let idx: usize = (off + k) & 16383usize
    let old_v: u32 = wbuf[idx]
    let new_v: u32 = opt_resolve(replace_id, old_v)
    if new_v != old_v { wbuf[idx] = new_v; changed = true }
    k = k + 1usize
  }
  changed
}

fn mark_id_live(id: u32, bound: u32, live_id: &mut [u8], q_ids: &mut [u32], q_tail: &mut [usize]) -> ()
  requires live_id.len() >= 4096usize && q_ids.len() >= 4096usize && q_tail.len() >= 1usize
{
  if id > 0u32 && id < bound && (id as usize) < 4096usize {
    let iu: usize = (id as usize) & 4095usize
    if live_id[iu] == 0u8 {
      live_id[iu] = 1u8
      let qt: usize = q_tail[0usize]
      if qt < 4096usize {
        q_ids[qt & 4095usize] = id
        q_tail[0usize] = qt + 1usize
      }
    }
  }
}

fn opt_mark_inst_refs(
  wbuf: &[u32], off: usize, wc: usize, bound: u32,
  live_id: &mut [u8], q_ids: &mut [u32], q_tail: &mut [usize]
) -> ()
  requires wbuf.len() >= 16384usize && live_id.len() >= 4096usize && q_ids.len() >= 4096usize && q_tail.len() >= 1usize
{
  if off >= 16384usize || wc == 0usize || off + wc > 16384usize { return () }
  let op: u32 = wbuf[off & 16383usize] & 65535u32
  if op_has_result_type(op) {
    if wc >= 3usize {
      mark_id_live(wbuf[(off + 1usize) & 16383usize], bound, live_id, q_ids, q_tail)
      mark_id_live(wbuf[(off + 2usize) & 16383usize], bound, live_id, q_ids, q_tail)
    }
  } else if op_has_result_id(op) && wc >= 2usize {
    mark_id_live(wbuf[(off + 1usize) & 16383usize], bound, live_id, q_ids, q_tail)
  }

  let mut k_lo: usize = wc
  let mut k_hi: usize = wc
  let mut step: usize = 1usize
  if op == OP_ENTRY_POINT {
    mark_id_live(wbuf[off + 2usize], bound, live_id, q_ids, q_tail)
    let sw: usize = spv_string_words(wbuf, off + 3usize, off + wc)
    k_lo = 3usize + sw
  } else if op == OP_EXECUTION_MODE || op == OP_LINE || op == OP_BRANCH || op == OP_RETURN_VALUE || op == OP_SELECTION_MERGE {
    k_lo = 1usize; k_hi = 2usize
  } else if op == OP_LOOP_MERGE || op == OP_STORE {
    k_lo = 1usize; k_hi = 3usize
  } else if op == OP_BRANCH_CONDITIONAL {
    k_lo = 1usize; k_hi = 4usize
  } else if op == OP_SWITCH {
    mark_id_live(wbuf[off + 1usize], bound, live_id, q_ids, q_tail)
    mark_id_live(wbuf[off + 2usize], bound, live_id, q_ids, q_tail)
    k_lo = 4usize; step = 2usize
  } else if op == OP_TYPE_VECTOR || op == OP_TYPE_MATRIX || op == OP_TYPE_RUNTIME_ARRAY {
    k_lo = 2usize; k_hi = 3usize
  } else if op == OP_TYPE_ARRAY {
    k_lo = 2usize; k_hi = 4usize
  } else if op == OP_TYPE_STRUCT || op == OP_TYPE_FUNCTION {
    k_lo = 2usize
  } else if op == OP_TYPE_POINTER {
    k_lo = 3usize; k_hi = 4usize
  } else if op == OP_CONSTANT_COMPOSITE || op == OP_ACCESS_CHAIN ||
            op == OP_COMPOSITE_CONSTRUCT || op == OP_FUNCTION_CALL || op == OP_PHI {
    k_lo = 3usize
  } else if op == OP_FUNCTION {
    k_lo = 4usize; k_hi = 5usize
  } else if op == OP_VARIABLE {
    if wc == 5usize { k_lo = 4usize; k_hi = 5usize }
  } else if op == OP_LOAD || op == OP_COMPOSITE_EXTRACT ||
            op == OP_S_NEGATE || op == OP_F_NEGATE || op == OP_LOGICAL_NOT ||
            op == OP_CONVERT_F_TO_S || op == OP_CONVERT_S_TO_F || op == OP_CONVERT_U_TO_F || op == OP_BITCAST {
    k_lo = 3usize; k_hi = 4usize
  } else if op == OP_COMPOSITE_INSERT || op == OP_VECTOR_SHUFFLE ||
            (op >= OP_I_ADD && op <= OP_F_DIV) ||
            op == OP_VECTOR_TIMES_SCALAR || op == OP_MATRIX_TIMES_VECTOR || op == OP_DOT ||
            op == OP_LOGICAL_EQUAL || op == OP_LOGICAL_NOT_EQUAL || op == OP_LOGICAL_OR || op == OP_LOGICAL_AND ||
            (op >= OP_I_EQUAL && op <= OP_S_LESS_THAN_EQUAL) ||
            op == OP_F_ORD_EQUAL || op == OP_F_ORD_NOT_EQUAL || op == OP_F_ORD_LESS_THAN ||
            op == OP_F_ORD_GREATER_THAN || op == OP_F_ORD_LESS_THAN_EQUAL || op == OP_F_ORD_GREATER_THAN_EQUAL ||
            op == OP_SHIFT_RIGHT_LOGICAL || op == OP_SHIFT_LEFT_LOGICAL ||
            op == OP_BITWISE_OR || op == OP_BITWISE_XOR || op == OP_BITWISE_AND {
    k_lo = 3usize; k_hi = 5usize
  } else if op == OP_SELECT {
    k_lo = 3usize; k_hi = 6usize
  } else if op == OP_EXT_INST {
    mark_id_live(wbuf[off + 3usize], bound, live_id, q_ids, q_tail)
    k_lo = 5usize
  }
  let lim: usize = if k_hi <= wc { k_hi } else { wc }
  let mut k: usize = k_lo
  while k < lim {
    mark_id_live(wbuf[(off + k) & 16383usize], bound, live_id, q_ids, q_tail)
    k = k + step
  }
}

fn opt_is_root_inst(op: u32) -> bool {
  if op == OP_CAPABILITY || op == OP_EXTENSION || op == OP_EXT_INST_IMPORT ||
     op == OP_MEMORY_MODEL || op == OP_ENTRY_POINT || op == OP_EXECUTION_MODE ||
     op == OP_STRING || op == OP_SOURCE_EXTENSION || op == OP_SOURCE || op == OP_SOURCE_CONTINUED {
    return true
  }
  if op == OP_FUNCTION || op == OP_FUNCTION_PARAMETER || op == OP_FUNCTION_END ||
     op == OP_LABEL || op == OP_SELECTION_MERGE || op == OP_LOOP_MERGE ||
     op_is_terminator(op) || op == OP_STORE || op == OP_FUNCTION_CALL {
    return true
  }
  false
}

fn opt_find_or_add_const(
  ck: u8, ty_id: u32, bits: u32,
  bound_box: &mut [u32],
  wbuf: &mut [u32], wpos_box: &mut [usize],
  inst_off: &mut [u32], inst_len: &mut [u32], inst_alive: &mut [u8],
  inst_sec: &mut [u8], ninsts_box: &mut [usize],
  const_kind: &mut [u8], const_val: &mut [u32], const_ty: &mut [u32],
  id_def_inst: &mut [u32], replace_id: &mut [u32]
) -> u32
  requires bound_box.len() >= 1usize && wbuf.len() >= 16384usize && wpos_box.len() >= 1usize && inst_off.len() >= 4096usize && inst_len.len() >= 4096usize && inst_alive.len() >= 4096usize && inst_sec.len() >= 4096usize && ninsts_box.len() >= 1usize && const_kind.len() >= 4096usize && const_val.len() >= 4096usize && const_ty.len() >= 4096usize && id_def_inst.len() >= 4096usize && replace_id.len() >= 4096usize
{
  let b: usize = bound_box[0usize] as usize
  // Reuse existing alive matching constant first
  for id in 1usize..b {
    let iu: usize = id & 4095usize
    if const_kind[(iu) & 4095usize] == ck && const_ty[(iu) & 4095usize] == ty_id && const_val[(iu) & 4095usize] == bits {
      let di: u32 = id_def_inst[(iu) & 4095usize]
      if di != NONE_U32 && inst_alive[(di as usize) & 4095usize] != 0u8 {
        return id as u32
      }
    }
  }
  // Allocate new constant instruction in Section 9 (constants section)
  let new_id: u32 = bound_box[0usize]
  if (new_id as usize) >= MAX_BOUND { return 0u32 }
  let ni: usize = ninsts_box[0usize]
  if ni >= MAX_INSTS { return 0u32 }
  let wp: usize = wpos_box[0usize]
  let wc: usize = if ck == CK_BOOL { 3usize } else { 4usize }
  if wp + wc > MAX_WORDS { return 0u32 }
  if ck == CK_BOOL {
    let cop: u32 = if bits != 0u32 { OP_CONSTANT_TRUE } else { OP_CONSTANT_FALSE }
    wbuf[(wp) & 16383usize] = ((wc as u32) << 16u32) | cop
    wbuf[(wp + 1usize) & 16383usize] = ty_id
    wbuf[(wp + 2usize) & 16383usize] = new_id
  } else {
    wbuf[(wp) & 16383usize] = ((wc as u32) << 16u32) | OP_CONSTANT
    wbuf[(wp + 1usize) & 16383usize] = ty_id
    wbuf[(wp + 2usize) & 16383usize] = new_id
    wbuf[(wp + 3usize) & 16383usize] = bits
  }
  inst_off[(ni) & 4095usize] = wp as u32
  inst_len[(ni) & 4095usize] = wc as u32
  inst_alive[(ni) & 4095usize] = 1u8
  inst_sec[(ni) & 4095usize] = 9u8
  wpos_box[0usize] = wp + wc
  ninsts_box[0usize] = ni + 1usize
  const_kind[(new_id as usize) & 4095usize] = ck
  const_val[(new_id as usize) & 4095usize] = bits
  const_ty[(new_id as usize) & 4095usize] = ty_id
  id_def_inst[(new_id as usize) & 4095usize] = ni as u32
  replace_id[(new_id as usize) & 4095usize] = 0u32
  bound_box[0usize] = new_id + 1u32
  new_id
}

// Optimize valid SPIR-V words -> compact valid SPIR-V words, re-validating output.
// out_stats[0..8]: [words_before, words_after, insts_before, insts_after, folded, ident, blocks_removed, dce_removed]
fn spv_optimize_arena(
  in_words: &[u32], in_nwords: usize,
  out_words: &mut [u32], out_nwords: &mut [usize],
  // Reusable scratch buffers
  wbuf: &mut [u32],
  inst_off: &mut [u32], inst_len: &mut [u32], inst_alive: &mut [u8], inst_sec: &mut [u8],
  def_kind: &mut [u8], id_type: &mut [u32], id_inst: &mut [u32],
  id_func: &mut [u32], id_block: &mut [u32], id_pos: &mut [u32],
  ty_kind: &mut [u8], ty_sub: &mut [u32], ty_aux: &mut [u32],
  const_kind: &mut [u8], const_val: &mut [u32], const_ty: &mut [u32],
  func_ty_id: &mut [u32], replace_id: &mut [u32], live_id: &mut [u8], live_inst: &mut [u8],
  q_ids: &mut [u32],
  blk_label_id: &mut [u32], blk_start: &mut [u32], blk_end: &mut [u32],
  blk_term_inst: &mut [u32], blk_succ_head: &mut [u32], blk_succ_cnt: &mut [u32],
  blk_pred_head: &mut [u32], blk_pred_cnt: &mut [u32], blk_pred_cur: &mut [u32],
  cfg_succ: &mut [u32], cfg_pred: &mut [u32],
  rpo_num: &mut [u32], rpo_order: &mut [u32], idom_rpo: &mut [u32],
  dfs_blk: &mut [u32], dfs_si: &mut [u32], dfs_vis: &mut [u8],
  fn_start: &mut [u32], fn_end: &mut [u32], fn_id: &mut [u32],
  bound_box: &mut [u32], wpos_box: &mut [usize], ninsts_box: &mut [usize], q_tail: &mut [usize],
  out_stats: &mut [u64]
) -> i32
  requires in_words.len() >= 16384usize && out_words.len() >= 16384usize && out_nwords.len() >= 1usize && wbuf.len() >= 16384usize && inst_off.len() >= 4096usize && inst_len.len() >= 4096usize && inst_alive.len() >= 4096usize && inst_sec.len() >= 4096usize && def_kind.len() >= 4096usize && id_type.len() >= 4096usize && id_inst.len() >= 4096usize && id_func.len() >= 4096usize && id_block.len() >= 4096usize && id_pos.len() >= 4096usize && ty_kind.len() >= 4096usize && ty_sub.len() >= 4096usize && ty_aux.len() >= 4096usize && const_kind.len() >= 4096usize && const_val.len() >= 4096usize && const_ty.len() >= 4096usize && func_ty_id.len() >= 4096usize && replace_id.len() >= 4096usize && live_id.len() >= 4096usize && live_inst.len() >= 4096usize && q_ids.len() >= 4096usize && blk_label_id.len() >= 256usize && blk_start.len() >= 256usize && blk_end.len() >= 256usize && blk_term_inst.len() >= 256usize && blk_succ_head.len() >= 256usize && blk_succ_cnt.len() >= 256usize && blk_pred_head.len() >= 256usize && blk_pred_cnt.len() >= 256usize && blk_pred_cur.len() >= 256usize && cfg_succ.len() >= 1024usize && cfg_pred.len() >= 1024usize && rpo_num.len() >= 256usize && rpo_order.len() >= 256usize && idom_rpo.len() >= 256usize && dfs_blk.len() >= 256usize && dfs_si.len() >= 256usize && dfs_vis.len() >= 256usize && fn_start.len() >= 64usize && fn_end.len() >= 64usize && fn_id.len() >= 64usize && bound_box.len() >= 1usize && wpos_box.len() >= 1usize && ninsts_box.len() >= 1usize && q_tail.len() >= 1usize && out_stats.len() >= 8usize
{
  let vrc: i32 = spv_validate_arena(
    in_words, in_nwords,
    inst_off, inst_len, def_kind, id_type, id_inst, id_func, id_block, id_pos,
    ty_kind, ty_sub, ty_aux, const_kind, const_val, func_ty_id,
    blk_label_id, blk_start, blk_end, blk_term_inst,
    blk_succ_head, blk_succ_cnt, blk_pred_head, blk_pred_cnt, blk_pred_cur,
    cfg_succ, cfg_pred, rpo_num, rpo_order, idom_rpo, dfs_blk, dfs_si, dfs_vis,
    fn_start, fn_end, fn_id, out_stats)
  if vrc != OK { return vrc }

  let orig_ninsts: usize = out_stats[2usize] as usize
  let nfuncs_orig: usize = out_stats[3usize] as usize
  bound_box[0usize] = in_words[(3usize) & 16383usize]
  wpos_box[0usize] = in_nwords
  ninsts_box[0usize] = orig_ninsts

    if in_nwords <= 16384usize && in_nwords <= in_words.len() {
      for i in 0usize..in_nwords { wbuf[(i) & 16383usize] = in_words[(i) & 16383usize] }
    }
    let bu: usize = bound_box[0usize] as usize
    if bu <= 4096usize {
      for i in 0usize..bu {
        replace_id[(i) & 4095usize] = 0u32
        const_ty[(i) & 4095usize] = id_type[(i) & 4095usize]
      }
    }
    let mut in_fn_scan: bool = false
    if orig_ninsts <= 4096usize {
      for ii in 0usize..orig_ninsts {
        inst_alive[(ii) & 4095usize] = 1u8
        let op: u32 = wbuf[(inst_off[(ii) & 4095usize] as usize) & 16383usize] & 65535u32
        if op == OP_FUNCTION { in_fn_scan = true }
        if in_fn_scan {
          inst_sec[(ii) & 4095usize] = 10u8
        } else {
          inst_sec[(ii) & 4095usize] = op_section(op)
        }
        if op == OP_FUNCTION_END { in_fn_scan = false }
      }
    }

    let mut cnt_folded: u64 = 0u64
    let mut cnt_ident: u64 = 0u64
    let mut cnt_blk_rem: u64 = 0u64
    let mut cnt_dce: u64 = 0u64

    // Fixpoint optimization loop (up to 8 passes)
    let mut iter: usize = 0usize
    while iter < 8usize {
      let mut any_change: bool = false
      let mut dirty_replace: bool = false
      let ninsts_cur: usize = ninsts_box[0usize]

      // Step 2: Constant folding & algebraic identities
      let mut prev_alive_inst: usize = NONE_U32 as usize
      for ii in 0usize..ninsts_cur {
        if inst_alive[(ii) & 4095usize] == 0u8 { continue }
        if inst_sec[(ii) & 4095usize] != 10u8 { prev_alive_inst = NONE_U32 as usize; continue }
        let off: usize = inst_off[(ii) & 4095usize] as usize
        let wc: usize = inst_len[(ii) & 4095usize] as usize
        let op: u32 = wbuf[(off) & 16383usize] & 65535u32

        if op == OP_LABEL {
          prev_alive_inst = ii
          continue
        }

        // Branch folding on constant bool condition
        if op == OP_BRANCH_CONDITIONAL {
          let cond: u32 = opt_resolve(replace_id, wbuf[(off + 1usize) & 16383usize])
          if const_kind[(cond as usize) & 4095usize] == CK_BOOL {
            let tgt: u32 = if const_val[(cond as usize) & 4095usize] != 0u32 { wbuf[(off + 2usize) & 16383usize] } else { wbuf[(off + 3usize) & 16383usize] }
            wbuf[(off) & 16383usize] = (2u32 << 16u32) | OP_BRANCH
            wbuf[(off + 1usize) & 16383usize] = tgt
            inst_len[(ii) & 4095usize] = 2u32
            // Kill immediately preceding OpSelectionMerge if present
            if prev_alive_inst != (NONE_U32 as usize) {
              let pop: u32 = wbuf[(inst_off[(prev_alive_inst) & 4095usize] as usize) & 16383usize] & 65535u32
              if pop == OP_SELECTION_MERGE {
                inst_alive[(prev_alive_inst) & 4095usize] = 0u8
              }
            }
            cnt_folded = cnt_folded + 1u64
            any_change = true
          }
          prev_alive_inst = ii
          continue
        }

        if op == OP_I_ADD || op == OP_I_SUB || op == OP_I_MUL {
          let rt: u32 = wbuf[(off + 1usize) & 16383usize]
          let rid: u32 = wbuf[(off + 2usize) & 16383usize]
          if ty_kind[(rt as usize) & 4095usize] == TY_INT && ty_sub[(rt as usize) & 4095usize] == 32u32 {
            let a: u32 = opt_resolve(replace_id, wbuf[(off + 3usize) & 16383usize])
            let b: u32 = opt_resolve(replace_id, wbuf[(off + 4usize) & 16383usize])
            let ca: bool = const_kind[(a as usize) & 4095usize] == CK_INT32
            let cb: bool = const_kind[(b as usize) & 4095usize] == CK_INT32
            let va: u32 = const_val[(a as usize) & 4095usize]
            let vb: u32 = const_val[(b as usize) & 4095usize]
            if ca && cb {
              let mut res: u32 = 0u32
              if op == OP_I_ADD { res = va + vb }
              else if op == OP_I_SUB { res = va - vb }
              else { res = va * vb }
              let cid: u32 = opt_find_or_add_const(CK_INT32, rt, res, bound_box, wbuf, wpos_box,
                inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
              if cid != 0u32 {
                dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid
                inst_alive[(ii) & 4095usize] = 0u8
                cnt_folded = cnt_folded + 1u64
                any_change = true
              }
            } else if op == OP_I_ADD && cb && vb == 0u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_I_ADD && ca && va == 0u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = b; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_I_SUB && cb && vb == 0u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_I_SUB && a == b {
              let cid: u32 = opt_find_or_add_const(CK_INT32, rt, 0u32, bound_box, wbuf, wpos_box,
                inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
              if cid != 0u32 {
                dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
              }
            } else if op == OP_I_MUL && ((cb && vb == 0u32) || (ca && va == 0u32)) {
              let cid: u32 = opt_find_or_add_const(CK_INT32, rt, 0u32, bound_box, wbuf, wpos_box,
                inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
              if cid != 0u32 {
                dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
              }
            } else if op == OP_I_MUL && cb && vb == 1u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_I_MUL && ca && va == 1u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = b; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            }
          }
          prev_alive_inst = ii
          continue
        }

        if op == OP_S_NEGATE {
          let rt: u32 = wbuf[(off + 1usize) & 16383usize]
          let rid: u32 = wbuf[(off + 2usize) & 16383usize]
          let a: u32 = opt_resolve(replace_id, wbuf[(off + 3usize) & 16383usize])
          if ty_kind[(rt as usize) & 4095usize] == TY_INT && ty_sub[(rt as usize) & 4095usize] == 32u32 && const_kind[(a as usize) & 4095usize] == CK_INT32 {
            let res: u32 = 0u32 - const_val[(a as usize) & 4095usize]
            let cid: u32 = opt_find_or_add_const(CK_INT32, rt, res, bound_box, wbuf, wpos_box,
              inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
            if cid != 0u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_folded = cnt_folded + 1u64; any_change = true
            }
          }
          prev_alive_inst = ii
          continue
        }

        if op == OP_F_ADD || op == OP_F_SUB || op == OP_F_MUL {
          let rt: u32 = wbuf[(off + 1usize) & 16383usize]
          let rid: u32 = wbuf[(off + 2usize) & 16383usize]
          if ty_kind[(rt as usize) & 4095usize] == TY_FLOAT && ty_sub[(rt as usize) & 4095usize] == 32u32 {
            let a: u32 = opt_resolve(replace_id, wbuf[(off + 3usize) & 16383usize])
            let b: u32 = opt_resolve(replace_id, wbuf[(off + 4usize) & 16383usize])
            let ca: bool = const_kind[(a as usize) & 4095usize] == CK_FLOAT32
            let cb: bool = const_kind[(b as usize) & 4095usize] == CK_FLOAT32
            let va: u32 = const_val[(a as usize) & 4095usize]
            let vb: u32 = const_val[(b as usize) & 4095usize]
            if ca && cb && f32_is_finite_bits(va) && f32_is_finite_bits(vb) {
              let fa: f32 = bitcast_u32_f32(va)
              let fb: f32 = bitcast_u32_f32(vb)
              let mut fr: f32 = 0.0f32
              if op == OP_F_ADD { fr = fa + fb }
              else if op == OP_F_SUB { fr = fa - fb }
              else { fr = fa * fb }
              let rb: u32 = bitcast_f32_u32(fr)
              if f32_is_finite_bits(rb) {
                let cid: u32 = opt_find_or_add_const(CK_FLOAT32, rt, rb, bound_box, wbuf, wpos_box,
                  inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
                if cid != 0u32 {
                  dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_folded = cnt_folded + 1u64; any_change = true
                }
              }
            } else if op == OP_F_ADD && cb && f32_is_zero_bits(vb) {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_F_ADD && ca && f32_is_zero_bits(va) {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = b; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_F_SUB && cb && f32_is_zero_bits(vb) {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_F_SUB && a == b {
              let cid: u32 = opt_find_or_add_const(CK_FLOAT32, rt, 0u32, bound_box, wbuf, wpos_box,
                inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
              if cid != 0u32 {
                dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
              }
            } else if op == OP_F_MUL && ((cb && f32_is_zero_bits(vb)) || (ca && f32_is_zero_bits(va))) {
              let cid: u32 = opt_find_or_add_const(CK_FLOAT32, rt, 0u32, bound_box, wbuf, wpos_box,
                inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
              if cid != 0u32 {
                dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
              }
            } else if op == OP_F_MUL && cb && vb == 1065353216u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_F_MUL && ca && va == 1065353216u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = b; inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            }
          }
          prev_alive_inst = ii
          continue
        }

        if op == OP_F_NEGATE {
          let rt: u32 = wbuf[(off + 1usize) & 16383usize]
          let rid: u32 = wbuf[(off + 2usize) & 16383usize]
          let a: u32 = opt_resolve(replace_id, wbuf[(off + 3usize) & 16383usize])
          if ty_kind[(rt as usize) & 4095usize] == TY_FLOAT && ty_sub[(rt as usize) & 4095usize] == 32u32 && const_kind[(a as usize) & 4095usize] == CK_FLOAT32 {
            let res: u32 = const_val[(a as usize) & 4095usize] ^ 2147483648u32
            let cid: u32 = opt_find_or_add_const(CK_FLOAT32, rt, res, bound_box, wbuf, wpos_box,
              inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
            if cid != 0u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_folded = cnt_folded + 1u64; any_change = true
            }
          }
          prev_alive_inst = ii
          continue
        }

        if op == OP_LOGICAL_NOT {
          let rt: u32 = wbuf[(off + 1usize) & 16383usize]
          let rid: u32 = wbuf[(off + 2usize) & 16383usize]
          let a: u32 = opt_resolve(replace_id, wbuf[(off + 3usize) & 16383usize])
          if ty_kind[(rt as usize) & 4095usize] == TY_BOOL && const_kind[(a as usize) & 4095usize] == CK_BOOL {
            let res: u32 = if const_val[(a as usize) & 4095usize] == 0u32 { 1u32 } else { 0u32 }
            let cid: u32 = opt_find_or_add_const(CK_BOOL, rt, res, bound_box, wbuf, wpos_box,
              inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
            if cid != 0u32 {
              dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_folded = cnt_folded + 1u64; any_change = true
            }
          }
          prev_alive_inst = ii
          continue
        }

        if op == OP_LOGICAL_AND || op == OP_LOGICAL_OR || op == OP_LOGICAL_EQUAL || op == OP_LOGICAL_NOT_EQUAL {
          let rt: u32 = wbuf[(off + 1usize) & 16383usize]
          let rid: u32 = wbuf[(off + 2usize) & 16383usize]
          if ty_kind[(rt as usize) & 4095usize] == TY_BOOL {
            let a: u32 = opt_resolve(replace_id, wbuf[(off + 3usize) & 16383usize])
            let b: u32 = opt_resolve(replace_id, wbuf[(off + 4usize) & 16383usize])
            let ca: bool = const_kind[(a as usize) & 4095usize] == CK_BOOL
            let cb: bool = const_kind[(b as usize) & 4095usize] == CK_BOOL
            let va: u32 = const_val[(a as usize) & 4095usize]
            let vb: u32 = const_val[(b as usize) & 4095usize]
            if ca && cb {
              let mut res: u32 = 0u32
              if op == OP_LOGICAL_AND { res = if va != 0u32 && vb != 0u32 { 1u32 } else { 0u32 } }
              else if op == OP_LOGICAL_OR { res = if va != 0u32 || vb != 0u32 { 1u32 } else { 0u32 } }
              else if op == OP_LOGICAL_EQUAL { res = if va == vb { 1u32 } else { 0u32 } }
              else { res = if va != vb { 1u32 } else { 0u32 } }
              let cid: u32 = opt_find_or_add_const(CK_BOOL, rt, res, bound_box, wbuf, wpos_box,
                inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
              if cid != 0u32 {
                dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_folded = cnt_folded + 1u64; any_change = true
              }
            } else if op == OP_LOGICAL_AND && cb {
              if vb != 0u32 { dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a } else { dirty_replace = true; replace_id[(rid as usize) & 4095usize] = b }
              inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_LOGICAL_AND && ca {
              if va != 0u32 { dirty_replace = true; replace_id[(rid as usize) & 4095usize] = b } else { dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a }
              inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_LOGICAL_OR && cb {
              if vb == 0u32 { dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a } else { dirty_replace = true; replace_id[(rid as usize) & 4095usize] = b }
              inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            } else if op == OP_LOGICAL_OR && ca {
              if va == 0u32 { dirty_replace = true; replace_id[(rid as usize) & 4095usize] = b } else { dirty_replace = true; replace_id[(rid as usize) & 4095usize] = a }
              inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
            }
          }
          prev_alive_inst = ii
          continue
        }

        if op == OP_I_EQUAL || op == OP_I_NOT_EQUAL ||
           op == OP_S_LESS_THAN || op == OP_S_GREATER_THAN ||
           op == OP_U_LESS_THAN || op == OP_U_GREATER_THAN {
          let rt: u32 = wbuf[(off + 1usize) & 16383usize]
          let rid: u32 = wbuf[(off + 2usize) & 16383usize]
          if ty_kind[(rt as usize) & 4095usize] == TY_BOOL {
            let a: u32 = opt_resolve(replace_id, wbuf[(off + 3usize) & 16383usize])
            let b: u32 = opt_resolve(replace_id, wbuf[(off + 4usize) & 16383usize])
            if const_kind[(a as usize) & 4095usize] == CK_INT32 && const_kind[(b as usize) & 4095usize] == CK_INT32 {
              let va: u32 = const_val[(a as usize) & 4095usize]
              let vb: u32 = const_val[(b as usize) & 4095usize]
              let sa: i32 = va as i32
              let sb: i32 = vb as i32
              let mut rv: bool = false
              if op == OP_I_EQUAL { rv = va == vb }
              else if op == OP_I_NOT_EQUAL { rv = va != vb }
              else if op == OP_S_LESS_THAN { rv = sa < sb }
              else if op == OP_S_GREATER_THAN { rv = sa > sb }
              else if op == OP_U_LESS_THAN { rv = va < vb }
              else { rv = va > vb }
              let cid: u32 = opt_find_or_add_const(CK_BOOL, rt, if rv { 1u32 } else { 0u32 }, bound_box, wbuf, wpos_box,
                inst_off, inst_len, inst_alive, inst_sec, ninsts_box, const_kind, const_val, const_ty, id_inst, replace_id)
              if cid != 0u32 {
                dirty_replace = true; replace_id[(rid as usize) & 4095usize] = cid; inst_alive[(ii) & 4095usize] = 0u8; cnt_folded = cnt_folded + 1u64; any_change = true
              }
            }
          }
          prev_alive_inst = ii
          continue
        }

        if op == OP_SELECT {
          let rid: u32 = wbuf[(off + 2usize) & 16383usize]
          let cond: u32 = opt_resolve(replace_id, wbuf[(off + 3usize) & 16383usize])
          let o1: u32 = opt_resolve(replace_id, wbuf[(off + 4usize) & 16383usize])
          let o2: u32 = opt_resolve(replace_id, wbuf[(off + 5usize) & 16383usize])
          if const_kind[(cond as usize) & 4095usize] == CK_BOOL {
            dirty_replace = true; replace_id[(rid as usize) & 4095usize] = if const_val[(cond as usize) & 4095usize] != 0u32 { o1 } else { o2 }
            inst_alive[(ii) & 4095usize] = 0u8; cnt_folded = cnt_folded + 1u64; any_change = true
          } else if o1 == o2 {
            dirty_replace = true; replace_id[(rid as usize) & 4095usize] = o1
            inst_alive[(ii) & 4095usize] = 0u8; cnt_ident = cnt_ident + 1u64; any_change = true
          }
          prev_alive_inst = ii
          continue
        }

        prev_alive_inst = ii
      }

      // Step 3: CFG Reachability -> Unreachable Block Elimination & OpPhi Dead-Pred Pruning
      let nfuncs: usize = nfuncs_orig
      for fi in 0usize..nfuncs {
        let f_beg: usize = fn_start[(fi) & 63usize] as usize
        let f_end: usize = fn_end[(fi) & 63usize] as usize
        let mut nb: usize = 0usize
        for ii in (f_beg + 1usize)..f_end {
          if inst_alive[(ii) & 4095usize] == 0u8 { continue }
          let off: usize = inst_off[(ii) & 4095usize] as usize
          let op: u32 = wbuf[(off) & 16383usize] & 65535u32
          if op == OP_LABEL {
            if nb > 0usize { blk_end[(nb - 1usize) & 255usize] = ii as u32 }
            blk_label_id[(nb) & 255usize] = wbuf[(off + 1usize) & 16383usize]
            blk_start[(nb) & 255usize] = ii as u32
            blk_term_inst[(nb) & 255usize] = NONE_U32
            blk_succ_cnt[(nb) & 255usize] = 0u32
            id_block[(wbuf[(off + 1usize) & 16383usize] as usize) & 4095usize] = nb as u32
            nb = nb + 1usize
          } else if op_is_terminator(op) {
            if nb > 0usize { blk_term_inst[(nb - 1usize) & 255usize] = ii as u32 }
          }
        }
        if nb == 0usize { continue }
        blk_end[(nb - 1usize) & 255usize] = f_end as u32

        let mut n_edges: usize = 0usize
        for b in 0usize..nb {
          blk_succ_head[(b) & 255usize] = n_edges as u32
          let ti: u32 = blk_term_inst[(b) & 255usize]
          if ti == NONE_U32 { continue }
          let toff: usize = inst_off[(ti as usize) & 4095usize] as usize
          let twc: usize = inst_len[(ti as usize) & 4095usize] as usize
          let top: u32 = wbuf[(toff) & 16383usize] & 65535u32
          let mut sc: u32 = 0u32
          if top == OP_BRANCH {
            cfg_succ[(n_edges) & 1023usize] = id_block[(wbuf[(toff + 1usize) & 16383usize] as usize) & 4095usize]
            n_edges = n_edges + 1usize; sc = 1u32
          } else if top == OP_BRANCH_CONDITIONAL {
            let b1: u32 = id_block[(wbuf[(toff + 2usize) & 16383usize] as usize) & 4095usize]
            let b2: u32 = id_block[(wbuf[(toff + 3usize) & 16383usize] as usize) & 4095usize]
            cfg_succ[(n_edges) & 1023usize] = b1; n_edges = n_edges + 1usize; sc = 1u32
            if b2 != b1 { cfg_succ[(n_edges) & 1023usize] = b2; n_edges = n_edges + 1usize; sc = 2u32 }
          } else if top == OP_SWITCH {
            let db: u32 = id_block[(wbuf[(toff + 2usize) & 16383usize] as usize) & 4095usize]
            cfg_succ[(n_edges) & 1023usize] = db; n_edges = n_edges + 1usize; sc = 1u32
            let mut k: usize = 3usize
            while k + 1usize < twc {
              let cb: u32 = id_block[(wbuf[(toff + k + 1usize) & 16383usize] as usize) & 4095usize]
              cfg_succ[(n_edges) & 1023usize] = cb; n_edges = n_edges + 1usize; sc = sc + 1u32
              k = k + 2usize
            }
          }
          blk_succ_cnt[(b) & 255usize] = sc
        }

        // BFS/DFS reachability from block 0
        for b in 0usize..nb { dfs_vis[(b) & 255usize] = 0u8 }
        dfs_vis[0usize] = 1u8
        dfs_blk[0usize] = 0u32
        let mut qh: usize = 0usize
        let mut qt: usize = 1usize
        while qh < qt {
          let ub: usize = dfs_blk[(qh) & 255usize] as usize
          qh = qh + 1usize
          let sh: usize = blk_succ_head[(ub) & 255usize] as usize
          let sc: usize = blk_succ_cnt[(ub) & 255usize] as usize
          for e in 0usize..sc {
            let nb_i: usize = cfg_succ[(sh + e) & 1023usize] as usize
            if dfs_vis[(nb_i) & 255usize] == 0u8 {
              dfs_vis[(nb_i) & 255usize] = 1u8
              dfs_blk[(qt) & 255usize] = nb_i as u32
              qt = qt + 1usize
            }
          }
        }

        // Kill all unreachable blocks
        for b in 0usize..nb {
          if dfs_vis[(b) & 255usize] == 0u8 {
            let bb: usize = blk_start[(b) & 255usize] as usize
            let be: usize = blk_end[(b) & 255usize] as usize
            for ii in bb..be {
              if inst_alive[(ii) & 4095usize] != 0u8 {
                inst_alive[(ii) & 4095usize] = 0u8
                any_change = true
              }
            }
            cnt_blk_rem = cnt_blk_rem + 1u64
          }
        }

        // Prune OpPhi entries whose parent block is unreachable or no longer branches to b
        for b in 0usize..nb {
          if dfs_vis[(b) & 255usize] == 0u8 { continue }
          let bb: usize = (blk_start[(b) & 255usize] as usize) + 1usize
          let be: usize = blk_end[(b) & 255usize] as usize
          for ii in bb..be {
            if inst_alive[(ii) & 4095usize] == 0u8 { continue }
            let off: usize = inst_off[(ii) & 4095usize] as usize
            let wc: usize = inst_len[(ii) & 4095usize] as usize
            let op: u32 = wbuf[(off) & 16383usize] & 65535u32
            if op != OP_PHI { continue }
            let rid: u32 = wbuf[(off + 2usize) & 16383usize]
            let npairs: usize = (wc - 3usize) / 2usize
            let mut kept: usize = 0usize
            for k in 0usize..npairs {
              let v_id: u32 = wbuf[(off + 3usize + k * 2usize) & 16383usize]
              let p_lbl: u32 = wbuf[(off + 4usize + k * 2usize) & 16383usize]
              let pb: usize = id_block[(p_lbl as usize) & 4095usize] as usize
              // Check pb is reachable AND actually has an edge to b
              let mut valid_edge: bool = false
              if pb < nb && dfs_vis[(pb) & 255usize] != 0u8 {
                let sh: usize = blk_succ_head[(pb) & 255usize] as usize
                let sc: usize = blk_succ_cnt[(pb) & 255usize] as usize
                for e in 0usize..sc {
                  if cfg_succ[(sh + e) & 1023usize] == (b as u32) { valid_edge = true; break }
                }
              }
              if valid_edge {
                wbuf[(off + 3usize + kept * 2usize) & 16383usize] = v_id
                wbuf[(off + 4usize + kept * 2usize) & 16383usize] = p_lbl
                kept = kept + 1usize
              }
            }
            if kept == 1usize {
              let only_v: u32 = opt_resolve(replace_id, wbuf[(off + 3usize) & 16383usize])
              if only_v != rid {
                dirty_replace = true; replace_id[(rid as usize) & 4095usize] = only_v
                inst_alive[(ii) & 4095usize] = 0u8
                cnt_dce = cnt_dce + 1u64
                any_change = true
              }
            } else if kept != npairs && kept > 0usize {
              let new_wc: usize = 3usize + kept * 2usize
              wbuf[(off) & 16383usize] = ((new_wc as u32) << 16u32) | OP_PHI
              inst_len[(ii) & 4095usize] = new_wc as u32
              any_change = true
            }
          }
        }
      }

      // Step 3b: Apply all ID substitutions produced by Steps 2 & 3 BEFORE DCE liveness!
      if dirty_replace {
        let ninsts_sub: usize = ninsts_box[0usize]
        for ii in 0usize..ninsts_sub {
          if inst_alive[(ii) & 4095usize] == 0u8 || inst_sec[(ii) & 4095usize] != 10u8 { continue }
          let off: usize = inst_off[(ii) & 4095usize] as usize
          let wc: usize = inst_len[(ii) & 4095usize] as usize
          if opt_rewrite_inst_uses(wbuf, off, wc, replace_id) {
            any_change = true
          }
        }
      }

      // Step 4: Mark-Live-From-Roots DCE (eliminates dead pure defs, dead cyclic phis,
      // unused constants/local vars, and dangling OpName/OpDecorate targets)
      let cur_b: usize = bound_box[0usize] as usize
      let ninsts_all: usize = ninsts_box[0usize]
      for i in 0usize..cur_b { live_id[(i) & 4095usize] = 0u8 }
      for ii in 0usize..ninsts_all { live_inst[(ii) & 4095usize] = 0u8 }
      q_tail[0usize] = 0usize

      for ii in 0usize..ninsts_all {
        if inst_alive[(ii) & 4095usize] == 0u8 { continue }
        let off: usize = inst_off[(ii) & 4095usize] as usize
        let wc: usize = inst_len[(ii) & 4095usize] as usize
        let op: u32 = wbuf[(off) & 16383usize] & 65535u32
        if opt_is_root_inst(op) {
          live_inst[(ii) & 4095usize] = 1u8
          opt_mark_inst_refs(wbuf, off, wc, bound_box[0usize], live_id, q_ids, q_tail)
        }
      }

      // Propagate liveness backward through defining instructions
      let mut q_head: usize = 0usize
      while q_head < q_tail[0usize] {
        let lid: u32 = q_ids[(q_head) & 4095usize]
        q_head = q_head + 1usize
        let di: u32 = id_inst[(lid as usize) & 4095usize]
        if di != NONE_U32 {
          let diu: usize = di as usize
          if inst_alive[(diu) & 4095usize] != 0u8 && live_inst[(diu) & 4095usize] == 0u8 {
            live_inst[(diu) & 4095usize] = 1u8
            opt_mark_inst_refs(wbuf, inst_off[(diu) & 4095usize] as usize, inst_len[(diu) & 4095usize] as usize, bound_box[0usize], live_id, q_ids, q_tail)
          }
        }
      }

      // Keep OpName/OpMemberName/OpDecorate/OpMemberDecorate iff target is live
      for ii in 0usize..ninsts_all {
        if inst_alive[(ii) & 4095usize] == 0u8 || live_inst[(ii) & 4095usize] != 0u8 { continue }
        let off: usize = inst_off[(ii) & 4095usize] as usize
        let op: u32 = wbuf[(off) & 16383usize] & 65535u32
        if op == OP_NAME || op == OP_MEMBER_NAME || op == OP_DECORATE || op == OP_MEMBER_DECORATE {
          let tgt: u32 = wbuf[(off + 1usize) & 16383usize]
          if tgt < bound_box[0usize] && live_id[(tgt as usize) & 4095usize] != 0u8 {
            live_inst[(ii) & 4095usize] = 1u8
          }
        }
      }

      // Sweep dead instructions
      for ii in 0usize..ninsts_all {
        if inst_alive[(ii) & 4095usize] != 0u8 && live_inst[(ii) & 4095usize] == 0u8 {
          inst_alive[(ii) & 4095usize] = 0u8
          cnt_dce = cnt_dce + 1u64
          any_change = true
        }
      }

      if !any_change { break }
      iter = iter + 1usize
    }

    // Emit alive instructions in strict section order:
    //   1) Original instructions in sections 0..9 (ii < orig_ninsts && sec <= 9)
    //   2) Newly materialized alive constants in section 9 (ii >= orig_ninsts)
    //   3) Original alive function instructions in section 10 (ii < orig_ninsts && sec == 10)
    let mut out_p: usize = 5usize
    let mut alive_insts: u64 = 0u64
    let mut max_alive_id: u32 = 0u32
    let ninsts_final: usize = ninsts_box[0usize]

    // Phase E1: original sec 0..9
    for ii in 0usize..orig_ninsts {
      if inst_alive[(ii) & 4095usize] == 0u8 || inst_sec[(ii) & 4095usize] == 10u8 { continue }
      let off: usize = inst_off[(ii) & 4095usize] as usize
      let wc: usize = inst_len[(ii) & 4095usize] as usize
      if out_p + wc > out_words.len() { return ERR_CAPACITY }
      for k in 0usize..wc { out_words[(out_p + k) & 16383usize] = wbuf[(off + k) & 16383usize] }
      let op: u32 = wbuf[(off) & 16383usize] & 65535u32
      if op_has_result_id(op) {
        let rid: u32 = if op_has_result_type(op) { wbuf[(off + 2usize) & 16383usize] } else { wbuf[(off + 1usize) & 16383usize] }
        if rid > max_alive_id { max_alive_id = rid }
      }
      out_p = out_p + wc
      alive_insts = alive_insts + 1u64
    }
    // Phase E2: newly created alive constants
    for ii in orig_ninsts..ninsts_final {
      if inst_alive[(ii) & 4095usize] == 0u8 { continue }
      let off: usize = inst_off[(ii) & 4095usize] as usize
      let wc: usize = inst_len[(ii) & 4095usize] as usize
      if out_p + wc > out_words.len() { return ERR_CAPACITY }
      for k in 0usize..wc { out_words[(out_p + k) & 16383usize] = wbuf[(off + k) & 16383usize] }
      let rid: u32 = wbuf[(off + 2usize) & 16383usize]
      if rid > max_alive_id { max_alive_id = rid }
      out_p = out_p + wc
      alive_insts = alive_insts + 1u64
    }
    // Phase E3: original alive sec 10 (functions)
    for ii in 0usize..orig_ninsts {
      if inst_alive[(ii) & 4095usize] == 0u8 || inst_sec[(ii) & 4095usize] != 10u8 { continue }
      let off: usize = inst_off[(ii) & 4095usize] as usize
      let wc: usize = inst_len[(ii) & 4095usize] as usize
      if out_p + wc > out_words.len() { return ERR_CAPACITY }
      for k in 0usize..wc { out_words[(out_p + k) & 16383usize] = wbuf[(off + k) & 16383usize] }
      let op: u32 = wbuf[(off) & 16383usize] & 65535u32
      if op_has_result_id(op) {
        let rid: u32 = if op_has_result_type(op) { wbuf[(off + 2usize) & 16383usize] } else { wbuf[(off + 1usize) & 16383usize] }
        if rid > max_alive_id { max_alive_id = rid }
      }
      out_p = out_p + wc
      alive_insts = alive_insts + 1u64
    }

    out_words[0usize] = in_words[(0usize) & 16383usize]
    out_words[1usize] = in_words[(1usize) & 16383usize]
    out_words[2usize] = in_words[(2usize) & 16383usize]
    out_words[3usize] = max_alive_id + 1u32
    out_words[4usize] = in_words[(4usize) & 16383usize]
    out_nwords[0usize] = out_p

    // Mandatory post-optimization full static re-validation!
    let post_rc: i32 = spv_validate_arena(
      out_words, out_p,
      inst_off, inst_len, def_kind, id_type, id_inst, id_func, id_block, id_pos,
      ty_kind, ty_sub, ty_aux, const_kind, const_val, func_ty_id,
      blk_label_id, blk_start, blk_end, blk_term_inst,
      blk_succ_head, blk_succ_cnt, blk_pred_head, blk_pred_cnt, blk_pred_cur,
      cfg_succ, cfg_pred, rpo_num, rpo_order, idom_rpo, dfs_blk, dfs_si, dfs_vis,
      fn_start, fn_end, fn_id, out_stats)
    if post_rc != OK { return ERR_OPT_INVALID }

    out_stats[0usize] = in_nwords as u64
    out_stats[1usize] = out_p as u64
    out_stats[2usize] = orig_ninsts as u64
    out_stats[3usize] = alive_insts
    out_stats[4usize] = cnt_folded
    out_stats[5usize] = cnt_ident
    out_stats[6usize] = cnt_blk_rem
    out_stats[7usize] = cnt_dce
    return OK
}

fn spv_optimize(
  in_words: &[u32], in_nwords: usize,
  out_words: &mut [u32], out_nwords: &mut [usize],
  out_stats: &mut [u64]
) -> i32
  requires in_words.len() >= 16384usize && out_words.len() >= 16384usize
  requires out_nwords.len() >= 1usize
  requires out_stats.len() >= 8usize
{
  region or_top {
    let mut wbuf = alloc<u32>(MAX_WORDS) in or_top
    let mut inst_off = alloc<u32>(MAX_INSTS) in or_top
    let mut inst_len = alloc<u32>(MAX_INSTS) in or_top
    let mut inst_alive = alloc<u8>(MAX_INSTS) in or_top
    let mut inst_sec = alloc<u8>(MAX_INSTS) in or_top
    let mut def_kind = alloc<u8>(MAX_BOUND) in or_top
    let mut id_type = alloc<u32>(MAX_BOUND) in or_top
    let mut id_inst = alloc<u32>(MAX_BOUND) in or_top
    let mut id_func = alloc<u32>(MAX_BOUND) in or_top
    let mut id_block = alloc<u32>(MAX_BOUND) in or_top
    let mut id_pos = alloc<u32>(MAX_BOUND) in or_top
    let mut ty_kind = alloc<u8>(MAX_BOUND) in or_top
    let mut ty_sub = alloc<u32>(MAX_BOUND) in or_top
    let mut ty_aux = alloc<u32>(MAX_BOUND) in or_top
    let mut const_kind = alloc<u8>(MAX_BOUND) in or_top
    let mut const_val = alloc<u32>(MAX_BOUND) in or_top
    let mut const_ty = alloc<u32>(MAX_BOUND) in or_top
    let mut func_ty_id = alloc<u32>(MAX_BOUND) in or_top
    let mut replace_id = alloc<u32>(MAX_BOUND) in or_top
    let mut live_id = alloc<u8>(MAX_BOUND) in or_top
    let mut live_inst = alloc<u8>(MAX_INSTS) in or_top
    let mut q_ids = alloc<u32>(MAX_BOUND) in or_top
    let mut blk_label_id = alloc<u32>(MAX_BLOCKS) in or_top
    let mut blk_start = alloc<u32>(MAX_BLOCKS) in or_top
    let mut blk_end = alloc<u32>(MAX_BLOCKS) in or_top
    let mut blk_term_inst = alloc<u32>(MAX_BLOCKS) in or_top
    let mut blk_succ_head = alloc<u32>(MAX_BLOCKS) in or_top
    let mut blk_succ_cnt = alloc<u32>(MAX_BLOCKS) in or_top
    let mut blk_pred_head = alloc<u32>(MAX_BLOCKS) in or_top
    let mut blk_pred_cnt = alloc<u32>(MAX_BLOCKS) in or_top
    let mut blk_pred_cur = alloc<u32>(MAX_BLOCKS) in or_top
    let mut cfg_succ = alloc<u32>(MAX_CFG_EDGES) in or_top
    let mut cfg_pred = alloc<u32>(MAX_CFG_EDGES) in or_top
    let mut rpo_num = alloc<u32>(MAX_BLOCKS) in or_top
    let mut rpo_order = alloc<u32>(MAX_BLOCKS) in or_top
    let mut idom_rpo = alloc<u32>(MAX_BLOCKS) in or_top
    let mut dfs_blk = alloc<u32>(MAX_BLOCKS) in or_top
    let mut dfs_si = alloc<u32>(MAX_BLOCKS) in or_top
    let mut dfs_vis = alloc<u8>(MAX_BLOCKS) in or_top
    let mut fn_start = alloc<u32>(MAX_FUNCS) in or_top
    let mut fn_end = alloc<u32>(MAX_FUNCS) in or_top
    let mut fn_id = alloc<u32>(MAX_FUNCS) in or_top
    let mut bound_box = alloc<u32>(1usize) in or_top
    let mut wpos_box = alloc<usize>(1usize) in or_top
    let mut ninsts_box = alloc<usize>(1usize) in or_top
    let mut q_tail = alloc<usize>(1usize) in or_top
    return spv_optimize_arena(
      in_words, in_nwords, out_words, out_nwords,
      wbuf, inst_off, inst_len, inst_alive, inst_sec,
      def_kind, id_type, id_inst, id_func, id_block, id_pos,
      ty_kind, ty_sub, ty_aux, const_kind, const_val, const_ty,
      func_ty_id, replace_id, live_id, live_inst, q_ids,
      blk_label_id, blk_start, blk_end, blk_term_inst,
      blk_succ_head, blk_succ_cnt, blk_pred_head, blk_pred_cnt, blk_pred_cur,
      cfg_succ, cfg_pred, rpo_num, rpo_order, idom_rpo, dfs_blk, dfs_si, dfs_vis,
      fn_start, fn_end, fn_id, bound_box, wpos_box, ninsts_box, q_tail, out_stats)
  }
}

// ============================================================================
// 7. Built-In Khronos SPIR-V Shader Corpus & 17 Invalid Negative Controls
// ============================================================================

fn emit_hdr(w: &mut [u32], p: &mut [usize], ver: u32, gen: u32, bound: u32, schema: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  w[(0usize) & 16383usize] = SPV_MAGIC_LE
  w[(1usize) & 16383usize] = ver
  w[(2usize) & 16383usize] = gen
  w[(3usize) & 16383usize] = bound
  w[(4usize) & 16383usize] = schema
  p[0usize] = 5usize
}

fn emit_op0(w: &mut [u32], p: &mut [usize], op: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let i: usize = p[0usize]
  w[(i) & 16383usize] = (1u32 << 16u32) | op
  p[0usize] = i + 1usize
}

fn emit_op1(w: &mut [u32], p: &mut [usize], op: u32, a: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let i: usize = p[0usize]
  w[(i) & 16383usize] = (2u32 << 16u32) | op
  w[(i + 1usize) & 16383usize] = a
  p[0usize] = i + 2usize
}

fn emit_op2(w: &mut [u32], p: &mut [usize], op: u32, a: u32, b: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let i: usize = p[0usize]
  w[(i) & 16383usize] = (3u32 << 16u32) | op
  w[(i + 1usize) & 16383usize] = a
  w[(i + 2usize) & 16383usize] = b
  p[0usize] = i + 3usize
}

fn emit_op3(w: &mut [u32], p: &mut [usize], op: u32, a: u32, b: u32, c: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let i: usize = p[0usize]
  w[(i) & 16383usize] = (4u32 << 16u32) | op
  w[(i + 1usize) & 16383usize] = a
  w[(i + 2usize) & 16383usize] = b
  w[(i + 3usize) & 16383usize] = c
  p[0usize] = i + 4usize
}

fn emit_op4(w: &mut [u32], p: &mut [usize], op: u32, a: u32, b: u32, c: u32, d: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let i: usize = p[0usize]
  w[(i) & 16383usize] = (5u32 << 16u32) | op
  w[(i + 1usize) & 16383usize] = a
  w[(i + 2usize) & 16383usize] = b
  w[(i + 3usize) & 16383usize] = c
  w[(i + 4usize) & 16383usize] = d
  p[0usize] = i + 5usize
}

fn emit_op5(w: &mut [u32], p: &mut [usize], op: u32, a: u32, b: u32, c: u32, d: u32, e: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let i: usize = p[0usize]
  w[(i) & 16383usize] = (6u32 << 16u32) | op
  w[(i + 1usize) & 16383usize] = a
  w[(i + 2usize) & 16383usize] = b
  w[(i + 3usize) & 16383usize] = c
  w[(i + 4usize) & 16383usize] = d
  w[(i + 5usize) & 16383usize] = e
  p[0usize] = i + 6usize
}

fn emit_op6(w: &mut [u32], p: &mut [usize], op: u32, a: u32, b: u32, c: u32, d: u32, e: u32, f: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let i: usize = p[0usize]
  w[(i) & 16383usize] = (7u32 << 16u32) | op
  w[(i + 1usize) & 16383usize] = a
  w[(i + 2usize) & 16383usize] = b
  w[(i + 3usize) & 16383usize] = c
  w[(i + 4usize) & 16383usize] = d
  w[(i + 5usize) & 16383usize] = e
  w[(i + 6usize) & 16383usize] = f
  p[0usize] = i + 7usize
}

fn emit_str_words(w: &mut [u32], p: &mut [usize], s: str) -> usize
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let sl: usize = s.len()
  let nsw: usize = (sl / 4usize) + 1usize
  let base: usize = p[0usize]
  for wi in 0usize..nsw {
    let mut v: u32 = 0u32
    for bi in 0usize..4usize {
      let idx: usize = wi * 4usize + bi
      if idx < sl {
        v = v | ((str_byte(s, idx) as u32) << ((bi * 8usize) as u32))
      }
    }
    w[(base + wi) & 16383usize] = v
  }
  p[0usize] = base + nsw
  nsw
}

fn emit_ext_import(w: &mut [u32], p: &mut [usize], rid: u32, s: str) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let start: usize = p[0usize]
  p[0usize] = start + 2usize
  let sw: usize = emit_str_words(w, p, s)
  w[(start) & 16383usize] = (((2usize + sw) as u32) << 16u32) | OP_EXT_INST_IMPORT
  w[(start + 1usize) & 16383usize] = rid
}

fn emit_name(w: &mut [u32], p: &mut [usize], tgt: u32, s: str) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let start: usize = p[0usize]
  p[0usize] = start + 2usize
  let sw: usize = emit_str_words(w, p, s)
  w[(start) & 16383usize] = (((2usize + sw) as u32) << 16u32) | OP_NAME
  w[(start + 1usize) & 16383usize] = tgt
}

fn emit_entry_point_1(w: &mut [u32], p: &mut [usize], em: u32, fn_id: u32, s: str, i0: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let start: usize = p[0usize]
  p[0usize] = start + 3usize
  let sw: usize = emit_str_words(w, p, s)
  let q: usize = p[0usize]
  w[(q) & 16383usize] = i0
  p[0usize] = q + 1usize
  w[(start) & 16383usize] = (((4usize + sw) as u32) << 16u32) | OP_ENTRY_POINT
  w[(start + 1usize) & 16383usize] = em
  w[(start + 2usize) & 16383usize] = fn_id
}

fn emit_entry_point_4(w: &mut [u32], p: &mut [usize], em: u32, fn_id: u32, s: str, i0: u32, i1: u32, i2: u32, i3: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let start: usize = p[0usize]
  p[0usize] = start + 3usize
  let sw: usize = emit_str_words(w, p, s)
  let q: usize = p[0usize]
  w[(q) & 16383usize] = i0; w[(q + 1usize) & 16383usize] = i1; w[(q + 2usize) & 16383usize] = i2; w[(q + 3usize) & 16383usize] = i3
  p[0usize] = q + 4usize
  w[(start) & 16383usize] = (((7usize + sw) as u32) << 16u32) | OP_ENTRY_POINT
  w[(start + 1usize) & 16383usize] = em
  w[(start + 2usize) & 16383usize] = fn_id
}

fn emit_entry_point_5(w: &mut [u32], p: &mut [usize], em: u32, fn_id: u32, s: str, i0: u32, i1: u32, i2: u32, i3: u32, i4: u32) -> ()
  requires w.len() >= 16384usize && p.len() >= 1usize
{
  let start: usize = p[0usize]
  p[0usize] = start + 3usize
  let sw: usize = emit_str_words(w, p, s)
  let q: usize = p[0usize]
  w[(q) & 16383usize] = i0; w[(q + 1usize) & 16383usize] = i1; w[(q + 2usize) & 16383usize] = i2; w[(q + 3usize) & 16383usize] = i3; w[(q + 4usize) & 16383usize] = i4
  p[0usize] = q + 5usize
  w[(start) & 16383usize] = (((8usize + sw) as u32) << 16u32) | OP_ENTRY_POINT
  w[(start + 1usize) & 16383usize] = em
  w[(start + 2usize) & 16383usize] = fn_id
}

// Shader 0: Compute vector-add (GLCompute, LocalSize 64 1 1, 3 StorageBuffers, GlobalInvocationId)
const SHADER_PFX_VEC_ADD: str = "dqags3aib2laaQg10raa41oaa601paaI54wlzgwp1bdzi6FGHIqaaC4Ha211faa84wlzgwp1bdzi6faa8Fcl~mwa10faa8Gcl~mgb10faa8Hcl~mwh1vdTfaaGIhd.+vd1m..ewq1mls_g.1p.ycg-1j.._we1e2hca8964hca6A2icaAA0d10hca8Fc10hca8Fb10hca8Gc10hca8Gb11hca8Hc10hca8Hb12hca8IBStaa42bba632waa66a1vaa87a10xaa8873~aa696+aa6A9aba8BCAaba8CC6aba8D18aba8E17.ba8BFC.ba8BGC.ba8BHC.ba8DI1lba87J0lba87K1lba87L2lba87M3lba86N0lba86OaaaayVlba86PaaaaqVlba86Qaaaaaa1wbaA2403yha45bcaAERIJ~ba87SReeaA7TLMceaA7UTTeeaA7VSKaeaA7a1VUbcaCCb1FJa1~ba86c1b1bcaCCd1GJa1~ba86e1d1"
const SHADER_PFX_MATMUL_TILE: str = "dqags3aib2laaQr10raa41raa40oaa601paaE54nlyixw1vd.+f-1jd.k6GqaaC4HGG1faaA4nlyixw1vd.+f-1jd.k6faa8Gul-yws1ck~m6hca6C2icaAC0d10icaAC1d1a2icaAC2d1q2hca8Gc10hca8Gb10taa42bba632uaa46vaa87a11waa68a1xaa8984yaa8A94+aaACA99aba8DCCaba8ECAaba8FC9.ba8DGClba87H0lba87I1lba87J2lba87K2lba88L0lba88MaaaayVlba88NaaaaiVwbaA2403yha45bcaAEOGH~ba8APObcaAFQGI~ba89RQaeaA7SJKreaA9TPRzha4Uyha4UvhaE7c1H5l1a1vhaE8d1L5k1a1rfaA6e1c1Swha8b1a10-ha8e1Vb1yha4VueaA8f1TRfeaA8g1f1MbeaA8h1g1LbeaA8i1d1h1feaA8j1i1Nzha4a1yha4a1beaA8k1i1LaeaA7l1c1Izha4Uyha4b1"
const SHADER_PFX_PBR_FRAG: str = "dqags3aib2laaQs10raa41laaC1hctgfg1oz_ihs1obnkdO0oaa601paaM44qtyexp1gt_cwt10DEFGHqaa647faaA4qtyexp1gt_cwt10faaADjt._ux1sl.cgw10faaAEjt.yuu1hd-ihc1jtSfaaAFjt.mvu1f.~iuu1s3faaAGjt.cew1clziwx10faaAHpl~ixb1pd.+gz10hca8DU0hca8EU1hca8FU2hca8GU3hca8HU0taa42bba632uaa46waa67a1xaa8873xaa8974aba8A18aba8B39.ba8AD1.ba8AE1.ba8AF1.ba8AG1.ba8BH3kba66Ijba66Jlba87K0lba87LaaaayVlba87MaaaaiVlba87Naaaaya1mbaC8OLLLwbaA2403yha45~ba88PD~ba88QE~ba88RF~ba88SGmaaC8T1f2PmaaC8U1f2QmaaC8V1f2RueaA7a1TUmaaE7b11i1a1K=da88c1UmaaE8d11h2c1TueaA7e1d1VmaaE7f11i1e1KmaaE7g11Qf1NhfaA6h1IJxha6k10-ha8h1j1k1yha4j1feaA7l1g1MbeaA7m1l1Lzha4k1yha4k1vhaE7n1m1j1g15"
const SHADER_PFX_RAY_SPHERE: str = "dqags3aib2laaQs10raa41laaC1hctgfg1oz_ihs1obnkdO0oaa601paaE54slysxp1td_qws1slPEqaaC4Ha211faaA4slysxp1td_qws1slPfaaAEt.ykgx1ftqkht10hca6A2icaAA0d10icaAA1d1GicaAA2d1a1icaAA3d1m1icaAA4d1q1hca8Ec10hca8Eb10taa42bba632uaa46vaa87a11waa68a1xaa8983+aaEA99988aba8BCAaba8CC9aba8DC8.ba8BEClba87F0lba87G1lba87H2lba87I3lba87J4lba88K0lba88LaaaayVlba88Maaaay=2lba88NaaaaqVwbaA2403yha45bcaACOEF~ba89PObcaACQEG~ba89RQbcaACSEH~ba89TSbcaADUEI~ba88VUdeaA9a1PTueaA8b1a1RueaA8c1a1a1feaA8d1VVdeaA8e1c1d1feaA8f1b1b1deaA8g1f1e1+faA6h1g1Kxha6k10-ha8h1i1j1yha4i1maaC8l11Vg1=da88m1b1deaA8n1m1l1feaA8o1n1Lzha4k1yha4j1beaA8p1MKzha4k1yha4k1vhaE8q1o1i1p1j1"
const SHADER_PFX_BRANCH_PHI: str = "dqags3aib2laaQi10raa41oaa601paaE54ct_cgx1dd-+fy1ilQAqaaC4Ha111faaA4ct_cgx1dd-+fy1ilQfaa8Aj..eu-1g3hca682icaA80d10icaA81d14hca8Ac10hca8Ab10taa42bba632uaa46vaa87a11+aa8877aba89C8aba8BC7.ba89ACjba66Ckba66Dlba87E0lba87F1lba87G5lba87HAwbaA2403yha45bcaABIAE~ba87JInfaA6KJExha6N0-ha8KLMyha4LaeaA7OJGeeaA7POFzha4Nyha4MceaA7QEJaeaA7RQEzha4Nyha4NvhaE7SPLRMgfaA6TCDrfaA6UGHhfaA6c1TUxha6b10-ha8c1Va1yha4VaeaA7d1SFzha4b1yha4a1eeaA7e1SHaeaA7f1e1Gzha4b1yha4b1vhaE7g1d1Vf1a1"

fn dec_leb5_slice(s: str, off: usize, end: usize, w: &mut [u32]) -> usize {
  let mut idx: usize = 0usize
  let mut v: u32 = 0u32
  let mut sh: u32 = 0u32
  for i in off..end {
    let ch: u8 = str_byte(s, i)
    if ch >= 48u8 && ch <= 57u8 {
      v = v | (((ch - 48u8) as u32) << sh)
      if idx < w.len() { w[idx] = v; idx = idx + 1usize }
      v = 0u32; sh = 0u32
    } else if ch >= 65u8 && ch <= 86u8 {
      v = v | (((ch - 55u8) as u32) << sh)
      if idx < w.len() { w[idx] = v; idx = idx + 1usize }
      v = 0u32; sh = 0u32
    } else {
      let mut d: u32 = 31u32
      if ch >= 97u8 && ch <= 122u8 { d = (ch - 97u8) as u32 }
      else if ch == 45u8 { d = 26u32 }
      else if ch == 46u8 { d = 27u32 }
      else if ch == 95u8 { d = 28u32 }
      else if ch == 126u8 { d = 29u32 }
      else if ch == 43u8 { d = 30u32 }
      v = v | (d << sh)
      sh = sh + 5u32
    }
  }
  idx
}

fn dec_leb5_words(s: str, w: &mut [u32], p: &mut [usize]) -> () {
  p[0usize] = dec_leb5_slice(s, 0usize, s.len(), w)
}


fn build_shader_vec_add(w: &mut [u32], out_nw: &mut [usize], seed: u32, unroll: usize) -> ()
  requires w.len() >= 16384usize
{
  region br {
    let mut p = alloc<usize>(1usize) in br
    dec_leb5_words(SHADER_PFX_VEC_ADD, w, p)
    w[154usize] = 2u32 + (seed & 3u32)
    let mut cur_val: u32 = 34u32
    let mut nxt_id: u32 = 37u32
    for u in 0usize..unroll {
      let s1: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let s2: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let s3: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let s4: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let s5: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let d1: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let d2: u32 = nxt_id; nxt_id = nxt_id + 1u32
      emit_op4(w, p, OP_F_ADD, 6u32, s1, cur_val, 36u32)
      emit_op4(w, p, OP_F_ADD, 6u32, s2, 25u32, 25u32)
      emit_op4(w, p, OP_F_MUL, 6u32, s3, s1, s2)
      emit_op4(w, p, OP_F_ADD, 6u32, s4, s3, 23u32)
      emit_op4(w, p, OP_F_MUL, 6u32, s5, s4, 24u32)
      emit_op4(w, p, OP_F_MUL, 6u32, d1, s1, 26u32)
      emit_op4(w, p, OP_F_SUB, 6u32, d2, d1, 25u32)
      cur_val = s5
      let _u_keep: usize = u
    }
    let p_out: u32 = nxt_id; nxt_id = nxt_id + 1u32
    emit_op5(w, p, OP_ACCESS_CHAIN, 12u32, p_out, 17u32, 19u32, 32u32)
    emit_op2(w, p, OP_STORE, p_out, cur_val)
    emit_op0(w, p, OP_RETURN)
    emit_op0(w, p, OP_FUNCTION_END)
    w[3usize] = nxt_id
    out_nw[0usize] = p[0usize]
  }
}

fn build_shader_matmul_tile(w: &mut [u32], out_nw: &mut [usize], seed: u32, unroll: usize) -> ()
  requires w.len() >= 16384usize
{
  region br {
    let mut p = alloc<usize>(1usize) in br
    dec_leb5_words(SHADER_PFX_MATMUL_TILE, w, p)
    w[118usize] = 2u32 + (seed & 3u32)
    let mut cur_s: u32 = 35u32
    let mut nxt_id: u32 = 44u32
    for u in 0usize..unroll {
      let t1: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let t2: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let t3: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let t4: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let dead: u32 = nxt_id; nxt_id = nxt_id + 1u32
      emit_op4(w, p, OP_F_ADD, 8u32, t1, 23u32, 23u32)
      emit_op4(w, p, OP_F_MUL, 8u32, t2, cur_s, t1)
      emit_op4(w, p, OP_F_ADD, 8u32, t3, t2, 21u32)
      emit_op4(w, p, OP_F_MUL, 8u32, t4, t3, 22u32)
      emit_op4(w, p, OP_F_SUB, 8u32, dead, t4, t4)
      cur_s = t4
      let _u_keep: usize = u
    }
    let e0: u32 = nxt_id; nxt_id = nxt_id + 1u32
    let e1: u32 = nxt_id; nxt_id = nxt_id + 1u32
    let e2: u32 = nxt_id; nxt_id = nxt_id + 1u32
    let outv: u32 = nxt_id; nxt_id = nxt_id + 1u32
    let pout: u32 = nxt_id; nxt_id = nxt_id + 1u32
    emit_op4(w, p, OP_COMPOSITE_EXTRACT, 8u32, e0, 29u32, 0u32)
    emit_op4(w, p, OP_COMPOSITE_EXTRACT, 8u32, e1, 29u32, 1u32)
    emit_op4(w, p, OP_COMPOSITE_EXTRACT, 8u32, e2, 29u32, 2u32)
    emit_op6(w, p, OP_COMPOSITE_CONSTRUCT, 9u32, outv, e0, e1, e2, cur_s)
    emit_op4(w, p, OP_ACCESS_CHAIN, 15u32, pout, 16u32, 19u32)
    emit_op2(w, p, OP_STORE, pout, outv)
    emit_op0(w, p, OP_RETURN)
    emit_op0(w, p, OP_FUNCTION_END)
    w[3usize] = nxt_id
    out_nw[0usize] = p[0usize]
  }
}

fn build_shader_pbr_frag(w: &mut [u32], out_nw: &mut [usize], seed: u32, unroll: usize) -> ()
  requires w.len() >= 16384usize
{
  region br {
    let mut p = alloc<usize>(1usize) in br
    dec_leb5_words(SHADER_PFX_PBR_FRAG, w, p)
    w[147usize] = 1098907648u32 + ((seed & 3u32) * 1048576u32)
    let mut cur_spec: u32 = 45u32
    let mut nxt_id: u32 = 46u32
    for u in 0usize..unroll {
      let k1: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let k2: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let k3: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let k4: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let dead: u32 = nxt_id; nxt_id = nxt_id + 1u32
      emit_op4(w, p, OP_F_ADD, 7u32, k1, 22u32, 22u32)
      emit_op4(w, p, OP_F_MUL, 7u32, k2, cur_spec, k1)
      emit_op4(w, p, OP_F_ADD, 7u32, k3, k2, 20u32)
      emit_op4(w, p, OP_F_MUL, 7u32, k4, k3, 21u32)
      emit_op4(w, p, OP_F_MUL, 7u32, dead, k4, 20u32)
      cur_spec = k4
      let _u_keep: usize = u
    }
    let diff: u32 = nxt_id; nxt_id = nxt_id + 1u32
    let specv: u32 = nxt_id; nxt_id = nxt_id + 1u32
    let rgb: u32 = nxt_id; nxt_id = nxt_id + 1u32
    let rgba: u32 = nxt_id; nxt_id = nxt_id + 1u32
    emit_op4(w, p, OP_VECTOR_TIMES_SCALAR, 8u32, diff, 28u32, 33u32)
    emit_op4(w, p, OP_VECTOR_TIMES_SCALAR, 8u32, specv, 24u32, cur_spec)
    emit_op4(w, p, OP_F_ADD, 8u32, rgb, diff, specv)
    emit_op4(w, p, OP_COMPOSITE_CONSTRUCT, 9u32, rgba, rgb, 21u32)
    emit_op2(w, p, OP_STORE, 17u32, rgba)
    emit_op0(w, p, OP_RETURN)
    emit_op0(w, p, OP_FUNCTION_END)
    w[3usize] = nxt_id
    out_nw[0usize] = p[0usize]
  }
}

fn build_shader_ray_sphere(w: &mut [u32], out_nw: &mut [usize], seed: u32, unroll: usize) -> ()
  requires w.len() >= 16384usize
{
  region br {
    let mut p = alloc<usize>(1usize) in br
    dec_leb5_words(SHADER_PFX_RAY_SPHERE, w, p)
    w[151usize] = 1056964608u32 + ((seed & 3u32) * 1048576u32)
    let mut cur_t: u32 = 48u32
    let mut nxt_id: u32 = 49u32
    for u in 0usize..unroll {
      let z1: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let z2: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let z3: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let z4: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let dead: u32 = nxt_id; nxt_id = nxt_id + 1u32
      emit_op4(w, p, OP_F_SUB, 8u32, z1, cur_t, cur_t)
      emit_op4(w, p, OP_F_ADD, 8u32, z2, cur_t, z1)
      emit_op4(w, p, OP_F_MUL, 8u32, z3, z2, 21u32)
      emit_op4(w, p, OP_F_ADD, 8u32, z4, z3, 23u32)
      emit_op4(w, p, OP_F_MUL, 8u32, dead, z4, 20u32)
      cur_t = z4
      let _u_keep: usize = u
    }
    let pout: u32 = nxt_id; nxt_id = nxt_id + 1u32
    emit_op4(w, p, OP_ACCESS_CHAIN, 13u32, pout, 14u32, 19u32)
    emit_op2(w, p, OP_STORE, pout, cur_t)
    emit_op0(w, p, OP_RETURN)
    emit_op0(w, p, OP_FUNCTION_END)
    w[3usize] = nxt_id
    out_nw[0usize] = p[0usize]
  }
}

fn build_shader_branch_phi(w: &mut [u32], out_nw: &mut [usize], seed: u32, unroll: usize) -> ()
  requires w.len() >= 16384usize
{
  region br {
    let mut p = alloc<usize>(1usize) in br
    dec_leb5_words(SHADER_PFX_BRANCH_PHI, w, p)
    w[101usize] = 10u32 + (seed & 7u32)
    let mut cur_v: u32 = 38u32
    let mut nxt_id: u32 = 39u32
    for u in 0usize..unroll {
      let a1: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let a2: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let a3: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let a4: u32 = nxt_id; nxt_id = nxt_id + 1u32
      let dead: u32 = nxt_id; nxt_id = nxt_id + 1u32
      emit_op4(w, p, OP_I_ADD, 7u32, a1, 15u32, 16u32)
      emit_op4(w, p, OP_I_ADD, 7u32, a2, cur_v, a1)
      emit_op4(w, p, OP_I_MUL, 7u32, a3, a2, 15u32)
      emit_op4(w, p, OP_I_SUB, 7u32, a4, a3, 14u32)
      emit_op4(w, p, OP_I_MUL, 7u32, dead, a4, 14u32)
      cur_v = a4
      let _u_keep: usize = u
    }
    let pout: u32 = nxt_id; nxt_id = nxt_id + 1u32
    emit_op4(w, p, OP_ACCESS_CHAIN, 11u32, pout, 10u32, 15u32)
    emit_op2(w, p, OP_STORE, pout, cur_v)
    emit_op0(w, p, OP_RETURN)
    emit_op0(w, p, OP_FUNCTION_END)
    w[3usize] = nxt_id
    out_nw[0usize] = p[0usize]
  }
}

fn build_corpus_shader(kind: usize, w: &mut [u32], out_nw: &mut [usize], seed: u32, unroll: usize) -> ()
  requires w.len() >= 16384usize
{
  if kind == 0usize { build_shader_vec_add(w, out_nw, seed, unroll) }
  else if kind == 1usize { build_shader_matmul_tile(w, out_nw, seed, unroll) }
  else if kind == 2usize { build_shader_pbr_frag(w, out_nw, seed, unroll) }
  else if kind == 3usize { build_shader_ray_sphere(w, out_nw, seed, unroll) }
  else { build_shader_branch_phi(w, out_nw, seed, unroll) }
}

fn corpus_shader_name(kind: usize) -> str {
  if kind == 0usize { return "vec_add" }
  if kind == 1usize { return "matmul_tile" }
  if kind == 2usize { return "pbr_frag" }
  if kind == 3usize { return "ray_sphere" }
  "branch_phi"
}

const INVALID_CTRL_TABLE: str = "3Kpxp.kp3aib2040|4a1dqags3aaa4040oaa601|6a1dqags3aib2041oaa601|2Idqags3aib2040|7Odqags3aib2040H|2Sdqags3aib2040oaaO0|Ai1dqags3aib2040oaa601raa41|Be1dqags3aib2040raa41taa42|Cq1dqags3aib2040raa41oaa601taa44|Dy1dqags3aib2080raa41oaa601taa42uaa42|Eu4dqags3aib20K0raa41oaa601taa42bba632vaa86a11lba8671wbaA2403yha45aeaA687F~ha2yba2|Gq5dqags3aib20K0raa41oaa601taa42bba632vaa86a11waa67a1lba8681lba879aaaayVwbaA2403yha45aeaA6A89~ha2yba2|I_2dqags3aib20C0raa41oaa601taa42bba632wbaA2403yha45yba2|La8dqags3aib20O0raa41oaa601taa42bba632uaa46vaa87a11jba668lba8797wbaA2403yha45xha6C0-ha88AByha4AaeaA7D99zha4Cyha4Bzha4Cyha4CaeaA7ED9~ha2yba2|Li5dqags3aib20K0raa41oaa601taa42bba632vaa86a11lba8675wbaA2403yha45aeaA6897aeaA6977~ha2yba2|Mm7dqags3aib20O0raa41oaa601taa42bba632uaa46vaa87a11jba668lba8793wbaA2403yha45xha6C0-ha88AByha4Azha4Cyha4Bzha4Cyha4CvhaA7D9A~ha2yba2|Ge4dqags3aib20G0raa41oaa601taa42bba632vaa86a11lba867k1wbaA2403yha45+ha47yba2|"

fn build_invalid_control(idx: usize, out_bytes: &mut [u8], out_len: &mut [usize]) -> i32 {
  let n: usize = INVALID_CTRL_TABLE.len()
  let mut cur: usize = 0usize
  let mut i: usize = 0usize
  while i < n {
    let start: usize = i
    while i < n && str_byte(INVALID_CTRL_TABLE, i) != 124u8 { i = i + 1usize }
    if cur == idx {
      region ir {
        let mut w = alloc<u32>(128usize) in ir
        let nw: usize = dec_leb5_slice(INVALID_CTRL_TABLE, start, i, w)
        if nw >= 2usize {
          let blen: usize = w[1usize] as usize
          let mut tmp = alloc<u8>(512usize) in ir
          let _e: usize = encode_words_le(&w[2usize..nw], nw - 2usize, tmp)
          let lim: usize = if blen <= out_bytes.len() && blen <= tmp.len() { blen } else { 0usize }
          for k in 0usize..lim { out_bytes[k] = tmp[k] }
          out_len[0usize] = lim
          return 0i32 - (w[0usize] as i32)
        }
      }
      return ERR_IO
    }
    cur = cur + 1usize
    i = i + 1usize
  }
  ERR_IO
}

// ============================================================================
// 8. 34-Case Spec Selftest, Matched-Core Benchmark (1c & 15c), and CLI
// ============================================================================

fn cmd_selftest(color: bool) -> i32 {
  region sr {
    let mut w = alloc<u32>(MAX_WORDS) in sr
    let mut w2 = alloc<u32>(MAX_WORDS) in sr
    let mut w_opt = alloc<u32>(MAX_WORDS) in sr
    let mut w_rt = alloc<u32>(MAX_WORDS) in sr
    let mut raw = alloc<u8>(MAX_WORDS * 4usize) in sr
    let mut raw2 = alloc<u8>(MAX_WORDS * 4usize) in sr
    let mut txt = alloc<u8>(MAX_TEXT_BYTES) in sr
    let mut nw = alloc<usize>(1usize) in sr
    let mut nw2 = alloc<usize>(1usize) in sr
    let mut nw_opt = alloc<usize>(1usize) in sr
    let mut nw_rt = alloc<usize>(1usize) in sr
    let mut tlen = alloc<usize>(1usize) in sr
    let mut vstat = alloc<u64>(8usize) in sr
    let mut ostat = alloc<u64>(8usize) in sr

    let mut pass_cnt: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    let mut all_ok: bool = true
    let mut total_w_before: u64 = 0u64
    let mut total_w_after: u64 = 0u64

    // Cases 1..5: Validate all 5 built-in shaders
    for k in 0usize..5usize {
      build_corpus_shader(k, w, nw, 0u32, 1usize)
      let rc: i32 = spv_validate(w, nw[0usize], vstat)
      if rc == OK {
        pass_cnt = pass_cnt + 1u64
        digest = fnv1a_u64(digest, (k + 1usize) as u64)
        digest = fnv1a_words(digest, w, nw[0usize])
      } else {
        all_ok = false
        stdout_str("FAIL validate "); stdout_str(corpus_shader_name(k)); stdout_str(" rc="); stdout_str(err_name(rc)); stdout_str("\n")
      }
    }

    // Cases 6..10: 100% byte-for-byte disasm -> asm roundtrip on all 5 shaders
    for k in 0usize..5usize {
      build_corpus_shader(k, w, nw, 0u32, 1usize)
      let blen1: usize = encode_words_le(w, nw[0usize], raw)
      let drc: i32 = spv_disasm(w, nw[0usize], txt, tlen)
      let arc: i32 = if drc == OK { spv_asm(txt, tlen[0usize], w2, nw2) } else { drc }
      let mut eq: bool = drc == OK && arc == OK && nw2[0usize] == nw[0usize]
      if eq {
        let blen2: usize = encode_words_le(w2, nw2[0usize], raw2)
        if blen1 != blen2 { eq = false }
        else {
          for i in 0usize..blen1 {
            if raw[i] != raw2[i] { eq = false; break }
          }
        }
      }
      if eq {
        pass_cnt = pass_cnt + 1u64
        digest = fnv1a_u64(digest, (k + 6usize) as u64)
        digest = fnv1a_bytes(digest, txt, tlen[0usize])
      } else {
        all_ok = false
        stdout_str("FAIL roundtrip "); stdout_str(corpus_shader_name(k)); stdout_str("\n")
      }
    }

    // Case 11: Big-endian SPIR-V (0x03022307) endian-swap decode & validate parity
    build_corpus_shader(0usize, w, nw, 0u32, 1usize)
    let nw0: usize = nw[0usize]
    for i in 0usize..nw0 {
      let v: u32 = w[i]
      raw[i * 4usize] = ((v >> 24u32) & 255u32) as u8
      raw[i * 4usize + 1usize] = ((v >> 16u32) & 255u32) as u8
      raw[i * 4usize + 2usize] = ((v >> 8u32) & 255u32) as u8
      raw[i * 4usize + 3usize] = (v & 255u32) as u8
    }
    let be_rc: i32 = decode_spv_bytes(raw, nw0 * 4usize, w2, nw2)
    let mut be_ok: bool = be_rc == OK && nw2[0usize] == nw0
    if be_ok {
      for i in 0usize..nw0 { if w[i] != w2[i] { be_ok = false; break } }
      if be_ok && spv_validate(w2, nw2[0usize], vstat) != OK { be_ok = false }
    }
    if be_ok {
      pass_cnt = pass_cnt + 1u64
      digest = fnv1a_u64(digest, 11u64)
      digest = fnv1a_words(digest, w2, nw2[0usize])
    } else {
      all_ok = false
      stdout_str("FAIL big_endian_swap\n")
    }

    // Cases 12..16: Optimize all 5 shaders, prove strict shrinkage + valid re-check + opt roundtrip
    for k in 0usize..5usize {
      build_corpus_shader(k, w, nw, 0u32, 1usize)
      let orc: i32 = spv_optimize(w, nw[0usize], w_opt, nw_opt, ostat)
      let drc: i32 = if orc == OK { spv_disasm(w_opt, nw_opt[0usize], txt, tlen) } else { orc }
      let arc: i32 = if drc == OK { spv_asm(txt, tlen[0usize], w_rt, nw_rt) } else { drc }
      let mut ok_k: bool = orc == OK && drc == OK && arc == OK &&
                           ostat[1usize] < ostat[0usize] && nw_rt[0usize] == nw_opt[0usize]
      if ok_k {
        for i in 0usize..nw_opt[0usize] { if w_opt[i] != w_rt[i] { ok_k = false; break } }
      }
      // Branch/PBR shaders must additionally eliminate >= 1 unreachable basic block
      if ok_k && (k == 2usize || k == 4usize) && ostat[6usize] == 0u64 { ok_k = false }
      if ok_k {
        pass_cnt = pass_cnt + 1u64
        total_w_before = total_w_before + ostat[0usize]
        total_w_after = total_w_after + ostat[1usize]
        digest = fnv1a_u64(digest, (k + 12usize) as u64)
        digest = fnv1a_words(digest, w_opt, nw_opt[0usize])
      } else {
        all_ok = false
        stdout_str("FAIL opt "); stdout_str(corpus_shader_name(k)); stdout_str(" rc="); stdout_str(err_name(orc)); stdout_str("\n")
      }
    }

    // Case 17: Verify optimizer preserves side-effecting OpStore while folding consts/identities/dead code
    build_shader_branch_phi(w, nw, 3u32, 4usize)
    let orc17: i32 = spv_optimize(w, nw[0usize], w_opt, nw_opt, ostat)
    let mut has_store: bool = false
    if orc17 == OK {
      let mut wi: usize = 5usize
      while wi < nw_opt[0usize] {
        let wc: usize = (w_opt[wi] >> 16u32) as usize
        let op: u32 = w_opt[wi] & 65535u32
        if op == OP_STORE { has_store = true }
        wi = wi + wc
      }
    }
    if orc17 == OK && has_store && ostat[1usize] < ostat[0usize] && ostat[4usize] >= 4u64 &&
       ostat[5usize] >= 8u64 && ostat[6usize] >= 1u64 && ostat[7usize] >= 4u64 {
      pass_cnt = pass_cnt + 1u64
      digest = fnv1a_u64(digest, 17u64)
      digest = fnv1a_words(digest, w_opt, nw_opt[0usize])
    } else {
      all_ok = false
      stdout_str("FAIL opt_preserve_store_proof\n")
    }

    // Cases 18..34: All 17 invalid SPIR-V negative controls rejected with exact expected error code
    for neg in 0usize..17usize {
      let mut nlen = alloc<usize>(1usize) in sr
      let exp_rc: i32 = build_invalid_control(neg, raw, nlen)
      let mut got_rc: i32 = decode_spv_bytes(raw, nlen[0usize], w2, nw2)
      if got_rc == OK {
        got_rc = spv_validate(w2, nw2[0usize], vstat)
      }
      if got_rc == exp_rc {
        pass_cnt = pass_cnt + 1u64
        digest = fnv1a_u64(digest, (neg + 18usize) as u64)
        digest = fnv1a_u64(digest, (0i32 - exp_rc) as u64)
      } else {
        all_ok = false
        stdout_str("FAIL neg_control "); stdout_u64(neg as u64)
        stdout_str(" expected="); stdout_str(err_name(exp_rc))
        stdout_str(" got="); stdout_str(err_name(got_rc)); stdout_str("\n")
      }
    }

    stdout_esc(color, if all_ok { "[38;2;80;220;140m" } else { "[38;2;255;90;90m" })
    stdout_str(if all_ok { "PASS" } else { "FAIL" })
    stdout_esc(color, "[0m")
    stdout_str(" "); stdout_u64(pass_cnt); stdout_str("/34")
    stdout_str(" corpus_opt(words="); stdout_u64(total_w_before)
    stdout_str("->"); stdout_u64(total_w_after)
    stdout_str(" saved="); stdout_u64(total_w_before - total_w_after)
    stdout_str(") digest="); stdout_hex64(digest); stdout_str("\n")
    return if all_ok { 0i32 } else { 1i32 }
  }
}

// Pure-Phase per-shard benchmark worker (zero extern "C", zero str_byte; safe for 15-core `par for`).
fn bench_run_range(
  s_start: usize, s_end: usize, n_mods: usize, n_shards: usize,
  tpl_bytes: &[u8], tpl_off: &[usize], tpl_len: &[usize],
  dt_buf: &[u8], dt_op_off: &[u32], dt_op_len: &[u32],
  dt_m_off: &[u32], dt_m_len: &[u32],
  out_words_in: &mut [u64], out_words_out: &mut [u64],
  out_folded: &mut [u64], out_ident: &mut [u64],
  out_blk_rem: &mut [u64], out_dce: &mut [u64],
  out_disasm_b: &mut [u64], out_hash: &mut [u64], out_rc: &mut [i32]
) -> ()
  requires dt_op_off.len() >= 256usize
  requires dt_op_len.len() >= 256usize
  requires dt_m_off.len() >= 128usize
  requires dt_m_len.len() >= 128usize
{
  region br {
    let mut w_dec = alloc<u32>(MAX_WORDS) in br
    let mut w_opt = alloc<u32>(MAX_WORDS) in br
    let mut txt = alloc<u8>(65536usize) in br
    let mut nw_dec = alloc<usize>(1usize) in br
    let mut nw_opt = alloc<usize>(1usize) in br
    let mut tlen = alloc<usize>(1usize) in br
    let mut ostat = alloc<u64>(8usize) in br

    // Reusable validator/optimizer/disasm scratch allocated once per shard
    let mut wbuf = alloc<u32>(MAX_WORDS) in br
    let mut inst_off = alloc<u32>(MAX_INSTS) in br
    let mut inst_len = alloc<u32>(MAX_INSTS) in br
    let mut inst_alive = alloc<u8>(MAX_INSTS) in br
    let mut inst_sec = alloc<u8>(MAX_INSTS) in br
    let mut def_kind = alloc<u8>(MAX_BOUND) in br
    let mut id_type = alloc<u32>(MAX_BOUND) in br
    let mut id_inst = alloc<u32>(MAX_BOUND) in br
    let mut id_func = alloc<u32>(MAX_BOUND) in br
    let mut id_block = alloc<u32>(MAX_BOUND) in br
    let mut id_pos = alloc<u32>(MAX_BOUND) in br
    let mut ty_kind = alloc<u8>(MAX_BOUND) in br
    let mut ty_sub = alloc<u32>(MAX_BOUND) in br
    let mut ty_aux = alloc<u32>(MAX_BOUND) in br
    let mut const_kind = alloc<u8>(MAX_BOUND) in br
    let mut const_val = alloc<u32>(MAX_BOUND) in br
    let mut const_ty = alloc<u32>(MAX_BOUND) in br
    let mut func_ty_id = alloc<u32>(MAX_BOUND) in br
    let mut replace_id = alloc<u32>(MAX_BOUND) in br
    let mut live_id = alloc<u8>(MAX_BOUND) in br
    let mut live_inst = alloc<u8>(MAX_INSTS) in br
    let mut q_ids = alloc<u32>(MAX_BOUND) in br
    let mut ty_is_float = alloc<u8>(MAX_BOUND) in br
    let mut blk_label_id = alloc<u32>(MAX_BLOCKS) in br
    let mut blk_start = alloc<u32>(MAX_BLOCKS) in br
    let mut blk_end = alloc<u32>(MAX_BLOCKS) in br
    let mut blk_term_inst = alloc<u32>(MAX_BLOCKS) in br
    let mut blk_succ_head = alloc<u32>(MAX_BLOCKS) in br
    let mut blk_succ_cnt = alloc<u32>(MAX_BLOCKS) in br
    let mut blk_pred_head = alloc<u32>(MAX_BLOCKS) in br
    let mut blk_pred_cnt = alloc<u32>(MAX_BLOCKS) in br
    let mut blk_pred_cur = alloc<u32>(MAX_BLOCKS) in br
    let mut cfg_succ = alloc<u32>(MAX_CFG_EDGES) in br
    let mut cfg_pred = alloc<u32>(MAX_CFG_EDGES) in br
    let mut rpo_num = alloc<u32>(MAX_BLOCKS) in br
    let mut rpo_order = alloc<u32>(MAX_BLOCKS) in br
    let mut idom_rpo = alloc<u32>(MAX_BLOCKS) in br
    let mut dfs_blk = alloc<u32>(MAX_BLOCKS) in br
    let mut dfs_si = alloc<u32>(MAX_BLOCKS) in br
    let mut dfs_vis = alloc<u8>(MAX_BLOCKS) in br
    let mut fn_start = alloc<u32>(MAX_FUNCS) in br
    let mut fn_end = alloc<u32>(MAX_FUNCS) in br
    let mut fn_id = alloc<u32>(MAX_FUNCS) in br
    let mut bound_box = alloc<u32>(1usize) in br
    let mut wpos_box = alloc<usize>(1usize) in br
    let mut ninsts_box = alloc<usize>(1usize) in br
    let mut q_tail = alloc<usize>(1usize) in br

    for s in s_start..s_end {
      let m_start: usize = (s * n_mods) / n_shards
      let m_end: usize = ((s + 1usize) * n_mods) / n_shards
      let mut sw_in: u64 = 0u64
      let mut sw_out: u64 = 0u64
      let mut s_fold: u64 = 0u64
      let mut s_ident: u64 = 0u64
      let mut s_blk: u64 = 0u64
      let mut s_dce: u64 = 0u64
      let mut s_db: u64 = 0u64
      let mut sh: u64 = FNV_OFFSET
      let mut rc_acc: i32 = OK

      for m in m_start..m_end {
        let tidx: usize = (m % 5usize) * 8usize + (m % 8usize)
        let boff: usize = tpl_off[tidx]
        let blen: usize = tpl_len[tidx]
        let drc: i32 = decode_spv_bytes(&tpl_bytes[boff..(boff + blen)], blen, w_dec, nw_dec)
        if drc != OK { rc_acc = drc; break }
        let orc: i32 = spv_optimize_arena(
          w_dec, nw_dec[0usize], w_opt, nw_opt,
          wbuf, inst_off, inst_len, inst_alive, inst_sec,
          def_kind, id_type, id_inst, id_func, id_block, id_pos,
          ty_kind, ty_sub, ty_aux, const_kind, const_val, const_ty,
          func_ty_id, replace_id, live_id, live_inst, q_ids,
          blk_label_id, blk_start, blk_end, blk_term_inst,
          blk_succ_head, blk_succ_cnt, blk_pred_head, blk_pred_cnt, blk_pred_cur,
          cfg_succ, cfg_pred, rpo_num, rpo_order, idom_rpo, dfs_blk, dfs_si, dfs_vis,
          fn_start, fn_end, fn_id, bound_box, wpos_box, ninsts_box, q_tail, ostat)
        if orc != OK { rc_acc = orc; break }
        let dis_rc: i32 = spv_disasm_table(w_opt, nw_opt[0usize], ty_is_float, dt_buf, dt_op_off, dt_op_len, dt_m_off, dt_m_len, txt, tlen)
        if dis_rc != OK { rc_acc = dis_rc; break }

        sw_in = sw_in + ostat[0usize]
        sw_out = sw_out + ostat[1usize]
        s_fold = s_fold + ostat[4usize]
        s_ident = s_ident + ostat[5usize]
        s_blk = s_blk + ostat[6usize]
        s_dce = s_dce + ostat[7usize]
        s_db = s_db + (tlen[0usize] as u64)
        sh = fnv1a_u32(sh, w_opt[3usize])
        sh = fnv1a_u64(sh, ostat[1usize])
        sh = fnv1a_bytes(sh, txt, tlen[0usize])
      }

      let oidx: usize = s - s_start
      out_words_in[oidx] = sw_in
      out_words_out[oidx] = sw_out
      out_folded[oidx] = s_fold
      out_ident[oidx] = s_ident
      out_blk_rem[oidx] = s_blk
      out_dce[oidx] = s_dce
      out_disasm_b[oidx] = s_db
      out_hash[oidx] = sh
      out_rc[oidx] = rc_acc
    }
  }
}

fn cmd_bench(n_mods: usize, jobs: usize, color: bool) -> i32 {
  region mr {
    let n_shards: usize = if n_mods >= 240usize { 240usize } else { n_mods }
    let unroll: usize = 8usize

    // Pre-build read-only DisasmTable and 40 (5 kinds x 8 seeds) SPIR-V binary templates
    let mut dt_buf = alloc<u8>(4096usize) in mr
    let mut dt_op_off = alloc<u32>(256usize) in mr
    let mut dt_op_len = alloc<u32>(256usize) in mr
    let mut dt_m_off = alloc<u32>(128usize) in mr
    let mut dt_m_len = alloc<u32>(128usize) in mr
    init_disasm_table(dt_buf, dt_op_off, dt_op_len, dt_m_off, dt_m_len)

    let mut tpl_bytes = alloc<u8>(262144usize) in mr
    let mut tpl_off = alloc<usize>(40usize) in mr
    let mut tpl_len = alloc<usize>(40usize) in mr
    let mut tmp_w = alloc<u32>(MAX_WORDS) in mr
    let mut tmp_nw = alloc<usize>(1usize) in mr
    let mut cur_boff: usize = 0usize
    for k in 0usize..5usize {
      for sd in 0usize..8usize {
        let tidx: usize = k * 8usize + sd
        build_corpus_shader(k, tmp_w, tmp_nw, sd as u32, unroll)
        let blen: usize = tmp_nw[0usize] * 4usize
        tpl_off[tidx] = cur_boff
        tpl_len[tidx] = blen
        let _e: usize = encode_words_le(tmp_w, tmp_nw[0usize], &mut tpl_bytes[cur_boff..(cur_boff + blen)])
        cur_boff = cur_boff + blen
      }
    }

    let mut c_wi = alloc<u64>(n_shards) in mr
    let mut c_wo = alloc<u64>(n_shards) in mr
    let mut c_fl = alloc<u64>(n_shards) in mr
    let mut c_id = alloc<u64>(n_shards) in mr
    let mut c_bk = alloc<u64>(n_shards) in mr
    let mut c_dc = alloc<u64>(n_shards) in mr
    let mut c_db = alloc<u64>(n_shards) in mr
    let mut c_hs = alloc<u64>(n_shards) in mr
    let mut c_rc = alloc<i32>(n_shards) in mr

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      bench_run_range(0usize, n_shards, n_mods, n_shards, tpl_bytes, tpl_off, tpl_len, dt_buf, dt_op_off, dt_op_len, dt_m_off, dt_m_len,
        c_wi, c_wo, c_fl, c_id, c_bk, c_dc, c_db, c_hs, c_rc)
    } else {
      #tile(240)
      par for s in 0usize..n_shards {
        region lr {
          let mut lwi = alloc<u64>(1usize) in lr
          let mut lwo = alloc<u64>(1usize) in lr
          let mut lfl = alloc<u64>(1usize) in lr
          let mut lid = alloc<u64>(1usize) in lr
          let mut lbk = alloc<u64>(1usize) in lr
          let mut ldc = alloc<u64>(1usize) in lr
          let mut ldb = alloc<u64>(1usize) in lr
          let mut lhs = alloc<u64>(1usize) in lr
          let mut lrc = alloc<i32>(1usize) in lr
          bench_run_range(s, s + 1usize, n_mods, n_shards, tpl_bytes, tpl_off, tpl_len, dt_buf, dt_op_off, dt_op_len, dt_m_off, dt_m_len,
            lwi, lwo, lfl, lid, lbk, ldc, ldb, lhs, lrc)
          c_wi[s] = lwi[0usize]
          c_wo[s] = lwo[0usize]
          c_fl[s] = lfl[0usize]
          c_id[s] = lid[0usize]
          c_bk[s] = lbk[0usize]
          c_dc[s] = ldc[0usize]
          c_db[s] = ldb[0usize]
          c_hs[s] = lhs[0usize]
          c_rc[s] = lrc[0usize]
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_wi: u64 = 0u64
    let mut tot_wo: u64 = 0u64
    let mut tot_fl: u64 = 0u64
    let mut tot_id: u64 = 0u64
    let mut tot_bk: u64 = 0u64
    let mut tot_dc: u64 = 0u64
    let mut tot_db: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    for s in 0usize..n_shards {
      if c_rc[s] != OK {
        stderr_str("phase_spirv bench error: "); stderr_str(err_name(c_rc[s])); stderr_str("\n")
        return 1i32
      }
      tot_wi = tot_wi + c_wi[s]
      tot_wo = tot_wo + c_wo[s]
      tot_fl = tot_fl + c_fl[s]
      tot_id = tot_id + c_id[s]
      tot_bk = tot_bk + c_bk[s]
      tot_dc = tot_dc + c_dc[s]
      tot_db = tot_db + c_db[s]
      digest = fnv1a_u64(digest, c_hs[s])
    }

    let ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let mwps: f64 = if ms > 0.0f64 { ((tot_wi + tot_wo) as f64) / (ms * 1000.0f64) } else { 0.0f64 }
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("BENCH")
    stdout_esc(color, "[0m")
    stdout_str(" modules="); stdout_u64(n_mods as u64)
    stdout_str(" jobs="); stdout_u64(if jobs <= 1usize { 1u64 } else { 15u64 })
    stdout_str(" words="); stdout_u64(tot_wi); stdout_str("->"); stdout_u64(tot_wo)
    stdout_str(" saved="); stdout_u64(tot_wi - tot_wo)
    stdout_str(" fold="); stdout_u64(tot_fl)
    stdout_str(" ident="); stdout_u64(tot_id)
    stdout_str(" dead_blk="); stdout_u64(tot_bk)
    stdout_str(" dce="); stdout_u64(tot_dc)
    stdout_str(" disasm_bytes="); stdout_u64(tot_db)
    stdout_str(" ms="); stdout_f64_2(ms)
    stdout_str(" Mwords_s="); stdout_f64_2(mwps)
    stdout_str(" digest="); stdout_hex64(digest); stdout_str("\n")
    return 0i32
  }
}

fn cmd_corpus(shader_buf: &[u8], shader_len: usize, do_opt: bool, do_disasm: bool, color: bool) -> i32 {
  region cr {
    let mut w = alloc<u32>(MAX_WORDS) in cr
    let mut w_opt = alloc<u32>(MAX_WORDS) in cr
    let mut txt = alloc<u8>(MAX_TEXT_BYTES) in cr
    let mut nw = alloc<usize>(1usize) in cr
    let mut nw_opt = alloc<usize>(1usize) in cr
    let mut tlen = alloc<usize>(1usize) in cr
    let mut vstat = alloc<u64>(8usize) in cr
    let mut ostat = alloc<u64>(8usize) in cr

    let mut k_start: usize = 0usize
    let mut k_end: usize = 5usize
    if shader_len > 0usize {
      let mut found: bool = false
      for k in 0usize..5usize {
        if arg_eq(shader_buf, shader_len, corpus_shader_name(k)) {
          k_start = k; k_end = k + 1usize; found = true; break
        }
      }
      if !found {
        stderr_str("phase_spirv: unknown corpus shader\n")
        return 2i32
      }
    }

    for k in k_start..k_end {
      build_corpus_shader(k, w, nw, 0u32, 1usize)
      let vrc: i32 = spv_validate(w, nw[0usize], vstat)
      if vrc != OK {
        return report_err(vrc)
      }
      if do_opt {
        let orc: i32 = spv_optimize(w, nw[0usize], w_opt, nw_opt, ostat)
        if orc != OK {
          return report_err(orc)
        }
        if do_disasm {
          let drc: i32 = spv_disasm(w_opt, nw_opt[0usize], txt, tlen)
          if drc != OK { return report_err(drc) }
          stdout_slice(txt, 0usize, tlen[0usize])
        } else {
          stdout_esc(color, "[38;2;80;220;140m")
          stdout_str(corpus_shader_name(k))
          stdout_esc(color, "[0m")
          stdout_str(" words="); stdout_u64(ostat[0usize]); stdout_str("->"); stdout_u64(ostat[1usize])
          stdout_str(" saved="); stdout_u64(ostat[0usize] - ostat[1usize])
          stdout_str(" fold="); stdout_u64(ostat[4usize])
          stdout_str(" ident="); stdout_u64(ostat[5usize])
          stdout_str(" dead_blk="); stdout_u64(ostat[6usize])
          stdout_str(" dce="); stdout_u64(ostat[7usize]); stdout_str("\n")
        }
      } else if do_disasm {
        let drc: i32 = spv_disasm(w, nw[0usize], txt, tlen)
        if drc != OK { return report_err(drc) }
        stdout_slice(txt, 0usize, tlen[0usize])
      } else {
        stdout_esc(color, "[38;2;80;220;140m")
        stdout_str(corpus_shader_name(k))
        stdout_esc(color, "[0m")
        stdout_str(" words="); stdout_u64(nw[0usize] as u64)
        stdout_str(" insts="); stdout_u64(vstat[2usize])
        stdout_str(" bound="); stdout_u64(vstat[1usize])
        stdout_str(" blocks="); stdout_u64(vstat[4usize]); stdout_str("\n")
      }
    }
    return 0i32
  }
}

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_spirv - Pure-Phase Khronos SPIR-V Disassembler, Validator & Optimizer\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_spirv validate <file.spv> [--no-color]\n")
  stdout_str("  phase_spirv disasm <file.spv> [--no-color]\n")
  stdout_str("  phase_spirv asm <file.spvasm> [-o <out.spv>] [--no-color]\n")
  stdout_str("  phase_spirv opt <file.spv> [-o <out.spv>] [--disasm] [--no-color]\n")
  stdout_str("  phase_spirv corpus [--shader <name>] [--opt] [--disasm] [--no-color]\n")
  stdout_str("  phase_spirv selftest [--no-color]\n")
  stdout_str("  phase_spirv bench [--modules 24000] [--jobs 1|15] [--no-color]\n")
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
    let mut out_path = alloc<u8>(4096usize) in mr
    let mut out_len: usize = 0usize
    let mut shader_name = alloc<u8>(64usize) in mr
    let mut shader_len: usize = 0usize
    let mut n_mods: usize = 24000usize
    let mut jobs: usize = 1usize
    let mut do_opt: bool = false
    let mut do_disasm: bool = false
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--opt") {
        do_opt = true
      } else if arg_eq(tmp, n, "--disasm") {
        do_disasm = true
      } else if arg_eq(tmp, n, "-o") || arg_eq(tmp, n, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_spirv: -o requires output path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn >= 4096usize { stderr_str("phase_spirv: invalid output path\n"); return 2i32 }
        for i in 0usize..vn { out_path[i] = tmp[i] }
        out_len = vn
      } else if arg_eq(tmp, n, "--shader") {
        if ai + 1usize >= argc { stderr_str("phase_spirv: --shader requires name\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn >= 64usize { stderr_str("phase_spirv: invalid shader name\n"); return 2i32 }
        for i in 0usize..vn { shader_name[i] = tmp[i] }
        shader_len = vn
      } else if arg_eq(tmp, n, "--modules") {
        if ai + 1usize >= argc { stderr_str("phase_spirv: --modules requires number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 { stderr_str("phase_spirv: invalid --modules\n"); return 2i32 }
        n_mods = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_spirv: --jobs requires number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 { stderr_str("phase_spirv: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_spirv: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_spirv: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if target_len == 0usize {
        if n >= 4096usize { stderr_str("phase_spirv: path too long\n"); return 2i32 }
        for i in 0usize..n { target[i] = tmp[i] }
        target_len = n
      } else {
        stderr_str("phase_spirv: unexpected argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      return cmd_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      return cmd_bench(n_mods, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "corpus") {
      return cmd_corpus(shader_name, shader_len, do_opt, do_disasm, color)
    }

    if arg_eq(cmd, cmd_len, "validate") || arg_eq(cmd, cmd_len, "disasm") ||
       arg_eq(cmd, cmd_len, "opt") || arg_eq(cmd, cmd_len, "asm") {
      if target_len == 0usize { stderr_str("phase_spirv: missing input file\n"); return 2i32 }
      let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in mr
      let mut flen = alloc<usize>(1usize) in mr
      let frc: i32 = read_file_all(target, target_len, fbuf, flen)
      if frc != OK {
        return report_err(frc)
      }
      let mut words = alloc<u32>(MAX_WORDS) in mr
      let mut nwords = alloc<usize>(1usize) in mr
      let mut vstat = alloc<u64>(8usize) in mr

      if arg_eq(cmd, cmd_len, "asm") {
        let arc: i32 = spv_asm(fbuf, flen[0usize], words, nwords)
        if arc != OK {
          return report_err(arc)
        }
        let vrc: i32 = spv_validate(words, nwords[0usize], vstat)
        if vrc != OK {
          return report_err(vrc)
        }
        let mut obuf = alloc<u8>(MAX_WORDS * 4usize) in mr
        let blen: usize = encode_words_le(words, nwords[0usize], obuf)
        if out_len > 0usize {
          let wrc: i32 = write_file_all(out_path, out_len, obuf, blen)
          if wrc != OK { stderr_str("phase_spirv error: ERR_IO\n"); return 1i32 }
        }
        stdout_esc(color, "[38;2;80;220;140m")
        stdout_str("OK")
        stdout_esc(color, "[0m")
        stdout_str(" words="); stdout_u64(nwords[0usize] as u64)
        stdout_str(" bytes="); stdout_u64(blen as u64)
        stdout_str(" bound="); stdout_u64(vstat[1usize])
        stdout_str(" digest="); stdout_hex64(fnv1a_bytes(FNV_OFFSET, obuf, blen)); stdout_str("\n")
        return 0i32
      }

      let drc: i32 = decode_spv_bytes(fbuf, flen[0usize], words, nwords)
      if drc != OK {
        return report_err(drc)
      }
      let vrc: i32 = spv_validate(words, nwords[0usize], vstat)
      if vrc != OK {
        return report_err(vrc)
      }

      if arg_eq(cmd, cmd_len, "validate") {
        stdout_esc(color, "[38;2;80;220;140m")
        stdout_str("VALID")
        stdout_esc(color, "[0m")
        stdout_str(" version="); stdout_u64((vstat[0usize] >> 16u64) & 255u64)
        stdout_str("."); stdout_u64((vstat[0usize] >> 8u64) & 255u64)
        stdout_str(" bound="); stdout_u64(vstat[1usize])
        stdout_str(" insts="); stdout_u64(vstat[2usize])
        stdout_str(" funcs="); stdout_u64(vstat[3usize])
        stdout_str(" blocks="); stdout_u64(vstat[4usize])
        stdout_str(" reachable="); stdout_u64(vstat[5usize]); stdout_str("\n")
        return 0i32
      }

      if arg_eq(cmd, cmd_len, "disasm") {
        let mut txt = alloc<u8>(MAX_TEXT_BYTES) in mr
        let mut tlen = alloc<usize>(1usize) in mr
        let dis_rc: i32 = spv_disasm(words, nwords[0usize], txt, tlen)
        if dis_rc != OK {
          return report_err(dis_rc)
        }
        stdout_slice(txt, 0usize, tlen[0usize])
        return 0i32
      }

      // opt
      let mut w_opt = alloc<u32>(MAX_WORDS) in mr
      let mut nw_opt = alloc<usize>(1usize) in mr
      let mut ostat = alloc<u64>(8usize) in mr
      let orc: i32 = spv_optimize(words, nwords[0usize], w_opt, nw_opt, ostat)
      if orc != OK {
        return report_err(orc)
      }
      if out_len > 0usize {
        let mut obuf = alloc<u8>(MAX_WORDS * 4usize) in mr
        let blen: usize = encode_words_le(w_opt, nw_opt[0usize], obuf)
        let wrc: i32 = write_file_all(out_path, out_len, obuf, blen)
        if wrc != OK { stderr_str("phase_spirv error: ERR_IO\n"); return 1i32 }
      }
      if do_disasm {
        let mut txt = alloc<u8>(MAX_TEXT_BYTES) in mr
        let mut tlen = alloc<usize>(1usize) in mr
        let dis_rc: i32 = spv_disasm(w_opt, nw_opt[0usize], txt, tlen)
        if dis_rc != OK { return report_err(dis_rc) }
        stdout_slice(txt, 0usize, tlen[0usize])
        return 0i32
      }
      stdout_esc(color, "[38;2;80;220;140m")
      stdout_str("OPT")
      stdout_esc(color, "[0m")
      stdout_str(" words="); stdout_u64(ostat[0usize]); stdout_str("->"); stdout_u64(ostat[1usize])
      stdout_str(" saved="); stdout_u64(ostat[0usize] - ostat[1usize])
      stdout_str(" fold="); stdout_u64(ostat[4usize])
      stdout_str(" ident="); stdout_u64(ostat[5usize])
      stdout_str(" dead_blk="); stdout_u64(ostat[6usize])
      stdout_str(" dce="); stdout_u64(ostat[7usize])
      stdout_str(" digest="); stdout_hex64(fnv1a_words(FNV_OFFSET, w_opt, nw_opt[0usize])); stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_spirv: unknown command\n")
    return 2i32
  }
}
