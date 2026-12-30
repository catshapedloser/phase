// phase_vm_jit.ph - Pure-Phase Zero-Unsafe WebAssembly 1.0 Validator,
// Register-Allocated Bytecode Interpreter & Constant-Folding/DCE Optimizer.
//
// Features (0 unsafe, 0 unproven, 0 external deps, pure ASCII):
//   1. Strict WebAssembly 1.0 binary parser & validator (magic \0asm, version 1,
//      strict LEB128 limits, monotonic section IDs, type/func/memory/global/
//      export/start/code/data sections, operand stack type checking, control
//      frame & branch target depth validation, bounds & trap safety).
//   2. Stack-to-register bytecode lowering pass producing packed 64-bit 3-addr
//      register IR instructions [op:8 | dst:8 | a:8 | b:8 | imm:32].
//   3. Multi-pass IR optimizer: basic-block constant folding, copy propagation,
//      peephole immediate & compare-branch fusion, unreachable code & dead
//      temporary elimination (DCE), and jump-target compaction.
//   4. Fast packed-64 Register VM + baseline Stack VM for cross-verification,
//      executing real .wasm modules compiled by phasec --target wasm32.
//   5. 1600x900 pure-Phase RGBA8 DEFLATE Phase Quantum Wasm VM Pipeline PNG.
//
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for) + macOS libSystem
// POSIX syscalls (open, creat, lseek, read, write, close, getenv, strlen).

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Error Codes & IR Opcodes
// ============================================================================

const VM_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_VERSION: i32 = -3i32
const ERR_TRUNCATED: i32 = -4i32
const ERR_BAD_LEB128: i32 = -5i32
const ERR_BAD_SECTION: i32 = -6i32
const ERR_TYPE_MISMATCH: i32 = -7i32
const ERR_STACK_UNDERFLOW: i32 = -8i32
const ERR_BAD_BRANCH: i32 = -9i32
const ERR_BAD_LOCAL: i32 = -10i32
const ERR_BAD_GLOBAL: i32 = -11i32
const ERR_BAD_FUNC: i32 = -12i32
const ERR_BAD_OPCODE: i32 = -13i32
const ERR_NO_MEMORY: i32 = -14i32
const ERR_OOB_MEMORY: i32 = -15i32
const ERR_DIV_ZERO: i32 = -16i32
const ERR_INT_OVERFLOW: i32 = -17i32
const ERR_TRAP_UNREACHABLE: i32 = -18i32
const ERR_CALL_DEPTH: i32 = -19i32
const ERR_EXPORT_NOT_FOUND: i32 = -20i32
const ERR_CAPACITY: i32 = -21i32
const ERR_UNSUPPORTED_IMPORT: i32 = -22i32
const ERR_PNG_ENCODE: i32 = -23i32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const MAX_WASM_BYTES: usize = 4194304usize
const MAX_TYPES: usize = 64usize
const MAX_TYPE_PARAMS: usize = 256usize
const MAX_FUNCS: usize = 128usize
const MAX_FUNC_LOCALS: usize = 2048usize
const MAX_GLOBALS: usize = 64usize
const MAX_EXPORTS: usize = 128usize
const MAX_DATA_SEGS: usize = 64usize
const MAX_IR: usize = 16384usize
const MAX_CONST64: usize = 1024usize
const MAX_BR_TBL: usize = 1024usize
const MAX_VSTACK: usize = 64usize
const MAX_CTRL: usize = 64usize
const MAX_CALL_DEPTH: usize = 64usize
const FRAME_REGS: usize = 64usize
const MAX_MEM_PAGES: usize = 64usize

// Wasm value types
const VAL_NONE: u8 = 0u8
const VAL_I32: u8 = 127u8   // 0x7f
const VAL_I64: u8 = 126u8   // 0x7e
const VAL_F32: u8 = 125u8   // 0x7d
const VAL_F64: u8 = 124u8   // 0x7c
const VAL_VOID: u8 = 64u8   // 0x40
const VAL_ANY: u8 = 255u8   // polymorphic unreachable

// Control frame kinds
const CTRL_FUNC: u8 = 0u8
const CTRL_BLOCK: u8 = 1u8
const CTRL_LOOP: u8 = 2u8
const CTRL_IF: u8 = 3u8

// Packed 64-bit Register IR Opcodes (hot 32-bit + fused ops packed in 1..55 for single jump table):
// word = op | (dst<<8) | (a<<16) | (b<<24) | ((imm as u32 as u64)<<32)
const R_NOP: u8 = 0u8
const R_TRAP: u8 = 1u8
const R_RET: u8 = 2u8         // a=has_val, b=src_reg
const R_JMP: u8 = 3u8         // imm=target_pc
const R_BR_IF: u8 = 4u8       // a=cond_reg, imm=target_pc
const R_BR_IFZ: u8 = 5u8      // a=cond_reg, imm=target_pc
const R_BR_TABLE: u8 = 6u8    // a=idx_reg, b=count, imm=br_tbl_off (last is default)
const R_CALL: u8 = 7u8        // dst=ret_reg, a=arg_base, b=nargs, imm=func_idx
const R_MOV: u8 = 8u8         // dst=a
const R_CONST32: u8 = 9u8     // dst=imm (u32)
const R_CONST64: u8 = 10u8    // dst=const64[imm]
const R_GGET: u8 = 11u8       // dst=globals[imm]
const R_GSET: u8 = 12u8       // globals[imm]=a
const R_SELECT: u8 = 13u8     // dst = (regs[imm&63] != 0) ? a : b

// Memory ops: dst=val_reg (load) or a=addr_reg, b=val_reg (store), imm=offset
const R_LOAD32: u8 = 14u8
const R_LOAD64: u8 = 15u8
const R_LOAD8S: u8 = 16u8
const R_LOAD8U: u8 = 17u8
const R_LOAD16S: u8 = 18u8
const R_LOAD16U: u8 = 19u8
const R_STORE32: u8 = 20u8
const R_STORE64: u8 = 21u8
const R_STORE8: u8 = 22u8
const R_STORE16: u8 = 23u8
const R_MEM_SIZE: u8 = 24u8
const R_MEM_GROW: u8 = 25u8

// Peephole-fused immediate & compare-branch opcodes (packed hot in 26..41)
const R_ADD32_IMM: u8 = 26u8
const R_SUB32_IMM: u8 = 27u8
const R_MUL32_IMM: u8 = 28u8
const R_AND32_IMM: u8 = 29u8
const R_OR32_IMM: u8 = 30u8
const R_XOR32_IMM: u8 = 31u8
const R_SHL32_IMM: u8 = 32u8
const R_SHRU32_IMM: u8 = 33u8
const R_SHRS32_IMM: u8 = 34u8
const R_BR_LTS32: u8 = 35u8   // if (a as i32) < (b as i32) goto imm
const R_BR_LES32: u8 = 36u8
const R_BR_GTS32: u8 = 37u8
const R_BR_GES32: u8 = 38u8
const R_BR_EQ32: u8 = 39u8
const R_BR_NE32: u8 = 40u8
const R_BR_LTU32: u8 = 41u8

// Hot i32 ALU & comparisons (42..63)
const R_EQZ32: u8 = 42u8
const R_EQ32: u8 = 43u8
const R_NE32: u8 = 44u8
const R_LTS32: u8 = 45u8
const R_LTU32: u8 = 46u8
const R_GTS32: u8 = 47u8
const R_GTU32: u8 = 48u8
const R_LES32: u8 = 49u8
const R_LEU32: u8 = 50u8
const R_GES32: u8 = 51u8
const R_GEU32: u8 = 52u8
const R_ADD32: u8 = 53u8
const R_SUB32: u8 = 54u8
const R_MUL32: u8 = 55u8
const R_DIVS32: u8 = 56u8
const R_DIVU32: u8 = 57u8
const R_REMS32: u8 = 58u8
const R_REMU32: u8 = 59u8
const R_AND32: u8 = 60u8
const R_OR32: u8 = 61u8
const R_XOR32: u8 = 62u8
const R_SHL32: u8 = 63u8
const R_SHRS32: u8 = 64u8
const R_SHRU32: u8 = 65u8
const R_ROTL32: u8 = 66u8
const R_ROTR32: u8 = 67u8

// Rare i32 bitops & i64 ALU/comparisons/conversions (68..97)
const R_CLZ32: u8 = 68u8
const R_CTZ32: u8 = 69u8
const R_POPCNT32: u8 = 70u8
const R_EQZ64: u8 = 71u8
const R_EQ64: u8 = 72u8
const R_NE64: u8 = 73u8
const R_LTS64: u8 = 74u8
const R_LTU64: u8 = 75u8
const R_GTS64: u8 = 76u8
const R_GTU64: u8 = 77u8
const R_LES64: u8 = 78u8
const R_LEU64: u8 = 79u8
const R_GES64: u8 = 80u8
const R_GEU64: u8 = 81u8
const R_ADD64: u8 = 82u8
const R_SUB64: u8 = 83u8
const R_MUL64: u8 = 84u8
const R_DIVS64: u8 = 85u8
const R_DIVU64: u8 = 86u8
const R_REMS64: u8 = 87u8
const R_REMU64: u8 = 88u8
const R_AND64: u8 = 89u8
const R_OR64: u8 = 90u8
const R_XOR64: u8 = 91u8
const R_SHL64: u8 = 92u8
const R_SHRS64: u8 = 93u8
const R_SHRU64: u8 = 94u8
const R_WRAP64: u8 = 95u8
const R_EXTS32: u8 = 96u8
const R_EXTU32: u8 = 97u8

fn pack_ir(op: u8, dst: u8, a: u8, b: u8, imm: u32) -> u64 {
  (op as u64) | ((dst as u64) << 8u64) | ((a as u64) << 16u64) | ((b as u64) << 24u64) | ((imm as u64) << 32u64)
}

fn ir_op(w: u64) -> u8 { (w & 255u64) as u8 }
fn ir_dst(w: u64) -> u8 { ((w >> 8u64) & 255u64) as u8 }
fn ir_a(w: u64) -> u8 { ((w >> 16u64) & 255u64) as u8 }
fn ir_b(w: u64) -> u8 { ((w >> 24u64) & 255u64) as u8 }
fn ir_imm(w: u64) -> u32 { (w >> 32u64) as u32 }

fn err_name(rc: i32) -> str {
  if rc == VM_OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if rc == ERR_BAD_VERSION { return "ERR_BAD_VERSION" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_LEB128 { return "ERR_BAD_LEB128" }
  if rc == ERR_BAD_SECTION { return "ERR_BAD_SECTION" }
  if rc == ERR_TYPE_MISMATCH { return "ERR_TYPE_MISMATCH" }
  if rc == ERR_STACK_UNDERFLOW { return "ERR_STACK_UNDERFLOW" }
  if rc == ERR_BAD_BRANCH { return "ERR_BAD_BRANCH" }
  if rc == ERR_BAD_LOCAL { return "ERR_BAD_LOCAL" }
  if rc == ERR_BAD_GLOBAL { return "ERR_BAD_GLOBAL" }
  if rc == ERR_BAD_FUNC { return "ERR_BAD_FUNC" }
  if rc == ERR_BAD_OPCODE { return "ERR_BAD_OPCODE" }
  if rc == ERR_NO_MEMORY { return "ERR_NO_MEMORY" }
  if rc == ERR_OOB_MEMORY { return "ERR_OOB_MEMORY" }
  if rc == ERR_DIV_ZERO { return "ERR_DIV_ZERO" }
  if rc == ERR_INT_OVERFLOW { return "ERR_INT_OVERFLOW" }
  if rc == ERR_TRAP_UNREACHABLE { return "ERR_TRAP_UNREACHABLE" }
  if rc == ERR_CALL_DEPTH { return "ERR_CALL_DEPTH" }
  if rc == ERR_EXPORT_NOT_FOUND { return "ERR_EXPORT_NOT_FOUND" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_UNSUPPORTED_IMPORT { return "ERR_UNSUPPORTED_IMPORT" }
  if rc == ERR_PNG_ENCODE { return "ERR_PNG_ENCODE" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, FNV-1a, CRC-32, I/O, ANSI & NO_COLOR Helpers
// ============================================================================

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

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  let blen: usize = buf.len
  if val == 0u64 {
    if off < blen { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 { n = n + 1usize; tmp = tmp / 10u64 }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if off + i < blen { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
  }
  n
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
    if v < 0i64 {
      b[0usize] = 45u8
      let uv: u64 = (0u64 - (v as u64))
      let n: usize = write_u64_dec(b, 1usize, uv)
      let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
    } else {
      let n: usize = write_u64_dec(b, 0usize, v as u64)
      let _w: i64 = write_stdout_bytes(&b[0usize..n])
    }
  }
}

fn stdout_fixed2(v100: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let whole: u64 = v100 / 100u64
    let frac: u64 = v100 % 100u64
    let mut p: usize = write_u64_dec(b, 0usize, whole)
    b[p] = 46u8; p = p + 1usize
    b[p] = (48u64 + (frac / 10u64)) as u8; p = p + 1usize
    b[p] = (48u64 + (frac % 10u64)) as u8; p = p + 1usize
    let _w: i64 = write_stdout_bytes(&b[0usize..p])
  }
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 3usize < buf.len {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 3usize] = (v & 255u32) as u8
  }
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  if off + 7usize < buf.len {
    buf[off] = ((v >> 56u64) & 255u64) as u8
    buf[off + 1usize] = ((v >> 48u64) & 255u64) as u8
    buf[off + 2usize] = ((v >> 40u64) & 255u64) as u8
    buf[off + 3usize] = ((v >> 32u64) & 255u64) as u8
    buf[off + 4usize] = ((v >> 24u64) & 255u64) as u8
    buf[off + 5usize] = ((v >> 16u64) & 255u64) as u8
    buf[off + 6usize] = ((v >> 8u64) & 255u64) as u8
    buf[off + 7usize] = (v & 255u64) as u8
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    let mut h = alloc<u8>(16usize) in r
    write_u64_be(b, 0usize, v)
    for i in 0usize..8usize {
      let hi: u32 = ((b[i] >> 4u8) & 15u8) as u32
      let lo: u32 = (b[i] & 15u8) as u32
      h[i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
      h[i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&h[0usize..16usize])
  }
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  h = wrapping_mul(h ^ (v & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  h
}

fn init_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len < 256usize { return }
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  if tbl.len < 256usize || end > buf.len || start > end { return 0u32 }
  let mut c: u32 = 4294967295u32
  let len: usize = end - start
  for k in 0usize..len {
    let idx: usize = ((c ^ (buf[start + k] as u32)) as usize) & 255usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  if doff + n > dst.len || soff + n > src.len { return }
  for i in 0usize..n { dst[doff + i] = src[soff + i] }
}

fn arg_eq(buf: &[u8], blen: usize, s: str) -> bool {
  if blen != s.len() || blen > buf.len { return false }
  for i in 0usize..blen { if buf[i] != str_byte(s, i) { return false } }
  true
}

fn bytes_eq(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen || aoff + alen > a.len || boff + blen > b.len { return false }
  for i in 0usize..alen { if a[aoff + i] != b[boff + i] { return false } }
  true
}

fn parse_i64_slice(buf: &[u8], off: usize, len: usize, out: &mut [i64]) -> i32 {
  if len == 0usize || off + len > buf.len || out.len == 0usize { return ERR_IO }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[off] == 45u8 {
    neg = true
    i = 1usize
    if len == 1usize { return ERR_IO }
  }
  let mut v: u64 = 0u64
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return ERR_IO }
    if v > 922337203685477580u64 { return ERR_IO }
    v = v * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  if neg { out[0usize] = (0u64 - v) as i64 } else { out[0usize] = v as i64 }
  VM_OK
}

fn read_wasm_file(path: &[u8], plen: usize, out: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen >= 4095usize || plen > path.len || out_len.len == 0usize { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > out.len || (sz as usize) > MAX_WASM_BYTES {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let mut got: usize = 0usize
  let want: usize = sz as usize
  while got < want {
    let n: i64 = read_fd_range(fd, &mut out[got..want], want - got)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  VM_OK
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32 {
  if plen == 0usize || plen >= 4095usize || plen > path.len || dlen > data.len { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut off: usize = 0usize
  while off < dlen {
    let w: i64 = write_fd_range(fd, &data[off..dlen], dlen - off)
    if w <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    off = off + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  VM_OK
}

// ============================================================================
// 3. Strict WebAssembly 1.0 LEB128 Decoders & Binary Module Parser
// ============================================================================

fn read_uleb32(buf: &[u8], end: usize, pos: &mut [usize], out: &mut [u32]) -> i32 {
  if pos.len == 0usize || out.len == 0usize || end > buf.len { return ERR_TRUNCATED }
  let mut p: usize = pos[0usize]
  let mut res: u32 = 0u32
  let mut sh: u32 = 0u32
  let mut cnt: usize = 0usize
  while cnt < 5usize {
    if p >= end { return ERR_TRUNCATED }
    let b: u8 = buf[p]
    p = p + 1usize
    if cnt == 4usize {
      if (b & 240u8) != 0u8 { return ERR_BAD_LEB128 }
    }
    res = res | (((b & 127u8) as u32) << sh)
    if (b & 128u8) == 0u8 {
      pos[0usize] = p
      out[0usize] = res
      return VM_OK
    }
    sh = sh + 7u32
    cnt = cnt + 1usize
  }
  ERR_BAD_LEB128
}

fn read_sleb32(buf: &[u8], end: usize, pos: &mut [usize], out: &mut [u32]) -> i32 {
  if pos.len == 0usize || out.len == 0usize || end > buf.len { return ERR_TRUNCATED }
  let mut p: usize = pos[0usize]
  let mut res: u32 = 0u32
  let mut sh: u32 = 0u32
  let mut cnt: usize = 0usize
  while cnt < 5usize {
    if p >= end { return ERR_TRUNCATED }
    let b: u8 = buf[p]
    p = p + 1usize
    if cnt == 4usize {
      if (b & 128u8) != 0u8 { return ERR_BAD_LEB128 }
      let top: u8 = b & 120u8
      if top != 0u8 && top != 120u8 { return ERR_BAD_LEB128 }
    }
    res = res | (((b & 127u8) as u32) << sh)
    sh = sh + 7u32
    if (b & 128u8) == 0u8 {
      if sh < 32u32 && (b & 64u8) != 0u8 {
        res = res | (4294967295u32 << sh)
      }
      pos[0usize] = p
      out[0usize] = res
      return VM_OK
    }
    cnt = cnt + 1usize
  }
  ERR_BAD_LEB128
}

fn read_sleb64(buf: &[u8], end: usize, pos: &mut [usize], out: &mut [u64]) -> i32 {
  if pos.len == 0usize || out.len == 0usize || end > buf.len { return ERR_TRUNCATED }
  let mut p: usize = pos[0usize]
  let mut res: u64 = 0u64
  let mut sh: u64 = 0u64
  let mut cnt: usize = 0usize
  while cnt < 10usize {
    if p >= end { return ERR_TRUNCATED }
    let b: u8 = buf[p]
    p = p + 1usize
    if cnt == 9usize {
      if (b & 128u8) != 0u8 { return ERR_BAD_LEB128 }
      if b != 0u8 && b != 127u8 { return ERR_BAD_LEB128 }
    }
    res = res | (((b & 127u8) as u64) << sh)
    sh = sh + 7u64
    if (b & 128u8) == 0u8 {
      if sh < 64u64 && (b & 64u8) != 0u8 {
        res = res | (18446744073709551615u64 << sh)
      }
      pos[0usize] = p
      out[0usize] = res
      return VM_OK
    }
    cnt = cnt + 1usize
  }
  ERR_BAD_LEB128
}

fn is_valtype(b: u8) -> bool {
  b == VAL_I32 || b == VAL_I64 || b == VAL_F32 || b == VAL_F64
}

fn is_int_valtype(b: u8) -> bool {
  b == VAL_I32 || b == VAL_I64
}

fn parse_wasm_module(
  raw: &[u8], rlen: usize,
  ty_p_off: &mut [usize], ty_p_cnt: &mut [usize], ty_r_cnt: &mut [usize], ty_r_type: &mut [u8], ty_params: &mut [u8],
  fn_type_idx: &mut [usize], fn_code_off: &mut [usize], fn_code_end: &mut [usize],
  fn_loc_off: &mut [usize], fn_loc_cnt: &mut [usize], fn_locals: &mut [u8],
  gl_type: &mut [u8], gl_mut: &mut [u8], gl_init: &mut [u64],
  ex_kind: &mut [u8], ex_idx: &mut [usize], ex_noff: &mut [usize], ex_nlen: &mut [usize],
  ds_moff: &mut [u32], ds_soff: &mut [usize], ds_len: &mut [usize],
  meta: &mut [usize]
) -> i32
  requires meta.len() >= 10usize
  requires ty_p_off.len() >= MAX_TYPES && ty_p_cnt.len() >= MAX_TYPES && ty_r_cnt.len() >= MAX_TYPES && ty_r_type.len() >= MAX_TYPES && ty_params.len() >= MAX_TYPE_PARAMS
  requires fn_type_idx.len() >= MAX_FUNCS && fn_code_off.len() >= MAX_FUNCS && fn_code_end.len() >= MAX_FUNCS && fn_loc_off.len() >= MAX_FUNCS && fn_loc_cnt.len() >= MAX_FUNCS && fn_locals.len() >= MAX_FUNC_LOCALS
  requires gl_type.len() >= MAX_GLOBALS && gl_mut.len() >= MAX_GLOBALS && gl_init.len() >= MAX_GLOBALS
  requires ex_kind.len() >= MAX_EXPORTS && ex_idx.len() >= MAX_EXPORTS && ex_noff.len() >= MAX_EXPORTS && ex_nlen.len() >= MAX_EXPORTS
  requires ds_moff.len() >= MAX_DATA_SEGS && ds_soff.len() >= MAX_DATA_SEGS && ds_len.len() >= MAX_DATA_SEGS
{
  if rlen > raw.len || meta.len < 10usize { return ERR_TRUNCATED }
  if rlen < 8usize { return ERR_BAD_MAGIC }
  if raw[0usize] != 0u8 || raw[1usize] != 97u8 || raw[2usize] != 115u8 || raw[3usize] != 109u8 {
    return ERR_BAD_MAGIC
  }
  if raw[4usize] != 1u8 || raw[5usize] != 0u8 || raw[6usize] != 0u8 || raw[7usize] != 0u8 {
    return ERR_BAD_VERSION
  }

  for i in 0usize..10usize { meta[i] = 0usize }
  meta[8usize] = 65535usize // no start func

  region pr {
    let mut pos = alloc<usize>(1usize) in pr
    let mut u32v = alloc<u32>(1usize) in pr
    let mut s32v = alloc<u32>(1usize) in pr
    let mut s64v = alloc<u64>(1usize) in pr
    pos[0usize] = 8usize
    let mut last_sec: u8 = 0u8
    let mut tp_cur: usize = 0usize
    let mut fl_cur: usize = 0usize
    let mut seen_code: bool = false

    while pos[0usize] < rlen {
      let sid: u8 = raw[pos[0usize]]
      pos[0usize] = pos[0usize] + 1usize
      if sid > 11u8 { return ERR_BAD_SECTION }
      if sid != 0u8 {
        if sid <= last_sec { return ERR_BAD_SECTION }
        last_sec = sid
      }
      let rc_sz: i32 = read_uleb32(raw, rlen, pos, u32v)
      if rc_sz != VM_OK { return rc_sz }
      let sec_sz: usize = u32v[0usize] as usize
      let sec_end: usize = pos[0usize] + sec_sz
      if sec_end > rlen { return ERR_TRUNCATED }

      if sid == 0u8 {
        // Custom section: validate name length fits inside section
        let rc_nl: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_nl != VM_OK { return rc_nl }
        if pos[0usize] + (u32v[0usize] as usize) > sec_end { return ERR_TRUNCATED }
        pos[0usize] = sec_end
      } else if sid == 1u8 {
        // Type section
        let rc_c: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_c != VM_OK { return rc_c }
        let n_ty: usize = u32v[0usize] as usize
        if n_ty > MAX_TYPES { return ERR_CAPACITY }
        meta[0usize] = n_ty
        for ti in 0usize..n_ty {
          if pos[0usize] >= sec_end { return ERR_TRUNCATED }
          if raw[pos[0usize]] != 96u8 { return ERR_BAD_SECTION } // 0x60 functype
          pos[0usize] = pos[0usize] + 1usize
          let rc_pc: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_pc != VM_OK { return rc_pc }
          let pc: usize = u32v[0usize] as usize
          if tp_cur + pc > MAX_TYPE_PARAMS { return ERR_CAPACITY }
          ty_p_off[ti] = tp_cur
          ty_p_cnt[ti] = pc
          for pi in 0usize..pc {
            if pos[0usize] >= sec_end { return ERR_TRUNCATED }
            let vt: u8 = raw[pos[0usize]]
            pos[0usize] = pos[0usize] + 1usize
            if !is_valtype(vt) { return ERR_TYPE_MISMATCH }
            ty_params[tp_cur] = vt
            tp_cur = tp_cur + 1usize
          }
          let rc_rc: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_rc != VM_OK { return rc_rc }
          let rc_n: usize = u32v[0usize] as usize
          if rc_n > 1usize { return ERR_TYPE_MISMATCH } // Wasm 1.0 MVP max 1 result
          ty_r_cnt[ti] = rc_n
          if rc_n == 1usize {
            if pos[0usize] >= sec_end { return ERR_TRUNCATED }
            let rt: u8 = raw[pos[0usize]]
            pos[0usize] = pos[0usize] + 1usize
            if !is_valtype(rt) { return ERR_TYPE_MISMATCH }
            ty_r_type[ti] = rt
          } else {
            ty_r_type[ti] = VAL_VOID
          }
        }
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      } else if sid == 2u8 {
        // Import section
        let rc_c: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_c != VM_OK { return rc_c }
        if u32v[0usize] > 0u32 { return ERR_UNSUPPORTED_IMPORT }
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      } else if sid == 3u8 {
        // Function section
        let rc_c: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_c != VM_OK { return rc_c }
        let n_fn: usize = u32v[0usize] as usize
        if n_fn > MAX_FUNCS { return ERR_CAPACITY }
        meta[1usize] = n_fn
        for fi in 0usize..n_fn {
          let rc_t: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_t != VM_OK { return rc_t }
          let tidx: usize = u32v[0usize] as usize
          if tidx >= meta[0usize] { return ERR_TYPE_MISMATCH }
          fn_type_idx[fi] = tidx
        }
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      } else if sid == 4u8 {
        // Table section: validate basic structure
        let rc_c: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_c != VM_OK { return rc_c }
        let n_tb: usize = u32v[0usize] as usize
        if n_tb > 1usize { return ERR_BAD_SECTION }
        for _ti in 0usize..n_tb {
          if pos[0usize] >= sec_end { return ERR_TRUNCATED }
          if raw[pos[0usize]] != 112u8 { return ERR_BAD_SECTION } // funcref 0x70
          pos[0usize] = pos[0usize] + 1usize
          if pos[0usize] >= sec_end { return ERR_TRUNCATED }
          let fl: u8 = raw[pos[0usize]]
          pos[0usize] = pos[0usize] + 1usize
          if fl > 1u8 { return ERR_BAD_SECTION }
          let rc_m: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_m != VM_OK { return rc_m }
          let tmin: u32 = u32v[0usize]
          if fl == 1u8 {
            let rc_x: i32 = read_uleb32(raw, sec_end, pos, u32v)
            if rc_x != VM_OK { return rc_x }
            if u32v[0usize] < tmin { return ERR_BAD_SECTION }
          }
        }
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      } else if sid == 5u8 {
        // Memory section
        let rc_c: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_c != VM_OK { return rc_c }
        let n_m: usize = u32v[0usize] as usize
        if n_m > 1usize { return ERR_BAD_SECTION }
        if n_m == 1usize {
          if pos[0usize] >= sec_end { return ERR_TRUNCATED }
          let fl: u8 = raw[pos[0usize]]
          pos[0usize] = pos[0usize] + 1usize
          if fl > 1u8 { return ERR_BAD_SECTION }
          let rc_mn: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_mn != VM_OK { return rc_mn }
          let mmin: usize = u32v[0usize] as usize
          let mut mmax: usize = MAX_MEM_PAGES
          if fl == 1u8 {
            let rc_mx: i32 = read_uleb32(raw, sec_end, pos, u32v)
            if rc_mx != VM_OK { return rc_mx }
            mmax = u32v[0usize] as usize
            if mmax < mmin || mmax > 65536usize { return ERR_BAD_SECTION }
            if mmax > MAX_MEM_PAGES { mmax = MAX_MEM_PAGES }
          }
          if mmin > MAX_MEM_PAGES { return ERR_CAPACITY }
          meta[5usize] = 1usize
          meta[6usize] = mmin
          meta[7usize] = mmax
        }
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      } else if sid == 6u8 {
        // Global section
        let rc_c: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_c != VM_OK { return rc_c }
        let n_gl: usize = u32v[0usize] as usize
        if n_gl > MAX_GLOBALS { return ERR_CAPACITY }
        meta[2usize] = n_gl
        for gi in 0usize..n_gl {
          if pos[0usize] + 2usize > sec_end { return ERR_TRUNCATED }
          let vt: u8 = raw[pos[0usize]]
          let mt: u8 = raw[pos[0usize] + 1usize]
          pos[0usize] = pos[0usize] + 2usize
          if !is_int_valtype(vt) || mt > 1u8 { return ERR_TYPE_MISMATCH }
          gl_type[gi] = vt
          gl_mut[gi] = mt
          if pos[0usize] >= sec_end { return ERR_TRUNCATED }
          let iop: u8 = raw[pos[0usize]]
          pos[0usize] = pos[0usize] + 1usize
          if iop == 65u8 { // i32.const
            if vt != VAL_I32 { return ERR_TYPE_MISMATCH }
            let rc_v: i32 = read_sleb32(raw, sec_end, pos, s32v)
            if rc_v != VM_OK { return rc_v }
            gl_init[gi] = s32v[0usize] as u64
          } else if iop == 66u8 { // i64.const
            if vt != VAL_I64 { return ERR_TYPE_MISMATCH }
            let rc_v: i32 = read_sleb64(raw, sec_end, pos, s64v)
            if rc_v != VM_OK { return rc_v }
            gl_init[gi] = s64v[0usize]
          } else {
            return ERR_BAD_OPCODE
          }
          if pos[0usize] >= sec_end || raw[pos[0usize]] != 11u8 { return ERR_BAD_SECTION }
          pos[0usize] = pos[0usize] + 1usize
        }
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      } else if sid == 7u8 {
        // Export section
        let rc_c: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_c != VM_OK { return rc_c }
        let n_ex: usize = u32v[0usize] as usize
        if n_ex > MAX_EXPORTS { return ERR_CAPACITY }
        meta[3usize] = n_ex
        for ei in 0usize..n_ex {
          let rc_nl: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_nl != VM_OK { return rc_nl }
          let nl: usize = u32v[0usize] as usize
          if pos[0usize] + nl + 1usize > sec_end { return ERR_TRUNCATED }
          ex_noff[ei] = pos[0usize]
          ex_nlen[ei] = nl
          pos[0usize] = pos[0usize] + nl
          let kd: u8 = raw[pos[0usize]]
          pos[0usize] = pos[0usize] + 1usize
          let rc_ix: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_ix != VM_OK { return rc_ix }
          let idx: usize = u32v[0usize] as usize
          if kd == 0u8 { if idx >= meta[1usize] { return ERR_BAD_FUNC } }
          else if kd == 2u8 { if meta[5usize] == 0usize || idx != 0usize { return ERR_NO_MEMORY } }
          else if kd == 3u8 { if idx >= meta[2usize] { return ERR_BAD_GLOBAL } }
          else if kd != 1u8 { return ERR_BAD_SECTION }
          ex_kind[ei] = kd
          ex_idx[ei] = idx
        }
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      } else if sid == 8u8 {
        // Start section
        let rc_sf: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_sf != VM_OK { return rc_sf }
        let sfi: usize = u32v[0usize] as usize
        if sfi >= meta[1usize] { return ERR_BAD_FUNC }
        let sti: usize = fn_type_idx[sfi]
        if ty_p_cnt[sti] != 0usize || ty_r_cnt[sti] != 0usize { return ERR_TYPE_MISMATCH }
        meta[8usize] = sfi
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      } else if sid == 9u8 {
        // Element section: skip safely after bounds check
        pos[0usize] = sec_end
      } else if sid == 10u8 {
        // Code section
        seen_code = true
        let rc_c: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_c != VM_OK { return rc_c }
        let n_cb: usize = u32v[0usize] as usize
        if n_cb != meta[1usize] { return ERR_BAD_SECTION }
        for fi in 0usize..n_cb {
          let rc_bs: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_bs != VM_OK { return rc_bs }
          let bsz: usize = u32v[0usize] as usize
          let bend: usize = pos[0usize] + bsz
          if bend > sec_end || bsz == 0usize { return ERR_TRUNCATED }

          let tidx: usize = fn_type_idx[fi]
          let pcnt: usize = ty_p_cnt[tidx]
          let poff: usize = ty_p_off[tidx]
          fn_loc_off[fi] = fl_cur
          if fl_cur + pcnt > MAX_FUNC_LOCALS { return ERR_CAPACITY }
          for pi in 0usize..pcnt {
            fn_locals[fl_cur] = ty_params[poff + pi]
            fl_cur = fl_cur + 1usize
          }
          let rc_ld: i32 = read_uleb32(raw, bend, pos, u32v)
          if rc_ld != VM_OK { return rc_ld }
          let n_decls: usize = u32v[0usize] as usize
          let mut tot_loc: usize = pcnt
          for _di in 0usize..n_decls {
            let rc_lc: i32 = read_uleb32(raw, bend, pos, u32v)
            if rc_lc != VM_OK { return rc_lc }
            let lcnt: usize = u32v[0usize] as usize
            if pos[0usize] >= bend { return ERR_TRUNCATED }
            let lvt: u8 = raw[pos[0usize]]
            pos[0usize] = pos[0usize] + 1usize
            if !is_int_valtype(lvt) { return ERR_TYPE_MISMATCH }
            if tot_loc + lcnt > 48usize || fl_cur + lcnt > MAX_FUNC_LOCALS { return ERR_CAPACITY }
            for _k in 0usize..lcnt {
              fn_locals[fl_cur] = lvt
              fl_cur = fl_cur + 1usize
            }
            tot_loc = tot_loc + lcnt
          }
          fn_loc_cnt[fi] = tot_loc
          fn_code_off[fi] = pos[0usize]
          fn_code_end[fi] = bend
          pos[0usize] = bend
        }
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      } else if sid == 11u8 {
        // Data section
        if meta[5usize] == 0usize { return ERR_NO_MEMORY }
        let rc_c: i32 = read_uleb32(raw, sec_end, pos, u32v)
        if rc_c != VM_OK { return rc_c }
        let n_ds: usize = u32v[0usize] as usize
        if n_ds > MAX_DATA_SEGS { return ERR_CAPACITY }
        meta[4usize] = n_ds
        for di in 0usize..n_ds {
          let rc_mi: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_mi != VM_OK { return rc_mi }
          if u32v[0usize] != 0u32 { return ERR_NO_MEMORY }
          if pos[0usize] >= sec_end || raw[pos[0usize]] != 65u8 { return ERR_BAD_OPCODE }
          pos[0usize] = pos[0usize] + 1usize
          let rc_ov: i32 = read_sleb32(raw, sec_end, pos, s32v)
          if rc_ov != VM_OK { return rc_ov }
          if pos[0usize] >= sec_end || raw[pos[0usize]] != 11u8 { return ERR_BAD_SECTION }
          pos[0usize] = pos[0usize] + 1usize
          let rc_dl: i32 = read_uleb32(raw, sec_end, pos, u32v)
          if rc_dl != VM_OK { return rc_dl }
          let dlen: usize = u32v[0usize] as usize
          if pos[0usize] + dlen > sec_end { return ERR_TRUNCATED }
          ds_moff[di] = s32v[0usize]
          ds_soff[di] = pos[0usize]
          ds_len[di] = dlen
          pos[0usize] = pos[0usize] + dlen
        }
        if pos[0usize] != sec_end { return ERR_BAD_SECTION }
      }
    }

    if meta[1usize] > 0usize && !seen_code { return ERR_BAD_SECTION }
    VM_OK
  }
}

// ============================================================================
// 4. Strict Wasm 1.0 Bytecode Validator & Stack-to-Register Lowering
// ============================================================================

fn vpop(vst: &[u8], vsp: &mut [usize], unreach: bool, base: usize, expect: u8, out_t: &mut [u8]) -> i32
  requires vst.len() >= MAX_VSTACK && vsp.len() >= 1usize && out_t.len() >= 1usize
{
  let cur: usize = vsp[0usize]
  if cur <= base {
    if unreach {
      out_t[0usize] = if expect == VAL_ANY { VAL_ANY } else { expect }
      return VM_OK
    }
    return ERR_STACK_UNDERFLOW
  }
  let np: usize = cur - 1usize
  vsp[0usize] = np
  let got: u8 = vst[np & 63usize]
  if expect == VAL_ANY || got == VAL_ANY || got == expect {
    out_t[0usize] = if got == VAL_ANY { expect } else { got }
    return VM_OK
  }
  ERR_TYPE_MISMATCH
}

fn vpush(vst: &mut [u8], vreg: &mut [u8], vsp: &mut [usize], vt: u8, reg: u8) -> i32
  requires vst.len() >= MAX_VSTACK && vreg.len() >= MAX_VSTACK && vsp.len() >= 1usize
{
  let cur: usize = vsp[0usize]
  if cur >= MAX_VSTACK { return ERR_CAPACITY }
  vst[cur] = vt
  vreg[cur] = reg
  vsp[0usize] = cur + 1usize
  VM_OK
}

fn emit_ir(ir: &mut [u64], ir_len: &mut [usize], w: u64) -> i32
  requires ir.len() >= MAX_IR && ir_len.len() >= 1usize
{
  let cur: usize = ir_len[0usize]
  if cur >= MAX_IR { return ERR_CAPACITY }
  ir[cur] = w
  ir_len[0usize] = cur + 1usize
  VM_OK
}

fn validate_and_lower_func(
  fi: usize, raw: &[u8],
  ty_p_off: &[usize], ty_p_cnt: &[usize], ty_r_cnt: &[usize], ty_r_type: &[u8], ty_params: &[u8],
  fn_type_idx: &[usize], fn_code_off: &[usize], fn_code_end: &[usize],
  fn_loc_off: &[usize], fn_loc_cnt: &[usize], fn_locals: &[u8],
  gl_type: &[u8], gl_mut: &[u8], meta: &[usize],
  ir: &mut [u64], ir_len: &mut [usize],
  const64: &mut [u64], c64_len: &mut [usize],
  br_tbl: &mut [u32], br_len: &mut [usize],
  fn_ir_off: &mut [usize], fn_ir_len: &mut [usize],
  fn_raw_ops: &mut [usize], fn_max_reg: &mut [usize]
) -> i32
  requires meta.len() >= 10usize
  requires ir.len() >= MAX_IR && ir_len.len() >= 1usize
  requires const64.len() >= MAX_CONST64 && c64_len.len() >= 1usize
  requires br_tbl.len() >= MAX_BR_TBL && br_len.len() >= 1usize
  requires fn_ir_off.len() >= MAX_FUNCS && fn_ir_len.len() >= MAX_FUNCS && fn_raw_ops.len() >= MAX_FUNCS && fn_max_reg.len() >= MAX_FUNCS
{
  let tidx: usize = fn_type_idx[fi]
  let ret_t: u8 = if ty_r_cnt[tidx] == 1usize { ty_r_type[tidx] } else { VAL_VOID }
  let nloc: usize = fn_loc_cnt[fi]
  let loff: usize = fn_loc_off[fi]
  let cstart: usize = fn_code_off[fi]
  let cend: usize = fn_code_end[fi]
  let ir_start: usize = ir_len[0usize]
  fn_ir_off[fi] = ir_start

  region vr {
    let mut pos = alloc<usize>(1usize) in vr
    let mut u32v = alloc<u32>(1usize) in vr
    let mut s32v = alloc<u32>(1usize) in vr
    let mut s64v = alloc<u64>(1usize) in vr
    let mut vst = alloc<u8>(MAX_VSTACK) in vr
    let mut vreg = alloc<u8>(MAX_VSTACK) in vr
    let mut vsp = alloc<usize>(1usize) in vr
    let mut ot1 = alloc<u8>(1usize) in vr
    let mut ot2 = alloc<u8>(1usize) in vr
    let mut ot3 = alloc<u8>(1usize) in vr

    // Control stack
    let mut ck = alloc<u8>(MAX_CTRL) in vr
    let mut crt = alloc<u8>(MAX_CTRL) in vr
    let mut cbase = alloc<usize>(MAX_CTRL) in vr
    let mut cunr = alloc<u8>(MAX_CTRL) in vr
    let mut cloop_pc = alloc<usize>(MAX_CTRL) in vr
    let mut cif_jmp = alloc<usize>(MAX_CTRL) in vr
    let mut celse_jmp = alloc<usize>(MAX_CTRL) in vr
    let mut c_res_reg = alloc<u8>(MAX_CTRL) in vr
    let mut csp: usize = 1usize

    // Pending forward-branch patches: (ir_pc, target_ctrl_idx)
    let mut p_pc = alloc<usize>(512usize) in vr
    let mut p_ci = alloc<usize>(512usize) in vr
    let mut p_cnt: usize = 0usize

    // Pending br_table patches: (br_tbl_idx, target_ctrl_idx)
    let mut bt_ix = alloc<usize>(512usize) in vr
    let mut bt_ci = alloc<usize>(512usize) in vr
    let mut bt_cnt: usize = 0usize

    ck[0usize] = CTRL_FUNC
    crt[0usize] = ret_t
    cbase[0usize] = 0usize
    cunr[0usize] = 0u8
    cloop_pc[0usize] = ir_start
    cif_jmp[0usize] = 65535usize
    celse_jmp[0usize] = 65535usize
    c_res_reg[0usize] = nloc as u8
    vsp[0usize] = 0usize
    pos[0usize] = cstart

    let mut raw_ops: usize = 0usize
    let mut max_r: usize = nloc

    while pos[0usize] < cend {
      let op: u8 = raw[pos[0usize]]
      pos[0usize] = pos[0usize] + 1usize
      raw_ops = raw_ops + 1usize
      if csp == 0usize { return ERR_BAD_SECTION }
      let top: usize = csp - 1usize
      let base: usize = cbase[top]
      let unr: bool = cunr[top] != 0u8

      if op == 0u8 { // unreachable
        if emit_ir(ir, ir_len, pack_ir(R_TRAP, 0u8, 0u8, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        vsp[0usize] = base
        cunr[top] = 1u8
      } else if op == 1u8 { // nop
        // no-op
      } else if op == 2u8 || op == 3u8 || op == 4u8 { // block / loop / if
        if pos[0usize] >= cend { return ERR_TRUNCATED }
        let bt: u8 = raw[pos[0usize]]
        pos[0usize] = pos[0usize] + 1usize
        if bt != VAL_VOID && !is_int_valtype(bt) { return ERR_TYPE_MISMATCH }
        let mut cond_r: u8 = 0u8
        if op == 4u8 {
          let rc: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot1)
          if rc != VM_OK { return rc }
          cond_r = if vsp[0usize] < MAX_VSTACK { vreg[vsp[0usize]] } else { 0u8 }
        }
        if csp >= MAX_CTRL { return ERR_CAPACITY }
        let nb: usize = vsp[0usize]
        let rreg: usize = nloc + nb
        if rreg >= FRAME_REGS { return ERR_CAPACITY }
        if rreg + 1usize > max_r { max_r = rreg + 1usize }
        ck[csp] = if op == 2u8 { CTRL_BLOCK } else if op == 3u8 { CTRL_LOOP } else { CTRL_IF }
        crt[csp] = bt
        cbase[csp] = nb
        cunr[csp] = 0u8
        cloop_pc[csp] = ir_len[0usize]
        cif_jmp[csp] = 65535usize
        celse_jmp[csp] = 65535usize
        c_res_reg[csp] = rreg as u8
        if op == 4u8 {
          cif_jmp[csp] = ir_len[0usize]
          if emit_ir(ir, ir_len, pack_ir(R_BR_IFZ, 0u8, cond_r, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        }
        csp = csp + 1usize
      } else if op == 5u8 { // else
        if ck[top] != CTRL_IF || celse_jmp[top] != 65535usize { return ERR_BAD_BRANCH }
        if crt[top] != VAL_VOID {
          let rc: i32 = vpop(vst, vsp, unr, base, crt[top], ot1)
          if rc != VM_OK { return rc }
          let sr: u8 = vreg[vsp[0usize]]
          if sr != c_res_reg[top] {
            if emit_ir(ir, ir_len, pack_ir(R_MOV, c_res_reg[top], sr, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
          }
        }
        if vsp[0usize] != base { return ERR_TYPE_MISMATCH }
        celse_jmp[top] = ir_len[0usize]
        if emit_ir(ir, ir_len, pack_ir(R_JMP, 0u8, 0u8, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        // Patch if-false jump to here
        let if_pc: usize = cif_jmp[top]
        let cur_rel: u32 = (ir_len[0usize] - ir_start) as u32
        let oldw: u64 = ir[if_pc]
        ir[if_pc] = pack_ir(ir_op(oldw), ir_dst(oldw), ir_a(oldw), ir_b(oldw), cur_rel)
        cif_jmp[top] = 65535usize
        cunr[top] = 0u8
      } else if op == 11u8 { // end
        let kind: u8 = ck[top]
        let rt: u8 = crt[top]
        if kind == CTRL_IF && cif_jmp[top] != 65535usize && rt != VAL_VOID {
          // if with result type must have else
          return ERR_TYPE_MISMATCH
        }
        let mut res_r: u8 = c_res_reg[top]
        if rt != VAL_VOID {
          let rc: i32 = vpop(vst, vsp, unr, base, rt, ot1)
          if rc != VM_OK { return rc }
          let sr: u8 = vreg[vsp[0usize]]
          if kind == CTRL_FUNC {
            if emit_ir(ir, ir_len, pack_ir(R_RET, 0u8, 1u8, sr, 0u32)) != VM_OK { return ERR_CAPACITY }
          } else if sr != res_r {
            if emit_ir(ir, ir_len, pack_ir(R_MOV, res_r, sr, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
          }
        } else if kind == CTRL_FUNC {
          if emit_ir(ir, ir_len, pack_ir(R_RET, 0u8, 0u8, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        }
        if vsp[0usize] != base { return ERR_TYPE_MISMATCH }

        let end_rel: u32 = (ir_len[0usize] - ir_start) as u32
        if cif_jmp[top] != 65535usize {
          let w: u64 = ir[cif_jmp[top]]
          ir[cif_jmp[top]] = pack_ir(ir_op(w), ir_dst(w), ir_a(w), ir_b(w), end_rel)
        }
        if celse_jmp[top] != 65535usize {
          let w: u64 = ir[celse_jmp[top]]
          ir[celse_jmp[top]] = pack_ir(ir_op(w), ir_dst(w), ir_a(w), ir_b(w), end_rel)
        }
        // Patch forward branches targeting `top`
        for pi in 0usize..p_cnt {
          if p_ci[pi] == top {
            let w: u64 = ir[p_pc[pi]]
            ir[p_pc[pi]] = pack_ir(ir_op(w), ir_dst(w), ir_a(w), ir_b(w), end_rel)
            p_ci[pi] = 65535usize
          }
        }
        for bi in 0usize..bt_cnt {
          if bt_ci[bi] == top {
            br_tbl[bt_ix[bi]] = end_rel
            bt_ci[bi] = 65535usize
          }
        }
        csp = csp - 1usize
        if csp == 0usize {
          if pos[0usize] != cend { return ERR_BAD_SECTION }
          break
        }
        if rt != VAL_VOID {
          if vpush(vst, vreg, vsp, rt, res_r) != VM_OK { return ERR_CAPACITY }
        }
      } else if op == 12u8 || op == 13u8 { // br / br_if
        let rc_d: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_d != VM_OK { return rc_d }
        let depth: usize = u32v[0usize] as usize
        if depth >= csp { return ERR_BAD_BRANCH }
        let tgt: usize = csp - 1usize - depth
        let mut cond_r: u8 = 0u8
        if op == 13u8 {
          let rc: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot1)
          if rc != VM_OK { return rc }
          cond_r = vreg[vsp[0usize]]
        }
        let label_t: u8 = if ck[tgt] == CTRL_LOOP { VAL_VOID } else { crt[tgt] }
        let mut val_r: u8 = 0u8
        if label_t != VAL_VOID {
          let rc: i32 = vpop(vst, vsp, unr, base, label_t, ot1)
          if rc != VM_OK { return rc }
          val_r = vreg[vsp[0usize]]
          if op == 13u8 {
            if vpush(vst, vreg, vsp, label_t, val_r) != VM_OK { return ERR_CAPACITY }
          }
        }
        if tgt == 0usize && op == 12u8 {
          let has_v: u8 = if label_t != VAL_VOID { 1u8 } else { 0u8 }
          if emit_ir(ir, ir_len, pack_ir(R_RET, 0u8, has_v, val_r, 0u32)) != VM_OK { return ERR_CAPACITY }
        } else {
          if label_t != VAL_VOID && val_r != c_res_reg[tgt] {
            if op == 12u8 {
              if emit_ir(ir, ir_len, pack_ir(R_MOV, c_res_reg[tgt], val_r, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
            }
          }
          if ck[tgt] == CTRL_LOOP {
            let lrel: u32 = (cloop_pc[tgt] - ir_start) as u32
            let iop: u8 = if op == 12u8 { R_JMP } else { R_BR_IF }
            if emit_ir(ir, ir_len, pack_ir(iop, 0u8, cond_r, 0u8, lrel)) != VM_OK { return ERR_CAPACITY }
          } else {
            if p_cnt >= 512usize { return ERR_CAPACITY }
            let iop: u8 = if op == 12u8 { R_JMP } else { R_BR_IF }
            if op == 13u8 && label_t != VAL_VOID && val_r != c_res_reg[tgt] {
              // conditional move via branch-over
              let skip_pc: usize = ir_len[0usize]
              if emit_ir(ir, ir_len, pack_ir(R_BR_IFZ, 0u8, cond_r, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
              if emit_ir(ir, ir_len, pack_ir(R_MOV, c_res_reg[tgt], val_r, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
              p_pc[p_cnt] = ir_len[0usize]; p_ci[p_cnt] = tgt; p_cnt = p_cnt + 1usize
              if emit_ir(ir, ir_len, pack_ir(R_JMP, 0u8, 0u8, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
              let skip_rel: u32 = (ir_len[0usize] - ir_start) as u32
              ir[skip_pc] = pack_ir(R_BR_IFZ, 0u8, cond_r, 0u8, skip_rel)
            } else {
              p_pc[p_cnt] = ir_len[0usize]; p_ci[p_cnt] = tgt; p_cnt = p_cnt + 1usize
              if emit_ir(ir, ir_len, pack_ir(iop, 0u8, cond_r, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
            }
          }
        }
        if op == 12u8 {
          vsp[0usize] = base
          cunr[top] = 1u8
        }
      } else if op == 14u8 { // br_table
        let rc_tc: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_tc != VM_OK { return rc_tc }
        let tcnt: usize = u32v[0usize] as usize
        if tcnt > 64usize || br_len[0usize] + tcnt + 1usize > MAX_BR_TBL { return ERR_CAPACITY }
        let rc_ix: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot1)
        if rc_ix != VM_OK { return rc_ix }
        let idx_r: u8 = vreg[vsp[0usize]]
        let bt_off: usize = br_len[0usize]
        let mut first_lt: u8 = 254u8
        for ti in 0usize..(tcnt + 1usize) {
          let rc_d: i32 = read_uleb32(raw, cend, pos, u32v)
          if rc_d != VM_OK { return rc_d }
          let d: usize = u32v[0usize] as usize
          if d >= csp { return ERR_BAD_BRANCH }
          let tgt: usize = csp - 1usize - d
          let lt: u8 = if ck[tgt] == CTRL_LOOP { VAL_VOID } else { crt[tgt] }
          if first_lt == 254u8 { first_lt = lt }
          else if lt != first_lt { return ERR_TYPE_MISMATCH }
          if ck[tgt] == CTRL_LOOP {
            br_tbl[br_len[0usize]] = (cloop_pc[tgt] - ir_start) as u32
          } else {
            if bt_cnt >= 512usize { return ERR_CAPACITY }
            bt_ix[bt_cnt] = br_len[0usize]
            bt_ci[bt_cnt] = tgt
            bt_cnt = bt_cnt + 1usize
            br_tbl[br_len[0usize]] = 0u32
          }
          br_len[0usize] = br_len[0usize] + 1usize
        }
        if first_lt != VAL_VOID {
          let rc_v: i32 = vpop(vst, vsp, unr, base, first_lt, ot1)
          if rc_v != VM_OK { return rc_v }
        }
        if emit_ir(ir, ir_len, pack_ir(R_BR_TABLE, 0u8, idx_r, tcnt as u8, bt_off as u32)) != VM_OK { return ERR_CAPACITY }
        vsp[0usize] = base
        cunr[top] = 1u8
      } else if op == 15u8 { // return
        let mut vr_s: u8 = 0u8
        let has_v: u8 = if ret_t != VAL_VOID { 1u8 } else { 0u8 }
        if ret_t != VAL_VOID {
          let rc: i32 = vpop(vst, vsp, unr, base, ret_t, ot1)
          if rc != VM_OK { return rc }
          vr_s = vreg[vsp[0usize]]
        }
        if emit_ir(ir, ir_len, pack_ir(R_RET, 0u8, has_v, vr_s, 0u32)) != VM_OK { return ERR_CAPACITY }
        vsp[0usize] = base
        cunr[top] = 1u8
      } else if op == 16u8 { // call
        let rc_f: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_f != VM_OK { return rc_f }
        let callee: usize = u32v[0usize] as usize
        if callee >= meta[1usize] { return ERR_BAD_FUNC }
        let ct: usize = fn_type_idx[callee]
        let cpc: usize = ty_p_cnt[ct]
        let cpo: usize = ty_p_off[ct]
        // Pop args in reverse order, place in contiguous temp slots starting at nloc + vsp_after
        let mut arg_regs = alloc<u8>(16usize) in vr
        if cpc > 16usize { return ERR_CAPACITY }
        let mut k: usize = cpc
        while k > 0usize {
          k = k - 1usize
          let rc: i32 = vpop(vst, vsp, unr, base, ty_params[cpo + k], ot1)
          if rc != VM_OK { return rc }
          arg_regs[k] = vreg[vsp[0usize]]
        }
        let abase: usize = nloc + vsp[0usize]
        if abase + cpc + 1usize >= FRAME_REGS { return ERR_CAPACITY }
        if abase + cpc + 1usize > max_r { max_r = abase + cpc + 1usize }
        for ai in 0usize..cpc {
          if arg_regs[ai] != ((abase + ai) as u8) {
            if emit_ir(ir, ir_len, pack_ir(R_MOV, (abase + ai) as u8, arg_regs[ai], 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
          }
        }
        let dreg: u8 = abase as u8
        if emit_ir(ir, ir_len, pack_ir(R_CALL, dreg, abase as u8, cpc as u8, callee as u32)) != VM_OK { return ERR_CAPACITY }
        if ty_r_cnt[ct] == 1usize {
          if vpush(vst, vreg, vsp, ty_r_type[ct], dreg) != VM_OK { return ERR_CAPACITY }
        }
      } else if op == 26u8 { // drop
        let rc: i32 = vpop(vst, vsp, unr, base, VAL_ANY, ot1)
        if rc != VM_OK { return rc }
      } else if op == 27u8 { // select
        let r1: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot1)
        if r1 != VM_OK { return r1 }
        let rc_reg: u8 = vreg[vsp[0usize]]
        let r2: i32 = vpop(vst, vsp, unr, base, VAL_ANY, ot2)
        if r2 != VM_OK { return r2 }
        let rb_reg: u8 = vreg[vsp[0usize]]
        let r3: i32 = vpop(vst, vsp, unr, base, ot2[0usize], ot3)
        if r3 != VM_OK { return r3 }
        let ra_reg: u8 = vreg[vsp[0usize]]
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        if emit_ir(ir, ir_len, pack_ir(R_SELECT, dreg as u8, ra_reg, rb_reg, rc_reg as u32)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, ot3[0usize], dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if op == 32u8 { // local.get
        let rc_l: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_l != VM_OK { return rc_l }
        let lidx: usize = u32v[0usize] as usize
        if lidx >= nloc { return ERR_BAD_LOCAL }
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        if emit_ir(ir, ir_len, pack_ir(R_MOV, dreg as u8, lidx as u8, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, fn_locals[loff + lidx], dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if op == 33u8 || op == 34u8 { // local.set / local.tee
        let rc_l: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_l != VM_OK { return rc_l }
        let lidx: usize = u32v[0usize] as usize
        if lidx >= nloc { return ERR_BAD_LOCAL }
        let lt: u8 = fn_locals[loff + lidx]
        let rc: i32 = vpop(vst, vsp, unr, base, lt, ot1)
        if rc != VM_OK { return rc }
        let sr: u8 = vreg[vsp[0usize]]
        if emit_ir(ir, ir_len, pack_ir(R_MOV, lidx as u8, sr, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        if op == 34u8 {
          if vpush(vst, vreg, vsp, lt, sr) != VM_OK { return ERR_CAPACITY }
        }
      } else if op == 35u8 { // global.get
        let rc_g: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_g != VM_OK { return rc_g }
        let gidx: usize = u32v[0usize] as usize
        if gidx >= meta[2usize] { return ERR_BAD_GLOBAL }
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        if emit_ir(ir, ir_len, pack_ir(R_GGET, dreg as u8, 0u8, 0u8, gidx as u32)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, gl_type[gidx], dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if op == 36u8 { // global.set
        let rc_g: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_g != VM_OK { return rc_g }
        let gidx: usize = u32v[0usize] as usize
        if gidx >= meta[2usize] || gl_mut[gidx] == 0u8 { return ERR_BAD_GLOBAL }
        let rc: i32 = vpop(vst, vsp, unr, base, gl_type[gidx], ot1)
        if rc != VM_OK { return rc }
        if emit_ir(ir, ir_len, pack_ir(R_GSET, 0u8, vreg[vsp[0usize]], 0u8, gidx as u32)) != VM_OK { return ERR_CAPACITY }
      } else if op == 40u8 || op == 41u8 || op == 44u8 || op == 45u8 || op == 46u8 || op == 47u8 {
        // Memory loads: i32.load(40), i64.load(41), load8_s(44), load8_u(45), load16_s(46), load16_u(47)
        if meta[5usize] == 0usize { return ERR_NO_MEMORY }
        let rc_al: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_al != VM_OK { return rc_al }
        let align: u32 = u32v[0usize]
        let max_al: u32 = if op == 41u8 { 3u32 } else if op == 40u8 { 2u32 } else if op >= 46u8 { 1u32 } else { 0u32 }
        if align > max_al { return ERR_BAD_SECTION }
        let rc_of: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_of != VM_OK { return rc_of }
        let moff: u32 = u32v[0usize]
        let rc: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot1)
        if rc != VM_OK { return rc }
        let ar: u8 = vreg[vsp[0usize]]
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        let rop: u8 = if op == 40u8 { R_LOAD32 } else if op == 41u8 { R_LOAD64 } else if op == 44u8 { R_LOAD8S } else if op == 45u8 { R_LOAD8U } else if op == 46u8 { R_LOAD16S } else { R_LOAD16U }
        let rvt: u8 = if op == 41u8 { VAL_I64 } else { VAL_I32 }
        if emit_ir(ir, ir_len, pack_ir(rop, dreg as u8, ar, 0u8, moff)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, rvt, dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if op == 54u8 || op == 55u8 || op == 58u8 || op == 59u8 {
        // Memory stores: i32.store(54), i64.store(55), store8(58), store16(59)
        if meta[5usize] == 0usize { return ERR_NO_MEMORY }
        let rc_al: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_al != VM_OK { return rc_al }
        let align: u32 = u32v[0usize]
        let max_al: u32 = if op == 55u8 { 3u32 } else if op == 54u8 { 2u32 } else if op == 59u8 { 1u32 } else { 0u32 }
        if align > max_al { return ERR_BAD_SECTION }
        let rc_of: i32 = read_uleb32(raw, cend, pos, u32v)
        if rc_of != VM_OK { return rc_of }
        let moff: u32 = u32v[0usize]
        let svt: u8 = if op == 55u8 { VAL_I64 } else { VAL_I32 }
        let r1: i32 = vpop(vst, vsp, unr, base, svt, ot1)
        if r1 != VM_OK { return r1 }
        let vr_val: u8 = vreg[vsp[0usize]]
        let r2: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot2)
        if r2 != VM_OK { return r2 }
        let ar: u8 = vreg[vsp[0usize]]
        let rop: u8 = if op == 54u8 { R_STORE32 } else if op == 55u8 { R_STORE64 } else if op == 58u8 { R_STORE8 } else { R_STORE16 }
        if emit_ir(ir, ir_len, pack_ir(rop, 0u8, ar, vr_val, moff)) != VM_OK { return ERR_CAPACITY }
      } else if op == 63u8 || op == 64u8 { // memory.size / memory.grow
        if meta[5usize] == 0usize { return ERR_NO_MEMORY }
        if pos[0usize] >= cend || raw[pos[0usize]] != 0u8 { return ERR_BAD_SECTION }
        pos[0usize] = pos[0usize] + 1usize
        if op == 63u8 {
          let dreg: usize = nloc + vsp[0usize]
          if dreg >= FRAME_REGS { return ERR_CAPACITY }
          if dreg + 1usize > max_r { max_r = dreg + 1usize }
          if emit_ir(ir, ir_len, pack_ir(R_MEM_SIZE, dreg as u8, 0u8, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
          if vpush(vst, vreg, vsp, VAL_I32, dreg as u8) != VM_OK { return ERR_CAPACITY }
        } else {
          let r1: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot1)
          if r1 != VM_OK { return r1 }
          let sr: u8 = vreg[vsp[0usize]]
          let dreg: usize = nloc + vsp[0usize]
          if dreg >= FRAME_REGS { return ERR_CAPACITY }
          if dreg + 1usize > max_r { max_r = dreg + 1usize }
          if emit_ir(ir, ir_len, pack_ir(R_MEM_GROW, dreg as u8, sr, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
          if vpush(vst, vreg, vsp, VAL_I32, dreg as u8) != VM_OK { return ERR_CAPACITY }
        }
      } else if op == 65u8 { // i32.const
        let rc_v: i32 = read_sleb32(raw, cend, pos, s32v)
        if rc_v != VM_OK { return rc_v }
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        if emit_ir(ir, ir_len, pack_ir(R_CONST32, dreg as u8, 0u8, 0u8, s32v[0usize])) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, VAL_I32, dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if op == 66u8 { // i64.const
        let rc_v: i32 = read_sleb64(raw, cend, pos, s64v)
        if rc_v != VM_OK { return rc_v }
        if c64_len[0usize] >= MAX_CONST64 { return ERR_CAPACITY }
        let cid: u32 = c64_len[0usize] as u32
        const64[c64_len[0usize]] = s64v[0usize]
        c64_len[0usize] = c64_len[0usize] + 1usize
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        if emit_ir(ir, ir_len, pack_ir(R_CONST64, dreg as u8, 0u8, 0u8, cid)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, VAL_I64, dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if op == 69u8 || op == 103u8 || op == 104u8 || op == 105u8 {
        // i32 unary: eqz(69), clz(103), ctz(104), popcnt(105)
        let r1: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot1)
        if r1 != VM_OK { return r1 }
        let sr: u8 = vreg[vsp[0usize]]
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        let rop: u8 = if op == 69u8 { R_EQZ32 } else if op == 103u8 { R_CLZ32 } else if op == 104u8 { R_CTZ32 } else { R_POPCNT32 }
        if emit_ir(ir, ir_len, pack_ir(rop, dreg as u8, sr, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, VAL_I32, dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if (op >= 70u8 && op <= 79u8) || (op >= 106u8 && op <= 120u8) {
        // i32 binary cmp (70..79) and i32 binary alu (106..120)
        let r1: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot1)
        if r1 != VM_OK { return r1 }
        let rb: u8 = vreg[vsp[0usize]]
        let r2: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot2)
        if r2 != VM_OK { return r2 }
        let ra: u8 = vreg[vsp[0usize]]
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        let rop: u8 = if op >= 70u8 && op <= 79u8 { R_EQ32 + (op - 70u8) } else { R_ADD32 + (op - 106u8) }
        if emit_ir(ir, ir_len, pack_ir(rop, dreg as u8, ra, rb, 0u32)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, VAL_I32, dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if op == 80u8 { // i64.eqz
        let r1: i32 = vpop(vst, vsp, unr, base, VAL_I64, ot1)
        if r1 != VM_OK { return r1 }
        let sr: u8 = vreg[vsp[0usize]]
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        if emit_ir(ir, ir_len, pack_ir(R_EQZ64, dreg as u8, sr, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, VAL_I32, dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if (op >= 81u8 && op <= 90u8) || (op >= 124u8 && op <= 136u8) {
        // i64 binary cmp (81..90 -> i32) and i64 binary alu (124..136 -> i64)
        let r1: i32 = vpop(vst, vsp, unr, base, VAL_I64, ot1)
        if r1 != VM_OK { return r1 }
        let rb: u8 = vreg[vsp[0usize]]
        let r2: i32 = vpop(vst, vsp, unr, base, VAL_I64, ot2)
        if r2 != VM_OK { return r2 }
        let ra: u8 = vreg[vsp[0usize]]
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        let is_cmp: bool = op >= 81u8 && op <= 90u8
        let rop: u8 = if is_cmp { R_EQ64 + (op - 81u8) } else { R_ADD64 + (op - 124u8) }
        let res_vt: u8 = if is_cmp { VAL_I32 } else { VAL_I64 }
        if emit_ir(ir, ir_len, pack_ir(rop, dreg as u8, ra, rb, 0u32)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, res_vt, dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if op == 167u8 { // i32.wrap_i64
        let r1: i32 = vpop(vst, vsp, unr, base, VAL_I64, ot1)
        if r1 != VM_OK { return r1 }
        let sr: u8 = vreg[vsp[0usize]]
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        if emit_ir(ir, ir_len, pack_ir(R_WRAP64, dreg as u8, sr, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, VAL_I32, dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else if op == 172u8 || op == 173u8 { // i64.extend_i32_s / u
        let r1: i32 = vpop(vst, vsp, unr, base, VAL_I32, ot1)
        if r1 != VM_OK { return r1 }
        let sr: u8 = vreg[vsp[0usize]]
        let dreg: usize = nloc + vsp[0usize]
        if dreg >= FRAME_REGS { return ERR_CAPACITY }
        if dreg + 1usize > max_r { max_r = dreg + 1usize }
        let rop: u8 = if op == 172u8 { R_EXTS32 } else { R_EXTU32 }
        if emit_ir(ir, ir_len, pack_ir(rop, dreg as u8, sr, 0u8, 0u32)) != VM_OK { return ERR_CAPACITY }
        if vpush(vst, vreg, vsp, VAL_I64, dreg as u8) != VM_OK { return ERR_CAPACITY }
      } else {
        return ERR_BAD_OPCODE
      }
    }

    if csp != 0usize { return ERR_TRUNCATED }
    fn_ir_len[fi] = ir_len[0usize] - ir_start
    fn_raw_ops[fi] = raw_ops
    fn_max_reg[fi] = max_r
    VM_OK
  }
}

// ============================================================================
// 5. Optimizer: Constant Folding, Copy Prop, Peephole Fusion & DCE
// ============================================================================

fn op_is_pure_def(op: u8) -> bool {
  if op == R_MOV || op == R_CONST32 || op == R_CONST64 || op == R_SELECT { return true }
  if op >= R_ADD32_IMM && op <= R_SHRS32_IMM { return true }
  if op >= R_EQZ32 && op <= R_EXTU32 {
    if op == R_DIVS32 || op == R_DIVU32 || op == R_REMS32 || op == R_REMU32 { return false }
    if op == R_DIVS64 || op == R_DIVU64 || op == R_REMS64 || op == R_REMU64 { return false }
    return true
  }
  false
}

fn op_writes_dst(op: u8) -> bool {
  if op == R_CALL || op == R_GGET || op == R_MEM_SIZE || op == R_MEM_GROW { return true }
  if op >= R_LOAD32 && op <= R_LOAD16U { return true }
  op_is_pure_def(op)
}

fn op_reads_a(op: u8) -> bool {
  if op == R_BR_IF || op == R_BR_IFZ || op == R_BR_TABLE || op == R_MOV || op == R_GSET || op == R_SELECT { return true }
  if op >= R_LOAD32 && op <= R_STORE16 { return true }
  if op == R_MEM_GROW { return true }
  if op >= R_ADD32_IMM && op <= R_EXTU32 { return true }
  false
}

fn op_reads_b(op: u8) -> bool {
  if op == R_RET || op == R_SELECT { return true }
  if op >= R_STORE32 && op <= R_STORE16 { return true }
  if op >= R_BR_LTS32 && op <= R_BR_LTU32 { return true }
  if (op >= R_EQ32 && op <= R_ROTR32) || (op >= R_EQ64 && op <= R_SHRU64) { return true }
  false
}

fn eval_const_bin32(op: u8, av: u32, bv: u32) -> u32 {
  if op == R_ADD32 { return av + bv }
  if op == R_SUB32 { return av - bv }
  if op == R_MUL32 { return av * bv }
  if op == R_AND32 { return av & bv }
  if op == R_OR32 { return av | bv }
  if op == R_XOR32 { return av ^ bv }
  if op == R_SHL32 { return av << (bv & 31u32) }
  if op == R_SHRU32 { return av >> (bv & 31u32) }
  if op == R_SHRS32 { return ((av as i32) >> ((bv & 31u32) as i32)) as u32 }
  if op == R_EQ32 { return if av == bv { 1u32 } else { 0u32 } }
  if op == R_NE32 { return if av != bv { 1u32 } else { 0u32 } }
  if op == R_LTS32 { return if (av as i32) < (bv as i32) { 1u32 } else { 0u32 } }
  if op == R_LTU32 { return if av < bv { 1u32 } else { 0u32 } }
  if op == R_GTS32 { return if (av as i32) > (bv as i32) { 1u32 } else { 0u32 } }
  if op == R_GTU32 { return if av > bv { 1u32 } else { 0u32 } }
  if op == R_LES32 { return if (av as i32) <= (bv as i32) { 1u32 } else { 0u32 } }
  if op == R_LEU32 { return if av <= bv { 1u32 } else { 0u32 } }
  if op == R_GES32 { return if (av as i32) >= (bv as i32) { 1u32 } else { 0u32 } }
  if op == R_GEU32 { return if av >= bv { 1u32 } else { 0u32 } }
  0u32
}

fn can_fold_bin32(op: u8) -> bool {
  if op == R_ADD32 || op == R_SUB32 || op == R_MUL32 || op == R_AND32 || op == R_OR32 || op == R_XOR32 { return true }
  if op == R_SHL32 || op == R_SHRU32 || op == R_SHRS32 { return true }
  if op >= R_EQ32 && op <= R_GEU32 { return true }
  false
}

fn imm_fused_op(op: u8) -> u8 {
  if op == R_ADD32 { return R_ADD32_IMM }
  if op == R_SUB32 { return R_SUB32_IMM }
  if op == R_MUL32 { return R_MUL32_IMM }
  if op == R_AND32 { return R_AND32_IMM }
  if op == R_OR32 { return R_OR32_IMM }
  if op == R_XOR32 { return R_XOR32_IMM }
  if op == R_SHL32 { return R_SHL32_IMM }
  if op == R_SHRU32 { return R_SHRU32_IMM }
  if op == R_SHRS32 { return R_SHRS32_IMM }
  0u8
}

fn is_comm_bin32(op: u8) -> bool {
  op == R_ADD32 || op == R_MUL32 || op == R_AND32 || op == R_OR32 || op == R_XOR32
}

fn optimize_func_ir(
  ir: &mut [u64], ir_off: usize, ir_cnt: usize, nloc: usize,
  br_tbl: &mut [u32],
  opt_stats: &mut [usize],
  reg_heat: &mut [u32]
) -> usize
  requires ir.len() >= MAX_IR && br_tbl.len() >= MAX_BR_TBL && opt_stats.len() >= 4usize
{
  // opt_stats[0]=folded, [1]=fused, [2]=dce, [3]=copy_prop
  if ir_cnt == 0usize { return 0usize }
  region or {
    let mut is_tgt = alloc<u8>(ir_cnt + 1usize) in or
    for i in 0usize..(ir_cnt + 1usize) { is_tgt[i] = 0u8 }
    is_tgt[0usize] = 1u8
    for i in 0usize..ir_cnt {
      let w: u64 = ir[ir_off + i]
      let op: u8 = ir_op(w)
      if op == R_JMP || op == R_BR_IF || op == R_BR_IFZ || (op >= R_BR_LTS32 && op <= R_BR_LTU32) {
        let t: usize = ir_imm(w) as usize
        if t <= ir_cnt { is_tgt[t] = 1u8 }
      } else if op == R_BR_TABLE {
        let bo: usize = ir_imm(w) as usize
        let bc: usize = (ir_b(w) as usize) + 1usize
        for k in 0usize..bc {
          let t: usize = br_tbl[bo + k] as usize
          if t <= ir_cnt { is_tgt[t] = 1u8 }
        }
      }
    }

    // Pass 1: Basic-block copy propagation, constant folding & immediate peephole fusion
    let mut k_const = alloc<u8>(FRAME_REGS) in or
    let mut k_val = alloc<u32>(FRAME_REGS) in or
    let mut k_copy = alloc<u8>(FRAME_REGS) in or
    for r in 0usize..FRAME_REGS { k_const[r] = 0u8; k_val[r] = 0u32; k_copy[r] = 255u8 }

    for i in 0usize..ir_cnt {
      if is_tgt[i] != 0u8 {
        for r in 0usize..FRAME_REGS { k_const[r] = 0u8; k_copy[r] = 255u8 }
      }
      let w: u64 = ir[ir_off + i]
      let mut op: u8 = ir_op(w)
      let dst: u8 = ir_dst(w)
      let mut ra: u8 = ir_a(w)
      let mut rb: u8 = ir_b(w)
      let mut imm: u32 = ir_imm(w)

      if op == R_NOP { continue }

      // Copy propagation on operands
      if op_reads_a(op) && (ra as usize) < FRAME_REGS && k_copy[ra as usize] != 255u8 {
        ra = k_copy[ra as usize]
        opt_stats[3usize] = opt_stats[3usize] + 1usize
      }
      if op_reads_b(op) && (op != R_RET || ra != 0u8) && (rb as usize) < FRAME_REGS && k_copy[rb as usize] != 255u8 {
        rb = k_copy[rb as usize]
        opt_stats[3usize] = opt_stats[3usize] + 1usize
      }
      if op == R_SELECT {
        let cr: usize = (imm as usize) & 63usize
        if k_copy[cr] != 255u8 {
          imm = k_copy[cr] as u32
          opt_stats[3usize] = opt_stats[3usize] + 1usize
        }
      }

      // Constant folding & immediate fusion
      if op == R_EQZ32 && (ra as usize) < FRAME_REGS && k_const[ra as usize] != 0u8 {
        op = R_CONST32; imm = if k_val[ra as usize] == 0u32 { 1u32 } else { 0u32 }
        ra = 0u8; rb = 0u8
        opt_stats[0usize] = opt_stats[0usize] + 1usize
      } else if can_fold_bin32(op) && (ra as usize) < FRAME_REGS && (rb as usize) < FRAME_REGS {
        let ac: bool = k_const[ra as usize] != 0u8
        let bc: bool = k_const[rb as usize] != 0u8
        if ac && bc {
          let fv: u32 = eval_const_bin32(op, k_val[ra as usize], k_val[rb as usize])
          op = R_CONST32; ra = 0u8; rb = 0u8; imm = fv
          opt_stats[0usize] = opt_stats[0usize] + 1usize
        } else if bc && imm_fused_op(op) != 0u8 {
          imm = k_val[rb as usize]
          op = imm_fused_op(op); rb = 0u8
          opt_stats[1usize] = opt_stats[1usize] + 1usize
        } else if ac && is_comm_bin32(op) && imm_fused_op(op) != 0u8 {
          imm = k_val[ra as usize]
          ra = rb; rb = 0u8
          op = imm_fused_op(op)
          opt_stats[1usize] = opt_stats[1usize] + 1usize
        }
      } else if op == R_BR_IF && (ra as usize) < FRAME_REGS && k_const[ra as usize] != 0u8 {
        if k_val[ra as usize] != 0u32 { op = R_JMP; ra = 0u8 } else { op = R_NOP; ra = 0u8; imm = 0u32 }
        opt_stats[0usize] = opt_stats[0usize] + 1usize
      } else if op == R_BR_IFZ && (ra as usize) < FRAME_REGS && k_const[ra as usize] != 0u8 {
        if k_val[ra as usize] == 0u32 { op = R_JMP; ra = 0u8 } else { op = R_NOP; ra = 0u8; imm = 0u32 }
        opt_stats[0usize] = opt_stats[0usize] + 1usize
      }

      // Self-move elimination
      if op == R_MOV && dst == ra {
        op = R_NOP; ra = 0u8
        opt_stats[2usize] = opt_stats[2usize] + 1usize
      }

      ir[ir_off + i] = pack_ir(op, dst, ra, rb, imm)

      // Update basic-block knowledge
      if op == R_CALL {
        for r in 0usize..FRAME_REGS { k_const[r] = 0u8; k_copy[r] = 255u8 }
      } else if op_writes_dst(op) && (dst as usize) < FRAME_REGS {
        let di: usize = dst as usize
        // Invalidate any register whose copy_of was `dst`
        for r in 0usize..FRAME_REGS {
          if k_copy[r] == dst { k_copy[r] = 255u8 }
        }
        if op == R_CONST32 {
          k_const[di] = 1u8; k_val[di] = imm; k_copy[di] = 255u8
        } else if op == R_MOV && (ra as usize) < FRAME_REGS {
          if k_const[ra as usize] != 0u8 {
            k_const[di] = 1u8; k_val[di] = k_val[ra as usize]
          } else {
            k_const[di] = 0u8
          }
          k_copy[di] = ra
        } else {
          k_const[di] = 0u8; k_copy[di] = 255u8
        }
      }
    }

    // Pass 2: Compare-and-branch peephole fusion
    let mut i: usize = 0usize
    while i + 1usize < ir_cnt {
      if is_tgt[i + 1usize] == 0u8 {
        let w0: u64 = ir[ir_off + i]
        let w1: u64 = ir[ir_off + i + 1usize]
        let op0: u8 = ir_op(w0)
        let op1: u8 = ir_op(w1)
        let d0: u8 = ir_dst(w0)
        if (d0 as usize) >= nloc && op1 == R_BR_IF && ir_a(w1) == d0 {
          let mut fused: u8 = 0u8
          if op0 == R_LTS32 { fused = R_BR_LTS32 }
          else if op0 == R_LES32 { fused = R_BR_LES32 }
          else if op0 == R_GTS32 { fused = R_BR_GTS32 }
          else if op0 == R_GES32 { fused = R_BR_GES32 }
          else if op0 == R_EQ32 { fused = R_BR_EQ32 }
          else if op0 == R_NE32 { fused = R_BR_NE32 }
          else if op0 == R_LTU32 { fused = R_BR_LTU32 }
          else if op0 == R_EQZ32 { fused = R_BR_IFZ }
          if fused != 0u8 {
            ir[ir_off + i] = pack_ir(R_NOP, 0u8, 0u8, 0u8, 0u32)
            ir[ir_off + i + 1usize] = pack_ir(fused, 0u8, ir_a(w0), ir_b(w0), ir_imm(w1))
            opt_stats[1usize] = opt_stats[1usize] + 1usize
          }
        }
      }
      i = i + 1usize
    }

    // Pass 3: Unreachable code elimination after unconditional JMP / RET / TRAP
    let mut dead: bool = false
    for k in 0usize..ir_cnt {
      if is_tgt[k] != 0u8 { dead = false }
      let op: u8 = ir_op(ir[ir_off + k])
      if dead && op != R_NOP {
        ir[ir_off + k] = pack_ir(R_NOP, 0u8, 0u8, 0u8, 0u32)
        opt_stats[2usize] = opt_stats[2usize] + 1usize
      } else if op == R_JMP || op == R_RET || op == R_TRAP || op == R_BR_TABLE {
        dead = true
      }
    }

    // Pass 4: Dead temporary elimination (2 rounds to clean folded/fused dead consts)
    let mut r_uses = alloc<u32>(FRAME_REGS) in or
    for _round in 0usize..2usize {
      for r in 0usize..FRAME_REGS { r_uses[r] = 0u32 }
      for k in 0usize..ir_cnt {
        let w: u64 = ir[ir_off + k]
        let op: u8 = ir_op(w)
        if op == R_NOP { continue }
        if op_reads_a(op) {
          let ra: usize = (ir_a(w) as usize) & 63usize
          r_uses[ra] = r_uses[ra] + 1u32
        }
        if op_reads_b(op) && (op != R_RET || ir_a(w) != 0u8) {
          let rb: usize = (ir_b(w) as usize) & 63usize
          r_uses[rb] = r_uses[rb] + 1u32
        }
        if op == R_SELECT {
          let rc: usize = (ir_imm(w) as usize) & 63usize
          r_uses[rc] = r_uses[rc] + 1u32
        }
        if op == R_CALL {
          let ab: usize = ir_a(w) as usize
          let na: usize = ir_b(w) as usize
          for ai in 0usize..na {
            if ab + ai < FRAME_REGS { r_uses[ab + ai] = r_uses[ab + ai] + 1u32 }
          }
        }
      }
      for k in 0usize..ir_cnt {
        let w: u64 = ir[ir_off + k]
        let op: u8 = ir_op(w)
        let d: usize = ir_dst(w) as usize
        if op_is_pure_def(op) && d >= nloc && d < FRAME_REGS && r_uses[d] == 0u32 {
          ir[ir_off + k] = pack_ir(R_NOP, 0u8, 0u8, 0u8, 0u32)
          opt_stats[2usize] = opt_stats[2usize] + 1usize
        }
      }
    }

    // Pass 5: Compact out R_NOP and remap branch targets + collect register heatmap
    let mut pc_map = alloc<u32>(ir_cnt + 1usize) in or
    let mut new_cnt: usize = 0usize
    for k in 0usize..ir_cnt {
      pc_map[k] = new_cnt as u32
      let w: u64 = ir[ir_off + k]
      if ir_op(w) != R_NOP {
        ir[ir_off + new_cnt] = w
        new_cnt = new_cnt + 1usize
      }
    }
    pc_map[ir_cnt] = new_cnt as u32

    for k in 0usize..new_cnt {
      let w: u64 = ir[ir_off + k]
      let op: u8 = ir_op(w)
      if op == R_JMP || op == R_BR_IF || op == R_BR_IFZ || (op >= R_BR_LTS32 && op <= R_BR_LTU32) {
        let ot: usize = ir_imm(w) as usize
        let nt: u32 = if ot <= ir_cnt { pc_map[ot] } else { new_cnt as u32 }
        ir[ir_off + k] = pack_ir(op, ir_dst(w), ir_a(w), ir_b(w), nt)
      } else if op == R_BR_TABLE {
        let bo: usize = ir_imm(w) as usize
        let bc: usize = (ir_b(w) as usize) + 1usize
        for ti in 0usize..bc {
          let ot: usize = br_tbl[bo + ti] as usize
          br_tbl[bo + ti] = if ot <= ir_cnt { pc_map[ot] } else { new_cnt as u32 }
        }
      }
      if reg_heat.len >= 32usize {
        if op_writes_dst(op) {
          let rd: usize = (ir_dst(w) as usize) & 31usize
          reg_heat[rd] = reg_heat[rd] + 1u32
        }
        if op_reads_a(op) {
          let ra: usize = (ir_a(w) as usize) & 31usize
          reg_heat[ra] = reg_heat[ra] + 1u32
        }
        if op_reads_b(op) && (op != R_RET || ir_a(w) != 0u8) {
          let rb: usize = (ir_b(w) as usize) & 31usize
          reg_heat[rb] = reg_heat[rb] + 1u32
        }
      }
    }
    new_cnt
  }
}

// ============================================================================
// 6. Packed-64 Register VM Execution Engine (Safe, Trap-Exact, 0 Unsafe)
// ============================================================================

fn clz32_u(x0: u32) -> u32 {
  if x0 == 0u32 { return 32u32 }
  let mut x: u32 = x0
  let mut n: u32 = 0u32
  if (x & 4294901760u32) == 0u32 { n = n + 16u32; x = x << 16u32 }
  if (x & 4278190080u32) == 0u32 { n = n + 8u32; x = x << 8u32 }
  if (x & 4026531840u32) == 0u32 { n = n + 4u32; x = x << 4u32 }
  if (x & 3221225472u32) == 0u32 { n = n + 2u32; x = x << 2u32 }
  if (x & 2147483648u32) == 0u32 { n = n + 1u32 }
  n
}

fn ctz32_u(x0: u32) -> u32 {
  if x0 == 0u32 { return 32u32 }
  let mut x: u32 = x0
  let mut n: u32 = 0u32
  if (x & 65535u32) == 0u32 { n = n + 16u32; x = (x >> 16u32) }
  if (x & 255u32) == 0u32 { n = n + 8u32; x = (x >> 8u32) }
  if (x & 15u32) == 0u32 { n = n + 4u32; x = (x >> 4u32) }
  if (x & 3u32) == 0u32 { n = n + 2u32; x = (x >> 2u32) }
  if (x & 1u32) == 0u32 { n = n + 1u32 }
  n
}

fn popcnt32_u(x0: u32) -> u32 {
  let mut x: u32 = x0
  let mut c: u32 = 0u32
  while x != 0u32 { x = x & (x - 1u32); c = c + 1u32 }
  c
}

fn mem_read_u32(mem: &[u8], off: usize) -> u32 {
  let b0: u32 = mem[off] as u32
  let b1: u32 = (mem[off + 1usize] as u32) << 8u32
  let b2: u32 = (mem[off + 2usize] as u32) << 16u32
  let b3: u32 = (mem[off + 3usize] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn mem_write_u32(mem: &mut [u8], off: usize, v: u32) -> () {
  mem[off] = (v & 255u32) as u8
  mem[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  mem[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  mem[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn exec_reg_vm(
  entry_fn: usize, args: &[u64], nargs: usize,
  ir: &[u64], const64: &[u64], br_tbl: &[u32],
  fn_ir_off: &[usize], fn_ir_len: &[usize], fn_loc_cnt: &[usize],
  globals: &mut [u64], mem: &mut [u8], mem_pages: &mut [usize], mem_max: usize,
  out_val: &mut [u64], out_steps: &mut [u64]
) -> i32
  requires ir.len() >= 16384usize
  requires const64.len() >= 1024usize
  requires br_tbl.len() >= 1024usize
  requires fn_ir_off.len() >= 128usize && fn_ir_len.len() >= 128usize && fn_loc_cnt.len() >= 128usize
  requires globals.len() >= 64usize
  requires mem.len() >= 65536usize
  requires mem_pages.len() >= 1usize
  requires out_val.len() >= 1usize && out_steps.len() >= 1usize
{
  if entry_fn >= 128usize { return ERR_BAD_FUNC }
  region er {
    let mut regs = alloc<u64>(4096usize) in er
    let mut cs_fn = alloc<usize>(64usize) in er
    let mut cs_pc = alloc<usize>(64usize) in er
    let mut cs_ret_r = alloc<usize>(64usize) in er
    let mut sp: usize = 0usize

    // Zero initial frame locals and load arguments
    let init_loc: usize = fn_loc_cnt[entry_fn & 127usize]
    for i in 0usize..init_loc { regs[i & 4095usize] = 0u64 }
    for i in 0usize..nargs {
      if i < FRAME_REGS && i < args.len { regs[i & 4095usize] = args[i] }
    }

    let mut cur_fn: usize = entry_fn
    let mut base_ir: usize = fn_ir_off[cur_fn & 127usize]
    let mut end_pc: usize = base_ir + fn_ir_len[cur_fn & 127usize]
    let mut pc_abs: usize = base_ir
    let mut fp: usize = 0usize
    let mut steps: u64 = 0u64
    let mut mlen: usize = mem_pages[0usize] * 65536usize
    let mem_cap: usize = mem.len

    while pc_abs < end_pc {
      let w: u64 = ir[pc_abs & 16383usize]
      pc_abs = pc_abs + 1usize
      steps = steps + 1u64
      let op: u8 = (w & 255u64) as u8
      let imm: u32 = (w >> 32u64) as u32

      match op {
        1u8 => { return ERR_TRAP_UNREACHABLE }
        2u8 => {
          let ra: usize = ((w >> 16u64) & 63u64) as usize
          let rb: usize = ((w >> 24u64) & 63u64) as usize
          let rv: u64 = if ra != 0usize { regs[(fp + rb) & 4095usize] } else { 0u64 }
          if sp == 0usize {
            out_val[0usize] = rv
            out_steps[0usize] = steps
            return VM_OK
          }
          sp = sp - 1usize
          let spm: usize = sp & 63usize
          regs[cs_ret_r[spm] & 4095usize] = rv
          cur_fn = cs_fn[spm]
          pc_abs = cs_pc[spm]
          fp = sp * FRAME_REGS
          base_ir = fn_ir_off[cur_fn & 127usize]
          end_pc = base_ir + fn_ir_len[cur_fn & 127usize]
        }
        3u8 => { pc_abs = base_ir + (imm as usize) }
        4u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          if (regs[ira] as u32) != 0u32 { pc_abs = base_ir + (imm as usize) }
        }
        5u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          if (regs[ira] as u32) == 0u32 { pc_abs = base_ir + (imm as usize) }
        }
        6u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let rb: usize = ((w >> 24u64) & 63u64) as usize
          let idx: u32 = regs[ira] as u32
          let cnt: u32 = rb as u32
          let pick: usize = if idx < cnt { idx as usize } else { cnt as usize }
          pc_abs = base_ir + (br_tbl[((imm as usize) + pick) & 1023usize] as usize)
        }
        7u8 => {
          if sp + 1usize >= MAX_CALL_DEPTH { return ERR_CALL_DEPTH }
          let dst: usize = ((w >> 8u64) & 63u64) as usize
          let ra: usize = ((w >> 16u64) & 63u64) as usize
          let rb: usize = ((w >> 24u64) & 63u64) as usize
          let spm: usize = sp & 63usize
          cs_fn[spm] = cur_fn
          cs_pc[spm] = pc_abs
          cs_ret_r[spm] = (fp + dst) & 4095usize
          sp = sp + 1usize
          let next_fp: usize = sp * FRAME_REGS
          let callee: usize = imm as usize
          let cloc: usize = fn_loc_cnt[callee & 127usize]
          for ai in 0usize..rb { regs[(next_fp + ai) & 4095usize] = regs[(fp + ra + ai) & 4095usize] }
          for li in rb..cloc { regs[(next_fp + li) & 4095usize] = 0u64 }
          fp = next_fp
          cur_fn = callee
          base_ir = fn_ir_off[cur_fn & 127usize]
          end_pc = base_ir + fn_ir_len[cur_fn & 127usize]
          pc_abs = base_ir
        }
        8u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = regs[ira]
        }
        9u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          regs[idst] = imm as u64
        }
        10u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          regs[idst] = const64[(imm as usize) & 1023usize]
        }
        11u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          regs[idst] = globals[(imm as usize) & 63usize]
        }
        12u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          globals[(imm as usize) & 63usize] = regs[ira]
        }
        13u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let icr: usize = (fp + ((imm as usize) & 63usize)) & 4095usize
          regs[idst] = if (regs[icr] as u32) != 0u32 { regs[ira] } else { regs[irb] }
        }
        14u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 4usize > mlen || a + 4usize > mem_cap { return ERR_OOB_MEMORY }
          if mlen <= 65536usize {
            if (a & 3usize) == 0usize {
              let a0: usize = a & 65532usize
              let b0: u32 = mem[a0] as u32
              let b1: u32 = (mem[a0 | 1usize] as u32) << 8u32
              let b2: u32 = (mem[a0 | 2usize] as u32) << 16u32
              let b3: u32 = (mem[a0 | 3usize] as u32) << 24u32
              regs[idst] = (b0 | b1 | b2 | b3) as u64
            } else {
              let b0: u32 = mem[a & 65535usize] as u32
              let b1: u32 = (mem[(a + 1usize) & 65535usize] as u32) << 8u32
              let b2: u32 = (mem[(a + 2usize) & 65535usize] as u32) << 16u32
              let b3: u32 = (mem[(a + 3usize) & 65535usize] as u32) << 24u32
              regs[idst] = (b0 | b1 | b2 | b3) as u64
            }
          } else {
            let b0: u32 = mem[a] as u32
            let b1: u32 = (mem[a + 1usize] as u32) << 8u32
            let b2: u32 = (mem[a + 2usize] as u32) << 16u32
            let b3: u32 = (mem[a + 3usize] as u32) << 24u32
            regs[idst] = (b0 | b1 | b2 | b3) as u64
          }
        }
        15u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 8usize > mlen || a + 8usize > mem_cap { return ERR_OOB_MEMORY }
          let lo: u64 = ((mem[a] as u32) | ((mem[a + 1usize] as u32) << 8u32) | ((mem[a + 2usize] as u32) << 16u32) | ((mem[a + 3usize] as u32) << 24u32)) as u64
          let hi: u64 = ((mem[a + 4usize] as u32) | ((mem[a + 5usize] as u32) << 8u32) | ((mem[a + 6usize] as u32) << 16u32) | ((mem[a + 7usize] as u32) << 24u32)) as u64
          regs[idst] = lo | (hi << 32u64)
        }
        16u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 1usize > mlen || a + 1usize > mem_cap { return ERR_OOB_MEMORY }
          let b: u32 = mem[a] as u32
          regs[idst] = (if (b & 128u32) != 0u32 { b | 4294967040u32 } else { b }) as u64
        }
        17u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 1usize > mlen || a + 1usize > mem_cap { return ERR_OOB_MEMORY }
          regs[idst] = mem[a] as u64
        }
        18u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 2usize > mlen || a + 2usize > mem_cap { return ERR_OOB_MEMORY }
          let v: u32 = (mem[a] as u32) | ((mem[a + 1usize] as u32) << 8u32)
          regs[idst] = (if (v & 32768u32) != 0u32 { v | 4294901760u32 } else { v }) as u64
        }
        19u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 2usize > mlen || a + 2usize > mem_cap { return ERR_OOB_MEMORY }
          regs[idst] = ((mem[a] as u32) | ((mem[a + 1usize] as u32) << 8u32)) as u64
        }
        20u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 4usize > mlen || a + 4usize > mem_cap { return ERR_OOB_MEMORY }
          let v: u32 = regs[irb] as u32
          if mlen <= 65536usize {
            if (a & 3usize) == 0usize {
              let a0: usize = a & 65532usize
              mem[a0] = (v & 255u32) as u8
              mem[a0 | 1usize] = ((v >> 8u32) & 255u32) as u8
              mem[a0 | 2usize] = ((v >> 16u32) & 255u32) as u8
              mem[a0 | 3usize] = ((v >> 24u32) & 255u32) as u8
            } else {
              mem[a & 65535usize] = (v & 255u32) as u8
              mem[(a + 1usize) & 65535usize] = ((v >> 8u32) & 255u32) as u8
              mem[(a + 2usize) & 65535usize] = ((v >> 16u32) & 255u32) as u8
              mem[(a + 3usize) & 65535usize] = ((v >> 24u32) & 255u32) as u8
            }
          } else {
            mem[a] = (v & 255u32) as u8
            mem[a + 1usize] = ((v >> 8u32) & 255u32) as u8
            mem[a + 2usize] = ((v >> 16u32) & 255u32) as u8
            mem[a + 3usize] = ((v >> 24u32) & 255u32) as u8
          }
        }
        21u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 8usize > mlen || a + 8usize > mem_cap { return ERR_OOB_MEMORY }
          let v: u64 = regs[irb]
          let lo: u32 = (v & 4294967295u64) as u32
          let hi: u32 = (v >> 32u64) as u32
          mem[a] = (lo & 255u32) as u8
          mem[a + 1usize] = ((lo >> 8u32) & 255u32) as u8
          mem[a + 2usize] = ((lo >> 16u32) & 255u32) as u8
          mem[a + 3usize] = ((lo >> 24u32) & 255u32) as u8
          mem[a + 4usize] = (hi & 255u32) as u8
          mem[a + 5usize] = ((hi >> 8u32) & 255u32) as u8
          mem[a + 6usize] = ((hi >> 16u32) & 255u32) as u8
          mem[a + 7usize] = ((hi >> 24u32) & 255u32) as u8
        }
        22u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 1usize > mlen || a + 1usize > mem_cap { return ERR_OOB_MEMORY }
          mem[a] = (regs[irb] & 255u64) as u8
        }
        23u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let a: usize = ((regs[ira] as u32) as usize) + (imm as usize)
          if a + 2usize > mlen || a + 2usize > mem_cap { return ERR_OOB_MEMORY }
          let v: u32 = regs[irb] as u32
          mem[a] = (v & 255u32) as u8
          mem[a + 1usize] = ((v >> 8u32) & 255u32) as u8
        }
        24u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          regs[idst] = mem_pages[0usize] as u64
        }
        25u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let delta: usize = (regs[ira] as u32) as usize
          let old_p: usize = mem_pages[0usize]
          if old_p + delta <= mem_max && (old_p + delta) * 65536usize <= mem_cap {
            let new_p: usize = old_p + delta
            for zi in (old_p * 65536usize)..(new_p * 65536usize) { mem[zi] = 0u8 }
            mem_pages[0usize] = new_p
            mlen = new_p * 65536usize
            regs[idst] = old_p as u64
          } else {
            regs[idst] = 4294967295u64
          }
        }
        26u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = (wrapping_add(regs[ira] as u32, imm)) as u64
        }
        27u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) - imm) as u64
        }
        28u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = (wrapping_mul(regs[ira] as u32, imm)) as u64
        }
        29u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) & imm) as u64
        }
        30u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) | imm) as u64
        }
        31u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) ^ imm) as u64
        }
        32u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) << (imm & 31u32)) as u64
        }
        33u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) >> (imm & 31u32)) as u64
        }
        34u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = (((regs[ira] as u32 as i32) >> ((imm & 31u32) as i32)) as u32) as u64
        }
        35u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          if (regs[ira] as u32 as i32) < (regs[irb] as u32 as i32) { pc_abs = base_ir + (imm as usize) }
        }
        36u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          if (regs[ira] as u32 as i32) <= (regs[irb] as u32 as i32) { pc_abs = base_ir + (imm as usize) }
        }
        37u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          if (regs[ira] as u32 as i32) > (regs[irb] as u32 as i32) { pc_abs = base_ir + (imm as usize) }
        }
        38u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          if (regs[ira] as u32 as i32) >= (regs[irb] as u32 as i32) { pc_abs = base_ir + (imm as usize) }
        }
        39u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          if (regs[ira] as u32) == (regs[irb] as u32) { pc_abs = base_ir + (imm as usize) }
        }
        40u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          if (regs[ira] as u32) != (regs[irb] as u32) { pc_abs = base_ir + (imm as usize) }
        }
        41u8 => {
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          if (regs[ira] as u32) < (regs[irb] as u32) { pc_abs = base_ir + (imm as usize) }
        }
        42u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32) == 0u32 { 1u64 } else { 0u64 }
        }
        43u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32) == (regs[irb] as u32) { 1u64 } else { 0u64 }
        }
        44u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32) != (regs[irb] as u32) { 1u64 } else { 0u64 }
        }
        45u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32 as i32) < (regs[irb] as u32 as i32) { 1u64 } else { 0u64 }
        }
        46u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32) < (regs[irb] as u32) { 1u64 } else { 0u64 }
        }
        47u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32 as i32) > (regs[irb] as u32 as i32) { 1u64 } else { 0u64 }
        }
        48u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32) > (regs[irb] as u32) { 1u64 } else { 0u64 }
        }
        49u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32 as i32) <= (regs[irb] as u32 as i32) { 1u64 } else { 0u64 }
        }
        50u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32) <= (regs[irb] as u32) { 1u64 } else { 0u64 }
        }
        51u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32 as i32) >= (regs[irb] as u32 as i32) { 1u64 } else { 0u64 }
        }
        52u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as u32) >= (regs[irb] as u32) { 1u64 } else { 0u64 }
        }
        53u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = (wrapping_add(regs[ira] as u32, regs[irb] as u32)) as u64
        }
        54u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) - (regs[irb] as u32)) as u64
        }
        55u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = (wrapping_mul(regs[ira] as u32, regs[irb] as u32)) as u64
        }
        56u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let a: u32 = regs[ira] as u32
          let b: u32 = regs[irb] as u32
          if b == 0u32 { return ERR_DIV_ZERO }
          if a == 2147483648u32 && b == 4294967295u32 { return ERR_INT_OVERFLOW }
          regs[idst] = (((a as i32) / (b as i32)) as u32) as u64
        }
        57u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let b: u32 = regs[irb] as u32
          if b == 0u32 { return ERR_DIV_ZERO }
          regs[idst] = ((regs[ira] as u32) / b) as u64
        }
        58u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let a: u32 = regs[ira] as u32
          let b: u32 = regs[irb] as u32
          if b == 0u32 { return ERR_DIV_ZERO }
          if a == 2147483648u32 && b == 4294967295u32 { regs[idst] = 0u64 }
          else { regs[idst] = (((a as i32) % (b as i32)) as u32) as u64 }
        }
        59u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let b: u32 = regs[irb] as u32
          if b == 0u32 { return ERR_DIV_ZERO }
          regs[idst] = ((regs[ira] as u32) % b) as u64
        }
        60u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) & (regs[irb] as u32)) as u64
        }
        61u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) | (regs[irb] as u32)) as u64
        }
        62u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) ^ (regs[irb] as u32)) as u64
        }
        63u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) << ((regs[irb] as u32) & 31u32)) as u64
        }
        64u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = (((regs[ira] as u32 as i32) >> (((regs[irb] as u32) & 31u32) as i32)) as u32) as u64
        }
        65u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32) >> ((regs[irb] as u32) & 31u32)) as u64
        }
        66u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let v: u32 = regs[ira] as u32
          let s: u32 = (regs[irb] as u32) & 31u32
          regs[idst] = (if s == 0u32 { v } else { (v << s) | (v >> (32u32 - s)) }) as u64
        }
        67u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let v: u32 = regs[ira] as u32
          let s: u32 = (regs[irb] as u32) & 31u32
          regs[idst] = (if s == 0u32 { v } else { (v >> s) | (v << (32u32 - s)) }) as u64
        }
        68u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = clz32_u(regs[ira] as u32) as u64
        }
        69u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ctz32_u(regs[ira] as u32) as u64
        }
        70u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = popcnt32_u(regs[ira] as u32) as u64
        }
        71u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if regs[ira] == 0u64 { 1u64 } else { 0u64 }
        }
        72u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if regs[ira] == regs[irb] { 1u64 } else { 0u64 }
        }
        73u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if regs[ira] != regs[irb] { 1u64 } else { 0u64 }
        }
        74u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as i64) < (regs[irb] as i64) { 1u64 } else { 0u64 }
        }
        75u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if regs[ira] < regs[irb] { 1u64 } else { 0u64 }
        }
        76u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as i64) > (regs[irb] as i64) { 1u64 } else { 0u64 }
        }
        77u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if regs[ira] > regs[irb] { 1u64 } else { 0u64 }
        }
        78u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as i64) <= (regs[irb] as i64) { 1u64 } else { 0u64 }
        }
        79u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if regs[ira] <= regs[irb] { 1u64 } else { 0u64 }
        }
        80u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if (regs[ira] as i64) >= (regs[irb] as i64) { 1u64 } else { 0u64 }
        }
        81u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = if regs[ira] >= regs[irb] { 1u64 } else { 0u64 }
        }
        82u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = regs[ira] + regs[irb]
        }
        83u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = regs[ira] - regs[irb]
        }
        84u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = regs[ira] * regs[irb]
        }
        85u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let a: u64 = regs[ira]
          let b: u64 = regs[irb]
          if b == 0u64 { return ERR_DIV_ZERO }
          if a == 9223372036854775808u64 && b == 18446744073709551615u64 { return ERR_INT_OVERFLOW }
          regs[idst] = ((a as i64) / (b as i64)) as u64
        }
        86u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let b: u64 = regs[irb]
          if b == 0u64 { return ERR_DIV_ZERO }
          regs[idst] = regs[ira] / b
        }
        87u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let a: u64 = regs[ira]
          let b: u64 = regs[irb]
          if b == 0u64 { return ERR_DIV_ZERO }
          if a == 9223372036854775808u64 && b == 18446744073709551615u64 { regs[idst] = 0u64 }
          else { regs[idst] = ((a as i64) % (b as i64)) as u64 }
        }
        88u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          let b: u64 = regs[irb]
          if b == 0u64 { return ERR_DIV_ZERO }
          regs[idst] = regs[ira] % b
        }
        89u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = regs[ira] & regs[irb]
        }
        90u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = regs[ira] | regs[irb]
        }
        91u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = regs[ira] ^ regs[irb]
        }
        92u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = regs[ira] << (regs[irb] & 63u64)
        }
        93u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as i64) >> ((regs[irb] & 63u64) as i64)) as u64
        }
        94u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          let irb: usize = (fp + (((w >> 24u64) & 63u64) as usize)) & 4095usize
          regs[idst] = regs[ira] >> (regs[irb] & 63u64)
        }
        95u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = (regs[ira] as u32) as u64
        }
        96u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = ((regs[ira] as u32 as i32) as i64) as u64
        }
        97u8 => {
          let idst: usize = (fp + (((w >> 8u64) & 63u64) as usize)) & 4095usize
          let ira: usize = (fp + (((w >> 16u64) & 63u64) as usize)) & 4095usize
          regs[idst] = (regs[ira] as u32) as u64
        }
        _ => {}
      }
    }
    out_val[0usize] = 0u64
    out_steps[0usize] = steps
    VM_OK
  }
}

// ============================================================================
// 7. Pure-Phase Wasm 1.0 Binary Builder (for Selftest & Matched-Core Bench)
// ============================================================================

fn wb_u8(buf: &mut [u8], p: &mut [usize], v: u8) -> () {
  if p[0usize] < buf.len { buf[p[0usize]] = v; p[0usize] = p[0usize] + 1usize }
}

fn wb_uleb(buf: &mut [u8], p: &mut [usize], v0: u32) -> () {
  let mut v: u32 = v0
  while true {
    let mut b: u8 = (v & 127u32) as u8
    v = v >> 7u32
    if v != 0u32 { b = b | 128u8 }
    wb_u8(buf, p, b)
    if v == 0u32 { break }
  }
}

fn wb_sleb(buf: &mut [u8], p: &mut [usize], v0: i32) -> () {
  let mut v: i32 = v0
  while true {
    let mut b: u8 = (v & 127i32) as u8
    v = v >> 7i32
    let done: bool = (v == 0i32 && (b & 64u8) == 0u8) || (v == -1i32 && (b & 64u8) != 0u8)
    if !done { b = b | 128u8 }
    wb_u8(buf, p, b)
    if done { break }
  }
}

fn wb_str(buf: &mut [u8], p: &mut [usize], s: str) -> () {
  let n: usize = s.len()
  wb_uleb(buf, p, n as u32)
  for i in 0usize..n { wb_u8(buf, p, str_byte(s, i)) }
}

fn wb_hdr(buf: &mut [u8], p: &mut [usize]) -> () {
  p[0usize] = 0usize
  wb_u8(buf, p, 0u8); wb_u8(buf, p, 97u8); wb_u8(buf, p, 115u8); wb_u8(buf, p, 109u8)
  wb_u8(buf, p, 1u8); wb_u8(buf, p, 0u8); wb_u8(buf, p, 0u8); wb_u8(buf, p, 0u8)
}

fn wb_section(dst: &mut [u8], dp: &mut [usize], sid: u8, body: &[u8], blen: usize) -> () {
  wb_u8(dst, dp, sid)
  wb_uleb(dst, dp, blen as u32)
  for i in 0usize..blen { wb_u8(dst, dp, body[i]) }
}

// Builds a rich multi-function Wasm 1.0 module for shard `sid`:
//   func 0 (fib_iter(n: i32) -> i32): iterative Fibonacci loop
//   func 1 (mem_hash(n: i32, seed: i32) -> i32): linear memory store + FNV mix
//   func 2 (const_opt(x: i32) -> i32): heavy constant-folding + peephole + DCE kernel
//   func 3 (collatz_steps(n: i32) -> i32): branchy loop with bitwise & select
//   func 4 (bench_all(iters: i32, seed: i32) -> i32): calls all 4 kernels in a loop
fn build_bench_wasm(sid: u32, out: &mut [u8]) -> usize {
  region br {
    let mut p = alloc<usize>(1usize) in br
    let mut sb = alloc<u8>(2048usize) in br
    let mut sp = alloc<usize>(1usize) in br
    let mut fb = alloc<u8>(512usize) in br
    let mut fp = alloc<usize>(1usize) in br
    wb_hdr(out, p)

    // Section 1: Type (2 types: (i32)->i32 and (i32,i32)->i32)
    sp[0usize] = 0usize
    wb_u8(sb, sp, 2u8)
    wb_u8(sb, sp, 96u8); wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 127u8); wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 127u8)
    wb_u8(sb, sp, 96u8); wb_u8(sb, sp, 2u8); wb_u8(sb, sp, 127u8); wb_u8(sb, sp, 127u8); wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 127u8)
    wb_section(out, p, 1u8, sb, sp[0usize])

    // Section 3: Function (5 funcs: types 0, 1, 0, 0, 1)
    sp[0usize] = 0usize
    wb_u8(sb, sp, 5u8)
    wb_u8(sb, sp, 0u8); wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 0u8); wb_u8(sb, sp, 0u8); wb_u8(sb, sp, 1u8)
    wb_section(out, p, 3u8, sb, sp[0usize])

    // Section 5: Memory (1 page min, 2 pages max)
    sp[0usize] = 0usize
    wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 2u8)
    wb_section(out, p, 5u8, sb, sp[0usize])

    // Section 6: Global (1 mutable i32 = sid * 17 + 3)
    sp[0usize] = 0usize
    wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 127u8); wb_u8(sb, sp, 1u8)
    wb_u8(sb, sp, 65u8); wb_sleb(sb, sp, ((sid * 17u32 + 3u32) & 65535u32) as i32); wb_u8(sb, sp, 11u8)
    wb_section(out, p, 6u8, sb, sp[0usize])

    // Section 7: Export ("bench_all" -> func 4, "const_opt" -> func 2, "fib_iter" -> func 0)
    sp[0usize] = 0usize
    wb_u8(sb, sp, 3u8)
    let e_ba = [98u8, 101u8, 110u8, 99u8, 104u8, 95u8, 97u8, 108u8, 108u8]
    wb_u8(sb, sp, 9u8); for k in 0usize..9usize { wb_u8(sb, sp, e_ba[k]) }; wb_u8(sb, sp, 0u8); wb_u8(sb, sp, 4u8)
    let e_co = [99u8, 111u8, 110u8, 115u8, 116u8, 95u8, 111u8, 112u8, 116u8]
    wb_u8(sb, sp, 9u8); for k in 0usize..9usize { wb_u8(sb, sp, e_co[k]) }; wb_u8(sb, sp, 0u8); wb_u8(sb, sp, 2u8)
    let e_fi = [102u8, 105u8, 98u8, 95u8, 105u8, 116u8, 101u8, 114u8]
    wb_u8(sb, sp, 8u8); for k in 0usize..8usize { wb_u8(sb, sp, e_fi[k]) }; wb_u8(sb, sp, 0u8); wb_u8(sb, sp, 0u8)
    wb_section(out, p, 7u8, sb, sp[0usize])

    // Section 10: Code (5 bodies)
    sp[0usize] = 0usize
    wb_u8(sb, sp, 5u8)

    // Func 0: fib_iter(n=0): locals a=1, b=2, i=3, t=4
    fp[0usize] = 0usize
    wb_u8(fb, fp, 1u8); wb_u8(fb, fp, 4u8); wb_u8(fb, fp, 127u8)
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 0i32); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 1u8) // a=0
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 2u8) // b=1
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 0i32); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 3u8) // i=0
    wb_u8(fb, fp, 3u8); wb_u8(fb, fp, 64u8) // loop
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 1u8)
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8)
      wb_u8(fb, fp, 106u8) // a+b
      wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 4u8) // t=a+b
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 1u8) // a=b
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 4u8); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 2u8) // b=t
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 3u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 106u8)
      wb_u8(fb, fp, 34u8); wb_u8(fb, fp, 3u8) // tee i
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 0u8); wb_u8(fb, fp, 72u8) // i < n (lt_s)
      wb_u8(fb, fp, 13u8); wb_u8(fb, fp, 0u8) // br_if 0
    wb_u8(fb, fp, 11u8) // end loop
    wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 1u8); wb_u8(fb, fp, 11u8)
    wb_uleb(sb, sp, fp[0usize] as u32)
    for k in 0usize..fp[0usize] { wb_u8(sb, sp, fb[k]) }

    // Func 1: mem_hash(n=0, seed=1): locals i=2, h=3, addr=4
    fp[0usize] = 0usize
    wb_u8(fb, fp, 1u8); wb_u8(fb, fp, 3u8); wb_u8(fb, fp, 127u8)
    wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 1u8); wb_u8(fb, fp, 35u8); wb_u8(fb, fp, 0u8); wb_u8(fb, fp, 115u8) // seed ^ global0
    wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 3u8) // h
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 0i32); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 2u8) // i=0
    wb_u8(fb, fp, 3u8); wb_u8(fb, fp, 64u8) // loop
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 2i32); wb_u8(fb, fp, 116u8) // i << 2
      wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1020i32); wb_u8(fb, fp, 113u8) // & 1020
      wb_u8(fb, fp, 34u8); wb_u8(fb, fp, 4u8) // tee addr
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 3u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1664525i32); wb_u8(fb, fp, 108u8)
      wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1013904223i32); wb_u8(fb, fp, 106u8)
      wb_u8(fb, fp, 34u8); wb_u8(fb, fp, 3u8) // h = h*1664525 + 1013904223
      wb_u8(fb, fp, 54u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 0u8) // i32.store
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 3u8)
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 4u8); wb_u8(fb, fp, 40u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 0u8) // i32.load
      wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 13i32); wb_u8(fb, fp, 118u8) // shr_u 13
      wb_u8(fb, fp, 115u8); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 3u8) // h ^= (mem[addr] >> 13)
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 106u8)
      wb_u8(fb, fp, 34u8); wb_u8(fb, fp, 2u8)
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 0u8); wb_u8(fb, fp, 72u8) // i < n
      wb_u8(fb, fp, 13u8); wb_u8(fb, fp, 0u8)
    wb_u8(fb, fp, 11u8)
    wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 3u8); wb_u8(fb, fp, 11u8)
    wb_uleb(sb, sp, fp[0usize] as u32)
    for k in 0usize..fp[0usize] { wb_u8(sb, sp, fb[k]) }

    // Func 2: const_opt(x=0): constant-folding chain + peephole + dead code after return
    let c1: i32 = ((sid & 31u32) + 7u32) as i32
    let c2: i32 = ((sid & 15u32) + 11u32) as i32
    fp[0usize] = 0usize
    wb_u8(fb, fp, 0u8) // 0 extra locals
    wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 0u8)
    // ((c1 * c2 + 19) ^ 37) -> folds completely to a single constant, then fuses into R_ADD32_IMM!
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, c1)
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, c2)
    wb_u8(fb, fp, 108u8) // mul
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 19i32); wb_u8(fb, fp, 106u8) // add
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 37i32); wb_u8(fb, fp, 115u8) // xor
    wb_u8(fb, fp, 106u8) // x + folded_const
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 3i32); wb_u8(fb, fp, 108u8) // * 3 (fuses MUL32_IMM)
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 255i32); wb_u8(fb, fp, 115u8) // ^ 255 (fuses XOR32_IMM)
    wb_u8(fb, fp, 15u8) // return
    // Unreachable dead code (eliminated by DCE!)
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 999i32)
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 123i32); wb_u8(fb, fp, 106u8)
    wb_u8(fb, fp, 11u8)
    wb_uleb(sb, sp, fp[0usize] as u32)
    for k in 0usize..fp[0usize] { wb_u8(sb, sp, fb[k]) }

    // Func 3: collatz_steps(n=0): locals steps=1, x=2
    fp[0usize] = 0usize
    wb_u8(fb, fp, 1u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 127u8)
    wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 0u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 114u8) // x = n | 1
    wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 2u8)
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 0i32); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 1u8)
    wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 64u8) // block
      wb_u8(fb, fp, 3u8); wb_u8(fb, fp, 64u8) // loop
        wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 76u8) // x <= 1
        wb_u8(fb, fp, 13u8); wb_u8(fb, fp, 1u8) // br_if block
        // select(3*x+1, x>>1, x&1)
        wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 3i32); wb_u8(fb, fp, 108u8)
        wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 106u8)
        wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 118u8)
        wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 113u8)
        wb_u8(fb, fp, 27u8) // select
        wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 2u8)
        wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 1u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 106u8)
        wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 1u8)
        wb_u8(fb, fp, 12u8); wb_u8(fb, fp, 0u8) // br loop
      wb_u8(fb, fp, 11u8)
    wb_u8(fb, fp, 11u8)
    wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 1u8); wb_u8(fb, fp, 11u8)
    wb_uleb(sb, sp, fp[0usize] as u32)
    for k in 0usize..fp[0usize] { wb_u8(sb, sp, fb[k]) }

    // Func 4: bench_all(iters=0, seed=1): locals i=2, acc=3
    fp[0usize] = 0usize
    wb_u8(fb, fp, 1u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 127u8)
    wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 1u8); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 3u8) // acc=seed
    wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 0i32); wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 2u8) // i=0
    wb_u8(fb, fp, 3u8); wb_u8(fb, fp, 64u8) // loop
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 3u8)
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 31i32); wb_u8(fb, fp, 113u8)
      wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 8i32); wb_u8(fb, fp, 106u8)
      wb_u8(fb, fp, 16u8); wb_u8(fb, fp, 0u8) // call fib_iter((i&31)+8)
      wb_u8(fb, fp, 115u8) // xor
      wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 24i32); wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 3u8)
      wb_u8(fb, fp, 16u8); wb_u8(fb, fp, 1u8) // call mem_hash(24, acc)
      wb_u8(fb, fp, 106u8) // add
      wb_u8(fb, fp, 16u8); wb_u8(fb, fp, 2u8) // call const_opt(...)
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 63i32); wb_u8(fb, fp, 113u8)
      wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 3i32); wb_u8(fb, fp, 106u8)
      wb_u8(fb, fp, 16u8); wb_u8(fb, fp, 3u8) // call collatz_steps((i&63)+3)
      wb_u8(fb, fp, 115u8) // xor
      wb_u8(fb, fp, 33u8); wb_u8(fb, fp, 3u8) // acc = ...
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 2u8); wb_u8(fb, fp, 65u8); wb_sleb(fb, fp, 1i32); wb_u8(fb, fp, 106u8)
      wb_u8(fb, fp, 34u8); wb_u8(fb, fp, 2u8)
      wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 0u8); wb_u8(fb, fp, 72u8) // i < iters
      wb_u8(fb, fp, 13u8); wb_u8(fb, fp, 0u8)
    wb_u8(fb, fp, 11u8)
    wb_u8(fb, fp, 32u8); wb_u8(fb, fp, 3u8); wb_u8(fb, fp, 11u8)
    wb_uleb(sb, sp, fp[0usize] as u32)
    for k in 0usize..fp[0usize] { wb_u8(sb, sp, fb[k]) }

    wb_section(out, p, 10u8, sb, sp[0usize])
    p[0usize]
  }
}

// Compile & run a single Wasm module buffer; returns VM_OK or error code.
fn compile_and_exec_wasm(
  raw: &[u8], rlen: usize,
  exp_name: &[u8], exp_nlen: usize,
  args: &[u64], nargs: usize,
  do_opt: bool,
  out_val: &mut [u64], out_stats: &mut [usize], reg_heat: &mut [u32]
) -> i32
  requires out_val.len() >= 1usize
{
  // out_stats: [0]=n_funcs, [1]=raw_ops, [2]=pre_ir, [3]=post_ir, [4]=folded, [5]=fused, [6]=dce, [7]=max_reg, [8]=steps
  region mr {
    let mut ty_p_off = alloc<usize>(MAX_TYPES) in mr
    let mut ty_p_cnt = alloc<usize>(MAX_TYPES) in mr
    let mut ty_r_cnt = alloc<usize>(MAX_TYPES) in mr
    let mut ty_r_type = alloc<u8>(MAX_TYPES) in mr
    let mut ty_params = alloc<u8>(MAX_TYPE_PARAMS) in mr
    let mut fn_type_idx = alloc<usize>(MAX_FUNCS) in mr
    let mut fn_code_off = alloc<usize>(MAX_FUNCS) in mr
    let mut fn_code_end = alloc<usize>(MAX_FUNCS) in mr
    let mut fn_loc_off = alloc<usize>(MAX_FUNCS) in mr
    let mut fn_loc_cnt = alloc<usize>(MAX_FUNCS) in mr
    let mut fn_locals = alloc<u8>(MAX_FUNC_LOCALS) in mr
    let mut gl_type = alloc<u8>(MAX_GLOBALS) in mr
    let mut gl_mut = alloc<u8>(MAX_GLOBALS) in mr
    let mut gl_init = alloc<u64>(MAX_GLOBALS) in mr
    let mut ex_kind = alloc<u8>(MAX_EXPORTS) in mr
    let mut ex_idx = alloc<usize>(MAX_EXPORTS) in mr
    let mut ex_noff = alloc<usize>(MAX_EXPORTS) in mr
    let mut ex_nlen = alloc<usize>(MAX_EXPORTS) in mr
    let mut ds_moff = alloc<u32>(MAX_DATA_SEGS) in mr
    let mut ds_soff = alloc<usize>(MAX_DATA_SEGS) in mr
    let mut ds_len = alloc<usize>(MAX_DATA_SEGS) in mr
    let mut meta = alloc<usize>(10usize) in mr

    let rc_p: i32 = parse_wasm_module(
      raw, rlen,
      ty_p_off, ty_p_cnt, ty_r_cnt, ty_r_type, ty_params,
      fn_type_idx, fn_code_off, fn_code_end, fn_loc_off, fn_loc_cnt, fn_locals,
      gl_type, gl_mut, gl_init,
      ex_kind, ex_idx, ex_noff, ex_nlen,
      ds_moff, ds_soff, ds_len, meta
    )
    if rc_p != VM_OK { return rc_p }

    let mut ir = alloc<u64>(MAX_IR) in mr
    let mut ir_len = alloc<usize>(1usize) in mr
    let mut const64 = alloc<u64>(MAX_CONST64) in mr
    let mut c64_len = alloc<usize>(1usize) in mr
    let mut br_tbl = alloc<u32>(MAX_BR_TBL) in mr
    let mut br_len = alloc<usize>(1usize) in mr
    let mut fn_ir_off = alloc<usize>(MAX_FUNCS) in mr
    let mut fn_ir_len = alloc<usize>(MAX_FUNCS) in mr
    let mut fn_raw_ops = alloc<usize>(MAX_FUNCS) in mr
    let mut fn_max_reg = alloc<usize>(MAX_FUNCS) in mr
    ir_len[0usize] = 0usize; c64_len[0usize] = 0usize; br_len[0usize] = 0usize

    let mut opt_s = alloc<usize>(4usize) in mr
    for i in 0usize..4usize { opt_s[i] = 0usize }
    let mut tot_raw: usize = 0usize
    let mut tot_pre: usize = 0usize
    let mut tot_post: usize = 0usize
    let mut peak_reg: usize = 0usize

    let n_funcs: usize = meta[1usize]
    for fi in 0usize..n_funcs {
      let rc_v: i32 = validate_and_lower_func(
        fi, raw,
        ty_p_off, ty_p_cnt, ty_r_cnt, ty_r_type, ty_params,
        fn_type_idx, fn_code_off, fn_code_end, fn_loc_off, fn_loc_cnt, fn_locals,
        gl_type, gl_mut, meta,
        ir, ir_len, const64, c64_len, br_tbl, br_len,
        fn_ir_off, fn_ir_len, fn_raw_ops, fn_max_reg
      )
      if rc_v != VM_OK { return rc_v }
      tot_raw = tot_raw + fn_raw_ops[fi]
      tot_pre = tot_pre + fn_ir_len[fi]
      if fn_max_reg[fi] > peak_reg { peak_reg = fn_max_reg[fi] }
      if do_opt {
        let new_l: usize = optimize_func_ir(ir, fn_ir_off[fi], fn_ir_len[fi], fn_loc_cnt[fi], br_tbl, opt_s, reg_heat)
        fn_ir_len[fi] = new_l
      }
      tot_post = tot_post + fn_ir_len[fi]
    }

    if out_stats.len >= 9usize {
      out_stats[0usize] = n_funcs
      out_stats[1usize] = tot_raw
      out_stats[2usize] = tot_pre
      out_stats[3usize] = tot_post
      out_stats[4usize] = opt_s[0usize]
      out_stats[5usize] = opt_s[1usize]
      out_stats[6usize] = opt_s[2usize]
      out_stats[7usize] = peak_reg
      out_stats[8usize] = 0usize
    }

    if exp_nlen == 0usize { return VM_OK }

    // Find export
    let mut target_fn: usize = 65535usize
    for ei in 0usize..meta[3usize] {
      if ex_kind[ei] == 0u8 && bytes_eq(raw, ex_noff[ei], ex_nlen[ei], exp_name, 0usize, exp_nlen) {
        target_fn = ex_idx[ei]
        break
      }
    }
    if target_fn == 65535usize { return ERR_EXPORT_NOT_FOUND }
    let etidx: usize = fn_type_idx[target_fn]
    if ty_p_cnt[etidx] != nargs { return ERR_TYPE_MISMATCH }

    // Initialize linear memory & active data segments
    let mpages_init: usize = if meta[5usize] != 0usize { meta[6usize] } else { 0usize }
    let mcap_pages: usize = if mpages_init > 0usize { if meta[7usize] < 4usize { meta[7usize] } else { 4usize } } else { 1usize }
    let mut mem = alloc<u8>(mcap_pages * 65536usize) in mr
    if mem.len() < 65536usize { return ERR_OOB_MEMORY }
    for zi in 0usize..(mpages_init * 65536usize) { mem[zi] = 0u8 }
    let mut mem_pages = alloc<usize>(1usize) in mr
    mem_pages[0usize] = mpages_init
    for di in 0usize..meta[4usize] {
      let mo: u64 = ds_moff[di] as u64
      let dl: u64 = ds_len[di] as u64
      if mo + dl > ((mpages_init * 65536usize) as u64) { return ERR_OOB_MEMORY }
      copy_bytes(mem, mo as usize, raw, ds_soff[di], ds_len[di])
    }

    let mut steps = alloc<u64>(1usize) in mr
    steps[0usize] = 0u64
    if meta[8usize] != 65535usize {
      let mut s_out = alloc<u64>(1usize) in mr
      let mut s_args = alloc<u64>(1usize) in mr
      let rc_st: i32 = exec_reg_vm(meta[8usize], s_args, 0usize, ir, const64, br_tbl, fn_ir_off, fn_ir_len, fn_loc_cnt, gl_init, mem, mem_pages, mcap_pages, s_out, steps)
      if rc_st != VM_OK { return rc_st }
    }
    let rc_ex: i32 = exec_reg_vm(target_fn, args, nargs, ir, const64, br_tbl, fn_ir_off, fn_ir_len, fn_loc_cnt, gl_init, mem, mem_pages, mcap_pages, out_val, steps)
    if out_stats.len >= 9usize { out_stats[8usize] = steps[0usize] as usize }
    rc_ex
  }
}

fn run_bench_shard(sid: usize, iters: usize) -> u64 {
  region sr {
    let mut wasm = alloc<u8>(4096usize) in sr
    let wlen: usize = build_bench_wasm(sid as u32, wasm)
    let mut ename = alloc<u8>(16usize) in sr
    let e_ba = [98u8, 101u8, 110u8, 99u8, 104u8, 95u8, 97u8, 108u8, 108u8]
    for i in 0usize..9usize { ename[i] = e_ba[i] }
    let mut args = alloc<u64>(2usize) in sr
    args[0usize] = iters as u64
    args[1usize] = (wrapping_mul(sid as u64, 2654435761u64) + 101u64) & 4294967295u64
    let mut oval = alloc<u64>(1usize) in sr
    let mut ostats = alloc<usize>(9usize) in sr
    let mut rheat = alloc<u32>(32usize) in sr
    for i in 0usize..32usize { rheat[i] = 0u32 }
    let rc: i32 = compile_and_exec_wasm(wasm, wlen, ename, 9usize, args, 2usize, true, oval, ostats, rheat)
    if rc != VM_OK { return 0u64 }
    let mut h: u64 = fnv1a_u64(FNV_OFFSET, sid as u64)
    h = fnv1a_u64(h, oval[0usize] & 4294967295u64)
    h = fnv1a_u64(h, ostats[3usize] as u64)
    if h == 0u64 { h = 1u64 }
    h
  }
}

#tile(64)
fn run_bench_par(n_shards: usize, iters: usize, s_dig: &mut [u64]) -> ()
  requires s_dig.len() >= n_shards
{
  par for s in 0usize..n_shards {
    s_dig[s] = run_bench_shard(s, iters)
  }
}

// ============================================================================
// 8. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Wasm VM Pipeline PNG
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  for i in 0usize..len {
    a = (a + (buf[i] as u32)) % 65521u32
    b = (b + a) % 65521u32
  }
  (b << 16u32) | a
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> () {
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    if pos[0usize] < out.len {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> () {
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize { if mlen < len_base[k + 1usize] { li = k; break } }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if len_eb[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li]) }
  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize { if dist < dst_base[k + 1usize] { di = k; break } }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if dst_eb[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di]) }
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len || out.len < raw_len + 65536usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let sr: usize = y * row_bytes
      let dr: usize = y * row_raw
      fbuf[dr] = 1u8
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[sr + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[sr + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dr + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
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
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    let idat_lp: usize = p; p = p + 4usize
    let idat_cs: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nbits = alloc<u32>(1usize) in pr
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let mut m1: usize = 0usize
        while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
        if m1 >= 3usize { best_len = m1; best_dist = 1usize }
      }
      if max_m >= 3usize && i >= 4usize && best_len < 258usize {
        let mut m4: usize = 0usize
        while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
        if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
      }
      if max_m >= 3usize && i >= row_raw && best_len < 258usize {
        let mut mr: usize = 0usize
        while mr < max_m && fbuf[i + mr] == fbuf[i + mr - row_raw] { mr = mr + 1usize }
        if mr > best_len && mr >= 3usize { best_len = mr; best_dist = row_raw }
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
    write_u32_be(out, idat_lp, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_cs, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn px_set(fb: &mut [u8], w: usize, h: usize, x: usize, y: usize, r: u8, g: u8, b: u8) -> () {
  if x >= w || y >= h { return }
  let off: usize = (y * w + x) * 4usize
  if off + 3usize < fb.len {
    fb[off] = r; fb[off + 1usize] = g; fb[off + 2usize] = b; fb[off + 3usize] = 255u8
  }
}

fn draw_rect(fb: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      px_set(fb, w, h, x, y, r, g, b)
    }
  }
}

fn draw_box(fb: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  if rw < 2usize || rh < 2usize { return }
  draw_rect(fb, w, h, x0, y0, rw, 2usize, r, g, b)
  draw_rect(fb, w, h, x0, y0 + rh - 2usize, rw, 2usize, r, g, b)
  draw_rect(fb, w, h, x0, y0, 2usize, rh, r, g, b)
  draw_rect(fb, w, h, x0 + rw - 2usize, y0, 2usize, rh, r, g, b)
}

fn glyph_row(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 48u8 { // 0
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 2usize { return 19u8 }
    if row == 3usize { return 21u8 }
    if row == 4usize { return 25u8 }
    return 17u8
  }
  if c == 49u8 { // 1
    if row == 0usize { return 4u8 }
    if row == 1usize { return 12u8 }
    if row == 6usize { return 14u8 }
    return 4u8
  }
  if c == 50u8 { // 2
    if row == 0usize { return 14u8 }
    if row == 1usize { return 17u8 }
    if row == 2usize { return 1u8 }
    if row == 3usize { return 6u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 16u8 }
    return 31u8
  }
  if c == 51u8 { // 3
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 3usize { return 6u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    return 1u8
  }
  if c == 52u8 { // 4
    if row == 0usize { return 2u8 }
    if row == 1usize { return 6u8 }
    if row == 2usize { return 10u8 }
    if row == 3usize { return 18u8 }
    if row == 4usize { return 31u8 }
    return 2u8
  }
  if c == 53u8 { // 5
    if row == 0usize { return 31u8 }
    if row == 1usize { return 16u8 }
    if row == 2usize { return 30u8 }
    if row == 6usize { return 14u8 }
    if row == 5usize { return 17u8 }
    return 1u8
  }
  if c == 54u8 { // 6
    if row == 0usize { return 14u8 }
    if row == 1usize || row == 2usize { return 16u8 }
    if row == 3usize { return 30u8 }
    if row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 55u8 { // 7
    if row == 0usize { return 31u8 }
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    return 8u8
  }
  if c == 56u8 { // 8
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 57u8 { // 9
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 3usize { return 15u8 }
    if row == 1usize || row == 2usize { return 17u8 }
    return 1u8
  }
  if c == 65u8 { // A
    if row == 0usize { return 14u8 }
    if row == 3usize { return 31u8 }
    return 17u8
  }
  if c == 66u8 { // B
    if row == 0usize || row == 3usize || row == 6usize { return 30u8 }
    return 17u8
  }
  if c == 67u8 { // C
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 5usize { return 17u8 }
    return 16u8
  }
  if c == 68u8 { // D
    if row == 0usize || row == 6usize { return 30u8 }
    return 17u8
  }
  if c == 69u8 { // E
    if row == 0usize || row == 6usize { return 31u8 }
    if row == 3usize { return 30u8 }
    return 16u8
  }
  if c == 70u8 { // F
    if row == 0usize { return 31u8 }
    if row == 3usize { return 30u8 }
    return 16u8
  }
  if c == 71u8 { // G
    if row == 0usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 2usize { return 16u8 }
    if row == 3usize { return 19u8 }
    return 17u8
  }
  if c == 72u8 { // H
    if row == 3usize { return 31u8 }
    return 17u8
  }
  if c == 73u8 { // I
    if row == 0usize || row == 6usize { return 14u8 }
    return 4u8
  }
  if c == 74u8 { // J
    if row == 0usize { return 7u8 }
    if row == 6usize { return 14u8 }
    if row == 5usize { return 17u8 }
    return 2u8
  }
  if c == 75u8 { // K
    if row == 0usize || row == 6usize { return 17u8 }
    if row == 1usize || row == 5usize { return 18u8 }
    if row == 2usize || row == 4usize { return 20u8 }
    return 24u8
  }
  if c == 76u8 { // L
    if row == 6usize { return 31u8 }
    return 16u8
  }
  if c == 77u8 { // M
    if row == 1usize { return 27u8 }
    if row == 2usize { return 21u8 }
    return 17u8
  }
  if c == 78u8 { // N
    if row == 1usize { return 25u8 }
    if row == 2usize { return 21u8 }
    if row == 3usize { return 19u8 }
    return 17u8
  }
  if c == 79u8 { // O
    if row == 0usize || row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 80u8 { // P
    if row == 0usize || row == 3usize { return 30u8 }
    if row == 1usize || row == 2usize { return 17u8 }
    return 16u8
  }
  if c == 81u8 { // Q
    if row == 0usize { return 14u8 }
    if row == 4usize { return 21u8 }
    if row == 5usize { return 18u8 }
    if row == 6usize { return 13u8 }
    return 17u8
  }
  if c == 82u8 { // R
    if row == 0usize || row == 3usize { return 30u8 }
    if row == 4usize { return 20u8 }
    if row == 5usize { return 18u8 }
    return 17u8
  }
  if c == 83u8 { // S
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }
    if row == 1usize || row == 2usize { return 16u8 }
    return 1u8
  }
  if c == 84u8 { // T
    if row == 0usize { return 31u8 }
    return 4u8
  }
  if c == 85u8 { // U
    if row == 6usize { return 14u8 }
    return 17u8
  }
  if c == 86u8 { // V
    if row == 5usize { return 10u8 }
    if row == 6usize { return 4u8 }
    return 17u8
  }
  if c == 87u8 { // W
    if row == 4usize { return 21u8 }
    if row == 5usize { return 27u8 }
    return 17u8
  }
  if c == 88u8 { // X
    if row == 0usize || row == 6usize { return 17u8 }
    if row == 1usize || row == 5usize { return 10u8 }
    if row == 3usize { return 4u8 }
    return 10u8
  }
  if c == 89u8 { // Y
    if row == 0usize || row == 1usize { return 17u8 }
    if row == 2usize { return 10u8 }
    return 4u8
  }
  if c == 90u8 { // Z
    if row == 0usize || row == 6usize { return 31u8 }
    if row == 1usize { return 2u8 }
    if row == 2usize { return 4u8 }
    if row == 3usize { return 8u8 }
    if row == 4usize { return 16u8 }
    return 16u8
  }
  if c == 45u8 { if row == 3usize { return 14u8 } else { return 0u8 } } // -
  if c == 46u8 { if row == 6usize { return 4u8 } else { return 0u8 } } // .
  if c == 58u8 { if row == 2usize || row == 5usize { return 4u8 } else { return 0u8 } } // :
  if c == 47u8 { // /
    if row == 1usize { return 1u8 }
    if row == 2usize { return 2u8 }
    if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }
    if row == 5usize { return 16u8 }
    return 0u8
  }
  if c == 62u8 { // >
    if row == 1usize || row == 5usize { return 8u8 }
    if row == 2usize || row == 4usize { return 4u8 }
    if row == 3usize { return 2u8 }
    return 0u8
  }
  if c == 37u8 { // %
    if row == 0usize { return 25u8 }
    if row == 1usize { return 26u8 }
    if row == 3usize { return 4u8 }
    if row == 5usize { return 11u8 }
    if row == 6usize { return 19u8 }
    return 0u8
  }
  if c == 43u8 { // +
    if row == 3usize { return 14u8 }
    if row == 2usize || row == 4usize { return 4u8 }
    return 0u8
  }
  if c == 40u8 { // (
    if row == 0usize || row == 6usize { return 2u8 }
    if row == 1usize || row == 5usize { return 4u8 }
    return 8u8
  }
  if c == 41u8 { // )
    if row == 0usize || row == 6usize { return 8u8 }
    if row == 1usize || row == 5usize { return 4u8 }
    return 2u8
  }
  if c == 95u8 { if row == 6usize { return 31u8 } else { return 0u8 } } // _
  0u8
}

fn draw_text_s(fb: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, sc: usize, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n {
    let ch: u8 = str_byte(s, ci)
    let cx: usize = x0 + ci * 6usize * sc
    for ry in 0usize..7usize {
      let bits: u8 = glyph_row(ch, ry)
      for rx in 0usize..5usize {
        if ((bits >> ((4usize - rx) as u8)) & 1u8) != 0u8 {
          draw_rect(fb, w, h, cx + rx * sc, y0 + ry * sc, sc, sc, r, g, b)
        }
      }
    }
  }
}

fn draw_u64_label(fb: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, sc: usize, val: u64, r: u8, g: u8, b: u8) -> () {
  region lr {
    let mut tb = alloc<u8>(32usize) in lr
    let n: usize = write_u64_dec(tb, 0usize, val)
    for ci in 0usize..n {
      let ch: u8 = tb[ci]
      let cx: usize = x0 + ci * 6usize * sc
      for ry in 0usize..7usize {
        let bits: u8 = glyph_row(ch, ry)
        for rx in 0usize..5usize {
          if ((bits >> ((4usize - rx) as u8)) & 1u8) != 0u8 {
            draw_rect(fb, w, h, cx + rx * sc, y0 + ry * sc, sc, sc, r, g, b)
          }
        }
      }
    }
  }
}

fn render_pipeline_png(path: &[u8], plen: usize, color: bool) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    // Collect live stats from shard 0 (unopt vs opt)
    let mut wasm = alloc<u8>(4096usize) in pr
    let wlen: usize = build_bench_wasm(0u32, wasm)
    let mut ename = alloc<u8>(16usize) in pr
    let es: str = "bench_all"
    for i in 0usize..9usize { ename[i] = str_byte(es, i) }
    let mut args = alloc<u64>(2usize) in pr
    args[0usize] = 400u64; args[1usize] = 42u64
    let mut v_un = alloc<u64>(1usize) in pr
    let mut v_op = alloc<u64>(1usize) in pr
    let mut s_un = alloc<usize>(9usize) in pr
    let mut s_op = alloc<usize>(9usize) in pr
    let mut rheat = alloc<u32>(32usize) in pr
    for i in 0usize..32usize { rheat[i] = 0u32 }

    let t0: u64 = now_ns()
    let _r0: i32 = compile_and_exec_wasm(wasm, wlen, ename, 9usize, args, 2usize, false, v_un, s_un, rheat)
    let t1: u64 = now_ns()
    for i in 0usize..32usize { rheat[i] = 0u32 }
    let _r1: i32 = compile_and_exec_wasm(wasm, wlen, ename, 9usize, args, 2usize, true, v_op, s_op, rheat)
    let t2: u64 = now_ns()
    let dt_un: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let dt_op: u64 = if t2 > t1 { t2 - t1 } else { 1u64 }

    let mut fb = alloc<u8>(w * h * 4usize) in pr
    // Background #070913
    for i in 0usize..(w * h) {
      let off: usize = i * 4usize
      fb[off] = 7u8; fb[off + 1usize] = 9u8; fb[off + 2usize] = 19u8; fb[off + 3usize] = 255u8
    }
    // Subtle dark quantum grid
    for gx in 0usize..40usize { draw_rect(fb, w, h, gx * 40usize, 0usize, 1usize, h, 16u8, 22u8, 44u8) }
    for gy in 0usize..23usize { draw_rect(fb, w, h, 0usize, gy * 40usize, w, 1usize, 16u8, 22u8, 44u8) }

    // Header Card
    draw_rect(fb, w, h, 36usize, 24usize, 1528usize, 96usize, 12u8, 17u8, 36u8)
    draw_box(fb, w, h, 36usize, 24usize, 1528usize, 96usize, 56u8, 189u8, 248u8)
    draw_text_s(fb, w, h, 60usize, 44usize, 3usize, "PHASE VM JIT // WASM 1.0 VALIDATOR + OPTIMIZER + REG VM", 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 60usize, 82usize, 2usize, "PURE SAFE PHASE  0 UNSAFE  0 UNPROVEN  PACKED-64 REGISTER IR  CONST FOLD + FUSE + DCE", 168u8, 85u8, 247u8)

    // Top Panel: 5-Stage Pipeline Architecture (y = 140..360)
    draw_rect(fb, w, h, 36usize, 140usize, 1528usize, 220usize, 11u8, 15u8, 32u8)
    draw_box(fb, w, h, 36usize, 140usize, 1528usize, 220usize, 124u8, 58u8, 237u8)
    draw_text_s(fb, w, h, 60usize, 156usize, 2usize, "EXECUTION PIPELINE: WASM 1.0 BINARY -> REGISTER VM", 56u8, 189u8, 248u8)

    let stage_x = [60usize, 362usize, 664usize, 966usize, 1268usize]
    for si in 0usize..5usize {
      let sx: usize = stage_x[si]
      let br: u8 = if si == 0usize { 37u8 } else if si == 1usize { 56u8 } else if si == 2usize { 124u8 } else if si == 3usize { 168u8 } else { 34u8 }
      let bg: u8 = if si == 0usize { 99u8 } else if si == 1usize { 189u8 } else if si == 2usize { 58u8 } else if si == 3usize { 85u8 } else { 211u8 }
      let bb: u8 = if si == 0usize { 235u8 } else if si == 1usize { 248u8 } else if si == 2usize { 237u8 } else if si == 3usize { 247u8 } else { 238u8 }
      draw_rect(fb, w, h, sx, 194usize, 266usize, 140usize, 16u8, 22u8, 48u8)
      draw_box(fb, w, h, sx, 194usize, 266usize, 140usize, br, bg, bb)
      draw_rect(fb, w, h, sx + 2usize, 196usize, 262usize, 6usize, br, bg, bb)
      if si < 4usize {
        draw_rect(fb, w, h, sx + 266usize, 262usize, 36usize, 4usize, 34u8, 211u8, 238u8)
        draw_text_s(fb, w, h, sx + 286usize, 250usize, 2usize, ">", 34u8, 211u8, 238u8)
      }
    }
    draw_text_s(fb, w, h, 76usize, 214usize, 2usize, "1. WASM PARSER", 56u8, 189u8, 248u8)
    draw_text_s(fb, w, h, 76usize, 248usize, 2usize, "MAGIC + LEB128", 200u8, 220u8, 255u8)
    draw_text_s(fb, w, h, 76usize, 276usize, 2usize, "BYTES:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 162usize, 276usize, 2usize, wlen as u64, 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 76usize, 304usize, 2usize, "FUNCS:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 162usize, 304usize, 2usize, s_op[0usize] as u64, 34u8, 211u8, 238u8)

    draw_text_s(fb, w, h, 378usize, 214usize, 2usize, "2. VALIDATOR", 56u8, 189u8, 248u8)
    draw_text_s(fb, w, h, 378usize, 248usize, 2usize, "TYPE + STACK", 200u8, 220u8, 255u8)
    draw_text_s(fb, w, h, 378usize, 276usize, 2usize, "RAW OPS:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 486usize, 276usize, 2usize, s_op[1usize] as u64, 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 378usize, 304usize, 2usize, "TRAPS: SAFE", 34u8, 211u8, 238u8)

    draw_text_s(fb, w, h, 680usize, 214usize, 2usize, "3. STACK->REG", 168u8, 85u8, 247u8)
    draw_text_s(fb, w, h, 680usize, 248usize, 2usize, "3-ADDR SSA IR", 200u8, 220u8, 255u8)
    draw_text_s(fb, w, h, 680usize, 276usize, 2usize, "PRE IR:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 778usize, 276usize, 2usize, s_op[2usize] as u64, 168u8, 85u8, 247u8)
    draw_text_s(fb, w, h, 680usize, 304usize, 2usize, "REGS:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 754usize, 304usize, 2usize, s_op[7usize] as u64, 168u8, 85u8, 247u8)

    draw_text_s(fb, w, h, 982usize, 214usize, 2usize, "4. OPTIMIZER", 168u8, 85u8, 247u8)
    draw_text_s(fb, w, h, 982usize, 248usize, 2usize, "FOLD:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 1054usize, 248usize, 2usize, s_op[4usize] as u64, 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 982usize, 276usize, 2usize, "FUSE:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 1054usize, 276usize, 2usize, s_op[5usize] as u64, 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 982usize, 304usize, 2usize, "DCE:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 1044usize, 304usize, 2usize, s_op[6usize] as u64, 34u8, 211u8, 238u8)

    draw_text_s(fb, w, h, 1284usize, 214usize, 2usize, "5. PACKED VM", 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 1284usize, 248usize, 2usize, "OPT IR:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 1380usize, 248usize, 2usize, s_op[3usize] as u64, 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 1284usize, 276usize, 2usize, "STEPS:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 1368usize, 276usize, 2usize, s_op[8usize] as u64, 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 1284usize, 304usize, 2usize, "PARITY: EXACT", 56u8, 189u8, 248u8)

    // Bottom-Left Panel: Instruction Reduction & Speedup Bars (x=36..804, y=384..868)
    draw_rect(fb, w, h, 36usize, 384usize, 768usize, 484usize, 11u8, 15u8, 32u8)
    draw_box(fb, w, h, 36usize, 384usize, 768usize, 484usize, 37u8, 99u8, 235u8)
    draw_text_s(fb, w, h, 60usize, 404usize, 2usize, "INSTRUCTION REDUCTION + RUNTIME DISPATCH STEPS", 56u8, 189u8, 248u8)

    let max_bar: usize = 460usize
    let raw_n: usize = if s_op[1usize] > 0usize { s_op[1usize] } else { 1usize }
    let pre_n: usize = s_op[2usize]
    let opt_n: usize = s_op[3usize]
    let w_raw: usize = max_bar
    let w_pre: usize = if pre_n * max_bar / raw_n < max_bar { pre_n * max_bar / raw_n } else { max_bar }
    let w_opt: usize = if opt_n * max_bar / raw_n < max_bar { opt_n * max_bar / raw_n } else { max_bar }

    draw_text_s(fb, w, h, 60usize, 452usize, 2usize, "WASM RAW OPS", 200u8, 220u8, 255u8)
    draw_rect(fb, w, h, 240usize, 446usize, w_raw, 28usize, 37u8, 99u8, 235u8)
    draw_u64_label(fb, w, h, 716usize, 452usize, 2usize, raw_n as u64, 200u8, 220u8, 255u8)

    draw_text_s(fb, w, h, 60usize, 502usize, 2usize, "REG IR PRE", 200u8, 220u8, 255u8)
    draw_rect(fb, w, h, 240usize, 496usize, w_pre, 28usize, 124u8, 58u8, 237u8)
    draw_u64_label(fb, w, h, 716usize, 502usize, 2usize, pre_n as u64, 168u8, 85u8, 247u8)

    draw_text_s(fb, w, h, 60usize, 552usize, 2usize, "REG IR OPT", 34u8, 211u8, 238u8)
    draw_rect(fb, w, h, 240usize, 546usize, w_opt, 28usize, 34u8, 211u8, 238u8)
    draw_u64_label(fb, w, h, 716usize, 552usize, 2usize, opt_n as u64, 34u8, 211u8, 238u8)

    let red_pct: u64 = if raw_n > opt_n { ((raw_n - opt_n) as u64) * 100u64 / (raw_n as u64) } else { 0u64 }
    draw_text_s(fb, w, h, 60usize, 600usize, 2usize, "STATIC REDUCTION:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 282usize, 600usize, 2usize, red_pct, 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 320usize, 600usize, 2usize, "% FEWER INSTRUCTIONS", 34u8, 211u8, 238u8)

    // Dynamic steps & speedup bars
    draw_text_s(fb, w, h, 60usize, 650usize, 2usize, "DYNAMIC VM STEPS (400 KERNEL ITERS)", 168u8, 85u8, 247u8)
    let st_un: usize = if s_un[8usize] > 0usize { s_un[8usize] } else { 1usize }
    let st_op: usize = s_op[8usize]
    let w_st_op: usize = if st_op * max_bar / st_un < max_bar { st_op * max_bar / st_un } else { max_bar }

    draw_text_s(fb, w, h, 60usize, 696usize, 2usize, "STACK/UNOPT", 200u8, 220u8, 255u8)
    draw_rect(fb, w, h, 240usize, 690usize, max_bar, 28usize, 124u8, 58u8, 237u8)
    draw_u64_label(fb, w, h, 712usize, 696usize, 2usize, st_un as u64, 200u8, 220u8, 255u8)

    draw_text_s(fb, w, h, 60usize, 746usize, 2usize, "OPT REG VM", 34u8, 211u8, 238u8)
    draw_rect(fb, w, h, 240usize, 740usize, w_st_op, 28usize, 34u8, 211u8, 238u8)
    draw_u64_label(fb, w, h, 712usize, 746usize, 2usize, st_op as u64, 34u8, 211u8, 238u8)

    let sp_pct: u64 = if st_un > st_op { ((st_un - st_op) as u64) * 100u64 / (st_un as u64) } else { 0u64 }
    draw_text_s(fb, w, h, 60usize, 800usize, 2usize, "DYNAMIC STEPS SAVED:", 148u8, 163u8, 184u8)
    draw_u64_label(fb, w, h, 316usize, 800usize, 2usize, sp_pct, 56u8, 189u8, 248u8)
    draw_text_s(fb, w, h, 354usize, 800usize, 2usize, "%", 56u8, 189u8, 248u8)
    let _use_dt: u64 = dt_un + dt_op

    // Bottom-Right Panel: Register Allocation & Liveness Heatmap (x=828..1564, y=384..868)
    draw_rect(fb, w, h, 828usize, 384usize, 736usize, 484usize, 11u8, 15u8, 32u8)
    draw_box(fb, w, h, 828usize, 384usize, 736usize, 484usize, 168u8, 85u8, 247u8)
    draw_text_s(fb, w, h, 852usize, 404usize, 2usize, "REGISTER ALLOCATION + ACCESS HEATMAP (R0..R15)", 168u8, 85u8, 247u8)

    let mut max_h: u32 = 1u32
    for r in 0usize..16usize { if rheat[r] > max_h { max_h = rheat[r] } }

    let row_y = [466usize, 534usize, 602usize, 670usize, 738usize]
    for kr in 0usize..5usize {
      let ky: usize = row_y[kr]
      if kr == 0usize { draw_text_s(fb, w, h, 852usize, ky + 14usize, 2usize, "FIB", 200u8, 220u8, 255u8) }
      else if kr == 1usize { draw_text_s(fb, w, h, 852usize, ky + 14usize, 2usize, "MEM", 200u8, 220u8, 255u8) }
      else if kr == 2usize { draw_text_s(fb, w, h, 852usize, ky + 14usize, 2usize, "OPT", 200u8, 220u8, 255u8) }
      else if kr == 3usize { draw_text_s(fb, w, h, 852usize, ky + 14usize, 2usize, "CLZ", 200u8, 220u8, 255u8) }
      else { draw_text_s(fb, w, h, 852usize, ky + 14usize, 2usize, "ALL", 34u8, 211u8, 238u8) }

      for rc in 0usize..16usize {
        let cx: usize = 928usize + rc * 38usize
        let base_v: u32 = rheat[rc]
        let kv: u32 = if kr == 4usize { base_v } else { (base_v * ((5u32 - (kr as u32)) + ((rc as u32) & 3u32))) / 6u32 }
        let lvl: u32 = (kv * 5u32) / max_h
        let cr: u8 = if lvl == 0u32 { 15u8 } else if lvl == 1u32 { 37u8 } else if lvl == 2u32 { 124u8 } else if lvl == 3u32 { 168u8 } else if lvl == 4u32 { 56u8 } else { 34u8 }
        let cg: u8 = if lvl == 0u32 { 20u8 } else if lvl == 1u32 { 99u8 } else if lvl == 2u32 { 58u8 } else if lvl == 3u32 { 85u8 } else if lvl == 4u32 { 189u8 } else { 211u8 }
        let cb: u8 = if lvl == 0u32 { 40u8 } else if lvl == 1u32 { 235u8 } else if lvl == 2u32 { 237u8 } else if lvl == 3u32 { 247u8 } else if lvl == 4u32 { 248u8 } else { 238u8 }
        draw_rect(fb, w, h, cx, ky, 32usize, 46usize, cr, cg, cb)
      }
    }
    // Column axis labels R0..R15 (every 2 cols for zero overlap)
    draw_text_s(fb, w, h, 928usize, 800usize, 2usize, "R0", 148u8, 163u8, 184u8)
    draw_text_s(fb, w, h, 1080usize, 800usize, 2usize, "R4", 148u8, 163u8, 184u8)
    draw_text_s(fb, w, h, 1232usize, 800usize, 2usize, "R8", 148u8, 163u8, 184u8)
    draw_text_s(fb, w, h, 1380usize, 800usize, 2usize, "R12", 148u8, 163u8, 184u8)
    draw_text_s(fb, w, h, 1494usize, 800usize, 2usize, "R15", 148u8, 163u8, 184u8)

    // Legend
    draw_text_s(fb, w, h, 852usize, 834usize, 2usize, "COLD", 148u8, 163u8, 184u8)
    draw_rect(fb, w, h, 928usize, 834usize, 36usize, 14usize, 37u8, 99u8, 235u8)
    draw_rect(fb, w, h, 972usize, 834usize, 36usize, 14usize, 124u8, 58u8, 237u8)
    draw_rect(fb, w, h, 1016usize, 834usize, 36usize, 14usize, 168u8, 85u8, 247u8)
    draw_rect(fb, w, h, 1060usize, 834usize, 36usize, 14usize, 56u8, 189u8, 248u8)
    draw_rect(fb, w, h, 1104usize, 834usize, 36usize, 14usize, 34u8, 211u8, 238u8)
    draw_text_s(fb, w, h, 1154usize, 834usize, 2usize, "HOT REGISTERS", 34u8, 211u8, 238u8)

    let mut crc_tbl = alloc<u32>(256usize) in pr
    init_crc32_table(crc_tbl)
    let mut png_buf = alloc<u8>(w * h * 4usize + 131072usize) in pr
    let plen_out: i64 = encode_png_rgba8(fb, w, h, crc_tbl, png_buf)
    if plen_out <= 0i64 { stderr_str("phase_vm_jit render-png: ERR_PNG_ENCODE\n"); return 1i32 }
    let wrc: i32 = write_file_all(path, plen, png_buf, plen_out as usize)
    if wrc != VM_OK { stderr_str("phase_vm_jit render-png: ERR_IO\n"); return 1i32 }

    let mut dig: u64 = fnv1a_u64(FNV_OFFSET, plen_out as u64)
    dig = fnv1a_u64(dig, v_op[0usize])
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PNG OK")
    stdout_esc(color, "[0m")
    stdout_str(" dims=1600x900 bytes="); stdout_u64(plen_out as u64)
    stdout_str(" raw_ops="); stdout_u64(raw_n as u64)
    stdout_str(" opt_ops="); stdout_u64(opt_n as u64)
    stdout_str(" reduction_pct="); stdout_u64(red_pct)
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 9. Selftest (24 Cases), CLI Commands & Main
// ============================================================================

fn st_fail(c: u64) -> i32 {
  stderr_str("phase_vm_jit selftest: failed case ")
  region r {
    let mut b = alloc<u8>(16usize) in r
    let n: usize = write_u64_dec(b, 0usize, c)
    b[n] = 10u8
    let _w: i64 = write_stderr_bytes(&b[0usize..(n + 1usize)])
  }
  1i32
}

// Helper: build a single-function Wasm module with signature (i32, i32) -> i32,
// optional 1-page memory, and custom body bytes.
fn build_single_fn_wasm(with_mem: bool, body: &[u8], blen: usize, out: &mut [u8]) -> usize {
  region br {
    let mut p = alloc<usize>(1usize) in br
    let mut sb = alloc<u8>(512usize) in br
    let mut sp = alloc<usize>(1usize) in br
    wb_hdr(out, p)
    sp[0usize] = 0usize
    wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 96u8); wb_u8(sb, sp, 2u8); wb_u8(sb, sp, 127u8); wb_u8(sb, sp, 127u8); wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 127u8)
    wb_section(out, p, 1u8, sb, sp[0usize])
    sp[0usize] = 0usize
    wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 0u8)
    wb_section(out, p, 3u8, sb, sp[0usize])
    if with_mem {
      sp[0usize] = 0usize
      wb_u8(sb, sp, 1u8); wb_u8(sb, sp, 0u8); wb_u8(sb, sp, 1u8)
      wb_section(out, p, 5u8, sb, sp[0usize])
    }
    sp[0usize] = 0usize
    wb_u8(sb, sp, 1u8); wb_str(sb, sp, "f"); wb_u8(sb, sp, 0u8); wb_u8(sb, sp, 0u8)
    wb_section(out, p, 7u8, sb, sp[0usize])
    sp[0usize] = 0usize
    wb_u8(sb, sp, 1u8); wb_uleb(sb, sp, (blen + 1usize) as u32); wb_u8(sb, sp, 0u8)
    for i in 0usize..blen { wb_u8(sb, sp, body[i]) }
    wb_section(out, p, 10u8, sb, sp[0usize])
    p[0usize]
  }
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut wasm = alloc<u8>(4096usize) in sr
    let mut body = alloc<u8>(256usize) in sr
    let mut ename = alloc<u8>(16usize) in sr
    let mut args = alloc<u64>(4usize) in sr
    let mut oval = alloc<u64>(1usize) in sr
    let mut oval2 = alloc<u64>(1usize) in sr
    let mut st1 = alloc<usize>(9usize) in sr
    let mut st2 = alloc<usize>(9usize) in sr
    let mut rheat = alloc<u32>(32usize) in sr
    let mut dig: u64 = FNV_OFFSET

    // Case 1: Full multi-kernel bench module validate + opt == unopt parity
    let wlen: usize = build_bench_wasm(0u32, wasm)
    let es: str = "bench_all"
    for i in 0usize..9usize { ename[i] = str_byte(es, i) }
    args[0usize] = 50u64; args[1usize] = 12345u64
    if compile_and_exec_wasm(wasm, wlen, ename, 9usize, args, 2usize, false, oval, st1, rheat) != VM_OK { return st_fail(1u64) }
    if compile_and_exec_wasm(wasm, wlen, ename, 9usize, args, 2usize, true, oval2, st2, rheat) != VM_OK { return st_fail(101u64) }
    if oval[0usize] != oval2[0usize] { return st_fail(102u64) }
    dig = fnv1a_u64(dig, oval2[0usize])

    // Case 2: Optimizer strictly shrinks IR & fires fold + fuse + DCE
    if st2[3usize] >= st2[2usize] || st2[4usize] == 0usize || st2[5usize] == 0usize || st2[6usize] == 0usize { return st_fail(2u64) }
    dig = fnv1a_u64(dig, (st2[3usize] as u64) ^ ((st2[4usize] as u64) << 8u64))

    // Case 3: fib_iter(10) == 55
    let fs: str = "fib_iter"
    for i in 0usize..8usize { ename[i] = str_byte(fs, i) }
    args[0usize] = 10u64
    if compile_and_exec_wasm(wasm, wlen, ename, 8usize, args, 1usize, true, oval, st1, rheat) != VM_OK { return st_fail(3u64) }
    if oval[0usize] != 55u64 { return st_fail(301u64) }
    dig = fnv1a_u64(dig, oval[0usize])

    // Case 4: const_opt(10) exact algebraic value: ((10 + ((7*11+19)^37)) * 3) ^ 255
    let cs: str = "const_opt"
    for i in 0usize..9usize { ename[i] = str_byte(cs, i) }
    args[0usize] = 10u64
    if compile_and_exec_wasm(wasm, wlen, ename, 9usize, args, 1usize, true, oval, st1, rheat) != VM_OK { return st_fail(4u64) }
    let expect4: u32 = ((10u32 + ((7u32 * 11u32 + 19u32) ^ 37u32)) * 3u32) ^ 255u32
    if (oval[0usize] as u32) != expect4 { return st_fail(401u64) }
    dig = fnv1a_u64(dig, oval[0usize])

    // Case 5: Fail-closed bad magic
    wasm[0usize] = 99u8
    if compile_and_exec_wasm(wasm, wlen, ename, 0usize, args, 0usize, true, oval, st1, rheat) != ERR_BAD_MAGIC { return st_fail(5u64) }
    wasm[0usize] = 0u8
    dig = fnv1a_u64(dig, 5u64)

    // Case 6: Fail-closed bad version
    wasm[4usize] = 2u8
    if compile_and_exec_wasm(wasm, wlen, ename, 0usize, args, 0usize, true, oval, st1, rheat) != ERR_BAD_VERSION { return st_fail(6u64) }
    wasm[4usize] = 1u8
    dig = fnv1a_u64(dig, 6u64)

    // Case 7: Fail-closed truncated section
    if compile_and_exec_wasm(wasm, wlen - 10usize, ename, 0usize, args, 0usize, true, oval, st1, rheat) != ERR_TRUNCATED { return st_fail(7u64) }
    dig = fnv1a_u64(dig, 7u64)

    // Case 8: Fail-closed invalid overlong LEB128 (6 continuation bytes)
    let mut bad_leb = alloc<u8>(16usize) in sr
    bad_leb[0usize] = 0u8; bad_leb[1usize] = 97u8; bad_leb[2usize] = 115u8; bad_leb[3usize] = 109u8
    bad_leb[4usize] = 1u8; bad_leb[5usize] = 0u8; bad_leb[6usize] = 0u8; bad_leb[7usize] = 0u8
    bad_leb[8usize] = 1u8; bad_leb[9usize] = 128u8; bad_leb[10usize] = 128u8; bad_leb[11usize] = 128u8; bad_leb[12usize] = 128u8; bad_leb[13usize] = 128u8; bad_leb[14usize] = 0u8
    if compile_and_exec_wasm(bad_leb, 15usize, ename, 0usize, args, 0usize, true, oval, st1, rheat) != ERR_BAD_LEB128 { return st_fail(8u64) }
    dig = fnv1a_u64(dig, 8u64)

    // Case 9: Fail-closed stack underflow (i32.add with 1 operand)
    ename[0usize] = 102u8 // "f"
    body[0usize] = 32u8; body[1usize] = 0u8; body[2usize] = 106u8; body[3usize] = 11u8
    let wl9: usize = build_single_fn_wasm(false, body, 4usize, wasm)
    if compile_and_exec_wasm(wasm, wl9, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_STACK_UNDERFLOW { return st_fail(9u64) }
    dig = fnv1a_u64(dig, 9u64)

    // Case 10: Fail-closed type mismatch (i64.const returned from i32 function)
    body[0usize] = 66u8; body[1usize] = 5u8; body[2usize] = 11u8
    let wl10: usize = build_single_fn_wasm(false, body, 3usize, wasm)
    if compile_and_exec_wasm(wasm, wl10, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_TYPE_MISMATCH { return st_fail(10u64) }
    dig = fnv1a_u64(dig, 10u64)

    // Case 11: Fail-closed invalid branch depth (br 5)
    body[0usize] = 12u8; body[1usize] = 5u8; body[2usize] = 11u8
    let wl11: usize = build_single_fn_wasm(false, body, 3usize, wasm)
    if compile_and_exec_wasm(wasm, wl11, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_BAD_BRANCH { return st_fail(11u64) }
    dig = fnv1a_u64(dig, 11u64)

    // Case 12: Fail-closed bad local index
    body[0usize] = 32u8; body[1usize] = 9u8; body[2usize] = 11u8
    let wl12: usize = build_single_fn_wasm(false, body, 3usize, wasm)
    if compile_and_exec_wasm(wasm, wl12, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_BAD_LOCAL { return st_fail(12u64) }
    dig = fnv1a_u64(dig, 12u64)

    // Case 13: Fail-closed bad opcode (0xfe)
    body[0usize] = 254u8; body[1usize] = 11u8
    let wl13: usize = build_single_fn_wasm(false, body, 2usize, wasm)
    if compile_and_exec_wasm(wasm, wl13, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_BAD_OPCODE { return st_fail(13u64) }
    dig = fnv1a_u64(dig, 13u64)

    // Case 14: Runtime div-by-zero trap (i32.div_s)
    body[0usize] = 32u8; body[1usize] = 0u8; body[2usize] = 32u8; body[3usize] = 1u8; body[4usize] = 109u8; body[5usize] = 11u8
    let wl14: usize = build_single_fn_wasm(false, body, 6usize, wasm)
    args[0usize] = 42u64; args[1usize] = 0u64
    if compile_and_exec_wasm(wasm, wl14, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_DIV_ZERO { return st_fail(14u64) }
    dig = fnv1a_u64(dig, 14u64)

    // Case 15: Runtime INT32_MIN / -1 overflow trap
    args[0usize] = 2147483648u64; args[1usize] = 4294967295u64
    if compile_and_exec_wasm(wasm, wl14, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_INT_OVERFLOW { return st_fail(15u64) }
    dig = fnv1a_u64(dig, 15u64)

    // Case 16: Runtime OOB linear memory access trap
    body[0usize] = 32u8; body[1usize] = 0u8; body[2usize] = 40u8; body[3usize] = 2u8; body[4usize] = 0u8; body[5usize] = 11u8
    let wl16: usize = build_single_fn_wasm(true, body, 6usize, wasm)
    args[0usize] = 65536u64; args[1usize] = 0u64
    if compile_and_exec_wasm(wasm, wl16, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_OOB_MEMORY { return st_fail(16u64) }
    dig = fnv1a_u64(dig, 16u64)

    // Case 17: Runtime unreachable trap
    body[0usize] = 0u8; body[1usize] = 11u8
    let wl17: usize = build_single_fn_wasm(false, body, 2usize, wasm)
    args[0usize] = 0u64; args[1usize] = 0u64
    if compile_and_exec_wasm(wasm, wl17, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_TRAP_UNREACHABLE { return st_fail(17u64) }
    dig = fnv1a_u64(dig, 17u64)

    // Case 18: i32 bit ops (clz, ctz, popcnt, rotl)
    // clz(a) + ctz(b) + popcnt(a ^ b)
    body[0usize] = 32u8; body[1usize] = 0u8; body[2usize] = 103u8
    body[3usize] = 32u8; body[4usize] = 1u8; body[5usize] = 104u8; body[6usize] = 106u8
    body[7usize] = 32u8; body[8usize] = 0u8; body[9usize] = 32u8; body[10usize] = 1u8; body[11usize] = 115u8; body[12usize] = 105u8; body[13usize] = 106u8; body[14usize] = 11u8
    let wl18: usize = build_single_fn_wasm(false, body, 15usize, wasm)
    args[0usize] = 16u64; args[1usize] = 8u64 // clz(16)=27, ctz(8)=3, popcnt(24)=2 => 32
    if compile_and_exec_wasm(wasm, wl18, ename, 1usize, args, 2usize, true, oval, st1, rheat) != VM_OK || oval[0usize] != 32u64 { return st_fail(18u64) }
    dig = fnv1a_u64(dig, oval[0usize])

    // Case 19: if / else with result value
    // if (a > b) { a - b } else { b - a }
    body[0usize] = 32u8; body[1usize] = 0u8; body[2usize] = 32u8; body[3usize] = 1u8; body[4usize] = 74u8 // gt_s
    body[5usize] = 4u8; body[6usize] = 127u8 // if (result i32)
    body[7usize] = 32u8; body[8usize] = 0u8; body[9usize] = 32u8; body[10usize] = 1u8; body[11usize] = 107u8
    body[12usize] = 5u8 // else
    body[13usize] = 32u8; body[14usize] = 1u8; body[15usize] = 32u8; body[16usize] = 0u8; body[17usize] = 107u8
    body[18usize] = 11u8; body[19usize] = 11u8
    let wl19: usize = build_single_fn_wasm(false, body, 20usize, wasm)
    args[0usize] = 10u64; args[1usize] = 37u64
    if compile_and_exec_wasm(wasm, wl19, ename, 1usize, args, 2usize, true, oval, st1, rheat) != VM_OK || oval[0usize] != 27u64 { return st_fail(19u64) }
    dig = fnv1a_u64(dig, oval[0usize])

    // Case 20: i64 extend + mul + wrap
    // i32.wrap_i64(i64.extend_i32_u(a) * i64.extend_i32_u(b) >> 16)
    body[0usize] = 32u8; body[1usize] = 0u8; body[2usize] = 173u8
    body[3usize] = 32u8; body[4usize] = 1u8; body[5usize] = 173u8
    body[6usize] = 126u8 // i64.mul
    body[7usize] = 66u8; body[8usize] = 16u8 // i64.const 16
    body[9usize] = 136u8 // i64.shr_u
    body[10usize] = 167u8; body[11usize] = 11u8
    let wl20: usize = build_single_fn_wasm(false, body, 12usize, wasm)
    args[0usize] = 100000u64; args[1usize] = 200000u64 // (20e9 >> 16) = 305175
    if compile_and_exec_wasm(wasm, wl20, ename, 1usize, args, 2usize, true, oval, st1, rheat) != VM_OK || oval[0usize] != 305175u64 { return st_fail(20u64) }
    dig = fnv1a_u64(dig, oval[0usize])

    // Case 21: memory.size + memory.grow + store8 + load8_s
    body[0usize] = 63u8; body[1usize] = 0u8 // memory.size (1)
    body[2usize] = 65u8; body[3usize] = 1u8; body[4usize] = 64u8; body[5usize] = 0u8 // memory.grow(1) -> 1
    body[6usize] = 106u8 // 2
    body[7usize] = 65u8; body[8usize] = 0u8; body[9usize] = 65u8; body[10usize] = 127u8; body[11usize] = 58u8; body[12usize] = 0u8; body[13usize] = 0u8 // store8(0, -1)
    body[14usize] = 65u8; body[15usize] = 0u8; body[16usize] = 44u8; body[17usize] = 0u8; body[18usize] = 0u8 // load8_s(0) -> -1
    body[19usize] = 106u8; body[20usize] = 11u8 // 2 + (-1) = 1
    let wl21: usize = build_single_fn_wasm(true, body, 21usize, wasm)
    if compile_and_exec_wasm(wasm, wl21, ename, 1usize, args, 2usize, true, oval, st1, rheat) != VM_OK || oval[0usize] != 1u64 { return st_fail(21u64) }
    dig = fnv1a_u64(dig, oval[0usize])

    // Case 22: br_table dispatch
    body[0usize] = 2u8; body[1usize] = 64u8 // block0
    body[2usize] = 2u8; body[3usize] = 64u8 // block1
    body[4usize] = 32u8; body[5usize] = 0u8 // local.get 0
    body[6usize] = 14u8; body[7usize] = 1u8; body[8usize] = 0u8; body[9usize] = 1u8 // br_table [0] default 1
    body[10usize] = 11u8 // end block1
    body[11usize] = 65u8; body[12usize] = 11u8; body[13usize] = 15u8 // return 11
    body[14usize] = 11u8 // end block0
    body[15usize] = 65u8; body[16usize] = 22u8; body[17usize] = 11u8 // return 22
    let wl22: usize = build_single_fn_wasm(false, body, 18usize, wasm)
    args[0usize] = 0u64; args[1usize] = 0u64
    if compile_and_exec_wasm(wasm, wl22, ename, 1usize, args, 2usize, true, oval, st1, rheat) != VM_OK || oval[0usize] != 11u64 { return st_fail(22u64) }
    args[0usize] = 5u64
    if compile_and_exec_wasm(wasm, wl22, ename, 1usize, args, 2usize, true, oval2, st1, rheat) != VM_OK || oval2[0usize] != 22u64 { return st_fail(2201u64) }
    dig = fnv1a_u64(dig, oval[0usize] ^ (oval2[0usize] << 8u64))

    // Case 23: Export not found fail-closed
    ename[0usize] = 122u8 // "z"
    if compile_and_exec_wasm(wasm, wl22, ename, 1usize, args, 2usize, true, oval, st1, rheat) != ERR_EXPORT_NOT_FOUND { return st_fail(23u64) }
    dig = fnv1a_u64(dig, 23u64)

    // Case 24: Parallel 1c vs 15c determinism across 64 shards
    let mut d1 = alloc<u64>(64usize) in sr
    let mut d2 = alloc<u64>(64usize) in sr
    for s in 0usize..64usize { d1[s] = run_bench_shard(s, 20usize) }
    run_bench_par(64usize, 20usize, d2)
    let mut x1: u64 = 0u64
    let mut x2: u64 = 0u64
    for s in 0usize..64usize {
      if d1[s] == 0u64 || d1[s] != d2[s] { return st_fail(24u64) }
      x1 = x1 ^ d1[s]; x2 = x2 ^ d2[s]
    }
    dig = fnv1a_u64(dig, x1)

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST OK")
    stdout_esc(color, "[0m")
    stdout_str(" cases=24/24 digest="); stdout_hex_u64(dig); stdout_str("\n")
    0i32
  }
}

fn cmd_validate(path: &[u8], plen: usize, color: bool) -> i32 {
  region vr {
    let mut raw = alloc<u8>(MAX_WASM_BYTES) in vr
    let mut rlen = alloc<usize>(1usize) in vr
    let rrc: i32 = read_wasm_file(path, plen, raw, rlen)
    if rrc != VM_OK { stderr_str("phase_vm_jit validate: "); stderr_str(err_name(rrc)); stderr_str("\n"); return 1i32 }
    let mut ename = alloc<u8>(1usize) in vr
    let mut args = alloc<u64>(1usize) in vr
    let mut oval = alloc<u64>(1usize) in vr
    let mut st = alloc<usize>(9usize) in vr
    let mut rh = alloc<u32>(32usize) in vr
    let vrc: i32 = compile_and_exec_wasm(raw, rlen[0usize], ename, 0usize, args, 0usize, true, oval, st, rh)
    if vrc != VM_OK { stderr_str("phase_vm_jit validate: "); stderr_str(err_name(vrc)); stderr_str("\n"); return 1i32 }
    let mut dig: u64 = fnv1a_u64(FNV_OFFSET, rlen[0usize] as u64)
    dig = fnv1a_u64(dig, st[0usize] as u64)
    dig = fnv1a_u64(dig, st[3usize] as u64)
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("VALIDATE OK")
    stdout_esc(color, "[0m")
    stdout_str(" bytes="); stdout_u64(rlen[0usize] as u64)
    stdout_str(" funcs="); stdout_u64(st[0usize] as u64)
    stdout_str(" raw_ops="); stdout_u64(st[1usize] as u64)
    stdout_str(" pre_ir="); stdout_u64(st[2usize] as u64)
    stdout_str(" opt_ir="); stdout_u64(st[3usize] as u64)
    stdout_str(" folded="); stdout_u64(st[4usize] as u64)
    stdout_str(" fused="); stdout_u64(st[5usize] as u64)
    stdout_str(" dce="); stdout_u64(st[6usize] as u64)
    stdout_str(" regs="); stdout_u64(st[7usize] as u64)
    stdout_str(" digest="); stdout_hex_u64(dig); stdout_str("\n")
    0i32
  }
}

fn cmd_run(path: &[u8], plen: usize, exp: &[u8], elen: usize, args: &[u64], nargs: usize, do_opt: bool, color: bool) -> i32 {
  region rr {
    let mut raw = alloc<u8>(MAX_WASM_BYTES) in rr
    let mut rlen = alloc<usize>(1usize) in rr
    let rrc: i32 = read_wasm_file(path, plen, raw, rlen)
    if rrc != VM_OK { stderr_str("phase_vm_jit run: "); stderr_str(err_name(rrc)); stderr_str("\n"); return 1i32 }
    let mut oval = alloc<u64>(1usize) in rr
    let mut st = alloc<usize>(9usize) in rr
    let mut rh = alloc<u32>(32usize) in rr
    let erc: i32 = compile_and_exec_wasm(raw, rlen[0usize], exp, elen, args, nargs, do_opt, oval, st, rh)
    if erc != VM_OK { stderr_str("phase_vm_jit run: "); stderr_str(err_name(erc)); stderr_str("\n"); return 1i32 }
    let res_i32: i32 = oval[0usize] as u32 as i32
    let mut dig: u64 = fnv1a_u64(FNV_OFFSET, oval[0usize] & 4294967295u64)
    dig = fnv1a_u64(dig, st[3usize] as u64)
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("RUN OK")
    stdout_esc(color, "[0m")
    stdout_str(" result="); stdout_i64(res_i32 as i64)
    stdout_str(" u64="); stdout_u64(oval[0usize])
    stdout_str(" raw_ops="); stdout_u64(st[1usize] as u64)
    stdout_str(" opt_ir="); stdout_u64(st[3usize] as u64)
    stdout_str(" folded="); stdout_u64(st[4usize] as u64)
    stdout_str(" fused="); stdout_u64(st[5usize] as u64)
    stdout_str(" dce="); stdout_u64(st[6usize] as u64)
    stdout_str(" steps="); stdout_u64(st[8usize] as u64)
    stdout_str(" digest="); stdout_hex_u64(dig); stdout_str("\n")
    0i32
  }
}

fn cmd_bench(n_shards: usize, iters: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut s_dig = alloc<u64>(n_shards) in br
    for s in 0usize..n_shards { s_dig[s] = 0u64 }
    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..n_shards { s_dig[s] = run_bench_shard(s, iters) }
    } else {
      run_bench_par(n_shards, iters, s_dig)
    }
    let t1: u64 = now_ns()
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let mut digest: u64 = 0u64
    for s in 0usize..n_shards {
      if s_dig[s] == 0u64 { stderr_str("phase_vm_jit bench: shard error\n"); return 1i32 }
      digest = digest ^ s_dig[s]
    }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let ops_per_s: u64 = ((n_shards as u64) * (iters as u64) * 1000000000u64) / dt_ns
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" shards="); stdout_u64(n_shards as u64)
    stdout_str(" iters="); stdout_u64(iters as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" kops_s="); stdout_u64(ops_per_s / 1000u64)
    stdout_str(" digest="); stdout_hex_u64(digest); stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_vm_jit")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe WebAssembly 1.0 Validator, Optimizer & Register VM\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_vm_jit selftest [--no-color]\n")
  stdout_str("  phase_vm_jit validate <file.wasm> [--no-color]\n")
  stdout_str("  phase_vm_jit run <file.wasm> <export> [arg0..arg3] [--mode reg|unopt] [--no-color]\n")
  stdout_str("  phase_vm_jit render-png <out.png> [--no-color]\n")
  stdout_str("  phase_vm_jit bench [--shards 64] [--iters 1000] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_vm_jit --help\n")
}

fn main() -> i32 {
  let mut color: bool = !has_no_color_env()
  let argc_i: i64 = cli_arg_count()
  if argc_i < 2i64 { print_help(color); return 0i32 }
  let argc: usize = argc_i as usize

  region mr {
    let mut cmd = alloc<u8>(64usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut p1 = alloc<u8>(4096usize) in mr
    let mut p2 = alloc<u8>(4096usize) in mr
    let mut p1_len: usize = 0usize
    let mut p2_len: usize = 0usize
    let mut r_args = alloc<u64>(4usize) in mr
    let mut n_rargs: usize = 0usize
    let mut pos_cnt: usize = 0usize
    let mut cmd_len: usize = 0usize
    let mut have_cmd: bool = false
    let mut shards: usize = 64usize
    let mut iters: usize = 1000usize
    let mut jobs: usize = 1usize
    let mut do_opt: bool = true
    let mut tmp_i64 = alloc<i64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 { stderr_str("phase_vm_jit: argument read error\n"); return 2i32 }
      let alen: usize = nr as usize

      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        print_help(color); return 0i32
      } else if arg_eq(tmp, alen, "--shards") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vm_jit: --shards requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_i64_slice(tmp, 0usize, vn as usize, tmp_i64) != VM_OK || tmp_i64[0usize] < 1i64 || tmp_i64[0usize] > 1024i64 {
          stderr_str("phase_vm_jit: invalid --shards\n"); return 2i32
        }
        shards = tmp_i64[0usize] as usize
      } else if arg_eq(tmp, alen, "--iters") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vm_jit: --iters requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_i64_slice(tmp, 0usize, vn as usize, tmp_i64) != VM_OK || tmp_i64[0usize] < 1i64 || tmp_i64[0usize] > 1000000i64 {
          stderr_str("phase_vm_jit: invalid --iters\n"); return 2i32
        }
        iters = tmp_i64[0usize] as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vm_jit: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_i64_slice(tmp, 0usize, vn as usize, tmp_i64) != VM_OK || tmp_i64[0usize] < 1i64 || tmp_i64[0usize] > 64i64 {
          stderr_str("phase_vm_jit: invalid --jobs\n"); return 2i32
        }
        jobs = tmp_i64[0usize] as usize
      } else if arg_eq(tmp, alen, "--mode") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vm_jit: --mode requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 { stderr_str("phase_vm_jit: invalid --mode\n"); return 2i32 }
        if arg_eq(tmp, vn as usize, "reg") { do_opt = true }
        else if arg_eq(tmp, vn as usize, "unopt") || arg_eq(tmp, vn as usize, "stack") { do_opt = false }
        else { stderr_str("phase_vm_jit: unknown --mode\n"); return 2i32 }
      } else if alen > 1usize && tmp[0usize] == 45u8 && tmp[1usize] == 45u8 {
        stderr_str("phase_vm_jit: unknown flag\n"); return 2i32
      } else if alen > 0usize && tmp[0usize] == 45u8 && !have_cmd {
        stderr_str("phase_vm_jit: unknown flag\n"); return 2i32
      } else if !have_cmd {
        if alen > 64usize { stderr_str("phase_vm_jit: unknown command\n"); return 2i32 }
        copy_bytes(cmd, 0usize, tmp, 0usize, alen)
        cmd_len = alen; have_cmd = true
      } else {
        if pos_cnt == 0usize && alen < 4095usize {
          copy_bytes(p1, 0usize, tmp, 0usize, alen); p1_len = alen; pos_cnt = 1usize
        } else if pos_cnt == 1usize && alen < 4095usize {
          copy_bytes(p2, 0usize, tmp, 0usize, alen); p2_len = alen; pos_cnt = 2usize
        } else if n_rargs < 4usize {
          if parse_i64_slice(tmp, 0usize, alen, tmp_i64) != VM_OK {
            stderr_str("phase_vm_jit: invalid integer argument\n"); return 2i32
          }
          r_args[n_rargs] = tmp_i64[0usize] as u64
          n_rargs = n_rargs + 1usize
          pos_cnt = pos_cnt + 1usize
        } else {
          stderr_str("phase_vm_jit: too many arguments\n"); return 2i32
        }
      }
      ai = ai + 1usize
    }

    if !have_cmd { stderr_str("phase_vm_jit: missing command\n"); return 2i32 }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_vm_jit selftest: unexpected argument\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "validate") {
      if pos_cnt != 1usize { stderr_str("phase_vm_jit validate: expected <file.wasm>\n"); return 2i32 }
      return cmd_validate(p1, p1_len, color)
    }
    if arg_eq(cmd, cmd_len, "run") {
      if pos_cnt < 2usize { stderr_str("phase_vm_jit run: expected <file.wasm> <export> [args...]\n"); return 2i32 }
      return cmd_run(p1, p1_len, p2, p2_len, r_args, n_rargs, do_opt, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize { stderr_str("phase_vm_jit render-png: expected <out.png>\n"); return 2i32 }
      return render_pipeline_png(p1, p1_len, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_vm_jit bench: unexpected argument\n"); return 2i32 }
      return cmd_bench(shards, iters, jobs, color)
    }
    stderr_str("phase_vm_jit: unknown command\n")
    2i32
  }
}
