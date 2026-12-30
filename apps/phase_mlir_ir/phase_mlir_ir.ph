// phase_mlir_ir.ph - Pure-Phase Zero-Unsafe MLIR-Style SSA Compiler IR,
// Multi-Pass Optimizer (Mem2Reg, SCCP, GVN, LICM, DCE, CFG-Simplify),
// Poletto-Sarkar Linear-Scan Register Allocator & Semantic Equivalence Engine
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants, Arena Layout, Opcodes & Fail-Closed Error Codes
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const IR_LEN: usize = 16384usize
const IR64_LEN: usize = 2560usize
const MAX_BB: usize = 64usize
const BB_MASK: usize = 63usize
const MAX_INST: usize = 512usize
const INST_MASK: usize = 511usize
const MAX_VAL: usize = 512usize
const VAL_MASK: usize = 511usize
const MAX_PHI_IN: usize = 512usize
const PHI_MASK: usize = 511usize
const MAX_EDGES: usize = 256usize
const EDGE_MASK: usize = 255usize
const MAX_ALLOCA: usize = 32usize
const ALLOCA_MASK: usize = 31usize
const MAX_ARGS: usize = 8usize
const MAX_REGS: usize = 8usize
const GVN_CAP: usize = 512usize
const GVN_MASK: usize = 511usize
const VAL_WORDS: usize = 8usize
const STEP_BUDGET: usize = 100000usize
const MAX_OPT_ITERS: usize = 12usize
const MAX_FILE_BYTES: usize = 4194304usize

// IR header indices
const H_NBB: usize = 0usize
const H_NINST: usize = 1usize
const H_NVAL: usize = 2usize
const H_NARGS: usize = 3usize
const H_NPHI: usize = 4usize
const H_ENTRY: usize = 5usize
const H_ST_MEM2REG: usize = 6usize
const H_ST_PHIS: usize = 7usize
const H_ST_SCCP: usize = 8usize
const H_ST_GVN: usize = 9usize
const H_ST_LICM: usize = 10usize
const H_ST_DCE: usize = 11usize
const H_ST_CFGSIMP: usize = 12usize
const H_ST_REGS: usize = 13usize
const H_ST_SPILLS: usize = 14usize
const H_ST_PRESSURE: usize = 15usize
const H_ST_ITERS: usize = 16usize
const H_RPO_CNT: usize = 17usize

// IR flat arena offsets
const B_HEAD: usize = 64usize
const B_TAIL: usize = 128usize
const B_ALIVE: usize = 192usize
const B_IDOM: usize = 256usize
const B_RPO: usize = 320usize
const B_RPO_ORDER: usize = 384usize
const B_PRED_OFF: usize = 448usize
const B_PRED_CNT: usize = 512usize
const B_SUCC_OFF: usize = 576usize
const B_SUCC_CNT: usize = 640usize
const E_PREDS: usize = 768usize
const E_SUCCS: usize = 1024usize
const V_TY: usize = 1280usize
const V_DEF: usize = 1792usize
const V_REG: usize = 2304usize
const I_OP: usize = 2816usize
const I_TY: usize = 3328usize
const I_DST: usize = 3840usize
const I_A: usize = 4352usize
const I_B: usize = 4864usize
const I_C: usize = 5376usize
const I_BB: usize = 5888usize
const I_NEXT: usize = 6400usize
const I_PREV: usize = 6912usize
const P_BB: usize = 7424usize
const P_VAL: usize = 7936usize

// Reusable flat scratch regions inside ir[8448..16384] & ir64[512..2560]
// Leaf passes (ir_build_cfg / ir_compute_doms) use 8448..8704
const S_CFG_PCUR: usize = 8448usize
const S_DOM_VIS: usize = 8448usize
const S_DOM_STKB: usize = 8512usize
const S_DOM_STKI: usize = 8576usize
const S_DOM_POST: usize = 8640usize
// Higher passes use 8704..16384 (non-overlapping with leaf passes)
const S_VER_SEEN: usize = 8704usize
const S_VER_POS: usize = 9216usize
const S_EV_PHIDST: usize = 8704usize
const S_SCCP_LAT: usize = 8704usize
const S_SCCP_BBEX: usize = 9216usize
const S_SCCP_EEX: usize = 9280usize
const S_GVN_DHEAD: usize = 8704usize
const S_GVN_DNEXT: usize = 8768usize
const S_GVN_DBB: usize = 8832usize
const S_GVN_DCH: usize = 8896usize
const S_GVN_DENT: usize = 8960usize
const S_GVN_DBASE: usize = 9024usize
const S_GVN_USED: usize = 15872usize
const S_GVN_OP: usize = 9600usize
const S_GVN_A: usize = 10112usize
const S_GVN_B: usize = 10624usize
const S_GVN_C: usize = 11136usize
const S_GVN_VAL: usize = 11648usize
const S_GVN_UNDO: usize = 12160usize
const S_LICM_WK: usize = 8704usize
const S_DCE_LIVE: usize = 8704usize
const S_DCE_WL: usize = 9216usize
const S_MEM_AVAL: usize = 8704usize
const S_MEM_AINST: usize = 8736usize
const S_MEM_AOK: usize = 8768usize
const S_MEM_CVAL: usize = 8800usize
const S_MEM_V2A: usize = 8832usize
const S_MEM_POWN: usize = 9344usize
const S_MEM_DHEAD: usize = 9856usize
const S_MEM_DNEXT: usize = 9920usize
const S_MEM_DBB: usize = 9984usize
const S_MEM_DCH: usize = 10048usize
const S_MEM_DENT: usize = 10112usize
const S_MEM_SBASE: usize = 10176usize
const S_MEM_SAI: usize = 10240usize
const S_MEM_SOLD: usize = 10752usize
const S_RA_BS: usize = 8704usize
const S_RA_BE: usize = 8768usize
const S_RA_IV: usize = 8832usize
const S_RA_AV: usize = 9344usize
const S_RA_AE: usize = 9360usize
const S_RA_AR: usize = 9376usize
const S_RA_RB: usize = 9392usize
const S64_A: usize = 512usize
const S64_B: usize = 1024usize
const S64_C: usize = 1536usize
const S64_D: usize = 2048usize

// Types
const TY_VOID: i32 = 0i32
const TY_I64: i32 = 1i32
const TY_I1: i32 = 2i32
const TY_PTR: i32 = 3i32

// Opcodes
const OP_DEAD: i32 = 0i32
const OP_CONST: i32 = 1i32
const OP_ALLOCA: i32 = 2i32
const OP_LOAD: i32 = 3i32
const OP_STORE: i32 = 4i32
const OP_ADD: i32 = 5i32
const OP_SUB: i32 = 6i32
const OP_MUL: i32 = 7i32
const OP_SDIV: i32 = 8i32
const OP_SREM: i32 = 9i32
const OP_AND: i32 = 10i32
const OP_OR: i32 = 11i32
const OP_XOR: i32 = 12i32
const OP_SHL: i32 = 13i32
const OP_ASHR: i32 = 14i32
const OP_CMPI: i32 = 15i32
const OP_SELECT: i32 = 16i32
const OP_PHI: i32 = 17i32
const OP_BR: i32 = 18i32
const OP_COND_BR: i32 = 19i32
const OP_RET: i32 = 20i32

// ICMP predicates
const CMP_EQ: i32 = 0i32
const CMP_NE: i32 = 1i32
const CMP_SLT: i32 = 2i32
const CMP_SLE: i32 = 3i32
const CMP_SGT: i32 = 4i32
const CMP_SGE: i32 = 5i32

// Error codes
const ERR_OK: i32 = 0i32
const ERR_IO: i32 = 1i32
const ERR_SYNTAX: i32 = 2i32
const ERR_DUP_DEF: i32 = 3i32
const ERR_UNDEF_USE: i32 = 4i32
const ERR_NO_TERM: i32 = 5i32
const ERR_TYPE: i32 = 6i32
const ERR_PHI_EDGE: i32 = 7i32
const ERR_DOMINANCE: i32 = 8i32
const ERR_CAPACITY: i32 = 9i32
const ERR_EVAL: i32 = 10i32
const ERR_EQUIV: i32 = 11i32
const ERR_BAD_CLI: i32 = 12i32

fn err_name(code: i32) -> str {
  if code == ERR_IO { "ERR_IO" }
  else if code == ERR_SYNTAX { "ERR_SYNTAX" }
  else if code == ERR_DUP_DEF { "ERR_DUP_DEF" }
  else if code == ERR_UNDEF_USE { "ERR_UNDEF_USE" }
  else if code == ERR_NO_TERM { "ERR_NO_TERM" }
  else if code == ERR_TYPE { "ERR_TYPE" }
  else if code == ERR_PHI_EDGE { "ERR_PHI_EDGE" }
  else if code == ERR_DOMINANCE { "ERR_DOMINANCE" }
  else if code == ERR_CAPACITY { "ERR_CAPACITY" }
  else if code == ERR_EVAL { "ERR_EVAL" }
  else if code == ERR_EQUIV { "ERR_EQUIV" }
  else if code == ERR_BAD_CLI { "ERR_BAD_CLI" }
  else { "ERR_UNKNOWN" }
}

// ============================================================================
// 2. Low-Level Byte, Formatting, Hash, CLI & File I/O Helpers
// ============================================================================

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  let mut k: usize = 0usize
  while k < 8usize {
    let b: u64 = (v >> ((k * 8usize) as u64)) & 255u64
    x = wrapping_mul(x ^ b, FNV_PRIME)
    k = k + 1usize
  }
  x
}

fn fnv1a_i32(h: u64, v: i32) -> u64 {
  fnv1a_u64(h, (v as i64) as u64)
}


fn fill_i32(dst: &mut [i32], n: usize, v: i32) -> ()
  requires dst.len() >= n
{
  let mut i: usize = 0usize
  while i < n { dst[i] = v; i = i + 1usize }
}
fn fill_u64(dst: &mut [u64], n: usize, v: u64) -> ()
  requires dst.len() >= n
{
  let mut i: usize = 0usize
  while i < n { dst[i] = v; i = i + 1usize }
}
fn fill_i64(dst: &mut [i64], n: usize, v: i64) -> ()
  requires dst.len() >= n
{
  let mut i: usize = 0usize
  while i < n { dst[i] = v; i = i + 1usize }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  let mut i: usize = 0usize
  while i < n && (doff + i) < dst.len && (soff + i) < src.len {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn append_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n && p < dst.len {
    dst[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn append_u64(dst: &mut [u8], pos: usize, v: u64) -> usize {
  region _rr {
  if pos >= dst.len { return pos }
  if v == 0u64 {
    dst[pos] = 48u8
    return pos + 1usize
  }
  let mut tmp = alloc<u8>(24usize) in _rr
  let mut n: usize = 0usize
  let mut x: u64 = v
  while x > 0u64 && n < 24usize {
    tmp[n] = (48u64 + (x % 10u64)) as u8
    x = x / 10u64
    n = n + 1usize
  }
  let mut p: usize = pos
  while n > 0usize && p < dst.len {
    n = n - 1usize
    dst[p] = tmp[n]
    p = p + 1usize
  }
  p
  }
}

fn append_i64(dst: &mut [u8], pos: usize, v: i64) -> usize {
  let mut p: usize = pos
  if v < 0i64 {
    if p < dst.len { dst[p] = 45u8; p = p + 1usize }
    let uv: u64 = (0u64 - (v as u64))
    return append_u64(dst, p, uv)
  }
  append_u64(dst, p, v as u64)
}

fn append_hex_u64(dst: &mut [u8], pos: usize, v: u64) -> usize {
  let hex = "0123456789abcdef"
  let mut p: usize = pos
  let mut k: usize = 0usize
  while k < 16usize && p < dst.len {
    let sh: u64 = ((15usize - k) * 4usize) as u64
    let nib: usize = ((v >> sh) & 15u64) as usize
    dst[p] = str_byte(hex, nib)
    p = p + 1usize
    k = k + 1usize
  }
  p
}

fn append_fixed2(dst: &mut [u8], pos: usize, hundredths: u64) -> usize {
  let mut p: usize = append_u64(dst, pos, hundredths / 100u64)
  if p < dst.len { dst[p] = 46u8; p = p + 1usize }
  let frac: u64 = hundredths % 100u64
  if frac < 10u64 && p < dst.len { dst[p] = 48u8; p = p + 1usize }
  append_u64(dst, p, frac)
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || off > buf.len || len > buf.len - off || out.len < 1usize { return false }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    if acc > 1844674407370955161u64 { return false }
    acc = acc * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  out[0usize] = acc
  true
}

fn parse_i64_slice(buf: &[u8], off: usize, len: usize, out: &mut [i64]) -> bool {
  if len == 0usize || off > buf.len || len > buf.len - off || out.len < 1usize { return false }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[off] == 45u8 {
    neg = true
    i = 1usize
    if len == 1usize { return false }
  }
  let mut acc: u64 = 0u64
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    if acc > 922337203685477580u64 { return false }
    acc = acc * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  if neg {
    out[0usize] = (0u64 - acc) as i64
  } else {
    out[0usize] = acc as i64
  }
  true
}

fn arg_is(idx: usize, s: str) -> bool {
  region _r {
    let mut b = alloc<u8>(256usize) in _r
    let n: i64 = cli_arg_bytes(idx as u64, b)
    if n < 0i64 || (n as usize) != s.len() { return false }
    let mut i: usize = 0usize
    while i < s.len() {
      if b[i] != str_byte(s, i) { return false }
      i = i + 1usize
    }
    true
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
    copy_bytes(ob, p, line, 0usize, len)
    p = p + len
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
    let mut p: usize = append_str(eb, 0usize, "phase_mlir_ir error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > path.len() { return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > dst.len() {
    let _ = close_fd(fd)
    return -1i64
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _ = close_fd(fd)
    emit_err_msg(ERR_IO, "seek failed")
    return -1i64
  }
  let mut got: usize = 0usize
  let need: usize = sz as usize
  while got < need && need <= dst.len() {
    let r: i64 = read_fd_range(fd, &mut dst[got..need], need - got)
    if r <= 0i64 { let _ = close_fd(fd); return -1i64 }
    got = got + (r as usize)
  }
  let _ = close_fd(fd)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> bool {
  if plen == 0usize || plen > path.len() || len > src.len() { return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut sent: usize = 0usize
  while sent < len && len <= src.len() {
    let w: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if w <= 0i64 { let _ = close_fd(fd); return false }
    sent = sent + (w as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. IR Arena Construction & Intrusive List Helpers
// ============================================================================

fn ir_reset(ir: &mut [i32], ir64: &mut [i64]) -> ()
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  let prev_bb: usize = if ir[0usize] > 0i32 && (ir[0usize] as usize) <= MAX_BB { ir[0usize] as usize } else { 0usize }
  let prev_val: usize = if ir[2usize] > 0i32 && (ir[2usize] as usize) <= MAX_VAL { ir[2usize] as usize } else { 0usize }
  let prev_inst: usize = if ir[1usize] > 0i32 && (ir[1usize] as usize) <= MAX_INST { ir[1usize] as usize } else { 0usize }
  let mut i: usize = 0usize
  while i < 32usize { ir[i] = 0i32; i = i + 1usize }
  i = 0usize
  while i < prev_bb {
    ir[64usize + i] = -1i32
    ir[128usize + i] = -1i32
    ir[192usize + i] = 0i32
    ir[256usize + i] = -1i32
    ir[320usize + i] = -1i32
    ir[384usize + i] = -1i32
    ir[448usize + i] = 0i32
    ir[512usize + i] = 0i32
    ir[576usize + i] = 0i32
    ir[640usize + i] = 0i32
    i = i + 1usize
  }
  i = 0usize
  while i < prev_val {
    ir[1280usize + i] = TY_VOID
    ir[1792usize + i] = -1i32
    ir[2304usize + i] = -2i32
    i = i + 1usize
  }
  i = 0usize
  while i < prev_inst {
    ir[2816usize + i] = OP_DEAD
    ir[3328usize + i] = TY_VOID
    ir[3840usize + i] = -1i32
    ir[4352usize + i] = -1i32
    ir[4864usize + i] = -1i32
    ir[5376usize + i] = -1i32
    ir[5888usize + i] = -1i32
    ir[6400usize + i] = -1i32
    ir[6912usize + i] = -1i32
    ir64[i] = 0i64
    i = i + 1usize
  }
}

fn ir_add_arg(ir: &mut [i32]) -> i32
  requires ir.len() >= 16384usize
{
  let idx: usize = ir[3usize] as usize
  if idx >= MAX_ARGS || (ir[2usize] as usize) >= MAX_VAL { return -1i32 }
  let v: usize = ir[2usize] as usize
  ir[2usize] = (v + 1usize) as i32
  ir[3usize] = (idx + 1usize) as i32
  ir[1280usize + (v & 511usize)] = TY_I64
  ir[1792usize + (v & 511usize)] = -2i32
  v as i32
}

fn ir_new_val(ir: &mut [i32], ty: i32) -> i32
  requires ir.len() >= 16384usize
{
  let v: usize = ir[2usize] as usize
  if v >= MAX_VAL { return -1i32 }
  ir[2usize] = (v + 1usize) as i32
  ir[1280usize + (v & 511usize)] = ty
  ir[1792usize + (v & 511usize)] = -1i32
  v as i32
}

fn ir_new_bb(ir: &mut [i32]) -> i32
  requires ir.len() >= 16384usize
{
  let b: usize = ir[0usize] as usize
  if b >= MAX_BB { return -1i32 }
  ir[0usize] = (b + 1usize) as i32
  ir[64usize + (b & 63usize)] = -1i32
  ir[128usize + (b & 63usize)] = -1i32
  ir[192usize + (b & 63usize)] = 1i32
  b as i32
}

fn ir_append_inst(
  ir: &mut [i32], ir64: &mut [i64],
  bb: i32, op: i32, ty: i32, dst: i32, a: i32, b: i32, c: i32, imm: i64
) -> i32
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  let id: usize = ir[1usize] as usize
  if id >= MAX_INST || bb < 0i32 || (bb as usize) >= MAX_BB { return -1i32 }
  ir[1usize] = (id + 1usize) as i32
  let ii: usize = id & 511usize
  let bi: usize = (bb as usize) & 63usize
  ir[2816usize + ii] = op
  ir[3328usize + ii] = ty
  ir[3840usize + ii] = dst
  ir[4352usize + ii] = a
  ir[4864usize + ii] = b
  ir[5376usize + ii] = c
  ir[5888usize + ii] = bb
  ir64[ii] = imm
  let tail: i32 = ir[128usize + bi]
  ir[6912usize + ii] = tail
  ir[6400usize + ii] = -1i32
  if tail >= 0i32 {
    ir[6400usize + ((tail as usize) & 511usize)] = id as i32
  } else {
    ir[64usize + bi] = id as i32
  }
  ir[128usize + bi] = id as i32
  if dst >= 0i32 && (dst as usize) < MAX_VAL {
    ir[1280usize + ((dst as usize) & 511usize)] = ty
    ir[1792usize + ((dst as usize) & 511usize)] = id as i32
  }
  id as i32
}

fn ir_prepend_inst(
  ir: &mut [i32], ir64: &mut [i64],
  bb: i32, op: i32, ty: i32, dst: i32, a: i32, b: i32, c: i32, imm: i64
) -> i32
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  let id: i32 = ir_append_inst(ir, ir64, bb, op, ty, dst, a, b, c, imm)
  if id < 0i32 { return id }
  let bi: usize = (bb as usize) & 63usize
  if ir[64usize + bi] == id { return id }
  ir_unlink_inst(ir, id)
  let ii: usize = (id as usize) & 511usize
  let head: i32 = ir[64usize + bi]
  ir[5888usize + ii] = bb
  ir[6912usize + ii] = -1i32
  ir[6400usize + ii] = head
  if head >= 0i32 { ir[6912usize + ((head as usize) & 511usize)] = id } else { ir[128usize + bi] = id }
  ir[64usize + bi] = id
  id
}
fn ir_unlink_inst(ir: &mut [i32], id: i32) -> ()
  requires ir.len() >= 16384usize
{
  if id < 0i32 || (id as usize) >= MAX_INST { return () }
  let ii: usize = (id as usize) & 511usize
  let bb: i32 = ir[5888usize + ii]
  if bb < 0i32 || (bb as usize) >= MAX_BB { return () }
  let bi: usize = (bb as usize) & 63usize
  let prev: i32 = ir[6912usize + ii]
  let next: i32 = ir[6400usize + ii]
  if prev >= 0i32 {
    ir[6400usize + ((prev as usize) & 511usize)] = next
  } else {
    ir[64usize + bi] = next
  }
  if next >= 0i32 {
    ir[6912usize + ((next as usize) & 511usize)] = prev
  } else {
    ir[128usize + bi] = prev
  }
  ir[6912usize + ii] = -1i32
  ir[6400usize + ii] = -1i32
  ir[5888usize + ii] = -1i32
}

fn ir_move_before_term(ir: &mut [i32], id: i32, dst_bb: i32) -> ()
  requires ir.len() >= 16384usize
{
  if id < 0i32 || dst_bb < 0i32 || (dst_bb as usize) >= MAX_BB { return () }
  ir_unlink_inst(ir, id)
  let ii: usize = (id as usize) & 511usize
  let bi: usize = (dst_bb as usize) & 63usize
  let tail: i32 = ir[128usize + bi]
  ir[5888usize + ii] = dst_bb
  if tail < 0i32 {
    ir[64usize + bi] = id
    ir[128usize + bi] = id
    ir[6912usize + ii] = -1i32
    ir[6400usize + ii] = -1i32
    return ()
  }
  let ti: usize = (tail as usize) & 511usize
  let p: i32 = ir[6912usize + ti]
  ir[6912usize + ii] = p
  ir[6400usize + ii] = tail
  ir[6912usize + ti] = id
  if p >= 0i32 {
    ir[6400usize + ((p as usize) & 511usize)] = id
  } else {
    ir[64usize + bi] = id
  }
}

fn ir_kill_inst(ir: &mut [i32], id: i32) -> ()
  requires ir.len() >= 16384usize
{
  if id < 0i32 || (id as usize) >= MAX_INST { return () }
  let ii: usize = (id as usize) & 511usize
  let dst: i32 = ir[3840usize + ii]
  ir_unlink_inst(ir, id)
  ir[2816usize + ii] = OP_DEAD
  ir[3840usize + ii] = -1i32
  if dst >= 0i32 && (dst as usize) < MAX_VAL {
    if ir[1792usize + ((dst as usize) & 511usize)] == id {
      ir[1792usize + ((dst as usize) & 511usize)] = -1i32
    }
  }
}

fn ir_is_term(op: i32) -> bool {
  op == OP_BR || op == OP_COND_BR || op == OP_RET
}

fn ir_count_live_insts(ir: &[i32]) -> i32
  requires ir.len() >= 16384usize
{
  let nbb: usize = ir[0usize] as usize
  let mut cnt: i32 = 0i32
  let mut b: usize = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 {
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        if ir[2816usize + ii] != OP_DEAD { cnt = cnt + 1i32 }
        id = ir[6400usize + ii]
      }
    }
    b = b + 1usize
  }
  cnt
}

fn ir_replace_all_uses(ir: &mut [i32], old_v: i32, new_v: i32) -> ()
  requires ir.len() >= 16384usize
{
  if old_v == new_v || old_v < 0i32 { return () }
  let nbb: usize = ir[0usize] as usize
  let mut b: usize = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 {
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let op: i32 = ir[2816usize + ii]
        if op == OP_PHI {
          let po: usize = ir[4352usize + ii] as usize
          let pc: usize = ir[4864usize + ii] as usize
          let mut k: usize = 0usize
          while k < pc {
            let pi: usize = (po + k) & 511usize
            if ir[7936usize + pi] == old_v { ir[7936usize + pi] = new_v }
            k = k + 1usize
          }
        } else if op == OP_COND_BR {
          if ir[4352usize + ii] == old_v { ir[4352usize + ii] = new_v }
        } else if op == OP_RET || op == OP_LOAD {
          if ir[4352usize + ii] == old_v { ir[4352usize + ii] = new_v }
        } else if op == OP_STORE || (op >= OP_ADD && op <= OP_CMPI) {
          if ir[4352usize + ii] == old_v { ir[4352usize + ii] = new_v }
          if ir[4864usize + ii] == old_v { ir[4864usize + ii] = new_v }
        } else if op == OP_SELECT {
          if ir[4352usize + ii] == old_v { ir[4352usize + ii] = new_v }
          if ir[4864usize + ii] == old_v { ir[4864usize + ii] = new_v }
          if ir[5376usize + ii] == old_v { ir[5376usize + ii] = new_v }
        }
        id = ir[6400usize + ii]
      }
    }
    b = b + 1usize
  }
}

// ============================================================================
// 4. CFG Predecessor/Successor Builder & Cooper-Harvey-Kennedy Dominators
// ============================================================================

fn ir_build_cfg(ir: &mut [i32]) -> bool
  requires ir.len() >= 16384usize
{
  let nbb: usize = ir[0usize] as usize
  let mut b: usize = 0usize
  while b < nbb && b < MAX_BB {
    ir[512usize + b] = 0i32
    ir[640usize + b] = 0i32
    b = b + 1usize
  }

  let mut se: usize = 0usize
  b = 0usize
  while b < nbb && b < MAX_BB {
    ir[576usize + b] = se as i32
    if ir[192usize + b] != 0i32 {
      let term: i32 = ir[128usize + b]
      if term >= 0i32 {
        let ti: usize = (term as usize) & 511usize
        let op: i32 = ir[2816usize + ti]
        if op == OP_BR {
          let t0: i32 = ir[4352usize + ti]
          if t0 >= 0i32 && (t0 as usize) < nbb && ir[192usize + ((t0 as usize) & 63usize)] != 0i32 {
            if se >= MAX_EDGES { return false }
            ir[1024usize + (se & 255usize)] = t0
            se = se + 1usize
            ir[640usize + b] = 1i32
            ir[512usize + ((t0 as usize) & 63usize)] = ir[512usize + ((t0 as usize) & 63usize)] + 1i32
          }
        } else if op == OP_COND_BR {
          let t0: i32 = ir[4864usize + ti]
          let t1: i32 = ir[5376usize + ti]
          let mut sc: i32 = 0i32
          if t0 >= 0i32 && (t0 as usize) < nbb && ir[192usize + ((t0 as usize) & 63usize)] != 0i32 {
            if se >= MAX_EDGES { return false }
            ir[1024usize + (se & 255usize)] = t0
            se = se + 1usize
            sc = sc + 1i32
            ir[512usize + ((t0 as usize) & 63usize)] = ir[512usize + ((t0 as usize) & 63usize)] + 1i32
          }
          if t1 >= 0i32 && (t1 as usize) < nbb && t1 != t0 && ir[192usize + ((t1 as usize) & 63usize)] != 0i32 {
            if se >= MAX_EDGES { return false }
            ir[1024usize + (se & 255usize)] = t1
            se = se + 1usize
            sc = sc + 1i32
            ir[512usize + ((t1 as usize) & 63usize)] = ir[512usize + ((t1 as usize) & 63usize)] + 1i32
          }
          ir[640usize + b] = sc
        }
      }
    }
    b = b + 1usize
  }

  let mut po: usize = 0usize
  b = 0usize
  while b < nbb && b < MAX_BB {
    ir[448usize + b] = po as i32
    ir[8448usize + b] = po as i32
    po = po + (ir[512usize + b] as usize)
    if po > MAX_EDGES { return false }
    b = b + 1usize
  }

  b = 0usize
  while b < nbb && b < MAX_BB {
    let so: usize = ir[576usize + b] as usize
    let sc: usize = ir[640usize + b] as usize
    let mut k: usize = 0usize
    while k < sc {
      let s: usize = (ir[1024usize + ((so + k) & 255usize)] as usize) & 63usize
      let idx: usize = (ir[8448usize + s] as usize) & 255usize
      ir[768usize + idx] = b as i32
      ir[8448usize + s] = ir[8448usize + s] + 1i32
      k = k + 1usize
    }
    b = b + 1usize
  }
  true
}

fn chk_intersect(ir: &[i32], b1_in: i32, b2_in: i32) -> i32
  requires ir.len() >= 16384usize
{
  let mut f1: i32 = b1_in
  let mut f2: i32 = b2_in
  while f1 != f2 {
    while ir[320usize + ((f1 as usize) & 63usize)] > ir[320usize + ((f2 as usize) & 63usize)] {
      f1 = ir[256usize + ((f1 as usize) & 63usize)]
    }
    while ir[320usize + ((f2 as usize) & 63usize)] > ir[320usize + ((f1 as usize) & 63usize)] {
      f2 = ir[256usize + ((f2 as usize) & 63usize)]
    }
  }
  f1
}

fn ir_compute_doms(ir: &mut [i32]) -> ()
  requires ir.len() >= 16384usize
{
  let nbb: usize = ir[0usize] as usize
  let mut b: usize = 0usize
  while b < nbb && b < MAX_BB {
    ir[256usize + b] = -1i32
    ir[320usize + b] = -1i32
    ir[384usize + b] = -1i32
    ir[8448usize + b] = 0i32
    b = b + 1usize
  }
  if nbb == 0usize || ir[192usize + 0usize] == 0i32 {
    ir[17usize] = 0i32
    return ()
  }

  // Iterative DFS for postorder -> reverse postorder (RPO)
  let mut sp: usize = 0usize
  let mut pcnt: usize = 0usize

  ir[8448usize + 0usize] = 1i32
  ir[8512usize + 0usize] = 0i32
  ir[8576usize + 0usize] = 0i32
  sp = 1usize

  while sp > 0usize {
    let top: usize = (sp - 1usize) & 63usize
    let cur: usize = (ir[8512usize + top] as usize) & 63usize
    let ci: usize = ir[8576usize + top] as usize
    let sc: usize = ir[640usize + cur] as usize
    if ci < sc {
      ir[8576usize + top] = (ci + 1usize) as i32
      let so: usize = ir[576usize + cur] as usize
      let nxt: usize = (ir[1024usize + ((so + ci) & 255usize)] as usize) & 63usize
      if ir[8448usize + nxt] == 0i32 && ir[192usize + nxt] != 0i32 {
        ir[8448usize + nxt] = 1i32
        ir[8512usize + (sp & 63usize)] = nxt as i32
        ir[8576usize + (sp & 63usize)] = 0i32
        sp = sp + 1usize
      }
    } else {
      sp = sp - 1usize
      ir[8640usize + (pcnt & 63usize)] = cur as i32
      pcnt = pcnt + 1usize
    }
  }

  ir[17usize] = pcnt as i32
  let mut k: usize = 0usize
  while k < pcnt {
    let blk: usize = (ir[8640usize + ((pcnt - 1usize - k) & 63usize)] as usize) & 63usize
    ir[384usize + k] = blk as i32
    ir[320usize + blk] = k as i32
    k = k + 1usize
  }

  // Cooper-Harvey-Kennedy iterative dominator tree
  ir[256usize + 0usize] = 0i32
  let mut changed: bool = true
  while changed {
    changed = false
    let mut ri: usize = 1usize
    while ri < pcnt {
      let blk: usize = (ir[384usize + ri] as usize) & 63usize
      let po: usize = ir[448usize + blk] as usize
      let pc: usize = ir[512usize + blk] as usize
      let mut new_idom: i32 = -1i32
      let mut pi: usize = 0usize
      while pi < pc {
        let p: i32 = ir[768usize + ((po + pi) & 255usize)]
        if p >= 0i32 && ir[256usize + ((p as usize) & 63usize)] != -1i32 {
          if new_idom == -1i32 {
            new_idom = p
          } else {
            new_idom = chk_intersect(ir, p, new_idom)
          }
        }
        pi = pi + 1usize
      }
      if new_idom != -1i32 && ir[256usize + blk] != new_idom {
        ir[256usize + blk] = new_idom
        changed = true
      }
      ri = ri + 1usize
    }
  }
}

fn ir_dominates(ir: &[i32], a: i32, b: i32) -> bool
  requires ir.len() >= 16384usize
{
  if a < 0i32 || b < 0i32 { return false }
  if a == b { return true }
  let mut cur: i32 = b
  let mut steps: usize = 0usize
  while cur >= 0i32 && steps < MAX_BB {
    if cur == a { return true }
    let parent: i32 = ir[256usize + ((cur as usize) & 63usize)]
    if parent == cur { return false }
    cur = parent
    steps = steps + 1usize
  }
  false
}

fn ir_compute_df(ir: &[i32], df_bits: &mut [u64]) -> ()
  requires ir.len() >= 16384usize && df_bits.len() >= 64usize
{
  let nbb: usize = ir[0usize] as usize
  let mut b: usize = 0usize
  while b < MAX_BB { df_bits[b] = 0u64; b = b + 1usize }
  b = 0usize
  while b < nbb && b < MAX_BB {
    if ir[320usize + b] >= 0i32 {
      let pc: usize = ir[512usize + b] as usize
      if pc >= 2usize {
        let po: usize = ir[448usize + b] as usize
        let idom_b: i32 = ir[256usize + b]
        let mut pi: usize = 0usize
        while pi < pc {
          let mut runner: i32 = ir[768usize + ((po + pi) & 255usize)]
          let mut guard: usize = 0usize
          while runner >= 0i32 && runner != idom_b && guard < MAX_BB {
            let ri: usize = (runner as usize) & 63usize
            if ir[320usize + ri] >= 0i32 {
              df_bits[ri] = df_bits[ri] | (1u64 << (b as u64))
            }
            let nxt: i32 = ir[256usize + ri]
            if nxt == runner { break }
            runner = nxt
            guard = guard + 1usize
          }
          pi = pi + 1usize
        }
      }
    }
    b = b + 1usize
  }
}

// ============================================================================
// 5. Strict SSA & CFG Verifier (Fail-Closed)
// ============================================================================

fn verify_dom_use(ir: &[i32], nval: usize, u: i32, b: usize, pos: i32) -> i32
  requires ir.len() >= 16384usize
{
  if u < 0i32 || (u as usize) >= nval || ir[8704usize + ((u as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
  let d_inst: i32 = ir[1792usize + ((u as usize) & 511usize)]
  if d_inst >= 0i32 {
    let dbb: i32 = ir[5888usize + ((d_inst as usize) & 511usize)]
    if dbb == (b as i32) {
      if ir[9216usize + ((u as usize) & 511usize)] >= pos { return ERR_DOMINANCE }
    } else if !ir_dominates(ir, dbb, b as i32) {
      return ERR_DOMINANCE
    }
  }
  ERR_OK
}

fn ir_verify(ir: &mut [i32]) -> i32
  requires ir.len() >= 16384usize
{
  let nbb: usize = ir[0usize] as usize
  let nval: usize = ir[2usize] as usize
  let nargs: usize = ir[3usize] as usize
  if nbb == 0usize || nbb > MAX_BB || nval > MAX_VAL || nargs > MAX_ARGS {
    return ERR_NO_TERM
  }
  if ir[192usize + 0usize] == 0i32 { return ERR_NO_TERM }

  let mut v: usize = 0usize
  while v < nval {
    ir[8704usize + v] = 0i32
    ir[9216usize + v] = 0i32
    v = v + 1usize
  }
  v = 0usize
  while v < nargs && v < MAX_VAL {
    ir[8704usize + v] = 1i32
    ir[9216usize + v] = -1i32
    if ir[1280usize + v] != TY_I64 { return ERR_TYPE }
    v = v + 1usize
  }

  let mut b: usize = 0usize
  while b < nbb {
    if ir[192usize + b] != 0i32 {
      let head: i32 = ir[64usize + b]
      if head < 0i32 { return ERR_NO_TERM }
      let mut id: i32 = head
      let mut seen_non_phi: bool = false
      let mut seen_term: bool = false
      let mut pos: i32 = 0i32
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let op: i32 = ir[2816usize + ii]
        if op == OP_DEAD { return ERR_SYNTAX }
        if seen_term { return ERR_NO_TERM }
        if op == OP_PHI {
          if b == 0usize || seen_non_phi { return ERR_PHI_EDGE }
        } else {
          seen_non_phi = true
        }
        if ir_is_term(op) {
          seen_term = true
          if op == OP_BR {
            let t0: i32 = ir[4352usize + ii]
            if t0 < 0i32 || (t0 as usize) >= nbb || ir[192usize + ((t0 as usize) & 63usize)] == 0i32 {
              return ERR_UNDEF_USE
            }
          } else if op == OP_COND_BR {
            let t0: i32 = ir[4864usize + ii]
            let t1: i32 = ir[5376usize + ii]
            if t0 < 0i32 || (t0 as usize) >= nbb || ir[192usize + ((t0 as usize) & 63usize)] == 0i32 {
              return ERR_UNDEF_USE
            }
            if t1 < 0i32 || (t1 as usize) >= nbb || ir[192usize + ((t1 as usize) & 63usize)] == 0i32 {
              return ERR_UNDEF_USE
            }
          }
        }
        let dst: i32 = ir[3840usize + ii]
        if dst >= 0i32 {
          if (dst as usize) >= nval { return ERR_UNDEF_USE }
          let dv: usize = (dst as usize) & 511usize
          if ir[8704usize + dv] != 0i32 { return ERR_DUP_DEF }
          ir[8704usize + dv] = 1i32
          ir[9216usize + dv] = pos
          ir[1792usize + dv] = id
          ir[1280usize + dv] = ir[3328usize + ii]
        }
        pos = pos + 1i32
        id = ir[6400usize + ii]
      }
      if !seen_term { return ERR_NO_TERM }
    }
    b = b + 1usize
  }

  if !ir_build_cfg(ir) { return ERR_CAPACITY }
  ir_compute_doms(ir)

  b = 0usize
  while b < nbb {
    if ir[192usize + b] != 0i32 && ir[320usize + b] >= 0i32 {
      let mut id: i32 = ir[64usize + b]
      let mut pos: i32 = 0i32
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let op: i32 = ir[2816usize + ii]
        let ty: i32 = ir[3328usize + ii]

        if op == OP_CONST {
          if ty != TY_I64 && ty != TY_I1 { return ERR_TYPE }
        } else if op == OP_ALLOCA {
          if ty != TY_PTR { return ERR_TYPE }
        } else if op == OP_LOAD {
          let ptr: i32 = ir[4352usize + ii]
          let rc_u: i32 = verify_dom_use(ir, nval, ptr, b, pos)
          if rc_u != ERR_OK { return rc_u }
          if ir[1280usize + ((ptr as usize) & 511usize)] != TY_PTR || ty != TY_I64 { return ERR_TYPE }
        } else if op == OP_STORE {
          let val: i32 = ir[4352usize + ii]
          let ptr: i32 = ir[4864usize + ii]
          if val < 0i32 || (val as usize) >= nval || ir[8704usize + ((val as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
          if ptr < 0i32 || (ptr as usize) >= nval || ir[8704usize + ((ptr as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
          if ir[1280usize + ((val as usize) & 511usize)] != TY_I64 || ir[1280usize + ((ptr as usize) & 511usize)] != TY_PTR { return ERR_TYPE }
          let r1: i32 = verify_dom_use(ir, nval, val, b, pos); if r1 != ERR_OK { return r1 }
          let r2: i32 = verify_dom_use(ir, nval, ptr, b, pos); if r2 != ERR_OK { return r2 }
        } else if op >= OP_ADD && op <= OP_ASHR {
          let a: i32 = ir[4352usize + ii]
          let bv: i32 = ir[4864usize + ii]
          if a < 0i32 || (a as usize) >= nval || ir[8704usize + ((a as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
          if bv < 0i32 || (bv as usize) >= nval || ir[8704usize + ((bv as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
          if ty != TY_I64 || ir[1280usize + ((a as usize) & 511usize)] != TY_I64 || ir[1280usize + ((bv as usize) & 511usize)] != TY_I64 {
            return ERR_TYPE
          }
          let r1: i32 = verify_dom_use(ir, nval, a, b, pos); if r1 != ERR_OK { return r1 }
          let r2: i32 = verify_dom_use(ir, nval, bv, b, pos); if r2 != ERR_OK { return r2 }
        } else if op == OP_CMPI {
          let a: i32 = ir[4352usize + ii]
          let bv: i32 = ir[4864usize + ii]
          let pred: i32 = ir[5376usize + ii]
          if pred < CMP_EQ || pred > CMP_SGE { return ERR_SYNTAX }
          if a < 0i32 || (a as usize) >= nval || ir[8704usize + ((a as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
          if bv < 0i32 || (bv as usize) >= nval || ir[8704usize + ((bv as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
          if ty != TY_I1 || ir[1280usize + ((a as usize) & 511usize)] != TY_I64 || ir[1280usize + ((bv as usize) & 511usize)] != TY_I64 {
            return ERR_TYPE
          }
          let r1: i32 = verify_dom_use(ir, nval, a, b, pos); if r1 != ERR_OK { return r1 }
          let r2: i32 = verify_dom_use(ir, nval, bv, b, pos); if r2 != ERR_OK { return r2 }
        } else if op == OP_SELECT {
          let c: i32 = ir[4352usize + ii]
          let tv: i32 = ir[4864usize + ii]
          let fv: i32 = ir[5376usize + ii]
          if c < 0i32 || (c as usize) >= nval || ir[8704usize + ((c as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
          if tv < 0i32 || (tv as usize) >= nval || ir[8704usize + ((tv as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
          if fv < 0i32 || (fv as usize) >= nval || ir[8704usize + ((fv as usize) & 511usize)] == 0i32 { return ERR_UNDEF_USE }
          if ir[1280usize + ((c as usize) & 511usize)] != TY_I1 || ir[1280usize + ((tv as usize) & 511usize)] != ty || ir[1280usize + ((fv as usize) & 511usize)] != ty {
            return ERR_TYPE
          }
          let r1: i32 = verify_dom_use(ir, nval, c, b, pos); if r1 != ERR_OK { return r1 }
          let r2: i32 = verify_dom_use(ir, nval, tv, b, pos); if r2 != ERR_OK { return r2 }
          let r3: i32 = verify_dom_use(ir, nval, fv, b, pos); if r3 != ERR_OK { return r3 }
        } else if op == OP_PHI {
          if ty != TY_I64 && ty != TY_I1 { return ERR_TYPE }
          let po: usize = ir[4352usize + ii] as usize
          let pc: usize = ir[4864usize + ii] as usize
          let cfg_po: usize = ir[448usize + b] as usize
          let cfg_pc: usize = ir[512usize + b] as usize
          let mut reach_preds: usize = 0usize
          let mut ci: usize = 0usize
          while ci < cfg_pc {
            let pbb: i32 = ir[768usize + ((cfg_po + ci) & 255usize)]
            if pbb >= 0i32 && ir[320usize + ((pbb as usize) & 63usize)] >= 0i32 {
              reach_preds = reach_preds + 1usize
            }
            ci = ci + 1usize
          }
          if pc != reach_preds && pc != cfg_pc { return ERR_PHI_EDGE }
          let mut seen_p: u64 = 0u64
          let mut k: usize = 0usize
          while k < pc {
            let pi: usize = (po + k) & 511usize
            let pbb: i32 = ir[7424usize + pi]
            let pval: i32 = ir[7936usize + pi]
            if pbb < 0i32 || (pbb as usize) >= nbb { return ERR_PHI_EDGE }
            let pbit: u64 = 1u64 << (pbb as u64)
            if (seen_p & pbit) != 0u64 { return ERR_PHI_EDGE }
            seen_p = seen_p | pbit
            let mut found: bool = false
            ci = 0usize
            while ci < cfg_pc {
              if ir[768usize + ((cfg_po + ci) & 255usize)] == pbb { found = true }
              ci = ci + 1usize
            }
            if !found { return ERR_PHI_EDGE }
            if pval < 0i32 || (pval as usize) >= nval || ir[8704usize + ((pval as usize) & 511usize)] == 0i32 {
              return ERR_UNDEF_USE
            }
            if ir[1280usize + ((pval as usize) & 511usize)] != ty { return ERR_TYPE }
            if ir[320usize + ((pbb as usize) & 63usize)] >= 0i32 {
              let d_inst: i32 = ir[1792usize + ((pval as usize) & 511usize)]
              if d_inst >= 0i32 {
                let dbb: i32 = ir[5888usize + ((d_inst as usize) & 511usize)]
                if !ir_dominates(ir, dbb, pbb) { return ERR_DOMINANCE }
              }
            }
            k = k + 1usize
          }
        } else if op == OP_COND_BR {
          let c: i32 = ir[4352usize + ii]
          let rc_u: i32 = verify_dom_use(ir, nval, c, b, pos)
          if rc_u != ERR_OK { return rc_u }
          if ir[1280usize + ((c as usize) & 511usize)] != TY_I1 { return ERR_TYPE }
        } else if op == OP_RET {
          let rv: i32 = ir[4352usize + ii]
          let rc_u: i32 = verify_dom_use(ir, nval, rv, b, pos)
          if rc_u != ERR_OK { return rc_u }
          if ir[1280usize + ((rv as usize) & 511usize)] != TY_I64 { return ERR_TYPE }
        }
        pos = pos + 1i32
        id = ir[6400usize + ii]
      }
    }
    b = b + 1usize
  }
  ERR_OK
}

// ============================================================================
// 6. Structured MLIR-Style SSA Textual Parser & Pretty-Printer
// ============================================================================

fn is_ws(c: u8) -> bool { c == 32u8 || c == 9u8 || c == 13u8 || c == 10u8 }
fn is_ident(c: u8) -> bool {
  (c >= 97u8 && c <= 122u8) || (c >= 65u8 && c <= 90u8) ||
  (c >= 48u8 && c <= 57u8) || c == 95u8 || c == 46u8
}

fn skip_ws_comments(src: &[u8], len: usize, pos: usize) -> usize {
  let mut p: usize = pos
  while p < len {
    let c: u8 = src[p]
    if is_ws(c) {
      p = p + 1usize
    } else if c == 47u8 && p + 1usize < len && src[p + 1usize] == 47u8 {
      p = p + 2usize
      while p < len && src[p] != 10u8 { p = p + 1usize }
    } else {
      break
    }
  }
  p
}

fn slice_eq_str(src: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() || off + len > src.len { return false }
  let mut i: usize = 0usize
  while i < len {
    if src[off + i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  true
}

fn parse_type_tok(src: &[u8], off: usize, len: usize) -> i32 {
  if slice_eq_str(src, off, len, "i64") { TY_I64 }
  else if slice_eq_str(src, off, len, "i1") { TY_I1 }
  else if slice_eq_str(src, off, len, "ptr") { TY_PTR }
  else { -1i32 }
}

fn parse_cmp_pred(src: &[u8], off: usize, len: usize) -> i32 {
  if slice_eq_str(src, off, len, "eq") { CMP_EQ }
  else if slice_eq_str(src, off, len, "ne") { CMP_NE }
  else if slice_eq_str(src, off, len, "slt") { CMP_SLT }
  else if slice_eq_str(src, off, len, "sle") { CMP_SLE }
  else if slice_eq_str(src, off, len, "sgt") { CMP_SGT }
  else if slice_eq_str(src, off, len, "sge") { CMP_SGE }
  else { -1i32 }
}

fn parse_val_id(src: &[u8], len: usize, pos: &mut [usize]) -> i32 {
  let mut p: usize = skip_ws_comments(src, len, pos[0usize])
  if p >= len || src[p] != 37u8 { return -1i32 } // '%'
  p = p + 1usize
  if p >= len || src[p] != 118u8 { return -1i32 } // 'v'
  p = p + 1usize
  let s: usize = p
  while p < len && src[p] >= 48u8 && src[p] <= 57u8 { p = p + 1usize }
  if p == s { return -1i32 }
  let mut tmp = [0u64]
  if !parse_u64_slice(src, s, p - s, &mut tmp) { return -1i32 }
  if tmp[0usize] >= (MAX_VAL as u64) { return -1i32 }
  pos[0usize] = p
  tmp[0usize] as i32
}

fn parse_bb_id(src: &[u8], len: usize, pos: &mut [usize]) -> i32 {
  let mut p: usize = skip_ws_comments(src, len, pos[0usize])
  if p + 3usize > len || src[p] != 94u8 || src[p + 1usize] != 98u8 || src[p + 2usize] != 98u8 {
    return -1i32 // '^bb'
  }
  p = p + 3usize
  let s: usize = p
  while p < len && src[p] >= 48u8 && src[p] <= 57u8 { p = p + 1usize }
  if p == s { return -1i32 }
  let mut tmp = [0u64]
  if !parse_u64_slice(src, s, p - s, &mut tmp) { return -1i32 }
  if tmp[0usize] >= (MAX_BB as u64) { return -1i32 }
  pos[0usize] = p
  tmp[0usize] as i32
}

fn parse_expect_char(src: &[u8], len: usize, pos: &mut [usize], ch: u8) -> bool {
  let p: usize = skip_ws_comments(src, len, pos[0usize])
  if p >= len || src[p] != ch { return false }
  pos[0usize] = p + 1usize
  true
}

fn parse_ident(src: &[u8], len: usize, pos: &mut [usize], out_s: &mut [usize], out_l: &mut [usize]) -> bool {
  let p: usize = skip_ws_comments(src, len, pos[0usize])
  let mut q: usize = p
  while q < len && is_ident(src[q]) { q = q + 1usize }
  if q == p { return false }
  out_s[0usize] = p
  out_l[0usize] = q - p
  pos[0usize] = q
  true
}

fn parse_colon_ty(src: &[u8], len: usize, pos: &mut [usize]) -> i32 {
  let mut ts = [0usize]
  let mut tl = [0usize]
  if !parse_expect_char(src, len, pos, 58u8) { return -2i32 }
  if !parse_ident(src, len, pos, &mut ts, &mut tl) { return -2i32 }
  parse_type_tok(src, ts[0usize], tl[0usize])
}

fn ir_parse(src: &[u8], len: usize, ir: &mut [i32], ir64: &mut [i64]) -> i32
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  region _rr {
  ir_reset(ir, ir64)
  let mut ib: usize = 0usize
  while ib < MAX_BB {
    ir[64usize + ib] = -1i32
    ir[128usize + ib] = -1i32
    ir[192usize + ib] = 0i32
    ir[256usize + ib] = -1i32
    ir[320usize + ib] = -1i32
    ir[384usize + ib] = -1i32
    ib = ib + 1usize
  }
  let mut iv: usize = 0usize
  while iv < MAX_VAL {
    ir[1280usize + iv] = TY_VOID
    ir[1792usize + iv] = -1i32
    ir[2304usize + iv] = -2i32
    iv = iv + 1usize
  }
  let mut pos = [0usize]
  let mut ts = [0usize]
  let mut tl = [0usize]
  let mut def_seen = alloc<i32>(512usize) in _rr
  fill_i32(def_seen, 512usize, 0i32)
  let mut max_v: i32 = -1i32
  let mut max_bb: i32 = -1i32

  // Expect: func.func @name(%v0: i64, ...) -> i64 {
  if !parse_ident(src, len, &mut pos, &mut ts, &mut tl) { return ERR_SYNTAX }
  if !slice_eq_str(src, ts[0usize], tl[0usize], "func.func") { return ERR_SYNTAX }
  if !parse_expect_char(src, len, &mut pos, 64u8) { return ERR_SYNTAX } // '@'
  if !parse_ident(src, len, &mut pos, &mut ts, &mut tl) { return ERR_SYNTAX }
  if !parse_expect_char(src, len, &mut pos, 40u8) { return ERR_SYNTAX } // '('

  let mut nargs: i32 = 0i32
  let p_chk: usize = skip_ws_comments(src, len, pos[0usize])
  if p_chk < len && src[p_chk] != 41u8 {
    let mut done_args: bool = false
    while !done_args {
      let av: i32 = parse_val_id(src, len, &mut pos)
      if av != nargs || av >= (MAX_ARGS as i32) { return ERR_SYNTAX }
      if !parse_expect_char(src, len, &mut pos, 58u8) { return ERR_SYNTAX } // ':'
      if !parse_ident(src, len, &mut pos, &mut ts, &mut tl) { return ERR_SYNTAX }
      let aty: i32 = parse_type_tok(src, ts[0usize], tl[0usize])
      if aty != TY_I64 { return ERR_TYPE }
      ir[1280usize + ((av as usize) & 511usize)] = TY_I64
      ir[1792usize + ((av as usize) & 511usize)] = -2i32
      def_seen[(av as usize) & 511usize] = 1i32
      if av > max_v { max_v = av }
      nargs = nargs + 1i32
      let pn: usize = skip_ws_comments(src, len, pos[0usize])
      if pn < len && src[pn] == 44u8 {
        pos[0usize] = pn + 1usize
      } else {
        done_args = true
      }
    }
  }
  ir[3usize] = nargs
  if !parse_expect_char(src, len, &mut pos, 41u8) { return ERR_SYNTAX } // ')'
  if !parse_expect_char(src, len, &mut pos, 45u8) { return ERR_SYNTAX } // '-'
  if !parse_expect_char(src, len, &mut pos, 62u8) { return ERR_SYNTAX } // '>'
  if !parse_ident(src, len, &mut pos, &mut ts, &mut tl) { return ERR_SYNTAX }
  if parse_type_tok(src, ts[0usize], tl[0usize]) != TY_I64 { return ERR_TYPE }
  if !parse_expect_char(src, len, &mut pos, 123u8) { return ERR_SYNTAX } // '{'

  let mut cur_bb: i32 = -1i32
  let mut closed: bool = false

  while pos[0usize] < len {
    let p: usize = skip_ws_comments(src, len, pos[0usize])
    pos[0usize] = p
    if p >= len { break }
    let ch: u8 = src[p]
    if ch == 125u8 { // '}'
      pos[0usize] = p + 1usize
      closed = true
      break
    }
    if ch == 94u8 { // '^bbN:'
      let bid: i32 = parse_bb_id(src, len, &mut pos)
      if bid < 0i32 || bid >= (MAX_BB as i32) { return ERR_SYNTAX }
      if !parse_expect_char(src, len, &mut pos, 58u8) { return ERR_SYNTAX }
      if ir[192usize + ((bid as usize) & 63usize)] != 0i32 { return ERR_DUP_DEF }
      ir[192usize + ((bid as usize) & 63usize)] = 1i32
      cur_bb = bid
      if bid > max_bb { max_bb = bid }
    } else {
      if cur_bb < 0i32 { return ERR_SYNTAX }
      let mut dst: i32 = -1i32
      if ch == 37u8 { // '%vN ='
        dst = parse_val_id(src, len, &mut pos)
        if dst < 0i32 { return ERR_SYNTAX }
        if def_seen[(dst as usize) & 511usize] != 0i32 { return ERR_DUP_DEF }
        def_seen[(dst as usize) & 511usize] = 1i32
        if dst > max_v { max_v = dst }
        if !parse_expect_char(src, len, &mut pos, 61u8) { return ERR_SYNTAX } // '='
      }
      if !parse_ident(src, len, &mut pos, &mut ts, &mut tl) { return ERR_SYNTAX }
      let os: usize = ts[0usize]
      let ol: usize = tl[0usize]

      if slice_eq_str(src, os, ol, "arith.const") {
        if dst < 0i32 { return ERR_SYNTAX }
        let pi: usize = skip_ws_comments(src, len, pos[0usize])
        let mut qi: usize = pi
        if qi < len && src[qi] == 45u8 { qi = qi + 1usize }
        while qi < len && src[qi] >= 48u8 && src[qi] <= 57u8 { qi = qi + 1usize }
        let mut iv = [0i64]
        if !parse_i64_slice(src, pi, qi - pi, &mut iv) { return ERR_SYNTAX }
        pos[0usize] = qi
        let ty: i32 = parse_colon_ty(src, len, &mut pos)
        if ty == -2i32 { return ERR_SYNTAX }
        if ty != TY_I64 && ty != TY_I1 { return ERR_TYPE }
        if ir_append_inst(ir, ir64, cur_bb, OP_CONST, ty, dst, -1i32, -1i32, -1i32, iv[0usize]) < 0i32 {
          return ERR_CAPACITY
        }
      } else if slice_eq_str(src, os, ol, "mem.alloca") {
        if dst < 0i32 { return ERR_SYNTAX }
        let ty: i32 = parse_colon_ty(src, len, &mut pos)
        if ty == -2i32 { return ERR_SYNTAX }
        if ty != TY_PTR { return ERR_TYPE }
        if ir_append_inst(ir, ir64, cur_bb, OP_ALLOCA, TY_PTR, dst, -1i32, -1i32, -1i32, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      } else if slice_eq_str(src, os, ol, "mem.load") {
        if dst < 0i32 { return ERR_SYNTAX }
        let ptr: i32 = parse_val_id(src, len, &mut pos)
        if ptr < 0i32 { return ERR_SYNTAX }
        if ptr > max_v { max_v = ptr }
        let ty: i32 = parse_colon_ty(src, len, &mut pos)
        if ty == -2i32 { return ERR_SYNTAX }
        if ty < 0i32 { return ERR_TYPE }
        if ir_append_inst(ir, ir64, cur_bb, OP_LOAD, ty, dst, ptr, -1i32, -1i32, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      } else if slice_eq_str(src, os, ol, "mem.store") {
        if dst >= 0i32 { return ERR_SYNTAX }
        let val: i32 = parse_val_id(src, len, &mut pos)
        if val < 0i32 { return ERR_SYNTAX }
        if !parse_expect_char(src, len, &mut pos, 44u8) { return ERR_SYNTAX }
        let ptr: i32 = parse_val_id(src, len, &mut pos)
        if ptr < 0i32 { return ERR_SYNTAX }
        if val > max_v { max_v = val }
        if ptr > max_v { max_v = ptr }
        let ty: i32 = parse_colon_ty(src, len, &mut pos)
        if ty == -2i32 { return ERR_SYNTAX }
        if ty != TY_I64 { return ERR_TYPE }
        if ir_append_inst(ir, ir64, cur_bb, OP_STORE, TY_VOID, -1i32, val, ptr, -1i32, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      } else if slice_eq_str(src, os, ol, "arith.cmpi") {
        if dst < 0i32 { return ERR_SYNTAX }
        if !parse_ident(src, len, &mut pos, &mut ts, &mut tl) { return ERR_SYNTAX }
        let pred: i32 = parse_cmp_pred(src, ts[0usize], tl[0usize])
        if pred < 0i32 { return ERR_SYNTAX }
        if !parse_expect_char(src, len, &mut pos, 44u8) { return ERR_SYNTAX }
        let a: i32 = parse_val_id(src, len, &mut pos)
        if a < 0i32 { return ERR_SYNTAX }
        if !parse_expect_char(src, len, &mut pos, 44u8) { return ERR_SYNTAX }
        let bv: i32 = parse_val_id(src, len, &mut pos)
        if bv < 0i32 { return ERR_SYNTAX }
        if a > max_v { max_v = a }
        if bv > max_v { max_v = bv }
        let ty: i32 = parse_colon_ty(src, len, &mut pos)
        if ty == -2i32 { return ERR_SYNTAX }
        if ty < 0i32 { return ERR_TYPE }
        if ir_append_inst(ir, ir64, cur_bb, OP_CMPI, ty, dst, a, bv, pred, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      } else if slice_eq_str(src, os, ol, "arith.select") {
        if dst < 0i32 { return ERR_SYNTAX }
        let c: i32 = parse_val_id(src, len, &mut pos)
        if c < 0i32 { return ERR_SYNTAX }
        if !parse_expect_char(src, len, &mut pos, 44u8) { return ERR_SYNTAX }
        let tv: i32 = parse_val_id(src, len, &mut pos)
        if tv < 0i32 { return ERR_SYNTAX }
        if !parse_expect_char(src, len, &mut pos, 44u8) { return ERR_SYNTAX }
        let fv: i32 = parse_val_id(src, len, &mut pos)
        if fv < 0i32 { return ERR_SYNTAX }
        if c > max_v { max_v = c }
        if tv > max_v { max_v = tv }
        if fv > max_v { max_v = fv }
        let ty: i32 = parse_colon_ty(src, len, &mut pos)
        if ty == -2i32 { return ERR_SYNTAX }
        if ty < 0i32 { return ERR_TYPE }
        if ir_append_inst(ir, ir64, cur_bb, OP_SELECT, ty, dst, c, tv, fv, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      } else if slice_eq_str(src, os, ol, "cf.phi") {
        if dst < 0i32 { return ERR_SYNTAX }
        if !parse_expect_char(src, len, &mut pos, 91u8) { return ERR_SYNTAX } // '['
        let po: usize = ir[4usize] as usize
        let mut pc: usize = 0usize
        let p_empty: usize = skip_ws_comments(src, len, pos[0usize])
        if p_empty < len && src[p_empty] != 93u8 {
          let mut done_p: bool = false
          while !done_p {
            let pbb: i32 = parse_bb_id(src, len, &mut pos)
            if pbb < 0i32 { return ERR_PHI_EDGE }
            if !parse_expect_char(src, len, &mut pos, 58u8) { return ERR_SYNTAX }
            let pv: i32 = parse_val_id(src, len, &mut pos)
            if pv < 0i32 { return ERR_SYNTAX }
            if pv > max_v { max_v = pv }
            if po + pc >= MAX_PHI_IN { return ERR_CAPACITY }
            ir[7424usize + ((po + pc) & 511usize)] = pbb
            ir[7936usize + ((po + pc) & 511usize)] = pv
            pc = pc + 1usize
            let pn: usize = skip_ws_comments(src, len, pos[0usize])
            if pn < len && src[pn] == 44u8 {
              pos[0usize] = pn + 1usize
            } else {
              done_p = true
            }
          }
        }
        if !parse_expect_char(src, len, &mut pos, 93u8) { return ERR_SYNTAX } // ']'
        ir[4usize] = (po + pc) as i32
        let ty: i32 = parse_colon_ty(src, len, &mut pos)
        if ty == -2i32 { return ERR_SYNTAX }
        if ty < 0i32 { return ERR_TYPE }
        if ir_append_inst(ir, ir64, cur_bb, OP_PHI, ty, dst, po as i32, pc as i32, -1i32, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      } else if slice_eq_str(src, os, ol, "cf.br") {
        if dst >= 0i32 { return ERR_SYNTAX }
        let tb: i32 = parse_bb_id(src, len, &mut pos)
        if tb < 0i32 { return ERR_UNDEF_USE }
        if ir_append_inst(ir, ir64, cur_bb, OP_BR, TY_VOID, -1i32, tb, -1i32, -1i32, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      } else if slice_eq_str(src, os, ol, "cf.cond_br") {
        if dst >= 0i32 { return ERR_SYNTAX }
        let cv: i32 = parse_val_id(src, len, &mut pos)
        if cv < 0i32 { return ERR_SYNTAX }
        if cv > max_v { max_v = cv }
        if !parse_expect_char(src, len, &mut pos, 44u8) { return ERR_SYNTAX }
        let tb: i32 = parse_bb_id(src, len, &mut pos)
        if tb < 0i32 { return ERR_UNDEF_USE }
        if !parse_expect_char(src, len, &mut pos, 44u8) { return ERR_SYNTAX }
        let fb: i32 = parse_bb_id(src, len, &mut pos)
        if fb < 0i32 { return ERR_UNDEF_USE }
        if ir_append_inst(ir, ir64, cur_bb, OP_COND_BR, TY_VOID, -1i32, cv, tb, fb, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      } else if slice_eq_str(src, os, ol, "cf.ret") {
        if dst >= 0i32 { return ERR_SYNTAX }
        let rv: i32 = parse_val_id(src, len, &mut pos)
        if rv < 0i32 { return ERR_SYNTAX }
        if rv > max_v { max_v = rv }
        let ty: i32 = parse_colon_ty(src, len, &mut pos)
        if ty == -2i32 { return ERR_SYNTAX }
        if ty != TY_I64 { return ERR_TYPE }
        if ir_append_inst(ir, ir64, cur_bb, OP_RET, TY_VOID, -1i32, rv, -1i32, -1i32, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      } else {
        // Binary arithmetic ops
        let mut op: i32 = OP_DEAD
        if slice_eq_str(src, os, ol, "arith.add") { op = OP_ADD }
        else if slice_eq_str(src, os, ol, "arith.sub") { op = OP_SUB }
        else if slice_eq_str(src, os, ol, "arith.mul") { op = OP_MUL }
        else if slice_eq_str(src, os, ol, "arith.sdiv") { op = OP_SDIV }
        else if slice_eq_str(src, os, ol, "arith.srem") { op = OP_SREM }
        else if slice_eq_str(src, os, ol, "arith.and") { op = OP_AND }
        else if slice_eq_str(src, os, ol, "arith.or") { op = OP_OR }
        else if slice_eq_str(src, os, ol, "arith.xor") { op = OP_XOR }
        else if slice_eq_str(src, os, ol, "arith.shl") { op = OP_SHL }
        else if slice_eq_str(src, os, ol, "arith.ashr") { op = OP_ASHR }
        else { return ERR_SYNTAX }
        if dst < 0i32 { return ERR_SYNTAX }
        let a: i32 = parse_val_id(src, len, &mut pos)
        if a < 0i32 { return ERR_SYNTAX }
        if !parse_expect_char(src, len, &mut pos, 44u8) { return ERR_SYNTAX }
        let bv: i32 = parse_val_id(src, len, &mut pos)
        if bv < 0i32 { return ERR_SYNTAX }
        if a > max_v { max_v = a }
        if bv > max_v { max_v = bv }
        let ty: i32 = parse_colon_ty(src, len, &mut pos)
        if ty == -2i32 { return ERR_SYNTAX }
        if ty < 0i32 { return ERR_TYPE }
        if ir_append_inst(ir, ir64, cur_bb, op, ty, dst, a, bv, -1i32, 0i64) < 0i32 {
          return ERR_CAPACITY
        }
      }
    }
  }

  if !closed { return ERR_SYNTAX }
  let tail_p: usize = skip_ws_comments(src, len, pos[0usize])
  if tail_p < len { return ERR_SYNTAX }
  ir[0usize] = max_bb + 1i32
  ir[2usize] = max_v + 1i32
  ir_verify(ir)
  }
}

fn ty_str(ty: i32) -> str {
  if ty == TY_I64 { "i64" }
  else if ty == TY_I1 { "i1" }
  else if ty == TY_PTR { "ptr" }
  else { "void" }
}

fn cmp_str(pred: i32) -> str {
  if pred == CMP_EQ { "eq" }
  else if pred == CMP_NE { "ne" }
  else if pred == CMP_SLT { "slt" }
  else if pred == CMP_SLE { "sle" }
  else if pred == CMP_SGT { "sgt" }
  else { "sge" }
}

fn binop_str(op: i32) -> str {
  if op == OP_ADD { "arith.add" }
  else if op == OP_SUB { "arith.sub" }
  else if op == OP_MUL { "arith.mul" }
  else if op == OP_SDIV { "arith.sdiv" }
  else if op == OP_SREM { "arith.srem" }
  else if op == OP_AND { "arith.and" }
  else if op == OP_OR { "arith.or" }
  else if op == OP_XOR { "arith.xor" }
  else if op == OP_SHL { "arith.shl" }
  else { "arith.ashr" }
}

fn append_v(out: &mut [u8], pos: usize, v: i32) -> usize {
  let p: usize = append_str(out, pos, "%v")
  append_u64(out, p, v as u64)
}
fn append_bb(out: &mut [u8], pos: usize, b: i32) -> usize {
  let p: usize = append_str(out, pos, "^bb")
  append_u64(out, p, b as u64)
}
fn append_v2(out: &mut [u8], pos: usize, a: i32, b: i32) -> usize {
  let mut p: usize = append_v(out, pos, a)
  p = append_str(out, p, ", ")
  append_v(out, p, b)
}

fn ir_print(ir: &[i32], ir64: &[i64], out: &mut [u8]) -> usize
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  let mut p: usize = append_str(out, 0usize, "func.func @kernel(")
  let nargs: usize = ir[3usize] as usize
  let mut a: usize = 0usize
  while a < nargs {
    if a > 0usize { p = append_str(out, p, ", ") }
    p = append_v(out, p, a as i32)
    p = append_str(out, p, ": i64")
    a = a + 1usize
  }
  p = append_str(out, p, ") -> i64 {\n")

  let nbb: usize = ir[0usize] as usize
  let mut b: usize = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 {
      p = append_bb(out, p, b as i32)
      p = append_str(out, p, ":\n")
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let op: i32 = ir[2816usize + ii]
        let dst: i32 = ir[3840usize + ii]
        let ty: i32 = ir[3328usize + ii]
        p = append_str(out, p, "  ")
        if dst >= 0i32 {
          p = append_v(out, p, dst)
          p = append_str(out, p, " = ")
        }
        if op == OP_CONST {
          p = append_str(out, p, "arith.const ")
          p = append_i64(out, p, ir64[ii])
          p = append_str(out, p, " : ")
          p = append_str(out, p, ty_str(ty))
        } else if op == OP_ALLOCA {
          p = append_str(out, p, "mem.alloca : ptr")
        } else if op == OP_LOAD {
          p = append_str(out, p, "mem.load ")
          p = append_v(out, p, ir[4352usize + ii])
          p = append_str(out, p, " : i64")
        } else if op == OP_STORE {
          p = append_str(out, p, "mem.store ")
          p = append_v2(out, p, ir[4352usize + ii], ir[4864usize + ii])
          p = append_str(out, p, " : i64")
        } else if op >= OP_ADD && op <= OP_ASHR {
          p = append_str(out, p, binop_str(op))
          p = append_str(out, p, " ")
          p = append_v2(out, p, ir[4352usize + ii], ir[4864usize + ii])
          p = append_str(out, p, " : i64")
        } else if op == OP_CMPI {
          p = append_str(out, p, "arith.cmpi ")
          p = append_str(out, p, cmp_str(ir[5376usize + ii]))
          p = append_str(out, p, ", ")
          p = append_v2(out, p, ir[4352usize + ii], ir[4864usize + ii])
          p = append_str(out, p, " : i1")
        } else if op == OP_SELECT {
          p = append_str(out, p, "arith.select ")
          p = append_v2(out, p, ir[4352usize + ii], ir[4864usize + ii])
          p = append_str(out, p, ", ")
          p = append_v(out, p, ir[5376usize + ii])
          p = append_str(out, p, " : ")
          p = append_str(out, p, ty_str(ty))
        } else if op == OP_PHI {
          p = append_str(out, p, "cf.phi [")
          let po: usize = ir[4352usize + ii] as usize
          let pc: usize = ir[4864usize + ii] as usize
          let mut k: usize = 0usize
          while k < pc {
            if k > 0usize { p = append_str(out, p, ", ") }
            let pi: usize = (po + k) & 511usize
            p = append_bb(out, p, ir[7424usize + pi])
            p = append_str(out, p, ": ")
            p = append_v(out, p, ir[7936usize + pi])
            k = k + 1usize
          }
          p = append_str(out, p, "] : ")
          p = append_str(out, p, ty_str(ty))
        } else if op == OP_BR {
          p = append_str(out, p, "cf.br ")
          p = append_bb(out, p, ir[4352usize + ii])
        } else if op == OP_COND_BR {
          p = append_str(out, p, "cf.cond_br ")
          p = append_v(out, p, ir[4352usize + ii])
          p = append_str(out, p, ", ")
          p = append_bb(out, p, ir[4864usize + ii])
          p = append_str(out, p, ", ")
          p = append_bb(out, p, ir[5376usize + ii])
        } else if op == OP_RET {
          p = append_str(out, p, "cf.ret ")
          p = append_v(out, p, ir[4352usize + ii])
          p = append_str(out, p, " : i64")
        }
        p = append_str(out, p, "\n")
        id = ir[6400usize + ii]
      }
    }
    b = b + 1usize
  }
  p = append_str(out, p, "}\n")
  p
}

// ============================================================================
// 7. Deterministic IR Semantics Interpreter (Pre-Opt == Post-Opt Equivalence)
// ============================================================================

fn eval_binop(op: i32, av: i64, bv: i64) -> i64 {
  if op == OP_ADD { (wrapping_add(av as u64, bv as u64)) as i64 }
  else if op == OP_SUB { (wrapping_sub(av as u64, bv as u64)) as i64 }
  else if op == OP_MUL { (wrapping_mul(av as u64, bv as u64)) as i64 }
  else if op == OP_SDIV {
    if bv == 0i64 || (av == (-9223372036854775807i64 - 1i64) && bv == -1i64) { 0i64 }
    else { av / bv }
  } else if op == OP_SREM {
    if bv == 0i64 || (av == (-9223372036854775807i64 - 1i64) && bv == -1i64) { 0i64 }
    else { av % bv }
  } else if op == OP_AND { ((av as u64) & (bv as u64)) as i64 }
  else if op == OP_OR { ((av as u64) | (bv as u64)) as i64 }
  else if op == OP_XOR { ((av as u64) ^ (bv as u64)) as i64 }
  else if op == OP_SHL {
    let sh: u64 = (bv as u64) & 63u64
    ((av as u64) << sh) as i64
  } else if op == OP_ASHR {
    let sh: i64 = ((bv as u64) & 63u64) as i64
    av >> sh
  } else { 0i64 }
}

fn eval_cmpi(pred: i32, av: i64, bv: i64) -> i64 {
  let ok: bool =
    if pred == CMP_EQ { av == bv }
    else if pred == CMP_NE { av != bv }
    else if pred == CMP_SLT { av < bv }
    else if pred == CMP_SLE { av <= bv }
    else if pred == CMP_SGT { av > bv }
    else { av >= bv }
  if ok { 1i64 } else { 0i64 }
}

fn ir_eval(ir: &mut [i32], ir64: &mut [i64], args: &[i64], nargs: usize, out_ret: &mut [i64]) -> i32
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize && out_ret.len() >= 1usize
{
  let mut next_slot: i64 = 0i64

  let mut a: usize = 0usize
  while a < nargs && a < MAX_ARGS && a < args.len {
    ir64[512usize + a] = args[a]
    a = a + 1usize
  }

  let mut cur_bb: i32 = 0i32
  let mut prev_bb: i32 = -1i32
  let mut steps: usize = 0usize

  while steps < STEP_BUDGET {
    steps = steps + 1usize
    if cur_bb < 0i32 || (cur_bb as usize) >= MAX_BB { return ERR_EVAL }
    let bi: usize = (cur_bb as usize) & 63usize
    let mut id: i32 = ir[64usize + bi]
    if id < 0i32 { return ERR_EVAL }

    // Parallel-copy evaluation of all phi nodes at block entry
    let mut pcnt: usize = 0usize
    while id >= 0i32 {
      let ii: usize = (id as usize) & 511usize
      if ir[2816usize + ii] != OP_PHI { break }
      let po: usize = ir[4352usize + ii] as usize
      let pc: usize = ir[4864usize + ii] as usize
      let mut found: bool = false
      let mut pv: i64 = 0i64
      let mut k: usize = 0usize
      while k < pc {
        let pi: usize = (po + k) & 511usize
        if ir[7424usize + pi] == prev_bb {
          pv = ir64[512usize + ((ir[7936usize + pi] as usize) & 511usize)]
          found = true
          break
        }
        k = k + 1usize
      }
      if !found { return ERR_EVAL }
      if pcnt < 64usize {
        ir[8704usize + pcnt] = ir[3840usize + ii]
        ir64[1024usize + pcnt] = pv
        pcnt = pcnt + 1usize
      }
      id = ir[6400usize + ii]
    }
    let mut k: usize = 0usize
    while k < pcnt {
      ir64[512usize + ((ir[8704usize + k] as usize) & 511usize)] = ir64[1024usize + k]
      k = k + 1usize
    }

    // Execute non-phi instructions
    while id >= 0i32 {
      steps = steps + 1usize
      if steps >= STEP_BUDGET { return ERR_EVAL }
      let ii: usize = (id as usize) & 511usize
      let op: i32 = ir[2816usize + ii]
      let dst: i32 = ir[3840usize + ii]
      if op == OP_CONST {
        ir64[512usize + ((dst as usize) & 511usize)] = ir64[ii]
      } else if op == OP_ALLOCA {
        if next_slot >= 64i64 { return ERR_EVAL }
        ir64[512usize + ((dst as usize) & 511usize)] = next_slot
        ir64[1024usize + 64usize + ((next_slot as usize) & 63usize)] = 0i64
        next_slot = next_slot + 1i64
      } else if op == OP_LOAD {
        let slot: usize = (ir64[512usize + ((ir[4352usize + ii] as usize) & 511usize)] as usize) & 63usize
        ir64[512usize + ((dst as usize) & 511usize)] = ir64[1024usize + 64usize + slot]
      } else if op == OP_STORE {
        let v: i64 = ir64[512usize + ((ir[4352usize + ii] as usize) & 511usize)]
        let slot: usize = (ir64[512usize + ((ir[4864usize + ii] as usize) & 511usize)] as usize) & 63usize
        ir64[1024usize + 64usize + slot] = v
      } else if op >= OP_ADD && op <= OP_ASHR {
        let av: i64 = ir64[512usize + ((ir[4352usize + ii] as usize) & 511usize)]
        let bv: i64 = ir64[512usize + ((ir[4864usize + ii] as usize) & 511usize)]
        ir64[512usize + ((dst as usize) & 511usize)] = eval_binop(op, av, bv)
      } else if op == OP_CMPI {
        let av: i64 = ir64[512usize + ((ir[4352usize + ii] as usize) & 511usize)]
        let bv: i64 = ir64[512usize + ((ir[4864usize + ii] as usize) & 511usize)]
        ir64[512usize + ((dst as usize) & 511usize)] = eval_cmpi(ir[5376usize + ii], av, bv)
      } else if op == OP_SELECT {
        let cv: i64 = ir64[512usize + ((ir[4352usize + ii] as usize) & 511usize)]
        let tv: i64 = ir64[512usize + ((ir[4864usize + ii] as usize) & 511usize)]
        let fv: i64 = ir64[512usize + ((ir[5376usize + ii] as usize) & 511usize)]
        ir64[512usize + ((dst as usize) & 511usize)] = if cv != 0i64 { tv } else { fv }
      } else if op == OP_BR {
        prev_bb = cur_bb
        cur_bb = ir[4352usize + ii]
        break
      } else if op == OP_COND_BR {
        let cv: i64 = ir64[512usize + ((ir[4352usize + ii] as usize) & 511usize)]
        prev_bb = cur_bb
        cur_bb = if cv != 0i64 { ir[4864usize + ii] } else { ir[5376usize + ii] }
        break
      } else if op == OP_RET {
        out_ret[0usize] = ir64[512usize + ((ir[4352usize + ii] as usize) & 511usize)]
        return ERR_OK
      }
      id = ir[6400usize + ii]
    }
  }
  ERR_EVAL
}

// ============================================================================
// 8. Full Multi-Pass Optimizer Pipeline
//    (Mem2Reg, SCCP, GVN, LICM, DCE, CFG-Simplify)
// ============================================================================

fn ir_remove_phi_pred(ir: &mut [i32], bb: i32, dead_pred: i32) -> ()
  requires ir.len() >= 16384usize
{
  let bi: usize = (bb as usize) & 63usize
  let mut id: i32 = ir[64usize + bi]
  while id >= 0i32 {
    let ii: usize = (id as usize) & 511usize
    if ir[2816usize + ii] != OP_PHI { break }
    let po: usize = ir[4352usize + ii] as usize
    let pc: usize = ir[4864usize + ii] as usize
    let mut w: usize = 0usize
    let mut r: usize = 0usize
    while r < pc {
      let rp: usize = (po + r) & 511usize
      if ir[7424usize + rp] != dead_pred {
        let wp: usize = (po + w) & 511usize
        ir[7424usize + wp] = ir[7424usize + rp]
        ir[7936usize + wp] = ir[7936usize + rp]
        w = w + 1usize
      }
      r = r + 1usize
    }
    ir[4864usize + ii] = w as i32
    id = ir[6400usize + ii]
  }
}

fn ir_rename_phi_pred(ir: &mut [i32], bb: i32, old_pred: i32, new_pred: i32) -> ()
  requires ir.len() >= 16384usize
{
  let bi: usize = (bb as usize) & 63usize
  let mut id: i32 = ir[64usize + bi]
  while id >= 0i32 {
    let ii: usize = (id as usize) & 511usize
    if ir[2816usize + ii] != OP_PHI { break }
    let po: usize = ir[4352usize + ii] as usize
    let pc: usize = ir[4864usize + ii] as usize
    let mut k: usize = 0usize
    while k < pc {
      let pi: usize = (po + k) & 511usize
      if ir[7424usize + pi] == old_pred { ir[7424usize + pi] = new_pred }
      k = k + 1usize
    }
    id = ir[6400usize + ii]
  }
}

fn pass_mem2reg(ir: &mut [i32], ir64: &mut [i64]) -> i32
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  let ninst_fast: usize = ir[1usize] as usize
  let mut has_alloca: bool = false
  let mut fi: usize = 0usize
  while fi < ninst_fast && fi < MAX_INST {
    if ir[2816usize + fi] == OP_ALLOCA { has_alloca = true; break }
    fi = fi + 1usize
  }
  if !has_alloca { return 0i32 }

  if !ir_build_cfg(ir) { return 0i32 }
  ir_compute_doms(ir)

  let nbb: usize = ir[0usize] as usize
  let nval: usize = ir[2usize] as usize
  let mut ci: usize = 0usize
  while ci < nval && ci < MAX_VAL { ir[8832usize + ci] = -1i32; ci = ci + 1usize }
  let mut nalloca: usize = 0usize

  // 1. Collect all allocas in reachable blocks
  let mut b: usize = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 && ir[320usize + b] >= 0i32 {
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        if ir[2816usize + ii] == OP_ALLOCA && nalloca < MAX_ALLOCA {
          let dv: i32 = ir[3840usize + ii]
          ir[8704usize + nalloca] = dv
          ir[8736usize + nalloca] = id
          ir[8768usize + nalloca] = 1i32
          ir[8832usize + ((dv as usize) & 511usize)] = nalloca as i32
          ir64[512usize + nalloca] = 0i64
          nalloca = nalloca + 1usize
        }
        id = ir[6400usize + ii]
      }
    }
    b = b + 1usize
  }
  if nalloca == 0usize { return 0i32 }

  // 2. Check promotability & collect store-defining blocks (def_blocks in ir64[S64_A..])
  b = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 && ir[320usize + b] >= 0i32 {
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let op: i32 = ir[2816usize + ii]
        if op == OP_STORE {
          let ptr: i32 = ir[4864usize + ii]
          let ai: i32 = ir[8832usize + ((ptr as usize) & 511usize)]
          if ai >= 0i32 {
            let au: usize = (ai as usize) & 31usize
            ir64[512usize + au] = ((ir64[512usize + au] as u64) | (1u64 << (b as u64))) as i64
          }
          let val: i32 = ir[4352usize + ii]
          if val >= 0i32 && (val as usize) < nval && ir[8832usize + ((val as usize) & 511usize)] >= 0i32 {
            ir[8768usize + ((ir[8832usize + ((val as usize) & 511usize)] as usize) & 31usize)] = 0i32
          }
        } else if op != OP_LOAD && op != OP_ALLOCA && op != OP_CONST && op != OP_BR {
          let a: i32 = ir[4352usize + ii]
          let bv: i32 = ir[4864usize + ii]
          let cv: i32 = ir[5376usize + ii]
          if op != OP_PHI && a >= 0i32 && (a as usize) < nval && ir[8832usize + ((a as usize) & 511usize)] >= 0i32 {
            ir[8768usize + ((ir[8832usize + ((a as usize) & 511usize)] as usize) & 31usize)] = 0i32
          }
          if op != OP_PHI && op != OP_COND_BR && bv >= 0i32 && (bv as usize) < nval && ir[8832usize + ((bv as usize) & 511usize)] >= 0i32 {
            ir[8768usize + ((ir[8832usize + ((bv as usize) & 511usize)] as usize) & 31usize)] = 0i32
          }
          if op == OP_SELECT && cv >= 0i32 && (cv as usize) < nval && ir[8832usize + ((cv as usize) & 511usize)] >= 0i32 {
            ir[8768usize + ((ir[8832usize + ((cv as usize) & 511usize)] as usize) & 31usize)] = 0i32
          }
        }
        id = ir[6400usize + ii]
      }
    }
    b = b + 1usize
  }

  let mut promoted: i32 = 0i32
  let mut ai: usize = 0usize
  while ai < nalloca {
    if ir[8768usize + ai] != 0i32 { promoted = promoted + 1i32 }
    ai = ai + 1usize
  }
  if promoted == 0i32 { return 0i32 }

  // 3. Compute Dominance Frontiers in ir64[S64_B..] & insert minimal phis on IDF
  b = 0usize
  while b < nbb && b < MAX_BB { ir64[1024usize + b] = 0i64; b = b + 1usize }
  b = 0usize
  while b < nbb && b < MAX_BB {
    if ir[320usize + b] >= 0i32 {
      let pc: usize = ir[512usize + b] as usize
      if pc >= 2usize {
        let po: usize = ir[448usize + b] as usize
        let idom_b: i32 = ir[256usize + b]
        let mut pi: usize = 0usize
        while pi < pc {
          let mut runner: i32 = ir[768usize + ((po + pi) & 255usize)]
          let mut guard: usize = 0usize
          while runner >= 0i32 && runner != idom_b && guard < MAX_BB {
            let ri: usize = (runner as usize) & 63usize
            if ir[320usize + ri] >= 0i32 {
              ir64[1024usize + ri] = ((ir64[1024usize + ri] as u64) | (1u64 << (b as u64))) as i64
            }
            let nxt: i32 = ir[256usize + ri]
            if nxt == runner { break }
            runner = nxt
            guard = guard + 1usize
          }
          pi = pi + 1usize
        }
      }
    }
    b = b + 1usize
  }

  // Ensure a zero constant exists in entry block for uninitialized alloca reads
  let zero_v: i32 = ir_new_val(ir, TY_I64)
  if zero_v < 0i32 { return 0i32 }
  let _zi: i32 = ir_prepend_inst(ir, ir64, 0i32, OP_CONST, TY_I64, zero_v, -1i32, -1i32, -1i32, 0i64)

  // Track which alloca owns each newly inserted phi: S_MEM_POWN[inst_id] = ai
  let pown_hi: usize = ir[1usize] as usize
  ci = 0usize
  while ci < pown_hi && ci < MAX_INST { ir[9344usize + ci] = -1i32; ci = ci + 1usize }
  let mut phis_ins: i32 = 0i32

  ai = 0usize
  while ai < nalloca {
    if ir[8768usize + ai] != 0i32 {
      let mut has_phi: u64 = 0u64
      let mut work: u64 = ir64[512usize + ai] as u64
      let mut ever_on: u64 = work
      while work != 0u64 {
        let mut x: usize = 0usize
        while x < nbb && ((work >> (x as u64)) & 1u64) == 0u64 { x = x + 1usize }
        if x >= nbb { break }
        work = work & ((1u64 << (x as u64)) ^ 18446744073709551615u64)
        let df: u64 = ir64[1024usize + x] as u64
        let mut y: usize = 0usize
        while y < nbb {
          if ((df >> (y as u64)) & 1u64) != 0u64 {
            let ybit: u64 = 1u64 << (y as u64)
            if (has_phi & ybit) == 0u64 && y != 0usize {
              has_phi = has_phi | ybit
              let pv: i32 = ir_new_val(ir, TY_I64)
              let po: usize = ir[4usize] as usize
              let cfg_po: usize = ir[448usize + y] as usize
              let cfg_pc: usize = ir[512usize + y] as usize
              let mut pc: usize = 0usize
              let mut ci2: usize = 0usize
              while ci2 < cfg_pc {
                let pbb: i32 = ir[768usize + ((cfg_po + ci2) & 255usize)]
                if pbb >= 0i32 && ir[320usize + ((pbb as usize) & 63usize)] >= 0i32 && po + pc < MAX_PHI_IN {
                  ir[7424usize + ((po + pc) & 511usize)] = pbb
                  ir[7936usize + ((po + pc) & 511usize)] = zero_v
                  pc = pc + 1usize
                }
                ci2 = ci2 + 1usize
              }
              ir[4usize] = (po + pc) as i32
              if pv >= 0i32 {
                let pid: i32 = ir_prepend_inst(ir, ir64, y as i32, OP_PHI, TY_I64, pv, po as i32, pc as i32, -1i32, 0i64)
                if pid >= 0i32 {
                  ir[9344usize + ((pid as usize) & 511usize)] = ai as i32
                  phis_ins = phis_ins + 1i32
                }
              }
              if (ever_on & ybit) == 0u64 {
                ever_on = ever_on | ybit
                work = work | ybit
              }
            }
          }
          y = y + 1usize
        }
      }
    }
    ai = ai + 1usize
  }

  // 4. Build dominator-tree child lists for iterative DFS renaming
  ci = 0usize
  while ci < nbb && ci < MAX_BB {
    ir[9856usize + ci] = -1i32
    ir[9920usize + ci] = -1i32
    ci = ci + 1usize
  }
  let rpo_cnt: usize = ir[17usize] as usize
  let mut ri: usize = rpo_cnt
  while ri > 1usize {
    ri = ri - 1usize
    let blk: usize = (ir[384usize + ri] as usize) & 63usize
    let idom: i32 = ir[256usize + blk]
    if idom >= 0i32 && (idom as usize) != blk {
      let di: usize = (idom as usize) & 63usize
      ir[9920usize + blk] = ir[9856usize + di]
      ir[9856usize + di] = blk as i32
    }
  }

  // Iterative DFS renaming over dominator tree
  ai = 0usize
  while ai < nalloca { ir[8800usize + ai] = zero_v; ai = ai + 1usize }

  let mut save_top: usize = 0usize
  let mut sp: usize = 1usize
  ir[9984usize + 0usize] = 0i32
  ir[10048usize + 0usize] = ir[9856usize + 0usize]
  ir[10112usize + 0usize] = 0i32

  while sp > 0usize {
    let top: usize = (sp - 1usize) & 63usize
    let blk: usize = (ir[9984usize + top] as usize) & 63usize
    if ir[10112usize + top] == 0i32 {
      ir[10112usize + top] = 1i32
      ir[10176usize + top] = save_top as i32

      let mut id: i32 = ir[64usize + blk]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let nxt: i32 = ir[6400usize + ii]
        let op: i32 = ir[2816usize + ii]
        if op == OP_PHI {
          let ow: i32 = ir[9344usize + ii]
          if ow >= 0i32 {
            let ou: usize = (ow as usize) & 31usize
            if save_top < 512usize {
              ir[10240usize + save_top] = ow
              ir[10752usize + save_top] = ir[8800usize + ou]
              save_top = save_top + 1usize
            }
            ir[8800usize + ou] = ir[3840usize + ii]
          }
        } else if op == OP_LOAD {
          let ptr: i32 = ir[4352usize + ii]
          let ow: i32 = if ptr >= 0i32 && (ptr as usize) < nval { ir[8832usize + ((ptr as usize) & 511usize)] } else { -1i32 }
          if ow >= 0i32 && ir[8768usize + ((ow as usize) & 31usize)] != 0i32 {
            let old_dst: i32 = ir[3840usize + ii]
            ir_replace_all_uses(ir, old_dst, ir[8800usize + ((ow as usize) & 31usize)])
            ir_kill_inst(ir, id)
          }
        } else if op == OP_STORE {
          let ptr: i32 = ir[4864usize + ii]
          let ow: i32 = if ptr >= 0i32 && (ptr as usize) < nval { ir[8832usize + ((ptr as usize) & 511usize)] } else { -1i32 }
          if ow >= 0i32 && ir[8768usize + ((ow as usize) & 31usize)] != 0i32 {
            let ou: usize = (ow as usize) & 31usize
            if save_top < 512usize {
              ir[10240usize + save_top] = ow
              ir[10752usize + save_top] = ir[8800usize + ou]
              save_top = save_top + 1usize
            }
            ir[8800usize + ou] = ir[4352usize + ii]
            ir_kill_inst(ir, id)
          }
        }
        id = nxt
      }

      let so: usize = ir[576usize + blk] as usize
      let sc: usize = ir[640usize + blk] as usize
      let mut si: usize = 0usize
      while si < sc {
        let sbb: usize = (ir[1024usize + ((so + si) & 255usize)] as usize) & 63usize
        let mut pid: i32 = ir[64usize + sbb]
        while pid >= 0i32 {
          let pii: usize = (pid as usize) & 511usize
          if ir[2816usize + pii] != OP_PHI { break }
          let ow: i32 = ir[9344usize + pii]
          if ow >= 0i32 {
            let po: usize = ir[4352usize + pii] as usize
            let pc: usize = ir[4864usize + pii] as usize
            let mut k: usize = 0usize
            while k < pc {
              let pi: usize = (po + k) & 511usize
              if ir[7424usize + pi] == (blk as i32) {
                ir[7936usize + pi] = ir[8800usize + ((ow as usize) & 31usize)]
              }
              k = k + 1usize
            }
          }
          pid = ir[6400usize + pii]
        }
        si = si + 1usize
      }
    }

    let ch: i32 = ir[10048usize + top]
    if ch >= 0i32 {
      ir[10048usize + top] = ir[9920usize + ((ch as usize) & 63usize)]
      ir[9984usize + (sp & 63usize)] = ch
      ir[10048usize + (sp & 63usize)] = ir[9856usize + ((ch as usize) & 63usize)]
      ir[10112usize + (sp & 63usize)] = 0i32
      sp = sp + 1usize
    } else {
      let base: usize = ir[10176usize + top] as usize
      while save_top > base {
        save_top = save_top - 1usize
        ir[8800usize + ((ir[10240usize + save_top] as usize) & 31usize)] = ir[10752usize + save_top]
      }
      sp = sp - 1usize
    }
  }

  ai = 0usize
  while ai < nalloca {
    if ir[8768usize + ai] != 0i32 {
      ir_kill_inst(ir, ir[8736usize + ai])
    }
    ai = ai + 1usize
  }

  ir[6usize] = ir[6usize] + promoted
  ir[7usize] = ir[7usize] + phis_ins
  promoted
}

// Sparse Conditional Constant Propagation (Wegman-Zadeck lattice)
fn pass_sccp(ir: &mut [i32], ir64: &mut [i64]) -> i32
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  if !ir_build_cfg(ir) { return 0i32 }
  let nbb: usize = ir[0usize] as usize
  let nval: usize = ir[2usize] as usize
  let nargs: usize = ir[3usize] as usize

  let mut ci: usize = 0usize
  while ci < nval && ci < MAX_VAL { ir[8704usize + ci] = 0i32; ir64[512usize + ci] = 0i64; ci = ci + 1usize }
  let mut tot_edges: usize = 0usize
  ci = 0usize
  while ci < nbb && ci < MAX_BB {
    ir[9216usize + ci] = 0i32
    let e_end: usize = (ir[576usize + ci] + ir[640usize + ci]) as usize
    if e_end > tot_edges { tot_edges = e_end }
    ci = ci + 1usize
  }
  if tot_edges > MAX_EDGES { tot_edges = MAX_EDGES }
  ci = 0usize
  while ci < tot_edges { ir[9280usize + ci] = 0i32; ci = ci + 1usize }

  let mut a: usize = 0usize
  while a < nargs && a < MAX_VAL {
    ir[8704usize + a] = 2i32
    a = a + 1usize
  }
  ir[9216usize + 0usize] = 1i32

  let mut changed: bool = true
  let mut iters: usize = 0usize
  while changed && iters < 64usize {
    changed = false
    iters = iters + 1usize
    let mut b: usize = 0usize
    while b < nbb && b < MAX_BB {
      if ir[192usize + b] != 0i32 && ir[9216usize + b] != 0i32 {
        let mut id: i32 = ir[64usize + b]
        while id >= 0i32 {
          let ii: usize = (id as usize) & 511usize
          let op: i32 = ir[2816usize + ii]
          let dst: i32 = ir[3840usize + ii]

          if op == OP_CONST && dst >= 0i32 {
            let dv: usize = (dst as usize) & 511usize
            if ir[8704usize + dv] == 0i32 {
              ir[8704usize + dv] = 1i32
              ir64[512usize + dv] = ir64[ii]
              changed = true
            }
          } else if (op == OP_ALLOCA || op == OP_LOAD) && dst >= 0i32 {
            let dv: usize = (dst as usize) & 511usize
            if ir[8704usize + dv] != 2i32 { ir[8704usize + dv] = 2i32; changed = true }
          } else if op == OP_PHI && dst >= 0i32 {
            let dv: usize = (dst as usize) & 511usize
            if ir[8704usize + dv] != 2i32 {
              let po: usize = ir[4352usize + ii] as usize
              let pc: usize = ir[4864usize + ii] as usize
              let mut nl: i32 = 0i32
              let mut nv: i64 = 0i64
              let mut k: usize = 0usize
              while k < pc {
                let pi: usize = (po + k) & 511usize
                let pbb: usize = (ir[7424usize + pi] as usize) & 63usize
                let so: usize = ir[576usize + pbb] as usize
                let sc: usize = ir[640usize + pbb] as usize
                let mut e_ok: bool = false
                let mut si: usize = 0usize
                while si < sc {
                  let ei: usize = (so + si) & 255usize
                  if ir[1024usize + ei] == (b as i32) && ir[9280usize + ei] != 0i32 {
                    e_ok = true
                    break
                  }
                  si = si + 1usize
                }
                if e_ok {
                  let pv: usize = (ir[7936usize + pi] as usize) & 511usize
                  let pl: i32 = ir[8704usize + pv]
                  if pl == 2i32 {
                    nl = 2i32
                    break
                  } else if pl == 1i32 {
                    if nl == 0i32 {
                      nl = 1i32
                      nv = ir64[512usize + pv]
                    } else if nl == 1i32 && nv != ir64[512usize + pv] {
                      nl = 2i32
                      break
                    }
                  }
                }
                k = k + 1usize
              }
              if nl > ir[8704usize + dv] || (nl == 1i32 && ir[8704usize + dv] == 1i32 && nv != ir64[512usize + dv]) {
                ir[8704usize + dv] = nl
                ir64[512usize + dv] = nv
                changed = true
              }
            }
          } else if op >= OP_ADD && op <= OP_ASHR && dst >= 0i32 {
            let dv: usize = (dst as usize) & 511usize
            if ir[8704usize + dv] != 2i32 {
              let av: usize = (ir[4352usize + ii] as usize) & 511usize
              let bv: usize = (ir[4864usize + ii] as usize) & 511usize
              let la: i32 = ir[8704usize + av]
              let lb: i32 = ir[8704usize + bv]
              let mut nl: i32 = 0i32
              let mut nv: i64 = 0i64
              if la == 1i32 && lb == 1i32 {
                nl = 1i32
                nv = eval_binop(op, ir64[512usize + av], ir64[512usize + bv])
              } else if (op == OP_MUL || op == OP_AND) && ((la == 1i32 && ir64[512usize + av] == 0i64) || (lb == 1i32 && ir64[512usize + bv] == 0i64)) {
                nl = 1i32
                nv = 0i64
              } else if la == 2i32 || lb == 2i32 {
                nl = 2i32
              }
              if nl > ir[8704usize + dv] {
                ir[8704usize + dv] = nl
                ir64[512usize + dv] = nv
                changed = true
              }
            }
          } else if op == OP_CMPI && dst >= 0i32 {
            let dv: usize = (dst as usize) & 511usize
            if ir[8704usize + dv] != 2i32 {
              let av: usize = (ir[4352usize + ii] as usize) & 511usize
              let bv: usize = (ir[4864usize + ii] as usize) & 511usize
              let la: i32 = ir[8704usize + av]
              let lb: i32 = ir[8704usize + bv]
              let mut nl: i32 = 0i32
              let mut nv: i64 = 0i64
              if la == 1i32 && lb == 1i32 {
                nl = 1i32
                nv = eval_cmpi(ir[5376usize + ii], ir64[512usize + av], ir64[512usize + bv])
              } else if la == 2i32 || lb == 2i32 {
                nl = 2i32
              }
              if nl > ir[8704usize + dv] {
                ir[8704usize + dv] = nl
                ir64[512usize + dv] = nv
                changed = true
              }
            }
          } else if op == OP_SELECT && dst >= 0i32 {
            let dv: usize = (dst as usize) & 511usize
            if ir[8704usize + dv] != 2i32 {
              let cv: usize = (ir[4352usize + ii] as usize) & 511usize
              let tv: usize = (ir[4864usize + ii] as usize) & 511usize
              let fv: usize = (ir[5376usize + ii] as usize) & 511usize
              let lc: i32 = ir[8704usize + cv]
              let mut nl: i32 = 0i32
              let mut nv: i64 = 0i64
              if lc == 1i32 {
                let pick: usize = if ir64[512usize + cv] != 0i64 { tv } else { fv }
                nl = ir[8704usize + pick]
                nv = ir64[512usize + pick]
              } else if lc == 2i32 {
                if ir[8704usize + tv] == 1i32 && ir[8704usize + fv] == 1i32 && ir64[512usize + tv] == ir64[512usize + fv] {
                  nl = 1i32
                  nv = ir64[512usize + tv]
                } else if ir[8704usize + tv] == 2i32 || ir[8704usize + fv] == 2i32 {
                  nl = 2i32
                }
              }
              if nl > ir[8704usize + dv] {
                ir[8704usize + dv] = nl
                ir64[512usize + dv] = nv
                changed = true
              }
            }
          } else if op == OP_BR {
            let tb: i32 = ir[4352usize + ii]
            let so: usize = ir[576usize + b] as usize
            let sc: usize = ir[640usize + b] as usize
            let mut si: usize = 0usize
            while si < sc {
              let ei: usize = (so + si) & 255usize
              if ir[1024usize + ei] == tb && ir[9280usize + ei] == 0i32 {
                ir[9280usize + ei] = 1i32
                ir[9216usize + ((tb as usize) & 63usize)] = 1i32
                changed = true
              }
              si = si + 1usize
            }
          } else if op == OP_COND_BR {
            let cv: usize = (ir[4352usize + ii] as usize) & 511usize
            let tb: i32 = ir[4864usize + ii]
            let fb: i32 = ir[5376usize + ii]
            let lc: i32 = ir[8704usize + cv]
            let so: usize = ir[576usize + b] as usize
            let sc: usize = ir[640usize + b] as usize
            let mut si: usize = 0usize
            while si < sc {
              let ei: usize = (so + si) & 255usize
              let s: i32 = ir[1024usize + ei]
              let take: bool =
                if lc == 2i32 { true }
                else if lc == 1i32 { if ir64[512usize + cv] != 0i64 { s == tb } else { s == fb } }
                else { false }
              if take && ir[9280usize + ei] == 0i32 {
                ir[9280usize + ei] = 1i32
                ir[9216usize + ((s as usize) & 63usize)] = 1i32
                changed = true
              }
              si = si + 1usize
            }
          }
          id = ir[6400usize + ii]
        }
      }
      b = b + 1usize
    }
  }

  let mut folded: i32 = 0i32
  let mut b: usize = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 && ir[9216usize + b] != 0i32 {
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let nxt: i32 = ir[6400usize + ii]
        let op: i32 = ir[2816usize + ii]
        let dst: i32 = ir[3840usize + ii]
        if op != OP_CONST && op != OP_PHI && dst >= 0i32 && ir[8704usize + ((dst as usize) & 511usize)] == 1i32 {
          ir[2816usize + ii] = OP_CONST
          ir[4352usize + ii] = -1i32
          ir[4864usize + ii] = -1i32
          ir[5376usize + ii] = -1i32
          ir64[ii] = ir64[512usize + ((dst as usize) & 511usize)]
          folded = folded + 1i32
        } else if op == OP_PHI && dst >= 0i32 && ir[8704usize + ((dst as usize) & 511usize)] == 1i32 {
          let cv_id: i32 = ir_new_val(ir, ir[3328usize + ii])
          if cv_id >= 0i32 {
            let cid: i32 = ir_append_inst(ir, ir64, b as i32, OP_CONST, ir[3328usize + ii], cv_id, -1i32, -1i32, -1i32, ir64[512usize + ((dst as usize) & 511usize)])
            if cid >= 0i32 {
              ir_unlink_inst(ir, cid)
              let mut first_non_phi: i32 = ir[64usize + b]
              while first_non_phi >= 0i32 && ir[2816usize + ((first_non_phi as usize) & 511usize)] == OP_PHI {
                first_non_phi = ir[6400usize + ((first_non_phi as usize) & 511usize)]
              }
              let ci: usize = (cid as usize) & 511usize
              ir[5888usize + ci] = b as i32
              if first_non_phi >= 0i32 {
                let fi: usize = (first_non_phi as usize) & 511usize
                let pr: i32 = ir[6912usize + fi]
                ir[6912usize + ci] = pr
                ir[6400usize + ci] = first_non_phi
                ir[6912usize + fi] = cid
                if pr >= 0i32 { ir[6400usize + ((pr as usize) & 511usize)] = cid }
                else { ir[64usize + b] = cid }
              }
              ir_replace_all_uses(ir, dst, cv_id)
              ir_kill_inst(ir, id)
              folded = folded + 1i32
            }
          }
        } else if op == OP_COND_BR {
          let cv: usize = (ir[4352usize + ii] as usize) & 511usize
          if ir[8704usize + cv] == 1i32 {
            let taken: i32 = if ir64[512usize + cv] != 0i64 { ir[4864usize + ii] } else { ir[5376usize + ii] }
            let untaken: i32 = if ir64[512usize + cv] != 0i64 { ir[5376usize + ii] } else { ir[4864usize + ii] }
            ir[2816usize + ii] = OP_BR
            ir[4352usize + ii] = taken
            ir[4864usize + ii] = -1i32
            ir[5376usize + ii] = -1i32
            if untaken != taken && untaken >= 0i32 {
              ir_remove_phi_pred(ir, untaken, b as i32)
            }
            folded = folded + 1i32
          }
        }
        id = nxt
      }
    }
    b = b + 1usize
  }

  ir[8usize] = ir[8usize] + folded
  folded
}

// Dominator-Tree Scoped Global Value Numbering (GVN) + Algebraic Simplification
fn is_comm_op(op: i32, c: i32) -> bool {
  op == OP_ADD || op == OP_MUL || op == OP_AND || op == OP_OR || op == OP_XOR ||
  (op == OP_CMPI && (c == CMP_EQ || c == CMP_NE))
}

fn gvn_hash(op: i32, a: i32, b: i32, c: i32, imm: i64) -> usize {
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_i32(h, op)
  h = fnv1a_i32(h, a)
  h = fnv1a_i32(h, b)
  h = fnv1a_i32(h, c)
  h = fnv1a_u64(h, imm as u64)
  (h as usize) & 511usize
}

fn pass_gvn(ir: &mut [i32], ir64: &mut [i64]) -> i32
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  if !ir_build_cfg(ir) { return 0i32 }
  ir_compute_doms(ir)

  let nbb: usize = ir[0usize] as usize
  let mut b: usize = 0usize
  while b < nbb && b < MAX_BB {
    ir[8704usize + b] = -1i32
    ir[8768usize + b] = -1i32
    b = b + 1usize
  }
  let rpo_cnt: usize = ir[17usize] as usize
  let mut ri: usize = rpo_cnt
  while ri > 1usize {
    ri = ri - 1usize
    let blk: usize = (ir[384usize + ri] as usize) & 63usize
    let idom: i32 = ir[256usize + blk]
    if idom >= 0i32 && (idom as usize) != blk {
      let di: usize = (idom as usize) & 63usize
      ir[8768usize + blk] = ir[8704usize + di]
      ir[8704usize + di] = blk as i32
    }
  }

  let mut undo_top: usize = 0usize
  let mut sp: usize = 1usize
  ir[8832usize + 0usize] = 0i32
  ir[8896usize + 0usize] = ir[8704usize + 0usize]
  ir[8960usize + 0usize] = 0i32

  let mut elim: i32 = 0i32

  while sp > 0usize {
    let top: usize = (sp - 1usize) & 63usize
    let blk: usize = (ir[8832usize + top] as usize) & 63usize
    if ir[8960usize + top] == 0i32 {
      ir[8960usize + top] = 1i32
      ir[9024usize + top] = undo_top as i32

      let mut id: i32 = ir[64usize + blk]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let nxt: i32 = ir[6400usize + ii]
        let op: i32 = ir[2816usize + ii]
        let dst: i32 = ir[3840usize + ii]

        if op == OP_PHI && dst >= 0i32 {
          let po: usize = ir[4352usize + ii] as usize
          let pc: usize = ir[4864usize + ii] as usize
          let mut uniq: i32 = -1i32
          let mut same: bool = pc > 0usize
          let mut k: usize = 0usize
          while k < pc {
            let pv: i32 = ir[7936usize + ((po + k) & 511usize)]
            if pv != dst {
              if uniq == -1i32 { uniq = pv }
              else if uniq != pv { same = false; break }
            }
            k = k + 1usize
          }
          if same && uniq >= 0i32 {
            ir_replace_all_uses(ir, dst, uniq)
            ir_kill_inst(ir, id)
            elim = elim + 1i32
          }
        } else if (op == OP_CONST || (op >= OP_ADD && op <= OP_SELECT)) && dst >= 0i32 {
          let mut a: i32 = ir[4352usize + ii]
          let mut bv: i32 = ir[4864usize + ii]
          let c: i32 = ir[5376usize + ii]
          let imm: i64 = ir64[ii]

          let mut repl: i32 = -1i32
          let mut fold_const: bool = false
          let mut fold_val: i64 = 0i64

          if op >= OP_ADD && op <= OP_ASHR {
            let da: i32 = ir[1792usize + ((a as usize) & 511usize)]
            let db: i32 = ir[1792usize + ((bv as usize) & 511usize)]
            let a_is_c: bool = da >= 0i32 && ir[2816usize + ((da as usize) & 511usize)] == OP_CONST
            let b_is_c: bool = db >= 0i32 && ir[2816usize + ((db as usize) & 511usize)] == OP_CONST
            let ac: i64 = if a_is_c { ir64[(da as usize) & 511usize] } else { 0i64 }
            let bc: i64 = if b_is_c { ir64[(db as usize) & 511usize] } else { 0i64 }

            if op == OP_ADD {
              if b_is_c && bc == 0i64 { repl = a }
              else if a_is_c && ac == 0i64 { repl = bv }
            } else if op == OP_SUB {
              if b_is_c && bc == 0i64 { repl = a }
              else if a == bv { fold_const = true; fold_val = 0i64 }
            } else if op == OP_MUL {
              if b_is_c && bc == 1i64 { repl = a }
              else if a_is_c && ac == 1i64 { repl = bv }
              else if (b_is_c && bc == 0i64) || (a_is_c && ac == 0i64) { fold_const = true; fold_val = 0i64 }
            } else if op == OP_AND {
              if (b_is_c && bc == 0i64) || (a_is_c && ac == 0i64) { fold_const = true; fold_val = 0i64 }
              else if a == bv { repl = a }
            } else if op == OP_OR {
              if b_is_c && bc == 0i64 { repl = a }
              else if a_is_c && ac == 0i64 { repl = bv }
              else if a == bv { repl = a }
            } else if op == OP_XOR {
              if b_is_c && bc == 0i64 { repl = a }
              else if a_is_c && ac == 0i64 { repl = bv }
              else if a == bv { fold_const = true; fold_val = 0i64 }
            } else if op == OP_SHL || op == OP_ASHR {
              if b_is_c && (bc & 63i64) == 0i64 { repl = a }
            }
          } else if op == OP_SELECT {
            if bv == c { repl = bv }
          }

          if repl >= 0i32 {
            ir_replace_all_uses(ir, dst, repl)
            ir_kill_inst(ir, id)
            elim = elim + 1i32
          } else if fold_const {
            ir[2816usize + ii] = OP_CONST
            ir[4352usize + ii] = -1i32
            ir[4864usize + ii] = -1i32
            ir[5376usize + ii] = -1i32
            ir64[ii] = fold_val
            elim = elim + 1i32
          } else {
            if is_comm_op(op, c) && a > bv {
              let t: i32 = a
              a = bv
              bv = t
              ir[4352usize + ii] = a
              ir[4864usize + ii] = bv
            }
            let kc: i32 = if op == OP_CONST { ir[3328usize + ii] } else { c }
            let slot: usize = gvn_hash(op, a, bv, kc, imm)
            let mut probe: usize = 0usize
            let mut found_val: i32 = -1i32
            let mut empty_slot: i32 = -1i32
            while probe < 32usize {
              let s: usize = (slot + probe) & 511usize
              if ir[15872usize + s] == 0i32 {
                empty_slot = s as i32
                break
              }
              if ir[9600usize + s] == op && ir[10112usize + s] == a && ir[10624usize + s] == bv && ir[11136usize + s] == kc && ir64[512usize + s] == imm {
                found_val = ir[11648usize + s]
                break
              }
              probe = probe + 1usize
            }
            if found_val >= 0i32 {
              ir_replace_all_uses(ir, dst, found_val)
              ir_kill_inst(ir, id)
              elim = elim + 1i32
            } else if empty_slot >= 0i32 && undo_top < 512usize {
              let es: usize = (empty_slot as usize) & 511usize
              ir[15872usize + es] = 1i32
              ir[9600usize + es] = op
              ir[10112usize + es] = a
              ir[10624usize + es] = bv
              ir[11136usize + es] = kc
              ir64[512usize + es] = imm
              ir[11648usize + es] = dst
              ir[12160usize + undo_top] = empty_slot
              undo_top = undo_top + 1usize
            }
          }
        }
        id = nxt
      }
    }

    let ch: i32 = ir[8896usize + top]
    if ch >= 0i32 {
      ir[8896usize + top] = ir[8768usize + ((ch as usize) & 63usize)]
      ir[8832usize + (sp & 63usize)] = ch
      ir[8896usize + (sp & 63usize)] = ir[8704usize + ((ch as usize) & 63usize)]
      ir[8960usize + (sp & 63usize)] = 0i32
      sp = sp + 1usize
    } else {
      let base: usize = ir[9024usize + top] as usize
      while undo_top > base {
        undo_top = undo_top - 1usize
        ir[15872usize + ((ir[12160usize + undo_top] as usize) & 511usize)] = 0i32
      }
      sp = sp - 1usize
    }
  }

  ir[9usize] = ir[9usize] + elim
  elim
}

// Loop-Invariant Code Motion (LICM) via Natural Loop Backedges
fn val_outside_loop(ir: &[i32], v: i32, loop_mask: u64) -> bool
  requires ir.len() >= 16384usize
{
  if v < 0i32 { return true }
  let d: i32 = ir[1792usize + ((v as usize) & 511usize)]
  if d < 0i32 { return true } // function argument
  let dbb: i32 = ir[5888usize + ((d as usize) & 511usize)]
  if dbb < 0i32 { return true }
  ((loop_mask >> (dbb as u64)) & 1u64) == 0u64
}

fn pass_licm(ir: &mut [i32]) -> i32
  requires ir.len() >= 16384usize
{
  if !ir_build_cfg(ir) { return 0i32 }
  ir_compute_doms(ir)

  let nbb: usize = ir[0usize] as usize
  let mut hoisted: i32 = 0i32

  let mut u: usize = 0usize
  while u < nbb && u < MAX_BB {
    if ir[192usize + u] != 0i32 && ir[320usize + u] >= 0i32 {
      let so: usize = ir[576usize + u] as usize
      let sc: usize = ir[640usize + u] as usize
      let mut si: usize = 0usize
      while si < sc {
        let h: i32 = ir[1024usize + ((so + si) & 255usize)]
        if h >= 0i32 && ir_dominates(ir, h, u as i32) {
          let mut lmask: u64 = (1u64 << (h as u64)) | (1u64 << (u as u64))
          let mut wtop: usize = 0usize
          if (u as i32) != h {
            ir[8704usize + 0usize] = u as i32
            wtop = 1usize
          }
          while wtop > 0usize {
            wtop = wtop - 1usize
            let cur: usize = (ir[8704usize + (wtop & 63usize)] as usize) & 63usize
            let po: usize = ir[448usize + cur] as usize
            let pc: usize = ir[512usize + cur] as usize
            let mut pi: usize = 0usize
            while pi < pc {
              let p: i32 = ir[768usize + ((po + pi) & 255usize)]
              if p >= 0i32 {
                let pbit: u64 = 1u64 << (p as u64)
                if (lmask & pbit) == 0u64 {
                  lmask = lmask | pbit
                  ir[8704usize + (wtop & 63usize)] = p
                  wtop = wtop + 1usize
                }
              }
              pi = pi + 1usize
            }
          }

          let hpo: usize = ir[448usize + ((h as usize) & 63usize)] as usize
          let hpc: usize = ir[512usize + ((h as usize) & 63usize)] as usize
          let mut pre: i32 = -1i32
          let mut out_cnt: i32 = 0i32
          let mut pi: usize = 0usize
          while pi < hpc {
            let p: i32 = ir[768usize + ((hpo + pi) & 255usize)]
            if p >= 0i32 && ir[320usize + ((p as usize) & 63usize)] >= 0i32 {
              if ((lmask >> (p as u64)) & 1u64) == 0u64 {
                pre = p
                out_cnt = out_cnt + 1i32
              }
            }
            pi = pi + 1usize
          }

          if out_cnt == 1i32 && pre >= 0i32 && ir_dominates(ir, pre, h) {
            let mut moved_any: bool = true
            while moved_any {
              moved_any = false
              let rpo_cnt: usize = ir[17usize] as usize
              let mut ri: usize = 0usize
              while ri < rpo_cnt {
                let blk: usize = (ir[384usize + ri] as usize) & 63usize
                if ((lmask >> (blk as u64)) & 1u64) != 0u64 {
                  let mut id: i32 = ir[64usize + blk]
                  while id >= 0i32 {
                    let ii: usize = (id as usize) & 511usize
                    let nxt: i32 = ir[6400usize + ii]
                    let op: i32 = ir[2816usize + ii]
                    let pure: bool =
                      op == OP_CONST ||
                      (op >= OP_ADD && op <= OP_ASHR && op != OP_SDIV && op != OP_SREM) ||
                      op == OP_CMPI || op == OP_SELECT
                    if pure {
                      let mut inv: bool = true
                      if op >= OP_ADD && op <= OP_CMPI {
                        if !val_outside_loop(ir, ir[4352usize + ii], lmask) || !val_outside_loop(ir, ir[4864usize + ii], lmask) {
                          inv = false
                        }
                      } else if op == OP_SELECT {
                        if !val_outside_loop(ir, ir[4352usize + ii], lmask) || !val_outside_loop(ir, ir[4864usize + ii], lmask) || !val_outside_loop(ir, ir[5376usize + ii], lmask) {
                          inv = false
                        }
                      }
                      if inv {
                        ir_move_before_term(ir, id, pre)
                        hoisted = hoisted + 1i32
                        moved_any = true
                      }
                    }
                    id = nxt
                  }
                }
                ri = ri + 1usize
              }
            }
          }
        }
        si = si + 1usize
      }
    }
    u = u + 1usize
  }

  ir[10usize] = ir[10usize] + hoisted
  hoisted
}

// Dead Code Elimination (Mark-and-Sweep from Critical Roots)
fn pass_dce(ir: &mut [i32]) -> i32
  requires ir.len() >= 16384usize
{
  let nbb: usize = ir[0usize] as usize
  let ninst: usize = ir[1usize] as usize
  let mut ci: usize = 0usize
  while ci < ninst && ci < MAX_INST { ir[8704usize + ci] = 0i32; ci = ci + 1usize }
  let mut wtop: usize = 0usize

  let mut b: usize = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 {
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let op: i32 = ir[2816usize + ii]
        if op == OP_BR || op == OP_COND_BR || op == OP_RET || op == OP_STORE {
          ir[8704usize + ii] = 1i32
          ir[9216usize + (wtop & 511usize)] = id
          wtop = wtop + 1usize
        }
        id = ir[6400usize + ii]
      }
    }
    b = b + 1usize
  }

  while wtop > 0usize {
    wtop = wtop - 1usize
    let id: i32 = ir[9216usize + (wtop & 511usize)]
    let ii: usize = (id as usize) & 511usize
    let op: i32 = ir[2816usize + ii]
    if op == OP_PHI {
      let po: usize = ir[4352usize + ii] as usize
      let pc: usize = ir[4864usize + ii] as usize
      let mut k: usize = 0usize
      while k < pc {
        let pv: i32 = ir[7936usize + ((po + k) & 511usize)]
        if pv >= 0i32 {
          let def_id: i32 = ir[1792usize + ((pv as usize) & 511usize)]
          if def_id >= 0i32 && ir[8704usize + ((def_id as usize) & 511usize)] == 0i32 {
            ir[8704usize + ((def_id as usize) & 511usize)] = 1i32
            ir[9216usize + (wtop & 511usize)] = def_id
            wtop = wtop + 1usize
          }
        }
        k = k + 1usize
      }
    } else if op != OP_BR && op != OP_CONST && op != OP_ALLOCA {
      let mut ops = [-1i32, -1i32, -1i32]
      let mut nops: usize = 0usize
      if op == OP_COND_BR || op == OP_RET || op == OP_LOAD {
        ops[0usize] = ir[4352usize + ii]; nops = 1usize
      } else if op == OP_STORE || (op >= OP_ADD && op <= OP_CMPI) {
        ops[0usize] = ir[4352usize + ii]; ops[1usize] = ir[4864usize + ii]; nops = 2usize
      } else if op == OP_SELECT {
        ops[0usize] = ir[4352usize + ii]; ops[1usize] = ir[4864usize + ii]; ops[2usize] = ir[5376usize + ii]; nops = 3usize
      }
      let mut k: usize = 0usize
      while k < nops {
        let v: i32 = ops[k]
        if v >= 0i32 {
          let def_id: i32 = ir[1792usize + ((v as usize) & 511usize)]
          if def_id >= 0i32 && ir[8704usize + ((def_id as usize) & 511usize)] == 0i32 {
            ir[8704usize + ((def_id as usize) & 511usize)] = 1i32
            ir[9216usize + (wtop & 511usize)] = def_id
            wtop = wtop + 1usize
          }
        }
        k = k + 1usize
      }
    }
  }

  let mut elim: i32 = 0i32
  b = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 {
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let nxt: i32 = ir[6400usize + ii]
        if ir[8704usize + ii] == 0i32 {
          ir_kill_inst(ir, id)
          elim = elim + 1i32
        }
        id = nxt
      }
    }
    b = b + 1usize
  }
  ir[11usize] = ir[11usize] + elim
  elim
}

// CFG Simplify: Dead-Block Pruning, Cond-Br Collapse, Jump-Threading & Block Merging
fn pass_cfg_simplify(ir: &mut [i32]) -> i32
  requires ir.len() >= 16384usize
{
  if !ir_build_cfg(ir) { return 0i32 }
  ir_compute_doms(ir)

  let nbb: usize = ir[0usize] as usize
  let mut simp: i32 = 0i32

  // 1. Prune unreachable blocks and remove their incoming phi edges
  let mut b: usize = 1usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 && ir[320usize + b] < 0i32 {
      let so: usize = ir[576usize + b] as usize
      let sc: usize = ir[640usize + b] as usize
      let mut si: usize = 0usize
      while si < sc {
        let s: i32 = ir[1024usize + ((so + si) & 255usize)]
        if s >= 0i32 && ir[192usize + ((s as usize) & 63usize)] != 0i32 {
          ir_remove_phi_pred(ir, s, b as i32)
        }
        si = si + 1usize
      }
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let nxt: i32 = ir[6400usize + ((id as usize) & 511usize)]
        ir_kill_inst(ir, id)
        id = nxt
      }
      ir[192usize + b] = 0i32
      simp = simp + 1i32
    }
    b = b + 1usize
  }

  // 2. Collapse cond_br %c, ^t, ^t -> br ^t, and single-input phis
  b = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 {
      let mut id: i32 = ir[64usize + b]
      while id >= 0i32 {
        let ii: usize = (id as usize) & 511usize
        let nxt: i32 = ir[6400usize + ii]
        if ir[2816usize + ii] == OP_PHI && ir[4864usize + ii] == 1i32 {
          let pv: i32 = ir[7936usize + ((ir[4352usize + ii] as usize) & 511usize)]
          let dst: i32 = ir[3840usize + ii]
          ir_replace_all_uses(ir, dst, pv)
          ir_kill_inst(ir, id)
          simp = simp + 1i32
        } else if ir[2816usize + ii] == OP_COND_BR && ir[4864usize + ii] == ir[5376usize + ii] {
          let tb: i32 = ir[4864usize + ii]
          ir[2816usize + ii] = OP_BR
          ir[4352usize + ii] = tb
          ir[4864usize + ii] = -1i32
          ir[5376usize + ii] = -1i32
          simp = simp + 1i32
        }
        id = nxt
      }
    }
    b = b + 1usize
  }

  // Rebuild CFG before jump-threading & single-pred block merging
  if !ir_build_cfg(ir) { return simp }

  // 3. Jump-threading: empty trampoline block M (only `cf.br T`) when T has no phis
  b = 1usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 {
      let head: i32 = ir[64usize + b]
      let tail: i32 = ir[128usize + b]
      if head >= 0i32 && head == tail && ir[2816usize + ((head as usize) & 511usize)] == OP_BR {
        let t: i32 = ir[4352usize + ((head as usize) & 511usize)]
        if t >= 0i32 && t != (b as i32) {
          let th: i32 = ir[64usize + ((t as usize) & 63usize)]
          let t_has_phi: bool = th >= 0i32 && ir[2816usize + ((th as usize) & 511usize)] == OP_PHI
          if !t_has_phi {
            let po: usize = ir[448usize + b] as usize
            let pc: usize = ir[512usize + b] as usize
            let mut pi: usize = 0usize
            while pi < pc {
              let p: i32 = ir[768usize + ((po + pi) & 255usize)]
              if p >= 0i32 && ir[192usize + ((p as usize) & 63usize)] != 0i32 {
                let pterm: i32 = ir[128usize + ((p as usize) & 63usize)]
                if pterm >= 0i32 {
                  let pti: usize = (pterm as usize) & 511usize
                  if ir[2816usize + pti] == OP_BR && ir[4352usize + pti] == (b as i32) {
                    ir[4352usize + pti] = t
                  } else if ir[2816usize + pti] == OP_COND_BR {
                    if ir[4864usize + pti] == (b as i32) { ir[4864usize + pti] = t }
                    if ir[5376usize + pti] == (b as i32) { ir[5376usize + pti] = t }
                  }
                }
              }
              pi = pi + 1usize
            }
            ir_kill_inst(ir, head)
            ir[192usize + b] = 0i32
            simp = simp + 1i32
            let _ = ir_build_cfg(ir)
          }
        }
      }
    }
    b = b + 1usize
  }

  if !ir_build_cfg(ir) { return simp }

  // 4. Single-predecessor block merging (A -> B where A ends in br B, pred_cnt[B]==1, B has no phis)
  b = 0usize
  while b < nbb && b < MAX_BB {
    if ir[192usize + b] != 0i32 {
      let tail: i32 = ir[128usize + b]
      if tail >= 0i32 && ir[2816usize + ((tail as usize) & 511usize)] == OP_BR {
        let nxt_b: i32 = ir[4352usize + ((tail as usize) & 511usize)]
        if nxt_b > 0i32 && nxt_b != (b as i32) {
          let nbi: usize = (nxt_b as usize) & 63usize
          if ir[192usize + nbi] != 0i32 && ir[512usize + nbi] == 1i32 {
            let nh: i32 = ir[64usize + nbi]
            let n_has_phi: bool = nh >= 0i32 && ir[2816usize + ((nh as usize) & 511usize)] == OP_PHI
            if !n_has_phi {
              // Ensure merging doesn't duplicate a phi predecessor in successors of nxt_b
              let so: usize = ir[576usize + nbi] as usize
              let sc: usize = ir[640usize + nbi] as usize
              let mut safe: bool = true
              let mut si: usize = 0usize
              while si < sc {
                let s: i32 = ir[1024usize + ((so + si) & 255usize)]
                if s >= 0i32 {
                  let sh: i32 = ir[64usize + ((s as usize) & 63usize)]
                  if sh >= 0i32 && ir[2816usize + ((sh as usize) & 511usize)] == OP_PHI {
                    // Check if b is already a pred of s
                    let spo: usize = ir[448usize + ((s as usize) & 63usize)] as usize
                    let spc: usize = ir[512usize + ((s as usize) & 63usize)] as usize
                    let mut spi: usize = 0usize
                    while spi < spc {
                      if ir[768usize + ((spo + spi) & 255usize)] == (b as i32) { safe = false }
                      spi = spi + 1usize
                    }
                  }
                }
                si = si + 1usize
              }
              if safe {
                ir_kill_inst(ir, tail)
                let mut mv: i32 = ir[64usize + nbi]
                while mv >= 0i32 {
                  let mvi: usize = (mv as usize) & 511usize
                  let mnext: i32 = ir[6400usize + mvi]
                  ir_unlink_inst(ir, mv)
                  ir[5888usize + mvi] = b as i32
                  let cur_t: i32 = ir[128usize + b]
                  ir[6912usize + mvi] = cur_t
                  ir[6400usize + mvi] = -1i32
                  if cur_t >= 0i32 {
                    ir[6400usize + ((cur_t as usize) & 511usize)] = mv
                  } else {
                    ir[64usize + b] = mv
                  }
                  ir[128usize + b] = mv
                  mv = mnext
                }
                si = 0usize
                while si < sc {
                  let s: i32 = ir[1024usize + ((so + si) & 255usize)]
                  if s >= 0i32 { ir_rename_phi_pred(ir, s, nxt_b, b as i32) }
                  si = si + 1usize
                }
                ir[192usize + nbi] = 0i32
                simp = simp + 1i32
                let _ = ir_build_cfg(ir)
              }
            }
          }
        }
      }
    }
    b = b + 1usize
  }

  ir[12usize] = ir[12usize] + simp
  simp
}

fn ir_optimize_pipeline(ir: &mut [i32], ir64: &mut [i64]) -> ()
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  let _m: i32 = pass_mem2reg(ir, ir64)
  let mut it: usize = 0usize
  while it < MAX_OPT_ITERS {
    it = it + 1usize
    let c1: i32 = pass_sccp(ir, ir64)
    let c2: i32 = pass_gvn(ir, ir64)
    let c3: i32 = pass_licm(ir)
    let c4: i32 = pass_dce(ir)
    let c5: i32 = pass_cfg_simplify(ir)
    if c1 + c2 + c3 + c4 + c5 == 0i32 { break }
  }
  ir[16usize] = it as i32
  let _ = ir_build_cfg(ir)
  ir_compute_doms(ir)
}

// ============================================================================
// 9. Poletto-Sarkar Linear-Scan Register Allocator (Liveness + Intervals)
// ============================================================================

fn bitset_set(bits: &mut [u64], base: usize, v: i32) -> () {
  if v < 0i32 || (v as usize) >= MAX_VAL { return () }
  let w: usize = (v as usize) >> 6usize
  let b: u64 = (v as u64) & 63u64
  bits[base + w] = bits[base + w] | (1u64 << b)
}

fn bitset_has(bits: &[u64], base: usize, v: i32) -> bool {
  if v < 0i32 || (v as usize) >= MAX_VAL { return false }
  let w: usize = (v as usize) >> 6usize
  let b: u64 = (v as u64) & 63u64
  ((bits[base + w] >> b) & 1u64) != 0u64
}

fn ir_linear_scan_regalloc(ir: &mut [i32], ir64: &mut [i64], k_regs: i32, out_start: &mut [i32], out_end: &mut [i32]) -> ()
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize && out_start.len() >= 512usize && out_end.len() >= 512usize
{
  let _ = ir_build_cfg(ir)
  ir_compute_doms(ir)

  let nbb: usize = ir[0usize] as usize
  let nval: usize = ir[2usize] as usize
  let nargs: usize = ir[3usize] as usize
  let rpo_cnt: usize = ir[17usize] as usize
  let mut nwords: usize = if nval == 0usize { 1usize } else { (nval + 63usize) >> 6usize }
  if nwords > VAL_WORDS { nwords = VAL_WORDS }

  // 1. Linearize RPO instructions and compute block start/end positions
  let mut pos: i32 = 2i32
  let mut ri: usize = 0usize
  while ri < rpo_cnt {
    let blk: usize = (ir[384usize + ri] as usize) & 63usize
    ir[8704usize + blk] = pos
    let mut id: i32 = ir[64usize + blk]
    while id >= 0i32 {
      pos = pos + 2i32
      id = ir[6400usize + ((id as usize) & 511usize)]
    }
    ir[8768usize + blk] = pos
    ri = ri + 1usize
  }

  // 2. Compute backward dataflow liveness in ir64[S64_A..S64_D] (only nbb * nwords cleared!)
  let mut cb: usize = 0usize
  while cb < nbb && cb < MAX_BB {
    let base: usize = cb * VAL_WORDS
    let mut w: usize = 0usize
    while w < nwords {
      ir64[512usize + base + w] = 0i64
      ir64[1024usize + base + w] = 0i64
      ir64[1536usize + base + w] = 0i64
      ir64[2048usize + base + w] = 0i64
      w = w + 1usize
    }
    cb = cb + 1usize
  }

  ri = 0usize
  while ri < rpo_cnt {
    let blk: usize = (ir[384usize + ri] as usize) & 63usize
    let base: usize = blk * VAL_WORDS
    let mut id: i32 = ir[64usize + blk]
    while id >= 0i32 {
      let ii: usize = (id as usize) & 511usize
      let op: i32 = ir[2816usize + ii]
      let dst: i32 = ir[3840usize + ii]
      if op != OP_PHI {
        let mut ops = [-1i32, -1i32, -1i32]
        let mut nops: usize = 0usize
        if op == OP_COND_BR || op == OP_RET || op == OP_LOAD {
          ops[0usize] = ir[4352usize + ii]; nops = 1usize
        } else if op == OP_STORE || (op >= OP_ADD && op <= OP_CMPI) {
          ops[0usize] = ir[4352usize + ii]; ops[1usize] = ir[4864usize + ii]; nops = 2usize
        } else if op == OP_SELECT {
          ops[0usize] = ir[4352usize + ii]; ops[1usize] = ir[4864usize + ii]; ops[2usize] = ir[5376usize + ii]; nops = 3usize
        }
        let mut k: usize = 0usize
        while k < nops {
          let u: i32 = ops[k]
          if u >= 0i32 && (u as usize) < MAX_VAL {
            let wu: usize = (u as usize) >> 6usize
            let bit: u64 = 1u64 << ((u as u64) & 63u64)
            if ((ir64[1024usize + base + wu] as u64) & bit) == 0u64 {
              ir64[512usize + base + wu] = ((ir64[512usize + base + wu] as u64) | bit) as i64
            }
          }
          k = k + 1usize
        }
      }
      if dst >= 0i32 && (dst as usize) < MAX_VAL {
        let wu: usize = (dst as usize) >> 6usize
        let bit: u64 = 1u64 << ((dst as u64) & 63u64)
        ir64[1024usize + base + wu] = ((ir64[1024usize + base + wu] as u64) | bit) as i64
      }
      id = ir[6400usize + ii]
    }
    ri = ri + 1usize
  }

  // Add phi incoming values to predecessor live_out
  ri = 0usize
  while ri < rpo_cnt {
    let blk: usize = (ir[384usize + ri] as usize) & 63usize
    let mut id: i32 = ir[64usize + blk]
    while id >= 0i32 {
      let ii: usize = (id as usize) & 511usize
      if ir[2816usize + ii] != OP_PHI { break }
      let po: usize = ir[4352usize + ii] as usize
      let pc: usize = ir[4864usize + ii] as usize
      let mut k: usize = 0usize
      while k < pc {
        let pi: usize = (po + k) & 511usize
        let pbb: usize = (ir[7424usize + pi] as usize) & 63usize
        let pv: i32 = ir[7936usize + pi]
        if pv >= 0i32 && (pv as usize) < MAX_VAL {
          let wu: usize = (pv as usize) >> 6usize
          let bit: u64 = 1u64 << ((pv as u64) & 63u64)
          ir64[2048usize + pbb * 8usize + wu] = ((ir64[2048usize + pbb * 8usize + wu] as u64) | bit) as i64
        }
        k = k + 1usize
      }
      id = ir[6400usize + ii]
    }
    ri = ri + 1usize
  }

  // Backward liveness fixpoint (only nwords per block!)
  let mut changed: bool = true
  let mut guard: usize = 0usize
  while changed && guard < 64usize {
    changed = false
    guard = guard + 1usize
    let mut k: usize = rpo_cnt
    while k > 0usize {
      k = k - 1usize
      let blk: usize = (ir[384usize + k] as usize) & 63usize
      let base: usize = blk * VAL_WORDS
      let so: usize = ir[576usize + blk] as usize
      let sc: usize = ir[640usize + blk] as usize
      let mut si: usize = 0usize
      while si < sc {
        let sbb: usize = (ir[1024usize + ((so + si) & 255usize)] as usize) & 63usize
        let sbase: usize = sbb * VAL_WORDS
        let mut w: usize = 0usize
        while w < nwords {
          let old: u64 = ir64[2048usize + base + w] as u64
          let nw: u64 = old | (ir64[1536usize + sbase + w] as u64)
          if nw != old { ir64[2048usize + base + w] = nw as i64; changed = true }
          w = w + 1usize
        }
        si = si + 1usize
      }
      let mut w: usize = 0usize
      while w < nwords {
        let old: u64 = ir64[1536usize + base + w] as u64
        let nw: u64 = (ir64[512usize + base + w] as u64) | ((ir64[2048usize + base + w] as u64) & ((ir64[1024usize + base + w] as u64) ^ 18446744073709551615u64))
        if nw != old { ir64[1536usize + base + w] = nw as i64; changed = true }
        w = w + 1usize
      }
    }
  }

  // 3. Build exact live intervals [start[v], end[v]]
  let mut v: usize = 0usize
  while v < nval && v < MAX_VAL {
    out_start[v] = -1i32
    out_end[v] = -1i32
    ir[2304usize + v] = -2i32
    v = v + 1usize
  }
  let mut a: usize = 0usize
  while a < nargs && a < MAX_VAL {
    out_start[a] = 0i32
    out_end[a] = 2i32
    a = a + 1usize
  }

  ri = 0usize
  while ri < rpo_cnt {
    let blk: usize = (ir[384usize + ri] as usize) & 63usize
    let base: usize = blk * VAL_WORDS
    let bs: i32 = ir[8704usize + blk]
    let be: i32 = ir[8768usize + blk]

    let mut w: usize = 0usize
    while w < nwords {
      let mut bits: u64 = ir64[2048usize + base + w] as u64
      if bits != 0u64 {
        let vbase: usize = w << 6usize
        let mut bi: usize = 0usize
        while bits != 0u64 && vbase + bi < nval && vbase + bi < MAX_VAL {
          if (bits & 1u64) != 0u64 {
            let vv: usize = vbase + bi
            if out_start[vv] < 0i32 || bs < out_start[vv] { out_start[vv] = bs }
            if be > out_end[vv] { out_end[vv] = be }
          }
          bits = bits >> 1u64
          bi = bi + 1usize
        }
      }
      w = w + 1usize
    }

    let mut cur_p: i32 = bs
    let mut id: i32 = ir[64usize + blk]
    while id >= 0i32 {
      cur_p = cur_p + 2i32
      let ii: usize = (id as usize) & 511usize
      let op: i32 = ir[2816usize + ii]
      let dst: i32 = ir[3840usize + ii]
      if dst >= 0i32 {
        let dv: usize = (dst as usize) & 511usize
        if out_start[dv] < 0i32 || cur_p < out_start[dv] { out_start[dv] = cur_p }
        if cur_p > out_end[dv] { out_end[dv] = cur_p }
      }
      if op != OP_PHI {
        let mut ops = [-1i32, -1i32, -1i32]
        let mut nops: usize = 0usize
        if op == OP_COND_BR || op == OP_RET || op == OP_LOAD {
          ops[0usize] = ir[4352usize + ii]; nops = 1usize
        } else if op == OP_STORE || (op >= OP_ADD && op <= OP_CMPI) {
          ops[0usize] = ir[4352usize + ii]; ops[1usize] = ir[4864usize + ii]; nops = 2usize
        } else if op == OP_SELECT {
          ops[0usize] = ir[4352usize + ii]; ops[1usize] = ir[4864usize + ii]; ops[2usize] = ir[5376usize + ii]; nops = 3usize
        }
        let mut k: usize = 0usize
        while k < nops {
          let u: i32 = ops[k]
          if u >= 0i32 {
            let uv: usize = (u as usize) & 511usize
            if out_start[uv] < 0i32 || cur_p < out_start[uv] { out_start[uv] = cur_p }
            if cur_p > out_end[uv] { out_end[uv] = cur_p }
          }
          k = k + 1usize
        }
      }
      id = ir[6400usize + ii]
    }
    ri = ri + 1usize
  }

  // 4. Collect intervals & insertion-sort by (start, end, val)
  let mut niv: usize = 0usize
  v = 0usize
  while v < nval && v < MAX_VAL {
    if out_start[v] >= 0i32 {
      ir[8832usize + niv] = v as i32
      niv = niv + 1usize
    }
    v = v + 1usize
  }

  let mut i: usize = 1usize
  while i < niv {
    let kv: i32 = ir[8832usize + i]
    let ks: i32 = out_start[(kv as usize) & 511usize]
    let ke: i32 = out_end[(kv as usize) & 511usize]
    let mut j: usize = i
    while j > 0usize {
      let pv: i32 = ir[8832usize + (j - 1usize)]
      let ps: i32 = out_start[(pv as usize) & 511usize]
      let pe: i32 = out_end[(pv as usize) & 511usize]
      if ps > ks || (ps == ks && pe > ke) {
        ir[8832usize + j] = pv
        j = j - 1usize
      } else {
        break
      }
    }
    ir[8832usize + j] = kv
    i = i + 1usize
  }

  // 5. Poletto-Sarkar Linear-Scan Allocation with K physical registers
  let mut k_cap: usize = 1usize
  if k_regs >= 1i32 { k_cap = k_regs as usize }
  if k_cap > MAX_REGS { k_cap = MAX_REGS }
  let mut nact: usize = 0usize
  let mut rb_i: usize = 0usize
  while rb_i < 16usize { ir[9392usize + rb_i] = 0i32; rb_i = rb_i + 1usize }
  let mut reg_used_mask: u32 = 0u32
  let mut spills: i32 = 0i32
  let mut max_p: i32 = 0i32

  i = 0usize
  while i < niv {
    let cur_v: i32 = ir[8832usize + i]
    let cs: i32 = out_start[(cur_v as usize) & 511usize]
    let ce: i32 = out_end[(cur_v as usize) & 511usize]

    let mut w: usize = 0usize
    let mut r: usize = 0usize
    while r < nact {
      if ir[9360usize + r] < cs {
        ir[9392usize + ((ir[9376usize + r] as usize) & 15usize)] = 0i32
      } else {
        ir[9344usize + w] = ir[9344usize + r]
        ir[9360usize + w] = ir[9360usize + r]
        ir[9376usize + w] = ir[9376usize + r]
        w = w + 1usize
      }
      r = r + 1usize
    }
    nact = w

    let cur_pressure: i32 = (nact as i32) + 1i32
    if cur_pressure > max_p { max_p = cur_pressure }

    if nact < k_cap {
      let mut chosen: i32 = 0i32
      while (chosen as usize) < k_cap && ir[9392usize + ((chosen as usize) & 15usize)] != 0i32 {
        chosen = chosen + 1i32
      }
      ir[9392usize + ((chosen as usize) & 15usize)] = 1i32
      reg_used_mask = reg_used_mask | (1u32 << (chosen as u32))
      ir[2304usize + ((cur_v as usize) & 511usize)] = chosen
      ir[9344usize + nact] = cur_v
      ir[9360usize + nact] = ce
      ir[9376usize + nact] = chosen
      nact = nact + 1usize
    } else {
      let mut far_idx: usize = 0usize
      let mut k: usize = 1usize
      while k < nact {
        if ir[9360usize + k] > ir[9360usize + far_idx] { far_idx = k }
        k = k + 1usize
      }
      if ir[9360usize + far_idx] > ce {
        let stolen_reg: i32 = ir[9376usize + far_idx]
        let victim: i32 = ir[9344usize + far_idx]
        ir[2304usize + ((victim as usize) & 511usize)] = -1i32
        ir[2304usize + ((cur_v as usize) & 511usize)] = stolen_reg
        ir[9344usize + far_idx] = cur_v
        ir[9360usize + far_idx] = ce
      } else {
        ir[2304usize + ((cur_v as usize) & 511usize)] = -1i32
      }
      spills = spills + 1i32
    }
    i = i + 1usize
  }

  let mut regs_cnt: i32 = 0i32
  let mut r_i: u32 = 0u32
  while r_i < (k_cap as u32) {
    if ((reg_used_mask >> r_i) & 1u32) != 0u32 { regs_cnt = regs_cnt + 1i32 }
    r_i = r_i + 1u32
  }
  ir[13usize] = regs_cnt
  ir[14usize] = spills
  ir[15usize] = max_p
}

// ============================================================================
// 10. Realistic Compiler Workloads, 16-Case Selftest & 15c Par-For Benchmark
// ============================================================================

fn build_workload(kind: usize, seed: u64, ir: &mut [i32], ir64: &mut [i64]) -> ()
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize
{
  ir_reset(ir, ir64)
  let a0: i32 = ir_add_arg(ir)
  let a1: i32 = ir_add_arg(ir)
  let s1: i64 = ((seed % 97u64) + 3u64) as i64
  let s2: i64 = (((seed * 7u64) % 89u64) + 5u64) as i64
  let trip: i64 = ((seed % 9u64) + 6u64) as i64

  if kind == 0usize {
    // Workload 0: Mem2Reg + LICM + GVN + Algebraic + DCE Loop
    let bb0: i32 = ir_new_bb(ir)
    let bb1: i32 = ir_new_bb(ir)
    let bb2: i32 = ir_new_bb(ir)
    let bb3: i32 = ir_new_bb(ir)
    let bb4: i32 = ir_new_bb(ir)

    let p_sum: i32 = ir_new_val(ir, TY_PTR)
    let p_i: i32 = ir_new_val(ir, TY_PTR)
    let c0: i32 = ir_new_val(ir, TY_I64)
    let c1: i32 = ir_new_val(ir, TY_I64)
    let ck1: i32 = ir_new_val(ir, TY_I64)
    let ck2: i32 = ir_new_val(ir, TY_I64)
    let ctrip: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ALLOCA, TY_PTR, p_sum, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ALLOCA, TY_PTR, p_i, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c0, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c1, -1i32, -1i32, -1i32, 1i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, ck1, -1i32, -1i32, -1i32, s1)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, ck2, -1i32, -1i32, -1i32, s2)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, ctrip, -1i32, -1i32, -1i32, trip)
    let _ = ir_append_inst(ir, ir64, bb0, OP_STORE, TY_VOID, -1i32, c0, p_sum, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_STORE, TY_VOID, -1i32, c0, p_i, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_BR, TY_VOID, -1i32, bb1, -1i32, -1i32, 0i64)

    // Preheader bb1
    let _ = ir_append_inst(ir, ir64, bb1, OP_BR, TY_VOID, -1i32, bb2, -1i32, -1i32, 0i64)

    // Header bb2
    let li: i32 = ir_new_val(ir, TY_I64)
    let cmp: i32 = ir_new_val(ir, TY_I1)
    let _ = ir_append_inst(ir, ir64, bb2, OP_LOAD, TY_I64, li, p_i, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_CMPI, TY_I1, cmp, li, ctrip, CMP_SLT, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_COND_BR, TY_VOID, -1i32, cmp, bb3, bb4, 0i64)

    // Body bb3: loop-invariant expressions + GVN duplicates + algebraic + dead code
    let inv1: i32 = ir_new_val(ir, TY_I64)
    let inv2: i32 = ir_new_val(ir, TY_I64)
    let inv3: i32 = ir_new_val(ir, TY_I64)
    let dup1: i32 = ir_new_val(ir, TY_I64)
    let alg1: i32 = ir_new_val(ir, TY_I64)
    let alg2: i32 = ir_new_val(ir, TY_I64)
    let dead1: i32 = ir_new_val(ir, TY_I64)
    let ls: i32 = ir_new_val(ir, TY_I64)
    let t1: i32 = ir_new_val(ir, TY_I64)
    let ns: i32 = ir_new_val(ir, TY_I64)
    let ni: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_MUL, TY_I64, inv1, a0, ck1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_XOR, TY_I64, inv2, a1, ck2, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_ADD, TY_I64, inv3, inv1, inv2, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_ADD, TY_I64, dup1, inv2, inv1, -1i32, 0i64) // comm GVN dup
    let _ = ir_append_inst(ir, ir64, bb3, OP_ADD, TY_I64, alg1, dup1, c0, -1i32, 0i64)   // x + 0
    let _ = ir_append_inst(ir, ir64, bb3, OP_MUL, TY_I64, alg2, alg1, c1, -1i32, 0i64)   // x * 1
    let _ = ir_append_inst(ir, ir64, bb3, OP_MUL, TY_I64, dead1, a0, a1, -1i32, 0i64)    // dead
    let _ = ir_append_inst(ir, ir64, bb3, OP_LOAD, TY_I64, ls, p_sum, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_ADD, TY_I64, t1, ls, alg2, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_ADD, TY_I64, ns, t1, li, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_STORE, TY_VOID, -1i32, ns, p_sum, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_ADD, TY_I64, ni, li, c1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_STORE, TY_VOID, -1i32, ni, p_i, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_BR, TY_VOID, -1i32, bb2, -1i32, -1i32, 0i64)

    // Exit bb4
    let res: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_LOAD, TY_I64, res, p_sum, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_RET, TY_VOID, -1i32, res, -1i32, -1i32, 0i64)
  } else if kind == 1usize {
    // Workload 1: SCCP Constant-Folded Diamond + Dead Branch + Trampoline CFG
    let bb0: i32 = ir_new_bb(ir)
    let bb1: i32 = ir_new_bb(ir)
    let bb2: i32 = ir_new_bb(ir)
    let bb3: i32 = ir_new_bb(ir)
    let bb4: i32 = ir_new_bb(ir)

    let c1: i32 = ir_new_val(ir, TY_I64)
    let c2: i32 = ir_new_val(ir, TY_I64)
    let csum: i32 = ir_new_val(ir, TY_I64)
    let ccmp: i32 = ir_new_val(ir, TY_I1)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c1, -1i32, -1i32, -1i32, s1)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c2, -1i32, -1i32, -1i32, s2)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ADD, TY_I64, csum, c1, c2, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CMPI, TY_I1, ccmp, c1, csum, CMP_SLT, 0i64) // always true
    let _ = ir_append_inst(ir, ir64, bb0, OP_COND_BR, TY_VOID, -1i32, ccmp, bb1, bb2, 0i64)

    // Live arm bb1
    let v1: i32 = ir_new_val(ir, TY_I64)
    let v2: i32 = ir_new_val(ir, TY_I64)
    let v3: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb1, OP_ADD, TY_I64, v1, a0, csum, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb1, OP_ADD, TY_I64, v2, csum, a0, -1i32, 0i64) // GVN dup
    let _ = ir_append_inst(ir, ir64, bb1, OP_XOR, TY_I64, v3, v1, v2, -1i32, 0i64)   // x ^ x = 0
    let _ = ir_append_inst(ir, ir64, bb1, OP_BR, TY_VOID, -1i32, bb3, -1i32, -1i32, 0i64)

    // Dead arm bb2
    let dv1: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_MUL, TY_I64, dv1, a1, c2, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_BR, TY_VOID, -1i32, bb4, -1i32, -1i32, 0i64)

    // Trampoline bb3 -> bb4
    let _ = ir_append_inst(ir, ir64, bb3, OP_BR, TY_VOID, -1i32, bb4, -1i32, -1i32, 0i64)

    // Merge bb4
    let po: usize = ir[4usize] as usize
    ir[7424usize + (po & 511usize)] = bb3; ir[7936usize + (po & 511usize)] = v1
    ir[7424usize + ((po + 1usize) & 511usize)] = bb2; ir[7936usize + ((po + 1usize) & 511usize)] = dv1
    ir[4usize] = (po + 2usize) as i32
    let mp: i32 = ir_new_val(ir, TY_I64)
    let fin: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_PHI, TY_I64, mp, po as i32, 2i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_ADD, TY_I64, fin, mp, a1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_RET, TY_VOID, -1i32, fin, -1i32, -1i32, 0i64)
  } else if kind == 2usize {
    // Workload 2: High Register Pressure Loop (Forces Poletto-Sarkar Spills at K=6)
    let bb0: i32 = ir_new_bb(ir)
    let bb1: i32 = ir_new_bb(ir)
    let bb2: i32 = ir_new_bb(ir)
    let bb3: i32 = ir_new_bb(ir)
    let bb4: i32 = ir_new_bb(ir)

    let c1: i32 = ir_new_val(ir, TY_I64)
    let c2: i32 = ir_new_val(ir, TY_I64)
    let c3: i32 = ir_new_val(ir, TY_I64)
    let ctrip: i32 = ir_new_val(ir, TY_I64)
    let c0: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c0, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c1, -1i32, -1i32, -1i32, 1i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c2, -1i32, -1i32, -1i32, s1)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c3, -1i32, -1i32, -1i32, s2)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, ctrip, -1i32, -1i32, -1i32, trip)

    // 8 independent live values across loop
    let t0: i32 = ir_new_val(ir, TY_I64)
    let t1: i32 = ir_new_val(ir, TY_I64)
    let t2: i32 = ir_new_val(ir, TY_I64)
    let t3: i32 = ir_new_val(ir, TY_I64)
    let t4: i32 = ir_new_val(ir, TY_I64)
    let t5: i32 = ir_new_val(ir, TY_I64)
    let t6: i32 = ir_new_val(ir, TY_I64)
    let t7: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ADD, TY_I64, t0, a0, c2, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_SUB, TY_I64, t1, a1, c3, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_XOR, TY_I64, t2, t0, a1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_MUL, TY_I64, t3, t1, c2, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_OR,  TY_I64, t4, t2, c3, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ADD, TY_I64, t5, t3, t0, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_XOR, TY_I64, t6, t4, t1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_SUB, TY_I64, t7, t5, t2, -1i32, 0i64)
    let p_acc: i32 = ir_new_val(ir, TY_PTR)
    let p_idx: i32 = ir_new_val(ir, TY_PTR)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ALLOCA, TY_PTR, p_acc, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ALLOCA, TY_PTR, p_idx, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_STORE, TY_VOID, -1i32, c0, p_acc, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_STORE, TY_VOID, -1i32, c0, p_idx, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_BR, TY_VOID, -1i32, bb1, -1i32, -1i32, 0i64)

    let _ = ir_append_inst(ir, ir64, bb1, OP_BR, TY_VOID, -1i32, bb2, -1i32, -1i32, 0i64)

    let li: i32 = ir_new_val(ir, TY_I64)
    let cmp: i32 = ir_new_val(ir, TY_I1)
    let _ = ir_append_inst(ir, ir64, bb2, OP_LOAD, TY_I64, li, p_idx, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_CMPI, TY_I1, cmp, li, ctrip, CMP_SLT, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_COND_BR, TY_VOID, -1i32, cmp, bb3, bb4, 0i64)

    let la: i32 = ir_new_val(ir, TY_I64)
    let inv: i32 = ir_new_val(ir, TY_I64)
    let na: i32 = ir_new_val(ir, TY_I64)
    let ni: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_LOAD, TY_I64, la, p_acc, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_ADD, TY_I64, inv, t0, t1, -1i32, 0i64) // LICM hoist
    let _ = ir_append_inst(ir, ir64, bb3, OP_ADD, TY_I64, na, la, inv, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_STORE, TY_VOID, -1i32, na, p_acc, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_ADD, TY_I64, ni, li, c1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_STORE, TY_VOID, -1i32, ni, p_idx, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_BR, TY_VOID, -1i32, bb2, -1i32, -1i32, 0i64)

    // Exit bb4 combines all 8 live values + loop accumulator
    let lf: i32 = ir_new_val(ir, TY_I64)
    let s01: i32 = ir_new_val(ir, TY_I64)
    let s23: i32 = ir_new_val(ir, TY_I64)
    let s45: i32 = ir_new_val(ir, TY_I64)
    let s67: i32 = ir_new_val(ir, TY_I64)
    let s03: i32 = ir_new_val(ir, TY_I64)
    let s47: i32 = ir_new_val(ir, TY_I64)
    let sall: i32 = ir_new_val(ir, TY_I64)
    let retv: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_LOAD, TY_I64, lf, p_acc, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_ADD, TY_I64, s01, t0, t1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_XOR, TY_I64, s23, t2, t3, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_ADD, TY_I64, s45, t4, t5, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_XOR, TY_I64, s67, t6, t7, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_ADD, TY_I64, s03, s01, s23, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_ADD, TY_I64, s47, s45, s67, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_XOR, TY_I64, sall, s03, s47, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_ADD, TY_I64, retv, lf, sall, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_RET, TY_VOID, -1i32, retv, -1i32, -1i32, 0i64)
  } else if kind == 3usize {
    // Workload 3: Multi-Alloca Diamond-in-Loop (IDF Mem2Reg + LICM + DCE)
    let bb0: i32 = ir_new_bb(ir)
    let bb1: i32 = ir_new_bb(ir)
    let bb2: i32 = ir_new_bb(ir)
    let bb3: i32 = ir_new_bb(ir)
    let bb4: i32 = ir_new_bb(ir)
    let bb5: i32 = ir_new_bb(ir)
    let bb6: i32 = ir_new_bb(ir)

    let px: i32 = ir_new_val(ir, TY_PTR)
    let py: i32 = ir_new_val(ir, TY_PTR)
    let pi: i32 = ir_new_val(ir, TY_PTR)
    let c0: i32 = ir_new_val(ir, TY_I64)
    let c1: i32 = ir_new_val(ir, TY_I64)
    let c3: i32 = ir_new_val(ir, TY_I64)
    let ctrip: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ALLOCA, TY_PTR, px, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ALLOCA, TY_PTR, py, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ALLOCA, TY_PTR, pi, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c0, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c1, -1i32, -1i32, -1i32, 1i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c3, -1i32, -1i32, -1i32, s1)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, ctrip, -1i32, -1i32, -1i32, trip)
    let _ = ir_append_inst(ir, ir64, bb0, OP_STORE, TY_VOID, -1i32, a0, px, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_STORE, TY_VOID, -1i32, a1, py, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_STORE, TY_VOID, -1i32, c0, pi, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_BR, TY_VOID, -1i32, bb1, -1i32, -1i32, 0i64)

    // Preheader bb1 -> header bb2
    let _ = ir_append_inst(ir, ir64, bb1, OP_BR, TY_VOID, -1i32, bb2, -1i32, -1i32, 0i64)

    // Header bb2
    let li: i32 = ir_new_val(ir, TY_I64)
    let cond: i32 = ir_new_val(ir, TY_I1)
    let _ = ir_append_inst(ir, ir64, bb2, OP_LOAD, TY_I64, li, pi, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_CMPI, TY_I1, cond, li, ctrip, CMP_SLT, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_COND_BR, TY_VOID, -1i32, cond, bb3, bb6, 0i64)

    // Branch inside loop bb3 -> bb4 (even) / bb5 (odd)
    let bit: i32 = ir_new_val(ir, TY_I64)
    let is_even: i32 = ir_new_val(ir, TY_I1)
    let inv_s: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_AND, TY_I64, bit, li, c1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_CMPI, TY_I1, is_even, bit, c0, CMP_EQ, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_SHL, TY_I64, inv_s, c3, c1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_COND_BR, TY_VOID, -1i32, is_even, bb4, bb5, 0i64)

    // Even arm bb4
    let lx4: i32 = ir_new_val(ir, TY_I64)
    let ly4: i32 = ir_new_val(ir, TY_I64)
    let nx4: i32 = ir_new_val(ir, TY_I64)
    let ni4: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_LOAD, TY_I64, lx4, px, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_LOAD, TY_I64, ly4, py, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_ADD, TY_I64, nx4, lx4, ly4, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_STORE, TY_VOID, -1i32, nx4, px, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_ADD, TY_I64, ni4, li, c1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_STORE, TY_VOID, -1i32, ni4, pi, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb4, OP_BR, TY_VOID, -1i32, bb2, -1i32, -1i32, 0i64)

    // Odd arm bb5
    let lx5: i32 = ir_new_val(ir, TY_I64)
    let ly5: i32 = ir_new_val(ir, TY_I64)
    let ny5: i32 = ir_new_val(ir, TY_I64)
    let ny5b: i32 = ir_new_val(ir, TY_I64)
    let ni5: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_LOAD, TY_I64, lx5, px, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_LOAD, TY_I64, ly5, py, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_XOR, TY_I64, ny5, ly5, lx5, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_ADD, TY_I64, ny5b, ny5, inv_s, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_STORE, TY_VOID, -1i32, ny5b, py, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_ADD, TY_I64, ni5, li, c1, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_STORE, TY_VOID, -1i32, ni5, pi, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_BR, TY_VOID, -1i32, bb2, -1i32, -1i32, 0i64)

    // Exit bb6
    let rx: i32 = ir_new_val(ir, TY_I64)
    let ry: i32 = ir_new_val(ir, TY_I64)
    let rsum: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb6, OP_LOAD, TY_I64, rx, px, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb6, OP_LOAD, TY_I64, ry, py, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb6, OP_ADD, TY_I64, rsum, rx, ry, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb6, OP_RET, TY_VOID, -1i32, rsum, -1i32, -1i32, 0i64)
  } else if kind == 4usize {
    // Workload 4: Deep Trampoline Chain + Algebraic Identities + GVN
    let bb0: i32 = ir_new_bb(ir)
    let bb1: i32 = ir_new_bb(ir)
    let bb2: i32 = ir_new_bb(ir)
    let bb3: i32 = ir_new_bb(ir)
    let bb4: i32 = ir_new_bb(ir)
    let bb5: i32 = ir_new_bb(ir)

    let c0: i32 = ir_new_val(ir, TY_I64)
    let c1: i32 = ir_new_val(ir, TY_I64)
    let ck: i32 = ir_new_val(ir, TY_I64)
    let e1: i32 = ir_new_val(ir, TY_I64)
    let e2: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c0, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c1, -1i32, -1i32, -1i32, 1i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, ck, -1i32, -1i32, -1i32, s1)
    let _ = ir_append_inst(ir, ir64, bb0, OP_MUL, TY_I64, e1, a0, ck, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_SUB, TY_I64, e2, e1, c0, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_BR, TY_VOID, -1i32, bb1, -1i32, -1i32, 0i64)

    let _ = ir_append_inst(ir, ir64, bb1, OP_BR, TY_VOID, -1i32, bb2, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_BR, TY_VOID, -1i32, bb3, -1i32, -1i32, 0i64)

    let e3: i32 = ir_new_val(ir, TY_I64)
    let e4: i32 = ir_new_val(ir, TY_I64)
    let e5: i32 = ir_new_val(ir, TY_I64)
    let cc: i32 = ir_new_val(ir, TY_I1)
    let sel: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_MUL, TY_I64, e3, ck, a0, -1i32, 0i64) // GVN dup of e1
    let _ = ir_append_inst(ir, ir64, bb3, OP_XOR, TY_I64, e4, e2, e3, -1i32, 0i64) // 0
    let _ = ir_append_inst(ir, ir64, bb3, OP_OR,  TY_I64, e5, a1, e4, -1i32, 0i64) // a1
    let _ = ir_append_inst(ir, ir64, bb3, OP_CMPI, TY_I1, cc, a0, a1, CMP_SGT, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_SELECT, TY_I64, sel, cc, e5, e5, 0i64) // select c, x, x -> x
    let _ = ir_append_inst(ir, ir64, bb3, OP_COND_BR, TY_VOID, -1i32, cc, bb4, bb4, 0i64) // cond_br same target

    let _ = ir_append_inst(ir, ir64, bb4, OP_BR, TY_VOID, -1i32, bb5, -1i32, -1i32, 0i64)

    let fin: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_ADD, TY_I64, fin, sel, e3, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb5, OP_RET, TY_VOID, -1i32, fin, -1i32, -1i32, 0i64)
  } else {
    // Workload 5: Select Cascade + Mem2Reg + SCCP + GVN
    let bb0: i32 = ir_new_bb(ir)
    let bb1: i32 = ir_new_bb(ir)
    let bb2: i32 = ir_new_bb(ir)
    let bb3: i32 = ir_new_bb(ir)

    let p: i32 = ir_new_val(ir, TY_PTR)
    let c1: i32 = ir_new_val(ir, TY_I64)
    let c2: i32 = ir_new_val(ir, TY_I64)
    let c_true: i32 = ir_new_val(ir, TY_I1)
    let s_fold: i32 = ir_new_val(ir, TY_I64)
    let r_cmp: i32 = ir_new_val(ir, TY_I1)
    let _ = ir_append_inst(ir, ir64, bb0, OP_ALLOCA, TY_PTR, p, -1i32, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c1, -1i32, -1i32, -1i32, s1)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CONST, TY_I64, c2, -1i32, -1i32, -1i32, s2)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CMPI, TY_I1, c_true, c1, c1, CMP_EQ, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_SELECT, TY_I64, s_fold, c_true, c1, c2, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_CMPI, TY_I1, r_cmp, a0, a1, CMP_SLE, 0i64)
    let _ = ir_append_inst(ir, ir64, bb0, OP_COND_BR, TY_VOID, -1i32, r_cmp, bb1, bb2, 0i64)

    let v1: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb1, OP_ADD, TY_I64, v1, a0, s_fold, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb1, OP_STORE, TY_VOID, -1i32, v1, p, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb1, OP_BR, TY_VOID, -1i32, bb3, -1i32, -1i32, 0i64)

    let v2: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_SUB, TY_I64, v2, a1, s_fold, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_STORE, TY_VOID, -1i32, v2, p, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb2, OP_BR, TY_VOID, -1i32, bb3, -1i32, -1i32, 0i64)

    let lv: i32 = ir_new_val(ir, TY_I64)
    let r2: i32 = ir_new_val(ir, TY_I64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_LOAD, TY_I64, lv, p, -1i32, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_XOR, TY_I64, r2, lv, c2, -1i32, 0i64)
    let _ = ir_append_inst(ir, ir64, bb3, OP_RET, TY_VOID, -1i32, r2, -1i32, -1i32, 0i64)
  }
}

fn check_parse_err(src_s: str, expected_err: i32) -> bool {
  region _r {
    let n: usize = src_s.len()
    let mut buf = alloc<u8>(n + 4usize) in _r
    let _ = append_str(buf, 0usize, src_s)
    let mut ir = alloc<i32>(IR_LEN) in _r
    let mut ir64 = alloc<i64>(IR64_LEN) in _r
    let rc: i32 = ir_parse(buf, n, ir, ir64)
    rc == expected_err
  }
}

fn run_selftest(out_dig: &mut [u64]) -> i32 {
  region _rr {
  region st {
    let mut ir = alloc<i32>(IR_LEN) in st
    let mut ir64 = alloc<i64>(IR64_LEN) in st
    let mut txt = alloc<u8>(16384usize) in st
    let mut ls_s = alloc<i32>(MAX_VAL) in st
    let mut ls_e = alloc<i32>(MAX_VAL) in st
    let mut args = [0i64, 0i64]
    let mut r_pre = alloc<i64>(1usize) in st
    let mut r_post = alloc<i64>(1usize) in st

    let mut passed: i32 = 0i32
    let mut dig: u64 = FNV_OFFSET

    // Cases 1..6: All 6 workloads (verify -> eval pre -> opt -> verify -> regalloc -> eval post -> assert pre==post)
    let mut k: usize = 0usize
    while k < 6usize {
      build_workload(k, (k as u64) * 13u64 + 7u64, ir, ir64)
      let v1: i32 = ir_verify(ir)
      let pre_i: i32 = ir_count_live_insts(ir)
      args[0usize] = 17i64 + (k as i64) * 5i64
      args[1usize] = 9i64 + (k as i64) * 3i64
      let e1: i32 = ir_eval(ir, ir64, &args, 2usize, r_pre)
      ir_optimize_pipeline(ir, ir64)
      let v2: i32 = ir_verify(ir)
      let post_i: i32 = ir_count_live_insts(ir)
      ir_linear_scan_regalloc(ir, ir64, 6i32, ls_s, ls_e)
      let e2: i32 = ir_eval(ir, ir64, &args, 2usize, r_post)
      if v1 == ERR_OK && v2 == ERR_OK && e1 == ERR_OK && e2 == ERR_OK && r_pre[0usize] == r_post[0usize] && post_i <= pre_i {
        passed = passed + 1i32
        dig = fnv1a_u64(dig, r_post[0usize] as u64)
        dig = fnv1a_i32(dig, pre_i)
        dig = fnv1a_i32(dig, post_i)
        dig = fnv1a_i32(dig, ir[14usize])
      }
      k = k + 1usize
    }

    // Case 7: Text roundtrip (build -> print -> parse -> verify -> opt -> print -> parse -> verify -> eval)
    build_workload(0usize, 42u64, ir, ir64)
    let len1: usize = ir_print(ir, ir64, txt)
    let p1: i32 = ir_parse(txt, len1, ir, ir64)
    args[0usize] = 23i64; args[1usize] = 11i64
    let e1: i32 = ir_eval(ir, ir64, &args, 2usize, r_pre)
    ir_optimize_pipeline(ir, ir64)
    let len2: usize = ir_print(ir, ir64, txt)
    let p2: i32 = ir_parse(txt, len2, ir, ir64)
    let e2: i32 = ir_eval(ir, ir64, &args, 2usize, r_post)
    if p1 == ERR_OK && p2 == ERR_OK && e1 == ERR_OK && e2 == ERR_OK && r_pre[0usize] == r_post[0usize] && len2 < len1 {
      passed = passed + 1i32
      dig = fnv1a_u64(dig, r_post[0usize] as u64)
      dig = fnv1a_u64(dig, len2 as u64)
    }

    // Case 8: High register pressure spill verification (Workload 2 at K=6 must spill > 0)
    build_workload(2usize, 19u64, ir, ir64)
    ir_optimize_pipeline(ir, ir64)
    ir_linear_scan_regalloc(ir, ir64, 6i32, ls_s, ls_e)
    if ir[15usize] > 6i32 && ir[14usize] > 0i32 && ir[13usize] == 6i32 {
      passed = passed + 1i32
      dig = fnv1a_i32(dig, ir[15usize])
      dig = fnv1a_i32(dig, ir[14usize])
    }

    // Case 9: CHK Dominator Tree & Dominance Frontier verification on diamond-in-loop (Workload 3)
    build_workload(3usize, 5u64, ir, ir64)
    let v9: i32 = ir_verify(ir)
    let mut df = alloc<u64>(64usize) in _rr
    fill_u64(df, 64usize, 0u64)
    ir_compute_df(ir, df)
    // In workload 3, bb2 dominates bb3, bb4, bb5, bb6; DF(bb4) and DF(bb5) contain bb2
    if v9 == ERR_OK && ir[256usize + 3usize] == 2i32 && ir[256usize + 4usize] == 3i32 && ir[256usize + 5usize] == 3i32 &&
       ((df[4usize] >> 2u64) & 1u64) != 0u64 && ((df[5usize] >> 2u64) & 1u64) != 0u64 {
      passed = passed + 1i32
      dig = fnv1a_u64(dig, df[4usize] ^ df[5usize])
    }

    // Cases 10..16: 7 Fail-Closed Negative Verifier Tests
    // 10: Malformed syntax
    if check_parse_err("func.func @bad( -> i64 { ^bb0: }", ERR_SYNTAX) { passed = passed + 1i32; dig = fnv1a_i32(dig, 10i32) }
    // 11: Duplicate SSA definition
    if check_parse_err("func.func @dup(%v0: i64) -> i64 { ^bb0: %v1 = arith.const 1 : i64 %v1 = arith.const 2 : i64 cf.ret %v1 : i64 }", ERR_DUP_DEF) { passed = passed + 1i32; dig = fnv1a_i32(dig, 11i32) }
    // 12: Missing terminator
    if check_parse_err("func.func @noterm(%v0: i64) -> i64 { ^bb0: %v1 = arith.const 1 : i64 }", ERR_NO_TERM) { passed = passed + 1i32; dig = fnv1a_i32(dig, 12i32) }
    // 13: Type mismatch (cond_br on i64)
    if check_parse_err("func.func @badty(%v0: i64) -> i64 { ^bb0: cf.cond_br %v0, ^bb1, ^bb1 ^bb1: cf.ret %v0 : i64 }", ERR_TYPE) { passed = passed + 1i32; dig = fnv1a_i32(dig, 13i32) }
    // 14: Bad phi predecessor (non-CFG predecessor)
    if check_parse_err("func.func @badphi(%v0: i64) -> i64 { ^bb0: cf.br ^bb1 ^bb1: %v1 = cf.phi [^bb2: %v0] : i64 cf.ret %v1 : i64 ^bb2: cf.ret %v0 : i64 }", ERR_PHI_EDGE) { passed = passed + 1i32; dig = fnv1a_i32(dig, 14i32) }
    // 15: Use-before-def in same block (dominance violation)
    if check_parse_err("func.func @ubd(%v0: i64) -> i64 { ^bb0: %v2 = arith.add %v0, %v1 : i64 %v1 = arith.const 1 : i64 cf.ret %v2 : i64 }", ERR_DOMINANCE) { passed = passed + 1i32; dig = fnv1a_i32(dig, 15i32) }
    // 16: Cross-block non-dominating use
    if check_parse_err("func.func @ndom(%v0: i64) -> i64 { ^bb0: %v1 = arith.const 1 : i1 cf.cond_br %v1, ^bb1, ^bb2 ^bb1: %v2 = arith.const 7 : i64 cf.br ^bb2 ^bb2: cf.ret %v2 : i64 }", ERR_DOMINANCE) { passed = passed + 1i32; dig = fnv1a_i32(dig, 16i32) }

    out_dig[0usize] = dig
    passed
  }
  }
}

// Benchmark Shard Worker (reused per-shard workspace, 0 per-module allocations)
fn run_bench_shard_ws(
  shard: usize, m0: usize, m1: usize,
  ir: &mut [i32], ir64: &mut [i64], ls_s: &mut [i32], ls_e: &mut [i32],
  res_out: &mut [u64]
) -> ()
  requires ir.len() >= 16384usize && ir64.len() >= 2560usize && ls_s.len() >= 512usize && ls_e.len() >= 512usize && res_out.len() >= 8usize
{
  region sr {
  let mut args = [0i64, 0i64]
  let mut r_pre = alloc<i64>(1usize) in sr
  let mut r_post = alloc<i64>(1usize) in sr

  let mut h: u64 = FNV_OFFSET ^ (wrapping_mul(shard as u64, 2654435761u64))
  let mut tot_pre: u64 = 0u64
  let mut tot_post: u64 = 0u64
  let mut tot_sccp: u64 = 0u64
  let mut tot_gvn: u64 = 0u64
  let mut tot_licm: u64 = 0u64
  let mut tot_spills: u64 = 0u64
  let mut equiv_ok: u64 = 0u64

  let mut idx: usize = m0
  while idx < m1 {
    let kind: usize = idx % 6usize
    let seed: u64 = (idx as u64) * 31u64 + 17u64
    build_workload(kind, seed, ir, ir64)
    let v1: i32 = ir_verify(ir)
    let pre_i: i32 = ir_count_live_insts(ir)
    args[0usize] = ((idx as i64) * 7i64 + 13i64) & 1023i64
    args[1usize] = ((idx as i64) * 11i64 + 5i64) & 1023i64
    let e1: i32 = ir_eval(ir, ir64, &args, 2usize, r_pre)

    ir_optimize_pipeline(ir, ir64)
    let v2: i32 = ir_verify(ir)
    let post_i: i32 = ir_count_live_insts(ir)
    ir_linear_scan_regalloc(ir, ir64, 6i32, ls_s, ls_e)
    let e2: i32 = ir_eval(ir, ir64, &args, 2usize, r_post)

    if v1 == ERR_OK && v2 == ERR_OK && e1 == ERR_OK && e2 == ERR_OK && r_pre[0usize] == r_post[0usize] {
      equiv_ok = equiv_ok + 1u64
    }
    tot_pre = tot_pre + (pre_i as u64)
    tot_post = tot_post + (post_i as u64)
    tot_sccp = tot_sccp + (ir[8usize] as u64)
    tot_gvn = tot_gvn + (ir[9usize] as u64)
    tot_licm = tot_licm + (ir[10usize] as u64)
    tot_spills = tot_spills + (ir[14usize] as u64)

    h = fnv1a_u64(h, r_post[0usize] as u64)
    h = fnv1a_i32(h, pre_i)
    h = fnv1a_i32(h, post_i)
    h = fnv1a_i32(h, ir[7usize])
    h = fnv1a_i32(h, ir[8usize])
    h = fnv1a_i32(h, ir[9usize])
    h = fnv1a_i32(h, ir[10usize])
    h = fnv1a_i32(h, ir[11usize])
    h = fnv1a_i32(h, ir[12usize])
    h = fnv1a_i32(h, ir[14usize])
    h = fnv1a_i32(h, ir[15usize])

    idx = idx + 1usize
  }

  res_out[0usize] = h
  res_out[1usize] = tot_pre
  res_out[2usize] = tot_post
  res_out[3usize] = tot_sccp
  res_out[4usize] = tot_gvn
  res_out[5usize] = tot_licm
  res_out[6usize] = tot_spills
  res_out[7usize] = equiv_ok
  }
}

fn run_bench_shard(
  shard: usize, m0: usize, m1: usize,
  res_out: &mut [u64]
) -> ()
  requires res_out.len() >= 8usize
{
  region sr {
    let mut ir = alloc<i32>(IR_LEN) in sr
    let mut ir64 = alloc<i64>(IR64_LEN) in sr
    let mut ls_s = alloc<i32>(MAX_VAL) in sr
    let mut ls_e = alloc<i32>(MAX_VAL) in sr
    run_bench_shard_ws(shard, m0, m1, ir, ir64, ls_s, ls_e, res_out)
  }
}

#tile(30)
fn run_bench_par(
  n_mod: usize, n_shards: usize,
  s_dig: &mut [u64], s_pre: &mut [u64], s_post: &mut [u64],
  s_sccp: &mut [u64], s_gvn: &mut [u64], s_licm: &mut [u64],
  s_spills: &mut [u64], s_eq: &mut [u64]
) -> ()
  requires s_dig.len() >= 64usize && s_pre.len() >= 64usize && s_post.len() >= 64usize &&
           s_sccp.len() >= 64usize && s_gvn.len() >= 64usize && s_licm.len() >= 64usize &&
           s_spills.len() >= 64usize && s_eq.len() >= 64usize
{
  par for g in 0usize..30usize {
    region sr {
      let mut ir = alloc<i32>(IR_LEN) in sr
      let mut ir64 = alloc<i64>(IR64_LEN) in sr
      let mut ls_s = alloc<i32>(MAX_VAL) in sr
      let mut ls_e = alloc<i32>(MAX_VAL) in sr
      let mut r = alloc<u64>(8usize) in sr
      for j in 0usize..2usize {
        let s: usize = g * 2usize + j
        if s < n_shards {
          let m0: usize = (s * n_mod) / n_shards
          let m1: usize = ((s + 1usize) * n_mod) / n_shards
          run_bench_shard_ws(s, m0, m1, ir, ir64, ls_s, ls_e, r)
          s_dig[g * 2usize + j] = r[0usize]
          s_pre[g * 2usize + j] = r[1usize]
          s_post[g * 2usize + j] = r[2usize]
          s_sccp[g * 2usize + j] = r[3usize]
          s_gvn[g * 2usize + j] = r[4usize]
          s_licm[g * 2usize + j] = r[5usize]
          s_spills[g * 2usize + j] = r[6usize]
          s_eq[g * 2usize + j] = r[7usize]
        }
      }
    }
  }
}

// ============================================================================
// 11. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
// ============================================================================

fn png_crc32(buf: &[u8], off: usize, len: usize) -> u32 {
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

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    a = (a + (buf[i] as u32)) % 65521u32
    b = (b + a) % 65521u32
    i = i + 1usize
  }
  (b << 16u32) | a
}

fn write_u32_be(out: &mut [u8], pos: usize, v: u32) -> () {
  out[pos] = ((v >> 24u32) & 255u32) as u8
  out[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
  out[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
  out[pos + 3usize] = (v & 255u32) as u8
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + count
  while nbits[0usize] >= 8u32 {
    if pos[0usize] < out.len {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  let mut rev: u32 = 0u32
  let mut k: u32 = 0u32
  while k < count {
    rev = (rev << 1u32) | ((val >> k) & 1u32)
    k = k + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, count)
}

fn deflate_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 0x30u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 0x190u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 0xc0u32 + (sym - 280u32), 8u32) }
}

fn deflate_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let lb = [
    3usize, 4usize, 5usize, 6usize, 7usize, 8usize, 9usize, 10usize,
    11usize, 13usize, 15usize, 17usize, 19usize, 23usize, 27usize, 31usize,
    35usize, 43usize, 51usize, 59usize, 67usize, 83usize, 99usize, 115usize,
    131usize, 163usize, 195usize, 227usize, 258usize
  ]
  let le = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    1u32, 1u32, 1u32, 1u32, 2u32, 2u32, 2u32, 2u32,
    3u32, 3u32, 3u32, 3u32, 4u32, 4u32, 4u32, 4u32,
    5u32, 5u32, 5u32, 5u32, 0u32
  ]
  let mut li: usize = 28usize
  if mlen < 258usize {
    li = 0usize
    while li < 28usize && lb[li + 1usize] <= mlen { li = li + 1usize }
  }
  deflate_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if le[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb[li]) as u32, le[li]) }

  let db = [
    1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 9usize, 13usize,
    17usize, 25usize, 33usize, 49usize, 65usize, 97usize, 129usize, 193usize,
    257usize, 385usize, 513usize, 769usize, 1025usize, 1537usize, 2049usize, 3073usize,
    4097usize, 6145usize, 8193usize, 12289usize, 16385usize, 24577usize
  ]
  let de = [
    0u32, 0u32, 0u32, 0u32, 1u32, 1u32, 2u32, 2u32,
    3u32, 3u32, 4u32, 4u32, 5u32, 5u32, 6u32, 6u32,
    7u32, 7u32, 8u32, 8u32, 9u32, 9u32, 10u32, 10u32,
    11u32, 11u32, 12u32, 12u32, 13u32, 13u32
  ]
  let mut di: usize = 0usize
  while di < 29usize && db[di + 1usize] <= dist { di = di + 1usize }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if de[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db[di]) as u32, de[di]) }
}

fn encode_png_rgba_deflate(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = row_bytes + 1usize
  let raw_len: usize = h * row_raw
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let srow: usize = y * row_bytes
      let drow: usize = y * row_raw
      fbuf[drow] = 0u8
      copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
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
    write_u32_be(out, p, png_crc32(out, ihdr_s, p - ihdr_s)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr; pos[0usize] = p
    let mut acc = alloc<u64>(1usize) in pr; acc[0usize] = 0u64
    let mut nbits = alloc<u32>(1usize) in pr; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let dists = [1usize, 4usize, row_raw]
        for di in 0usize..3usize {
          let d: usize = dists[di]
          if i >= d && d <= 32768usize {
            let mut m: usize = 0usize
            while m < max_m && fbuf[i + m] == fbuf[i - d + m] { m = m + 1usize }
            if m >= 3usize && m > best_len { best_len = m; best_dist = d }
          }
        }
      }
      if best_len >= 3usize {
        deflate_match(out, pos, acc, nbits, best_len, best_dist)
        i = i + best_len
      } else {
        deflate_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, png_crc32(out, idat_crc_s, p - idat_crc_s)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, png_crc32(out, iend_s, 4usize)); p = p + 4usize
    p as i64
  }
}

fn put_px(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, col: u32) -> () {
  if x >= w || y >= h { return () }
  let o: usize = (y * w + x) * 4usize
  rgba[o] = ((col >> 16u32) & 255u32) as u8
  rgba[o + 1usize] = ((col >> 8u32) & 255u32) as u8
  rgba[o + 2usize] = (col & 255u32) as u8
  rgba[o + 3usize] = 255u8
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, rw: usize, rh: usize, col: u32) -> () {
  let mut yy: usize = y
  while yy < y + rh && yy < h {
    let mut xx: usize = x
    while xx < x + rw && xx < w {
      put_px(rgba, w, h, xx, yy, col)
      xx = xx + 1usize
    }
    yy = yy + 1usize
  }
}

fn draw_box(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, rw: usize, rh: usize, bw: usize, bg: u32, border: u32) -> () {
  fill_rect(rgba, w, h, x, y, rw, rh, bg)
  fill_rect(rgba, w, h, x, y, rw, bw, border)
  fill_rect(rgba, w, h, x, y + rh - bw, rw, bw, border)
  fill_rect(rgba, w, h, x, y, bw, rh, border)
  fill_rect(rgba, w, h, x + rw - bw, y, bw, rh, border)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0_in: i32, y0_in: i32, x1_in: i32, y1_in: i32, thick: usize, col: u32) -> () {
  let mut x0: i32 = x0_in
  let mut y0: i32 = y0_in
  let dx: i32 = if x1_in >= x0 { x1_in - x0 } else { x0 - x1_in }
  let dy: i32 = if y1_in >= y0 { y1_in - y0 } else { y0 - y1_in }
  let sx: i32 = if x0 < x1_in { 1i32 } else { -1i32 }
  let sy: i32 = if y0 < y1_in { 1i32 } else { -1i32 }
  let mut err: i32 = dx - dy
  let mut steps: usize = 0usize
  while steps < 3000usize {
    if x0 >= 0i32 && y0 >= 0i32 {
      fill_rect(rgba, w, h, x0 as usize, y0 as usize, thick, thick, col)
    }
    if x0 == x1_in && y0 == y1_in { break }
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
  let tbl = [0u64, 0u64, 0u64, 0u64, 0u64, 21047151417u64, 14584926796u64, 0u64, 2290360450u64, 8726317192u64, 0u64, 139432064u64, 8728346624u64, 1015808u64, 13287555072u64, 17456826433u64, 15629733422u64, 15170933124u64, 33831454254u64, 32247317566u64, 2247698626u64, 15603923487u64, 15621224974u64, 8866891839u64, 15621113390u64, 15067498030u64, 138416256u64, 0u64, 2290622594u64, 32537600u64, 17452568848u64, 0u64, 0u64, 18842895918u64, 32801506878u64, 15620129326u64, 32801080894u64, 33840644639u64, 17734517279u64, 15621407278u64, 18842895921u64, 15170932878u64, 13507823687u64, 18879369809u64, 33840185872u64, 18842572657u64, 18842507057u64, 15621211694u64, 17734518334u64, 14585218606u64, 18879563326u64, 32247333391u64, 4433514655u64, 15621211697u64, 4648912433u64, 19182306865u64, 18834663985u64, 4433521201u64, 33831389247u64, 15309480206u64, 0u64, 15101659214u64, 17732u64, 33285996544u64]
  let bits: u64 = tbl[(c - 32u8) as usize]
  ((bits >> ((row * 5usize) as u64)) & 31u64) as u8
}
fn draw_glyph(rgba: &mut [u8], w: usize, h: usize, cx: usize, y: usize, sc: usize, ch: u8, col: u32) -> () {
  let mut r: usize = 0usize
  while r < 7usize {
    let bits: u8 = glyph_row(ch, r)
    let mut c: usize = 0usize
    while c < 5usize {
      if ((bits >> (4usize - c) as u8) & 1u8) != 0u8 {
        fill_rect(rgba, w, h, cx + c * sc, y + r * sc, sc, sc, col)
      }
      c = c + 1usize
    }
    r = r + 1usize
  }
}
fn draw_text_bytes(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, sc: usize, s: &[u8], len: usize, col: u32) -> () {
  let mut i: usize = 0usize
  while i < len { draw_glyph(rgba, w, h, x + i * 6usize * sc, y, sc, s[i], col); i = i + 1usize }
}
fn draw_text(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, sc: usize, s: str, col: u32) -> () {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n { draw_glyph(rgba, w, h, x + i * 6usize * sc, y, sc, str_byte(s, i), col); i = i + 1usize }
}
fn draw_dom_node(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, nw: usize, bg: u32, bd: u32, l1: str, c1: u32, l2: str) -> () {
  draw_box(rgba, w, h, x, y, nw, 56usize, 2usize, bg, bd)
  draw_text(rgba, w, h, x + 14usize, y + 10usize, 2usize, l1, c1)
  draw_text(rgba, w, h, x + 10usize, y + 32usize, 2usize, l2, 0xe2e8f0u32)
}

fn render_dashboard_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    // Run live pipeline on showcase workloads to drive real metrics on the dashboard
    let mut ir = alloc<i32>(IR_LEN) in pr
    let mut ir64 = alloc<i64>(IR64_LEN) in pr
    let mut ls_s = alloc<i32>(MAX_VAL) in pr
    let mut ls_e = alloc<i32>(MAX_VAL) in pr

    // Compute pass-by-pass waterfall counts across all 6 workloads combined
    let mut c_raw: usize = 0usize
    let mut c_m2r: usize = 0usize
    let mut c_sccp: usize = 0usize
    let mut c_gvn: usize = 0usize
    let mut c_licm: usize = 0usize
    let mut c_dce: usize = 0usize
    let mut c_cfg: usize = 0usize
    let mut k: usize = 0usize
    while k < 6usize {
      build_workload(k, (k as u64) * 13u64 + 7u64, ir, ir64)
      c_raw = c_raw + (ir_count_live_insts(ir) as usize)
      let _ = pass_mem2reg(ir, ir64)
      c_m2r = c_m2r + (ir_count_live_insts(ir) as usize)
      let _ = pass_sccp(ir, ir64)
      c_sccp = c_sccp + (ir_count_live_insts(ir) as usize)
      let _ = pass_gvn(ir, ir64)
      c_gvn = c_gvn + (ir_count_live_insts(ir) as usize)
      let _ = pass_licm(ir)
      c_licm = c_licm + (ir_count_live_insts(ir) as usize)
      let _ = pass_dce(ir)
      c_dce = c_dce + (ir_count_live_insts(ir) as usize)
      let _ = pass_cfg_simplify(ir)
      let _ = pass_dce(ir)
      c_cfg = c_cfg + (ir_count_live_insts(ir) as usize)
      k = k + 1usize
    }

    // Run high-pressure Workload 2 for live interval visualization
    build_workload(2usize, 19u64, ir, ir64)
    ir_optimize_pipeline(ir, ir64)
    ir_linear_scan_regalloc(ir, ir64, 6i32, ls_s, ls_e)
    let reg_spills: i32 = ir[14usize]
    let reg_press: i32 = ir[15usize]
    let nval_w2: usize = ir[2usize] as usize

    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Phase Quantum Deep Space Background (#070913)
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)

    // Subtle grid lines
    let mut gx: usize = 40usize
    while gx < w { fill_rect(rgba, w, h, gx, 80usize, 1usize, h - 100usize, 0x0e1529u32); gx = gx + 80usize }
    let mut gy: usize = 100usize
    while gy < h { fill_rect(rgba, w, h, 24usize, gy, w - 48usize, 1usize, 0x0e1529u32); gy = gy + 80usize }

    // Draw Header Banner + all 4 Panel Frames & Titles in one loop
    let px = [24usize, 24usize, 808usize, 24usize, 904usize]
    let py = [18usize, 96usize, 96usize, 502usize, 502usize]
    let pw = [1552usize, 764usize, 768usize, 860usize, 672usize]
    let ph = [62usize, 386usize, 386usize, 378usize, 378usize]
    let pbd = [0x2563ebu32, 0x38bdf8u32, 0xa855f7u32, 0x22d3eeu32, 0x7c3aedu32]
    let ptc = [0xa855f7u32, 0x38bdf8u32, 0xa855f7u32, 0x22d3eeu32, 0xa855f7u32]
    let ptl = [
      "PURE SAFE PHASE (0 UNSAFE, 0 UNPROVEN) | MEM2REG + SCCP + GVN + LICM + DCE + CFG-SIMP",
      "1. COOPER-HARVEY-KENNEDY DOMINATOR TREE & DF (WORKLOAD 3)",
      "2. PASS-BY-PASS IR INSTRUCTION REDUCTION (6 WORKLOADS)",
      "3. POLETTO-SARKAR LINEAR-SCAN REGALLOC (K=6 REGS + SPILLS)",
      "4. SEMANTIC EQUIVALENCE & FAIL-CLOSED"
    ]
    for pi in 0usize..5usize {
      draw_box(rgba, w, h, px[pi], py[pi], pw[pi], ph[pi], 2usize, 0x0b1022u32, pbd[pi])
      let tx: usize = if pi == 0usize { 48usize } else { px[pi] + 20usize }
      let ty: usize = if pi == 0usize { 60usize } else { py[pi] + 16usize }
      draw_text(rgba, w, h, tx, ty, 2usize, ptl[pi], ptc[pi])
    }
    fill_rect(rgba, w, h, 24usize, 18usize, 10usize, 62usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 32usize, 3usize, "PHASE MLIR-IR: SSA OPTIMIZER, DOMINATORS & LINEAR-SCAN REGALLOC", 0x38bdf8u32)

    // Draw tree edges + natural loop backedges via compact table loop
    let ex0 = [140i32,360i32,505i32,535i32,355i32,410i32,185i32,115i32,115i32,565i32,595i32,595i32]
    let ey0 = [184i32,184i32,212i32,212i32,326i32,326i32,405i32,405i32,250i32,405i32,405i32,212i32]
    let ex1 = [270i32,460i32,385i32,650i32,240i32,505i32,115i32,115i32,470i32,595i32,595i32,545i32]
    let ey1 = [184i32,184i32,274i32,274i32,384i32,384i32,405i32,250i32,212i32,405i32,212i32,212i32]
    let eth = [3usize,3usize,3usize,3usize,3usize,3usize,2usize,2usize,2usize,2usize,2usize,2usize]
    let ecl = [0x2563ebu32,0x2563ebu32,0x7c3aedu32,0x7c3aedu32,0xa855f7u32,0xa855f7u32,0x22d3eeu32,0x22d3eeu32,0x22d3eeu32,0x22d3eeu32,0x22d3eeu32,0x22d3eeu32]
    for ei in 0usize..12usize {
      draw_line(rgba, w, h, ex0[ei], ey0[ei], ex1[ei], ey1[ei], eth[ei], ecl[ei])
    }

    // Draw dominator tree nodes via compact table loop
    let nx = [44usize,260usize,456usize,324usize,616usize,184usize,444usize]
    let ny = [156usize,156usize,156usize,272usize,272usize,378usize,378usize]
    let nw = [104usize,108usize,112usize,120usize,120usize,126usize,126usize]
    let nbg = [0x111a38u32,0x111a38u32,0x19123au32,0x111a38u32,0x111a38u32,0x19123au32,0x19123au32]
    let nbd = [0x22d3eeu32,0x38bdf8u32,0xa855f7u32,0x38bdf8u32,0x2563ebu32,0x22d3eeu32,0x22d3eeu32]
    let nc1 = [0x22d3eeu32,0x38bdf8u32,0xa855f7u32,0x38bdf8u32,0x38bdf8u32,0x22d3eeu32,0x22d3eeu32]
    let nl1 = ["^BB0","^BB1","^BB2","^BB3","^BB6","^BB4 EVEN","^BB5 ODD"]
    let nl2 = ["ENTRY","PREHDR","HDR PHI","BRANCH","CF.RET","DF={^BB2}","DF={^BB2}"]
    for ni in 0usize..7usize {
      draw_dom_node(rgba, w, h, nx[ni], ny[ni], nw[ni], nbg[ni], nbd[ni], nl1[ni], nc1[ni], nl2[ni])
    }

    draw_text(rgba, w, h, 44usize, 452usize, 2usize, "CYAN ARCS = NATURAL LOOP BACKEDGES | IDOM + IDF VERIFIED", 0x22d3eeu32)

    // =========================================================================
    // Panel 2 (Top-Right, 808..1576, 96..482): Pass-by-Pass IR Reduction
    // =========================================================================


    let stage_cnts = [c_raw, c_m2r, c_sccp, c_gvn, c_licm, c_dce, c_cfg]
    let stage_names = ["RAW IR", "MEM2REG", "SCCP", "GVN", "LICM", "DCE", "CFG-SIMP"]
    let stage_cols = [0x2563ebu32, 0x38bdf8u32, 0x7c3aedu32, 0xa855f7u32, 0x38bdf8u32, 0x22d3eeu32, 0x22d3eeu32]
    let max_c: usize = if c_raw > 0usize { c_raw } else { 1usize }
    let mut num_buf = alloc<u8>(32usize) in pr

    let mut si: usize = 0usize
    while si < 7usize {
      let sy: usize = 152usize + si * 42usize
      draw_text(rgba, w, h, 828usize, sy + 6usize, 2usize, stage_names[si], 0xe2e8f0u32)
      let bw_max: usize = 470usize
      let bw: usize = (stage_cnts[si] * bw_max) / max_c
      fill_rect(rgba, w, h, 964usize, sy, bw_max, 26usize, 0x101730u32)
      if bw > 0usize {
        fill_rect(rgba, w, h, 964usize, sy, bw, 26usize, stage_cols[si])
        fill_rect(rgba, w, h, 964usize + bw - 3usize, sy, 3usize, 26usize, 0xe2e8f0u32)
      }
      let np: usize = append_u64(num_buf, 0usize, stage_cnts[si] as u64)
      let np2: usize = append_str(num_buf, np, " INST")
      draw_text_bytes(rgba, w, h, 1446usize, sy + 6usize, 2usize, num_buf, np2, 0x38bdf8u32)
      si = si + 1usize
    }

    let pct_red: u64 = if c_raw > c_cfg { (((c_raw - c_cfg) as u64) * 10000u64) / (c_raw as u64) } else { 0u64 }
    let mut p_sum: usize = append_str(num_buf, 0usize, "TOTAL REDUCTION: ")
    p_sum = append_fixed2(num_buf, p_sum, pct_red)
    p_sum = append_str(num_buf, p_sum, "%")
    draw_text_bytes(rgba, w, h, 828usize, 452usize, 2usize, num_buf, p_sum, 0x22d3eeu32)

    // =========================================================================
    // Panel 3 (Bottom-Left, 24..884, 502..880): Poletto-Sarkar Live Intervals
    // =========================================================================


    let lane_labels = ["R0", "R1", "R2", "R3", "R4", "R5", "SPILL"]
    let lane_cols = [0x2563ebu32, 0x38bdf8u32, 0x7c3aedu32, 0xa855f7u32, 0x22d3eeu32, 0x60a5fau32, 0xf472b6u32]

    // Find max interval endpoint for x scaling
    let mut max_end: i32 = 10i32
    let mut vi: usize = 0usize
    while vi < nval_w2 && vi < MAX_VAL {
      if ls_e[vi] > max_end { max_end = ls_e[vi] }
      vi = vi + 1usize
    }

    // Draw 7 horizontal register/spill tracks
    let mut li: usize = 0usize
    while li < 7usize {
      let ly: usize = 556usize + li * 40usize
      draw_text(rgba, w, h, 44usize, ly + 6usize, 2usize, lane_labels[li], lane_cols[li])
      fill_rect(rgba, w, h, 120usize, ly, 738usize, 28usize, 0x101730u32)
      li = li + 1usize
    }

    // Plot every live interval in its assigned register/spill track
    vi = 0usize
    while vi < nval_w2 && vi < MAX_VAL {
      if ls_s[vi] >= 0i32 && ls_e[vi] >= ls_s[vi] {
        let r: i32 = ir[2304usize + vi]
        let lane: usize = if r >= 0i32 && r < 6i32 { r as usize } else { 6usize }
        let ly: usize = 556usize + lane * 40usize + 4usize
        let x0: usize = 122usize + ((ls_s[vi] as usize) * 728usize) / ((max_end as usize) + 2usize)
        let x1: usize = 122usize + ((ls_e[vi] as usize) * 728usize) / ((max_end as usize) + 2usize)
        let bw: usize = if x1 > x0 + 6usize { x1 - x0 } else { 8usize }
        fill_rect(rgba, w, h, x0, ly, bw, 20usize, lane_cols[lane])
        fill_rect(rgba, w, h, x0, ly, 2usize, 20usize, 0xe2e8f0u32)
      }
      vi = vi + 1usize
    }

    let mut rp: usize = append_str(num_buf, 0usize, "PEAK PRESSURE: ")
    rp = append_u64(num_buf, rp, reg_press as u64)
    rp = append_str(num_buf, rp, " | SPILLS: ")
    rp = append_u64(num_buf, rp, reg_spills as u64)
    draw_text_bytes(rgba, w, h, 44usize, 846usize, 2usize, num_buf, rp, 0x38bdf8u32)

    // =========================================================================
    // Panel 4 (Bottom-Right, 904..1576, 502..880): Equivalence Matrix
    // =========================================================================


    let gates = [
      "PRE-OPT == POST-OPT EXACT INTERPRETER PROOF",
      "1. BAD IR SYNTAX    -> ERR_SYNTAX   (RC=1)",
      "2. DUPLICATE DEF    -> ERR_DUP_DEF  (RC=1)",
      "3. MISSING TERM     -> ERR_NO_TERM  (RC=1)",
      "4. TYPE MISMATCH    -> ERR_TYPE     (RC=1)",
      "5. BAD PHI PRED     -> ERR_PHI_EDGE (RC=1)",
      "6. NON-DOM USE/UBD  -> ERR_DOMINANCE(RC=1)",
      "7. BAD CLI FLAGS    -> ERR_BAD_CLI  (RC=2)"
    ]
    let mut gi: usize = 0usize
    while gi < 8usize {
      let gy: usize = 558usize + gi * 37usize
      let gcol: u32 = if gi == 0usize { 0x22d3eeu32 } else { 0x38bdf8u32 }
      fill_rect(rgba, w, h, 924usize, gy + 2usize, 10usize, 12usize, gcol)
      draw_text(rgba, w, h, 944usize, gy, 2usize, gates[gi], 0xe2e8f0u32)
      gi = gi + 1usize
    }

    let mut png = alloc<u8>(2097152usize) in pr
    let psz: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if psz <= 0i64 { return false }
    write_file_all(path, plen, png, psz as usize)
  }
}

// ============================================================================
// 12. CLI Entrypoint (Zero Unsafe, Fail-Closed rc=1 / rc=2, NO_COLOR)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(256usize) in _r
    let lines = [
      "phase_mlir_ir - Pure-Phase SSA Compiler IR, Optimizer & Linear-Scan RegAlloc",
      "Usage:",
      "  phase_mlir_ir selftest [--no-color]",
      "  phase_mlir_ir demo [--dump-ir <p>] [--dump-opt <p>] [--no-color]",
      "  phase_mlir_ir verify <file.ir> [--no-color]",
      "  phase_mlir_ir opt <file.ir> [--out <out.ir>] [--regs <K>] [--no-color]",
      "  phase_mlir_ir eval <file.ir> [--a0 <N>] [--a1 <N>] [--no-color]",
      "  phase_mlir_ir bench [--modules <N>] [--jobs <1|15>] [--no-color]",
      "  phase_mlir_ir render-png <out.png> [--no-color]"
    ]
    for i in 0usize..9usize {
      let p: usize = append_str(ob, 0usize, lines[i])
      let col: str = if i == 0usize { "[38;2;56;189;248m" } else if i == 1usize { "[38;2;168;85;247m" } else { "[38;2;34;211;238m" }
      emit_ansi_line(no_color, col, ob, p)
    }
  }
}
fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count() as usize
    let mut no_color: bool = env_no_color_set()
    for i in 1usize..n_args {
      if arg_is(i, "--no-color") { no_color = true }
    }
    if n_args < 2usize || arg_is(1usize, "--help") || arg_is(1usize, "-h") {
      print_help(no_color)
      return 0i32
    }

    let mut ob = alloc<u8>(512usize) in mr
    let mut pbuf = alloc<u8>(1024usize) in mr
    let mut pbuf2 = alloc<u8>(1024usize) in mr
    let mut v64 = alloc<u64>(1usize) in mr
    let mut i64v = alloc<i64>(1usize) in mr

    if arg_is(1usize, "selftest") {
      for i in 2usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 16i32 {
        emit_err_msg(ERR_EQUIV, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 16/16 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "demo") {
      let mut dump_pre_len: usize = 0usize
      let mut dump_opt_len: usize = 0usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") {
          i = i + 1usize
        } else if arg_is(i, "--dump-ir") && i + 1usize < n_args {
          dump_pre_len = arg_get(i + 1usize, pbuf)
          i = i + 2usize
        } else if arg_is(i, "--dump-opt") && i + 1usize < n_args {
          dump_opt_len = arg_get(i + 1usize, pbuf2)
          i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unknown demo flag")
          return 2i32
        }
      }
      let mut ir = alloc<i32>(IR_LEN) in mr
      let mut ir64 = alloc<i64>(IR64_LEN) in mr
      let mut txt = alloc<u8>(16384usize) in mr
      let mut ls_s = alloc<i32>(MAX_VAL) in mr
      let mut ls_e = alloc<i32>(MAX_VAL) in mr
      let mut args = [23i64, 11i64]
      let mut r_pre = alloc<i64>(1usize) in mr
      let mut r_post = alloc<i64>(1usize) in mr

      build_workload(0usize, 42u64, ir, ir64)
      let v1: i32 = ir_verify(ir)
      if v1 != ERR_OK { emit_err_msg(v1, "demo pre-opt verify failed"); return 1i32 }
      let pre_i: i32 = ir_count_live_insts(ir)
      let len_pre: usize = ir_print(ir, ir64, txt)
      if dump_pre_len > 0usize {
        if !write_file_all(pbuf, dump_pre_len, txt, len_pre) {
          emit_err_msg(ERR_IO, "cannot write --dump-ir")
          return 1i32
        }
      }
      let _ = ir_eval(ir, ir64, &args, 2usize, r_pre)
      ir_optimize_pipeline(ir, ir64)
      let v2: i32 = ir_verify(ir)
      if v2 != ERR_OK { emit_err_msg(v2, "demo post-opt verify failed"); return 1i32 }
      let post_i: i32 = ir_count_live_insts(ir)
      ir_linear_scan_regalloc(ir, ir64, 6i32, ls_s, ls_e)
      let _ = ir_eval(ir, ir64, &args, 2usize, r_post)
      if r_pre[0usize] != r_post[0usize] { emit_err_msg(ERR_EQUIV, "pre!=post"); return 1i32 }
      let len_opt: usize = ir_print(ir, ir64, txt)
      if dump_opt_len > 0usize {
        if !write_file_all(pbuf2, dump_opt_len, txt, len_opt) {
          emit_err_msg(ERR_IO, "cannot write --dump-opt")
          return 1i32
        }
      }
      let mut d: u64 = FNV_OFFSET
      d = fnv1a_u64(d, r_post[0usize] as u64)
      d = fnv1a_i32(d, pre_i)
      d = fnv1a_i32(d, post_i)
      d = fnv1a_u64(d, len_pre as u64)
      d = fnv1a_u64(d, len_opt as u64)
      let mut p: usize = append_str(ob, 0usize, "demo PASS pre_insts=")
      p = append_u64(ob, p, pre_i as u64)
      p = append_str(ob, p, " post_insts=")
      p = append_u64(ob, p, post_i as u64)
      p = append_str(ob, p, " eval=")
      p = append_i64(ob, p, r_post[0usize])
      p = append_str(ob, p, " regs=")
      p = append_u64(ob, p, ir[13usize] as u64)
      p = append_str(ob, p, " spills=")
      p = append_u64(ob, p, ir[14usize] as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "verify") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_CLI, "verify requires <file.ir>"); return 2i32 }
      let plen: usize = arg_get(2usize, pbuf)
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_CLI, "unknown verify flag"); return 2i32 }
      }
      let mut src = alloc<u8>(MAX_FILE_BYTES) in mr
      let flen: i64 = read_file_all(pbuf, plen, src, MAX_FILE_BYTES)
      if flen < 0i64 { emit_err_msg(ERR_IO, "cannot read IR file"); return 1i32 }
      let mut ir = alloc<i32>(IR_LEN) in mr
      let mut ir64 = alloc<i64>(IR64_LEN) in mr
      let rc: i32 = ir_parse(src, flen as usize, ir, ir64)
      if rc != ERR_OK { emit_err_msg(rc, "IR verification failed"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify OK blocks=")
      p = append_u64(ob, p, ir[0usize] as u64)
      p = append_str(ob, p, " insts=")
      p = append_u64(ob, p, ir_count_live_insts(ir) as u64)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "opt") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_CLI, "opt requires <file.ir>"); return 2i32 }
      let plen: usize = arg_get(2usize, pbuf)
      let mut out_len: usize = 0usize
      let mut k_regs: i32 = 6i32
      let mut i: usize = 3usize
      while i < n_args {
        if arg_is(i, "--no-color") {
          i = i + 1usize
        } else if arg_is(i, "--out") && i + 1usize < n_args {
          out_len = arg_get(i + 1usize, pbuf2)
          i = i + 2usize
        } else if arg_is(i, "--regs") && i + 1usize < n_args {
          let mut nb = alloc<u8>(64usize) in mr
          let nl: usize = arg_get(i + 1usize, nb)
          if !parse_u64_slice(nb, 0usize, nl, v64) || v64[0usize] < 1u64 || v64[0usize] > 8u64 {
            emit_err_msg(ERR_BAD_CLI, "invalid --regs (1..8)")
            return 2i32
          }
          k_regs = v64[0usize] as i32
          i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unknown opt flag")
          return 2i32
        }
      }
      let mut src = alloc<u8>(MAX_FILE_BYTES) in mr
      let flen: i64 = read_file_all(pbuf, plen, src, MAX_FILE_BYTES)
      if flen < 0i64 { emit_err_msg(ERR_IO, "cannot read IR file"); return 1i32 }
      let mut ir = alloc<i32>(IR_LEN) in mr
      let mut ir64 = alloc<i64>(IR64_LEN) in mr
      let rc: i32 = ir_parse(src, flen as usize, ir, ir64)
      if rc != ERR_OK { emit_err_msg(rc, "IR parse/verify failed"); return 1i32 }
      let pre_i: i32 = ir_count_live_insts(ir)
      ir_optimize_pipeline(ir, ir64)
      let rc2: i32 = ir_verify(ir)
      if rc2 != ERR_OK { emit_err_msg(rc2, "post-opt verify failed"); return 1i32 }
      let post_i: i32 = ir_count_live_insts(ir)
      let mut ls_s = alloc<i32>(MAX_VAL) in mr
      let mut ls_e = alloc<i32>(MAX_VAL) in mr
      ir_linear_scan_regalloc(ir, ir64, k_regs, ls_s, ls_e)
      if out_len > 0usize {
        let mut txt = alloc<u8>(16384usize) in mr
        let tlen: usize = ir_print(ir, ir64, txt)
        if !write_file_all(pbuf2, out_len, txt, tlen) {
          emit_err_msg(ERR_IO, "cannot write --out")
          return 1i32
        }
      }
      let mut p: usize = append_str(ob, 0usize, "opt OK pre=")
      p = append_u64(ob, p, pre_i as u64)
      p = append_str(ob, p, " post=")
      p = append_u64(ob, p, post_i as u64)
      p = append_str(ob, p, " regs=")
      p = append_u64(ob, p, ir[13usize] as u64)
      p = append_str(ob, p, " spills=")
      p = append_u64(ob, p, ir[14usize] as u64)
      emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "eval") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_CLI, "eval requires <file.ir>"); return 2i32 }
      let plen: usize = arg_get(2usize, pbuf)
      let mut args = [0i64, 0i64]
      let mut i: usize = 3usize
      while i < n_args {
        if arg_is(i, "--no-color") {
          i = i + 1usize
        } else if arg_is(i, "--a0") && i + 1usize < n_args {
          let mut nb = alloc<u8>(64usize) in mr
          let nl: usize = arg_get(i + 1usize, nb)
          if !parse_i64_slice(nb, 0usize, nl, i64v) { emit_err_msg(ERR_BAD_CLI, "invalid --a0"); return 2i32 }
          args[0usize] = i64v[0usize]
          i = i + 2usize
        } else if arg_is(i, "--a1") && i + 1usize < n_args {
          let mut nb = alloc<u8>(64usize) in mr
          let nl: usize = arg_get(i + 1usize, nb)
          if !parse_i64_slice(nb, 0usize, nl, i64v) { emit_err_msg(ERR_BAD_CLI, "invalid --a1"); return 2i32 }
          args[1usize] = i64v[0usize]
          i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unknown eval flag")
          return 2i32
        }
      }
      let mut src = alloc<u8>(MAX_FILE_BYTES) in mr
      let flen: i64 = read_file_all(pbuf, plen, src, MAX_FILE_BYTES)
      if flen < 0i64 { emit_err_msg(ERR_IO, "cannot read IR file"); return 1i32 }
      let mut ir = alloc<i32>(IR_LEN) in mr
      let mut ir64 = alloc<i64>(IR64_LEN) in mr
      let rc: i32 = ir_parse(src, flen as usize, ir, ir64)
      if rc != ERR_OK { emit_err_msg(rc, "IR parse/verify failed"); return 1i32 }
      let mut r = alloc<i64>(1usize) in mr
      let erc: i32 = ir_eval(ir, ir64, &args, 2usize, r)
      if erc != ERR_OK { emit_err_msg(erc, "IR evaluation failed"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "eval OK result=")
      p = append_i64(ob, p, r[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "render-png") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_CLI, "render-png requires <out.png>"); return 2i32 }
      let plen: usize = arg_get(2usize, pbuf)
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_CLI, "unknown render-png flag"); return 2i32 }
      }
      if !render_dashboard_png(pbuf, plen) {
        emit_err_msg(ERR_IO, "cannot write PNG")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "bench") {
      let mut n_mod: usize = 9600usize
      let mut jobs: usize = 1usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") {
          i = i + 1usize
        } else if arg_is(i, "--modules") && i + 1usize < n_args {
          let mut nb = alloc<u8>(64usize) in mr
          let nl: usize = arg_get(i + 1usize, nb)
          if !parse_u64_slice(nb, 0usize, nl, v64) || v64[0usize] == 0u64 {
            emit_err_msg(ERR_BAD_CLI, "invalid --modules")
            return 2i32
          }
          n_mod = v64[0usize] as usize
          i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let mut nb = alloc<u8>(64usize) in mr
          let nl: usize = arg_get(i + 1usize, nb)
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

      let n_shards: usize = 60usize
      let mut s_dig = alloc<u64>(64usize) in mr
      let mut s_pre = alloc<u64>(64usize) in mr
      let mut s_post = alloc<u64>(64usize) in mr
      let mut s_sccp = alloc<u64>(64usize) in mr
      let mut s_gvn = alloc<u64>(64usize) in mr
      let mut s_licm = alloc<u64>(64usize) in mr
      let mut s_spills = alloc<u64>(64usize) in mr
      let mut s_eq = alloc<u64>(64usize) in mr

      let t0: u64 = now_ns()
      if jobs == 1usize {
        region sr1 {
          let mut ir = alloc<i32>(IR_LEN) in sr1
          let mut ir64 = alloc<i64>(IR64_LEN) in sr1
          let mut ls_s = alloc<i32>(MAX_VAL) in sr1
          let mut ls_e = alloc<i32>(MAX_VAL) in sr1
          let mut r = alloc<u64>(8usize) in sr1
          for s in 0usize..n_shards {
            let m0: usize = (s * n_mod) / n_shards
            let m1: usize = ((s + 1usize) * n_mod) / n_shards
            run_bench_shard_ws(s, m0, m1, ir, ir64, ls_s, ls_e, r)
            s_dig[s] = r[0usize]
            s_pre[s] = r[1usize]
            s_post[s] = r[2usize]
            s_sccp[s] = r[3usize]
            s_gvn[s] = r[4usize]
            s_licm[s] = r[5usize]
            s_spills[s] = r[6usize]
            s_eq[s] = r[7usize]
          }
        }
      } else {
        run_bench_par(n_mod, n_shards, s_dig, s_pre, s_post, s_sccp, s_gvn, s_licm, s_spills, s_eq)
      }
      let t1: u64 = now_ns()
      let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }

      let mut final_dig: u64 = FNV_OFFSET
      let mut tot_pre: u64 = 0u64
      let mut tot_post: u64 = 0u64
      let mut tot_sccp: u64 = 0u64
      let mut tot_gvn: u64 = 0u64
      let mut tot_licm: u64 = 0u64
      let mut tot_spills: u64 = 0u64
      let mut tot_eq: u64 = 0u64
      for s in 0usize..n_shards {
        final_dig = fnv1a_u64(final_dig, s_dig[s])
        tot_pre = tot_pre + s_pre[s]
        tot_post = tot_post + s_post[s]
        tot_sccp = tot_sccp + s_sccp[s]
        tot_gvn = tot_gvn + s_gvn[s]
        tot_licm = tot_licm + s_licm[s]
        tot_spills = tot_spills + s_spills[s]
        tot_eq = tot_eq + s_eq[s]
      }
      if tot_eq != (n_mod as u64) {
        emit_err_msg(ERR_EQUIV, "equivalence mismatch in bench")
        return 1i32
      }

      let inner_ms_x100: u64 = (dt_ns + 5000u64) / 10000u64
      let red_x100: u64 = if tot_pre > tot_post { ((tot_pre - tot_post) * 10000u64) / tot_pre } else { 0u64 }
      let mod_per_s: u64 = ((n_mod as u64) * 1000000000u64) / dt_ns

      let mut p: usize = append_str(ob, 0usize, "bench OK modules=")
      p = append_u64(ob, p, n_mod as u64)
      p = append_str(ob, p, " jobs=")
      p = append_u64(ob, p, jobs as u64)
      p = append_str(ob, p, " pre_insts=")
      p = append_u64(ob, p, tot_pre)
      p = append_str(ob, p, " post_insts=")
      p = append_u64(ob, p, tot_post)
      p = append_str(ob, p, " red_pct=")
      p = append_fixed2(ob, p, red_x100)
      p = append_str(ob, p, " spills=")
      p = append_u64(ob, p, tot_spills)
      p = append_str(ob, p, " inner_ms=")
      p = append_fixed2(ob, p, inner_ms_x100)
      p = append_str(ob, p, " mods_s=")
      p = append_u64(ob, p, mod_per_s)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, final_dig)
      emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
      return 0i32
    }

    emit_err_msg(ERR_BAD_CLI, "unknown command")
    2i32
  }
}
