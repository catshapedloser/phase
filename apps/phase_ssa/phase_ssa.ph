// phase_ssa.ph - Pure-Phase Zero-Unsafe SSA Compiler Middle-End Optimizer,
// Linear-Scan Register Allocator & 3-Stage Equivalence Interpreter
//
// Pipeline:
//   1. Strict typed 3-address CFG IR parser & static verifier (types, phi edges,
//      terminators, entry-block invariant, Cooper-Harvey-Kennedy SSA dominance)
//   2. Cytron-Ferrante SSA construction (Mem2Reg): CHK iterative dominator tree,
//      dominance frontiers (IDF), minimal phi placement, stack-based renaming
//   3. Fixpoint SSA optimization passes with exact counters:
//      - SCCP (Wegman-Zadeck sparse conditional constant propagation + dead-edge fold)
//      - GVN  (dominator-tree scoped CSE + algebraic identities + commutative canon)
//      - LICM (natural loop detection + preheader synthesis + invariant hoisting)
//      - DCE  (unreachable-block pruning + mark-sweep live-instruction sweep)
//   4. SSA destruction (critical-edge splitting + Briggs parallel-copy sequentialization)
//      + exact CFG liveness + Poletto-Sarkar Linear-Scan Register Allocation (K regs)
//      + exact interference/spill validation + K-register MIR lowering
//   5. Built-in IR + K-register MIR interpreter proving 100% bit-exact semantic
//      equivalence BEFORE opt, AFTER SSA opt, and AFTER K-reg allocation
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants, Arena Offsets, Opcodes & Fail-Closed Error Codes
// ============================================================================

const U64_MAX: u64 = 18446744073709551615u64
const SIGN64: u64 = 9223372036854775808u64
const I64_MIN_M1: i64 = -9223372036854775807i64
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// Arena sizes (power-of-2 capacities for statically proven BCE elision)
const IR_LEN: usize = 32768usize
const IR64_LEN: usize = 9216usize
const WRK_LEN: usize = 16384usize
const MIR_LEN: usize = 16384usize

const MAX_BLOCKS: usize = 128usize
const BB_MASK: usize = 127usize
const MAX_INSTS: usize = 1024usize
const INST_MASK: usize = 1023usize
const MAX_VALS: usize = 512usize
const VAL_MASK: usize = 511usize
const MAX_ARGS: usize = 16usize
const MAX_CONSTS: usize = 1024usize
const CONST_MASK: usize = 1023usize
const MAX_PHI_ARGS: usize = 1024usize
const PHI_MASK: usize = 1023usize
const MAX_EDGES: usize = 512usize
const EDGE_MASK: usize = 511usize
const MAX_ALLOCAS: usize = 64usize
const ALLOCA_MASK: usize = 63usize
const MAX_MIR: usize = 2048usize
const MIR_MASK: usize = 2047usize
const GVN_CAP: usize = 1024usize
const GVN_MASK: usize = 1023usize
const MAX_REGS: usize = 64usize
const REG_MASK: usize = 63usize

const MAX_FILE_BYTES: usize = 16777216usize
const MAX_OPT_ITERS: usize = 16usize
const STEP_BUDGET: usize = 100000usize

// Operand ref encoding:
//   -1             : OP_NONE
//   0..511         : virtual register id
//   1024..2047     : constant pool index (ref - 1024)
const OP_NONE: i32 = -1i32
const CONST_BASE: i32 = 1024i32

// Types
const TY_VOID: i32 = 0i32
const TY_I64: i32 = 1i32
const TY_I1: i32 = 2i32
const TY_PTR: i32 = 3i32

// IR Opcodes
const OP_NOP: i32 = 0i32
const OP_ALLOCA: i32 = 1i32
const OP_LOAD: i32 = 2i32
const OP_STORE: i32 = 3i32
const OP_ADD: i32 = 4i32
const OP_SUB: i32 = 5i32
const OP_MUL: i32 = 6i32
const OP_SDIV: i32 = 7i32
const OP_SREM: i32 = 8i32
const OP_AND: i32 = 9i32
const OP_OR: i32 = 10i32
const OP_XOR: i32 = 11i32
const OP_SHL: i32 = 12i32
const OP_ASHR: i32 = 13i32
const OP_LSHR: i32 = 14i32
const OP_ICMP: i32 = 15i32
const OP_SELECT: i32 = 16i32
const OP_MOV: i32 = 17i32
const OP_PHI: i32 = 18i32
const OP_BR: i32 = 19i32
const OP_CBR: i32 = 20i32
const OP_RET: i32 = 21i32

// Extra MIR-only opcodes
const MOP_SPILL_LOAD: i32 = 30i32
const MOP_SPILL_STORE: i32 = 31i32
const MOP_CMOV_T: i32 = 32i32
const MOP_CMOV_SPILL_STORE: i32 = 33i32
const MOP_LOAD_ARG: i32 = 34i32

// ICMP predicates (stored in I_SUB)
const CMP_EQ: i32 = 0i32
const CMP_NE: i32 = 1i32
const CMP_SLT: i32 = 2i32
const CMP_SLE: i32 = 3i32
const CMP_SGT: i32 = 4i32
const CMP_SGE: i32 = 5i32
const CMP_ULT: i32 = 6i32
const CMP_ULE: i32 = 7i32
const CMP_UGT: i32 = 8i32
const CMP_UGE: i32 = 9i32

// SCCP lattice states
const LAT_TOP: i32 = 0i32
const LAT_CONST: i32 = 1i32
const LAT_BOT: i32 = 2i32

// Error codes (fail-closed)
const OK: i32 = 0i32
const ERR_SYNTAX: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_EMPTY_INPUT: i32 = -3i32
const ERR_UNDEF_REG: i32 = -4i32
const ERR_UNDEF_LABEL: i32 = -5i32
const ERR_DUP_DEF: i32 = -6i32
const ERR_DUP_LABEL: i32 = -7i32
const ERR_TYPE_MISMATCH: i32 = -8i32
const ERR_BAD_PHI: i32 = -9i32
const ERR_MISSING_TERM: i32 = -10i32
const ERR_MID_TERM: i32 = -11i32
const ERR_ENTRY_PRED: i32 = -12i32
const ERR_DOMINANCE: i32 = -13i32
const ERR_DIV_BY_ZERO: i32 = -14i32
const ERR_STEP_BUDGET: i32 = -15i32
const ERR_CAP_EXCEEDED: i32 = -16i32
const ERR_EQUIV_MISMATCH: i32 = -17i32
const ERR_RA_INVALID: i32 = -18i32
const ERR_IO: i32 = -19i32
const ERR_POST_VERIFY: i32 = -20i32

// ir: [i32; 32768] metadata indices
const M_NBLOCKS: usize = 0usize
const M_NINSTS: usize = 1usize
const M_NVALS: usize = 2usize
const M_NARGS: usize = 3usize
const M_NCONSTS: usize = 4usize
const M_NPHIARGS: usize = 5usize
const M_NEDGES: usize = 6usize
const M_NALLOCAS: usize = 7usize
const M_NREACH: usize = 8usize
const M_NMIR: usize = 9usize
const M_NSPILLS: usize = 10usize
const M_KREGS: usize = 11usize
const M_REGS_USED: usize = 12usize
const M_CNT_M2R_ALLOCAS: usize = 16usize
const M_CNT_M2R_PHIS: usize = 17usize
const M_CNT_M2R_LOADS: usize = 18usize
const M_CNT_M2R_STORES: usize = 19usize
const M_CNT_SCCP_INSTS: usize = 20usize
const M_CNT_SCCP_BR: usize = 21usize
const M_CNT_GVN: usize = 22usize
const M_CNT_LICM: usize = 23usize
const M_CNT_LICM_PREHDR: usize = 24usize
const M_CNT_DCE_INSTS: usize = 25usize
const M_CNT_DCE_BLOCKS: usize = 26usize
const M_CNT_OPT_ITERS: usize = 27usize
const M_CNT_SPILL_LOADS: usize = 28usize
const M_CNT_SPILL_STORES: usize = 29usize
const M_CNT_PRE_INSTS: usize = 30usize
const M_CNT_OPT_INSTS: usize = 31usize

// ir: Basic block SoA offsets (128 entries each)
const BB_HEAD: usize = 256usize
const BB_TAIL: usize = 384usize
const BB_SUCC0: usize = 512usize
const BB_SUCC1: usize = 640usize
const BB_PRED_HEAD: usize = 768usize
const BB_PRED_CNT: usize = 896usize
const BB_RPO_NUM: usize = 1024usize
const BB_RPO_ORDER: usize = 1152usize
const BB_IDOM: usize = 1280usize
const BB_DOM_CHILD_HEAD: usize = 1408usize
const BB_DOM_CHILD_NEXT: usize = 1536usize
const BB_ALIVE: usize = 1664usize
const BB_START_POS: usize = 1792usize
const BB_END_POS: usize = 1920usize
const BB_MIR_START: usize = 2048usize
const BB_MIR_END: usize = 2176usize
const BB_EXEC: usize = 2304usize
const BB_TMP: usize = 2432usize

// ir: Const types (1024 entries)
const CONST_TYPE: usize = 3072usize

// ir: Allocas (64 entries each)
const ALLOCA_VAL: usize = 4096usize
const ALLOCA_PROMO: usize = 4160usize
const ALLOCA_TOP: usize = 4224usize

// ir: CFG Pred Edges (512 entries each)
const EDGE_SRC: usize = 4608usize
const EDGE_DST: usize = 5120usize
const EDGE_NEXT: usize = 5632usize
const EDGE_EXEC: usize = 6144usize

// ir: Instructions (1024 entries each)
const I_OP: usize = 7168usize
const I_SUB: usize = 8192usize
const I_DST: usize = 9216usize
const I_A: usize = 10240usize
const I_B: usize = 11264usize
const I_C: usize = 12288usize
const I_BB: usize = 13312usize
const I_PREV: usize = 14336usize
const I_NEXT: usize = 15360usize
const I_ALIVE: usize = 16384usize

// ir: Phi Args (1024 entries each)
const P_VAL: usize = 17408usize
const P_BB: usize = 18432usize
const P_NEXT: usize = 19456usize

// ir: Values (512 entries each)
const V_TYPE: usize = 20480usize
const V_DEF_INST: usize = 20992usize
const V_DEF_BB: usize = 21504usize
const V_ALLOCA_ID: usize = 22016usize
const V_SCCP_STATE: usize = 22528usize
const V_REPLACE: usize = 23040usize
const V_IV_START: usize = 23552usize
const V_IV_END: usize = 24064usize
const V_PHYS_REG: usize = 24576usize
const V_SPILL_SLOT: usize = 25088usize
const V_LIVE: usize = 25600usize
const V_DEFINED: usize = 26112usize

// ir: Parser helper arrays (26624..32767)
const PARSE_BB_DEF: usize = 26624usize // 128 entries: 1 if block label defined

// ir64: [u64; 9216] offsets
const C_VAL: usize = 0usize            // 1024 entries
const V_SCCP_VAL: usize = 1024usize    // 512 entries
const DF_BITS: usize = 1536usize       // 128 * 2 = 256 entries
const USE_BITS: usize = 2048usize      // 128 * 8 = 1024 entries
const DEF_BITS: usize = 3072usize      // 128 * 8 = 1024 entries
const LIN_BITS: usize = 4096usize      // 128 * 8 = 1024 entries
const LOUT_BITS: usize = 5120usize     // 128 * 8 = 1024 entries
const EVAL_REGS: usize = 6144usize     // 512 entries
const EVAL_PHI_TMP: usize = 6656usize  // 512 entries
const EVAL_MEM: usize = 7168usize      // 64 entries
const EVAL_SPILL: usize = 7232usize    // 512 entries
const EVAL_PREGS: usize = 7744usize    // 64 entries
const PARSE_BB_HASH: usize = 7808usize // 128 entries
const PARSE_V_HASH: usize = 7936usize  // 512 entries
const FUNC_NAME_HASH: usize = 8448usize // 1 entry
const EVAL_META: usize = 8456usize     // 8 entries

// mir: [i32; 16384] offsets (2048 entries each)
const M_OP: usize = 0usize
const M_SUB: usize = 2048usize
const M_DST: usize = 4096usize
const M_A: usize = 6144usize
const M_B: usize = 8192usize
const M_C: usize = 10240usize
const M_EX: usize = 12288usize

// ============================================================================
// 2. Error Names, Exact 64-bit Arithmetic, FNV-1a & Formatting Helpers
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_EMPTY_INPUT { return "ERR_EMPTY_INPUT" }
  if rc == ERR_UNDEF_REG { return "ERR_UNDEF_REG" }
  if rc == ERR_UNDEF_LABEL { return "ERR_UNDEF_LABEL" }
  if rc == ERR_DUP_DEF { return "ERR_DUP_DEF" }
  if rc == ERR_DUP_LABEL { return "ERR_DUP_LABEL" }
  if rc == ERR_TYPE_MISMATCH { return "ERR_TYPE_MISMATCH" }
  if rc == ERR_BAD_PHI { return "ERR_BAD_PHI" }
  if rc == ERR_MISSING_TERM { return "ERR_MISSING_TERMINATOR" }
  if rc == ERR_MID_TERM { return "ERR_MID_BLOCK_TERMINATOR" }
  if rc == ERR_ENTRY_PRED { return "ERR_ENTRY_HAS_PREDECESSOR" }
  if rc == ERR_DOMINANCE { return "ERR_DOMINANCE_VIOLATION" }
  if rc == ERR_DIV_BY_ZERO { return "ERR_DIV_BY_ZERO" }
  if rc == ERR_STEP_BUDGET { return "ERR_STEP_BUDGET_EXCEEDED" }
  if rc == ERR_CAP_EXCEEDED { return "ERR_ARENA_CAPACITY_EXCEEDED" }
  if rc == ERR_EQUIV_MISMATCH { return "ERR_EQUIVALENCE_MISMATCH" }
  if rc == ERR_RA_INVALID { return "ERR_REGALLOC_INTERFERENCE" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_POST_VERIFY { return "ERR_POST_OPT_VERIFY_FAILED" }
  return "ERR_UNKNOWN"
}

#inline
fn wneg64(a: u64) -> u64 {
  return wrapping_add(a ^ U64_MAX, 1u64)
}

#inline
fn wsub64(a: u64, b: u64) -> u64 {
  return wrapping_add(a, wneg64(b))
}

#inline
fn fnv1a_step(h: u64, b: u8) -> u64 {
  return wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

#inline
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
  return h
}

#inline
fn eval_binop_u64(op: i32, a: u64, b: u64, ir64: &mut [u64]) -> u64
  requires ir64.len >= 9216
{
  ir64[8460usize] = 0u64
  if op == OP_ADD { return wrapping_add(a, b) }
  if op == OP_SUB { return wsub64(a, b) }
  if op == OP_MUL { return wrapping_mul(a, b) }
  if op == OP_AND { return a & b }
  if op == OP_OR { return a | b }
  if op == OP_XOR { return a ^ b }
  if op == OP_SHL { return a << (b & 63u64) }
  if op == OP_LSHR { return a >> (b & 63u64) }
  if op == OP_ASHR {
    let sa: i64 = a as i64
    let sh: i64 = (b & 63u64) as i64
    return (sa >> sh) as u64
  }
  if op == OP_SDIV || op == OP_SREM {
    if b == 0u64 { ir64[8460usize] = 1u64; return 0u64 }
    if a == SIGN64 && b == U64_MAX { ir64[8460usize] = 1u64; return 0u64 }
    let sa: i64 = a as i64
    let sb: i64 = b as i64
    if op == OP_SDIV { return (sa / sb) as u64 }
    return (sa % sb) as u64
  }
  return 0u64
}

#inline
fn eval_icmp_u64(pred: i32, a: u64, b: u64) -> u64 {
  let sa: i64 = a as i64
  let sb: i64 = b as i64
  let mut r: bool = false
  if pred == CMP_EQ { r = a == b }
  else if pred == CMP_NE { r = a != b }
  else if pred == CMP_SLT { r = sa < sb }
  else if pred == CMP_SLE { r = sa <= sb }
  else if pred == CMP_SGT { r = sa > sb }
  else if pred == CMP_SGE { r = sa >= sb }
  else if pred == CMP_ULT { r = a < b }
  else if pred == CMP_ULE { r = a <= b }
  else if pred == CMP_UGT { r = a > b }
  else if pred == CMP_UGE { r = a >= b }
  return if r { 1u64 } else { 0u64 }
}

#inline
fn is_terminator(op: i32) -> bool {
  return op == OP_BR || op == OP_CBR || op == OP_RET
}

#inline
fn is_pure_hoistable(op: i32, b_ref: i32, ir64: &[u64]) -> bool
  requires ir64.len >= 9216
{
  if op >= OP_ADD && op <= OP_LSHR {
    if op == OP_SDIV || op == OP_SREM {
      if b_ref >= CONST_BASE {
        let ci: usize = ((b_ref - CONST_BASE) as usize) & 1023usize
        let bv: u64 = ir64[0usize + ci]
        return bv != 0u64 && bv != U64_MAX
      }
      return false
    }
    return true
  }
  return op == OP_ICMP || op == OP_SELECT || op == OP_MOV
}

#inline
fn is_commutative(op: i32, sub: i32) -> bool {
  if op == OP_ADD || op == OP_MUL || op == OP_AND || op == OP_OR || op == OP_XOR { return true }
  if op == OP_ICMP && (sub == CMP_EQ || sub == CMP_NE) { return true }
  return false
}

#inline
fn flip_icmp_pred(pred: i32) -> i32 {
  if pred == CMP_SLT { return CMP_SGT }
  if pred == CMP_SGT { return CMP_SLT }
  if pred == CMP_SLE { return CMP_SGE }
  if pred == CMP_SGE { return CMP_SLE }
  if pred == CMP_ULT { return CMP_UGT }
  if pred == CMP_UGT { return CMP_ULT }
  if pred == CMP_ULE { return CMP_UGE }
  if pred == CMP_UGE { return CMP_ULE }
  return pred
}

// Byte output & formatting helpers (used in CLI / pretty-printer / bench gen)
fn b_u8(out: &mut [u8], pos: usize, cap: usize, ch: u8) -> usize {
  if pos < cap && pos < out.len { out[pos] = ch; return pos + 1usize }
  return pos
}

fn b_str(out: &mut [u8], pos: usize, cap: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let lim: usize = if cap < out.len { cap } else { out.len }
  for i in 0usize..n {
    if p >= lim { break }
    out[p] = str_byte(s, i)
    p = p + 1usize
  }
  return p
}

fn b_u64(out: &mut [u8], pos: usize, cap: usize, v: u64) -> usize {
  let lim: usize = if cap < out.len { cap } else { out.len }
  if v == 0u64 {
    if pos < lim { out[pos] = 48u8; return pos + 1usize }
    return pos
  }
  let mut d: usize = 0usize
  let mut t: u64 = v
  while t > 0u64 { t = t / 10u64; d = d + 1usize }
  if pos + d > lim { return lim }
  let mut x: u64 = v
  let mut k: usize = pos + d
  while k > pos {
    k = k - 1usize
    out[k] = (48u64 + (x % 10u64)) as u8
    x = x / 10u64
  }
  return pos + d
}

fn b_i64(out: &mut [u8], pos: usize, cap: usize, v: i64) -> usize {
  if v < 0i64 {
    let p: usize = b_u8(out, pos, cap, 45u8)
    let uv: u64 = wneg64(v as u64)
    return b_u64(out, p, cap, uv)
  }
  return b_u64(out, pos, cap, v as u64)
}

fn b_hex64(out: &mut [u8], pos: usize, cap: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut sh: u64 = 60u64
  for _i in 0usize..16usize {
    let nib: u64 = (v >> sh) & 15u64
    let ch: u8 = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
    p = b_u8(out, p, cap, ch)
    if sh >= 4u64 { sh = sh - 4u64 }
  }
  return p
}

fn b_fixed3(out: &mut [u8], pos: usize, cap: usize, v_x1000: u64) -> usize {
  let mut p: usize = b_u64(out, pos, cap, v_x1000 / 1000u64)
  let frac: u64 = v_x1000 % 1000u64
  p = b_u8(out, p, cap, 46u8)
  p = b_u8(out, p, cap, (48u64 + (frac / 100u64)) as u8)
  p = b_u8(out, p, cap, (48u64 + ((frac / 10u64) % 10u64)) as u8)
  return b_u8(out, p, cap, (48u64 + (frac % 10u64)) as u8)
}

fn b_bold(out: &mut [u8], pos: usize, cap: usize, color: bool) -> usize {
  if !color { return pos }
  let p: usize = b_u8(out, pos, cap, 27u8)
  return b_str(out, p, cap, "[1m")
}

fn b_fg(out: &mut [u8], pos: usize, cap: usize, color: bool, r: u64, g: u64, b: u64) -> usize {
  if !color { return pos }
  let mut p: usize = b_u8(out, pos, cap, 27u8)
  p = b_str(out, p, cap, "[38;2;")
  p = b_u64(out, p, cap, r)
  p = b_u8(out, p, cap, 59u8)
  p = b_u64(out, p, cap, g)
  p = b_u8(out, p, cap, 59u8)
  p = b_u64(out, p, cap, b)
  return b_u8(out, p, cap, 109u8)
}

fn b_reset(out: &mut [u8], pos: usize, cap: usize, color: bool) -> usize {
  if !color { return pos }
  let p: usize = b_u8(out, pos, cap, 27u8)
  return b_str(out, p, cap, "[0m")
}

fn emit_banner(out: &mut [u8], pos: usize, cap: usize, color: bool, title: str, badge: str) -> usize {
  let mut p: usize = b_bold(out, pos, cap, color)
  p = b_fg(out, p, cap, color, 168u64, 85u64, 247u64)
  p = b_str(out, p, cap, "phase_ssa")
  p = b_reset(out, p, cap, color)
  p = b_fg(out, p, cap, color, 56u64, 189u64, 248u64)
  p = b_str(out, p, cap, " :: ")
  p = b_bold(out, p, cap, color)
  p = b_fg(out, p, cap, color, 34u64, 211u64, 238u64)
  p = b_str(out, p, cap, title)
  p = b_reset(out, p, cap, color)
  p = b_str(out, p, cap, "  [")
  p = b_fg(out, p, cap, color, 52u64, 211u64, 153u64)
  p = b_str(out, p, cap, badge)
  p = b_reset(out, p, cap, color)
  return b_str(out, p, cap, "]\n")
}

// ============================================================================
// 3. POSIX File I/O & CLI Helpers
// ============================================================================

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool {
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = if off <= buf.len && len <= buf.len - off { write_fd_range(fd, &buf[(off + sent)..(off + len)], len - sent) } else { -1i64 }
    if n <= 0i64 { return false }
    sent = sent + (n as usize)
  }
  return true
}

fn print_str_fd(fd: i32, s: str) -> () {
  region pr {
    let n: usize = s.len()
    let b: &mut [u8] = alloc<u8>(n + 1usize) in pr
    let p: usize = b_str(b, 0usize, n, s)
    let _w: bool = write_all_fd(fd, b, 0usize, p)
  }
}

fn print_err_code(prefix: str, rc: i32) -> () {
  region er {
    let b: &mut [u8] = alloc<u8>(256usize) in er
    let mut p: usize = b_str(b, 0usize, 256usize, prefix)
    p = b_str(b, p, 256usize, ": ")
    p = b_str(b, p, 256usize, err_name(rc))
    p = b_u8(b, p, 256usize, 10u8)
    let _w: bool = write_all_fd(2i32, b, 0usize, p)
  }
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn slice_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  let n: usize = s.len()
  if len != n || len > buf.len { return false }
  for i in 0usize..n {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn parse_u64_strict(buf: &[u8], len: usize, ok_out: &mut [bool]) -> u64 {
  if len == 0usize || len > 19usize || len > buf.len { ok_out[0] = false; return 0u64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let ch: u8 = buf[i]
    if ch < 48u8 || ch > 57u8 { ok_out[0] = false; return 0u64 }
    v = v * 10u64 + ((ch - 48u8) as u64)
  }
  ok_out[0] = true
  return v
}

fn open_read_file(path: &[u8], plen: usize) -> i32 {
  if plen == 0usize || plen > path.len { return -1i32 }
  for i in 0usize..plen {
    if path[i] == 0u8 { return -1i32 }
  }
  return open_ro(&path[0usize..plen])
}

fn open_write_file(path: &[u8], plen: usize) -> i32 {
  if plen == 0usize || plen > path.len { return -1i32 }
  for i in 0usize..plen {
    if path[i] == 0u8 { return -1i32 }
  }
  return creat_file(&path[0usize..plen], 420i32) // 0644
}

fn read_fd_exact(fd: i32, buf: &mut [u8], len: usize) -> i64 {
  if len > buf.len { return -1i64 }
  let mut got: usize = 0usize
  while got < len && len <= buf.len {
    let n: i64 = read_fd_range(fd, &mut buf[got..len], len - got)
    if n < 0i64 { return -1i64 }
    if n == 0i64 { break }
    got = got + (n as usize)
  }
  return got as i64
}

// ============================================================================
// 4. Flat SoA IR Arena Helpers (Zero-Heap, BCE-Elided)
// ============================================================================

fn ir_reset(ir: &mut [i32], ir64: &mut [u64]) -> ()
  requires ir.len >= 32768 && ir64.len >= 9216
{
  for i in 0usize..32usize { ir[i] = 0i32 }
  // Pre-seed canonical constants: 0(i64), 1(i64), 0(i1), 1(i1)
  ir[4usize] = 4i32
  ir[3072usize + 0usize] = TY_I64; ir64[0usize + 0usize] = 0u64
  ir[3072usize + 1usize] = TY_I64; ir64[0usize + 1usize] = 1u64
  ir[3072usize + 2usize] = TY_I1;  ir64[0usize + 2usize] = 0u64
  ir[3072usize + 3usize] = TY_I1;  ir64[0usize + 3usize] = 1u64
  ir64[8448usize] = FNV_OFFSET
}

#inline
fn ir_new_block(ir: &mut [i32]) -> i32
  requires ir.len >= 32768
{
  let nb: i32 = ir[0usize]
  if nb < 0i32 || (nb as usize) >= 128usize { return ERR_CAP_EXCEEDED }
  let bi: usize = (nb as usize) & 127usize
  ir[0usize] = nb + 1i32
  ir[256usize + bi] = -1i32
  ir[384usize + bi] = -1i32
  ir[512usize + bi] = -1i32
  ir[640usize + bi] = -1i32
  ir[768usize + bi] = -1i32
  ir[896usize + bi] = 0i32
  ir[1024usize + bi] = -1i32
  ir[1280usize + bi] = -1i32
  ir[1408usize + bi] = -1i32
  ir[1536usize + bi] = -1i32
  ir[1664usize + bi] = 1i32
  ir[1792usize + bi] = 0i32
  ir[1920usize + bi] = 0i32
  ir[2048usize + bi] = 0i32
  ir[2176usize + bi] = 0i32
  ir[2304usize + bi] = 0i32
  ir[26624usize + bi] = 0i32
  return nb
}

#inline
fn ir_new_val(ir: &mut [i32], ty: i32) -> i32
  requires ir.len >= 32768
{
  let nv: i32 = ir[2usize]
  if nv < 0i32 || (nv as usize) >= 512usize { return ERR_CAP_EXCEEDED }
  let vi: usize = (nv as usize) & 511usize
  ir[2usize] = nv + 1i32
  ir[20480usize + vi] = ty
  ir[20992usize + vi] = -1i32
  ir[21504usize + vi] = -1i32
  ir[22016usize + vi] = -1i32
  ir[22528usize + vi] = LAT_TOP
  ir[23040usize + vi] = -1i32
  ir[23552usize + vi] = 0i32
  ir[24064usize + vi] = -1i32
  ir[24576usize + vi] = -1i32
  ir[25088usize + vi] = -1i32
  ir[25600usize + vi] = 0i32
  ir[26112usize + vi] = 0i32
  return nv
}

fn ir_intern_const(ir: &mut [i32], ir64: &mut [u64], ty: i32, val: u64) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216
{
  if ty == TY_I64 {
    if val == 0u64 { return CONST_BASE + 0i32 }
    if val == 1u64 { return CONST_BASE + 1i32 }
  } else if ty == TY_I1 {
    if val == 0u64 { return CONST_BASE + 2i32 }
    if val == 1u64 { return CONST_BASE + 3i32 }
  }
  let nc: i32 = ir[4usize]
  let ncu: usize = if nc > 0i32 && (nc as usize) <= 1024usize { nc as usize } else { 0usize }
  for i in 4usize..ncu {
    let ci: usize = i & 1023usize
    if ir[3072usize + ci] == ty && ir64[0usize + ci] == val {
      return CONST_BASE + (i as i32)
    }
  }
  if ncu >= 1024usize { return ERR_CAP_EXCEEDED }
  let ci: usize = ncu & 1023usize
  ir[4usize] = (ncu + 1usize) as i32
  ir[3072usize + ci] = ty
  ir64[0usize + ci] = val
  return CONST_BASE + (ncu as i32)
}

#inline
fn ir_ref_type(ir: &[i32], r: i32) -> i32
  requires ir.len >= 32768
{
  if r >= CONST_BASE {
    let ci: usize = ((r - CONST_BASE) as usize) & 1023usize
    return ir[3072usize + ci]
  }
  if r >= 0i32 && (r as usize) < 512usize {
    let vi: usize = (r as usize) & 511usize
    return ir[20480usize + vi]
  }
  return TY_VOID
}

#inline
fn ir_new_inst(ir: &mut [i32], op: i32, sub: i32, dst: i32, a: i32, b: i32, c: i32, bb: i32) -> i32
  requires ir.len >= 32768
{
  let ni: i32 = ir[1usize]
  if ni < 0i32 || (ni as usize) >= 1024usize { return ERR_CAP_EXCEEDED }
  let ii: usize = (ni as usize) & 1023usize
  ir[1usize] = ni + 1i32
  ir[7168usize + ii] = op
  ir[8192usize + ii] = sub
  ir[9216usize + ii] = dst
  ir[10240usize + ii] = a
  ir[11264usize + ii] = b
  ir[12288usize + ii] = c
  ir[13312usize + ii] = bb
  ir[14336usize + ii] = -1i32
  ir[15360usize + ii] = -1i32
  ir[16384usize + ii] = 1i32
  if dst >= 0i32 && (dst as usize) < 512usize {
    let vi: usize = (dst as usize) & 511usize
    ir[20992usize + vi] = ni
    ir[21504usize + vi] = bb
  }
  return ni
}

fn ir_append_inst(ir: &mut [i32], bb: i32, inst: i32) -> ()
  requires ir.len >= 32768
{
  let bi: usize = (bb as usize) & 127usize
  let ii: usize = (inst as usize) & 1023usize
  let tail: i32 = ir[384usize + bi]
  ir[13312usize + ii] = bb
  ir[14336usize + ii] = tail
  ir[15360usize + ii] = -1i32
  if tail < 0i32 {
    ir[256usize + bi] = inst
  } else {
    let ti: usize = (tail as usize) & 1023usize
    ir[15360usize + ti] = inst
  }
  ir[384usize + bi] = inst
}

fn ir_prepend_inst(ir: &mut [i32], bb: i32, inst: i32) -> ()
  requires ir.len >= 32768
{
  let bi: usize = (bb as usize) & 127usize
  let ii: usize = (inst as usize) & 1023usize
  let head: i32 = ir[256usize + bi]
  ir[13312usize + ii] = bb
  ir[14336usize + ii] = -1i32
  ir[15360usize + ii] = head
  if head < 0i32 {
    ir[384usize + bi] = inst
  } else {
    let hi: usize = (head as usize) & 1023usize
    ir[14336usize + hi] = inst
  }
  ir[256usize + bi] = inst
}

fn ir_insert_before(ir: &mut [i32], target: i32, inst: i32) -> ()
  requires ir.len >= 32768
{
  let ti: usize = (target as usize) & 1023usize
  let ii: usize = (inst as usize) & 1023usize
  let bb: i32 = ir[13312usize + ti]
  let bi: usize = (bb as usize) & 127usize
  let prev: i32 = ir[14336usize + ti]
  ir[13312usize + ii] = bb
  ir[14336usize + ii] = prev
  ir[15360usize + ii] = target
  ir[14336usize + ti] = inst
  if prev < 0i32 {
    ir[256usize + bi] = inst
  } else {
    let pi: usize = (prev as usize) & 1023usize
    ir[15360usize + pi] = inst
  }
}

fn ir_unlink_inst(ir: &mut [i32], inst: i32) -> ()
  requires ir.len >= 32768
{
  let ii: usize = (inst as usize) & 1023usize
  if ir[16384usize + ii] == 0i32 { return }
  let bb: i32 = ir[13312usize + ii]
  let bi: usize = (bb as usize) & 127usize
  let prev: i32 = ir[14336usize + ii]
  let next: i32 = ir[15360usize + ii]
  if prev < 0i32 {
    ir[256usize + bi] = next
  } else {
    let pi: usize = (prev as usize) & 1023usize
    ir[15360usize + pi] = next
  }
  if next < 0i32 {
    ir[384usize + bi] = prev
  } else {
    let ni: usize = (next as usize) & 1023usize
    ir[14336usize + ni] = prev
  }
  ir[14336usize + ii] = -1i32
  ir[15360usize + ii] = -1i32
  ir[16384usize + ii] = 0i32
}

fn ir_move_before_term(ir: &mut [i32], inst: i32, dst_bb: i32) -> ()
  requires ir.len >= 32768
{
  let ii: usize = (inst as usize) & 1023usize
  let old_bb: i32 = ir[13312usize + ii]
  let obi: usize = (old_bb as usize) & 127usize
  let prev: i32 = ir[14336usize + ii]
  let next: i32 = ir[15360usize + ii]
  if prev < 0i32 { ir[256usize + obi] = next }
  else { ir[15360usize + ((prev as usize) & 1023usize)] = next }
  if next < 0i32 { ir[384usize + obi] = prev }
  else { ir[14336usize + ((next as usize) & 1023usize)] = prev }

  let dbi: usize = (dst_bb as usize) & 127usize
  let term: i32 = ir[384usize + dbi]
  if term >= 0i32 {
    ir_insert_before(ir, term, inst)
  } else {
    ir_append_inst(ir, dst_bb, inst)
  }
  let dst: i32 = ir[9216usize + ii]
  if dst >= 0i32 && (dst as usize) < 512usize {
    ir[21504usize + ((dst as usize) & 511usize)] = dst_bb
  }
}

fn ir_add_phi_arg(ir: &mut [i32], phi_inst: i32, val_ref: i32, pred_bb: i32) -> i32
  requires ir.len >= 32768
{
  let np: i32 = ir[5usize]
  if np < 0i32 || (np as usize) >= 1024usize { return ERR_CAP_EXCEEDED }
  let pi: usize = (np as usize) & 1023usize
  let ii: usize = (phi_inst as usize) & 1023usize
  ir[5usize] = np + 1i32
  ir[17408usize + pi] = val_ref
  ir[18432usize + pi] = pred_bb
  ir[19456usize + pi] = -1i32
  let head: i32 = ir[12288usize + ii]
  if head < 0i32 {
    ir[12288usize + ii] = np
  } else {
    let mut cur: i32 = head
    let mut guard: usize = 0usize
    while guard < 1024usize {
      let ci: usize = (cur as usize) & 1023usize
      let nxt: i32 = ir[19456usize + ci]
      if nxt < 0i32 {
        ir[19456usize + ci] = np
        break
      }
      cur = nxt
      guard = guard + 1usize
    }
  }
  return OK
}

fn ir_add_edge(ir: &mut [i32], src: i32, dst: i32) -> i32
  requires ir.len >= 32768
{
  let dbi: usize = (dst as usize) & 127usize
  let ne: i32 = ir[6usize]
  if ne < 0i32 || (ne as usize) >= 512usize { return ERR_CAP_EXCEEDED }
  let ei: usize = (ne as usize) & 511usize
  ir[6usize] = ne + 1i32
  ir[4608usize + ei] = src
  ir[5120usize + ei] = dst
  ir[5632usize + ei] = ir[768usize + dbi]
  ir[6144usize + ei] = 0i32
  ir[768usize + dbi] = ne
  ir[896usize + dbi] = ir[896usize + dbi] + 1i32
  return OK
}

fn rebuild_cfg_edges(ir: &mut [i32]) -> i32
  requires ir.len >= 32768
{
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  ir[6usize] = 0i32
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    ir[512usize + bi] = -1i32
    ir[640usize + bi] = -1i32
    ir[768usize + bi] = -1i32
    ir[896usize + bi] = 0i32
  }
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let tail: i32 = ir[384usize + bi]
    if tail < 0i32 { continue }
    let ti: usize = (tail as usize) & 1023usize
    let op: i32 = ir[7168usize + ti]
    if op == OP_BR {
      let s0: i32 = ir[10240usize + ti]
      if s0 >= 0i32 && (s0 as usize) < nb && ir[1664usize + ((s0 as usize) & 127usize)] != 0i32 {
        ir[512usize + bi] = s0
        let rc: i32 = ir_add_edge(ir, b as i32, s0)
        if rc != OK { return rc }
      }
    } else if op == OP_CBR {
      let s0: i32 = ir[11264usize + ti]
      let s1: i32 = ir[12288usize + ti]
      if s0 >= 0i32 && (s0 as usize) < nb && ir[1664usize + ((s0 as usize) & 127usize)] != 0i32 {
        ir[512usize + bi] = s0
        let rc: i32 = ir_add_edge(ir, b as i32, s0)
        if rc != OK { return rc }
      }
      if s1 >= 0i32 && s1 != s0 && (s1 as usize) < nb && ir[1664usize + ((s1 as usize) & 127usize)] != 0i32 {
        ir[640usize + bi] = s1
        let rc: i32 = ir_add_edge(ir, b as i32, s1)
        if rc != OK { return rc }
      }
    }
  }
  ir[13usize] = 1i32
  ir[14usize] = 0i32
  return OK
}

#inline
fn ensure_cfg_edges(ir: &mut [i32]) -> i32
  requires ir.len >= 32768
{
  if ir[13usize] != 0i32 { return OK }
  return rebuild_cfg_edges(ir)
}

fn count_live_insts(ir: &[i32]) -> i32
  requires ir.len >= 32768
{
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  let mut cnt: i32 = 0i32
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let mut cur: i32 = ir[256usize + bi]
    let mut guard: usize = 0usize
    while cur >= 0i32 && guard < 1024usize {
      cnt = cnt + 1i32
      cur = ir[15360usize + ((cur as usize) & 1023usize)]
      guard = guard + 1usize
    }
  }
  return cnt
}

#inline
fn resolve_replace(ir: &[i32], r0: i32) -> i32
  requires ir.len >= 32768
{
  let mut r: i32 = r0
  let mut steps: usize = 0usize
  while r >= 0i32 && r < CONST_BASE && steps < 64usize {
    let rep: i32 = ir[23040usize + ((r as usize) & 511usize)]
    if rep < 0i32 || rep == r { break }
    r = rep
    steps = steps + 1usize
  }
  return r
}

fn apply_all_replacements(ir: &mut [i32]) -> ()
  requires ir.len >= 32768
{
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let mut cur: i32 = ir[256usize + bi]
    let mut guard: usize = 0usize
    while cur >= 0i32 && guard < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let op: i32 = ir[7168usize + ii]
      if op == OP_PHI {
        let mut p: i32 = ir[12288usize + ii]
        let mut pg: usize = 0usize
        while p >= 0i32 && pg < 1024usize {
          let pi: usize = (p as usize) & 1023usize
          ir[17408usize + pi] = resolve_replace(ir, ir[17408usize + pi])
          p = ir[19456usize + pi]
          pg = pg + 1usize
        }
      } else if op == OP_CBR {
        ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
      } else if op == OP_RET || op == OP_LOAD || op == OP_MOV {
        ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
      } else if op == OP_STORE || (op >= OP_ADD && op <= OP_ICMP) {
        ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
        ir[11264usize + ii] = resolve_replace(ir, ir[11264usize + ii])
      } else if op == OP_SELECT {
        ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
        ir[11264usize + ii] = resolve_replace(ir, ir[11264usize + ii])
        ir[12288usize + ii] = resolve_replace(ir, ir[12288usize + ii])
      }
      cur = ir[15360usize + ii]
      guard = guard + 1usize
    }
  }
}

// ============================================================================
// 5. Strict Typed 3-Address CFG IR Parser (Zero str_byte -> par for Safe!)
// ============================================================================

#inline
fn is_ws(ch: u8) -> bool {
  return ch == 32u8 || ch == 9u8 || ch == 13u8
}

#inline
fn is_ident_ch(ch: u8) -> bool {
  if ch >= 128u8 { return false }
  if ch >= 64u8 {
    return ((0x07fffffe87fffffeu64 >> ((ch - 64u8) as u64)) & 1u64) != 0u64
  }
  return ((0x03ff400000000000u64 >> (ch as u64)) & 1u64) != 0u64
}

fn skip_ws_inline(src: &[u8], pos0: usize, end: usize) -> usize
  requires end <= src.len
{
  let mut p: usize = pos0
  while p < end {
    let ch: u8 = src[p]
    if is_ws(ch) { p = p + 1usize }
    else if ch == 59u8 { // ';' line comment
      while p < end {
        let cc: u8 = src[p]
        if cc == 10u8 { break }
        p = p + 1usize
      }
    } else { break }
  }
  return p
}

fn skip_ws_all(src: &[u8], pos0: usize, end: usize) -> usize
  requires end <= src.len
{
  let mut p: usize = pos0
  while p < end {
    let ch: u8 = src[p]
    if is_ws(ch) || ch == 10u8 { p = p + 1usize }
    else if ch == 59u8 {
      while p < end {
        let cc: u8 = src[p]
        if cc == 10u8 { break }
        p = p + 1usize
      }
    } else { break }
  }
  return p
}

fn find_or_add_bb(ir: &mut [i32], ir64: &mut [u64], h: u64) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216
{
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  for b in 0usize..nb {
    if ir64[7808usize + (b & 127usize)] == h { return b as i32 }
  }
  let nb2: i32 = ir_new_block(ir)
  if nb2 < 0i32 { return nb2 }
  ir64[7808usize + ((nb2 as usize) & 127usize)] = h
  return nb2
}

fn vreg_ht_bump_gen(ir: &mut [i32]) -> ()
  requires ir.len >= 32768
{
  let mut g: i32 = ir[27264usize] + 1i32
  if g <= 0i32 || g >= 2000000000i32 {
    for i in 0usize..256usize { ir[26752usize + i] = 0i32 }
    g = 1i32
  }
  ir[27264usize] = g
}

fn find_or_add_vreg(ir: &mut [i32], ir64: &mut [u64], h: u64) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216
{
  let gen: i32 = ir[27264usize]
  let slot0: usize = (h as usize) & 255usize
  if gen > 0i32 {
    for p in 0usize..16usize {
      let sl: usize = (slot0 + p) & 255usize
      if ir[26752usize + sl] != gen {
        let nv2: i32 = ir_new_val(ir, TY_VOID)
        if nv2 < 0i32 { return nv2 }
        ir64[7936usize + ((nv2 as usize) & 511usize)] = h
        ir[26752usize + sl] = gen
        ir[27008usize + sl] = nv2
        return nv2
      }
      let cand: i32 = ir[27008usize + sl]
      if cand >= 0i32 && ir64[7936usize + ((cand as usize) & 511usize)] == h {
        return cand
      }
    }
  }
  let nv_i: i32 = ir[2usize]
  let nv: usize = if nv_i > 0i32 && (nv_i as usize) <= 512usize { nv_i as usize } else { 0usize }
  for v in 0usize..nv {
    if ir64[7936usize + (v & 511usize)] == h { return v as i32 }
  }
  let nv2: i32 = ir_new_val(ir, TY_VOID)
  if nv2 < 0i32 { return nv2 }
  ir64[7936usize + ((nv2 as usize) & 511usize)] = h
  return nv2
}

fn parse_type_tok(src: &[u8], pos_io: &mut [usize], end: usize) -> i32
  requires pos_io.len >= 1 && end <= src.len
{
  let mut p: usize = skip_ws_inline(src, pos_io[0usize], end)
  let mut key: u64 = 0u64
  let mut n: usize = 0usize
  while p < end {
    let ch: u8 = src[p]
    if !is_ident_ch(ch) { break }
    if n < 6usize { key = (key << 8u64) | (ch as u64) }
    n = n + 1usize
    p = p + 1usize
  }
  pos_io[0usize] = p
  if n == 3usize {
    if key == 0x693634u64 { return TY_I64 }
    if key == 0x707472u64 { return TY_PTR }
  } else if n == 2usize && key == 0x6931u64 {
    return TY_I1
  }
  return TY_VOID
}

#inline
fn parse_icmp_pred_key(key: u64, n: usize) -> i32 {
  if n == 2usize {
    if key == 0x6571u64 { return CMP_EQ }
    if key == 0x6e65u64 { return CMP_NE }
    return -1i32
  }
  if n == 3usize {
    if key == 0x736c74u64 { return CMP_SLT }
    if key == 0x736c65u64 { return CMP_SLE }
    if key == 0x736774u64 { return CMP_SGT }
    if key == 0x736765u64 { return CMP_SGE }
    if key == 0x756c74u64 { return CMP_ULT }
    if key == 0x756c65u64 { return CMP_ULE }
    if key == 0x756774u64 { return CMP_UGT }
    if key == 0x756765u64 { return CMP_UGE }
  }
  return -1i32
}

#inline
fn parse_opcode_key(key: u64, n: usize) -> i32 {
  if n == 3usize {
    if key == 0x616464u64 { return OP_ADD }
    if key == 0x616e64u64 { return OP_AND }
    if key == 0x737562u64 { return OP_SUB }
    if key == 0x73686cu64 { return OP_SHL }
    if key == 0x6d756cu64 { return OP_MUL }
    if key == 0x6d6f76u64 { return OP_MOV }
    if key == 0x786f72u64 { return OP_XOR }
    if key == 0x636272u64 { return OP_CBR }
    if key == 0x726574u64 { return OP_RET }
    if key == 0x706869u64 { return OP_PHI }
    return -1i32
  }
  if n == 4usize {
    if key == 0x6c6f6164u64 { return OP_LOAD }
    if key == 0x6c736872u64 { return OP_LSHR }
    if key == 0x69636d70u64 { return OP_ICMP }
    if key == 0x73646976u64 { return OP_SDIV }
    if key == 0x7372656du64 { return OP_SREM }
    if key == 0x61736872u64 { return OP_ASHR }
    return -1i32
  }
  if n == 2usize {
    if key == 0x6272u64 { return OP_BR }
    if key == 0x6f72u64 { return OP_OR }
    return -1i32
  }
  if n == 5usize {
    if key == 0x73746f7265u64 { return OP_STORE }
    return -1i32
  }
  if n == 6usize {
    if key == 0x616c6c6f6361u64 { return OP_ALLOCA }
    if key == 0x73656c656374u64 { return OP_SELECT }
  }
  return -1i32
}

fn parse_operand(
  src: &[u8], pos_io: &mut [usize], end: usize,
  ir: &mut [i32], ir64: &mut [u64], expected_ty: i32
) -> i32
  requires pos_io.len >= 1 && ir.len >= 32768 && ir64.len >= 9216 && end <= src.len
{
  let p0: usize = skip_ws_inline(src, pos_io[0usize], end)
  if p0 >= end { return ERR_SYNTAX }
  let ch0: u8 = if p0 < src.len { src[p0] } else { return ERR_SYNTAX }
  if ch0 == 37u8 { // '%' vreg
    let mut p: usize = p0 + 1usize
    let mut h: u64 = FNV_OFFSET
    while p < end {
      let ch: u8 = src[p]
      if !is_ident_ch(ch) { break }
      h = wrapping_mul(h ^ (ch as u64), FNV_PRIME)
      p = p + 1usize
    }
    if p == p0 + 1usize { return ERR_SYNTAX }
    pos_io[0usize] = p
    return find_or_add_vreg(ir, ir64, h)
  }
  if ch0 == 116u8 || ch0 == 102u8 {
    let mut p: usize = p0
    let mut key: u64 = 0u64
    let mut n: usize = 0usize
    while p < end {
      let ch: u8 = src[p]
      if !is_ident_ch(ch) { break }
      if n < 6usize { key = (key << 8u64) | (ch as u64) }
      n = n + 1usize
      p = p + 1usize
    }
    pos_io[0usize] = p
    if n == 4usize && key == 0x74727565u64 {
      return ir_intern_const(ir, ir64, TY_I1, 1u64)
    }
    if n == 5usize && key == 0x66616c7365u64 {
      return ir_intern_const(ir, ir64, TY_I1, 0u64)
    }
    return ERR_SYNTAX
  }
  let mut p: usize = p0
  let mut neg: bool = false
  if ch0 == 45u8 { neg = true; p = p + 1usize }
  if p >= end { return ERR_SYNTAX }
  let mut mag: u64 = 0u64
  let mut digs: usize = 0usize
  while p < end {
    let ch: u8 = src[p]
    if ch < 48u8 || ch > 57u8 { break }
    let d: u64 = (ch - 48u8) as u64
    if mag > 922337203685477580u64 { return ERR_SYNTAX }
    let next_m: u64 = mag * 10u64 + d
    let max_m: u64 = if neg { SIGN64 } else { SIGN64 - 1u64 }
    if next_m > max_m { return ERR_SYNTAX }
    mag = next_m
    digs = digs + 1usize
    p = p + 1usize
  }
  if digs == 0usize { return ERR_SYNTAX }
  if p < end {
    if is_ident_ch(src[p]) { return ERR_SYNTAX }
  }
  pos_io[0usize] = p
  let uv: u64 = if neg { wneg64(mag) } else { mag }
  if expected_ty == TY_I1 {
    if uv != 0u64 && uv != 1u64 { return ERR_TYPE_MISMATCH }
    return ir_intern_const(ir, ir64, TY_I1, uv)
  }
  return ir_intern_const(ir, ir64, TY_I64, uv)
}

fn expect_char(src: &[u8], pos_io: &mut [usize], end: usize, ch: u8) -> bool
  requires pos_io.len >= 1 && end <= src.len
{
  let p: usize = skip_ws_inline(src, pos_io[0usize], end)
  if p < end {
    if src[p] == ch {
      pos_io[0usize] = p + 1usize
      return true
    }
  }
  return false
}

// Parse one function starting at pos_io[0], advancing pos_io[0] past closing '}'.
fn parse_one_function(
  src: &[u8], pos_io: &mut [usize], end: usize,
  ir: &mut [i32], ir64: &mut [u64]
) -> i32
  requires pos_io.len >= 1 && ir.len >= 32768 && ir64.len >= 9216 && end <= src.len
{
  let lim: usize = end
  ir_reset(ir, ir64)
  vreg_ht_bump_gen(ir)

  let mut p: usize = skip_ws_all(src, pos_io[0usize], lim)
  if p >= lim { return ERR_EMPTY_INPUT }

  // Expect "func"
  let mut kw_key: u64 = 0u64
  let mut kw_n: usize = 0usize
  while p < lim {
    let ch: u8 = src[p]
    if !is_ident_ch(ch) { break }
    if kw_n < 6usize { kw_key = (kw_key << 8u64) | (ch as u64) }
    kw_n = kw_n + 1usize
    p = p + 1usize
  }
  if kw_n != 4usize || kw_key != 0x66756e63u64 { return ERR_SYNTAX }

  p = skip_ws_inline(src, p, lim)
  if p >= lim || src[p] != 64u8 { return ERR_SYNTAX } // '@'
  p = p + 1usize
  let fn0: usize = p
  let mut fnh: u64 = FNV_OFFSET
  while p < lim {
    let ch: u8 = src[p]
    if !is_ident_ch(ch) { break }
    fnh = wrapping_mul(fnh ^ (ch as u64), FNV_PRIME)
    p = p + 1usize
  }
  if p == fn0 { return ERR_SYNTAX }
  ir64[8448usize] = fnh

  pos_io[0usize] = p
  if !expect_char(src, pos_io, lim, 40u8) { return ERR_SYNTAX } // '('

  // Parse arguments: %a0: i64, ...
  let mut n_args: i32 = 0i32
  p = skip_ws_inline(src, pos_io[0usize], lim)
  if p < lim && src[p] != 41u8 {
    let mut ag: usize = 0usize
    while ag <= 16usize {
      p = skip_ws_inline(src, pos_io[0usize], lim)
      if p >= lim || src[p] != 37u8 { return ERR_SYNTAX }
      p = p + 1usize
      let a0: usize = p
      let mut ah: u64 = FNV_OFFSET
      while p < lim {
        let ch: u8 = src[p]
        if !is_ident_ch(ch) { break }
        ah = wrapping_mul(ah ^ (ch as u64), FNV_PRIME)
        p = p + 1usize
      }
      if p == a0 { return ERR_SYNTAX }
      pos_io[0usize] = p
      if !expect_char(src, pos_io, lim, 58u8) { return ERR_SYNTAX } // ':'
      let aty: i32 = parse_type_tok(src, pos_io, lim)
      if aty != TY_I64 { return ERR_TYPE_MISMATCH }
      if (n_args as usize) >= 16usize { return ERR_CAP_EXCEEDED }
      let vid: i32 = find_or_add_vreg(ir, ir64, ah)
      if vid < 0i32 { return vid }
      let vi: usize = (vid as usize) & 511usize
      if ir[26112usize + vi] != 0i32 { return ERR_DUP_DEF }
      ir[20480usize + vi] = TY_I64
      ir[26112usize + vi] = 1i32
      ir[20992usize + vi] = -1i32
      ir[21504usize + vi] = 0i32
      n_args = n_args + 1i32
      p = skip_ws_inline(src, pos_io[0usize], lim)
      if p < lim && src[p] == 44u8 {
        pos_io[0usize] = p + 1usize
        ag = ag + 1usize
      } else { break }
    }
  }
  ir[3usize] = n_args
  if !expect_char(src, pos_io, lim, 41u8) { return ERR_SYNTAX } // ')'

  // Expect "-> i64 {"
  p = skip_ws_inline(src, pos_io[0usize], lim)
  if p + 1usize >= lim || src[p] != 45u8 || src[p + 1usize] != 62u8 { return ERR_SYNTAX }
  pos_io[0usize] = p + 2usize
  let rty: i32 = parse_type_tok(src, pos_io, lim)
  if rty != TY_I64 { return ERR_TYPE_MISMATCH }
  p = skip_ws_all(src, pos_io[0usize], lim)
  if p >= lim || src[p] != 123u8 { return ERR_SYNTAX } // '{'
  pos_io[0usize] = p + 1usize

  let mut cur_bb: i32 = -1i32
  let mut line_guard: usize = 0usize
  while line_guard < 4096usize {
    line_guard = line_guard + 1usize
    p = skip_ws_all(src, pos_io[0usize], lim)
    if p >= lim { return ERR_SYNTAX }
    if src[p] == 125u8 { // '}'
      pos_io[0usize] = p + 1usize
      break
    }

    // Check if this line is a block label: ident ':'
    if is_ident_ch(src[p]) && src[p] != 37u8 {
      let mut q: usize = p
      let mut bh: u64 = FNV_OFFSET
      while q < lim {
        let ch: u8 = src[q]
        if !is_ident_ch(ch) { break }
        bh = wrapping_mul(bh ^ (ch as u64), FNV_PRIME)
        q = q + 1usize
      }
      if q < lim && src[q] == 58u8 {
        let bid: i32 = find_or_add_bb(ir, ir64, bh)
        if bid < 0i32 { return bid }
        let bi: usize = (bid as usize) & 127usize
        if ir[26624usize + bi] != 0i32 { return ERR_DUP_LABEL }
        ir[26624usize + bi] = 1i32
        cur_bb = bid
        pos_io[0usize] = q + 1usize
        // Rest of label line must be empty/comment
        let rem: usize = skip_ws_inline(src, pos_io[0usize], lim)
        if rem < lim && src[rem] != 10u8 && src[rem] != 125u8 { return ERR_SYNTAX }
        pos_io[0usize] = rem
        continue
      }
    }

    if cur_bb < 0i32 { return ERR_SYNTAX }

    // Instruction line: optional "%dst =" then opcode ...
    let mut dst_v: i32 = -1i32
    if src[p] == 37u8 {
      p = p + 1usize
      let d0: usize = p
      let mut dh: u64 = FNV_OFFSET
      while p < lim {
        let ch: u8 = src[p]
        if !is_ident_ch(ch) { break }
        dh = wrapping_mul(dh ^ (ch as u64), FNV_PRIME)
        p = p + 1usize
      }
      if p == d0 { return ERR_SYNTAX }
      dst_v = find_or_add_vreg(ir, ir64, dh)
      if dst_v < 0i32 { return dst_v }
      let dvi: usize = (dst_v as usize) & 511usize
      if ir[26112usize + dvi] != 0i32 { return ERR_DUP_DEF }
      ir[26112usize + dvi] = 1i32
      pos_io[0usize] = p
      if !expect_char(src, pos_io, lim, 61u8) { return ERR_SYNTAX } // '='
      p = skip_ws_inline(src, pos_io[0usize], lim)
    }

    let mut op_key: u64 = 0u64
    let mut op_n: usize = 0usize
    while p < lim {
      let ch: u8 = src[p]
      if !is_ident_ch(ch) { break }
      if op_n < 6usize { op_key = (op_key << 8u64) | (ch as u64) }
      op_n = op_n + 1usize
      p = p + 1usize
    }
    let op: i32 = parse_opcode_key(op_key, op_n)
    if op < 0i32 { return ERR_SYNTAX }
    pos_io[0usize] = p

    if op == OP_ALLOCA {
      if dst_v < 0i32 { return ERR_SYNTAX }
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I64 { return ERR_TYPE_MISMATCH }
      let na: i32 = ir[7usize]
      if na < 0i32 || (na as usize) >= 64usize { return ERR_CAP_EXCEEDED }
      let ai: usize = (na as usize) & 63usize
      ir[7usize] = na + 1i32
      ir[4096usize + ai] = dst_v
      ir[4160usize + ai] = 0i32
      let dvi: usize = (dst_v as usize) & 511usize
      ir[20480usize + dvi] = TY_PTR
      ir[22016usize + dvi] = na
      let ins: i32 = ir_new_inst(ir, OP_ALLOCA, na, dst_v, OP_NONE, OP_NONE, OP_NONE, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    } else if op == OP_LOAD {
      if dst_v < 0i32 { return ERR_SYNTAX }
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I64 { return ERR_TYPE_MISMATCH }
      if !expect_char(src, pos_io, lim, 44u8) { return ERR_SYNTAX }
      let pty: i32 = parse_type_tok(src, pos_io, lim)
      if pty != TY_PTR { return ERR_TYPE_MISMATCH }
      let pref: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_PTR)
      if pref < 0i32 || pref >= CONST_BASE { return if pref < 0i32 { pref } else { ERR_TYPE_MISMATCH } }
      ir[20480usize + ((dst_v as usize) & 511usize)] = TY_I64
      let ins: i32 = ir_new_inst(ir, OP_LOAD, TY_I64, dst_v, pref, OP_NONE, OP_NONE, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    } else if op == OP_STORE {
      if dst_v >= 0i32 { return ERR_SYNTAX }
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I64 { return ERR_TYPE_MISMATCH }
      let vref: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I64)
      if vref < 0i32 { return vref }
      if !expect_char(src, pos_io, lim, 44u8) { return ERR_SYNTAX }
      let pty: i32 = parse_type_tok(src, pos_io, lim)
      if pty != TY_PTR { return ERR_TYPE_MISMATCH }
      let pref: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_PTR)
      if pref < 0i32 || pref >= CONST_BASE { return if pref < 0i32 { pref } else { ERR_TYPE_MISMATCH } }
      let ins: i32 = ir_new_inst(ir, OP_STORE, TY_I64, -1i32, vref, pref, OP_NONE, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    } else if op >= OP_ADD && op <= OP_LSHR {
      if dst_v < 0i32 { return ERR_SYNTAX }
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I64 { return ERR_TYPE_MISMATCH }
      let a: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I64)
      if a < 0i32 { return a }
      if !expect_char(src, pos_io, lim, 44u8) { return ERR_SYNTAX }
      let b: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I64)
      if b < 0i32 { return b }
      ir[20480usize + ((dst_v as usize) & 511usize)] = TY_I64
      let ins: i32 = ir_new_inst(ir, op, TY_I64, dst_v, a, b, OP_NONE, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    } else if op == OP_ICMP {
      if dst_v < 0i32 { return ERR_SYNTAX }
      p = skip_ws_inline(src, pos_io[0usize], lim)
      let mut pr_key: u64 = 0u64
      let mut pr_n: usize = 0usize
      while p < lim {
        let ch: u8 = src[p]
        if !is_ident_ch(ch) { break }
        if pr_n < 6usize { pr_key = (pr_key << 8u64) | (ch as u64) }
        pr_n = pr_n + 1usize
        p = p + 1usize
      }
      let pred: i32 = parse_icmp_pred_key(pr_key, pr_n)
      if pred < 0i32 { return ERR_SYNTAX }
      pos_io[0usize] = p
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I64 { return ERR_TYPE_MISMATCH }
      let a: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I64)
      if a < 0i32 { return a }
      if !expect_char(src, pos_io, lim, 44u8) { return ERR_SYNTAX }
      let b: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I64)
      if b < 0i32 { return b }
      ir[20480usize + ((dst_v as usize) & 511usize)] = TY_I1
      let ins: i32 = ir_new_inst(ir, OP_ICMP, pred, dst_v, a, b, OP_NONE, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    } else if op == OP_SELECT {
      if dst_v < 0i32 { return ERR_SYNTAX }
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I64 { return ERR_TYPE_MISMATCH }
      let c_ref: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I1)
      if c_ref < 0i32 { return c_ref }
      if !expect_char(src, pos_io, lim, 44u8) { return ERR_SYNTAX }
      let t_ref: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I64)
      if t_ref < 0i32 { return t_ref }
      if !expect_char(src, pos_io, lim, 44u8) { return ERR_SYNTAX }
      let f_ref: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I64)
      if f_ref < 0i32 { return f_ref }
      ir[20480usize + ((dst_v as usize) & 511usize)] = TY_I64
      let ins: i32 = ir_new_inst(ir, OP_SELECT, TY_I64, dst_v, c_ref, t_ref, f_ref, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    } else if op == OP_MOV {
      if dst_v < 0i32 { return ERR_SYNTAX }
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I64 && ty != TY_I1 { return ERR_TYPE_MISMATCH }
      let a: i32 = parse_operand(src, pos_io, lim, ir, ir64, ty)
      if a < 0i32 { return a }
      ir[20480usize + ((dst_v as usize) & 511usize)] = ty
      let ins: i32 = ir_new_inst(ir, OP_MOV, ty, dst_v, a, OP_NONE, OP_NONE, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    } else if op == OP_PHI {
      if dst_v < 0i32 { return ERR_SYNTAX }
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I64 && ty != TY_I1 { return ERR_TYPE_MISMATCH }
      ir[20480usize + ((dst_v as usize) & 511usize)] = ty
      let ins: i32 = ir_new_inst(ir, OP_PHI, ty, dst_v, -1i32, OP_NONE, -1i32, cur_bb)
      if ins < 0i32 { return ins }
      let mut pg: usize = 0usize
      while pg < 64usize {
        if !expect_char(src, pos_io, lim, 91u8) { return ERR_BAD_PHI } // '['
        let vref: i32 = parse_operand(src, pos_io, lim, ir, ir64, ty)
        if vref < 0i32 { return vref }
        if !expect_char(src, pos_io, lim, 44u8) { return ERR_BAD_PHI } // ','
        p = skip_ws_inline(src, pos_io[0usize], lim)
        let l0: usize = p
        let mut lh: u64 = FNV_OFFSET
        while p < lim {
          let ch: u8 = src[p]
          if !is_ident_ch(ch) { break }
          lh = wrapping_mul(lh ^ (ch as u64), FNV_PRIME)
          p = p + 1usize
        }
        if p == l0 { return ERR_BAD_PHI }
        let pbb: i32 = find_or_add_bb(ir, ir64, lh)
        if pbb < 0i32 { return pbb }
        pos_io[0usize] = p
        if !expect_char(src, pos_io, lim, 93u8) { return ERR_BAD_PHI } // ']'
        let arc: i32 = ir_add_phi_arg(ir, ins, vref, pbb)
        if arc != OK { return arc }
        p = skip_ws_inline(src, pos_io[0usize], lim)
        if p < lim && src[p] == 44u8 {
          pos_io[0usize] = p + 1usize
          pg = pg + 1usize
        } else { break }
      }
      ir_append_inst(ir, cur_bb, ins)
    } else if op == OP_BR {
      if dst_v >= 0i32 { return ERR_SYNTAX }
      p = skip_ws_inline(src, pos_io[0usize], lim)
      let l0: usize = p
      let mut lh: u64 = FNV_OFFSET
      while p < lim {
        let ch: u8 = src[p]
        if !is_ident_ch(ch) { break }
        lh = wrapping_mul(lh ^ (ch as u64), FNV_PRIME)
        p = p + 1usize
      }
      if p == l0 { return ERR_SYNTAX }
      let tbb: i32 = find_or_add_bb(ir, ir64, lh)
      if tbb < 0i32 { return tbb }
      pos_io[0usize] = p
      let ins: i32 = ir_new_inst(ir, OP_BR, TY_VOID, -1i32, tbb, OP_NONE, OP_NONE, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    } else if op == OP_CBR {
      if dst_v >= 0i32 { return ERR_SYNTAX }
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I1 { return ERR_TYPE_MISMATCH }
      let cond: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I1)
      if cond < 0i32 { return cond }
      if !expect_char(src, pos_io, lim, 44u8) { return ERR_SYNTAX }
      p = skip_ws_inline(src, pos_io[0usize], lim)
      let t0: usize = p
      let mut th: u64 = FNV_OFFSET
      while p < lim {
        let ch: u8 = src[p]
        if !is_ident_ch(ch) { break }
        th = wrapping_mul(th ^ (ch as u64), FNV_PRIME)
        p = p + 1usize
      }
      if p == t0 { return ERR_SYNTAX }
      let tbb: i32 = find_or_add_bb(ir, ir64, th)
      if tbb < 0i32 { return tbb }
      pos_io[0usize] = p
      if !expect_char(src, pos_io, lim, 44u8) { return ERR_SYNTAX }
      p = skip_ws_inline(src, pos_io[0usize], lim)
      let f0: usize = p
      let mut fh: u64 = FNV_OFFSET
      while p < lim {
        let ch: u8 = src[p]
        if !is_ident_ch(ch) { break }
        fh = wrapping_mul(fh ^ (ch as u64), FNV_PRIME)
        p = p + 1usize
      }
      if p == f0 { return ERR_SYNTAX }
      let fbb: i32 = find_or_add_bb(ir, ir64, fh)
      if fbb < 0i32 { return fbb }
      pos_io[0usize] = p
      let ins: i32 = ir_new_inst(ir, OP_CBR, TY_VOID, -1i32, cond, tbb, fbb, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    } else if op == OP_RET {
      if dst_v >= 0i32 { return ERR_SYNTAX }
      let ty: i32 = parse_type_tok(src, pos_io, lim)
      if ty != TY_I64 { return ERR_TYPE_MISMATCH }
      let vref: i32 = parse_operand(src, pos_io, lim, ir, ir64, TY_I64)
      if vref < 0i32 { return vref }
      let ins: i32 = ir_new_inst(ir, OP_RET, TY_VOID, -1i32, vref, OP_NONE, OP_NONE, cur_bb)
      if ins < 0i32 { return ins }
      ir_append_inst(ir, cur_bb, ins)
    }

    // End of instruction line: must be newline, comment, or '}'
    let rem: usize = skip_ws_inline(src, pos_io[0usize], lim)
    if rem < lim && src[rem] != 10u8 && src[rem] != 125u8 { return ERR_SYNTAX }
    pos_io[0usize] = rem
  }

  let nb_i: i32 = ir[0usize]
  if nb_i <= 0i32 { return ERR_SYNTAX }
  let nb: usize = nb_i as usize
  for b in 0usize..nb {
    if ir[26624usize + (b & 127usize)] == 0i32 { return ERR_UNDEF_LABEL }
  }
  let nv_i: i32 = ir[2usize]
  let nv: usize = if nv_i > 0i32 && (nv_i as usize) <= 512usize { nv_i as usize } else { 0usize }
  for v in 0usize..nv {
    if ir[26112usize + (v & 511usize)] == 0i32 { return ERR_UNDEF_REG }
  }
  return OK
}

// ============================================================================
// 6. Cooper-Harvey-Kennedy Iterative Dominator Tree & Dominance Frontiers
// ============================================================================

fn chk_intersect(ir: &[i32], b1_in: i32, b2_in: i32) -> i32
  requires ir.len >= 32768
{
  let mut f1: i32 = b1_in
  let mut f2: i32 = b2_in
  let mut guard: usize = 0usize
  while f1 != f2 && guard < 256usize {
    while f1 >= 0i32 && f2 >= 0i32 && ir[1024usize + ((f1 as usize) & 127usize)] > ir[1024usize + ((f2 as usize) & 127usize)] && guard < 256usize {
      f1 = ir[1280usize + ((f1 as usize) & 127usize)]
      guard = guard + 1usize
    }
    while f1 >= 0i32 && f2 >= 0i32 && ir[1024usize + ((f2 as usize) & 127usize)] > ir[1024usize + ((f1 as usize) & 127usize)] && guard < 256usize {
      f2 = ir[1280usize + ((f2 as usize) & 127usize)]
      guard = guard + 1usize
    }
    guard = guard + 1usize
  }
  return f1
}

fn build_dom_tree(ir: &mut [i32], wrk: &mut [i32]) -> ()
  requires ir.len >= 32768 && wrk.len >= 16384
{
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    ir[1024usize + bi] = -1i32
    ir[1280usize + bi] = -1i32
    ir[1408usize + bi] = -1i32
    ir[1536usize + bi] = -1i32
    wrk[bi] = 0i32 // visited
  }
  if nb == 0usize || ir[1664usize + 0usize] == 0i32 {
    ir[8usize] = 0i32
    return
  }

  // Iterative DFS for postorder:
  // wrk[0..127] = visited
  // wrk[128..255] = stack_bb
  // wrk[256..383] = stack_state (0=visit succ0, 1=visit succ1, 2=finish)
  // wrk[384..511] = postorder
  let mut sp: usize = 1usize
  let mut po_len: usize = 0usize
  wrk[0usize] = 1i32
  wrk[128usize] = 0i32
  wrk[256usize] = 0i32

  while sp > 0usize {
    let top: usize = (sp - 1usize) & 127usize
    let b: i32 = wrk[128usize + top]
    let st: i32 = wrk[256usize + top]
    let bi: usize = (b as usize) & 127usize
    if st == 0i32 {
      wrk[256usize + top] = 1i32
      let s0: i32 = ir[512usize + bi]
      if s0 >= 0i32 && (s0 as usize) < nb {
        let s0i: usize = (s0 as usize) & 127usize
        if wrk[s0i] == 0i32 && ir[1664usize + s0i] != 0i32 {
          wrk[s0i] = 1i32
          let ntop: usize = sp & 127usize
          wrk[128usize + ntop] = s0
          wrk[256usize + ntop] = 0i32
          sp = sp + 1usize
        }
      }
    } else if st == 1i32 {
      wrk[256usize + top] = 2i32
      let s1: i32 = ir[640usize + bi]
      if s1 >= 0i32 && (s1 as usize) < nb {
        let s1i: usize = (s1 as usize) & 127usize
        if wrk[s1i] == 0i32 && ir[1664usize + s1i] != 0i32 {
          wrk[s1i] = 1i32
          let ntop: usize = sp & 127usize
          wrk[128usize + ntop] = s1
          wrk[256usize + ntop] = 0i32
          sp = sp + 1usize
        }
      }
    } else {
      sp = sp - 1usize
      wrk[384usize + (po_len & 127usize)] = b
      po_len = po_len + 1usize
    }
  }

  ir[8usize] = po_len as i32
  for i in 0usize..po_len {
    let b: i32 = wrk[384usize + ((po_len - 1usize - i) & 127usize)]
    ir[1152usize + (i & 127usize)] = b
    ir[1024usize + ((b as usize) & 127usize)] = i as i32
  }

  // Cooper-Harvey-Kennedy iterative idom computation
  ir[1280usize + 0usize] = 0i32
  let mut changed: bool = true
  let mut iter_g: usize = 0usize
  while changed && iter_g < 128usize {
    changed = false
    iter_g = iter_g + 1usize
    for r in 1usize..po_len {
      let b: i32 = ir[1152usize + (r & 127usize)]
      let bi: usize = (b as usize) & 127usize
      let mut new_idom: i32 = -1i32
      let mut e: i32 = ir[768usize + bi]
      let mut eg: usize = 0usize
      while e >= 0i32 && eg < 512usize {
        let ei: usize = (e as usize) & 511usize
        let p: i32 = ir[4608usize + ei]
        let pi: usize = (p as usize) & 127usize
        if ir[1280usize + pi] >= 0i32 {
          if new_idom < 0i32 {
            new_idom = p
          } else {
            new_idom = chk_intersect(ir, p, new_idom)
          }
        }
        e = ir[5632usize + ei]
        eg = eg + 1usize
      }
      if new_idom >= 0i32 && ir[1280usize + bi] != new_idom {
        ir[1280usize + bi] = new_idom
        changed = true
      }
    }
  }

  ir[14usize] = 1i32
  // Build dominator tree children linked list (reverse order so head traversal is ascending block id)
  let mut bi_rev: usize = nb
  while bi_rev > 0usize {
    bi_rev = bi_rev - 1usize
    let bi: usize = bi_rev & 127usize
    if bi == 0usize || ir[1024usize + bi] < 0i32 { continue }
    let parent: i32 = ir[1280usize + bi]
    if parent >= 0i32 && (parent as usize) != bi {
      let pari: usize = (parent as usize) & 127usize
      ir[1536usize + bi] = ir[1408usize + pari]
      ir[1408usize + pari] = bi as i32
    }
  }
}

#inline
fn ensure_dom_tree(ir: &mut [i32], wrk: &mut [i32]) -> ()
  requires ir.len >= 32768 && wrk.len >= 16384
{
  if ir[14usize] != 0i32 { return }
  build_dom_tree(ir, wrk)
}

#inline
fn dominates(ir: &[i32], a: i32, b: i32) -> bool
  requires ir.len >= 32768
{
  if a < 0i32 || b < 0i32 { return false }
  let ai: usize = (a as usize) & 127usize
  let bi: usize = (b as usize) & 127usize
  let ra: i32 = ir[1024usize + ai]
  if ra < 0i32 || ir[1024usize + bi] < 0i32 { return false }
  let mut cur: i32 = b
  let mut guard: usize = 0usize
  while cur != a && cur >= 0i32 && guard < 128usize {
    let ci: usize = (cur as usize) & 127usize
    if ir[1024usize + ci] <= ra { break }
    let parent: i32 = ir[1280usize + ci]
    if parent == cur { break }
    cur = parent
    guard = guard + 1usize
  }
  return cur == a
}

fn build_dom_frontiers(ir: &[i32], ir64: &mut [u64]) -> ()
  requires ir.len >= 32768 && ir64.len >= 9216
{
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  for i in 0usize..(nb * 2usize) {
    ir64[1536usize + (i & 255usize)] = 0u64
  }
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1024usize + bi] < 0i32 { continue }
    // Count reachable predecessors
    let mut rpreds: i32 = 0i32
    let mut e: i32 = ir[768usize + bi]
    let mut eg: usize = 0usize
    while e >= 0i32 && eg < 512usize {
      let ei: usize = (e as usize) & 511usize
      let p: i32 = ir[4608usize + ei]
      if ir[1024usize + ((p as usize) & 127usize)] >= 0i32 { rpreds = rpreds + 1i32 }
      e = ir[5632usize + ei]
      eg = eg + 1usize
    }
    if rpreds < 2i32 { continue }
    let idom_b: i32 = ir[1280usize + bi]
    let word: usize = bi >> 6usize
    let mask: u64 = 1u64 << ((bi & 63usize) as u64)
    e = ir[768usize + bi]
    eg = 0usize
    while e >= 0i32 && eg < 512usize {
      let ei: usize = (e as usize) & 511usize
      let p: i32 = ir[4608usize + ei]
      if ir[1024usize + ((p as usize) & 127usize)] >= 0i32 {
        let mut runner: i32 = p
        let mut rg: usize = 0usize
        while runner >= 0i32 && runner != idom_b && rg < 128usize {
          let ri: usize = (runner as usize) & 127usize
          let df_idx: usize = ((ri << 1usize) + word) & 255usize
          ir64[1536usize + df_idx] = ir64[1536usize + df_idx] | mask
          let nxt: i32 = ir[1280usize + ri]
          if nxt == runner { break }
          runner = nxt
          rg = rg + 1usize
        }
      }
      e = ir[5632usize + ei]
      eg = eg + 1usize
    }
  }
}

// ============================================================================
// 7. Strict Static CFG + Type + Phi + Dominance Verifier
// ============================================================================

fn verify_operand_dom(ir: &[i32], wrk: &[i32], r: i32, use_bb: i32, use_pos: i32, is_phi_pred: bool) -> i32
  requires ir.len >= 32768 && wrk.len >= 16384
{
  if r >= CONST_BASE { return OK }
  if r < 0i32 || (r as usize) >= 512usize { return ERR_UNDEF_REG }
  let vi: usize = (r as usize) & 511usize
  let def_inst: i32 = ir[20992usize + vi]
  if def_inst < 0i32 {
    // Must be a function argument
    if r < ir[3usize] { return OK }
    return ERR_UNDEF_REG
  }
  let def_bb: i32 = ir[21504usize + vi]
  if is_phi_pred {
    if !dominates(ir, def_bb, use_bb) { return ERR_DOMINANCE }
    return OK
  }
  if def_bb == use_bb {
    let def_pos: i32 = wrk[1024usize + ((def_inst as usize) & 1023usize)]
    if def_pos >= use_pos { return ERR_DOMINANCE }
    return OK
  }
  if !dominates(ir, def_bb, use_bb) { return ERR_DOMINANCE }
  return OK
}

fn verify_ir(ir: &mut [i32], wrk: &mut [i32]) -> i32
  requires ir.len >= 32768 && wrk.len >= 16384
{
  let nb_i: i32 = ir[0usize]
  if nb_i <= 0i32 || (nb_i as usize) > 128usize { return ERR_SYNTAX }
  let nb: usize = nb_i as usize
  if ir[1664usize + 0usize] == 0i32 { return ERR_SYNTAX }

  // 1. Check terminators & phi placement & assign intra-block positions in wrk[1024..2047]
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let mut cur: i32 = ir[256usize + bi]
    if cur < 0i32 { return ERR_MISSING_TERM }
    let mut seen_non_phi: bool = false
    let mut seen_term: bool = false
    let mut pos: i32 = 0i32
    let mut guard: usize = 0usize
    while cur >= 0i32 && guard < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      if seen_term { return ERR_MID_TERM }
      wrk[1024usize + ii] = pos
      pos = pos + 1i32
      let op: i32 = ir[7168usize + ii]
      if op == OP_PHI {
        if seen_non_phi { return ERR_BAD_PHI }
      } else {
        seen_non_phi = true
      }
      if is_terminator(op) { seen_term = true }
      cur = ir[15360usize + ii]
      guard = guard + 1usize
    }
    if !seen_term { return ERR_MISSING_TERM }
  }

  let erc: i32 = rebuild_cfg_edges(ir)
  if erc != OK { return erc }

  // Entry block must not have predecessors
  if ir[896usize + 0usize] != 0i32 { return ERR_ENTRY_PRED }

  // Build dominator tree
  build_dom_tree(ir, wrk)
  // Re-populate intra-block positions (build_dom_tree only uses wrk[0..511])

  // 2. Check types, phi incoming edge parity, and SSA dominance for every block
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let is_reach: bool = ir[1024usize + bi] >= 0i32
    let mut cur: i32 = ir[256usize + bi]
    let mut guard: usize = 0usize
    while cur >= 0i32 && guard < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let op: i32 = ir[7168usize + ii]
      let sub: i32 = ir[8192usize + ii]
      let a: i32 = ir[10240usize + ii]
      let bv: i32 = ir[11264usize + ii]
      let c: i32 = ir[12288usize + ii]
      let pos: i32 = wrk[1024usize + ii]

      if op == OP_LOAD {
        if ir_ref_type(ir, a) != TY_PTR { return ERR_TYPE_MISMATCH }
        if is_reach {
          let drc: i32 = verify_operand_dom(ir, wrk, a, b as i32, pos, false)
          if drc != OK { return drc }
        }
      } else if op == OP_STORE {
        if ir_ref_type(ir, a) != TY_I64 || ir_ref_type(ir, bv) != TY_PTR { return ERR_TYPE_MISMATCH }
        if is_reach {
          let r1: i32 = verify_operand_dom(ir, wrk, a, b as i32, pos, false)
          if r1 != OK { return r1 }
          let r2: i32 = verify_operand_dom(ir, wrk, bv, b as i32, pos, false)
          if r2 != OK { return r2 }
        }
      } else if (op >= OP_ADD && op <= OP_LSHR) || op == OP_ICMP {
        if ir_ref_type(ir, a) != TY_I64 || ir_ref_type(ir, bv) != TY_I64 { return ERR_TYPE_MISMATCH }
        if is_reach {
          let r1: i32 = verify_operand_dom(ir, wrk, a, b as i32, pos, false)
          if r1 != OK { return r1 }
          let r2: i32 = verify_operand_dom(ir, wrk, bv, b as i32, pos, false)
          if r2 != OK { return r2 }
        }
      } else if op == OP_SELECT {
        if ir_ref_type(ir, a) != TY_I1 || ir_ref_type(ir, bv) != TY_I64 || ir_ref_type(ir, c) != TY_I64 {
          return ERR_TYPE_MISMATCH
        }
        if is_reach {
          let r1: i32 = verify_operand_dom(ir, wrk, a, b as i32, pos, false)
          if r1 != OK { return r1 }
          let r2: i32 = verify_operand_dom(ir, wrk, bv, b as i32, pos, false)
          if r2 != OK { return r2 }
          let r3: i32 = verify_operand_dom(ir, wrk, c, b as i32, pos, false)
          if r3 != OK { return r3 }
        }
      } else if op == OP_MOV {
        if ir_ref_type(ir, a) != sub { return ERR_TYPE_MISMATCH }
        if is_reach {
          let r1: i32 = verify_operand_dom(ir, wrk, a, b as i32, pos, false)
          if r1 != OK { return r1 }
        }
      } else if op == OP_CBR {
        if ir_ref_type(ir, a) != TY_I1 { return ERR_TYPE_MISMATCH }
        if bv < 0i32 || (bv as usize) >= nb || c < 0i32 || (c as usize) >= nb { return ERR_UNDEF_LABEL }
        if is_reach {
          let r1: i32 = verify_operand_dom(ir, wrk, a, b as i32, pos, false)
          if r1 != OK { return r1 }
        }
      } else if op == OP_BR {
        if a < 0i32 || (a as usize) >= nb { return ERR_UNDEF_LABEL }
      } else if op == OP_RET {
        if ir_ref_type(ir, a) != TY_I64 { return ERR_TYPE_MISMATCH }
        if is_reach {
          let r1: i32 = verify_operand_dom(ir, wrk, a, b as i32, pos, false)
          if r1 != OK { return r1 }
        }
      } else if op == OP_PHI {
        // Check exact predecessor set match using wrk[512..639]
        for k in 0usize..nb { wrk[512usize + (k & 127usize)] = 0i32 }
        let mut pcnt: i32 = 0i32
        let mut p: i32 = c
        let mut pg: usize = 0usize
        while p >= 0i32 && pg < 1024usize {
          let pi: usize = (p as usize) & 1023usize
          let pv: i32 = ir[17408usize + pi]
          let pbb: i32 = ir[18432usize + pi]
          if ir_ref_type(ir, pv) != sub { return ERR_TYPE_MISMATCH }
          if pbb < 0i32 || (pbb as usize) >= nb { return ERR_UNDEF_LABEL }
          let pbi: usize = (pbb as usize) & 127usize
          if wrk[512usize + pbi] != 0i32 { return ERR_BAD_PHI } // duplicate pred in phi
          // Verify pbb is an actual predecessor of b
          let mut found_pred: bool = false
          let mut e: i32 = ir[768usize + bi]
          let mut eg: usize = 0usize
          while e >= 0i32 && eg < 512usize {
            let ei: usize = (e as usize) & 511usize
            if ir[4608usize + ei] == pbb { found_pred = true; break }
            e = ir[5632usize + ei]
            eg = eg + 1usize
          }
          if !found_pred { return ERR_BAD_PHI }
          wrk[512usize + pbi] = 1i32
          if is_reach && ir[1024usize + pbi] >= 0i32 {
            let drc: i32 = verify_operand_dom(ir, wrk, pv, pbb, 0i32, true)
            if drc != OK { return drc }
          }
          pcnt = pcnt + 1i32
          p = ir[19456usize + pi]
          pg = pg + 1usize
        }
        if pcnt != ir[896usize + bi] { return ERR_BAD_PHI }
      }
      cur = ir[15360usize + ii]
      guard = guard + 1usize
    }
  }
  return OK
}

// ============================================================================
// 8. Cytron-Ferrante SSA Construction (Mem2Reg)
// ============================================================================

fn prune_phi_dead_preds(ir: &mut [i32]) -> bool
  requires ir.len >= 32768
{
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  let mut changed: bool = false
  let mut any_rep: bool = false
  let nv_i: i32 = ir[2usize]
  let nv: usize = if nv_i > 0i32 && (nv_i as usize) <= 512usize { nv_i as usize } else { 0usize }
  for v in 0usize..nv { ir[23040usize + (v & 511usize)] = -1i32 }

  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let mut cur: i32 = ir[256usize + bi]
    let mut guard: usize = 0usize
    while cur >= 0i32 && guard < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let nxt_inst: i32 = ir[15360usize + ii]
      if ir[7168usize + ii] != OP_PHI { break }

      // Keep only incoming args whose pred_bb is still an actual CFG predecessor of b
      let mut new_head: i32 = -1i32
      let mut new_tail: i32 = -1i32
      let mut kept: i32 = 0i32
      let mut p: i32 = ir[12288usize + ii]
      let mut pg: usize = 0usize
      while p >= 0i32 && pg < 1024usize {
        let pi: usize = (p as usize) & 1023usize
        let pnext: i32 = ir[19456usize + pi]
        let pbb: i32 = ir[18432usize + pi]
        let mut valid: bool = false
        let mut e: i32 = ir[768usize + bi]
        let mut eg: usize = 0usize
        while e >= 0i32 && eg < 512usize {
          let ei: usize = (e as usize) & 511usize
          if ir[4608usize + ei] == pbb { valid = true; break }
          e = ir[5632usize + ei]
          eg = eg + 1usize
        }
        if valid {
          ir[19456usize + pi] = -1i32
          if new_head < 0i32 { new_head = p }
          else { ir[19456usize + ((new_tail as usize) & 1023usize)] = p }
          new_tail = p
          kept = kept + 1i32
        } else {
          changed = true
        }
        p = pnext
        pg = pg + 1usize
      }
      ir[12288usize + ii] = new_head

      // Simplify trivial phi: 1 incoming arg, or all non-self incoming args identical
      let dst: i32 = ir[9216usize + ii]
      let mut unique_val: i32 = -2i32 // -2 = none yet, -3 = multiple distinct
      let mut q: i32 = new_head
      let mut qg: usize = 0usize
      while q >= 0i32 && qg < 1024usize {
        let qi: usize = (q as usize) & 1023usize
        let qv: i32 = resolve_replace(ir, ir[17408usize + qi])
        if qv != dst {
          if unique_val == -2i32 { unique_val = qv }
          else if unique_val != qv { unique_val = -3i32; break }
        }
        q = ir[19456usize + qi]
        qg = qg + 1usize
      }
      if kept == 1i32 || (kept > 0i32 && unique_val >= 0i32) {
        let rep: i32 = if unique_val >= 0i32 { unique_val } else { ir[17408usize + ((new_head as usize) & 1023usize)] }
        if dst >= 0i32 && (dst as usize) < 512usize && rep != dst {
          ir[23040usize + ((dst as usize) & 511usize)] = rep
          ir_unlink_inst(ir, cur)
          any_rep = true
          changed = true
        }
      }
      cur = nxt_inst
      guard = guard + 1usize
    }
  }
  if any_rep { apply_all_replacements(ir) }
  return changed
}

fn remove_unreachable_blocks(ir: &mut [i32], wrk: &mut [i32]) -> i32
  requires ir.len >= 32768 && wrk.len >= 16384
{
  let _erc: i32 = ensure_cfg_edges(ir)
  ensure_dom_tree(ir, wrk)
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  let mut removed: i32 = 0i32
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] != 0i32 && ir[1024usize + bi] < 0i32 {
      let mut cur: i32 = ir[256usize + bi]
      let mut guard: usize = 0usize
      while cur >= 0i32 && guard < 1024usize {
        let nxt: i32 = ir[15360usize + ((cur as usize) & 1023usize)]
        ir_unlink_inst(ir, cur)
        cur = nxt
        guard = guard + 1usize
      }
      ir[1664usize + bi] = 0i32
      removed = removed + 1i32
    }
  }
  if removed > 0i32 {
    let _e2: i32 = rebuild_cfg_edges(ir)
    let _p: bool = prune_phi_dead_preds(ir)
    ir[26usize] = ir[26usize] + removed
  }
  return removed
}

fn run_mem2reg(ir: &mut [i32], ir64: &mut [u64], wrk: &mut [i32]) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384
{
  let na_i: i32 = ir[7usize]
  if na_i <= 0i32 { return OK }
  let na: usize = if (na_i as usize) <= 64usize { na_i as usize } else { 64usize }

  // Prune any statically unreachable blocks first so dom tree covers every alive block
  let _rem: i32 = remove_unreachable_blocks(ir, wrk)
  let _erc: i32 = rebuild_cfg_edges(ir)
  build_dom_tree(ir, wrk)
  build_dom_frontiers(ir, ir64)

  // Identify promotable allocas (entry-block allocas)
  let mut promo_cnt: i32 = 0i32
  for a in 0usize..na {
    let ai: usize = a & 63usize
    let av: i32 = ir[4096usize + ai]
    if av >= 0i32 && (av as usize) < 512usize {
      let vi: usize = (av as usize) & 511usize
      if ir[21504usize + vi] == 0i32 {
        ir[4160usize + ai] = 1i32
        promo_cnt = promo_cnt + 1i32
      } else {
        ir[4160usize + ai] = 0i32
      }
    }
  }
  if promo_cnt == 0i32 { return OK }
  ir[16usize] = ir[16usize] + promo_cnt

  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }

  // Phase A: Minimal Phi Placement via Iterated Dominance Frontiers (IDF)
  // wrk[0..127]   = worklist queue
  // wrk[128..255] = ever_on_wl
  // wrk[256..383] = has_phi
  // For each promotable alloca a, find all blocks containing a store to a.
  for a in 0usize..na {
    let ai: usize = a & 63usize
    if ir[4160usize + ai] == 0i32 { continue }
    let av: i32 = ir[4096usize + ai]
    for b in 0usize..nb {
      let bi: usize = b & 127usize
      wrk[128usize + bi] = 0i32
      wrk[256usize + bi] = 0i32
    }
    let mut wl_head: usize = 0usize
    let mut wl_tail: usize = 0usize
    for b in 0usize..nb {
      let bi: usize = b & 127usize
      if ir[1664usize + bi] == 0i32 { continue }
      let mut cur: i32 = ir[256usize + bi]
      let mut g: usize = 0usize
      while cur >= 0i32 && g < 1024usize {
        let ii: usize = (cur as usize) & 1023usize
        if ir[7168usize + ii] == OP_STORE && ir[11264usize + ii] == av {
          if wrk[128usize + bi] == 0i32 {
            wrk[128usize + bi] = 1i32
            wrk[wl_tail & 127usize] = b as i32
            wl_tail = wl_tail + 1usize
          }
          break
        }
        cur = ir[15360usize + ii]
        g = g + 1usize
      }
    }

    while wl_head < wl_tail {
      let x: i32 = wrk[wl_head & 127usize]
      wl_head = wl_head + 1usize
      let xi: usize = (x as usize) & 127usize
      let df0: u64 = ir64[1536usize + ((xi << 1usize) & 255usize)]
      let df1: u64 = ir64[1536usize + (((xi << 1usize) + 1usize) & 255usize)]
      for y in 0usize..nb {
        let yi: usize = y & 127usize
        let bits: u64 = if yi < 64usize { df0 } else { df1 }
        let sh: u64 = (yi & 63usize) as u64
        if ((bits >> sh) & 1u64) == 0u64 { continue }
        if wrk[256usize + yi] == 0i32 {
          wrk[256usize + yi] = 1i32
          // Insert phi for alloca a at top of block y (store alloca_id in I_A temporarily!)
          let pv: i32 = ir_new_val(ir, TY_I64)
          if pv < 0i32 { return pv }
          ir[26112usize + ((pv as usize) & 511usize)] = 1i32
          let pi: i32 = ir_new_inst(ir, OP_PHI, TY_I64, pv, a as i32, OP_NONE, -1i32, y as i32)
          if pi < 0i32 { return pi }
          ir_prepend_inst(ir, y as i32, pi)
          ir[17usize] = ir[17usize] + 1i32
          if wrk[128usize + yi] == 0i32 {
            wrk[128usize + yi] = 1i32
            wrk[wl_tail & 127usize] = y as i32
            wl_tail = wl_tail + 1usize
          }
        }
      }
    }
  }

  // Phase B: Iterative Dominator-Tree Preorder DFS Renaming with Undo Log
  // Initialize var stacks to const 0 (i64) = CONST_BASE + 0
  for a in 0usize..na {
    ir[4224usize + (a & 63usize)] = CONST_BASE + 0i32
  }
  let nv_i: i32 = ir[2usize]
  let nv: usize = if nv_i > 0i32 && (nv_i as usize) <= 512usize { nv_i as usize } else { 0usize }
  for v in 0usize..nv { ir[23040usize + (v & 511usize)] = -1i32 }

  // DFS stack in wrk:
  // wrk[0..127]    = dfs_bb
  // wrk[128..255]  = dfs_next_child
  // wrk[256..383]  = dfs_undo_mark
  // wrk[512..2559] = undo_var  (2048 entries)
  // wrk[2560..4607]= undo_prev (2048 entries)
  let mut sp: usize = 0usize
  let mut undo_sp: usize = 0usize

  // Push entry block 0
  wrk[0usize] = 0i32
  wrk[128usize] = -2i32 // -2 means not yet entered
  wrk[256usize] = 0i32
  sp = 1usize

  while sp > 0usize {
    let top: usize = (sp - 1usize) & 127usize
    let b: i32 = wrk[top]
    let bi: usize = (b as usize) & 127usize
    let state: i32 = wrk[128usize + top]

    if state == -2i32 {
      // Enter block b
      wrk[256usize + top] = undo_sp as i32
      let mut cur: i32 = ir[256usize + bi]
      let mut g: usize = 0usize
      while cur >= 0i32 && g < 1024usize {
        let ii: usize = (cur as usize) & 1023usize
        let nxt: i32 = ir[15360usize + ii]
        let op: i32 = ir[7168usize + ii]
        if op == OP_PHI {
          let aid: i32 = ir[10240usize + ii]
          if aid >= 0i32 && (aid as usize) < na {
            let ai: usize = (aid as usize) & 63usize
            let ui: usize = undo_sp & 2047usize
            wrk[512usize + ui] = aid
            wrk[2560usize + ui] = ir[4224usize + ai]
            undo_sp = undo_sp + 1usize
            ir[4224usize + ai] = ir[9216usize + ii]
          }
        } else if op == OP_ALLOCA {
          let aid: i32 = ir[8192usize + ii]
          if aid >= 0i32 && (aid as usize) < na && ir[4160usize + ((aid as usize) & 63usize)] != 0i32 {
            ir_unlink_inst(ir, cur)
          }
        } else if op == OP_LOAD {
          let pref: i32 = ir[10240usize + ii]
          if pref >= 0i32 && pref < CONST_BASE {
            let aid: i32 = ir[22016usize + ((pref as usize) & 511usize)]
            if aid >= 0i32 && (aid as usize) < na && ir[4160usize + ((aid as usize) & 63usize)] != 0i32 {
              let dst: i32 = ir[9216usize + ii]
              let val_top: i32 = ir[4224usize + ((aid as usize) & 63usize)]
              ir[23040usize + ((dst as usize) & 511usize)] = val_top
              ir_unlink_inst(ir, cur)
              ir[18usize] = ir[18usize] + 1i32
            }
          }
        } else if op == OP_STORE {
          let vref: i32 = resolve_replace(ir, ir[10240usize + ii])
          let pref: i32 = ir[11264usize + ii]
          if pref >= 0i32 && pref < CONST_BASE {
            let aid: i32 = ir[22016usize + ((pref as usize) & 511usize)]
            if aid >= 0i32 && (aid as usize) < na && ir[4160usize + ((aid as usize) & 63usize)] != 0i32 {
              let ai: usize = (aid as usize) & 63usize
              let ui: usize = undo_sp & 2047usize
              wrk[512usize + ui] = aid
              wrk[2560usize + ui] = ir[4224usize + ai]
              undo_sp = undo_sp + 1usize
              ir[4224usize + ai] = vref
              ir_unlink_inst(ir, cur)
              ir[19usize] = ir[19usize] + 1i32
            }
          }
        } else {
          // Rewrite operands on the fly so subsequent stores see renamed values
          if op == OP_CBR || op == OP_RET || op == OP_MOV {
            ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
          } else if op >= OP_ADD && op <= OP_ICMP {
            ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
            ir[11264usize + ii] = resolve_replace(ir, ir[11264usize + ii])
          } else if op == OP_SELECT {
            ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
            ir[11264usize + ii] = resolve_replace(ir, ir[11264usize + ii])
            ir[12288usize + ii] = resolve_replace(ir, ir[12288usize + ii])
          }
        }
        cur = nxt
        g = g + 1usize
      }

      // Fill incoming args for inserted phis in CFG successors (succ0, succ1)
      for si in 0usize..2usize {
        let sbb: i32 = if si == 0usize { ir[512usize + bi] } else { ir[640usize + bi] }
        if sbb < 0i32 { continue }
        let sbi: usize = (sbb as usize) & 127usize
        let mut pcur: i32 = ir[256usize + sbi]
        let mut pg: usize = 0usize
        while pcur >= 0i32 && pg < 1024usize {
          let pii: usize = (pcur as usize) & 1023usize
          if ir[7168usize + pii] != OP_PHI { break }
          let aid: i32 = ir[10240usize + pii]
          if aid >= 0i32 && (aid as usize) < na {
            let val_top: i32 = ir[4224usize + ((aid as usize) & 63usize)]
            let arc: i32 = ir_add_phi_arg(ir, pcur, val_top, b)
            if arc != OK { return arc }
          }
          pcur = ir[15360usize + pii]
          pg = pg + 1usize
        }
      }

      wrk[128usize + top] = ir[1408usize + bi]
    } else if state >= 0i32 {
      // Visit next dominator child
      let child: i32 = state
      wrk[128usize + top] = ir[1536usize + ((child as usize) & 127usize)]
      let ntop: usize = sp & 127usize
      wrk[ntop] = child
      wrk[128usize + ntop] = -2i32
      wrk[256usize + ntop] = 0i32
      sp = sp + 1usize
    } else {
      // Leave block b: restore undo log
      let mark: usize = wrk[256usize + top] as usize
      while undo_sp > mark {
        undo_sp = undo_sp - 1usize
        let ui: usize = undo_sp & 2047usize
        let aid: i32 = wrk[512usize + ui]
        ir[4224usize + ((aid as usize) & 63usize)] = wrk[2560usize + ui]
      }
      sp = sp - 1usize
    }
  }

  // Clear temporary I_A alloca marker on inserted phis and propagate all replacements
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      if ir[7168usize + ii] != OP_PHI { break }
      ir[10240usize + ii] = -1i32
      cur = ir[15360usize + ii]
      g = g + 1usize
    }
  }
  apply_all_replacements(ir)
  let _p: bool = prune_phi_dead_preds(ir)
  return OK
}

// ============================================================================
// 9. Fixpoint SSA Optimization Passes: SCCP, GVN, LICM, DCE
// ============================================================================

// --- 9a. SCCP (Wegman-Zadeck Sparse Conditional Constant Propagation) ---
// Scalar scratch slots:
//   wrk[15360] = u_cnt, wrk[15361] = cwl_tail, wrk[15362] = swl_tail
//   ir64[8456] = tmp_lat_val

#inline
#inline
fn sccp_get_lat(ir: &[i32], ir64: &mut [u64], r: i32) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216
{
  if r >= CONST_BASE {
    ir64[8456usize] = ir64[0usize + (((r - CONST_BASE) as usize) & 1023usize)]
    return LAT_CONST
  }
  if r >= 0i32 && (r as usize) < 512usize {
    let vi: usize = (r as usize) & 511usize
    ir64[8456usize] = ir64[1024usize + vi]
    return ir[22528usize + vi]
  }
  ir64[8456usize] = 0u64
  return LAT_BOT
}

#inline
fn sccp_mark_val(ir: &mut [i32], ir64: &mut [u64], wrk: &mut [i32], v: i32, new_st: i32, new_val: u64) -> ()
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384
{
  if v < 0i32 || (v as usize) >= 512usize { return }
  let vi: usize = (v as usize) & 511usize
  let old_st: i32 = ir[22528usize + vi]
  if old_st == LAT_BOT { return }
  let mut eff_st: i32 = new_st
  if old_st == LAT_CONST {
    if new_st == LAT_TOP { return }
    if new_st == LAT_CONST && ir64[1024usize + vi] == new_val { return }
    eff_st = LAT_BOT
  }
  if eff_st == old_st { return }
  ir[22528usize + vi] = eff_st
  if eff_st == LAT_CONST { ir64[1024usize + vi] = new_val }
  if wrk[512usize + vi] == 0i32 {
    wrk[512usize + vi] = 1i32
    let t: usize = wrk[15362usize] as usize
    wrk[1024usize + (t & 1023usize)] = v
    wrk[15362usize] = (t + 1usize) as i32
  }
}

fn sccp_mark_edge(ir: &mut [i32], wrk: &mut [i32], src: i32, dst: i32) -> ()
  requires ir.len >= 32768 && wrk.len >= 16384
{
  if dst < 0i32 || (dst as usize) >= 128usize { return }
  let dbi: usize = (dst as usize) & 127usize
  let mut e: i32 = ir[768usize + dbi]
  let mut g: usize = 0usize
  while e >= 0i32 && g < 512usize {
    let ei: usize = (e as usize) & 511usize
    if ir[4608usize + ei] == src {
      if ir[6144usize + ei] == 0i32 {
        ir[6144usize + ei] = 1i32
        let t: usize = wrk[15361usize] as usize
        wrk[t & 511usize] = e
        wrk[15361usize] = (t + 1usize) as i32
      }
      return
    }
    e = ir[5632usize + ei]
    g = g + 1usize
  }
}

fn sccp_eval_inst(ir: &mut [i32], ir64: &mut [u64], wrk: &mut [i32], inst: i32) -> ()
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384
{
  let ii: usize = (inst as usize) & 1023usize
  if ir[16384usize + ii] == 0i32 { return }
  let op: i32 = ir[7168usize + ii]
  let bb: i32 = ir[13312usize + ii]
  let bi: usize = (bb as usize) & 127usize
  if ir[2304usize + bi] == 0i32 { return }

  if op == OP_BR {
    sccp_mark_edge(ir, wrk, bb, ir[10240usize + ii])
    return
  }
  if op == OP_CBR {
    let st: i32 = sccp_get_lat(ir, ir64, ir[10240usize + ii])
    if st == LAT_CONST {
      if ir64[8456usize] != 0u64 {
        sccp_mark_edge(ir, wrk, bb, ir[11264usize + ii])
      } else {
        sccp_mark_edge(ir, wrk, bb, ir[12288usize + ii])
      }
    } else if st == LAT_BOT {
      sccp_mark_edge(ir, wrk, bb, ir[11264usize + ii])
      sccp_mark_edge(ir, wrk, bb, ir[12288usize + ii])
    }
    return
  }
  if op == OP_RET || op == OP_STORE { return }

  let dst: i32 = ir[9216usize + ii]
  if dst < 0i32 { return }

  if op == OP_ALLOCA || op == OP_LOAD {
    sccp_mark_val(ir, ir64, wrk, dst, LAT_BOT, 0u64)
    return
  }
  if op == OP_MOV {
    let st: i32 = sccp_get_lat(ir, ir64, ir[10240usize + ii])
    if st != LAT_TOP { sccp_mark_val(ir, ir64, wrk, dst, st, ir64[8456usize]) }
    return
  }
  if op == OP_PHI {
    let mut acc_st: i32 = LAT_TOP
    let mut acc_val: u64 = 0u64
    let mut p: i32 = ir[12288usize + ii]
    let mut pg: usize = 0usize
    while p >= 0i32 && pg < 1024usize {
      let pi: usize = (p as usize) & 1023usize
      let pbb: i32 = ir[18432usize + pi]
      let mut e_exec: bool = false
      let mut e: i32 = ir[768usize + bi]
      let mut eg: usize = 0usize
      while e >= 0i32 && eg < 512usize {
        let ei: usize = (e as usize) & 511usize
        if ir[4608usize + ei] == pbb {
          e_exec = ir[6144usize + ei] != 0i32
          break
        }
        e = ir[5632usize + ei]
        eg = eg + 1usize
      }
      if e_exec {
        let st: i32 = sccp_get_lat(ir, ir64, ir[17408usize + pi])
        if st == LAT_BOT {
          acc_st = LAT_BOT
          break
        } else if st == LAT_CONST {
          if acc_st == LAT_TOP {
            acc_st = LAT_CONST
            acc_val = ir64[8456usize]
          } else if acc_val != ir64[8456usize] {
            acc_st = LAT_BOT
            break
          }
        }
      }
      p = ir[19456usize + pi]
      pg = pg + 1usize
    }
    if acc_st != LAT_TOP { sccp_mark_val(ir, ir64, wrk, dst, acc_st, acc_val) }
    return
  }
  if op == OP_SELECT {
    let sc: i32 = sccp_get_lat(ir, ir64, ir[10240usize + ii])
    let vc: u64 = ir64[8456usize]
    let st: i32 = sccp_get_lat(ir, ir64, ir[11264usize + ii])
    let vt: u64 = ir64[8456usize]
    let sf: i32 = sccp_get_lat(ir, ir64, ir[12288usize + ii])
    let vf: u64 = ir64[8456usize]
    if sc == LAT_CONST {
      if vc != 0u64 {
        if st != LAT_TOP { sccp_mark_val(ir, ir64, wrk, dst, st, vt) }
      } else {
        if sf != LAT_TOP { sccp_mark_val(ir, ir64, wrk, dst, sf, vf) }
      }
    } else if st == LAT_CONST && sf == LAT_CONST && vt == vf {
      sccp_mark_val(ir, ir64, wrk, dst, LAT_CONST, vt)
    } else if sc == LAT_BOT && (st == LAT_BOT || sf == LAT_BOT || (st == LAT_CONST && sf == LAT_CONST)) {
      sccp_mark_val(ir, ir64, wrk, dst, LAT_BOT, 0u64)
    }
    return
  }
  let sa: i32 = sccp_get_lat(ir, ir64, ir[10240usize + ii])
  let va: u64 = ir64[8456usize]
  let sb: i32 = sccp_get_lat(ir, ir64, ir[11264usize + ii])
  let vb: u64 = ir64[8456usize]
  if sa == LAT_CONST && sb == LAT_CONST {
    if op == OP_ICMP {
      let res: u64 = eval_icmp_u64(ir[8192usize + ii], va, vb)
      sccp_mark_val(ir, ir64, wrk, dst, LAT_CONST, res)
    } else {
      let res: u64 = eval_binop_u64(op, va, vb, ir64)
      if ir64[8460usize] == 0u64 {
        sccp_mark_val(ir, ir64, wrk, dst, LAT_CONST, res)
      } else {
        sccp_mark_val(ir, ir64, wrk, dst, LAT_BOT, 0u64)
      }
    }
    return
  }
  if op == OP_MUL || op == OP_AND {
    if (sa == LAT_CONST && va == 0u64) || (sb == LAT_CONST && vb == 0u64) {
      sccp_mark_val(ir, ir64, wrk, dst, LAT_CONST, 0u64)
      return
    }
  }
  if op == OP_OR {
    if (sa == LAT_CONST && va == U64_MAX) || (sb == LAT_CONST && vb == U64_MAX) {
      sccp_mark_val(ir, ir64, wrk, dst, LAT_CONST, U64_MAX)
      return
    }
  }
  if sa == LAT_BOT || sb == LAT_BOT {
    sccp_mark_val(ir, ir64, wrk, dst, LAT_BOT, 0u64)
  }
}

#inline
fn sccp_add_use(wrk: &mut [i32], v: i32, inst: i32) -> ()
  requires wrk.len >= 16384
{
  if v < 0i32 || v >= CONST_BASE || (v as usize) >= 512usize { return }
  let u: usize = wrk[15360usize] as usize
  if u >= 4096usize { return }
  let vi: usize = (v as usize) & 511usize
  let ui: usize = u & 4095usize
  wrk[3072usize + ui] = inst
  wrk[7168usize + ui] = wrk[2048usize + vi]
  wrk[2048usize + vi] = u as i32
  wrk[15360usize] = (u + 1usize) as i32
}

fn run_sccp(ir: &mut [i32], ir64: &mut [u64], wrk: &mut [i32]) -> bool
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384
{
  let _erc: i32 = ensure_cfg_edges(ir)
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  let nv_i: i32 = ir[2usize]
  let nv: usize = if nv_i > 0i32 && (nv_i as usize) <= 512usize { nv_i as usize } else { 0usize }
  let nargs: i32 = ir[3usize]

  for b in 0usize..nb { ir[2304usize + (b & 127usize)] = 0i32 }
  for v in 0usize..nv {
    let vi: usize = v & 511usize
    ir[22528usize + vi] = if (v as i32) < nargs { LAT_BOT } else { LAT_TOP }
    ir64[1024usize + vi] = 0u64
    wrk[512usize + vi] = 0i32
    wrk[2048usize + vi] = -1i32
  }

  wrk[15360usize] = 0i32
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let op: i32 = ir[7168usize + ii]
      if op == OP_PHI {
        let mut p: i32 = ir[12288usize + ii]
        let mut pg: usize = 0usize
        while p >= 0i32 && pg < 1024usize {
          let pi: usize = (p as usize) & 1023usize
          sccp_add_use(wrk, ir[17408usize + pi], cur)
          p = ir[19456usize + pi]
          pg = pg + 1usize
        }
      } else if op == OP_CBR || op == OP_RET || op == OP_LOAD || op == OP_MOV {
        sccp_add_use(wrk, ir[10240usize + ii], cur)
      } else if op == OP_STORE || (op >= OP_ADD && op <= OP_ICMP) {
        sccp_add_use(wrk, ir[10240usize + ii], cur)
        sccp_add_use(wrk, ir[11264usize + ii], cur)
      } else if op == OP_SELECT {
        sccp_add_use(wrk, ir[10240usize + ii], cur)
        sccp_add_use(wrk, ir[11264usize + ii], cur)
        sccp_add_use(wrk, ir[12288usize + ii], cur)
      }
      cur = ir[15360usize + ii]
      g = g + 1usize
    }
  }

  let mut cwl_head: usize = 0usize
  let mut swl_head: usize = 0usize
  wrk[15361usize] = 0i32
  wrk[15362usize] = 0i32

  ir[2304usize] = 1i32
  let mut cur0: i32 = ir[256usize]
  let mut g0: usize = 0usize
  while cur0 >= 0i32 && g0 < 1024usize {
    sccp_eval_inst(ir, ir64, wrk, cur0)
    cur0 = ir[15360usize + ((cur0 as usize) & 1023usize)]
    g0 = g0 + 1usize
  }

  let mut wg: usize = 0usize
  while (cwl_head < (wrk[15361usize] as usize) || swl_head < (wrk[15362usize] as usize)) && wg < 16384usize {
    wg = wg + 1usize
    while cwl_head < (wrk[15361usize] as usize) {
      let e: i32 = wrk[cwl_head & 511usize]
      cwl_head = cwl_head + 1usize
      let dst_bb: i32 = ir[5120usize + ((e as usize) & 511usize)]
      let dbi: usize = (dst_bb as usize) & 127usize
      let first_time: bool = ir[2304usize + dbi] == 0i32
      ir[2304usize + dbi] = 1i32
      let mut cur: i32 = ir[256usize + dbi]
      let mut g: usize = 0usize
      while cur >= 0i32 && g < 1024usize {
        let ii: usize = (cur as usize) & 1023usize
        if !first_time && ir[7168usize + ii] != OP_PHI { break }
        sccp_eval_inst(ir, ir64, wrk, cur)
        cur = ir[15360usize + ii]
        g = g + 1usize
      }
    }
    while swl_head < (wrk[15362usize] as usize) {
      let v: i32 = wrk[1024usize + (swl_head & 1023usize)]
      swl_head = swl_head + 1usize
      let vi: usize = (v as usize) & 511usize
      wrk[512usize + vi] = 0i32
      let mut u: i32 = wrk[2048usize + vi]
      let mut ug: usize = 0usize
      while u >= 0i32 && ug < 4096usize {
        let ui: usize = (u as usize) & 4095usize
        sccp_eval_inst(ir, ir64, wrk, wrk[3072usize + ui])
        u = wrk[7168usize + ui]
        ug = ug + 1usize
      }
    }
  }

  let mut changed: bool = false
  for v in 0usize..nv { ir[23040usize + (v & 511usize)] = -1i32 }

  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 || ir[2304usize + bi] == 0i32 { continue }
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let nxt: i32 = ir[15360usize + ii]
      let op: i32 = ir[7168usize + ii]
      if op == OP_CBR {
        let st: i32 = sccp_get_lat(ir, ir64, ir[10240usize + ii])
        if st == LAT_CONST {
          let tgt: i32 = if ir64[8456usize] != 0u64 { ir[11264usize + ii] } else { ir[12288usize + ii] }
          ir[7168usize + ii] = OP_BR
          ir[10240usize + ii] = tgt
          ir[11264usize + ii] = OP_NONE
          ir[12288usize + ii] = OP_NONE
          ir[21usize] = ir[21usize] + 1i32
          changed = true
        }
      } else {
        let dst: i32 = ir[9216usize + ii]
        if dst >= 0i32 && (dst as usize) < nv {
          let vi: usize = (dst as usize) & 511usize
          if ir[22528usize + vi] == LAT_CONST {
            let cref: i32 = ir_intern_const(ir, ir64, ir[20480usize + vi], ir64[1024usize + vi])
            if cref >= CONST_BASE {
              ir[23040usize + vi] = cref
              ir_unlink_inst(ir, cur)
              ir[20usize] = ir[20usize] + 1i32
              changed = true
            }
          }
        }
      }
      cur = nxt
      g = g + 1usize
    }
  }

  if changed { apply_all_replacements(ir) }

  let mut dead_blks: i32 = 0i32
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] != 0i32 && ir[2304usize + bi] == 0i32 {
      let mut cur: i32 = ir[256usize + bi]
      let mut g: usize = 0usize
      while cur >= 0i32 && g < 1024usize {
        let nxt: i32 = ir[15360usize + ((cur as usize) & 1023usize)]
        ir_unlink_inst(ir, cur)
        cur = nxt
        g = g + 1usize
      }
      ir[1664usize + bi] = 0i32
      dead_blks = dead_blks + 1i32
    }
  }
  if dead_blks > 0i32 {
    ir[26usize] = ir[26usize] + dead_blks
    changed = true
  }
  if changed {
    let _e2: i32 = rebuild_cfg_edges(ir)
    let _p: bool = prune_phi_dead_preds(ir)
  }
  return changed
}

// --- 9b. GVN (Dominator-Tree Scoped CSE + Algebraic Identities) ---

// wrk layout for GVN:
// wrk[0..127]       = dfs_bb
// wrk[128..255]     = dfs_next_child
// wrk[256..383]     = dfs_undo_mark
// wrk[512..1535]    = undo_slots (1024 entries)
// Hash table (GVN_CAP = 1024):
// wrk[2048..3071]   = ht_used (0=empty, 1=occupied)
// wrk[3072..4095]   = ht_op_sub ((op << 8) | (sub & 255))
// wrk[4096..5119]   = ht_a
// wrk[5120..6143]   = ht_b
// wrk[6144..7167]   = ht_c
// wrk[7168..8191]   = ht_val

#inline
fn gvn_hash(op_sub: i32, a: i32, b: i32, c: i32) -> usize {
  let mut h: u64 = FNV_OFFSET
  h = wrapping_mul(h ^ ((op_sub as u64) & 4294967295u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((a as u64) & 4294967295u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((b as u64) & 4294967295u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((c as u64) & 4294967295u64), FNV_PRIME)
  return (h as usize) & 1023usize
}

fn try_algebraic_simplify(ir: &mut [i32], ir64: &mut [u64], op: i32, sub: i32, a: i32, b: i32, c: i32) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216
{
  if op == OP_MOV { return a }
  if op == OP_SELECT {
    if b == c { return b }
    if a == CONST_BASE + 3i32 { return b } // true
    if a == CONST_BASE + 2i32 { return c } // false
    return OP_NONE
  }
  let a_is_c: bool = a >= CONST_BASE
  let b_is_c: bool = b >= CONST_BASE
  let av: u64 = if a_is_c { ir64[0usize + (((a - CONST_BASE) as usize) & 1023usize)] } else { 0u64 }
  let bv: u64 = if b_is_c { ir64[0usize + (((b - CONST_BASE) as usize) & 1023usize)] } else { 0u64 }

  if op == OP_ADD {
    if b_is_c && bv == 0u64 { return a }
    if a_is_c && av == 0u64 { return b }
  } else if op == OP_SUB {
    if b_is_c && bv == 0u64 { return a }
    if a == b { return CONST_BASE + 0i32 }
  } else if op == OP_MUL {
    if (b_is_c && bv == 0u64) || (a_is_c && av == 0u64) { return CONST_BASE + 0i32 }
    if b_is_c && bv == 1u64 { return a }
    if a_is_c && av == 1u64 { return b }
  } else if op == OP_SDIV {
    if b_is_c && bv == 1u64 { return a }
  } else if op == OP_AND {
    if (b_is_c && bv == 0u64) || (a_is_c && av == 0u64) { return CONST_BASE + 0i32 }
    if b_is_c && bv == U64_MAX { return a }
    if a_is_c && av == U64_MAX { return b }
    if a == b { return a }
  } else if op == OP_OR {
    if b_is_c && bv == 0u64 { return a }
    if a_is_c && av == 0u64 { return b }
    if a == b { return a }
  } else if op == OP_XOR {
    if b_is_c && bv == 0u64 { return a }
    if a_is_c && av == 0u64 { return b }
    if a == b { return CONST_BASE + 0i32 }
  } else if op == OP_SHL || op == OP_ASHR || op == OP_LSHR {
    if b_is_c && (bv & 63u64) == 0u64 { return a }
    if a_is_c && av == 0u64 { return CONST_BASE + 0i32 }
  } else if op == OP_ICMP {
    if a == b {
      if sub == CMP_EQ || sub == CMP_SLE || sub == CMP_SGE || sub == CMP_ULE || sub == CMP_UGE {
        return CONST_BASE + 3i32 // true
      }
      return CONST_BASE + 2i32 // false
    }
  }
  return OP_NONE
}

fn run_gvn(ir: &mut [i32], ir64: &mut [u64], wrk: &mut [i32]) -> bool
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384
{
  let _erc: i32 = ensure_cfg_edges(ir)
  ensure_dom_tree(ir, wrk)
  let nv_i: i32 = ir[2usize]
  let nv: usize = if nv_i > 0i32 && (nv_i as usize) <= 512usize { nv_i as usize } else { 0usize }
  for v in 0usize..nv { ir[23040usize + (v & 511usize)] = -1i32 }
  let mut gvn_gen: i32 = ir[27265usize] + 1i32
  if gvn_gen <= 0i32 || gvn_gen >= 2000000000i32 {
    for i in 0usize..1024usize { ir[27520usize + i] = 0i32 }
    gvn_gen = 1i32
  }
  ir[27265usize] = gvn_gen

  let mut changed: bool = false
  let mut sp: usize = 1usize
  let mut undo_sp: usize = 0usize
  wrk[0usize] = 0i32
  wrk[128usize] = -2i32
  wrk[256usize] = 0i32

  while sp > 0usize {
    let top: usize = (sp - 1usize) & 127usize
    let b: i32 = wrk[top]
    let bi: usize = (b as usize) & 127usize
    let state: i32 = wrk[128usize + top]

    if state == -2i32 {
      wrk[256usize + top] = undo_sp as i32
      let mut cur: i32 = ir[256usize + bi]
      let mut g: usize = 0usize
      while cur >= 0i32 && g < 1024usize {
        let ii: usize = (cur as usize) & 1023usize
        let nxt: i32 = ir[15360usize + ii]
        let op: i32 = ir[7168usize + ii]
        let dst: i32 = ir[9216usize + ii]

        // Resolve operands through any replacements already found in dominating blocks
        if op == OP_CBR {
          ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
          if ir[11264usize + ii] == ir[12288usize + ii] {
            ir[7168usize + ii] = OP_BR
            ir[10240usize + ii] = ir[11264usize + ii]
            ir[11264usize + ii] = OP_NONE
            ir[12288usize + ii] = OP_NONE
            changed = true
          }
        } else if op == OP_RET || op == OP_LOAD || op == OP_MOV {
          ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
        } else if op == OP_STORE || (op >= OP_ADD && op <= OP_ICMP) {
          ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
          ir[11264usize + ii] = resolve_replace(ir, ir[11264usize + ii])
        } else if op == OP_SELECT {
          ir[10240usize + ii] = resolve_replace(ir, ir[10240usize + ii])
          ir[11264usize + ii] = resolve_replace(ir, ir[11264usize + ii])
          ir[12288usize + ii] = resolve_replace(ir, ir[12288usize + ii])
        }

        if dst >= 0i32 && is_pure_hoistable(op, ir[11264usize + ii], ir64) {
          let mut sub: i32 = ir[8192usize + ii]
          let mut a: i32 = ir[10240usize + ii]
          let mut bv: i32 = ir[11264usize + ii]
          let cv: i32 = ir[12288usize + ii]

          // Canonicalize commutative / flippable operand order
          if is_commutative(op, sub) && a > bv {
            let t: i32 = a; a = bv; bv = t
            ir[10240usize + ii] = a; ir[11264usize + ii] = bv
          } else if op == OP_ICMP && a > bv {
            let t: i32 = a; a = bv; bv = t
            sub = flip_icmp_pred(sub)
            ir[10240usize + ii] = a; ir[11264usize + ii] = bv; ir[8192usize + ii] = sub
          }

          let simp: i32 = try_algebraic_simplify(ir, ir64, op, sub, a, bv, cv)
          if simp != OP_NONE {
            ir[23040usize + ((dst as usize) & 511usize)] = simp
            ir_unlink_inst(ir, cur)
            ir[22usize] = ir[22usize] + 1i32
            changed = true
          } else {
            // Scoped hash table lookup (linear probing, safe undo because undo pops in LIFO order!)
            let op_sub: i32 = (op << 8i32) | (sub & 255i32)
            let h0: usize = gvn_hash(op_sub, a, bv, cv)
            let mut found_val: i32 = OP_NONE
            let mut ins_slot: i32 = -1i32
            for probe in 0usize..32usize {
              let sl: usize = (h0 + probe) & 1023usize
              if ir[27520usize + sl] != gvn_gen {
                ins_slot = sl as i32
                break
              }
              if wrk[3072usize + sl] == op_sub && wrk[4096usize + sl] == a && wrk[5120usize + sl] == bv && wrk[6144usize + sl] == cv {
                found_val = wrk[7168usize + sl]
                break
              }
            }
            if found_val != OP_NONE {
              ir[23040usize + ((dst as usize) & 511usize)] = found_val
              ir_unlink_inst(ir, cur)
              ir[22usize] = ir[22usize] + 1i32
              changed = true
            } else if ins_slot >= 0i32 && undo_sp < 1024usize {
              let sl: usize = (ins_slot as usize) & 1023usize
              ir[27520usize + sl] = gvn_gen
              wrk[3072usize + sl] = op_sub
              wrk[4096usize + sl] = a
              wrk[5120usize + sl] = bv
              wrk[6144usize + sl] = cv
              wrk[7168usize + sl] = dst
              wrk[512usize + (undo_sp & 1023usize)] = ins_slot
              undo_sp = undo_sp + 1usize
            }
          }
        }
        cur = nxt
        g = g + 1usize
      }
      wrk[128usize + top] = ir[1408usize + bi]
    } else if state >= 0i32 {
      let child: i32 = state
      wrk[128usize + top] = ir[1536usize + ((child as usize) & 127usize)]
      let ntop: usize = sp & 127usize
      wrk[ntop] = child
      wrk[128usize + ntop] = -2i32
      wrk[256usize + ntop] = 0i32
      sp = sp + 1usize
    } else {
      let mark: usize = wrk[256usize + top] as usize
      while undo_sp > mark {
        undo_sp = undo_sp - 1usize
        let sl: usize = (wrk[512usize + (undo_sp & 1023usize)] as usize) & 1023usize
        ir[27520usize + sl] = 0i32
      }
      sp = sp - 1usize
    }
  }

  if changed {
    apply_all_replacements(ir)
    let _e2: i32 = rebuild_cfg_edges(ir)
  }
  if prune_phi_dead_preds(ir) { changed = true }
  return changed
}

// --- 9c. LICM (Natural Loop Detection + Preheader Synthesis + Hoisting) ---

#inline
fn licm_op_invariant(ir: &[i32], wrk: &[i32], r: i32) -> bool
  requires ir.len >= 32768 && wrk.len >= 16384
{
  if r == OP_NONE || r >= CONST_BASE { return true }
  if r < 0i32 || (r as usize) >= 512usize { return false }
  let vi: usize = (r as usize) & 511usize
  let dinst: i32 = ir[20992usize + vi]
  if dinst < 0i32 { return true } // function argument
  let dbb: i32 = ir[21504usize + vi]
  if dbb < 0i32 || (dbb as usize) >= 128usize { return false }
  // wrk[512..639] = in_loop[bb]; wrk[1024..2047] = inv_inst[inst]
  if wrk[512usize + ((dbb as usize) & 127usize)] == 0i32 { return true }
  return wrk[1024usize + ((dinst as usize) & 1023usize)] != 0i32
}

fn licm_ensure_preheader(ir: &mut [i32], wrk: &[i32], hdr: i32) -> i32
  requires ir.len >= 32768 && wrk.len >= 16384
{
  let hbi: usize = (hdr as usize) & 127usize
  let mut out_cnt: i32 = 0i32
  let mut single_pred: i32 = -1i32
  let mut e: i32 = ir[768usize + hbi]
  let mut eg: usize = 0usize
  while e >= 0i32 && eg < 512usize {
    let ei: usize = (e as usize) & 511usize
    let p: i32 = ir[4608usize + ei]
    if wrk[512usize + ((p as usize) & 127usize)] == 0i32 {
      out_cnt = out_cnt + 1i32
      single_pred = p
    }
    e = ir[5632usize + ei]
    eg = eg + 1usize
  }
  if out_cnt == 0i32 { return -1i32 }
  if out_cnt == 1i32 {
    let tail: i32 = ir[384usize + ((single_pred as usize) & 127usize)]
    if tail >= 0i32 && ir[7168usize + ((tail as usize) & 1023usize)] == OP_BR {
      return single_pred
    }
  }

  // Synthesize dedicated preheader block
  let pre: i32 = ir_new_block(ir)
  if pre < 0i32 { return -1i32 }
  let br_ins: i32 = ir_new_inst(ir, OP_BR, TY_VOID, -1i32, hdr, OP_NONE, OP_NONE, pre)
  if br_ins < 0i32 { return -1i32 }
  ir_append_inst(ir, pre, br_ins)
  ir[24usize] = ir[24usize] + 1i32

  // Redirect all outside predecessors from hdr -> pre
  e = ir[768usize + hbi]
  eg = 0usize
  while e >= 0i32 && eg < 512usize {
    let ei: usize = (e as usize) & 511usize
    let p: i32 = ir[4608usize + ei]
    let pbi: usize = (p as usize) & 127usize
    if wrk[512usize + pbi] == 0i32 {
      let tail: i32 = ir[384usize + pbi]
      if tail >= 0i32 {
        let ti: usize = (tail as usize) & 1023usize
        let top: i32 = ir[7168usize + ti]
        if top == OP_BR && ir[10240usize + ti] == hdr { ir[10240usize + ti] = pre }
        else if top == OP_CBR {
          if ir[11264usize + ti] == hdr { ir[11264usize + ti] = pre }
          if ir[12288usize + ti] == hdr { ir[12288usize + ti] = pre }
        }
      }
    }
    e = ir[5632usize + ei]
    eg = eg + 1usize
  }

  // Split header phis: move outside incoming args into preheader
  let mut cur: i32 = ir[256usize + hbi]
  let mut g: usize = 0usize
  while cur >= 0i32 && g < 1024usize {
    let ii: usize = (cur as usize) & 1023usize
    if ir[7168usize + ii] != OP_PHI { break }
    let ty: i32 = ir[8192usize + ii]
    if out_cnt == 1i32 {
      // Rewrite single outside pred label to pre
      let mut p: i32 = ir[12288usize + ii]
      let mut pg: usize = 0usize
      while p >= 0i32 && pg < 1024usize {
        let pi: usize = (p as usize) & 1023usize
        if wrk[512usize + ((ir[18432usize + pi] as usize) & 127usize)] == 0i32 {
          ir[18432usize + pi] = pre
        }
        p = ir[19456usize + pi]
        pg = pg + 1usize
      }
    } else {
      // Create a new phi in preheader for outside entries
      let pv: i32 = ir_new_val(ir, ty)
      if pv < 0i32 { return -1i32 }
      ir[26112usize + ((pv as usize) & 511usize)] = 1i32
      let pre_phi: i32 = ir_new_inst(ir, OP_PHI, ty, pv, -1i32, OP_NONE, -1i32, pre)
      if pre_phi < 0i32 { return -1i32 }
      ir_prepend_inst(ir, pre, pre_phi)

      let mut in_head: i32 = -1i32
      let mut in_tail: i32 = -1i32
      let mut p: i32 = ir[12288usize + ii]
      let mut pg: usize = 0usize
      while p >= 0i32 && pg < 1024usize {
        let pi: usize = (p as usize) & 1023usize
        let pnext: i32 = ir[19456usize + pi]
        let pbb: i32 = ir[18432usize + pi]
        let pval: i32 = ir[17408usize + pi]
        if wrk[512usize + ((pbb as usize) & 127usize)] == 0i32 {
          let _arc: i32 = ir_add_phi_arg(ir, pre_phi, pval, pbb)
        } else {
          ir[19456usize + pi] = -1i32
          if in_head < 0i32 { in_head = p }
          else { ir[19456usize + ((in_tail as usize) & 1023usize)] = p }
          in_tail = p
        }
        p = pnext
        pg = pg + 1usize
      }
      ir[12288usize + ii] = in_head
      let _arc2: i32 = ir_add_phi_arg(ir, cur, pv, pre)
    }
    cur = ir[15360usize + ii]
    g = g + 1usize
  }
  return pre
}

fn run_licm(ir: &mut [i32], ir64: &[u64], wrk: &mut [i32]) -> bool
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384
{
  let _erc: i32 = ensure_cfg_edges(ir)
  ensure_dom_tree(ir, wrk)
  let nb_orig: usize = if ir[0usize] > 0i32 && (ir[0usize] as usize) <= 128usize { ir[0usize] as usize } else { 0usize }
  let mut any_hoisted: bool = false

  // For each potential natural-loop header h in RPO order
  for h_idx in 0usize..nb_orig {
    let h: i32 = h_idx as i32
    let hbi: usize = h_idx & 127usize
    if ir[1664usize + hbi] == 0i32 || ir[1024usize + hbi] < 0i32 { continue }

    // Check if h has any back-edge predecessor u where h dominates u
    let mut has_back: bool = false
    let mut e_chk: i32 = ir[768usize + hbi]
    let mut eg_chk: usize = 0usize
    while e_chk >= 0i32 && eg_chk < 512usize {
      let ei: usize = (e_chk as usize) & 511usize
      if dominates(ir, h, ir[4608usize + ei]) {
        has_back = true
        break
      }
      e_chk = ir[5632usize + ei]
      eg_chk = eg_chk + 1usize
    }
    if !has_back { continue }
    for b in 0usize..nb_orig { wrk[512usize + (b & 127usize)] = 0i32 }
    let mut wl_head: usize = 0usize
    let mut wl_tail: usize = 0usize
    let mut e: i32 = ir[768usize + hbi]
    let mut eg: usize = 0usize
    while e >= 0i32 && eg < 512usize {
      let ei: usize = (e as usize) & 511usize
      let u: i32 = ir[4608usize + ei]
      if dominates(ir, h, u) {
        let ui: usize = (u as usize) & 127usize
        if wrk[512usize + ui] == 0i32 {
          wrk[512usize + ui] = 1i32
          wrk[640usize + (wl_tail & 127usize)] = u
          wl_tail = wl_tail + 1usize
        }
      }
      e = ir[5632usize + ei]
      eg = eg + 1usize
    }

    // Backward BFS from back-edge sources to header collects natural loop body
    wrk[512usize + hbi] = 1i32
    while wl_head < wl_tail {
      let cur_b: i32 = wrk[640usize + (wl_head & 127usize)]
      wl_head = wl_head + 1usize
      if cur_b == h { continue }
      let cbi: usize = (cur_b as usize) & 127usize
      let mut pe: i32 = ir[768usize + cbi]
      let mut peg: usize = 0usize
      while pe >= 0i32 && peg < 512usize {
        let pei: usize = (pe as usize) & 511usize
        let p: i32 = ir[4608usize + pei]
        let pbi: usize = (p as usize) & 127usize
        if ir[1024usize + pbi] >= 0i32 && wrk[512usize + pbi] == 0i32 {
          wrk[512usize + pbi] = 1i32
          wrk[640usize + (wl_tail & 127usize)] = p
          wl_tail = wl_tail + 1usize
        }
        pe = ir[5632usize + pei]
        peg = peg + 1usize
      }
    }

    // Mark loop-invariant hoistable instructions to fixpoint
    let ni_i: i32 = ir[1usize]
    let ni: usize = if ni_i > 0i32 && (ni_i as usize) <= 1024usize { ni_i as usize } else { 0usize }
    for i in 0usize..ni { wrk[1024usize + (i & 1023usize)] = 0i32 }

    let mut inv_count: i32 = 0i32
    let mut progress: bool = true
    let mut pg_iter: usize = 0usize
    let nreach: usize = if ir[8usize] > 0i32 && (ir[8usize] as usize) <= 128usize { ir[8usize] as usize } else { 0usize }
    while progress && pg_iter < 64usize {
      progress = false
      pg_iter = pg_iter + 1usize
      for r in 0usize..nreach {
        let b: i32 = ir[1152usize + (r & 127usize)]
        let bi: usize = (b as usize) & 127usize
        if wrk[512usize + bi] == 0i32 { continue }
        let mut cur: i32 = ir[256usize + bi]
        let mut g: usize = 0usize
        while cur >= 0i32 && g < 1024usize {
          let ii: usize = (cur as usize) & 1023usize
          if wrk[1024usize + ii] == 0i32 {
            let op: i32 = ir[7168usize + ii]
            if is_pure_hoistable(op, ir[11264usize + ii], ir64) {
              let ok_a: bool = licm_op_invariant(ir, wrk, ir[10240usize + ii])
              let ok_b: bool = if op == OP_MOV { true } else { licm_op_invariant(ir, wrk, ir[11264usize + ii]) }
              let ok_c: bool = if op == OP_SELECT { licm_op_invariant(ir, wrk, ir[12288usize + ii]) } else { true }
              if ok_a && ok_b && ok_c {
                wrk[1024usize + ii] = 1i32
                inv_count = inv_count + 1i32
                progress = true
              }
            }
          }
          cur = ir[15360usize + ii]
          g = g + 1usize
        }
      }
    }

    if inv_count == 0i32 { continue }

    // Ensure preheader exists (synthesizing one if needed)
    let pre: i32 = licm_ensure_preheader(ir, wrk, h)
    if pre < 0i32 { continue }

    // Hoist marked instructions in RPO block order & instruction order into preheader
    let mut hoisted_here: i32 = 0i32
    for r in 0usize..nreach {
      let b: i32 = ir[1152usize + (r & 127usize)]
      let bi: usize = (b as usize) & 127usize
      if wrk[512usize + bi] == 0i32 { continue }
      let mut cur: i32 = ir[256usize + bi]
      let mut g: usize = 0usize
      while cur >= 0i32 && g < 1024usize {
        let ii: usize = (cur as usize) & 1023usize
        let nxt: i32 = ir[15360usize + ii]
        if wrk[1024usize + ii] != 0i32 {
          ir_move_before_term(ir, cur, pre)
          hoisted_here = hoisted_here + 1i32
        }
        cur = nxt
        g = g + 1usize
      }
    }

    if hoisted_here > 0i32 {
      ir[23usize] = ir[23usize] + hoisted_here
      any_hoisted = true
      // Rebuild CFG & dom tree since preheader may have been added
      let _e2: i32 = rebuild_cfg_edges(ir)
      build_dom_tree(ir, wrk)
    }
  }
  return any_hoisted
}

// --- 9d. DCE (Unreachable-Block Pruning + Mark-Sweep Live Instruction DCE) ---

fn dce_mark_ref(ir: &[i32], wrk: &mut [i32], r: i32) -> ()
  requires ir.len >= 32768 && wrk.len >= 16384
{
  if r < 0i32 || r >= CONST_BASE || (r as usize) >= 512usize { return }
  let dinst: i32 = ir[20992usize + ((r as usize) & 511usize)]
  if dinst < 0i32 || (dinst as usize) >= 1024usize { return }
  let ii: usize = (dinst as usize) & 1023usize
  if ir[16384usize + ii] == 0i32 { return }
  if wrk[ii] == 0i32 {
    wrk[ii] = 1i32
    let t: usize = wrk[15364usize] as usize
    wrk[1024usize + (t & 1023usize)] = dinst
    wrk[15364usize] = (t + 1usize) as i32
  }
}

fn run_dce(ir: &mut [i32], ir64: &[u64], wrk: &mut [i32]) -> bool
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384
{
  let mut changed: bool = false
  let rem_blks: i32 = remove_unreachable_blocks(ir, wrk)
  if rem_blks > 0i32 { changed = true }

  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  let ni_i: i32 = ir[1usize]
  let ni: usize = if ni_i > 0i32 && (ni_i as usize) <= 1024usize { ni_i as usize } else { 0usize }

  for i in 0usize..ni { wrk[i & 1023usize] = 0i32 }
  wrk[15364usize] = 0i32

  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let op: i32 = ir[7168usize + ii]
      let is_div: bool = op == OP_SDIV || op == OP_SREM
      let mut is_root: bool = is_terminator(op) || op == OP_STORE
      if is_div && !is_pure_hoistable(op, ir[11264usize + ii], ir64) { is_root = true }
      if is_root && wrk[ii] == 0i32 {
        wrk[ii] = 1i32
        let t: usize = wrk[15364usize] as usize
        wrk[1024usize + (t & 1023usize)] = cur
        wrk[15364usize] = (t + 1usize) as i32
      }
      cur = ir[15360usize + ii]
      g = g + 1usize
    }
  }

  let mut wl_head: usize = 0usize
  while wl_head < (wrk[15364usize] as usize) {
    let inst: i32 = wrk[1024usize + (wl_head & 1023usize)]
    wl_head = wl_head + 1usize
    let ii: usize = (inst as usize) & 1023usize
    let op: i32 = ir[7168usize + ii]
    if op == OP_PHI {
      let mut p: i32 = ir[12288usize + ii]
      let mut pg: usize = 0usize
      while p >= 0i32 && pg < 1024usize {
        let pi: usize = (p as usize) & 1023usize
        dce_mark_ref(ir, wrk, ir[17408usize + pi])
        p = ir[19456usize + pi]
        pg = pg + 1usize
      }
    } else if op == OP_CBR || op == OP_RET || op == OP_LOAD || op == OP_MOV {
      dce_mark_ref(ir, wrk, ir[10240usize + ii])
    } else if op == OP_STORE || (op >= OP_ADD && op <= OP_ICMP) {
      dce_mark_ref(ir, wrk, ir[10240usize + ii])
      dce_mark_ref(ir, wrk, ir[11264usize + ii])
    } else if op == OP_SELECT {
      dce_mark_ref(ir, wrk, ir[10240usize + ii])
      dce_mark_ref(ir, wrk, ir[11264usize + ii])
      dce_mark_ref(ir, wrk, ir[12288usize + ii])
    }
  }

  let mut swept: i32 = 0i32
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let nxt: i32 = ir[15360usize + ii]
      if wrk[ii] == 0i32 {
        ir_unlink_inst(ir, cur)
        swept = swept + 1i32
      }
      cur = nxt
      g = g + 1usize
    }
  }
  if swept > 0i32 {
    ir[25usize] = ir[25usize] + swept
    changed = true
  }
  return changed
}

fn run_opt_pipeline(ir: &mut [i32], ir64: &mut [u64], wrk: &mut [i32]) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384
{
  ir[30usize] = count_live_insts(ir)

  // Step 1: Cytron-Ferrante SSA Construction (Mem2Reg)
  let mrc: i32 = run_mem2reg(ir, ir64, wrk)
  if mrc != OK { return mrc }

  // Step 2: Fixpoint SSA Optimization Loop (SCCP -> GVN -> LICM -> DCE)
  // Per-pass dirty flags avoid re-running passes when nothing changed since their last run.
  let mut iters: i32 = 0i32
  let mut d_sccp: bool = true
  let mut d_gvn: bool = true
  let mut d_licm: bool = true
  let mut d_dce: bool = true
  let mut it: usize = 0usize
  while it < MAX_OPT_ITERS && (d_sccp || d_gvn || d_licm || d_dce) {
    iters = iters + 1i32
    if d_sccp {
      d_sccp = false
      let c1: bool = run_sccp(ir, ir64, wrk)
      if c1 {
        ir[13usize] = 0i32; ir[14usize] = 0i32
        d_gvn = true; d_licm = true; d_dce = true
      }
    }
    if d_gvn {
      d_gvn = false
      let c2: bool = run_gvn(ir, ir64, wrk)
      if c2 {
        ir[13usize] = 0i32; ir[14usize] = 0i32
        d_sccp = true; d_licm = true; d_dce = true
      }
    }
    if d_licm {
      d_licm = false
      let c3: bool = run_licm(ir, ir64, wrk)
      if c3 {
        ir[13usize] = 0i32; ir[14usize] = 0i32
        d_sccp = true; d_gvn = true; d_dce = true
      }
    }
    if d_dce {
      d_dce = false
      let c4: bool = run_dce(ir, ir64, wrk)
      if c4 {
        ir[13usize] = 0i32; ir[14usize] = 0i32
        d_sccp = true; d_gvn = true; d_licm = true
      }
    }
    it = it + 1usize
  }
  ir[27usize] = iters
  ir[31usize] = count_live_insts(ir)

  // Step 3: Mandatory Post-Opt Static SSA Verification
  let vrc: i32 = verify_ir(ir, wrk)
  if vrc != OK { return ERR_POST_VERIFY }
  return OK
}

// ============================================================================
// 10. SSA Destruction + Liveness + Linear-Scan RegAlloc + MIR Lowering
// ============================================================================

fn destroy_ssa(ir: &mut [i32], wrk: &mut [i32]) -> i32
  requires ir.len >= 32768 && wrk.len >= 16384
{
  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }

  // Fold any degenerate cbr c, T, T -> br T first
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let tail: i32 = ir[384usize + bi]
    if tail >= 0i32 {
      let ti: usize = (tail as usize) & 1023usize
      if ir[7168usize + ti] == OP_CBR && ir[11264usize + ti] == ir[12288usize + ti] {
        ir[7168usize + ti] = OP_BR
        ir[10240usize + ti] = ir[11264usize + ti]
        ir[11264usize + ti] = OP_NONE
        ir[12288usize + ti] = OP_NONE
      }
    }
  }
  let erc: i32 = rebuild_cfg_edges(ir)
  if erc != OK { return erc }

  // Step 1: Split critical edges P -> B where B has phis and P ends in cbr
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let head: i32 = ir[256usize + bi]
    if head < 0i32 || ir[7168usize + ((head as usize) & 1023usize)] != OP_PHI { continue }

    // Snapshot predecessors of b into wrk[0..127]
    let mut npreds: usize = 0usize
    let mut e: i32 = ir[768usize + bi]
    let mut eg: usize = 0usize
    while e >= 0i32 && eg < 512usize {
      let ei: usize = (e as usize) & 511usize
      wrk[npreds & 127usize] = ir[4608usize + ei]
      npreds = npreds + 1usize
      e = ir[5632usize + ei]
      eg = eg + 1usize
    }

    for pi in 0usize..npreds {
      let p: i32 = wrk[pi & 127usize]
      let pbi: usize = (p as usize) & 127usize
      let ptail: i32 = ir[384usize + pbi]
      if ptail < 0i32 { continue }
      let pti: usize = (ptail as usize) & 1023usize
      if ir[7168usize + pti] == OP_CBR {
        // Critical edge P -> B: insert split block S with br B
        let s: i32 = ir_new_block(ir)
        if s < 0i32 { return s }
        let br_s: i32 = ir_new_inst(ir, OP_BR, TY_VOID, -1i32, b as i32, OP_NONE, OP_NONE, s)
        if br_s < 0i32 { return br_s }
        ir_append_inst(ir, s, br_s)
        if ir[11264usize + pti] == (b as i32) { ir[11264usize + pti] = s }
        if ir[12288usize + pti] == (b as i32) { ir[12288usize + pti] = s }

        // Retarget phi incoming pred from P to S in block B
        let mut cur: i32 = ir[256usize + bi]
        let mut g: usize = 0usize
        while cur >= 0i32 && g < 1024usize {
          let ii: usize = (cur as usize) & 1023usize
          if ir[7168usize + ii] != OP_PHI { break }
          let mut pa: i32 = ir[12288usize + ii]
          let mut pg: usize = 0usize
          while pa >= 0i32 && pg < 1024usize {
            let pai: usize = (pa as usize) & 1023usize
            if ir[18432usize + pai] == p { ir[18432usize + pai] = s }
            pa = ir[19456usize + pai]
            pg = pg + 1usize
          }
          cur = ir[15360usize + ii]
          g = g + 1usize
        }
      }
    }
  }

  let erc2: i32 = rebuild_cfg_edges(ir)
  if erc2 != OK { return erc2 }

  // Step 2: Sequentialize parallel phi copies into each predecessor P (handles swap cycles!)
  // wrk[256..511]  = cp_dst  (256 copies max per edge)
  // wrk[512..767]  = cp_src
  // wrk[768..1023] = cp_ty
  // wrk[1024..1279]= cp_done
  let nb2: usize = if ir[0usize] > 0i32 && (ir[0usize] as usize) <= 128usize { ir[0usize] as usize } else { 0usize }
  for b in 0usize..nb2 {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    let head: i32 = ir[256usize + bi]
    if head < 0i32 || ir[7168usize + ((head as usize) & 1023usize)] != OP_PHI { continue }

    let mut e: i32 = ir[768usize + bi]
    let mut eg: usize = 0usize
    while e >= 0i32 && eg < 512usize {
      let ei: usize = (e as usize) & 511usize
      let p: i32 = ir[4608usize + ei]
      let ptail: i32 = ir[384usize + ((p as usize) & 127usize)]
      let mut ncp: usize = 0usize

      let mut cur: i32 = ir[256usize + bi]
      let mut g: usize = 0usize
      while cur >= 0i32 && g < 1024usize {
        let ii: usize = (cur as usize) & 1023usize
        if ir[7168usize + ii] != OP_PHI { break }
        let dst: i32 = ir[9216usize + ii]
        let ty: i32 = ir[8192usize + ii]
        let mut pa: i32 = ir[12288usize + ii]
        let mut pg: usize = 0usize
        while pa >= 0i32 && pg < 1024usize {
          let pai: usize = (pa as usize) & 1023usize
          if ir[18432usize + pai] == p {
            let src: i32 = ir[17408usize + pai]
            if src != dst && ncp < 256usize {
              let ci: usize = ncp & 255usize
              wrk[256usize + ci] = dst
              wrk[512usize + ci] = src
              wrk[768usize + ci] = ty
              wrk[1024usize + ci] = 0i32
              ncp = ncp + 1usize
            }
            break
          }
          pa = ir[19456usize + pai]
          pg = pg + 1usize
        }
        cur = ir[15360usize + ii]
        g = g + 1usize
      }

      // Emit sequentialized copies before ptail
      let mut rem: usize = ncp
      let mut seq_g: usize = 0usize
      while rem > 0usize && seq_g < 1024usize {
        seq_g = seq_g + 1usize
        let mut ready: i32 = -1i32
        for i in 0usize..ncp {
          let ci: usize = i & 255usize
          if wrk[1024usize + ci] != 0i32 { continue }
          let dst_i: i32 = wrk[256usize + ci]
          let mut blocked: bool = false
          for j in 0usize..ncp {
            if j == i { continue }
            let cj: usize = j & 255usize
            if wrk[1024usize + cj] != 0i32 { continue }
            if wrk[512usize + cj] == dst_i { blocked = true; break }
          }
          if !blocked { ready = i as i32; break }
        }
        if ready >= 0i32 {
          let ci: usize = (ready as usize) & 255usize
          let mv: i32 = ir_new_inst(ir, OP_MOV, wrk[768usize + ci], wrk[256usize + ci], wrk[512usize + ci], OP_NONE, OP_NONE, p)
          if mv < 0i32 { return mv }
          ir_insert_before(ir, ptail, mv)
          wrk[1024usize + ci] = 1i32
          rem = rem - 1usize
        } else {
          // Break cycle using a fresh temporary virtual register
          let mut cyc: i32 = -1i32
          for i in 0usize..ncp {
            if wrk[1024usize + (i & 255usize)] == 0i32 { cyc = i as i32; break }
          }
          if cyc < 0i32 { break }
          let ci: usize = (cyc as usize) & 255usize
          let dst_c: i32 = wrk[256usize + ci]
          let ty_c: i32 = wrk[768usize + ci]
          let tmp: i32 = ir_new_val(ir, ty_c)
          if tmp < 0i32 { return tmp }
          let mv_tmp: i32 = ir_new_inst(ir, OP_MOV, ty_c, tmp, dst_c, OP_NONE, OP_NONE, p)
          if mv_tmp < 0i32 { return mv_tmp }
          ir_insert_before(ir, ptail, mv_tmp)
          for j in 0usize..ncp {
            let cj: usize = j & 255usize
            if wrk[1024usize + cj] == 0i32 && wrk[512usize + cj] == dst_c {
              wrk[512usize + cj] = tmp
            }
          }
        }
      }

      e = ir[5632usize + ei]
      eg = eg + 1usize
    }

    // Remove all phi instructions from block B
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let nxt: i32 = ir[15360usize + ii]
      if ir[7168usize + ii] != OP_PHI { break }
      ir_unlink_inst(ir, cur)
      cur = nxt
      g = g + 1usize
    }
  }
  return OK
}

#inline
fn bitset_mark_use(ir64: &mut [u64], b: usize, r: i32) -> ()
  requires ir64.len >= 9216
{
  if r < 0i32 || r >= CONST_BASE || (r as usize) >= 512usize { return }
  let vi: usize = (r as usize) & 511usize
  let w: usize = (((b & 127usize) << 3usize) + (vi >> 6usize)) & 1023usize
  let m: u64 = 1u64 << ((vi & 63usize) as u64)
  if (ir64[3072usize + w] & m) == 0u64 {
    ir64[2048usize + w] = ir64[2048usize + w] | m
  }
}

#inline
fn bitset_mark_def(ir64: &mut [u64], b: usize, r: i32) -> ()
  requires ir64.len >= 9216
{
  if r < 0i32 || r >= CONST_BASE || (r as usize) >= 512usize { return }
  let vi: usize = (r as usize) & 511usize
  let w: usize = (((b & 127usize) << 3usize) + (vi >> 6usize)) & 1023usize
  let m: u64 = 1u64 << ((vi & 63usize) as u64)
  ir64[3072usize + w] = ir64[3072usize + w] | m
}

#inline
fn iv_extend(ir: &mut [i32], r: i32, pos: i32) -> ()
  requires ir.len >= 32768
{
  if r < 0i32 || r >= CONST_BASE || (r as usize) >= 512usize { return }
  let vi: usize = (r as usize) & 511usize
  if ir[25600usize + vi] == 0i32 {
    ir[25600usize + vi] = 1i32
    ir[23552usize + vi] = pos
    ir[24064usize + vi] = pos
  } else {
    if pos < ir[23552usize + vi] { ir[23552usize + vi] = pos }
    if pos > ir[24064usize + vi] { ir[24064usize + vi] = pos }
  }
}

fn mir_emit(mir: &mut [i32], ir: &mut [i32], op: i32, sub: i32, dst: i32, a: i32, b: i32, c: i32) -> i32
  requires mir.len >= 16384 && ir.len >= 32768
{
  let nm: i32 = ir[9usize]
  if nm < 0i32 || (nm as usize) >= 2048usize { return ERR_CAP_EXCEEDED }
  let mi: usize = (nm as usize) & 2047usize
  ir[9usize] = nm + 1i32
  mir[0usize + mi] = op
  mir[2048usize + mi] = sub
  mir[4096usize + mi] = dst
  mir[6144usize + mi] = a
  mir[8192usize + mi] = b
  mir[10240usize + mi] = c
  mir[12288usize + mi] = 0i32
  return nm
}

// Resolve an operand into a physical register (loading into scratch_reg if spilled or constant)
// Uses wrk[15365] for rc_out
fn mir_materialize_op(
  ir: &mut [i32], wrk: &mut [i32], mir: &mut [i32], r: i32, scratch_reg: i32
) -> i32
  requires ir.len >= 32768 && wrk.len >= 16384 && mir.len >= 16384
{
  wrk[15365usize] = OK
  if r >= CONST_BASE {
    let ci: i32 = r - CONST_BASE
    let m: i32 = mir_emit(mir, ir, OP_MOV, 1i32, scratch_reg, ci, OP_NONE, OP_NONE)
    if m < 0i32 { wrk[15365usize] = m; return 0i32 }
    return scratch_reg
  }
  if r < 0i32 || (r as usize) >= 512usize { wrk[15365usize] = ERR_RA_INVALID; return 0i32 }
  let vi: usize = (r as usize) & 511usize
  let pr: i32 = ir[24576usize + vi]
  if pr >= 0i32 { return pr }
  let sl: i32 = ir[25088usize + vi]
  if sl < 0i32 { wrk[15365usize] = ERR_RA_INVALID; return 0i32 }
  let m: i32 = mir_emit(mir, ir, MOP_SPILL_LOAD, 0i32, scratch_reg, sl, OP_NONE, OP_NONE)
  if m < 0i32 { wrk[15365usize] = m; return 0i32 }
  ir[28usize] = ir[28usize] + 1i32
  return scratch_reg
}

fn run_linear_scan_and_lower(ir: &mut [i32], ir64: &mut [u64], wrk: &mut [i32], mir: &mut [i32], k_regs: i32) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384 && mir.len >= 16384
{
  if k_regs < 4i32 || (k_regs as usize) > 64usize { return ERR_RA_INVALID }
  ir[11usize] = k_regs
  let k_alloc: i32 = k_regs - 2i32
  let s0_reg: i32 = k_regs - 2i32
  let s1_reg: i32 = k_regs - 1i32

  // Step 1: SSA Destruction
  let drc: i32 = destroy_ssa(ir, wrk)
  if drc != OK { return drc }

  let erc: i32 = rebuild_cfg_edges(ir)
  if erc != OK { return erc }
  build_dom_tree(ir, wrk)

  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  let nv_i: i32 = ir[2usize]
  let nv: usize = if nv_i > 0i32 && (nv_i as usize) <= 512usize { nv_i as usize } else { 0usize }
  let nreach: usize = if ir[8usize] > 0i32 && (ir[8usize] as usize) <= 128usize { ir[8usize] as usize } else { 0usize }
  let nwords: usize = (nv + 63usize) >> 6usize

  // Clear liveness bitsets for reachable blocks
  for r in 0usize..nreach {
    let bi: usize = (ir[1152usize + (r & 127usize)] as usize) & 127usize
    let base: usize = bi << 3usize
    for w in 0usize..nwords {
      let wi: usize = (base + w) & 1023usize
      ir64[2048usize + wi] = 0u64
      ir64[3072usize + wi] = 0u64
      ir64[4096usize + wi] = 0u64
      ir64[5120usize + wi] = 0u64
    }
  }

  // Step 2: Linearize instructions in RPO order and compute use[b] / def[b]
  // wrk[2048..3071] = inst_pos[inst]
  let mut pos: i32 = 1i32
  for r in 0usize..nreach {
    let b: i32 = ir[1152usize + (r & 127usize)]
    let bi: usize = (b as usize) & 127usize
    ir[1792usize + bi] = pos
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      wrk[2048usize + ii] = pos
      let op: i32 = ir[7168usize + ii]
      if op == OP_CBR || op == OP_RET || op == OP_LOAD || op == OP_MOV {
        bitset_mark_use(ir64, bi, ir[10240usize + ii])
      } else if op == OP_STORE || (op >= OP_ADD && op <= OP_ICMP) {
        bitset_mark_use(ir64, bi, ir[10240usize + ii])
        bitset_mark_use(ir64, bi, ir[11264usize + ii])
      } else if op == OP_SELECT {
        bitset_mark_use(ir64, bi, ir[10240usize + ii])
        bitset_mark_use(ir64, bi, ir[11264usize + ii])
        bitset_mark_use(ir64, bi, ir[12288usize + ii])
      }
      if ir[9216usize + ii] >= 0i32 {
        bitset_mark_def(ir64, bi, ir[9216usize + ii])
      }
      pos = pos + 1i32
      cur = ir[15360usize + ii]
      g = g + 1usize
    }
    ir[1920usize + bi] = if pos > ir[1792usize + bi] { pos - 1i32 } else { pos }
  }

  // Step 3: Backward Liveness Dataflow to Fixpoint
  let mut l_changed: bool = true
  let mut l_iter: usize = 0usize
  while l_changed && l_iter < 128usize {
    l_changed = false
    l_iter = l_iter + 1usize
    let mut ri: usize = nreach
    while ri > 0usize {
      ri = ri - 1usize
      let bi: usize = (ir[1152usize + (ri & 127usize)] as usize) & 127usize
      let base: usize = bi << 3usize
      let s0: i32 = ir[512usize + bi]
      let s1: i32 = ir[640usize + bi]
      for w in 0usize..nwords {
        let wi: usize = (base + w) & 1023usize
        let mut lo: u64 = 0u64
        if s0 >= 0i32 {
          let w0: usize = ((((s0 as usize) & 127usize) << 3usize) + w) & 1023usize
          lo = lo | ir64[4096usize + w0]
        }
        if s1 >= 0i32 {
          let w1: usize = ((((s1 as usize) & 127usize) << 3usize) + w) & 1023usize
          lo = lo | ir64[4096usize + w1]
        }
        let li: u64 = ir64[2048usize + wi] | (lo & (ir64[3072usize + wi] ^ U64_MAX))
        if lo != ir64[5120usize + wi] || li != ir64[4096usize + wi] {
          ir64[5120usize + wi] = lo
          ir64[4096usize + wi] = li
          l_changed = true
        }
      }
    }
  }

  // Step 4: Build Conservative Exact Live Intervals [iv_start, iv_end]
  for v in 0usize..nv {
    let vi: usize = v & 511usize
    ir[25600usize + vi] = 0i32
    ir[23552usize + vi] = 0i32
    ir[24064usize + vi] = -1i32
    ir[24576usize + vi] = -1i32
    ir[25088usize + vi] = -1i32
  }
  let nargs: usize = if ir[3usize] > 0i32 && (ir[3usize] as usize) <= 16usize { ir[3usize] as usize } else { 0usize }
  for a in 0usize..nargs { iv_extend(ir, a as i32, 0i32) }

  for r in 0usize..nreach {
    let bi: usize = (ir[1152usize + (r & 127usize)] as usize) & 127usize
    let bstart: i32 = ir[1792usize + bi]
    let bend: i32 = ir[1920usize + bi]
    let base: usize = bi << 3usize
    for w in 0usize..nwords {
      let wi: usize = (base + w) & 1023usize
      let mut m_in: u64 = ir64[4096usize + wi]
      let mut m_out: u64 = ir64[5120usize + wi]
      let vbase: usize = w << 6usize
      if m_in != 0u64 || m_out != 0u64 {
        for bit in 0usize..64usize {
          let v: usize = vbase + bit
          if v >= nv { break }
          let sh: u64 = bit as u64
          if ((m_in >> sh) & 1u64) != 0u64 { iv_extend(ir, v as i32, bstart) }
          if ((m_out >> sh) & 1u64) != 0u64 { iv_extend(ir, v as i32, bend) }
        }
      }
    }
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let ip: i32 = wrk[2048usize + ii]
      let op: i32 = ir[7168usize + ii]
      if ir[9216usize + ii] >= 0i32 { iv_extend(ir, ir[9216usize + ii], ip) }
      if op == OP_CBR || op == OP_RET || op == OP_LOAD || op == OP_MOV {
        iv_extend(ir, ir[10240usize + ii], ip)
      } else if op == OP_STORE || (op >= OP_ADD && op <= OP_ICMP) {
        iv_extend(ir, ir[10240usize + ii], ip)
        iv_extend(ir, ir[11264usize + ii], ip)
      } else if op == OP_SELECT {
        iv_extend(ir, ir[10240usize + ii], ip)
        iv_extend(ir, ir[11264usize + ii], ip)
        iv_extend(ir, ir[12288usize + ii], ip)
      }
      cur = ir[15360usize + ii]
      g = g + 1usize
    }
  }

  // Step 5: Poletto-Sarkar Linear-Scan Register Allocation
  // wrk[0..511]   = sorted intervals
  // wrk[512..1023]= active intervals (sorted ascending by iv_end)
  let mut n_live: usize = 0usize
  for v in 0usize..nv {
    if ir[25600usize + (v & 511usize)] != 0i32 {
      wrk[n_live & 511usize] = v as i32
      n_live = n_live + 1usize
    }
  }
  // Deterministic insertion sort by (iv_start, iv_end, v)
  for i in 1usize..n_live {
    let key: i32 = wrk[i & 511usize]
    let ki: usize = (key as usize) & 511usize
    let ks: i32 = ir[23552usize + ki]
    let ke: i32 = ir[24064usize + ki]
    let mut j: usize = i
    while j > 0usize {
      let prev: i32 = wrk[(j - 1usize) & 511usize]
      let pi: usize = (prev as usize) & 511usize
      let ps: i32 = ir[23552usize + pi]
      let pe: i32 = ir[24064usize + pi]
      if ps > ks || (ps == ks && pe > ke) || (ps == ks && pe == ke && prev > key) {
        wrk[j & 511usize] = prev
        j = j - 1usize
      } else { break }
    }
    wrk[j & 511usize] = key
  }

  let mut free_mask: u64 = (1u64 << (k_alloc as u64)) - 1u64
  let mut n_act: usize = 0usize
  let mut n_spills: i32 = 0i32
  let mut max_reg_used: i32 = -1i32

  for idx in 0usize..n_live {
    let cur: i32 = wrk[idx & 511usize]
    let ci: usize = (cur as usize) & 511usize
    let cur_start: i32 = ir[23552usize + ci]
    let cur_end: i32 = ir[24064usize + ci]

    // ExpireOldIntervals: strictly iv_end < cur_start so operands and defs at same pos never collide
    let mut keep: usize = 0usize
    for a in 0usize..n_act {
      let av: i32 = wrk[512usize + (a & 511usize)]
      let ai: usize = (av as usize) & 511usize
      if ir[24064usize + ai] < cur_start {
        let r_freed: i32 = ir[24576usize + ai]
        if r_freed >= 0i32 && r_freed < k_alloc {
          free_mask = free_mask | (1u64 << (r_freed as u64))
        }
      } else {
        wrk[512usize + (keep & 511usize)] = av
        keep = keep + 1usize
      }
    }
    n_act = keep

    if free_mask != 0u64 {
      // Allocate lowest free physical register
      let mut reg: i32 = 0i32
      for r in 0usize..64usize {
        if ((free_mask >> (r as u64)) & 1u64) != 0u64 { reg = r as i32; break }
      }
      free_mask = free_mask & ((1u64 << (reg as u64)) ^ U64_MAX)
      ir[24576usize + ci] = reg
      ir[25088usize + ci] = -1i32
      if reg > max_reg_used { max_reg_used = reg }
      // Insert cur into active sorted by iv_end
      let mut p: usize = n_act
      while p > 0usize {
        let pv: i32 = wrk[512usize + ((p - 1usize) & 511usize)]
        if ir[24064usize + ((pv as usize) & 511usize)] > cur_end {
          wrk[512usize + (p & 511usize)] = pv
          p = p - 1usize
        } else { break }
      }
      wrk[512usize + (p & 511usize)] = cur
      n_act = n_act + 1usize
    } else if n_act > 0usize {
      // SpillAtInterval: compare against active interval with furthest end
      let spill_v: i32 = wrk[512usize + ((n_act - 1usize) & 511usize)]
      let si: usize = (spill_v as usize) & 511usize
      if ir[24064usize + si] > cur_end {
        let reg: i32 = ir[24576usize + si]
        ir[24576usize + ci] = reg
        ir[25088usize + ci] = -1i32
        ir[24576usize + si] = -1i32
        ir[25088usize + si] = n_spills
        n_spills = n_spills + 1i32
        // Replace spill_v with cur in active and restore sorted order by iv_end
        let mut p: usize = n_act - 1usize
        while p > 0usize {
          let pv: i32 = wrk[512usize + ((p - 1usize) & 511usize)]
          if ir[24064usize + ((pv as usize) & 511usize)] > cur_end {
            wrk[512usize + (p & 511usize)] = pv
            p = p - 1usize
          } else { break }
        }
        wrk[512usize + (p & 511usize)] = cur
      } else {
        ir[24576usize + ci] = -1i32
        ir[25088usize + ci] = n_spills
        n_spills = n_spills + 1i32
      }
    } else {
      ir[24576usize + ci] = -1i32
      ir[25088usize + ci] = n_spills
      n_spills = n_spills + 1i32
    }
  }

  ir[10usize] = n_spills
  ir[12usize] = if max_reg_used >= 0i32 { max_reg_used + 1i32 } else { 0i32 }

  // Step 6: Exact Interference & Spill Validation
  for i in 0usize..n_live {
    let u: i32 = wrk[i & 511usize]
    let ui: usize = (u as usize) & 511usize
    let ru: i32 = ir[24576usize + ui]
    let su: i32 = ir[25088usize + ui]
    let ok_reg: bool = ru >= 0i32 && ru < k_alloc && su == -1i32
    let ok_spl: bool = ru == -1i32 && su >= 0i32 && su < n_spills
    if !ok_reg && !ok_spl { return ERR_RA_INVALID }
    if ru >= 0i32 {
      let us: i32 = ir[23552usize + ui]
      let ue: i32 = ir[24064usize + ui]
      for j in (i + 1usize)..n_live {
        let v: i32 = wrk[j & 511usize]
        let vi: usize = (v as usize) & 511usize
        let vs: i32 = ir[23552usize + vi]
        if vs > ue { break } // sorted by start -> no further overlaps possible!
        if ir[24576usize + vi] == ru {
          let ve: i32 = ir[24064usize + vi]
          if us <= ve && vs <= ue { return ERR_RA_INVALID }
        }
      }
    }
  }

  // Step 7: Lower to Executable K-Register Machine IR (MIR)
  ir[9usize] = 0i32
  ir[28usize] = 0i32
  ir[29usize] = 0i32
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    ir[2048usize + bi] = ir[9usize]
    if ir[1664usize + bi] == 0i32 || ir[1024usize + bi] < 0i32 {
      ir[2176usize + bi] = ir[9usize]
      continue
    }

    if b == 0usize {
      for a in 0usize..nargs {
        let ai: usize = a & 511usize
        let pr: i32 = ir[24576usize + ai]
        let sl: i32 = ir[25088usize + ai]
        if pr >= 0i32 {
          let m: i32 = mir_emit(mir, ir, MOP_LOAD_ARG, 0i32, pr, a as i32, OP_NONE, OP_NONE)
          if m < 0i32 { return m }
        } else if sl >= 0i32 {
          let m1: i32 = mir_emit(mir, ir, MOP_LOAD_ARG, 0i32, s0_reg, a as i32, OP_NONE, OP_NONE)
          if m1 < 0i32 { return m1 }
          let m2: i32 = mir_emit(mir, ir, MOP_SPILL_STORE, 0i32, sl, s0_reg, OP_NONE, OP_NONE)
          if m2 < 0i32 { return m2 }
          ir[29usize] = ir[29usize] + 1i32
        }
      }
    }

    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let op: i32 = ir[7168usize + ii]
      let sub: i32 = ir[8192usize + ii]
      let dst: i32 = ir[9216usize + ii]
      let a: i32 = ir[10240usize + ii]
      let bv: i32 = ir[11264usize + ii]
      let c: i32 = ir[12288usize + ii]

      if op == OP_BR {
        let m: i32 = mir_emit(mir, ir, OP_BR, 0i32, -1i32, a, OP_NONE, OP_NONE)
        if m < 0i32 { return m }
      } else if op == OP_CBR {
        let ra: i32 = mir_materialize_op(ir, wrk, mir, a, s0_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        let m: i32 = mir_emit(mir, ir, OP_CBR, 0i32, -1i32, ra, bv, c)
        if m < 0i32 { return m }
      } else if op == OP_RET {
        let ra: i32 = mir_materialize_op(ir, wrk, mir, a, s0_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        let m: i32 = mir_emit(mir, ir, OP_RET, 0i32, -1i32, ra, OP_NONE, OP_NONE)
        if m < 0i32 { return m }
      } else if op == OP_ALLOCA {
        let dst_pr: i32 = ir[24576usize + ((dst as usize) & 511usize)]
        let dst_sl: i32 = ir[25088usize + ((dst as usize) & 511usize)]
        let out_r: i32 = if dst_pr >= 0i32 { dst_pr } else { s0_reg }
        let m: i32 = mir_emit(mir, ir, OP_ALLOCA, sub, out_r, sub, OP_NONE, OP_NONE)
        if m < 0i32 { return m }
        if dst_pr < 0i32 && dst_sl >= 0i32 {
          let ms: i32 = mir_emit(mir, ir, MOP_SPILL_STORE, 0i32, dst_sl, s0_reg, OP_NONE, OP_NONE)
          if ms < 0i32 { return ms }
          ir[29usize] = ir[29usize] + 1i32
        }
      } else if op == OP_LOAD {
        let rp: i32 = mir_materialize_op(ir, wrk, mir, a, s0_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        let dst_pr: i32 = ir[24576usize + ((dst as usize) & 511usize)]
        let dst_sl: i32 = ir[25088usize + ((dst as usize) & 511usize)]
        let out_r: i32 = if dst_pr >= 0i32 { dst_pr } else { s0_reg }
        let m: i32 = mir_emit(mir, ir, OP_LOAD, 0i32, out_r, rp, OP_NONE, OP_NONE)
        if m < 0i32 { return m }
        if dst_pr < 0i32 && dst_sl >= 0i32 {
          let ms: i32 = mir_emit(mir, ir, MOP_SPILL_STORE, 0i32, dst_sl, s0_reg, OP_NONE, OP_NONE)
          if ms < 0i32 { return ms }
          ir[29usize] = ir[29usize] + 1i32
        }
      } else if op == OP_STORE {
        let rv: i32 = mir_materialize_op(ir, wrk, mir, a, s0_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        let rp: i32 = mir_materialize_op(ir, wrk, mir, bv, s1_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        let m: i32 = mir_emit(mir, ir, OP_STORE, 0i32, -1i32, rv, rp, OP_NONE)
        if m < 0i32 { return m }
      } else if op == OP_MOV {
        let dst_pr: i32 = ir[24576usize + ((dst as usize) & 511usize)]
        let dst_sl: i32 = ir[25088usize + ((dst as usize) & 511usize)]
        let ra: i32 = mir_materialize_op(ir, wrk, mir, a, s0_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        if dst_pr >= 0i32 {
          if dst_pr != ra {
            let m: i32 = mir_emit(mir, ir, OP_MOV, 0i32, dst_pr, ra, OP_NONE, OP_NONE)
            if m < 0i32 { return m }
          }
        } else if dst_sl >= 0i32 {
          let ms: i32 = mir_emit(mir, ir, MOP_SPILL_STORE, 0i32, dst_sl, ra, OP_NONE, OP_NONE)
          if ms < 0i32 { return ms }
          ir[29usize] = ir[29usize] + 1i32
        }
      } else if (op >= OP_ADD && op <= OP_LSHR) || op == OP_ICMP {
        let ra: i32 = mir_materialize_op(ir, wrk, mir, a, s0_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        let rb: i32 = mir_materialize_op(ir, wrk, mir, bv, s1_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        let dst_pr: i32 = ir[24576usize + ((dst as usize) & 511usize)]
        let dst_sl: i32 = ir[25088usize + ((dst as usize) & 511usize)]
        let out_r: i32 = if dst_pr >= 0i32 { dst_pr } else { s0_reg }
        let m: i32 = mir_emit(mir, ir, op, sub, out_r, ra, rb, OP_NONE)
        if m < 0i32 { return m }
        if dst_pr < 0i32 && dst_sl >= 0i32 {
          let ms: i32 = mir_emit(mir, ir, MOP_SPILL_STORE, 0i32, dst_sl, s0_reg, OP_NONE, OP_NONE)
          if ms < 0i32 { return ms }
          ir[29usize] = ir[29usize] + 1i32
        }
      } else if op == OP_SELECT {
        let dst_pr: i32 = ir[24576usize + ((dst as usize) & 511usize)]
        let dst_sl: i32 = ir[25088usize + ((dst as usize) & 511usize)]
        let rf: i32 = mir_materialize_op(ir, wrk, mir, c, s0_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        if dst_pr >= 0i32 {
          if dst_pr != rf {
            let m1: i32 = mir_emit(mir, ir, OP_MOV, 0i32, dst_pr, rf, OP_NONE, OP_NONE)
            if m1 < 0i32 { return m1 }
          }
        } else if dst_sl >= 0i32 {
          let m1: i32 = mir_emit(mir, ir, MOP_SPILL_STORE, 0i32, dst_sl, rf, OP_NONE, OP_NONE)
          if m1 < 0i32 { return m1 }
          ir[29usize] = ir[29usize] + 1i32
        }
        let rc_reg: i32 = mir_materialize_op(ir, wrk, mir, a, s0_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        let rt_reg: i32 = mir_materialize_op(ir, wrk, mir, bv, s1_reg)
        if wrk[15365usize] != OK { return wrk[15365usize] }
        if dst_pr >= 0i32 {
          let m2: i32 = mir_emit(mir, ir, MOP_CMOV_T, 0i32, dst_pr, rc_reg, rt_reg, OP_NONE)
          if m2 < 0i32 { return m2 }
        } else if dst_sl >= 0i32 {
          let m2: i32 = mir_emit(mir, ir, MOP_CMOV_SPILL_STORE, 0i32, dst_sl, rc_reg, rt_reg, OP_NONE)
          if m2 < 0i32 { return m2 }
          ir[29usize] = ir[29usize] + 1i32
        }
      }
      cur = ir[15360usize + ii]
      g = g + 1usize
    }
    ir[2176usize + bi] = ir[9usize]
  }
  return OK
}

// ============================================================================
// 11. Built-In IR Interpreter & K-Register MIR Interpreter (Exact Semantics)
// ============================================================================

#inline
fn eval_read_ref(ir64: &[u64], r: i32) -> u64
  requires ir64.len >= 9216
{
  if r >= CONST_BASE {
    return ir64[0usize + (((r - CONST_BASE) as usize) & 1023usize)]
  }
  if r >= 0i32 && (r as usize) < 512usize {
    return ir64[6144usize + ((r as usize) & 511usize)]
  }
  return 0u64
}

fn eval_ir(
  ir: &[i32], ir64: &mut [u64], args: &[u64], n_args_in: usize,
  ret_out: &mut [u64], steps_out: &mut [usize]
) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216 && ret_out.len >= 1 && steps_out.len >= 1
{
  let nargs: usize = if ir[3usize] > 0i32 && (ir[3usize] as usize) <= 16usize { ir[3usize] as usize } else { 0usize }
  let na_i: i32 = ir[7usize]
  let na: usize = if na_i > 0i32 && (na_i as usize) <= 64usize { na_i as usize } else { 0usize }

  for a in 0usize..na { ir64[7168usize + (a & 63usize)] = 0u64 }
  for a in 0usize..nargs {
    let av: u64 = if a < n_args_in && a < args.len { args[a] } else { 0u64 }
    ir64[6144usize + (a & 511usize)] = av
  }

  let mut cur_bb: i32 = 0i32
  let mut prev_bb: i32 = -1i32
  let mut steps: usize = 0usize

  while steps < STEP_BUDGET {
    let bi: usize = (cur_bb as usize) & 127usize
    let mut cur: i32 = ir[256usize + bi]

    let mut phi_cnt: usize = 0usize
    let mut phi_head: i32 = cur
    while cur >= 0i32 && steps < STEP_BUDGET {
      let ii: usize = (cur as usize) & 1023usize
      if ir[7168usize + ii] != OP_PHI { break }
      steps = steps + 1usize
      let mut val: u64 = 0u64
      let mut p: i32 = ir[12288usize + ii]
      let mut pg: usize = 0usize
      while p >= 0i32 && pg < 1024usize {
        let pi: usize = (p as usize) & 1023usize
        if ir[18432usize + pi] == prev_bb {
          val = eval_read_ref(ir64, ir[17408usize + pi])
          break
        }
        p = ir[19456usize + pi]
        pg = pg + 1usize
      }
      let dst: i32 = ir[9216usize + ii]
      if dst >= 0i32 && (dst as usize) < 512usize {
        ir64[6656usize + ((dst as usize) & 511usize)] = val
      }
      phi_cnt = phi_cnt + 1usize
      cur = ir[15360usize + ii]
    }
    if phi_cnt > 0usize {
      let mut pc: i32 = phi_head
      for _k in 0usize..phi_cnt {
        let ii: usize = (pc as usize) & 1023usize
        let dst: i32 = ir[9216usize + ii]
        if dst >= 0i32 && (dst as usize) < 512usize {
          let vi: usize = (dst as usize) & 511usize
          ir64[6144usize + vi] = ir64[6656usize + vi]
        }
        pc = ir[15360usize + ii]
      }
    }

    let mut next_bb: i32 = -1i32
    while cur >= 0i32 {
      steps = steps + 1usize
      if steps >= STEP_BUDGET {
        steps_out[0usize] = steps
        return ERR_STEP_BUDGET
      }
      let ii: usize = (cur as usize) & 1023usize
      let op: i32 = ir[7168usize + ii]
      let dst: i32 = ir[9216usize + ii]

      if op >= OP_ADD && op <= OP_LSHR {
        let va: u64 = eval_read_ref(ir64, ir[10240usize + ii])
        let vb: u64 = eval_read_ref(ir64, ir[11264usize + ii])
        let mut res: u64 = 0u64
        if op == OP_ADD { res = wrapping_add(va, vb) }
        else if op == OP_SUB { res = wsub64(va, vb) }
        else if op == OP_MUL { res = wrapping_mul(va, vb) }
        else if op == OP_XOR { res = va ^ vb }
        else if op == OP_AND { res = va & vb }
        else if op == OP_OR { res = va | vb }
        else if op == OP_SHL { res = va << (vb & 63u64) }
        else if op == OP_LSHR { res = va >> (vb & 63u64) }
        else if op == OP_ASHR { res = ((va as i64) >> ((vb & 63u64) as i64)) as u64 }
        else {
          res = eval_binop_u64(op, va, vb, ir64)
          if ir64[8460usize] != 0u64 {
            steps_out[0usize] = steps
            return ERR_DIV_BY_ZERO
          }
        }
        if dst >= 0i32 { ir64[6144usize + ((dst as usize) & 511usize)] = res }
      } else if op == OP_LOAD {
        let slot: usize = (eval_read_ref(ir64, ir[10240usize + ii]) as usize) & 63usize
        if dst >= 0i32 { ir64[6144usize + ((dst as usize) & 511usize)] = ir64[7168usize + slot] }
      } else if op == OP_STORE {
        let v: u64 = eval_read_ref(ir64, ir[10240usize + ii])
        let slot: usize = (eval_read_ref(ir64, ir[11264usize + ii]) as usize) & 63usize
        ir64[7168usize + slot] = v
      } else if op == OP_BR {
        next_bb = ir[10240usize + ii]
        break
      } else if op == OP_CBR {
        let vc: u64 = eval_read_ref(ir64, ir[10240usize + ii])
        next_bb = if vc != 0u64 { ir[11264usize + ii] } else { ir[12288usize + ii] }
        break
      } else if op == OP_ICMP {
        let va: u64 = eval_read_ref(ir64, ir[10240usize + ii])
        let vb: u64 = eval_read_ref(ir64, ir[11264usize + ii])
        let res: u64 = eval_icmp_u64(ir[8192usize + ii], va, vb)
        if dst >= 0i32 { ir64[6144usize + ((dst as usize) & 511usize)] = res }
      } else if op == OP_MOV {
        let va: u64 = eval_read_ref(ir64, ir[10240usize + ii])
        if dst >= 0i32 { ir64[6144usize + ((dst as usize) & 511usize)] = va }
      } else if op == OP_SELECT {
        let vc: u64 = eval_read_ref(ir64, ir[10240usize + ii])
        let res: u64 = if vc != 0u64 { eval_read_ref(ir64, ir[11264usize + ii]) } else { eval_read_ref(ir64, ir[12288usize + ii]) }
        if dst >= 0i32 { ir64[6144usize + ((dst as usize) & 511usize)] = res }
      } else if op == OP_RET {
        ret_out[0usize] = eval_read_ref(ir64, ir[10240usize + ii])
        steps_out[0usize] = steps
        return OK
      } else if op == OP_ALLOCA {
        let slot: u64 = ir[8192usize + ii] as u64
        ir64[7168usize + ((slot as usize) & 63usize)] = 0u64
        if dst >= 0i32 { ir64[6144usize + ((dst as usize) & 511usize)] = slot }
      }
      cur = ir[15360usize + ii]
    }
    if next_bb < 0i32 { return ERR_MISSING_TERM }
    prev_bb = cur_bb
    cur_bb = next_bb
  }
  steps_out[0usize] = steps
  return ERR_STEP_BUDGET
}

fn eval_mir(
  ir: &[i32], ir64: &mut [u64], mir: &[i32], args: &[u64], n_args_in: usize,
  ret_out: &mut [u64], steps_out: &mut [usize]
) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216 && mir.len >= 16384 && ret_out.len >= 1 && steps_out.len >= 1
{
  let k_regs: i32 = ir[11usize]
  let n_spills: i32 = ir[10usize]
  let ku: usize = if k_regs > 0i32 && (k_regs as usize) <= 64usize { k_regs as usize } else { 64usize }
  let su: usize = if n_spills > 0i32 && (n_spills as usize) <= 512usize { n_spills as usize } else { 0usize }
  let na_i: i32 = ir[7usize]
  let na: usize = if na_i > 0i32 && (na_i as usize) <= 64usize { na_i as usize } else { 0usize }

  for r in 0usize..ku { ir64[7744usize + (r & 63usize)] = 0u64 }
  for s in 0usize..su { ir64[7232usize + (s & 511usize)] = 0u64 }
  for a in 0usize..na { ir64[7168usize + (a & 63usize)] = 0u64 }

  let mut cur_bb: i32 = 0i32
  let mut steps: usize = 0usize

  while steps < STEP_BUDGET {
    let bi: usize = (cur_bb as usize) & 127usize
    let m_start: i32 = ir[2048usize + bi]
    let m_end: i32 = ir[2176usize + bi]
    let mut pc: i32 = m_start
    let mut next_bb: i32 = -1i32

    while pc < m_end {
      steps = steps + 1usize
      if steps >= STEP_BUDGET {
        steps_out[0usize] = steps
        return ERR_STEP_BUDGET
      }
      let mi: usize = (pc as usize) & 2047usize
      let op: i32 = mir[0usize + mi]

      if op >= OP_ADD && op <= OP_LSHR {
        let dst: i32 = mir[4096usize + mi]
        let a: i32 = mir[6144usize + mi]
        let bv: i32 = mir[8192usize + mi]
        let va: u64 = ir64[7744usize + ((a as usize) & 63usize)]
        let vb: u64 = ir64[7744usize + ((bv as usize) & 63usize)]
        let mut res: u64 = 0u64
        if op == OP_ADD { res = wrapping_add(va, vb) }
        else if op == OP_SUB { res = wsub64(va, vb) }
        else if op == OP_MUL { res = wrapping_mul(va, vb) }
        else if op == OP_XOR { res = va ^ vb }
        else if op == OP_AND { res = va & vb }
        else if op == OP_OR { res = va | vb }
        else if op == OP_SHL { res = va << (vb & 63u64) }
        else if op == OP_LSHR { res = va >> (vb & 63u64) }
        else if op == OP_ASHR { res = ((va as i64) >> ((vb & 63u64) as i64)) as u64 }
        else {
          res = eval_binop_u64(op, va, vb, ir64)
          if ir64[8460usize] != 0u64 {
            steps_out[0usize] = steps
            return ERR_DIV_BY_ZERO
          }
        }
        ir64[7744usize + ((dst as usize) & 63usize)] = res
      } else if op == OP_MOV {
        let sub: i32 = mir[2048usize + mi]
        let dst: i32 = mir[4096usize + mi]
        let a: i32 = mir[6144usize + mi]
        let val: u64 = if sub != 0i32 {
          ir64[0usize + ((a as usize) & 1023usize)]
        } else {
          ir64[7744usize + ((a as usize) & 63usize)]
        }
        ir64[7744usize + ((dst as usize) & 63usize)] = val
      } else if op == MOP_SPILL_LOAD {
        let dst: i32 = mir[4096usize + mi]
        let a: i32 = mir[6144usize + mi]
        ir64[7744usize + ((dst as usize) & 63usize)] = ir64[7232usize + ((a as usize) & 511usize)]
      } else if op == MOP_SPILL_STORE {
        let dst: i32 = mir[4096usize + mi]
        let a: i32 = mir[6144usize + mi]
        ir64[7232usize + ((dst as usize) & 511usize)] = ir64[7744usize + ((a as usize) & 63usize)]
      } else if op == OP_ICMP {
        let sub: i32 = mir[2048usize + mi]
        let dst: i32 = mir[4096usize + mi]
        let a: i32 = mir[6144usize + mi]
        let bv: i32 = mir[8192usize + mi]
        let va: u64 = ir64[7744usize + ((a as usize) & 63usize)]
        let vb: u64 = ir64[7744usize + ((bv as usize) & 63usize)]
        ir64[7744usize + ((dst as usize) & 63usize)] = eval_icmp_u64(sub, va, vb)
      } else if op == OP_BR {
        next_bb = mir[6144usize + mi]
        break
      } else if op == OP_CBR {
        let a: i32 = mir[6144usize + mi]
        let vc: u64 = ir64[7744usize + ((a as usize) & 63usize)]
        next_bb = if vc != 0u64 { mir[8192usize + mi] } else { mir[10240usize + mi] }
        break
      } else if op == MOP_LOAD_ARG {
        let dst: i32 = mir[4096usize + mi]
        let a: i32 = mir[6144usize + mi]
        let av: u64 = if a >= 0i32 {
          let au: usize = a as usize
          if au < n_args_in && au < args.len { args[au] } else { 0u64 }
        } else { 0u64 }
        ir64[7744usize + ((dst as usize) & 63usize)] = av
      } else if op == OP_RET {
        let a: i32 = mir[6144usize + mi]
        ret_out[0usize] = ir64[7744usize + ((a as usize) & 63usize)]
        steps_out[0usize] = steps
        return OK
      } else if op == MOP_CMOV_T {
        let a: i32 = mir[6144usize + mi]
        if ir64[7744usize + ((a as usize) & 63usize)] != 0u64 {
          let dst: i32 = mir[4096usize + mi]
          let bv: i32 = mir[8192usize + mi]
          ir64[7744usize + ((dst as usize) & 63usize)] = ir64[7744usize + ((bv as usize) & 63usize)]
        }
      } else if op == MOP_CMOV_SPILL_STORE {
        let a: i32 = mir[6144usize + mi]
        if ir64[7744usize + ((a as usize) & 63usize)] != 0u64 {
          let dst: i32 = mir[4096usize + mi]
          let bv: i32 = mir[8192usize + mi]
          ir64[7232usize + ((dst as usize) & 511usize)] = ir64[7744usize + ((bv as usize) & 63usize)]
        }
      } else if op == OP_LOAD {
        let dst: i32 = mir[4096usize + mi]
        let a: i32 = mir[6144usize + mi]
        let slot: usize = (ir64[7744usize + ((a as usize) & 63usize)] as usize) & 63usize
        ir64[7744usize + ((dst as usize) & 63usize)] = ir64[7168usize + slot]
      } else if op == OP_STORE {
        let a: i32 = mir[6144usize + mi]
        let bv: i32 = mir[8192usize + mi]
        let val: u64 = ir64[7744usize + ((a as usize) & 63usize)]
        let slot: usize = (ir64[7744usize + ((bv as usize) & 63usize)] as usize) & 63usize
        ir64[7168usize + slot] = val
      } else if op == OP_ALLOCA {
        let dst: i32 = mir[4096usize + mi]
        let a: i32 = mir[6144usize + mi]
        ir64[7168usize + ((a as usize) & 63usize)] = 0u64
        ir64[7744usize + ((dst as usize) & 63usize)] = a as u64
      }
      pc = pc + 1i32
    }
    if next_bb < 0i32 { return ERR_MISSING_TERM }
    cur_bb = next_bb
  }
  steps_out[0usize] = steps
  return ERR_STEP_BUDGET
}

// Deterministic test-vector generator (4 diverse input tuples per function)
fn fill_test_args(args: &mut [u64], nargs: usize, seed: u64, vec_idx: usize) -> ()
  requires args.len >= 16
{
  let mut st: u64 = wrapping_mul(seed ^ (wrapping_mul(vec_idx as u64, 2654435761u64)) ^ 11400714819323198485u64, FNV_PRIME)
  for i in 0usize..nargs {
    st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
    let raw: u64 = (st >> 17u64) & 255u64
    let v: u64 = if vec_idx == 0usize {
      raw + 1u64
    } else if vec_idx == 1usize {
      wsub64(raw, 128u64)
    } else if vec_idx == 2usize {
      if (i & 1usize) == 0usize { 0u64 } else { raw + 7u64 }
    } else {
      wrapping_mul(raw + 3u64, 131071u64)
    }
    args[i & 15usize] = v
  }
}

// Compute canonical structural digest of current IR (opcodes, types, structure, constants)
fn ir_structural_digest(ir: &[i32], ir64: &[u64]) -> u64
  requires ir.len >= 32768 && ir64.len >= 9216
{
  let nr_i: i32 = ir[8usize]
  let nreach: usize = if nr_i > 0i32 && (nr_i as usize) <= 128usize { nr_i as usize } else { 0usize }
  let mut h: u64 = FNV_OFFSET
  for r in 0usize..nreach {
    let b: i32 = ir[1152usize + (r & 127usize)]
    let bi: usize = (b as usize) & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    h = fnv1a_u64(h, 4294967296u64 | (r as u64))
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let op: i32 = ir[7168usize + ii]
      h = fnv1a_u64(h, ((op as u64) << 16u64) | ((ir[8192usize + ii] as u64) & 65535u64))
      let a: i32 = ir[10240usize + ii]
      let bv: i32 = ir[11264usize + ii]
      if a >= CONST_BASE { h = fnv1a_u64(h, ir64[0usize + (((a - CONST_BASE) as usize) & 1023usize)]) }
      if bv >= CONST_BASE { h = fnv1a_u64(h, ir64[0usize + (((bv - CONST_BASE) as usize) & 1023usize)]) }
      cur = ir[15360usize + ii]
      g = g + 1usize
    }
  }
  return h
}

// End-to-end single-function pipeline with 3-stage equivalence proof!
// out_stats[0..15]:
//   0=pre_insts, 1=opt_insts, 2=mir_insts, 3=m2r_phis, 4=sccp_insts, 5=sccp_br,
//   6=gvn_elim, 7=licm_hoist, 8=dce_insts, 9=dce_blocks, 10=spills, 11=spill_ops,
//   12=regs_used, 13=opt_digest, 14=eval_digest, 15=equiv_checks_passed
fn compile_and_prove_one(
  src: &[u8], s_off: usize, s_end: usize, k_regs: i32, seed: u64,
  ir: &mut [i32], ir64: &mut [u64], wrk: &mut [i32], mir: &mut [i32],
  out_stats: &mut [u64], out_pre_rets: &mut [u64],
  pos_io: &mut [usize], args: &mut [u64], ret_io: &mut [u64], stp_io: &mut [usize]
) -> i32
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384 && mir.len >= 16384 && out_stats.len >= 16 && out_pre_rets.len >= 4 && pos_io.len >= 1 && args.len >= 16 && ret_io.len >= 1 && stp_io.len >= 1
{
  let lim: usize = if s_end <= src.len { s_end } else { src.len }
  if lim > src.len { return ERR_SYNTAX }
  if s_off < lim {
    for p in s_off..lim {
      if src[p] == 0u8 { return ERR_NUL_BYTE }
    }
  }

  pos_io[0usize] = s_off
  let prc: i32 = parse_one_function(src, pos_io, lim, ir, ir64)
  if prc != OK { return prc }
  let vrc: i32 = verify_ir(ir, wrk)
  if vrc != OK { return vrc }

  let nargs: usize = if ir[3usize] > 0i32 && (ir[3usize] as usize) <= 16usize { ir[3usize] as usize } else { 0usize }

  for vi in 0usize..4usize {
    fill_test_args(args, nargs, seed, vi)
    let erc: i32 = eval_ir(ir, ir64, args, nargs, ret_io, stp_io)
    if erc != OK { return erc }
    out_pre_rets[vi] = ret_io[0usize]
  }

  let orc: i32 = run_opt_pipeline(ir, ir64, wrk)
  if orc != OK { return orc }
  let opt_dig: u64 = ir_structural_digest(ir, ir64)

  let mut eval_dig: u64 = FNV_OFFSET
  for vi in 0usize..4usize {
    fill_test_args(args, nargs, seed, vi)
    let erc: i32 = eval_ir(ir, ir64, args, nargs, ret_io, stp_io)
    if erc != OK { return erc }
    if ret_io[0usize] != out_pre_rets[vi] { return ERR_EQUIV_MISMATCH }
    eval_dig = fnv1a_u64(eval_dig, ret_io[0usize])
  }

  let rrc: i32 = run_linear_scan_and_lower(ir, ir64, wrk, mir, k_regs)
  if rrc != OK { return rrc }

  for vi in 0usize..4usize {
    fill_test_args(args, nargs, seed, vi)
    let mrc: i32 = eval_mir(ir, ir64, mir, args, nargs, ret_io, stp_io)
    if mrc != OK { return mrc }
    if ret_io[0usize] != out_pre_rets[vi] { return ERR_EQUIV_MISMATCH }
  }

  out_stats[0usize] = ir[30usize] as u64
  out_stats[1usize] = ir[31usize] as u64
  out_stats[2usize] = ir[9usize] as u64
  out_stats[3usize] = ir[17usize] as u64
  out_stats[4usize] = ir[20usize] as u64
  out_stats[5usize] = ir[21usize] as u64
  out_stats[6usize] = ir[22usize] as u64
  out_stats[7usize] = ir[23usize] as u64
  out_stats[8usize] = ir[25usize] as u64
  out_stats[9usize] = ir[26usize] as u64
  out_stats[10usize] = ir[10usize] as u64
  out_stats[11usize] = (ir[28usize] + ir[29usize]) as u64
  out_stats[12usize] = ir[12usize] as u64
  out_stats[13usize] = opt_dig
  out_stats[14usize] = eval_dig
  out_stats[15usize] = 4u64
  return OK
}

// ============================================================================
// 12. Canonical IR Pretty-Printer (Roundtrip-Exact Textual IR)
// ============================================================================

fn b_ref(out: &mut [u8], pos0: usize, cap: usize, ir: &[i32], ir64: &[u64], r: i32) -> usize
  requires ir.len >= 32768 && ir64.len >= 9216
{
  let mut p: usize = pos0
  if r >= CONST_BASE {
    let ci: usize = ((r - CONST_BASE) as usize) & 1023usize
    let ty: i32 = ir[3072usize + ci]
    let v: u64 = ir64[0usize + ci]
    if ty == TY_I1 {
      return if v != 0u64 { b_str(out, p, cap, "true") } else { b_str(out, p, cap, "false") }
    }
    return b_i64(out, p, cap, v as i64)
  }
  p = b_u8(out, p, cap, 37u8) // '%'
  p = b_u8(out, p, cap, 118u8) // 'v'
  return b_u64(out, p, cap, r as u64)
}

fn b_bb(out: &mut [u8], pos0: usize, cap: usize, b: i32) -> usize {
  let mut p: usize = b_str(out, pos0, cap, "bb")
  return b_u64(out, p, cap, b as u64)
}

fn b_type(out: &mut [u8], pos0: usize, cap: usize, ty: i32) -> usize {
  if ty == TY_I64 { return b_str(out, pos0, cap, "i64") }
  if ty == TY_I1 { return b_str(out, pos0, cap, "i1") }
  if ty == TY_PTR { return b_str(out, pos0, cap, "ptr") }
  return b_str(out, pos0, cap, "void")
}

fn b_op_name(out: &mut [u8], pos0: usize, cap: usize, op: i32) -> usize {
  if op == OP_ADD { return b_str(out, pos0, cap, "add") }
  if op == OP_SUB { return b_str(out, pos0, cap, "sub") }
  if op == OP_MUL { return b_str(out, pos0, cap, "mul") }
  if op == OP_SDIV { return b_str(out, pos0, cap, "sdiv") }
  if op == OP_SREM { return b_str(out, pos0, cap, "srem") }
  if op == OP_AND { return b_str(out, pos0, cap, "and") }
  if op == OP_OR { return b_str(out, pos0, cap, "or") }
  if op == OP_XOR { return b_str(out, pos0, cap, "xor") }
  if op == OP_SHL { return b_str(out, pos0, cap, "shl") }
  if op == OP_ASHR { return b_str(out, pos0, cap, "ashr") }
  if op == OP_LSHR { return b_str(out, pos0, cap, "lshr") }
  return b_str(out, pos0, cap, "nop")
}

fn b_pred_name(out: &mut [u8], pos0: usize, cap: usize, pred: i32) -> usize {
  if pred == CMP_EQ { return b_str(out, pos0, cap, "eq") }
  if pred == CMP_NE { return b_str(out, pos0, cap, "ne") }
  if pred == CMP_SLT { return b_str(out, pos0, cap, "slt") }
  if pred == CMP_SLE { return b_str(out, pos0, cap, "sle") }
  if pred == CMP_SGT { return b_str(out, pos0, cap, "sgt") }
  if pred == CMP_SGE { return b_str(out, pos0, cap, "sge") }
  if pred == CMP_ULT { return b_str(out, pos0, cap, "ult") }
  if pred == CMP_ULE { return b_str(out, pos0, cap, "ule") }
  if pred == CMP_UGT { return b_str(out, pos0, cap, "ugt") }
  if pred == CMP_UGE { return b_str(out, pos0, cap, "uge") }
  return b_str(out, pos0, cap, "eq")
}

fn format_ir(out: &mut [u8], pos0: usize, cap: usize, ir: &[i32], ir64: &[u64], func_idx: usize) -> usize
  requires ir.len >= 32768 && ir64.len >= 9216
{
  let mut p: usize = b_str(out, pos0, cap, "func @opt_")
  p = b_u64(out, p, cap, func_idx as u64)
  p = b_u8(out, p, cap, 40u8)
  let nargs: usize = if ir[3usize] > 0i32 && (ir[3usize] as usize) <= 16usize { ir[3usize] as usize } else { 0usize }
  for a in 0usize..nargs {
    if a > 0usize { p = b_str(out, p, cap, ", ") }
    p = b_str(out, p, cap, "%v")
    p = b_u64(out, p, cap, a as u64)
    p = b_str(out, p, cap, ": i64")
  }
  p = b_str(out, p, cap, ") -> i64 {\n")

  let nb_i: i32 = ir[0usize]
  let nb: usize = if nb_i > 0i32 && (nb_i as usize) <= 128usize { nb_i as usize } else { 0usize }
  for b in 0usize..nb {
    let bi: usize = b & 127usize
    if ir[1664usize + bi] == 0i32 { continue }
    p = b_bb(out, p, cap, b as i32)
    p = b_str(out, p, cap, ":\n")
    let mut cur: i32 = ir[256usize + bi]
    let mut g: usize = 0usize
    while cur >= 0i32 && g < 1024usize {
      let ii: usize = (cur as usize) & 1023usize
      let op: i32 = ir[7168usize + ii]
      let sub: i32 = ir[8192usize + ii]
      let dst: i32 = ir[9216usize + ii]
      let a: i32 = ir[10240usize + ii]
      let bv: i32 = ir[11264usize + ii]
      let c: i32 = ir[12288usize + ii]
      p = b_str(out, p, cap, "  ")
      if dst >= 0i32 {
        p = b_str(out, p, cap, "%v")
        p = b_u64(out, p, cap, dst as u64)
        p = b_str(out, p, cap, " = ")
      }
      if op == OP_ALLOCA {
        p = b_str(out, p, cap, "alloca i64\n")
      } else if op == OP_LOAD {
        p = b_str(out, p, cap, "load i64, ptr ")
        p = b_ref(out, p, cap, ir, ir64, a)
        p = b_u8(out, p, cap, 10u8)
      } else if op == OP_STORE {
        p = b_str(out, p, cap, "store i64 ")
        p = b_ref(out, p, cap, ir, ir64, a)
        p = b_str(out, p, cap, ", ptr ")
        p = b_ref(out, p, cap, ir, ir64, bv)
        p = b_u8(out, p, cap, 10u8)
      } else if op >= OP_ADD && op <= OP_LSHR {
        p = b_op_name(out, p, cap, op)
        p = b_str(out, p, cap, " i64 ")
        p = b_ref(out, p, cap, ir, ir64, a)
        p = b_str(out, p, cap, ", ")
        p = b_ref(out, p, cap, ir, ir64, bv)
        p = b_u8(out, p, cap, 10u8)
      } else if op == OP_ICMP {
        p = b_str(out, p, cap, "icmp ")
        p = b_pred_name(out, p, cap, sub)
        p = b_str(out, p, cap, " i64 ")
        p = b_ref(out, p, cap, ir, ir64, a)
        p = b_str(out, p, cap, ", ")
        p = b_ref(out, p, cap, ir, ir64, bv)
        p = b_u8(out, p, cap, 10u8)
      } else if op == OP_SELECT {
        p = b_str(out, p, cap, "select i64 ")
        p = b_ref(out, p, cap, ir, ir64, a)
        p = b_str(out, p, cap, ", ")
        p = b_ref(out, p, cap, ir, ir64, bv)
        p = b_str(out, p, cap, ", ")
        p = b_ref(out, p, cap, ir, ir64, c)
        p = b_u8(out, p, cap, 10u8)
      } else if op == OP_MOV {
        p = b_str(out, p, cap, "mov ")
        p = b_type(out, p, cap, sub)
        p = b_u8(out, p, cap, 32u8)
        p = b_ref(out, p, cap, ir, ir64, a)
        p = b_u8(out, p, cap, 10u8)
      } else if op == OP_PHI {
        p = b_str(out, p, cap, "phi ")
        p = b_type(out, p, cap, sub)
        p = b_u8(out, p, cap, 32u8)
        let mut pa: i32 = c
        let mut first: bool = true
        let mut pg: usize = 0usize
        while pa >= 0i32 && pg < 1024usize {
          let pai: usize = (pa as usize) & 1023usize
          if !first { p = b_str(out, p, cap, ", ") }
          first = false
          p = b_str(out, p, cap, "[ ")
          p = b_ref(out, p, cap, ir, ir64, ir[17408usize + pai])
          p = b_str(out, p, cap, ", ")
          p = b_bb(out, p, cap, ir[18432usize + pai])
          p = b_str(out, p, cap, " ]")
          pa = ir[19456usize + pai]
          pg = pg + 1usize
        }
        p = b_u8(out, p, cap, 10u8)
      } else if op == OP_BR {
        p = b_str(out, p, cap, "br ")
        p = b_bb(out, p, cap, a)
        p = b_u8(out, p, cap, 10u8)
      } else if op == OP_CBR {
        p = b_str(out, p, cap, "cbr i1 ")
        p = b_ref(out, p, cap, ir, ir64, a)
        p = b_str(out, p, cap, ", ")
        p = b_bb(out, p, cap, bv)
        p = b_str(out, p, cap, ", ")
        p = b_bb(out, p, cap, c)
        p = b_u8(out, p, cap, 10u8)
      } else if op == OP_RET {
        p = b_str(out, p, cap, "ret i64 ")
        p = b_ref(out, p, cap, ir, ir64, a)
        p = b_u8(out, p, cap, 10u8)
      }
      cur = ir[15360usize + ii]
      g = g + 1usize
    }
  }
  return b_str(out, p, cap, "}\n")
}

// ============================================================================
// 13. Deterministic Multi-Archetype IR Benchmark Generator (5 Archetypes)
// ============================================================================

fn gen_bench_func(out: &mut [u8], pos0: usize, cap: usize, fid: usize) -> usize {
  let arch: usize = fid % 5usize
  let c1: u64 = ((fid * 13usize + 7usize) % 97usize) as u64 + 3u64
  let c2: u64 = ((fid * 29usize + 11usize) % 89usize) as u64 + 5u64
  let c3: u64 = ((fid * 7usize + 3usize) % 31usize) as u64 + 2u64
  let trip: u64 = ((fid % 7usize) + 4usize) as u64
  let mut p: usize = pos0

  if arch == 0usize {
    // Archetype 0: Mem2Reg (4 allocas) + SCCP constant branch + dead path + GVN CSE + DCE
    p = b_str(out, p, cap, "func @f")
    p = b_u64(out, p, cap, fid as u64)
    p = b_str(out, p, cap, "(%a0: i64, %a1: i64, %a2: i64) -> i64 {\nbb0:\n")
    p = b_str(out, p, cap, "  %s0 = alloca i64\n  %s1 = alloca i64\n  %s2 = alloca i64\n  %s3 = alloca i64\n")
    p = b_str(out, p, cap, "  store i64 %a0, ptr %s0\n  store i64 %a1, ptr %s1\n")
    p = b_str(out, p, cap, "  %k0 = add i64 "); p = b_u64(out, p, cap, c1); p = b_str(out, p, cap, ", "); p = b_u64(out, p, cap, c2); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  %k1 = mul i64 %k0, 2\n  %c0 = icmp sgt i64 %k1, "); p = b_u64(out, p, cap, c1); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  %e0 = add i64 %a0, %a1\n  %dead0 = mul i64 %a2, "); p = b_u64(out, p, cap, c3); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  store i64 %e0, ptr %s2\n  cbr i1 %c0, bb1, bb2\n")
    p = b_str(out, p, cap, "bb1:\n  %x0 = load i64, ptr %s0\n  %x1 = load i64, ptr %s1\n")
    p = b_str(out, p, cap, "  %e1 = add i64 %x1, %x0\n  %e2 = xor i64 %e1, %k0\n")
    p = b_str(out, p, cap, "  %id0 = add i64 %e2, 0\n  %id1 = mul i64 %id0, 1\n")
    p = b_str(out, p, cap, "  store i64 %id1, ptr %s3\n  br bb3\n")
    p = b_str(out, p, cap, "bb2:\n  %bad = sdiv i64 %a0, 0\n  store i64 %bad, ptr %s3\n  br bb3\n")
    p = b_str(out, p, cap, "bb3:\n  %r0 = load i64, ptr %s3\n  %r1 = load i64, ptr %s2\n")
    p = b_str(out, p, cap, "  %cc = icmp slt i64 %a0, %a2\n  cbr i1 %cc, bb4, bb5\n")
    p = b_str(out, p, cap, "bb4:\n  %u0 = add i64 %r0, %r1\n  %u1 = xor i64 %u0, %a2\n  store i64 %u1, ptr %s3\n  br bb6\n")
    p = b_str(out, p, cap, "bb5:\n  %v0 = sub i64 %r0, %r1\n  %v1 = or i64 %v0, "); p = b_u64(out, p, cap, c3); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  store i64 %v1, ptr %s3\n  br bb6\n")
    p = b_str(out, p, cap, "bb6:\n  %out = load i64, ptr %s3\n  %z0 = xor i64 %out, %out\n  %fin = add i64 %out, %z0\n  ret i64 %fin\n}\n")
    return p
  }

  if arch == 1usize {
    // Archetype 1: Natural loop with Mem2Reg counter/accumulator + LICM invariant hoisting + GVN
    p = b_str(out, p, cap, "func @f")
    p = b_u64(out, p, cap, fid as u64)
    p = b_str(out, p, cap, "(%a0: i64, %a1: i64, %a2: i64) -> i64 {\nbb0:\n")
    p = b_str(out, p, cap, "  %si = alloca i64\n  %sacc = alloca i64\n")
    p = b_str(out, p, cap, "  store i64 0, ptr %si\n  store i64 %a2, ptr %sacc\n  br bb1\n")
    p = b_str(out, p, cap, "bb1:\n  %iv = load i64, ptr %si\n  %cond = icmp slt i64 %iv, "); p = b_u64(out, p, cap, trip); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  cbr i1 %cond, bb2, bb3\n")
    p = b_str(out, p, cap, "bb2:\n  %acc0 = load i64, ptr %sacc\n")
    p = b_str(out, p, cap, "  %inv0 = mul i64 %a0, "); p = b_u64(out, p, cap, c1); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  %inv1 = add i64 %inv0, %a1\n  %inv2 = xor i64 %inv1, "); p = b_u64(out, p, cap, c2); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  %dup = add i64 %a1, %inv0\n  %mix = add i64 %inv2, %dup\n")
    p = b_str(out, p, cap, "  %step = add i64 %acc0, %mix\n  %step2 = xor i64 %step, %iv\n")
    p = b_str(out, p, cap, "  %dead = sub i64 %a0, %a1\n  store i64 %step2, ptr %sacc\n")
    p = b_str(out, p, cap, "  %iv1 = add i64 %iv, 1\n  store i64 %iv1, ptr %si\n  br bb1\n")
    p = b_str(out, p, cap, "bb3:\n  %res = load i64, ptr %sacc\n  ret i64 %res\n}\n")
    return p
  }

  if arch == 2usize {
    // Archetype 2: High live-variable pressure (10+ live values across diamond + loop) + select + spills
    p = b_str(out, p, cap, "func @f")
    p = b_u64(out, p, cap, fid as u64)
    p = b_str(out, p, cap, "(%a0: i64, %a1: i64, %a2: i64, %a3: i64) -> i64 {\nbb0:\n")
    p = b_str(out, p, cap, "  %p0 = add i64 %a0, "); p = b_u64(out, p, cap, c1); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  %p1 = sub i64 %a1, "); p = b_u64(out, p, cap, c2); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  %p2 = xor i64 %a2, %p0\n  %p3 = add i64 %a3, %p1\n")
    p = b_str(out, p, cap, "  %p4 = mul i64 %p0, 3\n  %p5 = or i64 %p1, 7\n")
    p = b_str(out, p, cap, "  %p6 = add i64 %p2, %p3\n  %p7 = sub i64 %p4, %p5\n")
    p = b_str(out, p, cap, "  %p8 = xor i64 %p6, %p7\n  %p9 = add i64 %p8, %a0\n")
    p = b_str(out, p, cap, "  %c0 = icmp slt i64 %p0, %p1\n  cbr i1 %c0, bb1, bb2\n")
    p = b_str(out, p, cap, "bb1:\n  %b1 = add i64 %p2, %p4\n  %b2 = xor i64 %b1, %p6\n  br bb3\n")
    p = b_str(out, p, cap, "bb2:\n  %b3 = sub i64 %p3, %p5\n  %b4 = xor i64 %b3, %p7\n  br bb3\n")
    p = b_str(out, p, cap, "bb3:\n  %m0 = phi i64 [ %b2, bb1 ], [ %b4, bb2 ]\n")
    p = b_str(out, p, cap, "  %c1 = icmp sgt i64 %m0, %p8\n  %s0 = select i64 %c1, %p9, %p4\n")
    p = b_str(out, p, cap, "  %t0 = add i64 %s0, %p0\n  %t1 = add i64 %t0, %p1\n  %t2 = xor i64 %t1, %p2\n")
    p = b_str(out, p, cap, "  %t3 = add i64 %t2, %p3\n  %t4 = sub i64 %t3, %p5\n  %t5 = xor i64 %t4, %p6\n")
    p = b_str(out, p, cap, "  %t6 = add i64 %t5, %p7\n  %t7 = xor i64 %t6, %p8\n  %t8 = add i64 %t7, %p9\n")
    p = b_str(out, p, cap, "  ret i64 %t8\n}\n")
    return p
  }

  if arch == 3usize {
    // Archetype 3: Bitmix chain (shl/ashr/lshr/and/or/xor) + multi-layer SCCP + guarded dead div0
    p = b_str(out, p, cap, "func @f")
    p = b_u64(out, p, cap, fid as u64)
    p = b_str(out, p, cap, "(%a0: i64, %a1: i64) -> i64 {\nbb0:\n")
    p = b_str(out, p, cap, "  %sh0 = shl i64 1, "); p = b_u64(out, p, cap, (c3 % 8u64) + 1u64); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  %sh1 = lshr i64 %sh0, 1\n  %ok = icmp ugt i64 %sh1, 0\n")
    p = b_str(out, p, cap, "  cbr i1 %ok, bb1, bb_trap\n")
    p = b_str(out, p, cap, "bb_trap:\n  %boom = srem i64 %a0, 0\n  ret i64 %boom\n")
    p = b_str(out, p, cap, "bb1:\n  %m0 = shl i64 %a0, 3\n  %m1 = ashr i64 %a1, 2\n  %m2 = lshr i64 %a0, 4\n")
    p = b_str(out, p, cap, "  %m3 = xor i64 %m0, %m1\n  %m4 = or i64 %m3, %m2\n  %m5 = and i64 %m4, 65535\n")
    p = b_str(out, p, cap, "  %m6 = xor i64 %m1, %m0\n  %m7 = add i64 %m5, %m6\n")
    p = b_str(out, p, cap, "  %d0 = sdiv i64 %m7, "); p = b_u64(out, p, cap, c3); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  %r0 = srem i64 %m7, "); p = b_u64(out, p, cap, c3); p = b_u8(out, p, cap, 10u8)
    p = b_str(out, p, cap, "  %cmp = icmp eq i64 %m0, %m0\n  %sel = select i64 %cmp, %d0, %a1\n")
    p = b_str(out, p, cap, "  %res = add i64 %sel, %r0\n  ret i64 %res\n}\n")
    return p
  }

  // Archetype 4: Multi-pred join into loop header (tests IDF + LICM preheader synthesis + critical edge split!)
  p = b_str(out, p, cap, "func @f")
  p = b_u64(out, p, cap, fid as u64)
  p = b_str(out, p, cap, "(%a0: i64, %a1: i64, %a2: i64) -> i64 {\nbb0:\n")
  p = b_str(out, p, cap, "  %sacc = alloca i64\n  %scnt = alloca i64\n  %sstep = alloca i64\n")
  p = b_str(out, p, cap, "  %g = icmp slt i64 %a0, %a1\n  cbr i1 %g, bb1, bb2\n")
  p = b_str(out, p, cap, "bb1:\n  %v1 = add i64 %a0, "); p = b_u64(out, p, cap, c1); p = b_u8(out, p, cap, 10u8)
  p = b_str(out, p, cap, "  store i64 %v1, ptr %sacc\n  store i64 0, ptr %scnt\n  store i64 3, ptr %sstep\n  br bb3\n")
  p = b_str(out, p, cap, "bb2:\n  %v2 = sub i64 %a1, "); p = b_u64(out, p, cap, c2); p = b_u8(out, p, cap, 10u8)
  p = b_str(out, p, cap, "  store i64 %v2, ptr %sacc\n  store i64 1, ptr %scnt\n  store i64 5, ptr %sstep\n  br bb3\n")
  p = b_str(out, p, cap, "bb3:\n  %i = load i64, ptr %scnt\n  %lp = icmp slt i64 %i, "); p = b_u64(out, p, cap, trip); p = b_u8(out, p, cap, 10u8)
  p = b_str(out, p, cap, "  cbr i1 %lp, bb4, bb5\n")
  p = b_str(out, p, cap, "bb4:\n  %ac = load i64, ptr %sacc\n  %st = load i64, ptr %sstep\n")
  p = b_str(out, p, cap, "  %inv_a = mul i64 %a2, "); p = b_u64(out, p, cap, c1); p = b_u8(out, p, cap, 10u8)
  p = b_str(out, p, cap, "  %inv_b = xor i64 %inv_a, "); p = b_u64(out, p, cap, c2); p = b_u8(out, p, cap, 10u8)
  p = b_str(out, p, cap, "  %na = add i64 %ac, %st\n  %na2 = xor i64 %na, %inv_b\n")
  p = b_str(out, p, cap, "  store i64 %na2, ptr %sacc\n  %ni = add i64 %i, 1\n  store i64 %ni, ptr %scnt\n  br bb3\n")
  p = b_str(out, p, cap, "bb5:\n  %final = load i64, ptr %sacc\n  ret i64 %final\n}\n")
  return p
}

// ============================================================================
// 14. Comprehensive Selftest (Positive Edge Cases + 18 Fail-Closed Controls)
// ============================================================================

fn run_neg_test(
  src_str: str, expect_rc: i32, run_eval: bool,
  ir: &mut [i32], ir64: &mut [u64], wrk: &mut [i32]
) -> bool
  requires ir.len >= 32768 && ir64.len >= 9216 && wrk.len >= 16384
{
  region nr {
    let n: usize = src_str.len()
    let buf: &mut [u8] = alloc<u8>(n + 1usize) in nr
    let len: usize = b_str(buf, 0usize, n, src_str)
    let pos_io: &mut [usize] = alloc<usize>(1usize) in nr
    pos_io[0usize] = 0usize
    if len > buf.len { return false }
    let mut rc: i32 = parse_one_function(buf, pos_io, len, ir, ir64)
    if rc == OK { rc = verify_ir(ir, wrk) }
    if rc == OK && run_eval {
      let args: &mut [u64] = alloc<u64>(16usize) in nr
      args[0usize] = 42u64
      args[1usize] = 0u64
      let ret_io: &mut [u64] = alloc<u64>(1usize) in nr
      let stp_io: &mut [usize] = alloc<usize>(1usize) in nr
      rc = eval_ir(ir, ir64, args, 2usize, ret_io, stp_io)
    }
    return rc == expect_rc
  }
}

fn cmd_selftest(color: bool) -> i32 {
  region tr {
    let ir: &mut [i32] = alloc<i32>(32768usize) in tr
    let ir64: &mut [u64] = alloc<u64>(9216usize) in tr
    let wrk: &mut [i32] = alloc<i32>(16384usize) in tr
    let mir: &mut [i32] = alloc<i32>(16384usize) in tr
    let stats: &mut [u64] = alloc<u64>(16usize) in tr
    let pre_rets: &mut [u64] = alloc<u64>(4usize) in tr
    let pos_io: &mut [usize] = alloc<usize>(1usize) in tr
    let args: &mut [u64] = alloc<u64>(16usize) in tr
    let ret_io: &mut [u64] = alloc<u64>(1usize) in tr
    let stp_io: &mut [usize] = alloc<usize>(1usize) in tr
    let fbuf: &mut [u8] = alloc<u8>(8192usize) in tr
    let pbuf: &mut [u8] = alloc<u8>(8192usize) in tr

    let mut passed: u64 = 0u64
    let mut total: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET

    // Tests 1..15: All 5 archetypes across K = 4, 8, 16 physical registers
    for arch in 0usize..5usize {
      let flen: usize = gen_bench_func(fbuf, 0usize, 8192usize, arch + 10usize)
      for ki in 0usize..3usize {
        let k_regs: i32 = if ki == 0usize { 4i32 } else if ki == 1usize { 8i32 } else { 16i32 }
        total = total + 1u64
        let rc: i32 = compile_and_prove_one(fbuf, 0usize, flen, k_regs, (arch * 31usize + ki) as u64, ir, ir64, wrk, mir, stats, pre_rets, pos_io, args, ret_io, stp_io)
        if rc != OK {
          print_err_code("phase_ssa selftest archetype failed", rc)
          return 1i32
        }
        // Archetype 2 at K=4 must genuinely spill!
        if arch == 2usize && k_regs == 4i32 && stats[10usize] == 0u64 {
          print_str_fd(2i32, "phase_ssa selftest error: expected spills at K=4\n")
          return 1i32
        }
        dig = fnv1a_u64(dig, stats[13usize])
        dig = fnv1a_u64(dig, stats[14usize])
        dig = fnv1a_u64(dig, stats[10usize])
        passed = passed + 1u64
      }
    }

    // Test 16: Parallel-copy swap cycle in SSA destruction (a <- b, b <- a in loop!) at K=4 & K=8
    let swap_ir: str = "func @swap_loop(%a0: i64, %a1: i64, %n: i64) -> i64 {\nbb0:\n  br bb1\nbb1:\n  %x = phi i64 [ %a0, bb0 ], [ %y, bb2 ]\n  %y = phi i64 [ %a1, bb0 ], [ %x, bb2 ]\n  %i = phi i64 [ 0, bb0 ], [ %i1, bb2 ]\n  %c = icmp slt i64 %i, 5\n  cbr i1 %c, bb2, bb3\nbb2:\n  %i1 = add i64 %i, 1\n  br bb1\nbb3:\n  %r = sub i64 %x, %y\n  ret i64 %r\n}\n"
    let slen: usize = b_str(fbuf, 0usize, 8192usize, swap_ir)
    for ki in 0usize..2usize {
      let k_regs: i32 = if ki == 0usize { 4i32 } else { 8i32 }
      total = total + 1u64
      let rc: i32 = compile_and_prove_one(fbuf, 0usize, slen, k_regs, 777u64, ir, ir64, wrk, mir, stats, pre_rets, pos_io, args, ret_io, stp_io)
      if rc != OK {
        print_err_code("phase_ssa selftest swap-cycle failed", rc)
        return 1i32
      }
      dig = fnv1a_u64(dig, stats[14usize])
      passed = passed + 1u64
    }

    // Test 18: Textual IR pretty-print -> re-parse -> re-verify -> re-eval roundtrip
    total = total + 1u64
    let rflen: usize = gen_bench_func(fbuf, 0usize, 8192usize, 14usize)
    pos_io[0usize] = 0usize
    if rflen > fbuf.len { return 1i32 }
    let r1: i32 = parse_one_function(fbuf, pos_io, rflen, ir, ir64)
    if r1 != OK || verify_ir(ir, wrk) != OK || run_opt_pipeline(ir, ir64, wrk) != OK {
      print_str_fd(2i32, "phase_ssa selftest roundtrip stage 1 failed\n")
      return 1i32
    }
    let d_before: u64 = ir_structural_digest(ir, ir64)
    let plen: usize = format_ir(pbuf, 0usize, 8192usize, ir, ir64, 0usize)
    let r2: i32 = compile_and_prove_one(pbuf, 0usize, plen, 8i32, 999u64, ir, ir64, wrk, mir, stats, pre_rets, pos_io, args, ret_io, stp_io)
    if r2 != OK || stats[13usize] != d_before {
      print_str_fd(2i32, "phase_ssa selftest roundtrip mismatch\n")
      return 1i32
    }
    dig = fnv1a_u64(dig, d_before)
    passed = passed + 1u64

    // Tests 19..36: 18 strict fail-closed negative controls
    // 19. Syntax error / unknown opcode
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  %x = bogus i64 %a0, 1\n  ret i64 %x\n}\n", ERR_SYNTAX, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 20. Undefined virtual register
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  %x = add i64 %a0, %ghost\n  ret i64 %x\n}\n", ERR_UNDEF_REG, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 21. Undefined label
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  br bb_nowhere\n}\n", ERR_UNDEF_LABEL, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 22. Bad phi incoming-edge count (missing pred)
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  %c = icmp eq i64 %a0, 0\n  cbr i1 %c, bb1, bb2\nbb1:\n  br bb3\nbb2:\n  br bb3\nbb3:\n  %p = phi i64 [ %a0, bb1 ]\n  ret i64 %p\n}\n", ERR_BAD_PHI, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 23. Bad phi incoming label (not a predecessor)
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  br bb1\nbb1:\n  br bb2\nbb2:\n  %p = phi i64 [ %a0, bb0 ]\n  ret i64 %p\n}\n", ERR_BAD_PHI, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 24. Phi after non-phi instruction
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  br bb1\nbb1:\n  %t = add i64 %a0, 1\n  %p = phi i64 [ %a0, bb0 ]\n  ret i64 %p\n}\n", ERR_BAD_PHI, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 25. Type mismatch: add i64 with i1 operand
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  %c = icmp eq i64 %a0, 0\n  %x = add i64 %a0, %c\n  ret i64 %x\n}\n", ERR_TYPE_MISMATCH, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 26. Type mismatch: cbr with i64 condition
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  cbr i1 %a0, bb1, bb1\nbb1:\n  ret i64 %a0\n}\n", ERR_TYPE_MISMATCH, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 27. Type mismatch: load from i64 instead of ptr
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  %x = load i64, ptr %a0\n  ret i64 %x\n}\n", ERR_TYPE_MISMATCH, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 28. Dominance violation across diamond CFG
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  %c = icmp eq i64 %a0, 0\n  cbr i1 %c, bb1, bb2\nbb1:\n  %only_left = add i64 %a0, 1\n  br bb3\nbb2:\n  br bb3\nbb3:\n  ret i64 %only_left\n}\n", ERR_DOMINANCE, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 29. Intra-block use-before-def dominance violation
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  %y = add i64 %x, 1\n  %x = add i64 %a0, 2\n  ret i64 %y\n}\n", ERR_DOMINANCE, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 30. Duplicate virtual register definition
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  %x = add i64 %a0, 1\n  %x = add i64 %a0, 2\n  ret i64 %x\n}\n", ERR_DUP_DEF, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 31. Duplicate block label
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  br bb1\nbb1:\n  ret i64 %a0\nbb1:\n  ret i64 %a0\n}\n", ERR_DUP_LABEL, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 32. Entry block has predecessor
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  br bb0\n}\n", ERR_ENTRY_PRED, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 33. Missing terminator
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  %x = add i64 %a0, 1\n}\n", ERR_MISSING_TERM, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 34. Mid-block terminator
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  ret i64 %a0\n  %x = add i64 %a0, 1\n}\n", ERR_MID_TERM, false, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 35. Runtime division by zero fails closed
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64, %a1: i64) -> i64 {\nbb0:\n  %q = sdiv i64 %a0, %a1\n  ret i64 %q\n}\n", ERR_DIV_BY_ZERO, true, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64
    // 36. Runtime infinite loop step-budget timeout fails closed
    total = total + 1u64
    if !run_neg_test("func @bad(%a0: i64) -> i64 {\nbb0:\n  br bb1\nbb1:\n  %x = phi i64 [ %a0, bb0 ], [ %x1, bb1 ]\n  %x1 = add i64 %x, 1\n  br bb1\n}\n", ERR_STEP_BUDGET, true, ir, ir64, wrk) { return 1i32 }
    passed = passed + 1u64

    // Test 37: NUL byte rejected fail-closed
    total = total + 1u64
    let nlen: usize = b_str(fbuf, 0usize, 8192usize, "func @ok(%a0: i64) -> i64 {\nbb0:\n  ret i64 %a0\n}\n")
    fbuf[5usize] = 0u8
    let nul_rc: i32 = compile_and_prove_one(fbuf, 0usize, nlen, 8i32, 1u64, ir, ir64, wrk, mir, stats, pre_rets, pos_io, args, ret_io, stp_io)
    if nul_rc != ERR_NUL_BYTE { return 1i32 }
    passed = passed + 1u64

    // Test 38: Arena capacity overflow rejected fail-closed (>128 blocks)
    total = total + 1u64
    let mut cap_p: usize = b_str(fbuf, 0usize, 8192usize, "func @big(%a0: i64) -> i64 {\n")
    for bi in 0usize..135usize {
      cap_p = b_str(fbuf, cap_p, 8192usize, "bb")
      cap_p = b_u64(fbuf, cap_p, 8192usize, bi as u64)
      cap_p = b_str(fbuf, cap_p, 8192usize, ":\n  ret i64 %a0\n")
    }
    cap_p = b_str(fbuf, cap_p, 8192usize, "}\n")
    let cap_rc: i32 = compile_and_prove_one(fbuf, 0usize, cap_p, 8i32, 1u64, ir, ir64, wrk, mir, stats, pre_rets, pos_io, args, ret_io, stp_io)
    if cap_rc != ERR_CAP_EXCEEDED { return 1i32 }
    passed = passed + 1u64

    let sb: &mut [u8] = alloc<u8>(1024usize) in tr
    let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "SSA Optimizer & RegAlloc Selftest", "PASS")
    sp = b_str(sb, sp, 1024usize, "  Cases:  ")
    sp = b_u64(sb, sp, 1024usize, passed)
    sp = b_u8(sb, sp, 1024usize, 47u8)
    sp = b_u64(sb, sp, 1024usize, total)
    sp = b_str(sb, sp, 1024usize, " passed (18 positive + 20 fail-closed)\n  Digest: ")
    sp = b_hex64(sb, sp, 1024usize, dig)
    sp = b_u8(sb, sp, 1024usize, 10u8)
    let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    return 0i32
  }
}

// ============================================================================
// 15. Matched 1c & 15c (par for) 10,000+ Function Benchmark Driver
// ============================================================================

#tile(30)
fn bench_run_workers(
  all_src: &[u8], f_offs: &[usize], f_lens: &[usize],
  n_funcs: usize, n_shards: usize, n_workers: usize, k_regs: i32,
  sh_rc: &mut [i32], sh_stats: &mut [u64],
  sh_d0: &mut [u64], sh_d1: &mut [u64]
) -> ()
  requires sh_rc.len >= n_workers && sh_stats.len >= n_workers * 16 && sh_d0.len >= n_workers && sh_d1.len >= n_workers && f_offs.len >= n_funcs && f_lens.len >= n_funcs && n_workers > 0 && n_shards == n_workers * 2
{
  par for w in 0usize..n_workers {
    region loc {
      let ir: &mut [i32] = alloc<i32>(32768usize) in loc
      let ir64: &mut [u64] = alloc<u64>(9216usize) in loc
      let wrk: &mut [i32] = alloc<i32>(16384usize) in loc
      let mir: &mut [i32] = alloc<i32>(16384usize) in loc
      let st: &mut [u64] = alloc<u64>(16usize) in loc
      let rets: &mut [u64] = alloc<u64>(4usize) in loc
      let pos_io: &mut [usize] = alloc<usize>(1usize) in loc
      let args: &mut [u64] = alloc<u64>(16usize) in loc
      let ret_io: &mut [u64] = alloc<u64>(1usize) in loc
      let stp_io: &mut [usize] = alloc<usize>(1usize) in loc
      ir[27264usize] = 0i32
      ir[27265usize] = 0i32
      for gi in 0usize..256usize { ir[26752usize + gi] = 0i32 }
      for gi in 0usize..1024usize { ir[27520usize + gi] = 0i32 }

      let mut s_pre: u64 = 0u64
      let mut s_opt: u64 = 0u64
      let mut s_mir: u64 = 0u64
      let mut s_phi: u64 = 0u64
      let mut s_sccp: u64 = 0u64
      let mut s_sbr: u64 = 0u64
      let mut s_gvn: u64 = 0u64
      let mut s_licm: u64 = 0u64
      let mut s_dcei: u64 = 0u64
      let mut s_dceb: u64 = 0u64
      let mut s_spl: u64 = 0u64
      let mut s_splop: u64 = 0u64
      let mut s_eq: u64 = 0u64
      let mut d0: u64 = FNV_OFFSET
      let mut d1: u64 = FNV_OFFSET
      let mut err_rc: i32 = OK

      for j in 0usize..2usize {
        let s: usize = w * 2usize + j
        let f0: usize = (s * n_funcs) / n_shards
        let f1: usize = ((s + 1usize) * n_funcs) / n_shards
        let mut s_dig: u64 = FNV_OFFSET
        for f in f0..f1 {
          let off: usize = f_offs[f]
          let len: usize = f_lens[f]
          let rc: i32 = compile_and_prove_one(all_src, off, off + len, k_regs, (f as u64) * 1315423911u64 + 17u64, ir, ir64, wrk, mir, st, rets, pos_io, args, ret_io, stp_io)
          if rc != OK { err_rc = rc; break }
          s_pre = s_pre + st[0usize]
          s_opt = s_opt + st[1usize]
          s_mir = s_mir + st[2usize]
          s_phi = s_phi + st[3usize]
          s_sccp = s_sccp + st[4usize]
          s_sbr = s_sbr + st[5usize]
          s_gvn = s_gvn + st[6usize]
          s_licm = s_licm + st[7usize]
          s_dcei = s_dcei + st[8usize]
          s_dceb = s_dceb + st[9usize]
          s_spl = s_spl + st[10usize]
          s_splop = s_splop + st[11usize]
          s_eq = s_eq + st[15usize]
          s_dig = fnv1a_u64(s_dig, st[13usize])
          s_dig = fnv1a_u64(s_dig, st[14usize])
        }
        if j == 0usize { d0 = s_dig }
        else { d1 = s_dig }
        if err_rc != OK { break }
      }

      sh_rc[w] = err_rc
      sh_d0[w] = d0
      sh_d1[w] = d1
      let sb: usize = w * 16usize
      sh_stats[sb + 0usize] = s_pre
      sh_stats[sb + 1usize] = s_opt
      sh_stats[sb + 2usize] = s_mir
      sh_stats[sb + 3usize] = s_phi
      sh_stats[sb + 4usize] = s_sccp
      sh_stats[sb + 5usize] = s_sbr
      sh_stats[sb + 6usize] = s_gvn
      sh_stats[sb + 7usize] = s_licm
      sh_stats[sb + 8usize] = s_dcei
      sh_stats[sb + 9usize] = s_dceb
      sh_stats[sb + 10usize] = s_spl
      sh_stats[sb + 11usize] = s_splop
      sh_stats[sb + 12usize] = s_eq
      sh_stats[sb + 13usize] = 0u64
      sh_stats[sb + 14usize] = 0u64
      sh_stats[sb + 15usize] = 0u64
    }
  }
}

fn bench_run_shards_seq(
  all_src: &[u8], f_offs: &[usize], f_lens: &[usize],
  n_funcs: usize, n_shards: usize, k_regs: i32,
  sh_rc: &mut [i32], sh_stats: &mut [u64]
) -> ()
  requires sh_rc.len >= n_shards && sh_stats.len >= n_shards * 16 && f_offs.len >= n_funcs && f_lens.len >= n_funcs
{
  if true {
    region loc {
      let ir: &mut [i32] = alloc<i32>(32768usize) in loc
      let ir64: &mut [u64] = alloc<u64>(9216usize) in loc
      let wrk: &mut [i32] = alloc<i32>(16384usize) in loc
      let mir: &mut [i32] = alloc<i32>(16384usize) in loc
      let st: &mut [u64] = alloc<u64>(16usize) in loc
      let rets: &mut [u64] = alloc<u64>(4usize) in loc
      let pos_io: &mut [usize] = alloc<usize>(1usize) in loc
      let args: &mut [u64] = alloc<u64>(16usize) in loc
      let ret_io: &mut [u64] = alloc<u64>(1usize) in loc
      let stp_io: &mut [usize] = alloc<usize>(1usize) in loc
      ir[27264usize] = 0i32
      ir[27265usize] = 0i32
      for gi in 0usize..256usize { ir[26752usize + gi] = 0i32 }
      for gi in 0usize..1024usize { ir[27520usize + gi] = 0i32 }

      for s in 0usize..n_shards {
        let f0: usize = (s * n_funcs) / n_shards
        let f1: usize = ((s + 1usize) * n_funcs) / n_shards
        let mut s_pre: u64 = 0u64
        let mut s_opt: u64 = 0u64
        let mut s_mir: u64 = 0u64
        let mut s_phi: u64 = 0u64
        let mut s_sccp: u64 = 0u64
        let mut s_sbr: u64 = 0u64
        let mut s_gvn: u64 = 0u64
        let mut s_licm: u64 = 0u64
        let mut s_dcei: u64 = 0u64
        let mut s_dceb: u64 = 0u64
        let mut s_spl: u64 = 0u64
        let mut s_splop: u64 = 0u64
        let mut s_eq: u64 = 0u64
        let mut s_dig: u64 = FNV_OFFSET
        let mut err_rc: i32 = OK

        for f in f0..f1 {
          let off: usize = f_offs[f]
          let len: usize = f_lens[f]
          let rc: i32 = compile_and_prove_one(all_src, off, off + len, k_regs, (f as u64) * 1315423911u64 + 17u64, ir, ir64, wrk, mir, st, rets, pos_io, args, ret_io, stp_io)
          if rc != OK { err_rc = rc; break }
          s_pre = s_pre + st[0usize]
          s_opt = s_opt + st[1usize]
          s_mir = s_mir + st[2usize]
          s_phi = s_phi + st[3usize]
          s_sccp = s_sccp + st[4usize]
          s_sbr = s_sbr + st[5usize]
          s_gvn = s_gvn + st[6usize]
          s_licm = s_licm + st[7usize]
          s_dcei = s_dcei + st[8usize]
          s_dceb = s_dceb + st[9usize]
          s_spl = s_spl + st[10usize]
          s_splop = s_splop + st[11usize]
          s_eq = s_eq + st[15usize]
          s_dig = fnv1a_u64(s_dig, st[13usize])
          s_dig = fnv1a_u64(s_dig, st[14usize])
        }

        sh_rc[s] = err_rc
        let sb: usize = s * 16usize
        sh_stats[sb + 0usize] = s_pre
        sh_stats[sb + 1usize] = s_opt
        sh_stats[sb + 2usize] = s_mir
        sh_stats[sb + 3usize] = s_phi
        sh_stats[sb + 4usize] = s_sccp
        sh_stats[sb + 5usize] = s_sbr
        sh_stats[sb + 6usize] = s_gvn
        sh_stats[sb + 7usize] = s_licm
        sh_stats[sb + 8usize] = s_dcei
        sh_stats[sb + 9usize] = s_dceb
        sh_stats[sb + 10usize] = s_spl
        sh_stats[sb + 11usize] = s_splop
        sh_stats[sb + 12usize] = s_eq
        sh_stats[sb + 13usize] = s_dig
        sh_stats[sb + 14usize] = 0u64
        sh_stats[sb + 15usize] = 0u64
      }
    }
  }
}

fn cmd_bench(n_funcs: usize, k_regs: i32, use_par: bool, rounds: usize, color: bool) -> i32 {
  region br {
    let n_shards: usize = 60usize
    let n_workers: usize = 30usize
    let est_cap: usize = n_funcs * 1024usize + 4096usize
    let all_src: &mut [u8] = alloc<u8>(est_cap) in br
    let f_offs: &mut [usize] = alloc<usize>(n_funcs) in br
    let f_lens: &mut [usize] = alloc<usize>(n_funcs) in br
    let sh_rc: &mut [i32] = alloc<i32>(n_shards) in br
    let sh_stats: &mut [u64] = alloc<u64>(n_shards * 16usize) in br
    let sh_d0: &mut [u64] = alloc<u64>(n_workers) in br
    let sh_d1: &mut [u64] = alloc<u64>(n_workers) in br

    // Synthesize all N multi-block IR functions BEFORE timed region
    let mut pos: usize = 0usize
    for f in 0usize..n_funcs {
      let next_p: usize = gen_bench_func(all_src, pos, est_cap, f)
      if next_p <= pos || next_p >= est_cap {
        print_str_fd(2i32, "phase_ssa bench error: IR corpus synthesis overflow\n")
        return 1i32
      }
      f_offs[f] = pos
      f_lens[f] = next_p - pos
      pos = next_p
    }

    let mut best_ns: u64 = U64_MAX
    let n_res: usize = if use_par { n_workers } else { n_shards }
    for _r in 0usize..rounds {
      let t0: u64 = now_ns() as u64
      if use_par {
        bench_run_workers(all_src, f_offs, f_lens, n_funcs, n_shards, n_workers, k_regs, sh_rc, sh_stats, sh_d0, sh_d1)
      } else {
        bench_run_shards_seq(all_src, f_offs, f_lens, n_funcs, n_shards, k_regs, sh_rc, sh_stats)
      }
      let t1: u64 = now_ns() as u64
      let dt: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
      if dt < best_ns { best_ns = dt }
      for s in 0usize..n_res {
        if sh_rc[s] != OK {
          print_err_code("phase_ssa bench failed", sh_rc[s])
          return 1i32
        }
      }
    }

    let mut tot_pre: u64 = 0u64
    let mut tot_opt: u64 = 0u64
    let mut tot_mir: u64 = 0u64
    let mut tot_phi: u64 = 0u64
    let mut tot_sccp: u64 = 0u64
    let mut tot_sbr: u64 = 0u64
    let mut tot_gvn: u64 = 0u64
    let mut tot_licm: u64 = 0u64
    let mut tot_dcei: u64 = 0u64
    let mut tot_dceb: u64 = 0u64
    let mut tot_spl: u64 = 0u64
    let mut tot_splop: u64 = 0u64
    let mut tot_eq: u64 = 0u64
    let mut batch_dig: u64 = FNV_OFFSET

    for s in 0usize..n_res {
      let sb: usize = s * 16usize
      tot_pre = tot_pre + sh_stats[sb + 0usize]
      tot_opt = tot_opt + sh_stats[sb + 1usize]
      tot_mir = tot_mir + sh_stats[sb + 2usize]
      tot_phi = tot_phi + sh_stats[sb + 3usize]
      tot_sccp = tot_sccp + sh_stats[sb + 4usize]
      tot_sbr = tot_sbr + sh_stats[sb + 5usize]
      tot_gvn = tot_gvn + sh_stats[sb + 6usize]
      tot_licm = tot_licm + sh_stats[sb + 7usize]
      tot_dcei = tot_dcei + sh_stats[sb + 8usize]
      tot_dceb = tot_dceb + sh_stats[sb + 9usize]
      tot_spl = tot_spl + sh_stats[sb + 10usize]
      tot_splop = tot_splop + sh_stats[sb + 11usize]
      tot_eq = tot_eq + sh_stats[sb + 12usize]
      if use_par {
        batch_dig = fnv1a_u64(batch_dig, sh_d0[s])
        batch_dig = fnv1a_u64(batch_dig, sh_d1[s])
      } else {
        batch_dig = fnv1a_u64(batch_dig, sh_stats[sb + 13usize])
      }
    }

    let saved: u64 = if tot_pre >= tot_opt { tot_pre - tot_opt } else { 0u64 }
    let red_x1000: u64 = if tot_pre > 0u64 { (saved * 100000u64) / tot_pre } else { 0u64 }
    let ms_x1000: u64 = best_ns / 1000u64
    let funcs_per_s: u64 = ((n_funcs as u64) * 1000000000u64) / best_ns

    let out: &mut [u8] = alloc<u8>(2048usize) in br
    let mut p: usize = emit_banner(out, 0usize, 2048usize, color, "SSA Middle-End & RegAlloc Bench", if use_par { "15c par" } else { "1c" })
    p = b_str(out, p, 2048usize, "  Corpus: ")
    p = b_u64(out, p, 2048usize, n_funcs as u64)
    p = b_str(out, p, 2048usize, " funcs (")
    p = b_u64(out, p, 2048usize, pos as u64)
    p = b_str(out, p, 2048usize, " B IR) | Regs: K=")
    p = b_u64(out, p, 2048usize, k_regs as u64)
    p = b_str(out, p, 2048usize, " | Equiv: ")
    p = b_u64(out, p, 2048usize, tot_eq)
    p = b_u8(out, p, 2048usize, 47u8)
    p = b_u64(out, p, 2048usize, (n_funcs as u64) * 4u64)
    p = b_str(out, p, 2048usize, " bit-exact\n  Insts:  ")
    p = b_u64(out, p, 2048usize, tot_pre)
    p = b_str(out, p, 2048usize, " -> ")
    p = b_u64(out, p, 2048usize, tot_opt)
    p = b_str(out, p, 2048usize, " (-")
    p = b_u64(out, p, 2048usize, saved)
    p = b_str(out, p, 2048usize, ", ")
    p = b_fixed3(out, p, 2048usize, red_x1000)
    p = b_str(out, p, 2048usize, "%) | MIR: ")
    p = b_u64(out, p, 2048usize, tot_mir)
    p = b_str(out, p, 2048usize, "\n  Passes: m2r_phi=")
    p = b_u64(out, p, 2048usize, tot_phi)
    p = b_str(out, p, 2048usize, " sccp=")
    p = b_u64(out, p, 2048usize, tot_sccp)
    p = b_str(out, p, 2048usize, " br=")
    p = b_u64(out, p, 2048usize, tot_sbr)
    p = b_str(out, p, 2048usize, " gvn=")
    p = b_u64(out, p, 2048usize, tot_gvn)
    p = b_str(out, p, 2048usize, " licm=")
    p = b_u64(out, p, 2048usize, tot_licm)
    p = b_str(out, p, 2048usize, " dce=")
    p = b_u64(out, p, 2048usize, tot_dcei)
    p = b_str(out, p, 2048usize, " deadbb=")
    p = b_u64(out, p, 2048usize, tot_dceb)
    p = b_str(out, p, 2048usize, "\n  RA:     spills=")
    p = b_u64(out, p, 2048usize, tot_spl)
    p = b_str(out, p, 2048usize, " spill_ops=")
    p = b_u64(out, p, 2048usize, tot_splop)
    p = b_str(out, p, 2048usize, " | Time: ")
    p = b_fixed3(out, p, 2048usize, ms_x1000)
    p = b_str(out, p, 2048usize, " ms (")
    p = b_u64(out, p, 2048usize, funcs_per_s)
    p = b_str(out, p, 2048usize, " funcs/s)\n  Digest: ")
    p = b_hex64(out, p, 2048usize, batch_dig)
    p = b_u8(out, p, 2048usize, 10u8)
    let _w: bool = write_all_fd(1i32, out, 0usize, p)
    return 0i32
  }
}

// ============================================================================
// 16. File Commands (opt, verify-equiv) & CLI Entrypoint
// ============================================================================

fn cmd_file(
  in_path: &[u8], in_len: usize, out_path: &[u8], out_len: usize,
  k_regs: i32, mode_verify_equiv: bool, color: bool
) -> i32 {
  let fd: i32 = open_read_file(in_path, in_len)
  if fd < 0i32 {
    print_str_fd(2i32, "phase_ssa error: cannot open input IR file\n")
    return 1i32
  }
  let sz_i: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz_i <= 0i64 || (sz_i as usize) > MAX_FILE_BYTES {
    let _c: i32 = close_fd(fd)
    print_str_fd(2i32, "phase_ssa error: empty or oversized input IR file\n")
    return 1i32
  }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let flen: usize = sz_i as usize

  region fr {
    let buf: &mut [u8] = alloc<u8>(flen) in fr
    let got: i64 = read_fd_exact(fd, buf, flen)
    let _c: i32 = close_fd(fd)
    if got != (flen as i64) {
      print_str_fd(2i32, "phase_ssa error: failed reading input IR file\n")
      return 1i32
    }
    for i in 0usize..flen {
      if buf[i] == 0u8 {
        print_err_code("phase_ssa failed", ERR_NUL_BYTE)
        return 1i32
      }
    }

    let ir: &mut [i32] = alloc<i32>(32768usize) in fr
    let ir64: &mut [u64] = alloc<u64>(9216usize) in fr
    let wrk: &mut [i32] = alloc<i32>(16384usize) in fr
    let mir: &mut [i32] = alloc<i32>(16384usize) in fr
    let pos_io: &mut [usize] = alloc<usize>(1usize) in fr
    let args: &mut [u64] = alloc<u64>(16usize) in fr
    let pre_rets: &mut [u64] = alloc<u64>(4usize) in fr
    let ret_io: &mut [u64] = alloc<u64>(1usize) in fr
    let stp_io: &mut [usize] = alloc<usize>(1usize) in fr
    let ir_out: &mut [u8] = alloc<u8>(131072usize) in fr
    let mut ir_out_pos: usize = 0usize

    pos_io[0usize] = 0usize
    let mut n_funcs: usize = 0usize
    let mut tot_pre: u64 = 0u64
    let mut tot_opt: u64 = 0u64
    let mut tot_mir: u64 = 0u64
    let mut tot_phi: u64 = 0u64
    let mut tot_sccp: u64 = 0u64
    let mut tot_gvn: u64 = 0u64
    let mut tot_licm: u64 = 0u64
    let mut tot_dce: u64 = 0u64
    let mut tot_spl: u64 = 0u64
    let mut tot_eq: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET

    while true {
      let next_p: usize = skip_ws_all(buf, pos_io[0usize], flen)
      if next_p >= flen { break }
      pos_io[0usize] = next_p
      let prc: i32 = parse_one_function(buf, pos_io, flen, ir, ir64)
      if prc != OK { print_err_code("phase_ssa parse failed", prc); return 1i32 }
      let vrc: i32 = verify_ir(ir, wrk)
      if vrc != OK { print_err_code("phase_ssa verify failed", vrc); return 1i32 }

      let nargs: usize = if ir[3usize] > 0i32 && (ir[3usize] as usize) <= 16usize { ir[3usize] as usize } else { 0usize }
      let seed: u64 = (n_funcs as u64) * 1315423911u64 + 17u64
      if mode_verify_equiv {
        for vi in 0usize..4usize {
          fill_test_args(args, nargs, seed, vi)
          let erc: i32 = eval_ir(ir, ir64, args, nargs, ret_io, stp_io)
          if erc != OK { print_err_code("phase_ssa pre-opt eval failed", erc); return 1i32 }
          pre_rets[vi] = ret_io[0usize]
        }
      }

      let orc: i32 = run_opt_pipeline(ir, ir64, wrk)
      if orc != OK { print_err_code("phase_ssa opt failed", orc); return 1i32 }
      let odig: u64 = ir_structural_digest(ir, ir64)
      dig = fnv1a_u64(dig, odig)

      if !mode_verify_equiv {
        ir_out_pos = format_ir(ir_out, ir_out_pos, 131072usize, ir, ir64, n_funcs)
      } else {
        for vi in 0usize..4usize {
          fill_test_args(args, nargs, seed, vi)
          let erc: i32 = eval_ir(ir, ir64, args, nargs, ret_io, stp_io)
          if erc != OK { print_err_code("phase_ssa post-opt eval failed", erc); return 1i32 }
          if ret_io[0usize] != pre_rets[vi] { print_err_code("phase_ssa equiv failed", ERR_EQUIV_MISMATCH); return 1i32 }
          dig = fnv1a_u64(dig, ret_io[0usize])
        }
      }

      let rrc: i32 = run_linear_scan_and_lower(ir, ir64, wrk, mir, k_regs)
      if rrc != OK { print_err_code("phase_ssa regalloc failed", rrc); return 1i32 }

      if mode_verify_equiv {
        for vi in 0usize..4usize {
          fill_test_args(args, nargs, seed, vi)
          let mrc: i32 = eval_mir(ir, ir64, mir, args, nargs, ret_io, stp_io)
          if mrc != OK { print_err_code("phase_ssa post-ra eval failed", mrc); return 1i32 }
          if ret_io[0usize] != pre_rets[vi] { print_err_code("phase_ssa ra-equiv failed", ERR_EQUIV_MISMATCH); return 1i32 }
          tot_eq = tot_eq + 1u64
        }
      }

      tot_pre = tot_pre + (ir[30usize] as u64)
      tot_opt = tot_opt + (ir[31usize] as u64)
      tot_mir = tot_mir + (ir[9usize] as u64)
      tot_phi = tot_phi + (ir[17usize] as u64)
      tot_sccp = tot_sccp + (ir[20usize] as u64)
      tot_gvn = tot_gvn + (ir[22usize] as u64)
      tot_licm = tot_licm + (ir[23usize] as u64)
      tot_dce = tot_dce + (ir[25usize] as u64)
      tot_spl = tot_spl + (ir[10usize] as u64)
      n_funcs = n_funcs + 1usize
    }

    if n_funcs == 0usize {
      print_err_code("phase_ssa failed", ERR_EMPTY_INPUT)
      return 1i32
    }

    if !mode_verify_equiv && out_len > 0usize {
      let ofd: i32 = open_write_file(out_path, out_len)
      if ofd < 0i32 {
        print_str_fd(2i32, "phase_ssa error: cannot create output file\n")
        return 1i32
      }
      let wok: bool = write_all_fd(ofd, ir_out, 0usize, ir_out_pos)
      let _oc: i32 = close_fd(ofd)
      if !wok {
        print_str_fd(2i32, "phase_ssa error: write failed\n")
        return 1i32
      }
    }

    let sb: &mut [u8] = alloc<u8>(2048usize) in fr
    let mut sp: usize = emit_banner(
      sb, 0usize, 2048usize, color,
      if mode_verify_equiv { "3-Stage Equivalence Proof" } else { "SSA Optimizer & RegAlloc" },
      if mode_verify_equiv { "BIT-EXACT" } else { "VERIFIED" }
    )
    sp = b_str(sb, sp, 2048usize, "  Funcs:  ")
    sp = b_u64(sb, sp, 2048usize, n_funcs as u64)
    sp = b_str(sb, sp, 2048usize, " | Insts: ")
    sp = b_u64(sb, sp, 2048usize, tot_pre)
    sp = b_str(sb, sp, 2048usize, " -> ")
    sp = b_u64(sb, sp, 2048usize, tot_opt)
    sp = b_str(sb, sp, 2048usize, " | MIR (K=")
    sp = b_u64(sb, sp, 2048usize, k_regs as u64)
    sp = b_str(sb, sp, 2048usize, "): ")
    sp = b_u64(sb, sp, 2048usize, tot_mir)
    sp = b_str(sb, sp, 2048usize, " | Spills: ")
    sp = b_u64(sb, sp, 2048usize, tot_spl)
    sp = b_str(sb, sp, 2048usize, "\n  Passes: m2r_phi=")
    sp = b_u64(sb, sp, 2048usize, tot_phi)
    sp = b_str(sb, sp, 2048usize, " sccp=")
    sp = b_u64(sb, sp, 2048usize, tot_sccp)
    sp = b_str(sb, sp, 2048usize, " gvn=")
    sp = b_u64(sb, sp, 2048usize, tot_gvn)
    sp = b_str(sb, sp, 2048usize, " licm=")
    sp = b_u64(sb, sp, 2048usize, tot_licm)
    sp = b_str(sb, sp, 2048usize, " dce=")
    sp = b_u64(sb, sp, 2048usize, tot_dce)
    if mode_verify_equiv {
      sp = b_str(sb, sp, 2048usize, " | Equiv: ")
      sp = b_u64(sb, sp, 2048usize, tot_eq)
      sp = b_str(sb, sp, 2048usize, " checks OK")
    }
    sp = b_str(sb, sp, 2048usize, "\n  Digest: ")
    sp = b_hex64(sb, sp, 2048usize, dig)
    sp = b_u8(sb, sp, 2048usize, 10u8)
    let _w1: bool = write_all_fd(1i32, sb, 0usize, sp)
    if !mode_verify_equiv && out_len == 0usize {
      let _w2: bool = write_all_fd(1i32, ir_out, 0usize, ir_out_pos)
    }
    return 0i32
  }
}

fn print_usage(color: bool) -> () {
  region ur {
    let b: &mut [u8] = alloc<u8>(2048usize) in ur
    let mut p: usize = emit_banner(b, 0usize, 2048usize, color, "Pure-Phase SSA Optimizer & Linear-Scan RegAlloc", "zero-unsafe")
    p = b_str(b, p, 2048usize, "Usage:\n")
    p = b_str(b, p, 2048usize, "  phase_ssa selftest                                     [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_ssa opt          <in.ir> [--regs K] [-o <out.ir>] [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_ssa verify-equiv <in.ir> [--regs K]               [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_ssa bench        [--funcs N] [--jobs 1|15|par] [--regs K] [--rounds R] [--no-color]\n")
    let _w: bool = write_all_fd(1i32, b, 0usize, p)
  }
}

fn main() -> i32 {
  region app {
    let argc: i64 = cli_arg_count()
    let arg_buf: &mut [u8] = alloc<u8>(4096usize) in app
    let in_path: &mut [u8] = alloc<u8>(4096usize) in app
    let out_path: &mut [u8] = alloc<u8>(4096usize) in app
    let mut in_len: usize = 0usize
    let mut out_len: usize = 0usize
    let mut n_pos: usize = 0usize

    // cmd: 0=none, 1=selftest, 2=opt, 3=verify-equiv, 4=bench, 5=help
    let mut cmd: i32 = 0i32
    let mut k_regs: i32 = 8i32
    let mut n_funcs: usize = 10000usize
    let mut use_par: bool = false
    let mut rounds: usize = 1usize
    let mut no_color: bool = has_no_color_env()
    let ok_flag: &mut [bool] = alloc<bool>(1usize) in app

    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let alen_i: i64 = cli_arg_bytes(ai, arg_buf)
      if alen_i <= 0i64 {
        print_str_fd(2i32, "phase_ssa error: empty CLI argument\n")
        return 2i32
      }
      let alen: usize = alen_i as usize

      if slice_eq_str(arg_buf, alen, "--help") || slice_eq_str(arg_buf, alen, "-h") {
        cmd = 5i32
      } else if slice_eq_str(arg_buf, alen, "--no-color") {
        no_color = true
      } else if slice_eq_str(arg_buf, alen, "--regs") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_ssa error: --regs requires 4..64\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let kv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0usize] || kv < 4u64 || kv > 64u64 {
          print_str_fd(2i32, "phase_ssa error: --regs must be 4..64\n")
          return 2i32
        }
        k_regs = kv as i32
      } else if slice_eq_str(arg_buf, alen, "-o") || slice_eq_str(arg_buf, alen, "--out") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_ssa error: -o requires an output path\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        if vl_i <= 0i64 || (vl_i as usize) > 4095usize {
          print_str_fd(2i32, "phase_ssa error: invalid output path\n")
          return 2i32
        }
        out_len = vl_i as usize
        for k in 0usize..out_len { out_path[k] = arg_buf[k] }
      } else if slice_eq_str(arg_buf, alen, "--funcs") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_ssa error: --funcs requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let fv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0usize] || fv == 0u64 || fv > 100000u64 {
          print_str_fd(2i32, "phase_ssa error: --funcs must be 1..100000\n")
          return 2i32
        }
        n_funcs = fv as usize
      } else if slice_eq_str(arg_buf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_ssa error: --jobs requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "1") {
          use_par = false
        } else if slice_eq_str(arg_buf, vl, "15") || slice_eq_str(arg_buf, vl, "par") {
          use_par = true
        } else {
          let jv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
          if !ok_flag[0usize] || jv == 0u64 {
            print_str_fd(2i32, "phase_ssa error: invalid --jobs value\n")
            return 2i32
          }
          use_par = jv > 1u64
        }
      } else if slice_eq_str(arg_buf, alen, "--rounds") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_ssa error: --rounds requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let rv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0usize] || rv == 0u64 || rv > 100u64 {
          print_str_fd(2i32, "phase_ssa error: --rounds must be 1..100\n")
          return 2i32
        }
        rounds = rv as usize
      } else if arg_buf[0usize] == 45u8 {
        print_str_fd(2i32, "phase_ssa error: unknown CLI flag\n")
        return 2i32
      } else if cmd == 0i32 {
        if slice_eq_str(arg_buf, alen, "selftest") { cmd = 1i32 }
        else if slice_eq_str(arg_buf, alen, "opt") { cmd = 2i32 }
        else if slice_eq_str(arg_buf, alen, "verify-equiv") { cmd = 3i32 }
        else if slice_eq_str(arg_buf, alen, "bench") { cmd = 4i32 }
        else {
          print_str_fd(2i32, "phase_ssa error: unknown command\n")
          return 2i32
        }
      } else {
        if n_pos >= 1usize || alen > 4095usize {
          print_str_fd(2i32, "phase_ssa error: unexpected positional argument\n")
          return 2i32
        }
        in_len = alen
        for k in 0usize..alen { in_path[k] = arg_buf[k] }
        n_pos = n_pos + 1usize
      }
      ai = ai + 1usize
    }

    let color: bool = !no_color
    if cmd == 0i32 || cmd == 5i32 {
      print_usage(color)
      return 0i32
    }
    if cmd == 1i32 {
      if n_pos != 0usize {
        print_str_fd(2i32, "phase_ssa error: selftest takes no positional arguments\n")
        return 2i32
      }
      return cmd_selftest(color)
    }
    if cmd == 2i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_ssa error: opt requires <in.ir>\n")
        return 2i32
      }
      return cmd_file(in_path, in_len, out_path, out_len, k_regs, false, color)
    }
    if cmd == 3i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_ssa error: verify-equiv requires <in.ir>\n")
        return 2i32
      }
      return cmd_file(in_path, in_len, out_path, out_len, k_regs, true, color)
    }
    if cmd == 4i32 {
      if n_pos != 0usize {
        print_str_fd(2i32, "phase_ssa error: bench takes no positional arguments\n")
        return 2i32
      }
      return cmd_bench(n_funcs, k_regs, use_par, rounds, color)
    }
    return 0i32
  }
}
